"""Local source enrichment for the shipper (#113 Phase A1, ADR-029).

Looks up country, ASN, and AS organization for an observed source address in
local DB-IP Lite databases (CC BY 4.0) before the event leaves the sensor, so
the address never has to reach the database or a third party. The address is
still hashed and dropped at ingest.

The databases arrive only through ingest: when the shipper reports an older
version, ingest answers with short-lived signed URLs on its own host and the
expected SHA-256 values. A download must stay on the ingest host, match the
announced size and both hashes, and pass the same structural checks as the
server-side refresh job before it replaces the current files; otherwise the
current database stays in use.

The MMDB reader below is dependency-free and bounds-checked (no new package on
the sensor). Database contents are data only: nothing is executed or fetched.
Spec: https://maxmind.github.io/MaxMind-DB/
"""

from __future__ import annotations

import gzip
import http.client
import hashlib
import io
import ipaddress
import json
import os
import re
import struct
import sys
import time
import zlib
import urllib.error
import urllib.parse
import urllib.request
from functools import lru_cache
from pathlib import Path
from typing import Any

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
METADATA_SEARCH_WINDOW = 128 * 1024
DATA_SECTION_SEPARATOR = 16
MAX_DEPTH = 16
MAX_CONTAINER_ENTRIES = 4096
MAX_STRING_BYTES = 64 * 1024
# Values one top-level decode may produce, counting values reached through
# pointers again, so shared pointers cannot expand a crafted record. Real
# DB-IP records have under 100 values. Same as the server-side reader.
MAX_VALUES_PER_DECODE = 20_000

# String and bytes data one top-level decode may materialize, counting
# pointer targets again (a shared string behind many pointers would otherwise
# pass the value budget). Same as the server-side reader.
MAX_BYTES_PER_DECODE = 4 * 1024 * 1024

# Same caps as the refresh job (files are about 5 MB / 9 MB today).
MAX_GZ_BYTES = 32 * 1024 * 1024
MAX_MMDB_BYTES = 64 * 1024 * 1024
# Per blocking socket operation, and for the whole update (both files): a
# slow but steady transfer must not hold the delivery loop for long.
DOWNLOAD_TIMEOUT_SECONDS = 30.0
UPDATE_DEADLINE_SECONDS = 120.0
DOWNLOAD_CHUNK_BYTES = 256 * 1024
# Signed URLs live 10 minutes; do not start a download close to expiry.
OFFER_MAX_AGE_SECONDS = 480.0
UPDATE_FAILURE_BACKOFF_SECONDS = 3600.0
MANIFEST_MAX_BYTES = 4096

SOURCE = "dbip-lite"
VERSION_RE = re.compile(r"^[0-9]{4}-(0[1-9]|1[0-2])$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
SIGNED_PATH_RE = re.compile(r"^/storage/v1/object/sign/geoip/dbip-lite/[0-9]{4}-[0-9]{2}/(country|asn)\.mmdb\.gz$")
EXPECTED_TYPE = {
    "country": re.compile(r"^DBIP-Country-Lite\b"),
    "asn": re.compile(r"^DBIP-ASN-Lite\b"),
}
MAX_ASN = 4_294_967_295
MAX_AS_ORG_CHARS = 128


class MmdbError(ValueError):
    pass


class _Decoder:
    """Reads are allowed only in [pointer_base, end): the section being decoded."""

    def __init__(self, buf: bytes, pointer_base: int, end: int) -> None:
        self.buf = buf
        self.pointer_base = pointer_base
        self.end = end
        self._budget = 0
        self._bytes_budget = 0

    def _need(self, offset: int, length: int) -> None:
        if offset < self.pointer_base or length < 0 or offset + length > self.end:
            raise MmdbError("offset out of range")

    def decode_at(self, offset: int) -> Any:
        """Top-level entry: one bounded decode (metadata or one lookup result)."""
        self._budget = MAX_VALUES_PER_DECODE
        self._bytes_budget = MAX_BYTES_PER_DECODE
        return self.decode(offset)[0]

    def _charge_bytes(self, size: int) -> None:
        """Charge string/bytes data before it is copied or decoded."""
        self._bytes_budget -= size
        if self._bytes_budget < 0:
            raise MmdbError("record expands to too much data")

    def _uint(self, offset: int, length: int) -> int:
        self._need(offset, length)
        return int.from_bytes(self.buf[offset : offset + length], "big")

    def decode(self, offset: int, depth: int = 0) -> tuple[Any, int]:
        if depth > MAX_DEPTH:
            raise MmdbError("data nested too deeply")
        self._budget -= 1
        if self._budget < 0:
            raise MmdbError("record expands to too many values")
        self._need(offset, 1)
        ctrl = self.buf[offset]
        pos = offset + 1
        kind = ctrl >> 5

        if kind == 1:
            size_bits = (ctrl >> 3) & 0x3
            low = ctrl & 0x7
            if size_bits == 0:
                target = low * 256 + self._uint(pos, 1)
                pos += 1
            elif size_bits == 1:
                target = low * 65536 + self._uint(pos, 2) + 2048
                pos += 2
            elif size_bits == 2:
                target = low * 16777216 + self._uint(pos, 3) + 526336
                pos += 3
            else:
                target = self._uint(pos, 4)
                pos += 4
            absolute = self.pointer_base + target
            self._need(absolute, 1)
            if (self.buf[absolute] >> 5) == 1:
                raise MmdbError("pointer to pointer")
            value, _ = self.decode(absolute, depth + 1)
            return value, pos

        if kind == 0:
            self._need(pos, 1)
            kind = 7 + self.buf[pos]
            pos += 1
            if kind < 8 or kind > 15:
                raise MmdbError("invalid extended type")

        size = ctrl & 0x1F
        if size == 29:
            size = 29 + self._uint(pos, 1)
            pos += 1
        elif size == 30:
            size = 285 + self._uint(pos, 2)
            pos += 2
        elif size == 31:
            size = 65821 + self._uint(pos, 3)
            pos += 3

        if kind == 2:
            if size > MAX_STRING_BYTES:
                raise MmdbError("string too long")
            self._need(pos, size)
            self._charge_bytes(size)
            try:
                text = self.buf[pos : pos + size].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise MmdbError("invalid UTF-8 string") from exc
            return text, pos + size
        if kind == 3:
            if size != 8:
                raise MmdbError("invalid double size")
            self._need(pos, 8)
            return struct.unpack(">d", self.buf[pos : pos + 8])[0], pos + 8
        if kind == 4:
            if size > MAX_STRING_BYTES:
                raise MmdbError("bytes too long")
            self._need(pos, size)
            self._charge_bytes(size)
            return bytes(self.buf[pos : pos + size]), pos + size
        if kind in (5, 6, 8):
            if size > (2 if kind == 5 else 4):
                raise MmdbError("invalid integer size")
            value = self._uint(pos, size)
            if kind == 8 and size == 4 and value >= 0x80000000:
                value -= 0x100000000
            return value, pos + size
        if kind in (9, 10):
            if size > (8 if kind == 9 else 16):
                raise MmdbError("invalid integer size")
            return self._uint(pos, size), pos + size
        if kind == 7:
            if size > MAX_CONTAINER_ENTRIES:
                raise MmdbError("map too large")
            out: dict[str, Any] = {}
            for _ in range(size):
                key, pos = self.decode(pos, depth + 1)
                if not isinstance(key, str):
                    raise MmdbError("map key is not a string")
                value, pos = self.decode(pos, depth + 1)
                out[key] = value
            return out, pos
        if kind == 11:
            if size > MAX_CONTAINER_ENTRIES:
                raise MmdbError("array too large")
            items: list[Any] = []
            for _ in range(size):
                value, pos = self.decode(pos, depth + 1)
                items.append(value)
            return items, pos
        if kind == 14:
            if size > 1:
                raise MmdbError("invalid boolean")
            return size == 1, pos
        if kind == 15:
            if size != 4:
                raise MmdbError("invalid float size")
            self._need(pos, 4)
            return struct.unpack(">f", self.buf[pos : pos + 4])[0], pos + 4
        raise MmdbError(f"unsupported data type {kind}")


def _meta_int(meta: dict[str, Any], name: str) -> int:
    value = meta.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise MmdbError(f"metadata {name} missing or invalid")
    return value


class MmdbReader:
    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        start = max(0, len(buf) - METADATA_SEARCH_WINDOW)
        marker = buf.rfind(METADATA_MARKER, start)
        if marker < 0:
            raise MmdbError("metadata marker not found")
        meta_start = marker + len(METADATA_MARKER)
        meta = _Decoder(buf, meta_start, len(buf)).decode_at(meta_start)
        if not isinstance(meta, dict):
            raise MmdbError("metadata is not a map")
        database_type = meta.get("database_type")
        if not isinstance(database_type, str) or not 0 < len(database_type) <= 128:
            raise MmdbError("metadata database_type missing")
        self.database_type = database_type
        self.ip_version = _meta_int(meta, "ip_version")
        self.record_size = _meta_int(meta, "record_size")
        self.node_count = _meta_int(meta, "node_count")
        self.build_epoch = _meta_int(meta, "build_epoch")
        if self.ip_version not in (4, 6):
            raise MmdbError("unsupported ip_version")
        if self.record_size not in (24, 28, 32):
            raise MmdbError("unsupported record_size")
        if _meta_int(meta, "binary_format_major_version") != 2:
            raise MmdbError("unsupported binary format version")
        self.node_bytes = self.record_size * 2 // 8
        self.search_tree_size = self.node_count * self.node_bytes
        data_start = self.search_tree_size + DATA_SECTION_SEPARATOR
        if self.node_count < 1 or data_start > marker:
            raise MmdbError("search tree does not fit in the file")
        if buf[self.search_tree_size : data_start] != bytes(DATA_SECTION_SEPARATOR):
            raise MmdbError("data section separator is not zero")
        self._data = _Decoder(buf, data_start, marker)
        self._ipv4_start: int | None = None

    def _record(self, node: int, bit: int) -> int:
        base = node * self.node_bytes
        if node < 0 or base + self.node_bytes > self.search_tree_size:
            raise MmdbError("node out of range")
        b = self.buf
        if self.record_size == 24:
            o = base + bit * 3
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if self.record_size == 28:
            if bit == 0:
                return ((b[base + 3] & 0xF0) << 20) | (b[base] << 16) | (b[base + 1] << 8) | b[base + 2]
            return ((b[base + 3] & 0x0F) << 24) | (b[base + 4] << 16) | (b[base + 5] << 8) | b[base + 6]
        o = base + bit * 4
        return int.from_bytes(b[o : o + 4], "big")

    def lookup(self, packed: bytes) -> Any:
        if len(packed) not in (4, 16):
            raise MmdbError("invalid address length")
        if len(packed) == 16 and self.ip_version == 4:
            return None
        node = 0
        if len(packed) == 4 and self.ip_version == 6:
            if self._ipv4_start is None:
                n = 0
                for _ in range(96):
                    if n >= self.node_count:
                        break
                    n = self._record(n, 0)
                self._ipv4_start = n
            node = self._ipv4_start
        bits = len(packed) * 8
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (packed[i >> 3] >> (7 - (i & 7))) & 1)
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MmdbError("search ran past the address")
        # Reserved values (node_count+1 .. node_count+15) point into the
        # separator and are rejected by the section bounds.
        return self._data.decode_at(self.search_tree_size + (node - self.node_count))


def validate_database(kind: str, reader: MmdbReader, now: float | None = None) -> None:
    """Same checks as supabase/functions/_shared/geoip/refresh.ts."""
    if not EXPECTED_TYPE[kind].match(reader.database_type):
        raise MmdbError(f"{kind} database has an unexpected type")
    if reader.ip_version != 6:
        raise MmdbError(f"{kind} database is not an IPv6 tree")
    age_days = ((now if now is not None else time.time()) - reader.build_epoch) / 86400
    if age_days > 120 or age_days < -2:
        raise MmdbError(f"{kind} database build time is implausible")
    for ip, asn in (("8.8.8.8", 15169), ("1.1.1.1", 13335)):
        record = reader.lookup(ipaddress.ip_address(ip).packed)
        if not isinstance(record, dict):
            raise MmdbError(f"{kind} database failed a known lookup")
        if kind == "asn":
            if record.get("autonomous_system_number") != asn or not isinstance(
                record.get("autonomous_system_organization"), str
            ):
                raise MmdbError("asn database failed a known lookup")
        else:
            country = record.get("country")
            if not isinstance(country, dict) or not COUNTRY_RE.fullmatch(str(country.get("iso_code", ""))):
                raise MmdbError("country database failed a known lookup")
    if reader.lookup(ipaddress.ip_address("10.0.0.1").packed) is not None:
        raise MmdbError(f"{kind} database maps a private address")


def _clean_org(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = "".join(ch if ch.isprintable() else " " for ch in value)
    text = " ".join(text.split())[:MAX_AS_ORG_CHARS].strip()
    return text or None


def read_bounded(resp: Any, limit: int, deadline: float, chunk: int = 4096) -> bytes:
    """Read up to `limit` bytes, giving up once the monotonic `deadline` passes.

    A single read still waits at most the socket timeout, so a response that
    trickles data cannot hold the caller much past the deadline.
    """
    parts: list[bytes] = []
    total = 0
    # read1 returns what one socket read delivers; read(n) would block until
    # n bytes arrive, so the deadline would only be checked every n bytes.
    reader = getattr(resp, "read1", None) or resp.read
    while total < limit:
        if time.monotonic() > deadline:
            raise TimeoutError("read deadline passed")
        part = reader(min(chunk, limit - total))
        if not part:
            break
        parts.append(part)
        total += len(part)
    return b"".join(parts)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


class GeoipStore:
    """The loaded databases, their release, and pending updates offered by ingest."""

    def __init__(self, directory: Path, ingest_url: str) -> None:
        self.directory = directory
        ingest = urllib.parse.urlparse(ingest_url)
        self._ingest_origin = self._origin(ingest)
        self.version: str | None = None
        self._country: MmdbReader | None = None
        self._asn: MmdbReader | None = None
        self._offer: dict[str, Any] | None = None
        self._offer_at = 0.0
        self._retry_after = 0.0
        self.updates = 0
        self.update_failures = 0
        self.offers_rejected = 0
        self.last_error: str | None = None
        self._opener = urllib.request.build_opener(_NoRedirect)
        self._load()

    # -- loading -----------------------------------------------------------

    def _load(self) -> None:
        manifest_path = self.directory / "manifest.json"
        try:
            if not manifest_path.exists():
                return
            with open(manifest_path, "rb") as fh:
                raw_manifest = fh.read(MANIFEST_MAX_BYTES + 1)
            if len(raw_manifest) > MANIFEST_MAX_BYTES:
                raise MmdbError("manifest too large")
            manifest = json.loads(raw_manifest.decode("utf-8"))
            if not isinstance(manifest, dict):
                raise MmdbError("manifest is not an object")
            version = manifest.get("version")
            if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
                raise MmdbError("manifest version invalid")
            readers: dict[str, MmdbReader] = {}
            for kind in ("country", "asn"):
                expected = manifest.get(f"{kind}_mmdb_sha256")
                path = self.directory / self._file_name(kind, version)
                if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
                    raise MmdbError("manifest hash invalid")
                if path.stat().st_size > MAX_MMDB_BYTES:
                    raise MmdbError("database file too large")
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != expected:
                    raise MmdbError(f"{kind} database does not match the manifest")
                reader = MmdbReader(data)
                if not EXPECTED_TYPE[kind].match(reader.database_type):
                    raise MmdbError(f"{kind} database has an unexpected type")
                readers[kind] = reader
        except (OSError, ValueError, RecursionError) as exc:
            # A partial update or damaged file: run without enrichment and
            # report no version, so ingest offers the release again.
            self.last_error = f"load: {type(exc).__name__}"
            sys.stderr.write(f"geoip databases not loaded ({self.last_error})\n")
            return
        self._swap(version, readers["country"], readers["asn"])

    @staticmethod
    def _file_name(kind: str, version: str) -> str:
        """Each release has its own files; the manifest selects the active pair."""
        return f"{kind}-{version}.mmdb"

    def _swap(self, version: str, country: MmdbReader, asn: MmdbReader) -> None:
        self._country = country
        self._asn = asn
        self.version = version
        self._cached_lookup.cache_clear()

    # -- lookups -----------------------------------------------------------

    def enrich(self, event: dict[str, Any]) -> bool:
        """Add country/ASN/organization and provenance in place. True when added."""
        ip = event.get("src_ip")
        if not isinstance(ip, str) or self.version is None:
            return False
        labels = self._cached_lookup(ip.strip()[:64])
        if not labels:
            return False
        event.update(labels)
        event["enrichment"] = {"source": SOURCE, "db_version": self.version}
        return True

    @lru_cache(maxsize=4096)
    def _cached_lookup(self, ip: str) -> dict[str, Any] | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if not addr.is_global:
            return None
        labels: dict[str, Any] = {}
        try:
            country = self._country.lookup(addr.packed) if self._country else None
            asn = self._asn.lookup(addr.packed) if self._asn else None
        except MmdbError:
            return None
        country_block = country.get("country") if isinstance(country, dict) else None
        if isinstance(country_block, dict):
            code = country_block.get("iso_code")
            if isinstance(code, str) and COUNTRY_RE.fullmatch(code):
                labels["src_country"] = code
        if isinstance(asn, dict):
            number = asn.get("autonomous_system_number")
            if isinstance(number, int) and not isinstance(number, bool) and 1 <= number <= MAX_ASN:
                labels["src_asn"] = f"AS{number}"
                org = _clean_org(asn.get("autonomous_system_organization"))
                if org:
                    labels["src_as_org"] = org
        return labels or None

    # -- updates offered by ingest ----------------------------------------

    def _url_allowed(self, url: Any) -> bool:
        if not isinstance(url, str) or len(url) > 4096:
            return False
        parsed = urllib.parse.urlparse(url)
        origin = self._origin(parsed)
        if origin is None:
            return False
        return (
            origin == self._ingest_origin
            and origin[0] in ("https", "http")
            and not parsed.username
            and not parsed.password
            and bool(SIGNED_PATH_RE.fullmatch(parsed.path))
        )

    @staticmethod
    def _origin(parsed: urllib.parse.ParseResult) -> tuple[str, str, int] | None:
        """(scheme, host, effective port): an omitted port means the default."""
        scheme = parsed.scheme.lower()
        try:
            port = parsed.port
        except ValueError:
            return None
        if port is None:
            port = {"https": 443, "http": 80}.get(scheme)
        if port is None:
            return None
        return (scheme, (parsed.hostname or "").lower(), port)

    def note_offer(self, offer: Any, started_at: float | None = None) -> bool:
        """Remember a valid, newer release offered in an ingest response."""
        try:
            if not isinstance(offer, dict) or offer.get("source") != SOURCE:
                raise ValueError("unexpected source")
            version = offer.get("version")
            if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
                raise ValueError("bad version")
            files = offer.get("files")
            if not isinstance(files, dict) or set(files) != {"country", "asn"}:
                raise ValueError("bad files")
            for kind in ("country", "asn"):
                f = files[kind]
                if not isinstance(f, dict):
                    raise ValueError("bad file")
                if not self._url_allowed(f.get("url")):
                    raise ValueError("url not on the ingest host")
                if f"/{version}/{kind}.mmdb.gz" not in urllib.parse.urlparse(f["url"]).path:
                    raise ValueError("url does not match the release")
                for key in ("gz_sha256", "mmdb_sha256"):
                    if not isinstance(f.get(key), str) or not SHA256_RE.fullmatch(f[key]):
                        raise ValueError("bad hash")
                size = f.get("gz_bytes")
                if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= MAX_GZ_BYTES:
                    raise ValueError("bad size")
        except ValueError as exc:
            self.offers_rejected += 1
            self.last_error = f"offer: {exc}"
            return False
        if self.version is not None and version <= self.version:
            return False
        self._offer = offer
        # Age counts from before the ingest request was sent: ingest signed the
        # URLs after that, so this never underestimates how old they are.
        self._offer_at = started_at if started_at is not None else time.monotonic()
        return True

    def _download(self, url: str, size: int, deadline: float) -> bytes:
        req = urllib.request.Request(url, method="GET")
        with self._opener.open(req, timeout=DOWNLOAD_TIMEOUT_SECONDS) as resp:
            if resp.status != 200:
                raise OSError(f"HTTP {resp.status}")
            data = read_bounded(resp, size + 1, deadline, DOWNLOAD_CHUNK_BYTES)
        if len(data) != size:
            raise ValueError("size does not match the offer")
        return data

    @staticmethod
    def _gunzip(data: bytes) -> bytes:
        out = io.BytesIO()
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                while True:
                    chunk = gz.read(1024 * 1024)
                    if not chunk:
                        break
                    if out.tell() + len(chunk) > MAX_MMDB_BYTES:
                        raise ValueError("decompressed database exceeds the size cap")
                    out.write(chunk)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("database is not valid gzip") from exc
        return out.getvalue()

    def update_if_offered(self, now: float | None = None) -> bool:
        """Download, verify, and install a pending offer. True when installed."""
        offer = self._offer
        mono = time.monotonic()
        if offer is None or mono < self._retry_after:
            return False
        self._offer = None
        if mono - self._offer_at > OFFER_MAX_AGE_SECONDS:
            return False  # URLs about to expire; the next batch brings fresh ones
        deadline = mono + UPDATE_DEADLINE_SECONDS
        try:
            staged: dict[str, tuple[bytes, MmdbReader]] = {}
            for kind in ("country", "asn"):
                f = offer["files"][kind]
                # Check before every download: the first file's download and
                # checks take time, and each start must stay inside the margin.
                if time.monotonic() - self._offer_at > OFFER_MAX_AGE_SECONDS:
                    return False  # the next batch brings fresh URLs
                gz_bytes = self._download(f["url"], f["gz_bytes"], deadline)
                if hashlib.sha256(gz_bytes).hexdigest() != f["gz_sha256"]:
                    raise ValueError(f"{kind} download hash mismatch")
                mmdb = self._gunzip(gz_bytes)
                if hashlib.sha256(mmdb).hexdigest() != f["mmdb_sha256"]:
                    raise ValueError(f"{kind} database hash mismatch")
                reader = MmdbReader(mmdb)
                validate_database(kind, reader, now)
                staged[kind] = (mmdb, reader)
            self._install(offer, staged)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            # Never log the URL (it carries a token).
            self.update_failures += 1
            self.last_error = f"update: {type(exc).__name__}: {str(exc)[:80] if isinstance(exc, ValueError) else ''}"
            # Back off from the failure, not from the start of the attempt.
            self._retry_after = time.monotonic() + UPDATE_FAILURE_BACKOFF_SECONDS
            sys.stderr.write(f"geoip update failed; keeping {self.version or 'no database'}\n")
            return False
        self.updates += 1
        self.last_error = None
        sys.stderr.write(f"geoip databases updated to {self.version}\n")
        return True

    def _install(self, offer: dict[str, Any], staged: dict[str, tuple[bytes, MmdbReader]]) -> None:
        """Write the new pair under its own names, then switch the manifest.

        The files of the current release are not touched until the manifest
        (replaced atomically) points at the new pair, so a failure at any step
        leaves the previous release loadable.
        """
        self.directory.mkdir(mode=0o750, parents=True, exist_ok=True)
        version = offer["version"]
        manifest = {
            "version": version,
            "source": SOURCE,
            "country_mmdb_sha256": offer["files"]["country"]["mmdb_sha256"],
            "asn_mmdb_sha256": offer["files"]["asn"]["mmdb_sha256"],
        }

        def write_atomically(name: str, data: bytes) -> None:
            tmp = self.directory / f".{name}.tmp"
            with open(tmp, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.directory / name)

        for kind, (data, _reader) in staged.items():
            write_atomically(self._file_name(kind, version), data)
        # The new pair must be durable before the manifest names it; otherwise
        # stop here, and the old manifest keeps naming the old pair.
        if not self._sync_directory():
            raise OSError("directory sync failed before the manifest switch")
        write_atomically("manifest.json", json.dumps(manifest, sort_keys=True).encode("utf-8"))
        synced = self._sync_directory()
        self._swap(version, staged["country"][1], staged["asn"][1])
        if not synced:
            # The manifest rename may not be durable yet: after a crash it
            # could still name the previous pair, so keep that pair on disk.
            # The next successful install removes it.
            return
        # The previous pair is no longer referenced: remove it.
        keep = {self._file_name("country", version), self._file_name("asn", version)}
        for old in self.directory.glob("*.mmdb"):
            if old.name not in keep:
                try:
                    old.unlink()
                except OSError:
                    pass

    def _sync_directory(self) -> bool:
        try:
            dir_fd = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            return False
        return True

    def status(self) -> dict[str, Any]:
        return {"version": self.version}

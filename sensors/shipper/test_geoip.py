import gzip
import hashlib
import http.server
import ipaddress
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

import geoip
from geoip import GeoipStore, MmdbError, MmdbReader, validate_database
from shipper import EventShipper, ShipperConfig, build_signature_payload, compute_hmac_sha256_hex

TEST_SECRET = "test-shipper-hmac-secret-at-least-32-chars"
BUILD = int(time.time()) - 5 * 86400


# ---------------------------------------------------------------------------
# Minimal MMDB writer (record size 24, IPv6 tree, IPv4 under ::/96)
# ---------------------------------------------------------------------------


def _ctrl(kind: int, size: int) -> bytes:
    assert size <= 284
    size_bits, extra = (size, b"") if size < 29 else (29, bytes([size - 29]))
    head = bytes([(kind << 5) | size_bits]) if kind <= 7 else bytes([size_bits, kind - 7])
    return head + extra


def _encode(value) -> bytes:
    if isinstance(value, bool):
        return _ctrl(14, 1 if value else 0)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _ctrl(2, len(raw)) + raw
    if isinstance(value, int):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
        return _ctrl(9 if value > 0xFFFFFFFF else 6, len(raw)) + raw
    if isinstance(value, dict):
        return _ctrl(7, len(value)) + b"".join(_encode(k) + _encode(v) for k, v in value.items())
    raise TypeError(value)


def build_mmdb(networks: list[tuple[str, int, dict]], **meta) -> bytes:
    data = bytearray()
    root: dict = {"c": [None, None]}
    for cidr_ip, prefix, record in networks:
        offset = len(data)
        data += _encode(record)
        bits = [0] * 96
        for byte in ipaddress.ip_address(cidr_ip).packed:
            bits += [(byte >> b) & 1 for b in range(7, -1, -1)]
        node = root
        depth = 96 + prefix
        for i in range(depth - 1):
            nxt = node["c"][bits[i]]
            if nxt is None:
                nxt = {"c": [None, None]}
                node["c"][bits[i]] = nxt
            node = nxt
        node["c"][bits[depth - 1]] = ("data", offset)
    order, queue = [], [root]
    while queue:
        n = queue.pop(0)
        order.append(n)
        queue += [c for c in n["c"] if isinstance(c, dict)]
    index = {id(n): i for i, n in enumerate(order)}
    count = len(order)
    tree = bytearray()
    for n in order:
        for c in n["c"]:
            if c is None:
                rec = count
            elif isinstance(c, tuple):
                rec = count + 16 + c[1]
            else:
                rec = index[id(c)]
            tree += rec.to_bytes(3, "big")
    metadata = {
        "binary_format_major_version": 2,
        "binary_format_minor_version": 0,
        "ip_version": 6,
        "record_size": 24,
        "node_count": count,
        "build_epoch": BUILD,
    }
    metadata.update(meta)
    return bytes(tree) + bytes(16) + bytes(data) + b"\xab\xcd\xefMaxMind.com" + _encode(metadata)


def country_db(extra=(), **meta) -> bytes:
    nets = [
        ("8.8.8.0", 24, {"country": {"iso_code": "US", "is_in_european_union": False}}),
        ("1.1.1.0", 24, {"country": {"iso_code": "AU"}}),
        ("203.0.113.0", 24, {"country": {"iso_code": "JP"}}),
        *extra,
    ]
    meta.setdefault("database_type", "DBIP-Country-Lite")
    return build_mmdb(nets, **meta)


def asn_db(asn_for_8=15169, org_for_203="Example\x07 Hosting\n  K.K.", **meta) -> bytes:
    nets = [
        ("8.8.8.0", 24, {"autonomous_system_number": asn_for_8, "autonomous_system_organization": "Google LLC"}),
        ("1.1.1.0", 24, {"autonomous_system_number": 13335, "autonomous_system_organization": "Cloudflare, Inc."}),
        ("203.0.113.0", 24, {"autonomous_system_number": 64500, "autonomous_system_organization": org_for_203}),
    ]
    meta.setdefault("database_type", "DBIP-ASN-Lite (compat=GeoLite2-ASN)")
    return build_mmdb(nets, **meta)


def install_files(directory: Path, version: str, country: bytes, asn: bytes) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"country-{version}.mmdb").write_bytes(country)
    (directory / f"asn-{version}.mmdb").write_bytes(asn)
    (directory / "manifest.json").write_text(
        json.dumps(
            {
                "version": version,
                "country_mmdb_sha256": hashlib.sha256(country).hexdigest(),
                "asn_mmdb_sha256": hashlib.sha256(asn).hexdigest(),
            }
        )
    )


def packed(ip: str) -> bytes:
    return ipaddress.ip_address(ip).packed


class ReaderTests(unittest.TestCase):
    def test_reads_metadata_and_records(self) -> None:
        r = MmdbReader(country_db())
        self.assertEqual(r.database_type, "DBIP-Country-Lite")
        self.assertEqual(r.lookup(packed("8.8.8.8"))["country"]["iso_code"], "US")
        self.assertEqual(r.lookup(packed("1.1.1.200"))["country"]["iso_code"], "AU")
        self.assertIsNone(r.lookup(packed("9.9.9.9")))
        self.assertIsNone(r.lookup(bytes(16)))

    def test_rejects_malformed_files(self) -> None:
        with self.assertRaises(MmdbError):
            MmdbReader(bytes(1024))
        with self.assertRaisesRegex(MmdbError, "does not fit"):
            MmdbReader(country_db(node_count=10_000_000))
        with self.assertRaisesRegex(MmdbError, "record_size"):
            MmdbReader(country_db(record_size=20))
        db = bytearray(country_db())
        r = MmdbReader(bytes(db))
        data_start = r.node_count * 6 + 16
        db[data_start] = (1 << 5) | (3 << 3)  # pointer far outside the file
        db[data_start + 1 : data_start + 5] = b"\xff\xff\xff\xff"
        with self.assertRaises(MmdbError):
            MmdbReader(bytes(db)).lookup(packed("8.8.8.8"))

    def test_rejects_reserved_records_that_point_into_the_separator(self) -> None:
        db = bytearray(country_db())
        reserved = MmdbReader(bytes(db)).node_count + 1
        db[0:3] = reserved.to_bytes(3, "big")  # root's IPv4-side record
        with self.assertRaisesRegex(MmdbError, "out of range"):
            MmdbReader(bytes(db)).lookup(packed("8.8.8.8"))

    def test_bounds_values_expanded_through_shared_pointers(self) -> None:
        # Five nested 16-entry maps, each entry a pointer to the level below.
        data = bytearray()
        below = None
        for _level in range(5):
            start = len(data)
            data.append((7 << 5) | 16)
            for i in range(16):
                data += bytes([(2 << 5) | 1, 97 + i])
                if below is None:
                    data += bytes([(6 << 5) | 1, 1])
                else:
                    data += bytes([(1 << 5) | ((below >> 8) & 0x7), below & 0xFF])
            below = start
        record = (1 + 16 + below).to_bytes(3, "big")
        meta = _encode(
            {
                "binary_format_major_version": 2,
                "ip_version": 6,
                "record_size": 24,
                "node_count": 1,
                "build_epoch": BUILD,
                "database_type": "DBIP-Country-Lite",
            }
        )
        blob = record + record + bytes(16) + bytes(data) + b"\xab\xcd\xefMaxMind.com" + meta
        with self.assertRaisesRegex(MmdbError, "too many values"):
            MmdbReader(blob).lookup(packed("8.8.8.8"))

    def test_bounds_data_copied_through_shared_pointers(self) -> None:
        big = 60_000
        string = bytes([(2 << 5) | 30]) + (big - 285).to_bytes(2, "big") + b"a" * big
        head = bytes([(7 << 5) | 1, (2 << 5) | 1, 0x78, 29, 11 - 7, 100 - 29])  # {"x": [100 items]}
        target = len(head) + 200
        pointers = bytes([(1 << 5) | ((target >> 8) & 0x7), target & 0xFF]) * 100
        blob = b"\xab\xcd\xefMaxMind.com" + head + pointers + string
        with self.assertRaisesRegex(MmdbError, "too much data"):
            MmdbReader(blob)

    def test_requires_a_zero_separator(self) -> None:
        db = bytearray(country_db())
        db[MmdbReader(bytes(db)).node_count * 6 + 7] = 1
        with self.assertRaisesRegex(MmdbError, "separator"):
            MmdbReader(bytes(db))

    def test_validation(self) -> None:
        validate_database("country", MmdbReader(country_db()))
        validate_database("asn", MmdbReader(asn_db()))
        with self.assertRaisesRegex(MmdbError, "unexpected type"):
            validate_database("asn", MmdbReader(country_db()))
        with self.assertRaisesRegex(MmdbError, "implausible"):
            validate_database("country", MmdbReader(country_db(build_epoch=BUILD - 200 * 86400)))
        with self.assertRaisesRegex(MmdbError, "known lookup"):
            validate_database("asn", MmdbReader(asn_db(asn_for_8=64512)))
        corrupt = bytearray(country_db(extra=[("10.0.0.0", 8, {"country": {"iso_code": "ZZ"}})]))
        start = MmdbReader(bytes(corrupt)).node_count * 6 + 16
        corrupt[corrupt.index(b"ZZ", start)] = 0xFF  # invalid UTF-8 in the 10/8 record
        with self.assertRaises(MmdbError):
            validate_database("country", MmdbReader(bytes(corrupt)))
        with self.assertRaisesRegex(MmdbError, "private"):
            validate_database(
                "country", MmdbReader(country_db(extra=[("10.0.0.0", 8, {"country": {"iso_code": "ZZ"}})]))
            )


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "geoip"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_enriches_public_addresses_only(self) -> None:
        install_files(self.dir, "2026-11", country_db(), asn_db())
        store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
        self.assertEqual(store.version, "2026-11")
        ev = {"src_ip": "203.0.113.9"}
        # 203.0.113.0/24 is documentation space (not global): never labeled.
        self.assertFalse(store.enrich(ev))
        self.assertEqual(ev, {"src_ip": "203.0.113.9"})
        ev = {"src_ip": "8.8.8.8"}
        self.assertTrue(store.enrich(ev))
        self.assertEqual(ev["src_country"], "US")
        self.assertEqual(ev["src_asn"], "AS15169")
        self.assertEqual(ev["src_as_org"], "Google LLC")
        self.assertEqual(ev["enrichment"], {"source": "dbip-lite", "db_version": "2026-11"})
        mapped = {"src_ip": "::ffff:1.1.1.1"}
        self.assertTrue(store.enrich(mapped))
        self.assertEqual(mapped["src_asn"], "AS13335")
        for bad in ("10.0.0.1", "127.0.0.1", "not-an-ip", "1.1.1.1; rm -rf /", "", None):
            ev = {"src_ip": bad}
            self.assertFalse(store.enrich(ev), bad)
            self.assertNotIn("enrichment", ev)
        self.assertFalse(store.enrich({}))

    def test_rejects_labels_and_versions_with_a_trailing_newline(self) -> None:
        nets = [
            ("8.8.8.0", 24, {"country": {"iso_code": "US"}}),
            ("1.1.1.0", 24, {"country": {"iso_code": "AU"}}),
            ("9.9.9.0", 24, {"country": {"iso_code": "US\n"}}),
        ]
        install_files(self.dir, "2026-11", build_mmdb(nets, database_type="DBIP-Country-Lite"), asn_db())
        store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
        ev = {"src_ip": "9.9.9.9"}
        store.enrich(ev)
        self.assertNotIn("src_country", ev)
        offer = self._offer("https://abc.supabase.co", "2026-12")
        offer["version"] = "2026-12\n"
        self.assertFalse(store.note_offer(offer))
        offer = self._offer("https://abc.supabase.co", "2026-12")
        offer["files"]["asn"]["gz_sha256"] = "a" * 64 + "\n"
        self.assertFalse(store.note_offer(offer))

    def test_sanitizes_the_organization(self) -> None:
        # Use a global address for the organization test.
        db = build_mmdb(
            [
                ("8.8.8.0", 24, {"autonomous_system_number": 15169, "autonomous_system_organization": "Google LLC"}),
                ("1.1.1.0", 24, {"autonomous_system_number": 13335, "autonomous_system_organization": "Cloudflare, Inc."}),
                ("9.9.9.0", 24, {"autonomous_system_number": 19281, "autonomous_system_organization": "Quad\x07 9\n  " + "x" * 200}),
            ],
            database_type="DBIP-ASN-Lite",
        )
        install_files(self.dir, "2026-11", country_db(), db)
        store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
        ev = {"src_ip": "9.9.9.9"}
        self.assertTrue(store.enrich(ev))
        self.assertNotIn("src_country", ev)
        self.assertTrue(ev["src_as_org"].startswith("Quad 9 xxx"))
        self.assertEqual(len(ev["src_as_org"]), 128)

    def test_a_damaged_or_partial_install_loads_nothing(self) -> None:
        install_files(self.dir, "2026-11", country_db(), asn_db())
        (self.dir / "asn-2026-11.mmdb").write_bytes(asn_db(asn_for_8=1))  # hash no longer matches
        store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
        self.assertIsNone(store.version)
        self.assertFalse(store.enrich({"src_ip": "8.8.8.8"}))
        self.assertEqual(store.status(), {"version": None})
        (self.dir / "manifest.json").unlink()
        self.assertIsNone(GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest").version)
        for bad in ("null", "[]", '"2026-11"', "{", "1", "[" * 100_000, "[" * 3000,'{"version": "' + "x" * 5000 + '"}'):
            (self.dir / "manifest.json").write_text(bad)
            store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
            self.assertIsNone(store.version, bad[:20])

    def _offer(self, base: str, version: str = "2026-11", **file_overrides) -> dict:
        files = {}
        for kind in ("country", "asn"):
            files[kind] = {
                "url": f"{base}/storage/v1/object/sign/geoip/dbip-lite/{version}/{kind}.mmdb.gz?token=t",
                "gz_sha256": "a" * 64,
                "mmdb_sha256": "b" * 64,
                "gz_bytes": 10,
                **file_overrides,
            }
        return {"version": version, "source": "dbip-lite", "files": files}

    def test_accepts_offers_only_for_the_ingest_host_and_signed_paths(self) -> None:
        store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
        self.assertTrue(store.note_offer(self._offer("https://abc.supabase.co")))
        for bad in (
            self._offer("https://evil.example"),
            self._offer("http://abc.supabase.co"),
            self._offer("https://abc.supabase.co:8443"),
            self._offer("https://user:pw@abc.supabase.co"),
            self._offer("https://abc.supabase.co", gz_sha256="nothex"),
            self._offer("https://abc.supabase.co", gz_bytes=0),
            self._offer("https://abc.supabase.co", gz_bytes=True),
            {**self._offer("https://abc.supabase.co"), "source": "maxmind"},
            {**self._offer("https://abc.supabase.co"), "version": "2026-12"},  # URL path says 2026-11
            "nope",
        ):
            self.assertFalse(store.note_offer(bad), bad)
        offer = self._offer("https://abc.supabase.co")
        offer["files"]["asn"]["url"] = "https://abc.supabase.co/storage/v1/object/public/geoip/x"
        self.assertFalse(store.note_offer(offer))
        self.assertGreaterEqual(store.offers_rejected, 11)

    def test_treats_an_omitted_default_port_as_the_same_origin(self) -> None:
        store = GeoipStore(self.dir, "https://abc.supabase.co:443/functions/v1/ingest")
        self.assertTrue(store.note_offer(self._offer("https://abc.supabase.co")))
        store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
        self.assertTrue(store.note_offer(self._offer("https://abc.supabase.co:443")))
        self.assertFalse(store.note_offer(self._offer("https://abc.supabase.co:8443")))
        self.assertFalse(store.note_offer(self._offer("https://abc.supabase.co:99999")))

    def test_ignores_offers_that_are_not_newer(self) -> None:
        install_files(self.dir, "2026-11", country_db(), asn_db())
        store = GeoipStore(self.dir, "https://abc.supabase.co/functions/v1/ingest")
        self.assertFalse(store.note_offer(self._offer("https://abc.supabase.co", "2026-11")))
        self.assertFalse(store.note_offer(self._offer("https://abc.supabase.co", "2026-10")))


class FileServer:
    """Serves offered files on the ingest host (loopback), like Storage."""

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.redirects: set[str] = set()
        self.redirect_target_of = ""
        self.trickle = False
        self.requests: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                return

            def do_GET(self) -> None:
                outer.requests.append(self.path)
                path = self.path.split("?")[0]
                if path in outer.redirects:
                    # Redirect to a working endpoint on this server, so a
                    # followed redirect would succeed and be visible.
                    self.send_response(302)
                    self.send_header("Location", f"{outer.base}/redirect-target")
                    self.end_headers()
                    return
                if path == "/redirect-target":
                    body = outer.files.get(outer.redirect_target_of, b"")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = outer.files.get(path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if outer.trickle:
                    try:
                        for i in range(0, len(body), 16):
                            self.wfile.write(body[i : i + 16])
                            self.wfile.flush()
                            time.sleep(0.05)
                    except OSError:
                        pass
                    return
                self.wfile.write(body)

            def do_POST(self) -> None:
                outer.handle_ingest(self)

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # Ingest behavior.
        self.offer: dict | None = None
        self.reject_geoip_status = False
        self.reject_host_health = False
        self.reject_labels = False
        self.rate_limit_next = 0
        self.truncate_next = 0
        self.deep_next = 0
        self.trickle_response_next = 0
        self.respond_delay = 0.0
        self.posts = 0
        self.received: list[dict] = []

    def handle_ingest(self, h: http.server.BaseHTTPRequestHandler) -> None:
        self.posts += 1
        raw = h.rfile.read(int(h.headers.get("Content-Length", "0"))).decode("utf-8")
        expected = "sha256=" + compute_hmac_sha256_hex(
            TEST_SECRET,
            build_signature_payload(
                h.headers.get("X-Sensor-Id", ""), h.headers.get("X-Timestamp", ""),
                h.headers.get("X-Request-Id", ""), raw,
            ),
        )
        if h.headers.get("X-Signature") != expected:
            h.send_response(401)
            h.end_headers()
            return
        payload = json.loads(raw)
        status = payload.get("sensor_status") or {}
        if self.rate_limit_next > 0:
            self.rate_limit_next -= 1
            h.send_response(429)
            h.send_header("Retry-After", "1")
            h.end_headers()
            return
        if self.reject_host_health and "host_health" in status:
            h.send_response(400)
            h.end_headers()
            return
        if self.reject_geoip_status and "geoip" in status:
            h.send_response(400)
            h.end_headers()
            return
        if self.reject_labels and any(
            k in ev for ev in payload["events"] for k in ("src_country", "src_asn", "src_as_org", "enrichment")
        ):
            h.send_response(400)
            h.end_headers()
            return
        self.received.append(payload)
        body: dict = {"ok": True}
        if self.offer and "geoip" in status and status["geoip"].get("version") != self.offer["version"]:
            body["geoip_update"] = self.offer
        data = json.dumps(body).encode("utf-8")
        if self.respond_delay:
            time.sleep(self.respond_delay)
        if self.trickle_response_next > 0:
            # Accepted, then the body trickles in far slower than it should.
            self.trickle_response_next -= 1
            padded = data + b" " * 4000
            h.send_response(200)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(padded)))
            h.end_headers()
            try:
                for i in range(len(padded)):
                    h.wfile.write(padded[i : i + 1])
                    h.wfile.flush()
                    time.sleep(0.01)
            except OSError:
                pass
            return
        if self.deep_next > 0:
            self.deep_next -= 1
            data = b"[" * 30_000 + b"]" * 30_000  # under 64 KiB, deeper than the parser allows
        if self.truncate_next > 0:
            # Accepted, but the chunked body ends mid-chunk (http.client
            # raises IncompleteRead, which is not an OSError).
            self.truncate_next -= 1
            h.protocol_version = "HTTP/1.1"
            h.send_response(200)
            h.send_header("Content-Type", "application/json")
            h.send_header("Transfer-Encoding", "chunked")
            h.end_headers()
            h.wfile.write(b"40\r\n" + data[:5])
            h.wfile.flush()
            h.close_connection = True
            return
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)

    def publish(self, version: str, country: bytes, asn: bytes) -> dict:
        files = {}
        for kind, mmdb in (("country", country), ("asn", asn)):
            gz = gzip.compress(mmdb)
            path = f"/storage/v1/object/sign/geoip/dbip-lite/{version}/{kind}.mmdb.gz"
            self.files[path] = gz
            files[kind] = {
                "url": f"{self.base}{path}?token=secret-token",
                "gz_sha256": hashlib.sha256(gz).hexdigest(),
                "mmdb_sha256": hashlib.sha256(mmdb).hexdigest(),
                "gz_bytes": len(gz),
            }
        self.offer = {"version": version, "source": "dbip-lite", "files": files}
        return self.offer

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class UpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "geoip"
        self.srv = FileServer()
        self.ingest_url = f"{self.srv.base}/functions/v1/ingest"

    def tearDown(self) -> None:
        self.srv.close()
        self.tmp.cleanup()

    def test_installs_a_verified_release_and_survives_a_restart(self) -> None:
        store = GeoipStore(self.dir, self.ingest_url)
        self.assertTrue(store.note_offer(self.srv.publish("2026-11", country_db(), asn_db())))
        self.assertTrue(store.update_if_offered())
        self.assertEqual(store.version, "2026-11")
        ev = {"src_ip": "8.8.8.8"}
        self.assertTrue(store.enrich(ev))
        reloaded = GeoipStore(self.dir, self.ingest_url)
        self.assertEqual(reloaded.version, "2026-11")
        self.assertFalse(list(self.dir.glob(".*.tmp")))
        # Pending offer is consumed.
        self.assertFalse(store.update_if_offered())

    def test_keeps_the_current_database_when_a_check_fails(self) -> None:
        install_files(self.dir, "2026-10", country_db(), asn_db())
        cases = {
            "hash": lambda o: o["files"]["asn"].update(gz_sha256="0" * 64),
            "mmdb hash": lambda o: o["files"]["country"].update(mmdb_sha256="0" * 64),
            "size": lambda o: o["files"]["asn"].update(gz_bytes=o["files"]["asn"]["gz_bytes"] - 1),
        }
        for name, mutate in cases.items():
            store = GeoipStore(self.dir, self.ingest_url)
            offer = json.loads(json.dumps(self.srv.publish("2026-11", country_db(), asn_db())))
            mutate(offer)
            self.assertTrue(store.note_offer(offer), name)
            self.assertFalse(store.update_if_offered(), name)
            self.assertEqual(store.version, "2026-10", name)
            self.assertEqual(store.update_failures, 1, name)
            self.assertNotIn("token", store.last_error or "", name)
            self.assertEqual(GeoipStore(self.dir, self.ingest_url).version, "2026-10", name)
        # A database that fails validation (wrong ASN for a known address).
        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db(asn_for_8=64512)))
        self.assertFalse(store.update_if_offered())
        self.assertEqual(store.version, "2026-10")

    def test_refuses_redirects_and_backs_off_after_a_failure(self) -> None:
        store = GeoipStore(self.dir, self.ingest_url)
        offer = self.srv.publish("2026-11", country_db(), asn_db())
        path = "/storage/v1/object/sign/geoip/dbip-lite/2026-11/country.mmdb.gz"
        self.srv.redirects.add(path)
        self.srv.redirect_target_of = path  # the target would serve the right bytes
        store.note_offer(offer)
        self.assertFalse(store.update_if_offered())
        self.assertEqual(store.update_failures, 1)
        self.assertNotIn("/redirect-target", self.srv.requests, "the redirect must not be followed")
        self.srv.redirects.clear()
        store.note_offer(offer)
        self.assertFalse(store.update_if_offered(), "a failure backs off for an hour")
        store._retry_after = 0.0
        store.note_offer(offer)
        self.assertTrue(store.update_if_offered())

    def test_corrupt_deflate_data_is_an_update_failure(self) -> None:
        store = GeoipStore(self.dir, self.ingest_url)
        offer = self.srv.publish("2026-11", country_db(), asn_db())
        path = "/storage/v1/object/sign/geoip/dbip-lite/2026-11/country.mmdb.gz"
        good = self.srv.files[path]
        bad = good[:10] + bytes([good[10] ^ 0xFF]) + b"\xff" * 64 + good[75:]  # valid header, broken stream
        self.srv.files[path] = bad
        offer["files"]["country"].update(gz_sha256=hashlib.sha256(bad).hexdigest(), gz_bytes=len(bad))
        store.note_offer(offer)
        self.assertFalse(store.update_if_offered())  # no exception escapes
        self.assertEqual(store.update_failures, 1)
        self.assertGreater(store._retry_after, time.monotonic())

    def test_checks_the_offer_age_before_each_download_and_backs_off_from_the_failure(self) -> None:
        from unittest import mock

        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db()))
        start = store._offer_at
        now = [start + 1]
        real_download = store._download

        def download_then(jump_to):
            def wrapped(url, size, deadline):
                data = real_download(url, size, deadline)
                now[0] = jump_to
                return data

            return wrapped

        # The country download ends past the margin: the ASN URL is not used.
        with mock.patch.object(geoip.time, "monotonic", side_effect=lambda: now[0]), mock.patch.object(
            store, "_download", side_effect=download_then(start + geoip.OFFER_MAX_AGE_SECONDS + 5)
        ):
            self.assertFalse(store.update_if_offered())
        asn_path = "/storage/v1/object/sign/geoip/dbip-lite/2026-11/asn.mmdb.gz"
        self.assertFalse(any(r.startswith(asn_path) for r in self.srv.requests), "expired URL not used")
        self.assertEqual(store.update_failures, 0)

        # A failure later in the attempt backs off from the failure time.
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db(asn_for_8=64512)))
        t0 = store._offer_at
        now[0] = t0 + 1
        with mock.patch.object(geoip.time, "monotonic", side_effect=lambda: now[0]), mock.patch.object(
            store, "_download", side_effect=download_then(t0 + 100)
        ):
            self.assertFalse(store.update_if_offered())
        self.assertEqual(store._retry_after, t0 + 100 + geoip.UPDATE_FAILURE_BACKOFF_SECONDS)

    def test_keeps_the_previous_pair_when_the_directory_sync_fails(self) -> None:
        from unittest import mock

        install_files(self.dir, "2026-10", country_db(), asn_db())
        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db()))
        # The sync before the manifest switch works; the final one fails.
        with mock.patch.object(store, "_sync_directory", side_effect=[True, False]):
            self.assertTrue(store.update_if_offered())
        self.assertEqual(store.version, "2026-11")
        names = sorted(p.name for p in self.dir.glob("*.mmdb"))
        self.assertIn("country-2026-10.mmdb", names, "previous pair kept when the switch may not be durable")

    def test_stops_before_the_manifest_switch_when_the_new_pair_is_not_durable(self) -> None:
        from unittest import mock

        install_files(self.dir, "2026-10", country_db(), asn_db())
        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db()))
        with mock.patch.object(store, "_sync_directory", return_value=False):
            self.assertFalse(store.update_if_offered())
        self.assertEqual(store.version, "2026-10")
        self.assertEqual(json.loads((self.dir / "manifest.json").read_text())["version"], "2026-10")
        self.assertEqual(GeoipStore(self.dir, self.ingest_url).version, "2026-10")

    def test_a_slow_download_gives_up_at_the_update_deadline(self) -> None:
        from unittest import mock

        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db()))
        self.srv.trickle = True
        started = time.monotonic()
        with mock.patch.object(geoip, "UPDATE_DEADLINE_SECONDS", 0.5), mock.patch.object(
            geoip, "DOWNLOAD_CHUNK_BYTES", 16
        ):
            self.assertFalse(store.update_if_offered())
        self.assertLess(time.monotonic() - started, 5)
        self.assertIn("TimeoutError", store.last_error or "")

    def test_skips_an_offer_whose_urls_are_about_to_expire(self) -> None:
        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db()))
        store._offer_at -= geoip.OFFER_MAX_AGE_SECONDS + 1
        self.assertFalse(store.update_if_offered())
        self.assertEqual(self.srv.requests, [])

    def test_a_failed_install_keeps_the_previous_release(self) -> None:
        from unittest import mock

        install_files(self.dir, "2026-10", country_db(), asn_db())
        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db(org_for_203="newer")))
        real_replace = geoip.os.replace

        def failing_replace(src, dst):
            if str(dst).endswith("asn-2026-11.mmdb"):
                raise OSError("disk full")
            return real_replace(src, dst)

        with mock.patch.object(geoip.os, "replace", side_effect=failing_replace):
            self.assertFalse(store.update_if_offered())
        self.assertEqual(store.version, "2026-10")
        # A restart still loads the previous pair.
        self.assertEqual(GeoipStore(self.dir, self.ingest_url).version, "2026-10")

    def test_a_successful_install_removes_the_previous_pair(self) -> None:
        install_files(self.dir, "2026-10", country_db(), asn_db())
        store = GeoipStore(self.dir, self.ingest_url)
        store.note_offer(self.srv.publish("2026-11", country_db(), asn_db()))
        self.assertTrue(store.update_if_offered())
        self.assertEqual(sorted(p.name for p in self.dir.glob("*.mmdb")), ["asn-2026-11.mmdb", "country-2026-11.mmdb"])


class ShipperEnrichmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.srv = FileServer()
        self.config = ShipperConfig(
            sensor_id="sensor-dev-01",
            hmac_secret=TEST_SECRET,
            ingest_url=f"{self.srv.base}/functions/v1/ingest",
            spool_path=Path(self.tmp.name) / "spool.sqlite3",
            heartbeat_interval_seconds=0,
            geoip_dir=Path(self.tmp.name) / "geoip",
        )

    def tearDown(self) -> None:
        self.srv.close()
        self.tmp.cleanup()

    @staticmethod
    def _line(src: str, port: int = 40000) -> str:
        return json.dumps(
            {
                "logtype": 4002,
                "dst_port": 22,
                "src_host": src,
                "src_port": port,
                "utc_time": "2026-11-29 08:00:00.000000",
                "logdata": {"USERNAME": "root", "PASSWORD": "hunter2"},
            }
        )

    def test_reports_the_version_downloads_the_offer_and_labels_later_events(self) -> None:
        self.srv.publish("2026-11", country_db(), asn_db())
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 1)])
            self.assertTrue(shipper.flush_once())
            first = self.srv.received[-1]
            self.assertEqual(first["sensor_status"]["geoip"], {"version": None})
            self.assertNotIn("enrichment", first["events"][0], "no database yet")
            self.assertTrue(shipper.update_geoip())
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 2)])
            self.assertTrue(shipper.flush_once())
            second = self.srv.received[-1]
            self.assertEqual(second["sensor_status"]["geoip"], {"version": "2026-11"})
            ev = second["events"][0]
            self.assertEqual(ev["src_country"], "US")
            self.assertEqual(ev["src_asn"], "AS15169")
            self.assertEqual(ev["enrichment"], {"source": "dbip-lite", "db_version": "2026-11"})
            self.assertNotIn("hunter2", json.dumps(second))
            snap = shipper.metrics_snapshot()
            self.assertEqual(snap["geoip_version"], "2026-11")
            self.assertEqual(snap["events_enriched"], 1)
        finally:
            shipper.close()

    def test_an_ingest_without_geoip_support_keeps_events_and_other_status(self) -> None:
        install_files(self.config.geoip_dir, "2026-11", country_db(), asn_db())
        self.srv.reject_geoip_status = True
        self.srv.reject_labels = True
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 3), self._line("1.1.1.1", 4)])
            for _ in range(5):
                shipper.flush_once()
                if shipper.spool.count() == 0:
                    break
            self.assertEqual(shipper.spool.count(), 0)
            delivered = [ev for p in self.srv.received for ev in p["events"]]
            self.assertEqual(len(delivered), 2, "labeled events are resent without labels, not dropped")
            for ev in delivered:
                for key in ("src_country", "src_asn", "src_as_org", "enrichment"):
                    self.assertNotIn(key, ev)
            self.assertEqual(shipper.metrics.enrichment_stripped, 2)
            self.assertEqual(shipper.metrics.dropped_invalid, 0)
            statuses = [p.get("sensor_status") for p in self.srv.received if p.get("sensor_status")]
            self.assertTrue(statuses and all("geoip" not in s and "host_health" in s for s in statuses))
            self.assertGreater(shipper._geoip_disabled_until, time.monotonic())
        finally:
            shipper.close()

    def test_a_rejected_host_health_keeps_the_geoip_report_and_offer(self) -> None:
        self.srv.publish("2026-11", country_db(), asn_db())
        self.srv.reject_host_health = True
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 6)])
            self.assertTrue(shipper.flush_once())
            delivered = self.srv.received[-1]["sensor_status"]
            self.assertIn("geoip", delivered)
            self.assertNotIn("host_health", delivered)
            self.assertGreater(shipper._host_health_disabled_until, time.monotonic())
            self.assertEqual(shipper._geoip_disabled_until, 0.0)
            self.assertTrue(shipper.update_geoip(), "the offer on the narrowed send is kept")
        finally:
            shipper.close()

    def test_a_truncated_accepted_response_does_not_fail_the_batch(self) -> None:
        self.srv.publish("2026-11", country_db(), asn_db())
        self.srv.truncate_next = 1
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 7)])
            self.assertTrue(shipper.flush_once())
            self.assertEqual(shipper.spool.count(), 0)
        finally:
            shipper.close()

    def test_a_deeply_nested_accepted_response_does_not_fail_the_batch(self) -> None:
        self.srv.deep_next = 1
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 9)])
            self.assertTrue(shipper.flush_once())
            self.assertEqual(shipper.spool.count(), 0)
        finally:
            shipper.close()

    def test_a_trickling_accepted_response_does_not_hold_delivery(self) -> None:
        from unittest import mock

        import shipper as shipper_module

        self.srv.trickle_response_next = 1
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 10)])
            started = time.monotonic()
            with mock.patch.object(shipper_module, "RESPONSE_READ_SECONDS", 0.3):
                self.assertTrue(shipper.flush_once())
            self.assertLess(time.monotonic() - started, 5)
            self.assertEqual(shipper.spool.count(), 0)
        finally:
            shipper.close()

    def test_the_offer_age_counts_from_before_the_request(self) -> None:
        self.srv.publish("2026-11", country_db(), asn_db())
        self.srv.respond_delay = 1.0
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 11)])
            self.assertTrue(shipper.flush_once())
            self.assertGreaterEqual(time.monotonic() - shipper.geoip._offer_at, 1.0)
        finally:
            shipper.close()

    def test_rejected_labels_are_stripped_for_the_whole_batch_in_one_resend(self) -> None:
        install_files(self.config.geoip_dir, "2026-11", country_db(), asn_db())
        self.srv.reject_labels = True
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 20 + i) for i in range(10)])
            self.assertTrue(shipper.flush_once())
            self.assertEqual(shipper.spool.count(), 0)
            self.assertEqual(len([e for p in self.srv.received for e in p["events"]]), 10)
            # Bounded per batch (status narrowing runs first because a 400 does
            # not say which part was rejected), not per event.
            self.assertLessEqual(self.srv.posts, 6)
            self.assertEqual(shipper.metrics.enrichment_stripped, 10)
        finally:
            shipper.close()

    def test_a_bare_retry_after_a_failure_records_a_clean_delivery(self) -> None:
        install_files(self.config.geoip_dir, "2026-11", country_db(), asn_db())
        self.srv.reject_labels = True
        self.srv.rate_limit_next = 1
        shipper = EventShipper(self.config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 8)])
            self.assertFalse(shipper.flush_once())  # 429
            self.assertEqual(shipper.metrics.last_error, "http_429")
            self.assertTrue(shipper.flush_once())  # 400 with labels, then bare OK
            self.assertEqual(shipper.spool.count(), 0)
            self.assertIsNone(shipper.metrics.last_error)
            self.assertEqual(shipper.consecutive_failures, 0)
            self.assertIsNone(shipper.metrics.last_retry_after_seconds)
            self.assertIsNotNone(shipper.metrics.last_delivery_at)
            self.assertEqual(shipper.metrics.enrichment_stripped, 1)
        finally:
            shipper.close()

    def test_disabled_without_a_directory(self) -> None:
        config = ShipperConfig(
            sensor_id="sensor-dev-01",
            hmac_secret=TEST_SECRET,
            ingest_url=self.config.ingest_url,
            spool_path=self.config.spool_path,
            heartbeat_interval_seconds=0,
        )
        shipper = EventShipper(config)
        try:
            shipper.ingest_jsonl_lines([self._line("8.8.8.8", 5)])
            self.assertTrue(shipper.flush_once())
            self.assertNotIn("geoip", self.srv.received[-1].get("sensor_status") or {})
            self.assertFalse(shipper.update_geoip())
        finally:
            shipper.close()


if __name__ == "__main__":
    unittest.main()

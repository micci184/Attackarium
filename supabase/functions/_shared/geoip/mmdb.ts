// Minimal, bounds-checked MaxMind DB (MMDB) reader for validating downloaded
// DB-IP Lite files before they are published to sensors (#113, ADR-029).
//
// Only what validation needs: metadata, the search tree, and the data section
// decoder. Every offset is checked against its section, pointers, nesting, and
// the number of values one decode may produce are bounded, and nothing in the
// file is executed or used as a URL. The sensor-side reader is a separate
// change (#113) and must enforce the same limits.
// Spec: https://maxmind.github.io/MaxMind-DB/

const METADATA_MARKER = new Uint8Array([
  0xab, 0xcd, 0xef, 0x4d, 0x61, 0x78, 0x4d, 0x69, 0x6e, 0x64, 0x2e, 0x63, 0x6f, 0x6d,
]); // "\xAB\xCD\xEFMaxMind.com"
const METADATA_SEARCH_WINDOW = 128 * 1024;
const DATA_SECTION_SEPARATOR = 16;
const MAX_DEPTH = 16;
const MAX_CONTAINER_ENTRIES = 4096;
const MAX_STRING_BYTES = 64 * 1024;
/**
 * Values one top-level decode may produce, counting values reached through
 * pointers again. Pointers let a crafted file share one container many times;
 * the budget bounds that expansion. Real DB-IP records have under 100 values.
 */
const MAX_VALUES_PER_DECODE = 20_000;
/**
 * String and bytes data one top-level decode may materialize, counting pointer
 * targets again. Without it a shared 64 KiB string behind thousands of pointers
 * passes the value budget yet copies hundreds of MiB. Real records hold a few
 * KiB; 4 MiB keeps a decode far inside the refresh job's memory reservation.
 */
const MAX_BYTES_PER_DECODE = 4 * 1024 * 1024;

export class MmdbError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MmdbError";
  }
}

export interface MmdbMetadata {
  databaseType: string;
  ipVersion: 4 | 6;
  recordSize: 24 | 28 | 32;
  nodeCount: number;
  buildEpoch: number;
  binaryFormatMajorVersion: number;
}

export type MmdbValue =
  | string
  | number
  | bigint
  | boolean
  | Uint8Array
  | MmdbValue[]
  | { [key: string]: MmdbValue };

function lastIndexOf(haystack: Uint8Array, needle: Uint8Array, from: number): number {
  outer: for (let i = haystack.length - needle.length; i >= from; i -= 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

class Decoder {
  private readonly utf8 = new TextDecoder("utf-8", { fatal: true });
  private readonly buf: Uint8Array;
  /** Start of the section that pointers are relative to. */
  private readonly pointerBase: number;
  private readonly end: number;
  private budget = 0;
  private bytesBudget = 0;

  /** Reads are allowed only in [pointerBase, end): the section being decoded. */
  constructor(buf: Uint8Array, pointerBase: number, end: number) {
    this.buf = buf;
    this.pointerBase = pointerBase;
    this.end = end;
  }

  private need(offset: number, length: number): void {
    if (offset < this.pointerBase || length < 0 || offset + length > this.end) {
      throw new MmdbError("offset out of range");
    }
  }

  /** Top-level entry: one bounded decode (metadata or one lookup result). */
  decodeAt(offset: number): MmdbValue {
    this.budget = MAX_VALUES_PER_DECODE;
    this.bytesBudget = MAX_BYTES_PER_DECODE;
    return this.decode(offset)[0];
  }

  /** Charge string/bytes data before it is copied or decoded. */
  private chargeBytes(size: number): void {
    this.bytesBudget -= size;
    if (this.bytesBudget < 0) throw new MmdbError("record expands to too much data");
  }

  private uint(offset: number, length: number): number {
    this.need(offset, length);
    let value = 0;
    for (let i = 0; i < length; i += 1) value = value * 256 + this.buf[offset + i];
    return value;
  }

  private decode(offset: number, depth = 0): [MmdbValue, number] {
    if (depth > MAX_DEPTH) throw new MmdbError("data nested too deeply");
    this.budget -= 1;
    if (this.budget < 0) throw new MmdbError("record expands to too many values");
    this.need(offset, 1);
    const ctrl = this.buf[offset];
    let pos = offset + 1;
    let type = ctrl >> 5;

    if (type === 1) {
      // Pointer: follow it, but continue after the pointer itself.
      const sizeBits = (ctrl >> 3) & 0x3;
      const low = ctrl & 0x7;
      let target: number;
      if (sizeBits === 0) {
        target = low * 256 + this.uint(pos, 1);
        pos += 1;
      } else if (sizeBits === 1) {
        target = low * 65536 + this.uint(pos, 2) + 2048;
        pos += 2;
      } else if (sizeBits === 2) {
        target = low * 16777216 + this.uint(pos, 3) + 526336;
        pos += 3;
      } else {
        target = this.uint(pos, 4);
        pos += 4;
      }
      const absolute = this.pointerBase + target;
      this.need(absolute, 1);
      if ((this.buf[absolute] >> 5) === 1) throw new MmdbError("pointer to pointer");
      const [value] = this.decode(absolute, depth + 1);
      return [value, pos];
    }

    if (type === 0) {
      this.need(pos, 1);
      type = 7 + this.buf[pos];
      pos += 1;
      if (type < 8 || type > 15) throw new MmdbError("invalid extended type");
    }

    let size = ctrl & 0x1f;
    if (size === 29) {
      size = 29 + this.uint(pos, 1);
      pos += 1;
    } else if (size === 30) {
      size = 285 + this.uint(pos, 2);
      pos += 2;
    } else if (size === 31) {
      size = 65821 + this.uint(pos, 3);
      pos += 3;
    }

    switch (type) {
      case 2: {
        if (size > MAX_STRING_BYTES) throw new MmdbError("string too long");
        this.need(pos, size);
        this.chargeBytes(size);
        let text: string;
        try {
          text = this.utf8.decode(this.buf.subarray(pos, pos + size));
        } catch {
          throw new MmdbError("invalid UTF-8 string");
        }
        return [text, pos + size];
      }
      case 3: {
        if (size !== 8) throw new MmdbError("invalid double size");
        this.need(pos, 8);
        const view = new DataView(this.buf.buffer, this.buf.byteOffset + pos, 8);
        return [view.getFloat64(0), pos + 8];
      }
      case 4: {
        if (size > MAX_STRING_BYTES) throw new MmdbError("bytes too long");
        this.need(pos, size);
        this.chargeBytes(size);
        return [this.buf.slice(pos, pos + size), pos + size];
      }
      case 5:
      case 6:
      case 8: {
        const max = type === 5 ? 2 : 4;
        if (size > max) throw new MmdbError("invalid integer size");
        let value = this.uint(pos, size);
        if (type === 8 && size === 4 && value >= 0x80000000) value -= 0x100000000;
        return [value, pos + size];
      }
      case 9:
      case 10: {
        const max = type === 9 ? 8 : 16;
        if (size > max) throw new MmdbError("invalid integer size");
        this.need(pos, size);
        let value = 0n;
        for (let i = 0; i < size; i += 1) value = value * 256n + BigInt(this.buf[pos + i]);
        return [value, pos + size];
      }
      case 7: {
        if (size > MAX_CONTAINER_ENTRIES) throw new MmdbError("map too large");
        const out: { [key: string]: MmdbValue } = Object.create(null);
        for (let i = 0; i < size; i += 1) {
          const [key, afterKey] = this.decode(pos, depth + 1);
          if (typeof key !== "string") throw new MmdbError("map key is not a string");
          const [value, afterValue] = this.decode(afterKey, depth + 1);
          out[key] = value;
          pos = afterValue;
        }
        return [out, pos];
      }
      case 11: {
        if (size > MAX_CONTAINER_ENTRIES) throw new MmdbError("array too large");
        const out: MmdbValue[] = [];
        for (let i = 0; i < size; i += 1) {
          const [value, next] = this.decode(pos, depth + 1);
          out.push(value);
          pos = next;
        }
        return [out, pos];
      }
      case 14:
        if (size > 1) throw new MmdbError("invalid boolean");
        return [size === 1, pos];
      case 15: {
        if (size !== 4) throw new MmdbError("invalid float size");
        this.need(pos, 4);
        const view = new DataView(this.buf.buffer, this.buf.byteOffset + pos, 4);
        return [view.getFloat32(0), pos + 4];
      }
      default:
        throw new MmdbError(`unsupported data type ${type}`);
    }
  }
}

function asInteger(value: MmdbValue | undefined, name: string): number {
  if (typeof value === "bigint") {
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new MmdbError(`${name} too large`);
    return Number(value);
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new MmdbError(`metadata ${name} missing or invalid`);
  }
  return value;
}

export class MmdbReader {
  readonly metadata: MmdbMetadata;
  private readonly searchTreeSize: number;
  private readonly dataDecoder: Decoder;
  private ipv4Start = -1;
  private readonly buf: Uint8Array;

  constructor(buf: Uint8Array) {
    this.buf = buf;
    const from = Math.max(0, buf.length - METADATA_SEARCH_WINDOW);
    const marker = lastIndexOf(buf, METADATA_MARKER, from);
    if (marker < 0) throw new MmdbError("metadata marker not found");
    const metaStart = marker + METADATA_MARKER.length;
    const raw = new Decoder(buf, metaStart, buf.length).decodeAt(metaStart);
    if (!raw || typeof raw !== "object" || Array.isArray(raw) || raw instanceof Uint8Array) {
      throw new MmdbError("metadata is not a map");
    }
    const meta = raw as { [key: string]: MmdbValue };
    const databaseType = meta.database_type;
    if (typeof databaseType !== "string" || databaseType.length === 0 || databaseType.length > 128) {
      throw new MmdbError("metadata database_type missing");
    }
    const ipVersion = asInteger(meta.ip_version, "ip_version");
    const recordSize = asInteger(meta.record_size, "record_size");
    const nodeCount = asInteger(meta.node_count, "node_count");
    if (ipVersion !== 4 && ipVersion !== 6) throw new MmdbError("unsupported ip_version");
    if (recordSize !== 24 && recordSize !== 28 && recordSize !== 32) {
      throw new MmdbError("unsupported record_size");
    }
    this.metadata = {
      databaseType,
      ipVersion,
      recordSize,
      nodeCount,
      buildEpoch: asInteger(meta.build_epoch, "build_epoch"),
      binaryFormatMajorVersion: asInteger(meta.binary_format_major_version, "binary_format_major_version"),
    };
    if (this.metadata.binaryFormatMajorVersion !== 2) {
      throw new MmdbError("unsupported binary format version");
    }
    this.searchTreeSize = (nodeCount * recordSize * 2) / 8;
    const dataStart = this.searchTreeSize + DATA_SECTION_SEPARATOR;
    if (nodeCount < 1 || dataStart > marker) {
      throw new MmdbError("search tree does not fit in the file");
    }
    for (let i = this.searchTreeSize; i < dataStart; i += 1) {
      if (buf[i] !== 0) throw new MmdbError("data section separator is not zero");
    }
    this.dataDecoder = new Decoder(buf, dataStart, marker);
  }

  private readRecord(node: number, bit: 0 | 1): number {
    const { recordSize } = this.metadata;
    const nodeBytes = (recordSize * 2) / 8;
    const base = node * nodeBytes;
    if (node < 0 || base + nodeBytes > this.searchTreeSize) throw new MmdbError("node out of range");
    const b = this.buf;
    if (recordSize === 24) {
      const o = base + bit * 3;
      return b[o] * 65536 + b[o + 1] * 256 + b[o + 2];
    }
    if (recordSize === 28) {
      if (bit === 0) {
        return ((b[base + 3] & 0xf0) >> 4) * 16777216 + b[base] * 65536 + b[base + 1] * 256 + b[base + 2];
      }
      return (b[base + 3] & 0x0f) * 16777216 + b[base + 4] * 65536 + b[base + 5] * 256 + b[base + 6];
    }
    const o = base + bit * 4;
    return b[o] * 16777216 + b[o + 1] * 65536 + b[o + 2] * 256 + b[o + 3];
  }

  /** Returns the record for an address, or null when the database has none. */
  lookup(address: Uint8Array): MmdbValue | null {
    const { nodeCount, ipVersion } = this.metadata;
    if (address.length !== 4 && address.length !== 16) throw new MmdbError("invalid address length");
    if (address.length === 16 && ipVersion === 4) return null;
    let node = 0;
    if (address.length === 4 && ipVersion === 6) {
      if (this.ipv4Start < 0) {
        let n = 0;
        for (let i = 0; i < 96 && n < nodeCount; i += 1) n = this.readRecord(n, 0);
        this.ipv4Start = n;
      }
      node = this.ipv4Start;
    }
    const bits = address.length * 8;
    for (let i = 0; i < bits && node < nodeCount; i += 1) {
      const bit = ((address[i >> 3] >> (7 - (i & 7))) & 1) as 0 | 1;
      node = this.readRecord(node, bit);
    }
    if (node === nodeCount) return null; // empty record
    if (node < nodeCount) throw new MmdbError("search ran past the address");
    const offset = node - nodeCount - DATA_SECTION_SEPARATOR;
    // Reserved values (nodeCount+1 .. nodeCount+15) point into the separator
    // and are rejected by the section bounds.
    return this.dataDecoder.decodeAt(this.searchTreeSize + DATA_SECTION_SEPARATOR + offset);
  }
}

/** Parses a dotted IPv4 literal into 4 bytes (validation helper). */
export function ipv4Bytes(text: string): Uint8Array {
  const parts = text.split(".");
  if (parts.length !== 4) throw new MmdbError("invalid IPv4 literal");
  return new Uint8Array(
    parts.map((p) => {
      if (!/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(p)) throw new MmdbError("invalid IPv4 literal");
      return Number(p);
    }),
  );
}

// Strict schema validation for incoming sensor event batches.
// Rejects unknown fields, oversize batches, and malformed timestamps/ports.

import { redactHttpPath, sanitizeMetadata, stripControlChars } from "./redaction.ts";
import { classifyNetwork, NETWORK_TYPE_VERSION, type NetworkType } from "../_shared/geoip/network-type.ts";

export const ALLOWED_PROTOCOLS = new Set([
  "ssh",
  "telnet",
  "ftp",
  "mysql",
  "redis",
  "http",
  "https",
  "other",
] as const);

export type AllowedProtocol =
  | "ssh"
  | "telnet"
  | "ftp"
  | "mysql"
  | "redis"
  | "http"
  | "https"
  | "other";

const ALLOWED_TOP_LEVEL_KEYS = new Set(["events", "sensor_status"]);
const ALLOWED_SENSOR_STATUS_KEYS = new Set([
  "patch_last_success_at",
  "http_collector",
  "host_health",
  "geoip",
]);
const ALLOWED_GEOIP_STATUS_KEYS = new Set(["version"]);
const ALLOWED_ENRICHMENT_KEYS = new Set(["source", "db_version"]);
const ENRICHMENT_SOURCES = new Set(["dbip-lite"]);
/** Monthly database release, e.g. 2026-11. */
export const GEOIP_VERSION_REGEX = /^[0-9]{4}-(0[1-9]|1[0-2])$/;
const ASN_REGEX = /^AS([0-9]{1,10})$/;
const MAX_ASN = 4_294_967_295;
const MAX_AS_ORG_INPUT = 512;
const MAX_AS_ORG_CHARS = 128;
const ALLOWED_HOST_HEALTH_KEYS = new Set([
  "spool_utilization",
  "opencanary_last_start_at",
  "opencanary_starts_24h",
  "opencanary_failed_modules",
  "decoy_ports_missing",
]);
const MAX_MISSING_PORTS = 32;
const ALLOWED_HTTP_COLLECTOR_KEYS = new Set(["rejected", "deadline_cut", "window_start", "window_end"]);
const MAX_OVERLOAD_COUNT = 10_000_000;
// Strict UTC ISO-8601 (what the shipper emits), e.g. 2026-11-25T07:00:17Z.
const ISO_UTC_SECONDS_REGEX =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/;

export interface SensorStatusReport {
  /** False when the batch carried no sensor_status (older shippers): change nothing. */
  reported: boolean;
  /**
   * ISO timestamp of the last successful OS patch window. null with
   * reported=true means the sensor has no recorded success (for example after
   * a restore from a pre-patch snapshot) and clears the stored value.
   */
  patchLastSuccessAt: string | null;
  /**
   * HTTP collector overload since the shipper's last delivered report (#95):
   * connections refused at capacity and slow connections cut at the deadline.
   */
  httpCollector: {
    rejected: number;
    deadlineCut: number;
    windowStart: string;
    windowEnd: string;
  } | null;
  /**
   * Host health (#32): spool usage, OpenCanary starts, and expected TCP ports
   * with no listener. null = not reported (older shippers).
   */
  hostHealth: HostHealthReport | null;
  /**
   * Enrichment database the shipper has loaded (#113). undefined = not
   * reported (older shippers: no update offer); null = none loaded yet.
   */
  geoipVersion?: string | null;
}

export interface HostHealthReport {
  spoolUtilization: number;
  opencanaryLastStartAt: string | null;
  opencanaryStarts24h: number;
  opencanaryFailedModules: number;
  /** null = the listener check is disabled on the sensor. */
  decoyPortsMissing: number[] | null;
}

/** True only for a real UTC calendar date/time (rejects 2026-02-30 and similar). */
function isRealUtcTimestamp(value: string): boolean {
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) return false;
  const d = new Date(ms);
  const [datePart, timePart] = value.slice(0, 19).split("T");
  const [y, mo, day] = datePart.split("-").map(Number);
  const [h, mi, sec] = timePart.split(":").map(Number);
  return (
    d.getUTCFullYear() === y &&
    d.getUTCMonth() + 1 === mo &&
    d.getUTCDate() === day &&
    d.getUTCHours() === h &&
    d.getUTCMinutes() === mi &&
    d.getUTCSeconds() === sec
  );
}

/**
 * Optional, operator-only host status carried next to `events`.
 * Absent means "not reported"; anything malformed rejects the whole batch,
 * like every other schema violation.
 */
export function validateSensorStatus(
  payload: unknown,
  nowMs: number = Date.now(),
): ValidationResult<SensorStatusReport> {
  const none: SensorStatusReport = {
    reported: false,
    patchLastSuccessAt: null,
    httpCollector: null,
    hostHealth: null,
  };
  if (!isPlainObject(payload) || !("sensor_status" in payload)) {
    return { ok: true, value: none };
  }
  const raw = payload.sensor_status;
  if (!isPlainObject(raw)) {
    return { ok: false, error: "'sensor_status' must be an object" };
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_SENSOR_STATUS_KEYS.has(key)) {
      return { ok: false, error: `sensor_status contains unexpected field: ${key}` };
    }
  }

  const result: SensorStatusReport = { ...none };

  // patch_last_success_at: absent = no change; null = clear; else a timestamp.
  if ("patch_last_success_at" in raw) {
    const value = raw.patch_last_success_at;
    if (value === null) {
      result.reported = true;
    } else if (typeof value === "string" && isStrictUtcTimestamp(value)) {
      result.reported = true;
      result.patchLastSuccessAt = new Date(value).toISOString();
    } else {
      return {
        ok: false,
        error: "sensor_status.patch_last_success_at must be a UTC ISO timestamp",
      };
    }
  }

  if ("http_collector" in raw) {
    const hc = raw.http_collector;
    if (!isPlainObject(hc)) {
      return { ok: false, error: "sensor_status.http_collector must be an object" };
    }
    for (const key of Object.keys(hc)) {
      if (!ALLOWED_HTTP_COLLECTOR_KEYS.has(key)) {
        return { ok: false, error: `sensor_status.http_collector contains unexpected field: ${key}` };
      }
    }
    const { rejected, deadline_cut: deadlineCut, window_start: start, window_end: end } = hc;
    const isCount = (v: unknown): v is number =>
      typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= MAX_OVERLOAD_COUNT;
    if (!isCount(rejected) || !isCount(deadlineCut)) {
      return { ok: false, error: "sensor_status.http_collector counts must be small non-negative integers" };
    }
    if (
      typeof start !== "string" ||
      typeof end !== "string" ||
      !isStrictUtcTimestamp(start) ||
      !isStrictUtcTimestamp(end)
    ) {
      return { ok: false, error: "sensor_status.http_collector window must be UTC ISO timestamps" };
    }
    const startMs = Date.parse(start);
    const endMs = Date.parse(end);
    if (endMs < startMs || endMs > nowMs + 5 * 60_000 || startMs < nowMs - 7 * 86_400_000) {
      return { ok: false, error: "sensor_status.http_collector window is out of range" };
    }
    result.httpCollector = {
      rejected,
      deadlineCut,
      windowStart: new Date(startMs).toISOString(),
      windowEnd: new Date(endMs).toISOString(),
    };
  }

  if ("host_health" in raw) {
    const parsed = validateHostHealth(raw.host_health, nowMs);
    if (!parsed.ok) return parsed;
    result.hostHealth = parsed.value;
  }

  if ("geoip" in raw) {
    const geoip = raw.geoip;
    if (!isPlainObject(geoip)) {
      return { ok: false, error: "sensor_status.geoip must be an object" };
    }
    for (const key of Object.keys(geoip)) {
      if (!ALLOWED_GEOIP_STATUS_KEYS.has(key)) {
        return { ok: false, error: `sensor_status.geoip contains unexpected field: ${key}` };
      }
    }
    const version = geoip.version;
    if (version !== null && (typeof version !== "string" || !GEOIP_VERSION_REGEX.test(version))) {
      return { ok: false, error: "sensor_status.geoip.version must be YYYY-MM or null" };
    }
    result.geoipVersion = version;
  }

  return { ok: true, value: result };
}

function validateHostHealth(raw: unknown, nowMs: number): ValidationResult<HostHealthReport> {
  if (!isPlainObject(raw)) {
    return { ok: false, error: "sensor_status.host_health must be an object" };
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_HOST_HEALTH_KEYS.has(key)) {
      return { ok: false, error: `sensor_status.host_health contains unexpected field: ${key}` };
    }
  }
  const spool = raw.spool_utilization;
  if (typeof spool !== "number" || !Number.isFinite(spool) || spool < 0 || spool > 2) {
    return { ok: false, error: "sensor_status.host_health.spool_utilization must be a number in 0..2" };
  }
  const isSmallInt = (v: unknown, max: number): v is number =>
    typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= max;
  if (!isSmallInt(raw.opencanary_starts_24h, 100_000) || !isSmallInt(raw.opencanary_failed_modules, 1000)) {
    return { ok: false, error: "sensor_status.host_health OpenCanary counts must be small non-negative integers" };
  }
  let lastStart: string | null = null;
  const start = raw.opencanary_last_start_at;
  if (start !== null) {
    if (typeof start !== "string" || !isStrictUtcTimestamp(start)) {
      return { ok: false, error: "sensor_status.host_health.opencanary_last_start_at must be a UTC ISO timestamp or null" };
    }
    const startMs = Date.parse(start);
    if (startMs > nowMs + 5 * 60_000 || startMs < Date.parse("2024-01-01T00:00:00Z")) {
      return { ok: false, error: "sensor_status.host_health.opencanary_last_start_at is out of range" };
    }
    lastStart = new Date(startMs).toISOString();
  }
  let missing: number[] | null = null;
  const ports = raw.decoy_ports_missing;
  if (ports !== null) {
    if (
      !Array.isArray(ports) ||
      ports.length > MAX_MISSING_PORTS ||
      !ports.every((p) => typeof p === "number" && Number.isInteger(p) && p >= 1 && p <= 65535)
    ) {
      return { ok: false, error: "sensor_status.host_health.decoy_ports_missing must be a short list of TCP ports or null" };
    }
    missing = [...new Set(ports as number[])].sort((a, b) => a - b);
  }
  return {
    ok: true,
    value: {
      spoolUtilization: spool,
      opencanaryLastStartAt: lastStart,
      opencanaryStarts24h: raw.opencanary_starts_24h,
      opencanaryFailedModules: raw.opencanary_failed_modules,
      decoyPortsMissing: missing,
    },
  };
}

function isStrictUtcTimestamp(value: string): boolean {
  return ISO_UTC_SECONDS_REGEX.test(value) && isRealUtcTimestamp(value);
}

export const ATTACK_CATEGORIES = [
  "port_scan",
  "auth_attempt",
  "http_path_probe",
  "web_attack_attempt",
  "suspected_cve_probe",
] as const;

export type AttackCategory = (typeof ATTACK_CATEGORIES)[number];

const ATTACK_CATEGORY_SET = new Set<string>(ATTACK_CATEGORIES);
const AUTH_PROTOCOLS = new Set(["ssh", "telnet", "ftp", "mysql", "redis"]);

const ALLOWED_EVENT_KEYS = new Set([
  "id",
  "observed_at",
  "protocol",
  "dst_port",
  "event_type",
  "attack_category",
  "src_ip",
  "src_country",
  "src_asn",
  "src_as_org",
  "enrichment",
  "http_method",
  "http_path",
  "fingerprint",
  "metadata",
]);

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const COUNTRY_REGEX = /^[A-Z]{2}$/;
const HTTP_METHOD_REGEX = /^[A-Z]{2,16}$/;
const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_HEX_GROUP_REGEX = /^[0-9a-f]{1,4}$/i;
export interface NormalizedAttackEvent {
  id: string;
  sensor_id: string;
  observed_at: string;
  protocol: AllowedProtocol;
  dst_port: number;
  event_type: string;
  attack_category: AttackCategory | null;
  /**
   * Present only while the request is being validated. Ingest deletes this
   * field after deriving src_ip_hash. It is not a stored column.
   */
  src_ip?: string;
  src_ip_hash: string | null;
  src_country: string | null;
  src_asn: string | null;
  /** AS organization from the enrichment database (third-party text, sanitized). */
  src_as_org: string | null;
  /** Derived at ingest from src_asn (network-type.ts). */
  src_network_type: NetworkType | null;
  network_type_version: string | null;
  enrichment_source: string | null;
  enrichment_db_version: string | null;
  http_method: string | null;
  http_path_redacted: string | null;
  fingerprint: string | null;
  metadata: Record<string, unknown>;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: string };

const CONNECTION_OR_SCAN_EVENT_PATTERN =
  /(^port_scan$|_new_connection$|_connection$|_remote_version$|_scan$)/i;
const COMMAND_PROBE_EVENT_PATTERN = /_command(_probe)?$/i;
const AUTH_EVENT_PATTERN = /(_login|_auth|_password|_brute)/i;

/**
 * Coarse observation label. An omitted category is derived from event_type
 * and protocol without over-claiming authentication attempts for plain
 * connections or protocol command probes.
 * suspected_cve_probe is never invented here; a later rule must set it.
 */
export function deriveAttackCategory(
  protocol: string,
  eventType: string,
  explicit: string | null,
): AttackCategory | null {
  if (explicit && ATTACK_CATEGORY_SET.has(explicit)) {
    return explicit as AttackCategory;
  }
  if (CONNECTION_OR_SCAN_EVENT_PATTERN.test(eventType)) {
    return "port_scan";
  }
  if (COMMAND_PROBE_EVENT_PATTERN.test(eventType)) {
    return null;
  }
  if (AUTH_EVENT_PATTERN.test(eventType)) {
    return "auth_attempt";
  }
  if (protocol === "http" || protocol === "https") {
    return eventType === "http_payload_probe" ? "web_attack_attempt" : "http_path_probe";
  }
  if (AUTH_PROTOCOLS.has(protocol)) return "auth_attempt";
  return null;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isValidIpv6(value: string): boolean {
  if (value.length < 2 || value.length > 45 || !value.includes(":")) {
    return false;
  }
  const doubleColonParts = value.split("::");
  if (doubleColonParts.length > 2) {
    return false;
  }

  const expandPart = (part: string): string[] | null => {
    if (part === "") return [];
    const tokens = part.split(":");
    const groups: string[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (i === tokens.length - 1 && token.includes(".")) {
        if (!IPV4_REGEX.test(token)) return null;
        groups.push("0", "0"); // IPv4 suffix counts as two 16-bit groups
      } else if (IPV6_HEX_GROUP_REGEX.test(token)) {
        groups.push(token);
      } else {
        return null;
      }
    }
    return groups;
  };

  if (doubleColonParts.length === 1) {
    const groups = expandPart(doubleColonParts[0]);
    return groups !== null && groups.length === 8;
  }

  // IPv4 suffix is only valid in the right-hand part of "::"
  if (doubleColonParts[0].includes(".")) {
    return false;
  }
  const left = expandPart(doubleColonParts[0]);
  const right = expandPart(doubleColonParts[1]);
  if (left === null || right === null) {
    return false;
  }
  return left.length + right.length < 8;
}

function isValidIp(value: string): boolean {
  return IPV4_REGEX.test(value) || isValidIpv6(value);
}

export function validateBatchPayload(
  payload: unknown,
  sensorId: string,
  options: {
    maxBatchEvents: number;
    nowMs: number;
    maxEventAgeMs?: number;
    maxFutureSkewMs?: number;
  },
): ValidationResult<NormalizedAttackEvent[]> {
  if (!isPlainObject(payload)) {
    return { ok: false, error: "Request body must be a JSON object" };
  }

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      return { ok: false, error: `Unexpected top-level field: ${key}` };
    }
  }

  const rawEvents = payload.events;
  if (!Array.isArray(rawEvents)) {
    return { ok: false, error: "'events' must be an array" };
  }
  // Empty batches act as signed sensor heartbeats so quiet periods stay
  // distinguishable from sensor outages.
  if (rawEvents.length > options.maxBatchEvents) {
    return {
      ok: false,
      error: `'events' exceeds maximum batch size of ${options.maxBatchEvents}`,
    };
  }

  const maxAgeMs = options.maxEventAgeMs ?? 7 * 24 * 60 * 60 * 1000;
  const maxFutureMs = options.maxFutureSkewMs ?? 5 * 60 * 1000;

  const normalized: NormalizedAttackEvent[] = [];

  for (let i = 0; i < rawEvents.length; i += 1) {
    const raw = rawEvents[i];
    if (!isPlainObject(raw)) {
      return { ok: false, error: `events[${i}] must be an object` };
    }

    for (const key of Object.keys(raw)) {
      if (!ALLOWED_EVENT_KEYS.has(key)) {
        return { ok: false, error: `events[${i}] contains unexpected field: ${key}` };
      }
    }

    if (typeof raw.id !== "string" || !UUID_REGEX.test(raw.id)) {
      return { ok: false, error: `events[${i}].id must be a valid UUID` };
    }

    if (typeof raw.observed_at !== "string") {
      return { ok: false, error: `events[${i}].observed_at must be an ISO timestamp string` };
    }
    const observedMs = Date.parse(raw.observed_at);
    if (Number.isNaN(observedMs)) {
      return { ok: false, error: `events[${i}].observed_at is not a valid timestamp` };
    }
    if (observedMs > options.nowMs + maxFutureMs) {
      return { ok: false, error: `events[${i}].observed_at is too far in the future` };
    }
    if (observedMs < options.nowMs - maxAgeMs) {
      return { ok: false, error: `events[${i}].observed_at is too old` };
    }

    if (
      typeof raw.protocol !== "string" ||
      !ALLOWED_PROTOCOLS.has(raw.protocol as AllowedProtocol)
    ) {
      return { ok: false, error: `events[${i}].protocol is invalid` };
    }

    if (
      typeof raw.dst_port !== "number" ||
      !Number.isInteger(raw.dst_port) ||
      raw.dst_port < 1 ||
      raw.dst_port > 65535
    ) {
      return { ok: false, error: `events[${i}].dst_port must be an integer between 1 and 65535` };
    }

    if (typeof raw.event_type !== "string") {
      return { ok: false, error: `events[${i}].event_type must be a string` };
    }
    const eventType = stripControlChars(raw.event_type).trim();
    if (eventType.length < 1 || eventType.length > 100) {
      return { ok: false, error: `events[${i}].event_type length must be 1..100` };
    }

    let explicitCategory: string | null = null;
    if (raw.attack_category !== undefined && raw.attack_category !== null) {
      if (typeof raw.attack_category !== "string" || !ATTACK_CATEGORY_SET.has(raw.attack_category)) {
        return { ok: false, error: `events[${i}].attack_category is invalid` };
      }
      explicitCategory = raw.attack_category;
    }

    let srcIp: string | null = null;
    if (raw.src_ip !== undefined && raw.src_ip !== null) {
      if (typeof raw.src_ip !== "string" || !isValidIp(raw.src_ip.trim())) {
        return { ok: false, error: `events[${i}].src_ip is not a valid IP address` };
      }
      srcIp = raw.src_ip.trim();
    }

    let srcCountry: string | null = null;
    if (raw.src_country !== undefined && raw.src_country !== null) {
      if (typeof raw.src_country !== "string" || !COUNTRY_REGEX.test(raw.src_country)) {
        return { ok: false, error: `events[${i}].src_country must be an ISO-3166 alpha-2 code` };
      }
      srcCountry = raw.src_country;
    }

    let srcAsn: string | null = null;
    let networkType: NetworkType | null = null;
    if (raw.src_asn !== undefined && raw.src_asn !== null) {
      const match = typeof raw.src_asn === "string" ? ASN_REGEX.exec(raw.src_asn) : null;
      const asnNumber = match ? Number(match[1]) : Number.NaN;
      if (!match || !Number.isSafeInteger(asnNumber) || asnNumber < 1 || asnNumber > MAX_ASN) {
        return { ok: false, error: `events[${i}].src_asn must look like AS<number>` };
      }
      srcAsn = `AS${asnNumber}`;
      networkType = classifyNetwork(asnNumber);
    }

    let srcAsOrg: string | null = null;
    if (raw.src_as_org !== undefined && raw.src_as_org !== null) {
      if (typeof raw.src_as_org !== "string" || raw.src_as_org.length > MAX_AS_ORG_INPUT) {
        return { ok: false, error: `events[${i}].src_as_org must be a string <= ${MAX_AS_ORG_INPUT} chars` };
      }
      // Third-party text: no C0 or C1 control characters (the column check
      // rejects both), single spaces, bounded length.
      const cleaned = Array.from(
        stripControlChars(raw.src_as_org).replace(/[\u0080-\u009f]/g, "").replace(/\s+/g, " ").trim(),
      )
        .slice(0, MAX_AS_ORG_CHARS)
        .join("")
        .trim();
      srcAsOrg = cleaned || null;
    }

    let enrichmentSource: string | null = null;
    let enrichmentDbVersion: string | null = null;
    if (raw.enrichment !== undefined && raw.enrichment !== null) {
      const enrichment = raw.enrichment;
      if (!isPlainObject(enrichment)) {
        return { ok: false, error: `events[${i}].enrichment must be an object` };
      }
      for (const key of Object.keys(enrichment)) {
        if (!ALLOWED_ENRICHMENT_KEYS.has(key)) {
          return { ok: false, error: `events[${i}].enrichment contains unexpected field: ${key}` };
        }
      }
      if (typeof enrichment.source !== "string" || !ENRICHMENT_SOURCES.has(enrichment.source)) {
        return { ok: false, error: `events[${i}].enrichment.source is not a known database` };
      }
      if (typeof enrichment.db_version !== "string" || !GEOIP_VERSION_REGEX.test(enrichment.db_version)) {
        return { ok: false, error: `events[${i}].enrichment.db_version must be YYYY-MM` };
      }
      enrichmentSource = enrichment.source;
      enrichmentDbVersion = enrichment.db_version;
    }
    if (srcAsOrg !== null && enrichmentSource === null) {
      return { ok: false, error: `events[${i}].src_as_org requires enrichment provenance` };
    }

    let httpMethod: string | null = null;
    if (raw.http_method !== undefined && raw.http_method !== null) {
      if (typeof raw.http_method !== "string" || !HTTP_METHOD_REGEX.test(raw.http_method)) {
        return { ok: false, error: `events[${i}].http_method must be an uppercase HTTP verb` };
      }
      httpMethod = raw.http_method;
    }

    let httpPathRedacted: string | null = null;
    if (raw.http_path !== undefined && raw.http_path !== null) {
      if (typeof raw.http_path !== "string") {
        return { ok: false, error: `events[${i}].http_path must be a string` };
      }
      httpPathRedacted = redactHttpPath(raw.http_path);
    }

    let fingerprint: string | null = null;
    if (raw.fingerprint !== undefined && raw.fingerprint !== null) {
      if (typeof raw.fingerprint !== "string" || raw.fingerprint.length > 128) {
        return { ok: false, error: `events[${i}].fingerprint must be a string <= 128 chars` };
      }
      fingerprint = stripControlChars(raw.fingerprint).trim() || null;
    }

    let metadata: Record<string, unknown> = {};
    if (raw.metadata !== undefined && raw.metadata !== null) {
      if (!isPlainObject(raw.metadata)) {
        return { ok: false, error: `events[${i}].metadata must be a JSON object` };
      }
      metadata = sanitizeMetadata(raw.metadata);
    }

    normalized.push({
      id: raw.id.toLowerCase(),
      sensor_id: sensorId,
      observed_at: new Date(observedMs).toISOString(),
      protocol: raw.protocol as AllowedProtocol,
      dst_port: raw.dst_port,
      event_type: eventType,
      attack_category: deriveAttackCategory(raw.protocol as string, eventType, explicitCategory),
      ...(srcIp ? { src_ip: srcIp } : {}),
      src_ip_hash: null,
      src_country: srcCountry,
      src_asn: srcAsn,
      src_as_org: srcAsOrg,
      src_network_type: networkType,
      network_type_version: networkType ? NETWORK_TYPE_VERSION : null,
      enrichment_source: enrichmentSource,
      enrichment_db_version: enrichmentDbVersion,
      http_method: httpMethod,
      http_path_redacted: httpPathRedacted,
      fingerprint,
      metadata,
    });
  }

  return { ok: true, value: normalized };
}

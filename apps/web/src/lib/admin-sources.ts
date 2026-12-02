// Operator-only source profiles (#113 Phase A2).
//
// Reads admin_source_list / admin_source_profile (service_role only) and
// re-validates every row, so a malformed row is dropped instead of rendered.
// A source is addressed by its source ID: the first 16 hex characters of the
// keyed src_ip_hash. The full hash and the address never reach this module.
// Paths, event types, and AS organizations are attacker-influenced text: the
// console renders them as plain text only (never as links or HTML).

import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";

export const SOURCE_ID_RE = /^[0-9a-f]{16}$/;
export const SOURCE_LIST_LIMIT = 100;
export const SOURCE_WINDOW_DAYS = [1, 7, 30] as const;
export type SourceWindowDays = (typeof SOURCE_WINDOW_DAYS)[number];

export function isSourceId(value: unknown): value is string {
  return typeof value === "string" && SOURCE_ID_RE.test(value);
}

export function parseSourceWindowDays(raw: string | string[] | undefined): SourceWindowDays {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (value === "1") return 1;
  if (value === "30") return 30;
  return 7;
}

export const timestamp = z.string().min(1).max(64).refine((value) => !Number.isNaN(Date.parse(value)));
// PostgreSQL bigint can arrive as a JSON number or a decimal string. Anything
// else (null, booleans, "") is rejected instead of being coerced to 0 or 1.
export const integerInput = z.union([z.number(), z.string().regex(/^\d{1,18}$/)]);
export const count = integerInput.transform(Number).pipe(z.number().int().nonnegative());
export const port = integerInput.transform(Number).pipe(z.number().int().min(1).max(65535));
export const confidence = z
  .union([z.number(), z.string().regex(/^\d(\.\d+)?$/)])
  .transform(Number)
  .pipe(z.number().min(0).max(1));
export const shortText = z.string().max(512);
export const nullableText = shortText.nullable();

export const SourceListRowSchema = z.object({
  source_id: z.string().regex(SOURCE_ID_RE),
  first_seen: timestamp,
  last_seen: timestamp,
  active_days: count,
  event_count: count,
  protocols: z.array(z.string().max(16)).max(16),
  // Every distinct port the source touched (not truncated in SQL).
  dst_ports: z.array(port).max(65535),
  candidate_cve_event_count: count,
  src_country: nullableText,
  src_asn: nullableText,
  src_as_org: nullableText,
  src_network_type: nullableText,
});

export type SourceListRow = z.infer<typeof SourceListRowSchema>;

export const SourceProfileSchema = z.object({
  source_id: z.string().regex(SOURCE_ID_RE),
  source_hash_count: count,
  first_seen: timestamp,
  last_seen: timestamp,
  event_count: count,
  active_days: count,
  /** Distinct protocol/port pairs; services lists at most 200 of them. */
  service_count: count,
  daily: z.array(z.object({ date_utc: z.string().regex(/^\d{4}-\d{2}-\d{2}$/), event_count: count })),
  services: z
    .array(
      z.object({
        protocol: z.string().max(16),
        dst_port: port,
        event_count: count,
        first_seen: timestamp,
        last_seen: timestamp,
      }),
    )
    .max(200),
  event_types: z
    .array(z.object({ event_type: shortText, attack_category: nullableText, event_count: count }))
    .max(50),
  http_paths: z
    .array(
      z.object({
        http_method: nullableText,
        path: shortText,
        event_count: count,
        last_seen: timestamp,
      }),
    )
    .max(50),
  candidate_cves: z
    .array(
      z.object({
        cve_id: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
        match_type: shortText,
        max_confidence: confidence,
        event_count: count,
        last_seen: timestamp,
      }),
    )
    .max(50),
  labels: z
    .array(
      z.object({
        src_country: nullableText,
        src_asn: nullableText,
        src_as_org: nullableText,
        src_network_type: nullableText,
        enrichment_source: nullableText,
        enrichment_db_version: nullableText,
        event_count: count,
        first_seen: timestamp,
        last_seen: timestamp,
      }),
    )
    .max(20),
});

export type SourceProfile = z.infer<typeof SourceProfileSchema>;

/**
 * Valid rows, or null when the payload is unreadable: not an array, or a
 * non-empty array without a single valid row. An empty array is an empty window.
 */
export function parseSourceList(rows: unknown): SourceListRow[] | null {
  if (!Array.isArray(rows)) return null;
  const parsed: SourceListRow[] = [];
  for (const row of rows) {
    const result = SourceListRowSchema.safeParse(row);
    if (result.success) parsed.push(result.data);
  }
  return rows.length > 0 && parsed.length === 0 ? null : parsed;
}

/**
 * "absent" for SQL NULL (no retained event), "invalid" for a payload that
 * fails validation: an unreadable profile is not reported as an unknown source.
 */
export function parseSourceProfile(
  value: unknown,
): { kind: "profile"; profile: SourceProfile } | { kind: "absent" } | { kind: "invalid" } {
  if (value === null || value === undefined) return { kind: "absent" };
  const result = SourceProfileSchema.safeParse(value);
  return result.success ? { kind: "profile", profile: result.data } : { kind: "invalid" };
}

export type SourceRead<T> = { status: "ok"; data: T } | { status: "error" };

export async function fetchSourceList(
  client: SupabaseClient,
  options: { now: Date; days: SourceWindowDays; limit?: number },
): Promise<SourceRead<SourceListRow[]>> {
  try {
    const { data, error } = await client.rpc("admin_source_list", {
      p_now: options.now.toISOString(),
      p_days: options.days,
      p_limit: options.limit ?? SOURCE_LIST_LIMIT,
    });
    if (error) return { status: "error" };
    const rows = parseSourceList(data);
    return rows === null ? { status: "error" } : { status: "ok", data: rows };
  } catch {
    return { status: "error" };
  }
}

/**
 * data null: no retained event for this source ID (SQL NULL). A read error or
 * an unreadable payload is status "error". Invalid IDs never reach the database.
 */
export async function fetchSourceProfile(
  client: SupabaseClient,
  sourceId: string,
): Promise<SourceRead<SourceProfile | null>> {
  if (!isSourceId(sourceId)) return { status: "error" };
  try {
    const { data, error } = await client.rpc("admin_source_profile", {
      p_source_id: sourceId,
    });
    if (error) return { status: "error" };
    const parsed = parseSourceProfile(data);
    if (parsed.kind === "invalid") return { status: "error" };
    return { status: "ok", data: parsed.kind === "profile" ? parsed.profile : null };
  } catch {
    return { status: "error" };
  }
}

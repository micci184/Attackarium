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

const timestamp = z.string().min(1).max(64).refine((value) => !Number.isNaN(Date.parse(value)));
const count = z.coerce.number().int().nonnegative();
const shortText = z.string().max(512);
const nullableText = shortText.nullable();

export const SourceListRowSchema = z.object({
  source_id: z.string().regex(SOURCE_ID_RE),
  first_seen: timestamp,
  last_seen: timestamp,
  active_days: count,
  event_count: count,
  protocols: z.array(z.string().max(16)).max(16),
  dst_ports: z.array(z.coerce.number().int().min(1).max(65535)).max(64),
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
  daily: z.array(z.object({ date_utc: z.string().regex(/^\d{4}-\d{2}-\d{2}$/), event_count: count })).max(400),
  services: z
    .array(
      z.object({
        protocol: z.string().max(16),
        dst_port: z.coerce.number().int().min(1).max(65535),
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
        max_confidence: z.coerce.number().min(0).max(1),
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

export function parseSourceList(rows: unknown): SourceListRow[] {
  if (!Array.isArray(rows)) return [];
  const parsed: SourceListRow[] = [];
  for (const row of rows) {
    const result = SourceListRowSchema.safeParse(row);
    if (result.success) parsed.push(result.data);
  }
  return parsed;
}

/** null when the function returned NULL (no retained event) or a malformed object. */
export function parseSourceProfile(value: unknown): SourceProfile | null {
  if (value === null || value === undefined) return null;
  const result = SourceProfileSchema.safeParse(value);
  return result.success ? result.data : null;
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
    return { status: "ok", data: parseSourceList(data) };
  } catch {
    return { status: "error" };
  }
}

/**
 * "missing": no retained event for this source ID (or an unreadable result).
 * The caller must have validated the ID with isSourceId first.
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
    return { status: "ok", data: parseSourceProfile(data) };
  } catch {
    return { status: "error" };
  }
}

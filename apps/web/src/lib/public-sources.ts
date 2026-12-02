// Public source profiles (ADR-030).
//
// Reads the public_sources / public_source_profiles views with the anon key and
// re-validates every row. The views already apply the publication rules
// (one-hour delay, hour-precision times, k-eligible HTTP paths only, country
// and network type only); this module never widens them. Paths and event types
// are attacker-influenced text: pages render them as plain text only.

import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import {
  confidence,
  count,
  isSourceId,
  nullableText,
  port,
  shortText,
  SOURCE_ID_RE,
  SOURCE_LIST_LIMIT,
  timestamp,
  type SourceRead,
  type SourceWindowDays,
} from "./admin-sources.ts";

export const PublicSourceRowSchema = z.object({
  source_id: z.string().regex(SOURCE_ID_RE),
  first_seen: timestamp,
  last_seen: timestamp,
  active_days: count,
  event_count: count,
  service_count: count,
  protocols: z.array(z.string().max(16)).max(16),
  dst_ports: z.array(port).max(65535),
  candidate_cve_event_count: count,
  src_country: nullableText,
  src_network_type: nullableText,
});

export type PublicSourceRow = z.infer<typeof PublicSourceRowSchema>;

export const PublicSourceProfileSchema = z.object({
  source_id: z.string().regex(SOURCE_ID_RE),
  source_hash_count: count,
  first_seen: timestamp,
  last_seen: timestamp,
  event_count: count,
  active_days: count,
  service_count: count,
  /** Distinct CVEs; candidate_cves lists at most 50 (CVE, match type) rows. */
  candidate_cve_count: count,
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
        /** NULL: a path sent by fewer than 3 distinct sources (not published). */
        path: nullableText,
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
        src_network_type: nullableText,
        event_count: count,
        first_seen: timestamp,
        last_seen: timestamp,
      }),
    )
    .max(20),
});

export type PublicSourceProfile = z.infer<typeof PublicSourceProfileSchema>;

const LIST_COLUMNS =
  "source_id, first_seen, last_seen, active_days, event_count, service_count, protocols, dst_ports, candidate_cve_event_count, src_country, src_network_type";

/**
 * Valid rows, or null when the payload is unreadable: not an array, or a
 * non-empty array without a single valid row. An empty array is an empty window.
 */
export function parsePublicSourceList(rows: unknown): PublicSourceRow[] | null {
  if (!Array.isArray(rows)) return null;
  const parsed: PublicSourceRow[] = [];
  for (const row of rows) {
    const result = PublicSourceRowSchema.safeParse(row);
    if (result.success) parsed.push(result.data);
  }
  return rows.length > 0 && parsed.length === 0 ? null : parsed;
}

/** "absent" when no row matched; "invalid" when the profile fails validation. */
export function parsePublicSourceProfile(
  row: unknown,
): { kind: "profile"; profile: PublicSourceProfile } | { kind: "absent" } | { kind: "invalid" } {
  if (row === null || row === undefined) return { kind: "absent" };
  if (typeof row !== "object" || !("profile" in row)) return { kind: "invalid" };
  const result = PublicSourceProfileSchema.safeParse((row as { profile: unknown }).profile);
  return result.success ? { kind: "profile", profile: result.data } : { kind: "invalid" };
}

export async function fetchPublicSourceList(
  client: SupabaseClient,
  days: SourceWindowDays,
  limit = SOURCE_LIST_LIMIT,
): Promise<SourceRead<PublicSourceRow[]>> {
  try {
    const { data, error } = await client
      .from("public_sources")
      .select(LIST_COLUMNS)
      .eq("window_days", days)
      .order("event_count", { ascending: false })
      .order("last_seen", { ascending: false })
      .order("source_id", { ascending: true })
      .limit(limit);
    if (error) return { status: "error" };
    const rows = parsePublicSourceList(data);
    return rows === null ? { status: "error" } : { status: "ok", data: rows };
  } catch {
    return { status: "error" };
  }
}

/**
 * data null: no publishable retained event for this source ID. A read error or
 * an unreadable payload is status "error". Invalid IDs never reach the database.
 */
export async function fetchPublicSourceProfile(
  client: SupabaseClient,
  sourceId: string,
): Promise<SourceRead<PublicSourceProfile | null>> {
  if (!isSourceId(sourceId)) return { status: "error" };
  try {
    const { data, error } = await client
      .from("public_source_profiles")
      .select("profile")
      .eq("source_id", sourceId)
      .maybeSingle();
    if (error) return { status: "error" };
    const parsed = parsePublicSourceProfile(data);
    if (parsed.kind === "invalid") return { status: "error" };
    return { status: "ok", data: parsed.kind === "profile" ? parsed.profile : null };
  } catch {
    return { status: "error" };
  }
}

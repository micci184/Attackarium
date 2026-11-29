// Supabase Edge Function entrypoint: authenticated, replay-resistant sensor ingest.
// Deploy only with server-managed secrets (SUPABASE_SERVICE_ROLE_KEY,
// INGEST_SENSOR_SECRETS_JSON, IP_HASH_SALT). Never expose these secrets to
// sensors or browsers.

import { createClient } from "jsr:@supabase/supabase-js@2";
import {
  type CommitBatchResult,
  handleIngestRequest,
  type IngestConfig,
  type IngestRepository,
} from "./core.ts";
import type { GeoipRelease } from "../_shared/geoip/refresh.ts";
import { SupabaseGeoipRepository } from "../_shared/geoip/supabase-repo.ts";

// The newest release changes once a month; re-read it at most every 10 minutes
// per isolate so ordinary batches add no extra query.
const GEOIP_RELEASE_CACHE_MS = 10 * 60_000;
let geoipReleaseCache: { atMs: number; release: GeoipRelease | null } | null = null;
// A shipper that keeps failing to update is offered the release on every
// batch; reuse a signed URL for half its lifetime instead of signing each time.
const signedUrlCache = new Map<string, { atMs: number; url: string }>();

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function loadConfig(): IngestConfig {
  const rawSecrets = Deno.env.get("INGEST_SENSOR_SECRETS_JSON") ?? "{}";
  let sensorSecrets: Record<string, string> = {};
  try {
    const parsed = JSON.parse(rawSecrets);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      sensorSecrets = Object.fromEntries(
        Object.entries(parsed).filter(
          (entry): entry is [string, string] =>
            typeof entry[0] === "string" &&
            typeof entry[1] === "string" &&
            entry[1].length >= 16,
        ),
      );
    }
  } catch {
    sensorSecrets = {};
  }

  const ipHashSalt = (Deno.env.get("IP_HASH_SALT") ?? "").trim();

  // Fail closed when IP_HASH_SALT is missing or weak so deployments cannot
  // silently fall back to unhashed IP handling.
  if (ipHashSalt.length < 16) {
    throw new Error("IP_HASH_SALT must be configured with at least 16 characters");
  }

  return {
    sensorSecrets,
    maxSkewSeconds: parsePositiveInt(Deno.env.get("INGEST_MAX_SKEW_SECONDS"), 300),
    maxBodyBytes: parsePositiveInt(Deno.env.get("INGEST_MAX_BODY_BYTES"), 262_144),
    maxBatchEvents: parsePositiveInt(Deno.env.get("INGEST_MAX_BATCH_EVENTS"), 100),
    rateLimitPerMinute: parsePositiveInt(Deno.env.get("INGEST_RATE_LIMIT_PER_MINUTE"), 60),
    ipHashSalt,
  };
}

function createSupabaseRepository(): IngestRepository {
  const url = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !serviceRoleKey) {
    throw new Error("Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY");
  }

  const supabase = createClient(url, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const geoip = new SupabaseGeoipRepository(url, serviceRoleKey, fetch);

  return {
    async commitBatch(params): Promise<CommitBatchResult> {
      const { data, error } = await supabase.rpc("commit_ingest_batch", {
        p_sensor_id: params.sensorId,
        p_request_id: params.requestId,
        p_received_at: params.receivedAtIso,
        p_expires_at: params.expiresAtIso,
        p_rate_limit: params.rateLimitPerMinute,
        p_events: params.events,
      });

      if (error) {
        throw new Error(`commit_ingest_batch failed: ${error.code ?? "db_error"}`);
      }

      const row = Array.isArray(data) ? data[0] : data;
      const status = row?.status;
      if (status === "replayed") return { status: "replayed" };
      if (status === "rate_limited") return { status: "rate_limited" };
      if (status === "unknown_sensor") return { status: "unknown_sensor" };
      if (status === "ok") {
        return {
          status: "ok",
          inserted: typeof row?.inserted_count === "number" ? row.inserted_count : 0,
        };
      }
      throw new Error("Unexpected response from commit_ingest_batch");
    },
    async recordSensorOverload(params): Promise<void> {
      const { error } = await supabase.rpc("record_sensor_overload", {
        p_sensor_id: params.sensorId,
        p_rejected: params.rejected,
        p_deadline_cut: params.deadlineCut,
        p_window_start: params.windowStartIso,
        p_window_end: params.windowEndIso,
      });
      if (error) {
        throw new Error(`record_sensor_overload failed: ${error.code ?? "db_error"}`);
      }
    },
    async recordSensorStatus(params): Promise<void> {
      const { error } = await supabase.rpc("record_sensor_patch_status", {
        p_sensor_id: params.sensorId,
        p_patch_last_success_at: params.patchLastSuccessAtIso,
        p_received_at: params.receivedAtIso,
      });
      if (error) {
        throw new Error(`record_sensor_patch_status failed: ${error.code ?? "db_error"}`);
      }
    },
    async recordSensorHostHealth(params): Promise<void> {
      const { error } = await supabase.rpc("record_sensor_host_health", {
        p_sensor_id: params.sensorId,
        p_received_at: params.receivedAtIso,
        p_spool_utilization: params.health.spoolUtilization,
        p_opencanary_last_start_at: params.health.opencanaryLastStartAt,
        p_opencanary_starts_24h: params.health.opencanaryStarts24h,
        p_opencanary_failed_modules: params.health.opencanaryFailedModules,
        p_decoy_ports_missing: params.health.decoyPortsMissing,
      });
      if (error) {
        throw new Error(`record_sensor_host_health failed: ${error.code ?? "db_error"}`);
      }
    },
    async recordSensorGeoip(params): Promise<void> {
      const { error } = await supabase.rpc("record_sensor_geoip", {
        p_sensor_id: params.sensorId,
        p_received_at: params.receivedAtIso,
        p_version: params.version,
      });
      if (error) {
        throw new Error(`record_sensor_geoip failed: ${error.code ?? "db_error"}`);
      }
    },
    async latestGeoipRelease(): Promise<GeoipRelease | null> {
      const nowMs = Date.now();
      if (geoipReleaseCache && nowMs - geoipReleaseCache.atMs < GEOIP_RELEASE_CACHE_MS) {
        return geoipReleaseCache.release;
      }
      const release = await geoip.latestRelease();
      geoipReleaseCache = { atMs: nowMs, release };
      return release;
    },
    async signGeoipObject(object, expiresInSeconds): Promise<string> {
      const nowMs = Date.now();
      const cached = signedUrlCache.get(object);
      if (cached && nowMs - cached.atMs < (expiresInSeconds * 1000) / 2) return cached.url;
      const url = await geoip.signObject(object, expiresInSeconds);
      if (signedUrlCache.size > 16) signedUrlCache.clear();
      signedUrlCache.set(object, { atMs: nowMs, url });
      return url;
    },
  };
}

Deno.serve(async (request: Request) => {
  try {
    const config = loadConfig();
    const repo = createSupabaseRepository();
    return await handleIngestRequest(request, config, repo);
  } catch (err) {
    console.error("Ingest handler failed:", err instanceof Error ? err.message : "unknown");
    return new Response(JSON.stringify({ error: "Internal ingest error" }), {
      status: 500,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    });
  }
});

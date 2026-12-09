# Data model and lifecycle

PostgreSQL schema specification for Sweeetpot (initial migrations checked into
`supabase/migrations/`; **not yet applied to a hosted production database**).
All timestamps are `timestamptz` UTC; UI converts to JST for display.
The first operator-managed sensor is planned for AWS **`us-east-1` (N. Virginia)**
(ADR-018). `sensors.region` is the label stored for that sensor.

## Tables

### Phase 1 — Core observation & aggregation tables

| Table | Core fields | Constraints / notes |
| --- | --- | --- |
| `sensors` | `id`, `name`, `type`, `region`, `is_active`, `last_heartbeat_at`, `created_at` (Phase 1 ext: `monitored_services`, `last_error_at`, `last_error_summary`; #94: `last_patch_success_at`, operator-only, written by `record_sensor_patch_status` and not in `public_sensors`; #32: `host_health_reported_at`, `spool_utilization`, `opencanary_last_start_at`, `opencanary_starts_24h`, `opencanary_failed_modules`, `decoy_ports_missing`, operator-only, written by `record_sensor_host_health` and not in `public_sensors`; #113: `geoip_version`, `geoip_reported_at`, operator-only, written by `record_sensor_geoip`) | No API secret stored in any public column |
| `attack_events` | `id`, `sensor_id`, `observed_at`, `received_at`, `protocol`, `dst_port`, `event_type`, `attack_category` (Phase 1 ext), `src_ip_hash`, `src_country`, `src_asn`, `src_as_org`, `src_network_type`, `network_type_version`, `enrichment_source`, `enrichment_db_version` (#113), `http_method`, `http_path_redacted`, `fingerprint`, `metadata` | `id` stable UUID for idempotent upsert; `sensor_id` FK. No `src_ip` column and no `raw_object_key`. `src_ip_hash`, `metadata`, and the source labels (`src_country` through `enrichment_db_version`) are PRIVATE; the public views return NULL for per-event country/ASN. OpenCanary commands are stored only as `metadata.cmd_verb` (allowlisted verb or `OTHER`) and `metadata.cmd_length`, never as raw command text. Client IP headers such as `X-Forwarded-For` are never kept in `metadata.headers`. The HTTP `Host` header value is never kept (for IP-direct scans it is the sensor's own public address); only `metadata.host_kind` (`ip_literal`, `hostname`, or `absent`) is stored |
| `daily_stats` | `date_utc`, `sensor_id`, `protocol`, `event_type`, `event_count`, `unique_source_count`, `updated_at` | Composite primary key; long-term aggregates only |
| `event_aggregates` (Phase 1 ext) | `bucket_start`, `granularity` (`hour` / `day`), `sensor_id`, `protocol`, `attack_category`, `event_count`, `unique_source_count` | Supports 24h/7d/30d trends and day-over-day comparison without scanning raw events |
| `observed_patterns` (Phase 1 ext) | `pattern_type` (`http_path` / `signature` / `attack_category`), `pattern_key`, `protocol`, `first_seen_at`, `last_seen_at`, `total_count` | Tracks representative HTTP paths and attack patterns. Lifetime values are derived from `pattern_daily_counts` |
| `pattern_daily_counts` (Phase 1 ext) | `date_utc`, `pattern_type`, `pattern_key`, `protocol`, `first_seen_at`, `last_seen_at`, `event_count` | PRIVATE. Per-day pattern counts kept after detail retention, so pattern totals stay exact |
| `signature_daily_counts` (#84) | `date_utc`, `rule_id`, `rule_version`, `classification`, `cve_id` (`''` = technique-only), `protocol`, `event_count`, `unique_source_count`, `first_seen_at`, `last_seen_at` | PRIVATE. Detections per observed UTC day, rule version, candidate CVE, and protocol (distinct events and sources), kept after detail retention so rule and candidate-CVE history outlives the 30-day event window. `rule_version` is part of the key so rule changes are not read as trends. Rebuilt for the trailing rollup window (UTC calendar days) by `rollup_signature_daily_counts()` inside the 15-minute maintenance; the migration backfilled from the oldest stored event with `rebuild_signature_daily_counts(NULL, now())`, which never deletes days whose events were already pruned. Public through `public_signature_daily_counts` (day granularity, `cve_id` NULL for technique-only rules, no first/last seen times). Candidate hypotheses, not proof of exploitation |
| `source_context_daily_counts` (#113 A5) | `date_utc`, `dimension` (`country` / `asn` / `network_type`), `dimension_key` (`unknown` = no label), `as_org` (ASN rows: most frequent label that day), `event_count`, `unique_source_count` | PRIVATE. Events and distinct sources per observed UTC day by source label; no address, hash, or per-source row. Rebuilt for the trailing rollup window by `rollup_source_context()` in the hourly full maintenance run (backfilled once from the oldest stored event) and retained long-term, so source trends outlive the 30-day event window. Not public yet |
| `source_context_daily_sources` (#113 A5) | `date_utc`, `dimension`, `dimension_key`, `src_ip_hash` (NULL for hashless events), `as_org`, `event_count` | PRIVATE (RLS forced, `service_role` only). One row per UTC day, key, source, and AS organization. Rebuilt with `source_context_daily_counts` for the rollup window (and from 8 days before the last refresh, or the whole 31 days when there is none, so late and in-flight events still reach the windows after a maintenance gap), and pruned after 31 days. `refresh_source_context_daily_sources(from_date, now)` rewrites it without touching the frozen daily history. Holds the same keyed hash as `attack_events` and nothing more; it exists so the windows never scan 30 days of events on each maintenance run |
| `source_context_window_counts` (#113 A5) | `window_days` (1 / 7 / 30), `window_start`, `window_end` (exclusive), `dimension`, `dimension_key`, `as_org`, `event_count`, `unique_source_count` | PRIVATE. The same labels over the last 1, 7, and 30 complete UTC days, counted from `source_context_daily_sources` (distinct sources cannot be summed across days, so the per-day source set is kept instead of re-reading events). A day counts only after its last hour has passed the one-hour publication delay, so before 01:00 UTC the windows still end the day before. Two derived keys per window and dimension are computed over source identities: `other` (every key below k = 3, counted as one set, so a source seen under two small keys counts once) and `total` (every source in the window, the share denominator). Rebuilt on every full maintenance run (once per publication hour on the schedule). Public only through `public_source_context` |
| `public_source_context` (#113 A5, view) | Same columns as `source_context_window_counts` without `updated_at` | PUBLIC (`anon`, `authenticated`), `security_barrier`. Only keys with at least k = 3 distinct sources, plus the `other` and `total` rows. Labels are DB-IP Lite estimates (CC BY 4.0, attribution shown on the dashboard) and describe the network, not the actor. The dashboard and the Remote MCP tools read it through the same view model |
| `source_window_snapshot` | `window_days`, `source_id`, `window_end`, the `public_sources` columns, `behavior` | PRIVATE (RLS forced, `service_role` only). One row per source per 1 / 7 / 30-day window ending at the publication cutoff. `rebuild_source_window_snapshot()` replaces it in the full observation maintenance run, once per publication hour, so public reads never scan `attack_events` |
| `observation_rollup_state` | `id` (always `true`), `public_cutoff`, `updated_at` | PRIVATE (RLS forced, `service_role` only). One row: the publication cutoff of the last full scheduled rollup. `run_scheduled_observation_maintenance()` reads it to rebuild publication-bound rollups once per cutoff |
| `public_sources` (ADR-030, view) | `window_days` (1 / 7 / 30), `source_id`, `first_seen`, `last_seen`, `active_days`, `event_count`, `service_count`, `protocols`, `dst_ports`, `candidate_cve_event_count`, `src_country`, `src_network_type`, `window_end` | PUBLIC (`anon`, `authenticated`), `security_barrier`. One row per source ID (16-hex prefix of `src_ip_hash`) per window of elapsed hours ending at the publication cutoff. Hour-precision times; latest country and network type only (no ASN / AS organization). Reads `source_window_snapshot`; `window_end` is the cutoff that snapshot was built for |
| `public_source_profiles` (ADR-030, view) | `source_id`, `profile` (jsonb: summary, daily counts, services, event types, HTTP paths, candidate CVEs, country / network type history) | PUBLIC (`anon`, `authenticated`), `security_barrier`. Every publishable retained event of one source; readers filter by `source_id` (pushed down to the source-ID index). Hour-precision times; HTTP paths only when k-eligible in `public_pattern_eligibility`, other paths NULL |
| `public_source_behavior_summary` (ADR-030, view) | `window_days` (1 / 7 / 30), `dimension` (`behavior` / `persistence` / `breadth` / `volume`), `bucket`, `source_count`, `event_count`, `window_end` | PUBLIC (`anon`, `authenticated`), `security_barrier`. Counts of the sources in `public_sources` per bucket: the strongest behavior each showed (candidate CVE, web attack, credential, path probe, scan or other; exclusive), distinct UTC days, distinct services, and event volume. No source ID, time, path, or label. Empty buckets are absent. Reads `source_window_snapshot` |
| `public_pattern_eligibility` (#88) | `pattern_type` (`http_path`), `pattern_key`, `protocol`, `unique_source_count`, `crossed_at`, `last_seen_at` | PRIVATE. HTTP paths seen from at least k = 3 distinct sources in the rolling 30-day window, rebuilt by `rollup_public_pattern_eligibility()` in the hourly full maintenance run. `crossed_at` is when the k-th source first sent the path. Never pruned or revoked. Public views publish a path (and an `http_path` pattern, with `unique_source_count`) only when it is listed here |
| `sensor_status_events` (Phase 1 ext) | `id`, `sensor_id`, `status` (`healthy` / `degraded` / `offline` / `error`), `started_at`, `ended_at`, `summary` | Records collection outages so UI separates zero-traffic periods from coverage gaps |
| `ingest_receipts` | `sensor_id`, `request_id`, `received_at`, `expires_at` | Bounded anti-replay nonce & atomic per-sensor sliding-window rate-limit store |

### Phase 2 — Vulnerability context, reports, Remote MCP & Admin tables

| Table | Core fields | Constraints / notes |
| --- | --- | --- |
| `detections` | `id`, `event_id`, `rule_id`, `rule_version`, `classification`, `confidence`, `evidence_redacted`, `created_at` | Evidence must point to an observed indicator and location. `jobs/cve-matching` writes these rows from the collector catalog |
| `vulnerabilities` | `cve_id`, `description`, `vendor`, `product`, `published_at`, `cvss_score`, `cvss_vector`, `kev_present`, `kev_added_at`, `kev_updated_at`, `epss_score`, `epss_percentile`, `epss_date`, `source_updated_at` | Current EPSS is a vulnerability-level dated forecast, not per-event exploit proof. `kev_added_at` is when CISA added the CVE; `kev_updated_at` is the last catalog sync |
| `epss_daily_scores` | `cve_id`, `score_date`, `epss_score`, `epss_percentile` | Primary key `(cve_id, score_date)`. One FIRST EPSS score per tracked CVE per date. Tracked means the KEV catalog plus CVEs already stored, not the full EPSS universe. Public view includes a row only when that CVE has an observation match |
| `event_cve_matches` | `event_id`, `cve_id`, `detection_id`, `match_type`, `confidence`, `reason`, `evaluated_at` | Unique `(event_id, cve_id, detection_id)`; candidate hypothesis only. `evaluated_at` is the last evaluation time; `created_at` stays the insert time. **Time series and "recent" counts use the matched event's `observed_at`** (exposed by `public_event_cve_matches`), never `created_at`/`evaluated_at`, so re-evaluating old events cannot inflate recent observations (#84) |
| `daily_reports` | `id`, `date_utc`, `status`, `summary_md`, `x_post_draft`, `model_id`, `prompt_version`, `source_window_start`, `source_window_end`, `reviewed_at` | `draft` / `reviewed` / `rejected` / `published`; only `published` exposed via public view |
| `user_mcp_entitlements` (Phase 2) | `user_id`, `terms_accepted_at`, `terms_version`, `mcp_enabled`, `is_suspended`, `updated_at` | Minimal authz state ONLY. `accept_mcp_terms` records Terms acceptance and cannot change `mcp_enabled` or `is_suspended`. Never duplicate Supabase Auth emails/profiles or store PII |
| `mcp_usage_buckets` (Phase 2) | `bucket_start`, `granularity`, `request_kind`, `tool_name`, `call_count`, `success_count`, `error_count`, `auth_failure_count`, `rate_limited_count`, `total_latency_ms`, `active_user_count` | Admin-only aggregates. `request_kind` is `initialize` (empty `tool_name`) or `tool_call` (one of the 3 tools). Average latency is `total_latency_ms / call_count`. `auth_failure_count` counts only requests with a verified JWT that fail a later gate (Terms, entitlement, suspension, consent); missing or invalid tokens return 401 without any database write, so anonymous traffic cannot add rows. **Never store prompts, arguments, tokens, or user ids** |
| `mcp_rate_limit_windows` (Phase 2) | `user_id`, `window_start`, `request_count`, `expires_at` | Short-lived per-user counters. Invisible to `anon` and `authenticated` |
| `admin_audit_logs` (Phase 2) | `id`, `actor_user_id`, `action`, `target_type`, `target_id`, `metadata`, `created_at` | Append-only operator audit log. Triggers reject update, delete, and truncate for every role. `metadata` is at most 2 KB. Never publicly readable |
| `ops_alert_state` (#32) | `alert_key`, `active`, `since`, `last_notified_at`, `updated_at` | Operator-only notification state of the scheduled Slack alert job: one row per alert key that was ever active. No sensor data, IPs, or secrets. RLS enabled with no policies; only `service_role` has grants. `ops_database_size_bytes()` (service_role only) feeds the storage alert |
| `ops_alerts_lease` (#32) | `id` (always 1), `holder`, `expires_at` | Operator-only single-runner lease for the ops-alerts Edge Function (`ops_alerts_acquire_lease` / `ops_alerts_release_lease`, 10 to 600 s, expires on its own) so overlapping runs do not post the same alert while a run finishes within its 120 s lease (each request times out after 20 s, so a run normally ends within about 80 s); there is no fencing token, so a run that outlived its lease could overlap the next one. RLS enabled, `service_role` only |

## Data minimization and breach blast-radius reduction

- Do not collect app-specific user profile fields (name, address, phone number).
- Do not duplicate Supabase Auth user attributes (such as email) into application tables.
  Note that Google/GitHub login inherently stores account metadata (e.g., email) inside
  Supabase Auth itself; do not promise "zero personal data".
- Never store MCP user prompts/questions, OAuth access/refresh tokens, raw attack payloads,
  or plaintext credentials in analytics or public-facing tables.
- Protect against both **data leakage** and **data tampering** via default-deny RLS,
  `security_barrier = true` on all public views, atomic `SECURITY INVOKER` ingest RPCs,
  least-privilege server credentials, strict write paths, and append-only audit logs.

Supabase does not store raw source IPs, raw HTTP bodies, passwords, or
`Authorization` / `Cookie` values (ADR-022).

`src_ip_hash` is a keyed HMAC-SHA256 of the source address, using server-side
`IP_HASH_SALT` (at least 16 characters). It exists so unique-source counts and
repeat-source comparisons work after the address is discarded. It is not on any
public view. The salt stays in the ingest secret store, not on the sensor. A
hash without the salt does not reveal the address. A hash **with** the salt can
be checked against a guessed address, so the salt is a secret and the hash is
retained only as long as the sanitized event (at least 30 days). Daily aggregates
store counts, not hashes.

`src_country`, `src_asn` (`AS<number>`), and `src_as_org` are meant to be
derived on the sensor from a local DB-IP Lite database before the event is
sent (ADR-029, #113). The migration and ingest accept and store them; the
shipper lookup is a separate change, and until it is deployed new events stay
unlabeled. The address itself is still discarded at ingest after the HMAC.
`enrichment_source` and `enrichment_db_version` record which database release
produced the labels (NULL = not enriched). `src_network_type` (`cloud`,
`hosting`, `unclassified`) comes from a short versioned ASN list at ingest
(`network_type_version`); `unclassified` only means "not a listed cloud or
hosting network". The labels describe the network, not the actor, and are not
published per event (#88). They are public as k-thresholded counts of
distinct sources over complete UTC days (`public_source_context`, #113 A5),
and, since ADR-030, country and network type (not ASN or AS organization) per
source ID without a threshold (`public_sources`, `public_source_profiles`). `geoip_releases` (operator-only, RLS on, no
policies) lists the validated monthly database files kept in the private
`geoip` Storage bucket.

**Operator-only source profiles (#113 Phase A2).** `admin_source_list(p_now,
p_days, p_limit)` and `admin_source_profile(p_source_id)` summarize source
behavior from `src_ip_hash` for the Admin Console (`/admin/sources`): first/last
seen, active UTC days, protocols and ports, event types, redacted HTTP paths,
candidate-CVE matches, and label history. They are `SECURITY INVOKER`
functions with an empty `search_path`, executable by `service_role` only (tests
deny `anon` and `authenticated`). No table is added: profiles are computed from
retained events, so they end with the 30-day event retention. A salt rotation
gives new observations new source IDs; profiles of the old IDs stay readable
until retention prunes their events. A source is addressed by its **source ID**, the first 16 hex
characters of `src_ip_hash`; the full hash is never returned. Like the hash, a
source ID can confirm a guessed address only together with `IP_HASH_SALT`,
which stays in the ingest secret store. Every list and profile view writes an
`admin_audit_logs` entry (`source.list.view`, `source.profile.view` with the
source ID) before any data is read.

**Public source profiles (ADR-030).** `public_sources` and
`public_source_profiles` publish the same per-source behavior under the public
rules: only events past the one-hour publication delay, times truncated to the
UTC hour, k-eligible HTTP paths only, and country / network type labels only.
The operator functions above keep the unrestricted view (exact times, every
redacted path, ASN and AS organization, enrichment versions).
`public_source_behavior_summary` folds the same sources into bucket counts
(behavior, days active, services, events) for `/sources`; it publishes nothing
the per-source views do not.

The sensor spool may still contain `src_ip` until ingest acknowledges the batch
or 24 hours pass, because hashing happens where the salt lives. Credentials and
raw bodies are removed before that spool write. There is no `INGEST_ALLOW_RAW_IP`
switch.

## Indexes

- `attack_events(observed_at DESC)`, `(sensor_id, observed_at DESC)`, `(protocol, observed_at DESC)`, `(dst_port, observed_at DESC)`.
- Unique `attack_events(id)` to support idempotent upsert.
- `attack_events((date_trunc('hour', observed_at at time zone 'UTC') at time zone 'UTC')) INCLUDE (observed_at, protocol, attack_category)`: the UTC hour that `public_events` publishes as `observed_at`, so bounded public reads (last 24 or 48 hours, the first observed day) are index range scans and their exact counts are index-only scans instead of scans of every retained event. `attack_events` sets `autovacuum_vacuum_insert_scale_factor = 0.02` so autovacuum runs after a few thousand inserts and keeps the visibility map current; otherwise those index-only scans fetch heap rows for every page written since the last vacuum.
- `detections(event_id)`, `(rule_id, created_at DESC)`, and `event_cve_matches(cve_id)`, `(event_id)`, `(detection_id)`.
- `epss_daily_scores` primary key `(cve_id, score_date)` also indexes the foreign key to `vulnerabilities`; `epss_daily_scores(score_date DESC)` supports date-range and retention queries.
- `daily_stats(date_utc DESC)`, `(sensor_id, date_utc DESC)`.
- `ingest_receipts(expires_at)`, `(sensor_id, received_at DESC)`.
- `attack_events((left(src_ip_hash, 16)), observed_at DESC) WHERE src_ip_hash IS NOT NULL` for operator source profiles (#113 A2).
- Phase 1 extension indexes: `attack_events(attack_category, observed_at DESC) WHERE attack_category IS NOT NULL`, `event_aggregates(granularity, bucket_start DESC)` plus `sensor_id`, `observed_patterns(pattern_type, last_seen_at DESC)`, `sensor_status_events(sensor_id, started_at DESC)`.
- Phase 2 indexes: `mcp_usage_buckets(granularity, bucket_start DESC)`, `mcp_rate_limit_windows(expires_at)`, `admin_audit_logs(created_at DESC)`, `admin_audit_logs(actor_user_id, created_at DESC)`. `user_mcp_entitlements(user_id)` is the primary key used by the own-row policy.

## Access model

- Sensor: only per-sensor signed HTTPS ingestion, **no direct database credentials**.
- Ingest Edge Function: server-side `service_role` in managed secrets calling atomic `public.commit_ingest_batch(...)`.
- Background jobs: server-side only, no public write access.
- Anonymous & general authenticated readers: **only** approved `security_barrier` public views/aggregates. Since #88 those views publish event, detection, and match times at hour precision about one hour after the hour closes, HTTP paths only once 3 distinct sources sent them, no `http-*` fingerprints, no per-event country/ASN, and no `last_event_at` / `last_error_at` (see `docs/SECURITY.md`). `public_cve_events` (#84) is `public_events` plus `cve_id` (one row per event and candidate CVE) for `/events?cve=...`; it exposes no column beyond `public_events`.
- Default-deny RLS (`ENABLE` + `FORCE` + `REVOKE ALL`) on all base tables, tested for both `anon` and `authenticated` roles.
- Do not create an AWS S3 bucket or a Supabase Storage bucket for raw payloads.

## Retention and backups (configurable by cost and volume)

1. **Daily and hourly aggregates (`daily_stats`, `event_aggregates`, `observed_patterns`, `pattern_daily_counts`, `signature_daily_counts`, `source_context_daily_counts`, `sensor_status_events`):**
   Keep for **at least 1 year**. Prefer these over raw detail when the database nears its quota.
2. **Sanitized events (`attack_events`, including `src_ip_hash`):**
   Keep for **at least 30 days**. `source_context_daily_sources` keeps the same hash per day for 31 days. Shorten this window first if storage fills, and do not go below 30 days without a new decision. `prune_observation_retention` rejects a shorter window and deletes only whole UTC days older than the cutoff.
3. **EC2 raw logs:** OpenCanary JSONL and the collector JSONL are deleted within **24 hours**. The SQLite spool keeps undelivered sanitized-plus-transient-IP events only until delivery, the byte cap, or 24 hours.
4. **Anti-replay nonces (`ingest_receipts`):** expire on the existing receipt TTL. The same job deletes receipts whose `expires_at` has passed. They are not an archive.
5. **Rollup job (`run_observation_maintenance`):** rebuilds the most recent UTC days (8 by default, at most 30) from stored events, then prunes. Rerunning it gives the same counts. Days older than the window are never rewritten, so their buckets and pattern totals survive pruning, and a stray old event cannot overwrite them. After an outage longer than the window, run once with a wider window (up to 30 days) to catch up. Rollup and pruning take the same advisory lock. The run also rebuilds `source_window_snapshot` and the source-context windows, which read only the per-day source set. The 15-minute `pg_cron` entry point (`run_scheduled_observation_maintenance`) runs this full rebuild only when the publication cutoff (start of the previous UTC hour) has advanced past the cutoff recorded in `observation_rollup_state`, so publication-bound rollups are rebuilt once per hour. Its other runs sync coverage gaps, rebuild `event_aggregates`, `daily_stats`, and `signature_daily_counts` from the start of the previous UTC day only (late deliveries older than that wait for the next full run, at most one hour later), and prune. A failed full run rolls back the recorded cutoff, so the next run retries it; calling `run_observation_maintenance` directly always rebuilds everything. `observed_patterns` rows are rewritten only when their totals change. There is no raw-payload sample store to clean up.
6. **Backups:** MVP does not add S3, a second database, or an archive pipeline. Postgres is the durable store. Deferring an independent backup means a Postgres failure can lose observation history; record that risk in the runbook and revisit before treating the history as irreplaceable.
7. **Dashboard totals:** 24h / 7d / 30d counts and time series come from `event_aggregates`, `daily_stats`, `pattern_daily_counts`, and `observed_patterns`. A capped `public_events` read is a sample, not the period total. Production must not substitute mock observations when Supabase configuration is missing.
8. **Quota monitoring:** Alert before the database quota blocks ingest. There is no separate billing product beyond the single AWS Budget. `pattern_daily_counts` grows with the number of distinct redacted paths per day, so watch it first if attackers vary paths heavily.
9. **CVE evidence:** `detections` and `event_cve_matches` cascade-delete with their event. The candidate-matching job accepts that lifetime: sanitized evidence is kept only as long as the event. Keeping a separate CVE-evidence archive past event retention is deferred.

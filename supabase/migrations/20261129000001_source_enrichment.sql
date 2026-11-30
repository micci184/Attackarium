-- =============================================================================
-- Source context without storing addresses (#113 Phase A1, ADR-029)
-- =============================================================================
-- The shipper derives country, ASN, and AS organization from a local DB-IP
-- Lite database before the event is sent, and ingest derives a coarse network
-- type from the ASN. The source address is still reduced to a keyed HMAC at
-- ingest and never stored (ADR-014/022).
--
-- This migration adds:
--   - provenance and AS-organization columns on attack_events (private: the
--     public views keep returning NULL for per-event country/ASN, #88/#113),
--   - commit_ingest_batch storing them,
--   - operator-only geoip_releases (the validated monthly database files the
--     shipper may download) and the sensor's reported database version,
--   - a private Storage bucket for those files (service_role only), and
--   - a daily geoip-refresh job on the observation-jobs dispatcher.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Event columns (private base table only)
-- -----------------------------------------------------------------------------

alter table public.attack_events
  add column if not exists src_as_org text
    check (src_as_org is null or (char_length(src_as_org) between 1 and 128 and src_as_org !~ '[[:cntrl:]]')),
  add column if not exists src_network_type text
    check (src_network_type is null or src_network_type in ('cloud', 'hosting', 'unclassified')),
  add column if not exists network_type_version text
    check (network_type_version is null or network_type_version ~ '^[a-z0-9.-]{1,32}$'),
  add column if not exists enrichment_source text
    check (enrichment_source is null or enrichment_source in ('dbip-lite')),
  add column if not exists enrichment_db_version text
    check (enrichment_db_version is null or enrichment_db_version ~ '^[0-9]{4}-(0[1-9]|1[0-2])$');

comment on column public.attack_events.src_country is
  'Private. ISO 3166-1 alpha-2 country of the source, derived on the sensor before the address is discarded (enrichment_source). Never published per event.';
comment on column public.attack_events.src_asn is
  'Private. Source autonomous system as "AS<number>", derived like src_country. Never published per event.';
comment on column public.attack_events.src_as_org is
  'Private. AS organization name from the enrichment database (third-party text, sanitized at ingest). Never published per event.';
comment on column public.attack_events.src_network_type is
  'Private. cloud / hosting / unclassified, from a versioned ASN list at ingest (network_type_version). unclassified is not "residential": the list only names known cloud and hosting networks.';
comment on column public.attack_events.network_type_version is
  'Private. Version of the ASN-to-network-type list that set src_network_type.';
comment on column public.attack_events.enrichment_source is
  'Private. Database that produced src_country / src_asn / src_as_org. NULL = not enriched.';
comment on column public.attack_events.enrichment_db_version is
  'Private. Release (YYYY-MM) of the enrichment database used for this event.';

-- -----------------------------------------------------------------------------
-- commit_ingest_batch: same behavior as 20261122000002, plus the new columns
-- -----------------------------------------------------------------------------

create or replace function public.commit_ingest_batch(
  p_sensor_id text,
  p_request_id text,
  p_received_at timestamptz,
  p_expires_at timestamptz,
  p_rate_limit integer,
  p_events jsonb
)
returns table (
  status text,
  inserted_count integer
)
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_recent_count integer;
  v_inserted integer := 0;
begin
  if p_rate_limit is null or p_rate_limit < 1 then
    raise exception 'p_rate_limit must be >= 1';
  end if;

  if p_events is null or pg_catalog.jsonb_typeof(p_events) <> 'array' then
    raise exception 'p_events must be a JSON array';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext('attackarium:ingest:' || p_sensor_id)
  );

  if not exists (
    select 1
    from public.sensors s
    where s.id = p_sensor_id
  ) then
    return query select 'unknown_sensor'::text, 0;
    return;
  end if;

  if exists (
    select 1
    from public.ingest_receipts r
    where r.sensor_id = p_sensor_id
      and r.request_id = p_request_id
  ) then
    return query select 'replayed'::text, 0;
    return;
  end if;

  select pg_catalog.count(*)::integer
  into v_recent_count
  from public.ingest_receipts r
  where r.sensor_id = p_sensor_id
    and r.received_at >= (p_received_at - interval '60 seconds');

  if v_recent_count >= p_rate_limit then
    return query select 'rate_limited'::text, 0;
    return;
  end if;

  insert into public.ingest_receipts (
    sensor_id,
    request_id,
    received_at,
    expires_at
  )
  values (
    p_sensor_id,
    p_request_id,
    p_received_at,
    p_expires_at
  );

  -- src_ip and raw_object_key are ignored.
  -- suspected_cve_probe is stored only when the caller sets that exact category.
  -- Login and HTTP defaults never invent a CVE claim.
  insert into public.attack_events (
    id,
    sensor_id,
    observed_at,
    received_at,
    protocol,
    dst_port,
    event_type,
    attack_category,
    src_ip_hash,
    src_country,
    src_asn,
    src_as_org,
    src_network_type,
    network_type_version,
    enrichment_source,
    enrichment_db_version,
    http_method,
    http_path_redacted,
    fingerprint,
    metadata
  )
  select
    (ev->>'id')::uuid,
    p_sensor_id,
    (ev->>'observed_at')::timestamptz,
    p_received_at,
    ev->>'protocol',
    (ev->>'dst_port')::integer,
    ev->>'event_type',
    case
      when ev->>'attack_category' in (
        'port_scan',
        'auth_attempt',
        'http_path_probe',
        'web_attack_attempt',
        'suspected_cve_probe'
      ) then ev->>'attack_category'
      when ev->>'protocol' in ('ssh', 'telnet', 'ftp', 'mysql', 'redis') then 'auth_attempt'
      when ev->>'protocol' in ('http', 'https')
        and ev->>'event_type' = 'http_payload_probe' then 'web_attack_attempt'
      when ev->>'protocol' in ('http', 'https') then 'http_path_probe'
      else null
    end,
    nullif(ev->>'src_ip_hash', ''),
    nullif(ev->>'src_country', ''),
    nullif(ev->>'src_asn', ''),
    nullif(ev->>'src_as_org', ''),
    nullif(ev->>'src_network_type', ''),
    nullif(ev->>'network_type_version', ''),
    nullif(ev->>'enrichment_source', ''),
    nullif(ev->>'enrichment_db_version', ''),
    nullif(ev->>'http_method', ''),
    nullif(ev->>'http_path_redacted', ''),
    nullif(ev->>'fingerprint', ''),
    coalesce(ev->'metadata', '{}'::jsonb)
  from pg_catalog.jsonb_array_elements(p_events) as ev
  on conflict (id) do nothing;

  get diagnostics v_inserted = row_count;

  update public.sensors
  set last_heartbeat_at = p_received_at
  where id = p_sensor_id;

  return query select 'ok'::text, v_inserted;
end;
$$;

revoke all on function public.commit_ingest_batch(
  text,
  text,
  timestamptz,
  timestamptz,
  integer,
  jsonb
) from public, anon, authenticated;

grant execute on function public.commit_ingest_batch(
  text,
  text,
  timestamptz,
  timestamptz,
  integer,
  jsonb
) to service_role;

-- -----------------------------------------------------------------------------
-- Validated database releases (operator-only)
-- -----------------------------------------------------------------------------
-- One row per DB-IP Lite month that the geoip-refresh job downloaded, checked,
-- and stored in the private `geoip` bucket. Ingest offers the newest row to a
-- shipper that reports an older version. The files are public third-party
-- data, but the table stays service_role only like every other operator table.

create table if not exists public.geoip_releases (
  version text primary key
    check (version ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
  source text not null default 'dbip-lite'
    check (source in ('dbip-lite')),
  country_object text not null,
  country_gz_sha256 text not null check (country_gz_sha256 ~ '^[0-9a-f]{64}$'),
  country_mmdb_sha256 text not null check (country_mmdb_sha256 ~ '^[0-9a-f]{64}$'),
  country_gz_bytes integer not null check (country_gz_bytes between 1 and 67108864),
  country_build_epoch bigint not null check (country_build_epoch > 0),
  asn_object text not null,
  asn_gz_sha256 text not null check (asn_gz_sha256 ~ '^[0-9a-f]{64}$'),
  asn_mmdb_sha256 text not null check (asn_mmdb_sha256 ~ '^[0-9a-f]{64}$'),
  asn_gz_bytes integer not null check (asn_gz_bytes between 1 and 67108864),
  asn_build_epoch bigint not null check (asn_build_epoch > 0),
  fetched_at timestamptz not null default now(),
  -- Both files must belong to this release: ingest labels them with `version`.
  constraint geoip_releases_country_object_matches_version
    check (country_object = 'dbip-lite/' || version || '/country.mmdb.gz'),
  constraint geoip_releases_asn_object_matches_version
    check (asn_object = 'dbip-lite/' || version || '/asn.mmdb.gz')
);

comment on table public.geoip_releases is
  'Operator-only. Validated DB-IP Lite (CC BY 4.0) country and ASN databases stored in the private geoip bucket. The shipper downloads the newest one through a short-lived signed URL from ingest.';

alter table public.geoip_releases enable row level security;
alter table public.geoip_releases force row level security;
revoke all on table public.geoip_releases from public, anon, authenticated;
grant select, insert, update, delete on table public.geoip_releases to service_role;

-- -----------------------------------------------------------------------------
-- Sensor-reported database version (operator-only)
-- -----------------------------------------------------------------------------

alter table public.sensors
  add column if not exists geoip_version text
    check (geoip_version is null or geoip_version ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
  add column if not exists geoip_reported_at timestamptz;

comment on column public.sensors.geoip_version is
  'Operator-only. Enrichment database release (YYYY-MM) the shipper last reported loading. NULL = none loaded.';
comment on column public.sensors.geoip_reported_at is
  'Operator-only. Receive time of the latest geoip_version report. NULL = the shipper never reported one.';

-- Latest report (by receive time) wins, like record_sensor_host_health.
create or replace function public.record_sensor_geoip(
  p_sensor_id text,
  p_received_at timestamptz,
  p_version text
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if p_sensor_id is null or p_received_at is null then
    return false;
  end if;
  if p_version is not null and p_version !~ '^[0-9]{4}-(0[1-9]|1[0-2])$' then
    return false;
  end if;

  update public.sensors
  set geoip_version = p_version,
      geoip_reported_at = p_received_at
  where id = p_sensor_id
    and (geoip_reported_at is null or geoip_reported_at <= p_received_at);

  return found;
end;
$$;

revoke all on function public.record_sensor_geoip(text, timestamptz, text)
  from public, anon, authenticated;
grant execute on function public.record_sensor_geoip(text, timestamptz, text)
  to service_role;

-- -----------------------------------------------------------------------------
-- Private Storage bucket (hosted Supabase only)
-- -----------------------------------------------------------------------------
-- No storage.objects policies are created, so only service_role (which
-- bypasses RLS) can read or write. The shipper never holds a key: ingest hands
-- it a signed URL for one object that expires in minutes. Plain PostgreSQL
-- (CI) has no storage schema, so the block is skipped there.

do $bucket$
begin
  if pg_catalog.to_regclass('storage.buckets') is null then
    return;
  end if;
  insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
  values ('geoip', 'geoip', false, 67108864, array['application/gzip'])
  on conflict (id) do update
    set public = false,
        file_size_limit = excluded.file_size_limit,
        allowed_mime_types = excluded.allowed_mime_types;
end;
$bucket$;

-- -----------------------------------------------------------------------------
-- Daily refresh on the observation-jobs dispatcher
-- -----------------------------------------------------------------------------
-- Same function as 20261128000004 with 'geoip-refresh' allowed. The job checks
-- once a day and downloads only when a newer month is published, so a failed
-- month retries the next day.

create or replace function public.observation_jobs_dispatch(p_job text)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_url text;
  v_secret text;
begin
  if p_job is null or p_job not in ('cve-matching', 'threat-intel', 'geoip-refresh') then
    raise exception 'unknown observation job' using errcode = '22023';
  end if;
  if not exists (select 1 from pg_catalog.pg_extension where extname = 'pg_net')
     or not exists (select 1 from pg_catalog.pg_extension where extname = 'supabase_vault') then
    return null;
  end if;

  select ds.decrypted_secret into v_url
  from vault.decrypted_secrets ds
  where ds.name = 'ops_alerts_function_url';
  select ds.decrypted_secret into v_secret
  from vault.decrypted_secrets ds
  where ds.name = 'ops_alerts_cron_secret';

  if v_url is null or v_secret is null or pg_catalog.length(v_secret) < 32 then
    return null; -- not configured yet: do nothing
  end if;
  -- Only ever send the secret to this project's Edge Functions.
  if v_url !~ '^https://[a-z0-9]{20}\.supabase\.co/functions/v1/ops-alerts$' then
    raise exception 'ops_alerts_function_url is not an ops-alerts Edge Function URL'
      using errcode = '22023';
  end if;

  return net.http_post(
    url := pg_catalog.regexp_replace(v_url, '/ops-alerts$', '/observation-jobs'),
    body := pg_catalog.jsonb_build_object('job', p_job),
    headers := pg_catalog.jsonb_build_object(
      'Authorization', 'Bearer ' || v_secret,
      'Content-Type', 'application/json'
    ),
    -- The KEV feed, NVD lookups, and database downloads can take longer than
    -- an alert check.
    timeout_milliseconds := 120000
  );
end;
$$;

revoke all on function public.observation_jobs_dispatch(text) from public, anon, authenticated;
grant execute on function public.observation_jobs_dispatch(text) to service_role;

do $schedule$
declare
  v_jobid bigint;
begin
  if not exists (select 1 from pg_catalog.pg_extension where extname = 'pg_cron') then
    return;
  end if;

  for v_jobid in
    select job.jobid
    from cron.job as job
    where job.jobname = 'geoip-refresh'
  loop
    perform cron.unschedule(v_jobid);
  end loop;

  -- Daily, after threat-intel (08:15) and away from the ops-alerts slots.
  perform cron.schedule(
    'geoip-refresh',
    '45 8 * * *',
    $job$select public.observation_jobs_dispatch('geoip-refresh')$job$
  );
end;
$schedule$;

-- =============================================================================
-- Attackarium — rebuild publication-bound rollups once per publication hour
-- =============================================================================
-- The scheduled maintenance job runs every 15 minutes. Every run rebuilt the
-- last 8 days of patterns, the 30-day path eligibility, the source-context
-- windows, and the source snapshot, and rewrote every observed_patterns row
-- even when nothing changed. Those tables feed public views that only move
-- when the publication cutoff (start of the previous UTC hour) advances, so
-- three of the four runs each hour repeated the same work.
--
-- 1. rollup_observation_aggregates is split into rollup_event_counts
--    (event_aggregates and daily_stats, which stay current) and
--    rollup_observed_patterns (pattern_daily_counts and observed_patterns,
--    built from publishable observations only). rollup_observation_aggregates
--    still runs both, so existing callers keep the same result.
-- 2. The observed_patterns upsert skips rows whose values did not change.
-- 3. run_scheduled_observation_maintenance runs the full
--    run_observation_maintenance only when the publication cutoff has
--    advanced past the cutoff of the last full run (recorded in the private
--    observation_rollup_state row). Other runs sync coverage gaps, rebuild
--    event counts and signature daily counts, and prune. A failed full run
--    rolls back the recorded cutoff too, so the next run retries it.
--
-- run_observation_maintenance is unchanged: an operator call (or a wider
-- catch-up window) still rebuilds everything at once.

-- -----------------------------------------------------------------------------
-- Private state: cutoff of the last full scheduled rollup
-- -----------------------------------------------------------------------------
create table if not exists public.observation_rollup_state (
  id boolean primary key default true check (id),
  public_cutoff timestamptz not null,
  updated_at timestamptz not null default now()
);

comment on table public.observation_rollup_state is
  'PRIVATE. One row: the publication cutoff of the last full scheduled rollup. Lets the 15-minute job rebuild publication-bound rollups once per cutoff; never published.';

alter table public.observation_rollup_state enable row level security;
alter table public.observation_rollup_state force row level security;
revoke all on table public.observation_rollup_state from public, anon, authenticated;
grant all on table public.observation_rollup_state to service_role;

-- -----------------------------------------------------------------------------
-- Event counts: event_aggregates and daily_stats (current, not cutoff-bound)
-- -----------------------------------------------------------------------------
create or replace function public.rollup_event_counts(
  p_now timestamptz,
  p_window_days integer default 8
)
returns void
language plpgsql
set search_path = ''
as $$
declare
  v_window_start timestamptz;
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;
  if p_window_days is null or p_window_days < 8 or p_window_days > 30 then
    raise exception 'rollup window must be between 8 and 30 days' using errcode = '22023';
  end if;

  -- Serialize rollup and retention runs.
  perform pg_catalog.pg_advisory_xact_lock(8217001);

  v_window_start := pg_catalog.date_trunc(
    'day',
    (p_now - pg_catalog.make_interval(days => p_window_days)) at time zone 'UTC'
  ) at time zone 'UTC';

  delete from public.event_aggregates a
  where a.bucket_start >= v_window_start;

  delete from public.daily_stats d
  where d.date_utc >= (v_window_start at time zone 'UTC')::date;

  insert into public.event_aggregates (
    bucket_start,
    granularity,
    sensor_id,
    protocol,
    attack_category,
    event_count,
    unique_source_count,
    updated_at
  )
  select
    pg_catalog.date_trunc('hour', ae.observed_at at time zone 'UTC') at time zone 'UTC',
    'hour',
    ae.sensor_id,
    ae.protocol,
    ae.attack_category,
    pg_catalog.count(*)::bigint,
    pg_catalog.count(distinct ae.src_ip_hash)::bigint,
    p_now
  from public.attack_events ae
  where ae.observed_at >= v_window_start
    and ae.attack_category is not null
  group by 1, 3, 4, 5;

  insert into public.event_aggregates (
    bucket_start,
    granularity,
    sensor_id,
    protocol,
    attack_category,
    event_count,
    unique_source_count,
    updated_at
  )
  select
    pg_catalog.date_trunc('day', ae.observed_at at time zone 'UTC') at time zone 'UTC',
    'day',
    ae.sensor_id,
    ae.protocol,
    ae.attack_category,
    pg_catalog.count(*)::bigint,
    pg_catalog.count(distinct ae.src_ip_hash)::bigint,
    p_now
  from public.attack_events ae
  where ae.observed_at >= v_window_start
    and ae.attack_category is not null
  group by 1, 3, 4, 5;

  insert into public.daily_stats (
    date_utc,
    sensor_id,
    protocol,
    event_type,
    event_count,
    unique_source_count,
    updated_at
  )
  select
    (ae.observed_at at time zone 'UTC')::date,
    ae.sensor_id,
    ae.protocol,
    ae.event_type,
    pg_catalog.count(*)::integer,
    pg_catalog.count(distinct ae.src_ip_hash)::integer,
    p_now
  from public.attack_events ae
  where ae.observed_at >= v_window_start
  group by 1, 2, 3, 4;
end;
$$;

-- -----------------------------------------------------------------------------
-- Patterns: pattern_daily_counts and observed_patterns (publication-bound)
-- -----------------------------------------------------------------------------
create or replace function public.rollup_observed_patterns(
  p_now timestamptz,
  p_window_days integer default 8
)
returns void
language plpgsql
set search_path = ''
as $$
declare
  v_window_start timestamptz;
  v_pattern_cutoff timestamptz;
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;
  if p_window_days is null or p_window_days < 8 or p_window_days > 30 then
    raise exception 'rollup window must be between 8 and 30 days' using errcode = '22023';
  end if;

  -- Patterns feed only public_observed_patterns, so they are built from
  -- publishable observations (before the #88 publication cutoff). Counts,
  -- first seen, and last seen therefore never move before the events behind
  -- them are public.
  v_pattern_cutoff := pg_catalog.date_trunc('hour', (p_now at time zone 'UTC') - interval '1 hour') at time zone 'UTC';

  -- Serialize rollup and retention runs.
  perform pg_catalog.pg_advisory_xact_lock(8217001);

  v_window_start := pg_catalog.date_trunc(
    'day',
    (p_now - pg_catalog.make_interval(days => p_window_days)) at time zone 'UTC'
  ) at time zone 'UTC';

  delete from public.pattern_daily_counts p
  where p.date_utc >= (v_window_start at time zone 'UTC')::date;

  insert into public.pattern_daily_counts (
    date_utc,
    pattern_type,
    pattern_key,
    protocol,
    first_seen_at,
    last_seen_at,
    event_count,
    updated_at
  )
  select
    src.date_utc,
    src.pattern_type,
    src.pattern_key,
    src.protocol,
    pg_catalog.min(src.observed_at),
    pg_catalog.max(src.observed_at),
    pg_catalog.count(*)::bigint,
    p_now
  from (
    select
      (ae.observed_at at time zone 'UTC')::date as date_utc,
      'http_path'::text as pattern_type,
      ae.http_path_redacted as pattern_key,
      ae.protocol,
      ae.observed_at
    from public.attack_events ae
    where ae.observed_at >= v_window_start
      and ae.observed_at < v_pattern_cutoff
      and ae.protocol in ('http', 'https')
      and ae.http_path_redacted is not null
      and pg_catalog.char_length(ae.http_path_redacted) >= 1
    union all
    select
      (ae.observed_at at time zone 'UTC')::date,
      'signature',
      ae.fingerprint,
      ae.protocol,
      ae.observed_at
    from public.attack_events ae
    where ae.observed_at >= v_window_start
      and ae.observed_at < v_pattern_cutoff
      and ae.fingerprint is not null
      and pg_catalog.char_length(ae.fingerprint) >= 1
    union all
    select
      (ae.observed_at at time zone 'UTC')::date,
      'attack_category',
      ae.attack_category,
      ae.protocol,
      ae.observed_at
    from public.attack_events ae
    where ae.observed_at >= v_window_start
      and ae.observed_at < v_pattern_cutoff
      and ae.attack_category is not null
  ) as src
  group by src.date_utc, src.pattern_type, src.pattern_key, src.protocol;

  -- Only rows whose totals changed are written; most patterns are unchanged
  -- between runs, and rewriting them only produced dead tuples.
  insert into public.observed_patterns as o (
    pattern_type,
    pattern_key,
    protocol,
    first_seen_at,
    last_seen_at,
    total_count
  )
  select
    p.pattern_type,
    p.pattern_key,
    p.protocol,
    pg_catalog.min(p.first_seen_at),
    pg_catalog.max(p.last_seen_at),
    pg_catalog.sum(p.event_count)::bigint
  from public.pattern_daily_counts p
  group by p.pattern_type, p.pattern_key, p.protocol
  on conflict (pattern_type, pattern_key, protocol)
  do update set
    first_seen_at = excluded.first_seen_at,
    last_seen_at = excluded.last_seen_at,
    total_count = excluded.total_count
  where (o.first_seen_at, o.last_seen_at, o.total_count)
    is distinct from (excluded.first_seen_at, excluded.last_seen_at, excluded.total_count);

  -- observed_patterns is derived only from pattern_daily_counts. Drop keys
  -- with no daily rows left (for example a key whose only observations are
  -- still inside the publication delay), so no stale total or first-seen
  -- value from an earlier build survives (applies to every pattern type).
  delete from public.observed_patterns o
  where not exists (
    select 1
    from public.pattern_daily_counts p
    where p.pattern_type = o.pattern_type
      and p.pattern_key = o.pattern_key
      and p.protocol = o.protocol
  );
end;
$$;

-- -----------------------------------------------------------------------------
-- Existing entry point: same result as before (both halves, same lock)
-- -----------------------------------------------------------------------------
create or replace function public.rollup_observation_aggregates(
  p_now timestamptz,
  p_window_days integer default 8
)
returns void
language plpgsql
set search_path = ''
as $$
begin
  perform public.rollup_event_counts(p_now, p_window_days);
  perform public.rollup_observed_patterns(p_now, p_window_days);
end;
$$;

-- -----------------------------------------------------------------------------
-- Scheduled entry point: full rebuild once per publication cutoff
-- -----------------------------------------------------------------------------
create or replace function public.run_scheduled_observation_maintenance(
  p_event_retention_days integer default 30
)
returns void
language plpgsql
set search_path = ''
as $$
declare
  v_now timestamptz := pg_catalog.now();
  v_cutoff timestamptz;
  v_last_cutoff timestamptz;
begin
  if p_event_retention_days is null or p_event_retention_days < 30 then
    raise exception 'event retention must be at least 30 days' using errcode = '22023';
  end if;

  perform public.sync_sensor_coverage_gaps(v_now);

  -- Same lock as the rollups: two overlapping runs never both decide that
  -- the full rebuild is due.
  perform pg_catalog.pg_advisory_xact_lock(8217001);

  v_cutoff := pg_catalog.date_trunc('hour', (v_now at time zone 'UTC') - interval '1 hour') at time zone 'UTC';

  select s.public_cutoff
  into v_last_cutoff
  from public.observation_rollup_state s
  where s.id;

  if v_last_cutoff is null or v_last_cutoff < v_cutoff then
    perform public.run_observation_maintenance(v_now, p_event_retention_days);

    insert into public.observation_rollup_state (id, public_cutoff, updated_at)
    values (true, v_cutoff, v_now)
    on conflict (id) do update
      set public_cutoff = excluded.public_cutoff,
          updated_at = excluded.updated_at;
  else
    -- Publication-bound tables cannot change until the cutoff advances.
    -- Keep the current counts and retention up to date.
    perform public.rollup_event_counts(v_now, 8);
    perform public.rollup_signature_daily_counts(v_now, 8);
    perform public.prune_observation_retention(v_now, p_event_retention_days);
  end if;

  delete from public.mcp_rate_limit_windows
  where expires_at < v_now;
end;
$$;

-- -----------------------------------------------------------------------------
-- Comments: the source snapshot is now rebuilt once per publication hour
-- -----------------------------------------------------------------------------
comment on table public.source_window_snapshot is
  'PRIVATE. Per-source rows for the 1, 7, and 30-day windows ending at the publication cutoff, rebuilt by rebuild_source_window_snapshot() in the full maintenance run, once per publication hour on the schedule. Published only through public_sources and public_source_behavior_summary.';

comment on view public.public_sources is
  'PUBLIC (ADR-030). Sources active in the last 1, 7, or 30 days (elapsed hours) before window_end, the publication cutoff of the latest hourly snapshot, keyed by the 16-hex source ID (prefix of the keyed source hash). Hour-precision times; country and network type only. An observed source is not an identified actor.';

comment on view public.public_source_behavior_summary is
  'PUBLIC (ADR-030). Source counts per behavior, persistence, breadth, and volume bucket over the last 1, 7, or 30 days (elapsed hours) before window_end, from the latest hourly snapshot. No source ID, time, path, or label. Single-sensor observations, not Internet-wide trends.';

revoke all on function public.rollup_event_counts(timestamptz, integer)
  from public, anon, authenticated;
grant execute on function public.rollup_event_counts(timestamptz, integer) to service_role;
revoke all on function public.rollup_observed_patterns(timestamptz, integer)
  from public, anon, authenticated;
grant execute on function public.rollup_observed_patterns(timestamptz, integer) to service_role;
revoke all on function public.rollup_observation_aggregates(timestamptz, integer)
  from public, anon, authenticated;
grant execute on function public.rollup_observation_aggregates(timestamptz, integer) to service_role;
revoke all on function public.run_scheduled_observation_maintenance(integer)
  from public, anon, authenticated;
grant execute on function public.run_scheduled_observation_maintenance(integer) to service_role;

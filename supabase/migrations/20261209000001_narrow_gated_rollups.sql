-- =============================================================================
-- Sweeetpot — narrow the between-cutoff maintenance runs to recent days
-- =============================================================================
-- Since 20261208000001, three of the four maintenance runs each hour skip the
-- publication-bound rollups but still rebuild event_aggregates, daily_stats,
-- and signature_daily_counts over the full 8-day window. On production that
-- is three scans and sorts of every event from the last 8 days per run
-- (about 12-20 seconds on the shared CPU). Only recent days can change between
-- full runs, apart from late deliveries, which the next full run (at most one
-- hour later) still covers over the full 8-day window.
--
-- 1. rebuild_event_counts(p_from, p_now) rebuilds event_aggregates and
--    daily_stats from a UTC day boundary. rollup_event_counts keeps its
--    signature and 8-30 day validation and now calls it.
-- 2. run_scheduled_observation_maintenance rebuilds event counts and
--    signature daily counts only from the start of the previous UTC day on
--    runs where the publication cutoff has not advanced. Full runs are
--    unchanged.

-- -----------------------------------------------------------------------------
-- Event counts from a UTC day boundary
-- -----------------------------------------------------------------------------
create or replace function public.rebuild_event_counts(
  p_from timestamptz,
  p_now timestamptz
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;
  -- Day buckets and daily_stats rows are rebuilt whole, so the range must
  -- start on a UTC day boundary.
  if p_from is null
     or p_from <> pg_catalog.date_trunc('day', p_from at time zone 'UTC') at time zone 'UTC' then
    raise exception 'p_from must be a UTC day boundary' using errcode = '22023';
  end if;

  -- Serialize rollup and retention runs.
  perform pg_catalog.pg_advisory_xact_lock(8217001);

  delete from public.event_aggregates a
  where a.bucket_start >= p_from;

  delete from public.daily_stats d
  where d.date_utc >= (p_from at time zone 'UTC')::date;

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
  where ae.observed_at >= p_from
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
  where ae.observed_at >= p_from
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
  where ae.observed_at >= p_from
  group by 1, 2, 3, 4;
end;
$$;

-- Same signature, validation, and result as before.
create or replace function public.rollup_event_counts(
  p_now timestamptz,
  p_window_days integer default 8
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;
  if p_window_days is null or p_window_days < 8 or p_window_days > 30 then
    raise exception 'rollup window must be between 8 and 30 days' using errcode = '22023';
  end if;

  perform public.rebuild_event_counts(
    pg_catalog.date_trunc(
      'day',
      (p_now - pg_catalog.make_interval(days => p_window_days)) at time zone 'UTC'
    ) at time zone 'UTC',
    p_now
  );
end;
$$;

-- -----------------------------------------------------------------------------
-- Scheduled entry point: between-cutoff runs cover the previous UTC day on
-- -----------------------------------------------------------------------------
create or replace function public.run_scheduled_observation_maintenance(
  p_event_retention_days integer default 30
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_now timestamptz := pg_catalog.now();
  v_cutoff timestamptz;
  v_last_cutoff timestamptz;
  v_recent_date date;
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
    -- Keep the current counts up to date from the start of the previous UTC
    -- day (late deliveries older than that wait for the next full run, at
    -- most one hour later), and keep retention current.
    v_recent_date := ((v_now at time zone 'UTC') - interval '1 day')::date;
    perform public.rebuild_event_counts(v_recent_date::timestamp at time zone 'UTC', v_now);
    perform public.rebuild_signature_daily_counts(v_recent_date, v_now);
    perform public.prune_observation_retention(v_now, p_event_retention_days);
  end if;

  delete from public.mcp_rate_limit_windows
  where expires_at < v_now;
end;
$$;

revoke all on function public.rebuild_event_counts(timestamptz, timestamptz)
  from public, anon, authenticated;
grant execute on function public.rebuild_event_counts(timestamptz, timestamptz) to service_role;
revoke all on function public.rollup_event_counts(timestamptz, integer)
  from public, anon, authenticated;
grant execute on function public.rollup_event_counts(timestamptz, integer) to service_role;
revoke all on function public.run_scheduled_observation_maintenance(integer)
  from public, anon, authenticated;
grant execute on function public.run_scheduled_observation_maintenance(integer) to service_role;

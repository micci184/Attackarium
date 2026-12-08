-- Scheduled maintenance rebuilds publication-bound rollups once per
-- publication cutoff, keeps event counts current on every run, and skips
-- unchanged observed_patterns rows. Rolls back all fixtures.
\set ON_ERROR_STOP on

begin;

set local time zone 'UTC';

-- Start from no recorded cutoff.
delete from public.observation_rollup_state;

insert into public.sensors (id, name, type, region, is_active, last_heartbeat_at)
values ('sensor-sched-01', 'Scheduled Rollup Sensor', 'combined', 'us-east-1', true, now());

-- c = publication cutoff (start of the previous UTC hour); now() is fixed
-- inside the transaction, so every scheduled call sees the same cutoff.
create temporary table t_clock on commit drop as
select pg_catalog.date_trunc('hour', (now() at time zone 'UTC') - interval '1 hour') at time zone 'UTC' as c;

insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category,
  src_ip_hash, http_path_redacted
)
select v.id::uuid, 'sensor-sched-01', t.c + v.offset_, 'http', 80, 'http_probe',
  'http_path_probe', v.hash, v.path
from t_clock t
cross join (values
  ('d5000000-0000-4000-8000-000000000001', interval '-3 hours', repeat('a', 64), '/sched-stable'),
  ('d5000000-0000-4000-8000-000000000002', interval '-2 hours', repeat('b', 64), '/sched-growing')
) as v (id, offset_, hash, path);

-- 1. First scheduled run: no recorded cutoff, so the full rebuild runs and
--    records the current cutoff.
select public.run_scheduled_observation_maintenance();

do $$
declare
  v_state timestamptz;
  v_c timestamptz;
begin
  select c into v_c from t_clock;
  select public_cutoff into v_state from public.observation_rollup_state where id;
  if v_state is distinct from v_c then
    raise exception 'expected recorded cutoff %, got %', v_c, v_state;
  end if;
  if not exists (
    select 1 from public.observed_patterns
    where pattern_type = 'http_path' and pattern_key = '/sched-growing' and total_count = 1
  ) then
    raise exception 'first scheduled run did not build observed_patterns';
  end if;
end $$;

create temporary table t_rows on commit drop as
select pattern_key, ctid as row_ctid
from public.observed_patterns
where pattern_type = 'http_path' and pattern_key in ('/sched-stable', '/sched-growing');

-- 2. A new publishable event arrives inside the same cutoff hour.
insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category,
  src_ip_hash, http_path_redacted
)
select 'd5000000-0000-4000-8000-000000000003', 'sensor-sched-01', t.c - interval '2 hours',
  'http', 80, 'http_probe', 'http_path_probe', repeat('c', 64), '/sched-growing'
from t_clock t;

-- Same cutoff: the run keeps event counts current but leaves the
-- publication-bound patterns alone.
select public.run_scheduled_observation_maintenance();

do $$
declare
  v_total bigint;
  v_hour_events bigint;
begin
  select total_count into v_total
  from public.observed_patterns
  where pattern_type = 'http_path' and pattern_key = '/sched-growing';
  if v_total is distinct from 1 then
    raise exception 'patterns were rebuilt before the cutoff advanced (total %)', v_total;
  end if;

  select pg_catalog.sum(a.event_count) into v_hour_events
  from public.event_aggregates a, t_clock t
  where a.granularity = 'hour'
    and a.sensor_id = 'sensor-sched-01'
    and a.bucket_start = t.c - interval '2 hours';
  if v_hour_events is distinct from 2 then
    raise exception 'event_aggregates were not kept current (got %)', v_hour_events;
  end if;
end $$;

-- 3. The cutoff advances (simulated by moving the recorded cutoff back one
--    hour): the full rebuild runs again and picks up the new event.
update public.observation_rollup_state
set public_cutoff = public_cutoff - interval '1 hour'
where id;

select public.run_scheduled_observation_maintenance();

do $$
declare
  v_total bigint;
  v_state timestamptz;
  v_c timestamptz;
begin
  select c into v_c from t_clock;
  select total_count into v_total
  from public.observed_patterns
  where pattern_type = 'http_path' and pattern_key = '/sched-growing';
  if v_total is distinct from 2 then
    raise exception 'patterns were not rebuilt after the cutoff advanced (total %)', v_total;
  end if;

  select public_cutoff into v_state from public.observation_rollup_state where id;
  if v_state is distinct from v_c then
    raise exception 'recorded cutoff did not advance to % (got %)', v_c, v_state;
  end if;
end $$;

-- 4. Unchanged observed_patterns rows are not rewritten; changed rows are.
do $$
declare
  v_before tid;
  v_after tid;
begin
  select row_ctid into v_before from t_rows where pattern_key = '/sched-stable';
  select ctid into v_after
  from public.observed_patterns
  where pattern_type = 'http_path' and pattern_key = '/sched-stable';
  if v_before is null or v_after is null then
    raise exception 'stable observed_patterns row missing (before %, after %)', v_before, v_after;
  end if;
  if v_after <> v_before then
    raise exception 'unchanged observed_patterns row was rewritten';
  end if;

  select row_ctid into v_before from t_rows where pattern_key = '/sched-growing';
  select ctid into v_after
  from public.observed_patterns
  where pattern_type = 'http_path' and pattern_key = '/sched-growing';
  if v_before is null or v_after is null then
    raise exception 'growing observed_patterns row missing (before %, after %)', v_before, v_after;
  end if;
  if v_after = v_before then
    raise exception 'changed observed_patterns row was not rewritten';
  end if;
end $$;

-- 5. rollup_observation_aggregates still builds both halves.
insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category,
  src_ip_hash, http_path_redacted
)
select 'd5000000-0000-4000-8000-000000000004', 'sensor-sched-01', t.c - interval '2 hours',
  'http', 80, 'http_probe', 'http_path_probe', repeat('d', 64), '/sched-growing'
from t_clock t;

select public.rollup_observation_aggregates(now(), 8);

do $$
begin
  if not exists (
    select 1 from public.observed_patterns
    where pattern_type = 'http_path' and pattern_key = '/sched-growing' and total_count = 3
  ) then
    raise exception 'rollup_observation_aggregates did not rebuild patterns';
  end if;
end $$;

-- Snapshot comments describe the hourly cadence.
do $$
begin
  if exists (
    select 1
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public'
      and c.relname in ('source_window_snapshot', 'public_sources', 'public_source_behavior_summary')
      and pg_catalog.obj_description(c.oid, 'pg_class') ~ '15-minute'
  ) then
    raise exception 'a source snapshot comment still describes a 15-minute cadence';
  end if;
end $$;

-- 6. Private state and the new functions stay closed to anon/authenticated.
set local role anon;

do $$
begin
  perform count(*) from public.observation_rollup_state;
  raise exception 'anon read observation_rollup_state';
exception
  when insufficient_privilege then
    null;
end $$;

do $$
begin
  perform public.rollup_event_counts(now(), 8);
  raise exception 'anon executed rollup_event_counts';
exception
  when insufficient_privilege then
    null;
end $$;

do $$
begin
  perform public.rollup_observed_patterns(now(), 8);
  raise exception 'anon executed rollup_observed_patterns';
exception
  when insufficient_privilege then
    null;
end $$;

reset role;
set local role authenticated;

do $$
begin
  perform count(*) from public.observation_rollup_state;
  raise exception 'authenticated read observation_rollup_state';
exception
  when insufficient_privilege then
    null;
end $$;

do $$
begin
  perform public.rollup_observed_patterns(now(), 8);
  raise exception 'authenticated executed rollup_observed_patterns';
exception
  when insufficient_privilege then
    null;
end $$;

do $$
begin
  perform public.run_scheduled_observation_maintenance();
  raise exception 'authenticated executed scheduled maintenance';
exception
  when insufficient_privilege then
    null;
end $$;

reset role;

rollback;

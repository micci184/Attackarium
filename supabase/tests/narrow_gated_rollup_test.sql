-- Between-cutoff maintenance runs rebuild event counts and signature daily
-- counts only from the start of the previous UTC day; full runs still cover
-- the 8-day window. Rolls back all fixtures.
\set ON_ERROR_STOP on

begin;

set local time zone 'UTC';

delete from public.observation_rollup_state;

insert into public.sensors (id, name, type, region, is_active, last_heartbeat_at)
values ('sensor-narrow-01', 'Narrow Rollup Sensor', 'combined', 'us-east-1', true, now());

-- c = current publication cutoff; r = start of the previous UTC day (the
-- between-cutoff range); o = 01:00 UTC the day before r (inside the 8-day
-- window, outside the between-cutoff range).
create temporary table t_clock on commit drop as
select
  pg_catalog.date_trunc('hour', (now() at time zone 'UTC') - interval '1 hour') at time zone 'UTC' as c,
  (((now() at time zone 'UTC') - interval '1 day')::date)::timestamp at time zone 'UTC' as r,
  (((now() at time zone 'UTC') - interval '2 days')::date)::timestamp at time zone 'UTC'
    + interval '1 hour' as o;

insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category, src_ip_hash
)
select v.id::uuid, 'sensor-narrow-01', v.at_, 'ssh', 22, 'auth_attempt', 'auth_attempt', v.hash
from t_clock t
cross join lateral (values
  ('d6000000-0000-4000-8000-000000000001', t.o, repeat('a', 64)),
  ('d6000000-0000-4000-8000-000000000002', t.c, repeat('b', 64))
) as v (id, at_, hash);

-- A signature row on the old day that only a full-window rebuild may touch.
insert into public.signature_daily_counts (
  date_utc, rule_id, rule_version, classification, cve_id, protocol,
  event_count, unique_source_count, first_seen_at, last_seen_at
)
select (t.o at time zone 'UTC')::date, 'narrow-test-rule', '1', 'observed', '', 'ssh', 7, 1, t.o, t.o
from t_clock t;

-- 1. The first scheduled run is a full rebuild over 8 days.
select public.run_scheduled_observation_maintenance();

-- 2. New events on the old day and in the recent range, same cutoff.
insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category, src_ip_hash
)
select v.id::uuid, 'sensor-narrow-01', v.at_, 'ssh', 22, 'auth_attempt', 'auth_attempt', v.hash
from t_clock t
cross join lateral (values
  ('d6000000-0000-4000-8000-000000000003', t.o, repeat('c', 64)),
  ('d6000000-0000-4000-8000-000000000004', t.c, repeat('d', 64))
) as v (id, at_, hash);

insert into public.signature_daily_counts (
  date_utc, rule_id, rule_version, classification, cve_id, protocol,
  event_count, unique_source_count, first_seen_at, last_seen_at
)
select (t.o at time zone 'UTC')::date, 'narrow-test-rule', '1', 'observed', '', 'ssh', 7, 1, t.o, t.o
from t_clock t
on conflict do nothing;

-- A detection on the recent event: the between-cutoff run must count it.
insert into public.detections (event_id, rule_id, rule_version, classification, confidence)
values ('d6000000-0000-4000-8000-000000000004', 'narrow-test-rule', '1', 'observed', 0.5);

select public.run_scheduled_observation_maintenance();

do $$
declare
  v_recent_hour bigint;
  v_recent_day bigint;
  v_recent_stats bigint;
  v_old_hour bigint;
  v_old_day bigint;
  v_old_stats bigint;
  v_old_signature bigint;
  v_recent_signature bigint;
begin
  select pg_catalog.sum(a.event_count) into v_recent_hour
  from public.event_aggregates a, t_clock t
  where a.sensor_id = 'sensor-narrow-01' and a.granularity = 'hour' and a.bucket_start = t.c;
  select pg_catalog.sum(a.event_count) into v_recent_day
  from public.event_aggregates a, t_clock t
  where a.sensor_id = 'sensor-narrow-01' and a.granularity = 'day'
    and a.bucket_start = pg_catalog.date_trunc('day', t.c at time zone 'UTC') at time zone 'UTC';
  select pg_catalog.sum(d.event_count) into v_recent_stats
  from public.daily_stats d, t_clock t
  where d.sensor_id = 'sensor-narrow-01' and d.date_utc = (t.c at time zone 'UTC')::date;
  if v_recent_hour is distinct from 2 or v_recent_day is distinct from 2 or v_recent_stats is distinct from 2 then
    raise exception 'recent counts were not kept current (hour %, day %, daily_stats %)',
      v_recent_hour, v_recent_day, v_recent_stats;
  end if;

  select pg_catalog.sum(a.event_count) into v_old_hour
  from public.event_aggregates a, t_clock t
  where a.sensor_id = 'sensor-narrow-01' and a.granularity = 'hour' and a.bucket_start = t.o;
  select pg_catalog.sum(a.event_count) into v_old_day
  from public.event_aggregates a, t_clock t
  where a.sensor_id = 'sensor-narrow-01' and a.granularity = 'day'
    and a.bucket_start = pg_catalog.date_trunc('day', t.o at time zone 'UTC') at time zone 'UTC';
  select pg_catalog.sum(d.event_count) into v_old_stats
  from public.daily_stats d, t_clock t
  where d.sensor_id = 'sensor-narrow-01' and d.date_utc = (t.o at time zone 'UTC')::date;
  if v_old_hour is distinct from 1 or v_old_day is distinct from 1 or v_old_stats is distinct from 1 then
    raise exception 'between-cutoff run rebuilt days before the previous UTC day (hour %, day %, daily_stats %)',
      v_old_hour, v_old_day, v_old_stats;
  end if;

  select s.event_count into v_old_signature
  from public.signature_daily_counts s, t_clock t
  where s.rule_id = 'narrow-test-rule' and s.date_utc = (t.o at time zone 'UTC')::date;
  if v_old_signature is distinct from 7 then
    raise exception 'between-cutoff run rebuilt signature days before the previous UTC day (got %)',
      v_old_signature;
  end if;

  select s.event_count into v_recent_signature
  from public.signature_daily_counts s, t_clock t
  where s.rule_id = 'narrow-test-rule' and s.date_utc = (t.c at time zone 'UTC')::date;
  if v_recent_signature is distinct from 1 then
    raise exception 'between-cutoff run did not rebuild recent signature counts (got %)', v_recent_signature;
  end if;
end $$;

-- 3. The cutoff advances: the full run rebuilds the whole 8-day window.
update public.observation_rollup_state
set public_cutoff = public_cutoff - interval '1 hour'
where id;

select public.run_scheduled_observation_maintenance();

do $$
declare
  v_old_hour bigint;
  v_old_stats bigint;
begin
  select pg_catalog.sum(a.event_count) into v_old_hour
  from public.event_aggregates a, t_clock t
  where a.sensor_id = 'sensor-narrow-01' and a.granularity = 'hour' and a.bucket_start = t.o;
  select pg_catalog.sum(d.event_count) into v_old_stats
  from public.daily_stats d, t_clock t
  where d.sensor_id = 'sensor-narrow-01' and d.date_utc = (t.o at time zone 'UTC')::date;
  if v_old_hour is distinct from 2 or v_old_stats is distinct from 2 then
    raise exception 'full run did not rebuild the 8-day window (hour %, daily_stats %)', v_old_hour, v_old_stats;
  end if;
  if exists (
    select 1 from public.signature_daily_counts s, t_clock t
    where s.rule_id = 'narrow-test-rule' and s.date_utc = (t.o at time zone 'UTC')::date
  ) then
    raise exception 'full run kept a signature row with no detections behind it';
  end if;
end $$;

-- 4. Validation is unchanged for rollup_event_counts, and rebuild_event_counts
--    only accepts UTC day boundaries.
do $$
begin
  perform public.rollup_event_counts(now(), 7);
  raise exception 'rollup_event_counts accepted a 7-day window';
exception
  when invalid_parameter_value then
    null;
end $$;

do $$
begin
  perform public.rebuild_event_counts(
    pg_catalog.date_trunc('day', now() at time zone 'UTC') at time zone 'UTC' + interval '1 hour',
    now()
  );
  raise exception 'rebuild_event_counts accepted a start that is not a UTC day boundary';
exception
  when invalid_parameter_value then
    null;
end $$;

do $$
begin
  perform public.rebuild_event_counts(null, now());
  raise exception 'rebuild_event_counts accepted a null start';
exception
  when invalid_parameter_value then
    null;
end $$;

-- 5. anon and authenticated cannot run the new function.
set local role anon;

do $$
begin
  perform public.rebuild_event_counts(
    pg_catalog.date_trunc('day', now() at time zone 'UTC') at time zone 'UTC', now()
  );
  raise exception 'anon executed rebuild_event_counts';
exception
  when insufficient_privilege then
    null;
end $$;

reset role;
set local role authenticated;

do $$
begin
  perform public.rebuild_event_counts(
    pg_catalog.date_trunc('day', now() at time zone 'UTC') at time zone 'UTC', now()
  );
  raise exception 'authenticated executed rebuild_event_counts';
exception
  when insufficient_privilege then
    null;
end $$;

reset role;

rollback;

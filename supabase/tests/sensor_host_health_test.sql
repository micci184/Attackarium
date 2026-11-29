-- =============================================================================
-- Attackarium — sensor host health (#32) boundary tests
-- =============================================================================
\set ON_ERROR_STOP on

begin;

insert into public.sensors (id, name, type, region, is_active, last_heartbeat_at)
values ('sensor-health-01', 'Synthetic Health Sensor', 'combined', 'us-east-1', true, now());

-- 1. A valid report is stored; the latest report wins.
do $$
declare
  r record;
begin
  if not public.record_sensor_host_health(
    'sensor-health-01', timestamptz '2026-11-28 12:00:00+00', 0.0312,
    timestamptz '2026-11-28 11:00:00+00', 2, 1, array[22, 23]
  ) then
    raise exception 'valid host health report was rejected';
  end if;
  select * into strict r from public.sensors where id = 'sensor-health-01';
  if r.host_health_reported_at <> timestamptz '2026-11-28 12:00:00+00'
     or abs(r.spool_utilization - 0.0312) > 0.0001
     or r.opencanary_last_start_at <> timestamptz '2026-11-28 11:00:00+00'
     or r.opencanary_starts_24h <> 2
     or r.opencanary_failed_modules <> 1
     or r.decoy_ports_missing <> array[22, 23] then
    raise exception 'host health not stored as reported: %', row_to_json(r);
  end if;

  -- Recovery: nulls (no start seen, check disabled) and an empty list are stored as is.
  perform public.record_sensor_host_health(
    'sensor-health-01', timestamptz '2026-11-28 12:05:00+00', 0, null, 0, 0, null
  );
  select * into strict r from public.sensors where id = 'sensor-health-01';
  if r.opencanary_last_start_at is not null or r.decoy_ports_missing is not null
     or r.host_health_reported_at <> timestamptz '2026-11-28 12:05:00+00' then
    raise exception 'latest report did not replace the previous one: %', row_to_json(r);
  end if;
  perform public.record_sensor_host_health(
    'sensor-health-01', timestamptz '2026-11-28 12:10:00+00', 0, null, 0, 0, '{}'::integer[]
  );
  select * into strict r from public.sensors where id = 'sensor-health-01';
  if r.decoy_ports_missing is distinct from '{}'::integer[] then
    raise exception 'empty missing-port list not stored, got %', r.decoy_ports_missing;
  end if;
end $$;

-- 1b. A report received earlier than the stored one (a stalled request) is ignored.
do $$
declare
  r record;
begin
  if public.record_sensor_host_health(
    'sensor-health-01', timestamptz '2026-11-28 12:09:00+00', 0.9, null, 0, 0, array[22]
  ) then
    raise exception 'an older report replaced a newer one';
  end if;
  select * into strict r from public.sensors where id = 'sensor-health-01';
  if r.host_health_reported_at <> timestamptz '2026-11-28 12:10:00+00' or r.spool_utilization <> 0 then
    raise exception 'older report changed the row: %', row_to_json(r);
  end if;
end $$;

-- 2. Out-of-range reports are rejected whole and change nothing.
do $$
declare
  before timestamptz;
  after timestamptz;
begin
  select host_health_reported_at into before from public.sensors where id = 'sensor-health-01';
  if public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', -0.1, null, 0, 0, null)
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 2.5, null, 0, 0, null)
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', null, null, 0, 0, null)
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 0, null, -1, 0, null)
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 0, null, 0, 1001, null)
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 0,
          timestamptz '2026-11-28 13:30:00+00', 0, 0, null)
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 0,
          timestamptz '2001-01-01 00:00:00+00', 0, 0, null)
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 0, null, 0, 0, array[0])
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 0, null, 0, 0, array[22, null])
     or public.record_sensor_host_health('sensor-health-01', timestamptz '2026-11-28 13:00:00+00', 0, null, 0, 0,
          array(select generate_series(1, 33)))
     or public.record_sensor_host_health('sensor-health-01', null, 0, null, 0, 0, null)
     or public.record_sensor_host_health('sensor-unknown', timestamptz '2026-11-28 13:00:00+00', 0, null, 0, 0, null) then
    raise exception 'an invalid host health report was accepted';
  end if;
  select host_health_reported_at into after from public.sensors where id = 'sensor-health-01';
  if after is distinct from before then
    raise exception 'a rejected report changed the row';
  end if;
end $$;

-- 3. Never exposed publicly.
do $$
begin
  if exists (
    select 1 from information_schema.columns
    where table_schema = 'public'
      and table_name like 'public\_%'
      and column_name in ('host_health_reported_at', 'spool_utilization', 'opencanary_last_start_at',
                          'opencanary_starts_24h', 'opencanary_failed_modules', 'decoy_ports_missing')
  ) then
    raise exception 'host health leaked into a public view';
  end if;
end $$;

-- 4. anon and authenticated cannot call the RPC or read the columns.
set local role anon;
do $$
begin
  perform public.record_sensor_host_health('sensor-health-01', now(), 0, null, 0, 0, null);
  raise exception 'SECURITY FAILURE: anon executed record_sensor_host_health';
exception
  when insufficient_privilege then null;
end $$;
do $$
begin
  perform decoy_ports_missing from public.sensors;
  raise exception 'SECURITY FAILURE: anon read sensors.decoy_ports_missing';
exception
  when insufficient_privilege then null;
end $$;
reset role;

set local role authenticated;
do $$
begin
  perform public.record_sensor_host_health('sensor-health-01', now(), 0, null, 0, 0, null);
  raise exception 'SECURITY FAILURE: authenticated executed record_sensor_host_health';
exception
  when insufficient_privilege then null;
end $$;
do $$
begin
  perform spool_utilization from public.sensors;
  raise exception 'SECURITY FAILURE: authenticated read sensors.spool_utilization';
exception
  when insufficient_privilege then null;
end $$;
reset role;

rollback;

\echo 'sensor_host_health_test: all checks passed'

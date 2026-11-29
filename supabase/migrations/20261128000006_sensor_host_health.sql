-- =============================================================================
-- Sensor host health: spool usage and OpenCanary liveness (#32)
-- =============================================================================
-- The shipper reports, over the same signed ingest batches:
--   - local spool usage as a fraction of its cap,
--   - when OpenCanary last started, how often it started in the last 24 hours,
--     and how many decoy modules failed at that start (from OpenCanary's own
--     startup log lines), and
--   - which expected decoy/collector TCP ports are not listening (from
--     /proc/net/tcp*, readable without extra privileges).
-- ops-alerts turns these into Slack alerts. The values are operator-only: they
-- live on the private base table and are NOT added to public_sensors (that view
-- lists its columns explicitly). Listener state and restart timing describe the
-- host and stay off public surfaces.
-- =============================================================================

alter table public.sensors
  add column if not exists host_health_reported_at timestamptz,
  add column if not exists spool_utilization real
    check (spool_utilization is null or (spool_utilization >= 0 and spool_utilization <= 2)),
  add column if not exists opencanary_last_start_at timestamptz,
  add column if not exists opencanary_starts_24h integer
    check (opencanary_starts_24h is null or opencanary_starts_24h between 0 and 100000),
  add column if not exists opencanary_failed_modules integer
    check (opencanary_failed_modules is null or opencanary_failed_modules between 0 and 1000),
  add column if not exists decoy_ports_missing integer[]
    check (decoy_ports_missing is null or cardinality(decoy_ports_missing) <= 32);

comment on column public.sensors.host_health_reported_at is
  'Operator-only. Receive time of the latest host health report (spool, OpenCanary, listeners). NULL = the shipper never reported one.';
comment on column public.sensors.spool_utilization is
  'Operator-only. Local shipper spool usage as a fraction of its cap (0.7 = 70%).';
comment on column public.sensors.opencanary_last_start_at is
  'Operator-only. When OpenCanary last logged that it was running. NULL = no start seen since the shipper began reporting.';
comment on column public.sensors.opencanary_starts_24h is
  'Operator-only. OpenCanary starts in the 24 hours before the report.';
comment on column public.sensors.opencanary_failed_modules is
  'Operator-only. Decoy modules that failed to start at the latest OpenCanary start.';
comment on column public.sensors.decoy_ports_missing is
  'Operator-only. Expected TCP ports with no listener at report time. Empty = all listening; NULL = check disabled.';

-- Latest report (by receive time) wins: a request that stalls before this
-- call cannot move the stored report back behind a newer one. Values out of range, or an OpenCanary start time later
-- than the receive time (plus skew) or implausibly old, reject the whole
-- report so a malformed one never half-updates the row. Returns true when a
-- row was updated.
create or replace function public.record_sensor_host_health(
  p_sensor_id text,
  p_received_at timestamptz,
  p_spool_utilization real,
  p_opencanary_last_start_at timestamptz,
  p_opencanary_starts_24h integer,
  p_opencanary_failed_modules integer,
  p_decoy_ports_missing integer[]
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
  if p_spool_utilization is null or p_spool_utilization < 0 or p_spool_utilization > 2
     or p_opencanary_starts_24h is null or p_opencanary_starts_24h not between 0 and 100000
     or p_opencanary_failed_modules is null or p_opencanary_failed_modules not between 0 and 1000 then
    return false;
  end if;
  if p_opencanary_last_start_at is not null and (
    p_opencanary_last_start_at > p_received_at + interval '5 minutes'
    or p_opencanary_last_start_at < timestamptz '2024-01-01 00:00:00+00'
  ) then
    return false;
  end if;
  if p_decoy_ports_missing is not null and (
    cardinality(p_decoy_ports_missing) > 32
    or exists (
      select 1 from unnest(p_decoy_ports_missing) as port
      where port is null or port not between 1 and 65535
    )
  ) then
    return false;
  end if;

  update public.sensors
  set host_health_reported_at = p_received_at,
      spool_utilization = p_spool_utilization,
      opencanary_last_start_at = p_opencanary_last_start_at,
      opencanary_starts_24h = p_opencanary_starts_24h,
      opencanary_failed_modules = p_opencanary_failed_modules,
      decoy_ports_missing = p_decoy_ports_missing
  where id = p_sensor_id
    and (host_health_reported_at is null or host_health_reported_at <= p_received_at);

  return found;
end;
$$;

revoke all on function public.record_sensor_host_health(text, timestamptz, real, timestamptz, integer, integer, integer[])
  from public, anon, authenticated;
grant execute on function public.record_sensor_host_health(text, timestamptz, real, timestamptz, integer, integer, integer[])
  to service_role;

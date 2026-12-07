-- =============================================================================
-- Attackarium — public source behavior summary tests
-- =============================================================================
-- Times are relative to the publication cutoff c = start of the previous UTC
-- hour (now() is fixed inside the transaction).
\set ON_ERROR_STOP on

begin;

set local time zone 'UTC';

insert into public.sensors (id, name, type, region, is_active)
values ('sensor-behav-01', 'Behavior Summary Sensor', 'combined', 'us-east-1', true);

insert into public.vulnerabilities (cve_id) values ('CVE-2025-31324');

create temporary table t_clock on commit drop as
select pg_catalog.date_trunc('hour', (now() at time zone 'UTC') - interval '1 hour') at time zone 'UTC' as c;

-- A (a…): ssh auth and an http event with a CVE match (no category), both
--         at c-2h so they share a UTC day -> cve_candidate, 2 services, 2 events.
-- B (b…): http path probe and web attack at c-4h -> web_attack, 2 events.
-- C (c…): telnet auth at c-2h, c-26h, c-50h -> credential; 1 day in the
--         1-day window, 3 days in 7/30.
-- D (d…): one http path probe at c-5h -> path_probe.
-- E (e…): 12 ssh events at c-6h, half port_scan, half unclassified -> scan_or_other.
-- G (7…): telnet auth at c-10d -> only in the 30-day window.
-- F (f…): only after the cutoff -> never counted.
-- A hashless event is never counted.
insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category, src_ip_hash
)
select v.id::uuid, 'sensor-behav-01', t.c + v.offset_, v.protocol, v.dst_port, v.event_type,
  v.attack_category, v.hash
from t_clock t
cross join (values
  ('b4000000-0000-4000-8000-000000000001', interval '-2 hours', 'ssh', 22, 'ssh_login_attempt', 'auth_attempt', repeat('a', 64)),
  ('b4000000-0000-4000-8000-000000000002', interval '-2 hours', 'http', 80, 'http_probe', null, repeat('a', 64)),
  ('b4000000-0000-4000-8000-000000000003', interval '-4 hours', 'http', 80, 'http_probe', 'http_path_probe', repeat('b', 64)),
  ('b4000000-0000-4000-8000-000000000004', interval '-4 hours', 'http', 80, 'http_probe', 'web_attack_attempt', repeat('b', 64)),
  ('b4000000-0000-4000-8000-000000000005', interval '-2 hours', 'telnet', 23, 'telnet_login_attempt', 'auth_attempt', repeat('c', 64)),
  ('b4000000-0000-4000-8000-000000000006', interval '-26 hours', 'telnet', 23, 'telnet_login_attempt', 'auth_attempt', repeat('c', 64)),
  ('b4000000-0000-4000-8000-000000000007', interval '-50 hours', 'telnet', 23, 'telnet_login_attempt', 'auth_attempt', repeat('c', 64)),
  ('b4000000-0000-4000-8000-000000000008', interval '-5 hours', 'http', 80, 'http_probe', 'http_path_probe', repeat('d', 64)),
  ('b4000000-0000-4000-8000-000000000009', interval '-10 days', 'telnet', 23, 'telnet_login_attempt', 'auth_attempt', repeat('7', 64)),
  ('b4000000-0000-4000-8000-00000000000a', interval '10 minutes', 'ssh', 22, 'ssh_login_attempt', 'auth_attempt', repeat('f', 64)),
  ('b4000000-0000-4000-8000-00000000000b', interval '-2 hours', 'ssh', 22, 'ssh_login_attempt', 'auth_attempt', null)
) as v(id, offset_, protocol, dst_port, event_type, attack_category, hash);

insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category, src_ip_hash
)
select
  ('b4000000-0000-4000-8000-0000000001' || pg_catalog.lpad(g::text, 2, '0'))::uuid,
  'sensor-behav-01', t.c - interval '6 hours' + pg_catalog.make_interval(mins => g), 'ssh', 22,
  'ssh_new_connection', case when g % 2 = 0 then 'port_scan' end, repeat('e', 64)
from t_clock t
cross join generate_series(1, 12) as g;

insert into public.detections (id, event_id, rule_id, rule_version, classification, confidence, evidence_redacted)
values ('b4000000-0000-4000-8000-0000000000d1', 'b4000000-0000-4000-8000-000000000002',
        'http-sap-netweaver-cve-2025-31324', '1.0.0', 'candidate_cve', 0.7, '{}');

insert into public.event_cve_matches (event_id, cve_id, detection_id, match_type, confidence, reason)
values ('b4000000-0000-4000-8000-000000000002', 'CVE-2025-31324',
        'b4000000-0000-4000-8000-0000000000d1', 'candidate_cve', 0.7, 'r');

create temporary table t_expected (
  window_days integer, dimension text, bucket text, source_count bigint, event_count bigint
) on commit drop;

insert into t_expected values
  (1, 'behavior', 'cve_candidate', 1, 2),
  (1, 'behavior', 'web_attack', 1, 2),
  (1, 'behavior', 'credential', 1, 1),
  (1, 'behavior', 'path_probe', 1, 1),
  (1, 'behavior', 'scan_or_other', 1, 12),
  (1, 'persistence', '1', 5, 18),
  (1, 'breadth', '1', 4, 16),
  (1, 'breadth', '2', 1, 2),
  (1, 'volume', '1', 2, 2),
  (1, 'volume', '2-9', 2, 4),
  (1, 'volume', '10-99', 1, 12),
  (7, 'behavior', 'cve_candidate', 1, 2),
  (7, 'behavior', 'web_attack', 1, 2),
  (7, 'behavior', 'credential', 1, 3),
  (7, 'behavior', 'path_probe', 1, 1),
  (7, 'behavior', 'scan_or_other', 1, 12),
  (7, 'persistence', '1', 4, 17),
  (7, 'persistence', '2-3', 1, 3),
  (7, 'breadth', '1', 4, 18),
  (7, 'breadth', '2', 1, 2),
  (7, 'volume', '1', 1, 1),
  (7, 'volume', '2-9', 3, 7),
  (7, 'volume', '10-99', 1, 12),
  (30, 'behavior', 'cve_candidate', 1, 2),
  (30, 'behavior', 'web_attack', 1, 2),
  (30, 'behavior', 'credential', 2, 4),
  (30, 'behavior', 'path_probe', 1, 1),
  (30, 'behavior', 'scan_or_other', 1, 12),
  (30, 'persistence', '1', 5, 18),
  (30, 'persistence', '2-3', 1, 3),
  (30, 'breadth', '1', 5, 19),
  (30, 'breadth', '2', 1, 2),
  (30, 'volume', '1', 2, 2),
  (30, 'volume', '2-9', 3, 7),
  (30, 'volume', '10-99', 1, 12);

-- 0. The views read the snapshot: nothing is listed until it is rebuilt, and
-- the maintenance run rebuilds it.
do $$
begin
  if exists (select 1 from public.public_sources) or exists (select 1 from public.public_source_behavior_summary) then
    raise exception 'views listed sources before the snapshot was built';
  end if;
end $$;
select * from public.run_observation_maintenance(now(), 30);

-- 1. Exact rows: classification order, buckets, windows, cutoff, hashless.
do $$
declare
  n integer;
begin
  select count(*) into n from (
    (select window_days, dimension, bucket, source_count, event_count from public.public_source_behavior_summary
     except all
     select * from t_expected)
    union all
    (select * from t_expected
     except all
     select window_days, dimension, bucket, source_count, event_count from public.public_source_behavior_summary)
  ) diff;
  if n <> 0 then
    raise exception 'behavior summary mismatch: %',
      (select pg_catalog.json_agg(s order by s.window_days, s.dimension, s.bucket)
       from public.public_source_behavior_summary s);
  end if;
end $$;

-- 2. Every dimension counts each listed source exactly once, and agrees with
-- public_sources for the same window.
do $$
declare
  r record;
begin
  for r in
    select s.window_days, s.dimension, sum(s.source_count) as sources, sum(s.event_count) as events,
      (select count(*) from public.public_sources p where p.window_days = s.window_days) as listed,
      (select sum(p.event_count) from public.public_sources p where p.window_days = s.window_days) as listed_events
    from public.public_source_behavior_summary s
    group by s.window_days, s.dimension
  loop
    if r.sources is distinct from r.listed or r.events is distinct from r.listed_events then
      raise exception 'dimension % in window % disagrees with public_sources', r.dimension, r.window_days;
    end if;
  end loop;
end $$;

-- 3. Shape: no per-source, time, or label column; security barrier and grants.
do $$
begin
  if (select pg_catalog.array_agg(column_name::text order by ordinal_position)
      from information_schema.columns
      where table_schema = 'public' and table_name = 'public_source_behavior_summary')
     is distinct from array['window_days', 'dimension', 'bucket', 'source_count', 'event_count', 'window_end'] then
    raise exception 'unexpected public_source_behavior_summary columns';
  end if;
  if not exists (
    select 1 from pg_catalog.pg_class
    where oid = 'public.public_source_behavior_summary'::regclass
      and 'security_barrier=true' = any (reloptions)
  ) then
    raise exception 'public_source_behavior_summary is not a security barrier view';
  end if;
  if has_table_privilege('anon', 'public.public_source_behavior_summary', 'insert')
     or has_table_privilege('authenticated', 'public.public_source_behavior_summary', 'update') then
    raise exception 'public_source_behavior_summary grants more than select';
  end if;
end $$;

-- 4. Every row carries the cutoff it was built for.
do $$
begin
  if exists (select 1 from public.public_source_behavior_summary s, t_clock t where s.window_end is distinct from t.c)
     or exists (select 1 from public.public_sources s, t_clock t where s.window_end is distinct from t.c) then
    raise exception 'window_end is not the publication cutoff';
  end if;
end $$;

-- 5. A rebuild replaces the snapshot: a new publishable event shows up only
-- after it, and a rebuild for a later clock moves window_end and drops sources
-- that left the window.
insert into public.attack_events (id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category, src_ip_hash)
select 'b4000000-0000-4000-8000-0000000000aa', 'sensor-behav-01', t.c - interval '7 hours', 'ftp', 21,
  'ftp_login_attempt', 'auth_attempt', repeat('9', 64)
from t_clock t;
do $$
declare
  n integer;
begin
  if exists (select 1 from public.public_sources where source_id = repeat('9', 16)) then
    raise exception 'snapshot changed without a rebuild';
  end if;
  n := public.rebuild_source_window_snapshot(now());
  if n <> 6 + 6 + 7 or not exists (
    select 1 from public.public_sources where window_days = 1 and source_id = repeat('9', 16)
  ) then
    raise exception 'rebuild did not pick up the new event (% rows)', n;
  end if;
  perform public.rebuild_source_window_snapshot(now() + interval '2 days');
  if exists (select 1 from public.public_sources where window_days = 1 and source_id = repeat('a', 16))
     or exists (select 1 from public.public_sources s, t_clock t
                where s.window_end is distinct from t.c + interval '2 days') then
    raise exception 'rebuild for a later clock kept stale rows';
  end if;
  -- The rebuild takes the shared maintenance lock (this transaction already
  -- holds it from the maintenance run, so check the definition).
  if strpos(
       (select prosrc from pg_catalog.pg_proc
        where oid = 'public.rebuild_source_window_snapshot(timestamptz)'::regprocedure),
       'pg_advisory_xact_lock(8217001)') = 0 then
    raise exception 'rebuild did not take the maintenance advisory lock';
  end if;
  begin
    perform public.rebuild_source_window_snapshot(null);
    raise exception 'rebuild accepted a NULL clock';
  exception
    when invalid_parameter_value then null;
  end;
  perform public.rebuild_source_window_snapshot(now());
end $$;

-- 6. anon reads the views but not the snapshot table or the rebuild function.
set local role anon;
do $$
begin
  if (select count(*) from public.public_source_behavior_summary) = 0
     or (select count(*) from public.public_sources) <> 19 then
    raise exception 'anon could not read the behavior summary';
  end if;
  begin
    perform 1 from public.attack_events;
    raise exception 'SECURITY FAILURE: anon read attack_events';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform 1 from public.source_window_snapshot;
    raise exception 'SECURITY FAILURE: anon read source_window_snapshot';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform public.rebuild_source_window_snapshot(now());
    raise exception 'SECURITY FAILURE: anon rebuilt the snapshot';
  exception
    when insufficient_privilege then null;
  end;
end $$;
reset role;

rollback;

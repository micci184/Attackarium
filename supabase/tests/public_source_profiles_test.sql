-- =============================================================================
-- Attackarium — public source profiles (ADR-030) tests
-- =============================================================================
-- Times are relative to the publication cutoff c = start of the previous UTC
-- hour (now() is fixed inside the transaction).
\set ON_ERROR_STOP on

begin;

set local time zone 'UTC';

insert into public.sensors (id, name, type, region, is_active)
values ('sensor-pubsrc-01', 'Public Source Sensor', 'combined', 'us-east-1', true);

insert into public.vulnerabilities (cve_id) values ('CVE-2025-31324');

create temporary table t_clock on commit drop as
select pg_catalog.date_trunc('hour', (now() at time zone 'UTC') - interval '1 hour') at time zone 'UTC' as c;

-- Source A (aaaa…): ssh at c-2h+17m (latest label US/cloud), http to a
--   k-eligible path at c-3h, http to a unique marker path at c-30h, http to a
--   path that becomes eligible only after the cutoff at c-4h, and redis after
--   the cutoff (not publishable). Labels carry ASN / AS org (never public).
-- Source B (bbbb…): ftp at c-5d.
-- Source F (ffff…): only after the cutoff, so not public at all.
-- An event without a hash is never listed.
insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category,
  http_method, http_path_redacted, src_ip_hash, src_country, src_asn, src_as_org,
  src_network_type, network_type_version
)
select v.id::uuid, 'sensor-pubsrc-01', t.c + v.offset_, v.protocol, v.dst_port, v.event_type,
  v.attack_category, v.http_method, v.path, v.hash, v.country, v.asn, v.org, v.nettype,
  case when v.nettype is null then null else 'asn-v1' end
from t_clock t
cross join (values
  ('b3000000-0000-4000-8000-000000000001', interval '-2 hours' + interval '17 minutes', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   repeat('a', 64), 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud'),
  ('b3000000-0000-4000-8000-000000000002', interval '-3 hours' + interval '42 minutes', 'http', 80, 'http_probe', 'suspected_cve_probe', 'GET', '/common',
   repeat('a', 64), 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud'),
  ('b3000000-0000-4000-8000-000000000003', interval '-30 hours', 'http', 80, 'http_probe', null, 'GET', '/marker-zq7',
   repeat('a', 64), 'JP', 'AS2516', 'KDDI CORPORATION', 'unclassified'),
  ('b3000000-0000-4000-8000-000000000004', interval '-4 hours', 'http', 80, 'http_probe', null, 'POST', '/late',
   repeat('a', 64), 'JP', 'AS2516', 'KDDI CORPORATION', 'unclassified'),
  ('b3000000-0000-4000-8000-000000000005', interval '10 minutes', 'redis', 6379, 'redis_command', null, null, null,
   repeat('a', 64), 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud'),
  ('b3000000-0000-4000-8000-000000000006', interval '-5 days', 'ftp', 21, 'ftp_login_attempt', null, null, null,
   repeat('b', 64), null, null, null, null),
  ('b3000000-0000-4000-8000-000000000007', interval '20 minutes', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   repeat('f', 64), null, null, null, null),
  ('b3000000-0000-4000-8000-000000000008', interval '-2 hours', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   null, null, null, null, null)
) as v(id, offset_, protocol, dst_port, event_type, attack_category, http_method, path,
       hash, country, asn, org, nettype);

insert into public.public_pattern_eligibility
  (pattern_type, pattern_key, protocol, unique_source_count, crossed_at, last_seen_at)
select 'http_path', '/common', 'http', 3, t.c - interval '10 days', t.c - interval '3 hours'
from t_clock t
union all
select 'http_path', '/late', 'http', 3, t.c + interval '5 minutes', t.c + interval '5 minutes'
from t_clock t;

insert into public.detections (id, event_id, rule_id, rule_version, classification, confidence, evidence_redacted)
values ('b3000000-0000-4000-8000-0000000000d1', 'b3000000-0000-4000-8000-000000000002',
        'http-sap-netweaver-cve-2025-31324', '1.0.0', 'candidate_cve', 0.7, '{}');

insert into public.event_cve_matches (event_id, cve_id, detection_id, match_type, confidence, reason)
values ('b3000000-0000-4000-8000-000000000002', 'CVE-2025-31324',
        'b3000000-0000-4000-8000-0000000000d1', 'candidate_cve', 0.7, 'r');

-- The list reads the snapshot the 15-minute maintenance rebuilds.
select public.rebuild_source_window_snapshot(now());

-- 1. Source list.
do $$
declare
  c timestamptz := (select t.c from t_clock t);
  r record;
  n integer;
begin
  -- 1 day: only A (ssh, /common, /late); the marker is older and the redis
  -- event after the cutoff is out.
  select count(*) into n from public.public_sources where window_days = 1;
  if n <> 1 then
    raise exception 'expected 1 source in the 1-day window, got %', n;
  end if;
  select * into strict r from public.public_sources where window_days = 1;
  if r.source_id is distinct from repeat('a', 16) or r.event_count is distinct from 3::bigint
     or r.protocols is distinct from array['http', 'ssh']
     or r.dst_ports is distinct from array[22, 80]
     or r.service_count is distinct from 2
     or r.candidate_cve_event_count is distinct from 1::bigint
     or r.first_seen is distinct from c - interval '4 hours'
     or r.last_seen is distinct from c - interval '2 hours'
     or r.src_country is distinct from 'US' or r.src_network_type is distinct from 'cloud' then
    raise exception 'source A 1-day row wrong: %', row_to_json(r);
  end if;

  -- 7 days: A (4 publishable events) and B.
  select count(*) into n from public.public_sources where window_days = 7;
  if n <> 2 then
    raise exception 'expected 2 sources in the 7-day window, got %', n;
  end if;
  select * into strict r from public.public_sources where window_days = 7 and source_id = repeat('a', 16);
  if r.event_count is distinct from 4::bigint or r.active_days is null
     or 6379 = any (r.dst_ports) then
    raise exception 'source A 7-day row wrong: %', row_to_json(r);
  end if;

  -- F has only events after the cutoff; the hashless event is skipped.
  select count(*) into n from public.public_sources
  where source_id = repeat('f', 16) or source_id is null or char_length(source_id) <> 16;
  if n <> 0 then
    raise exception 'unpublishable or malformed sources listed';
  end if;

  -- Times are whole UTC hours.
  select count(*) into n from public.public_sources
  where first_seen <> date_trunc('hour', first_seen) or last_seen <> date_trunc('hour', last_seen);
  if n <> 0 then
    raise exception 'list times are not truncated to the hour';
  end if;
end $$;

-- 2. Source profile.
do $$
declare
  c timestamptz := (select t.c from t_clock t);
  p jsonb;
  n integer;
begin
  select profile into strict p from public.public_source_profiles where source_id = repeat('a', 16);
  if (p->>'event_count')::int is distinct from 4 or (p->>'service_count')::int is distinct from 2
     or (p->>'source_hash_count')::int is distinct from 1 then
    raise exception 'profile A summary wrong: %', p;
  end if;
  if (p->>'last_seen')::timestamptz is distinct from c - interval '2 hours' then
    raise exception 'profile A last_seen wrong: %', p->>'last_seen';
  end if;

  -- /common is public; the marker and the not-yet-eligible /late are NULL.
  if p->'http_paths' is distinct from pg_catalog.jsonb_build_array(
       pg_catalog.jsonb_build_object('http_method', 'GET', 'path', '/common', 'event_count', 1,
         'last_seen', c - interval '3 hours'),
       pg_catalog.jsonb_build_object('http_method', 'GET', 'path', null, 'event_count', 1,
         'last_seen', c - interval '30 hours'),
       pg_catalog.jsonb_build_object('http_method', 'POST', 'path', null, 'event_count', 1,
         'last_seen', c - interval '4 hours')) then
    raise exception 'profile A http_paths wrong: %', p->'http_paths';
  end if;

  if strpos(p::text, 'marker-zq7') > 0 or strpos(p::text, '/late') > 0 then
    raise exception 'profile leaked an uncommon path';
  end if;
  if strpos(p::text, repeat('a', 64)) > 0 or strpos(p::text, 'AS16509') > 0
     or strpos(p::text, 'Amazon') > 0 or strpos(p::text, 'KDDI') > 0
     or strpos(p::text, 'src_asn') > 0 or strpos(p::text, 'redis') > 0 then
    raise exception 'profile leaked a full hash, ASN, AS organization, or unpublishable event: %', p;
  end if;

  -- Every time in the profile is a whole hour.
  select count(*) into n
  from jsonb_path_query(p, 'strict $.**.first_seen') v(x)
  where (x #>> '{}')::timestamptz <> date_trunc('hour', (x #>> '{}')::timestamptz);
  if n <> 0 then
    raise exception 'profile first_seen values are not whole hours';
  end if;
  select count(*) into n
  from jsonb_path_query(p, 'strict $.**.last_seen') v(x)
  where (x #>> '{}')::timestamptz <> date_trunc('hour', (x #>> '{}')::timestamptz);
  if n <> 0 then
    raise exception 'profile last_seen values are not whole hours';
  end if;

  -- Labels: country and network type only, newest first.
  if p->'labels'->0 is distinct from pg_catalog.jsonb_build_object(
       'src_country', 'US', 'src_network_type', 'cloud', 'event_count', 2,
       'first_seen', c - interval '3 hours', 'last_seen', c - interval '2 hours') then
    raise exception 'profile A labels wrong: %', p->'labels';
  end if;

  if jsonb_array_length(p->'candidate_cves') is distinct from 1
     or (p->>'candidate_cve_count')::int is distinct from 1 then
    raise exception 'profile A candidate_cves wrong: %', p->'candidate_cves';
  end if;

  select count(*) into n from public.public_source_profiles
  where source_id in (repeat('f', 16), '0123456789abcdef');
  if n <> 0 then
    raise exception 'profile returned for an unpublishable or unknown source';
  end if;
end $$;

-- 3. Both views are security_barrier and readable by anon and authenticated.
do $$
declare
  v_role text;
  v_view text;
begin
  foreach v_view in array array['public.public_sources', 'public.public_source_profiles'] loop
    if not exists (
      select 1 from pg_class
      where oid = v_view::regclass and 'security_barrier=true' = any (reloptions)
    ) then
      raise exception '% is not a security_barrier view', v_view;
    end if;
    foreach v_role in array array['anon', 'authenticated'] loop
      if not has_table_privilege(v_role, v_view, 'SELECT') then
        raise exception '% cannot select %', v_role, v_view;
      end if;
      if has_table_privilege(v_role, v_view, 'INSERT')
         or has_table_privilege(v_role, v_view, 'UPDATE')
         or has_table_privilege(v_role, v_view, 'DELETE') then
        raise exception 'SECURITY FAILURE: % can write %', v_role, v_view;
      end if;
    end loop;
  end loop;
end $$;

grant select on t_clock to anon;
set local role anon;
do $$
declare
  n integer;
begin
  select count(*) into n from public.public_sources where window_days = 7;
  if n <> 2 then
    raise exception 'anon sees % sources in the 7-day window', n;
  end if;
  select count(*) into n from public.public_source_profiles where source_id = repeat('b', 16);
  if n <> 1 then
    raise exception 'anon cannot read profile B';
  end if;
  begin
    perform 1 from public.attack_events limit 1;
    raise exception 'SECURITY FAILURE: anon read attack_events';
  exception when insufficient_privilege then null;
  end;
end $$;
reset role;

rollback;

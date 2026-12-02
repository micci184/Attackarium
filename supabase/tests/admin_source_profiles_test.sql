-- =============================================================================
-- Attackarium — operator-only source profiles (#113 Phase A2) tests
-- =============================================================================
-- Session TimeZone is UTC+9 so UTC-day grouping is not the local date.
-- Fixed clock for the list: p_now = 2026-11-25 00:00 UTC.
\set ON_ERROR_STOP on

begin;

set local time zone interval '+09:00';

insert into public.sensors (id, name, type, region, is_active)
values ('sensor-srcprof-01', 'Source Profile Sensor', 'combined', 'us-east-1', true);

insert into public.vulnerabilities (cve_id) values ('CVE-2025-31324');

-- Source A (aaaa…): ssh on 2026-11-23 and 2026-11-24 23:30 UTC (= 11-25 local),
--   http with a candidate CVE on 11-24, label changed from JP to US.
-- Source B (bbbb…): one redis event on 11-24.
-- Source C (cccc…): one ssh event on 11-10 (outside a 7-day list window).
-- Source D: same 16-hex prefix as A, different full hash (collision case).
-- Event without a hash: never listed.
-- Event at p_now: outside the list window (exclusive end).
insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, attack_category,
  http_method, http_path_redacted, src_ip_hash, src_country, src_asn, src_as_org,
  src_network_type, network_type_version, enrichment_source, enrichment_db_version
)
values
  ('a2000000-0000-4000-8000-000000000001', 'sensor-srcprof-01', timestamptz '2026-11-23 10:00:00+00', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   repeat('a', 64), 'JP', 'AS2516', 'KDDI CORPORATION', 'unclassified', 'asn-v1', 'dbip-lite', '2026-10'),
  ('a2000000-0000-4000-8000-000000000002', 'sensor-srcprof-01', timestamptz '2026-11-24 23:30:00+00', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   repeat('a', 64), 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud', 'asn-v1', 'dbip-lite', '2026-11'),
  ('a2000000-0000-4000-8000-000000000003', 'sensor-srcprof-01', timestamptz '2026-11-24 12:00:00+00', 'http', 80, 'http_probe', 'suspected_cve_probe', 'GET', '/developmentserver/metadatauploader',
   repeat('a', 64), 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud', 'asn-v1', 'dbip-lite', '2026-11'),
  ('a2000000-0000-4000-8000-000000000004', 'sensor-srcprof-01', timestamptz '2026-11-24 13:00:00+00', 'redis', 6379, 'redis_command', null, null, null,
   repeat('b', 64), null, null, null, null, null, null, null),
  ('a2000000-0000-4000-8000-000000000005', 'sensor-srcprof-01', timestamptz '2026-11-10 08:00:00+00', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   repeat('c', 64), 'DE', 'AS24940', 'Hetzner Online GmbH', 'hosting', 'asn-v1', 'dbip-lite', '2026-11'),
  ('a2000000-0000-4000-8000-000000000006', 'sensor-srcprof-01', timestamptz '2026-11-24 14:00:00+00', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   null, null, null, null, null, null, null, null),
  ('a2000000-0000-4000-8000-000000000007', 'sensor-srcprof-01', timestamptz '2026-11-25 00:00:00+00', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   repeat('b', 64), null, null, null, null, null, null, null),
  ('a2000000-0000-4000-8000-000000000008', 'sensor-srcprof-01', timestamptz '2026-11-20 09:00:00+00', 'ftp', 21, 'ftp_login_attempt', null, null, null,
   repeat('a', 16) || repeat('d', 48), null, null, null, null, null, null, null),
  -- Source E: 2026-03-07 16:30 UTC, for the elapsed-hours window across the
  -- US daylight-saving change on 2026-03-08.
  ('a2000000-0000-4000-8000-000000000009', 'sensor-srcprof-01', timestamptz '2026-03-07 16:30:00+00', 'ssh', 22, 'ssh_login_attempt', null, null, null,
   repeat('e', 64), null, null, null, null, null, null, null);

insert into public.detections (id, event_id, rule_id, rule_version, classification, confidence, evidence_redacted)
values ('a2000000-0000-4000-8000-0000000000d1', 'a2000000-0000-4000-8000-000000000003',
        'http-sap-netweaver-cve-2025-31324', '1.0.0', 'candidate_cve', 0.7, '{}');

insert into public.event_cve_matches (event_id, cve_id, detection_id, match_type, confidence, reason)
values ('a2000000-0000-4000-8000-000000000003', 'CVE-2025-31324',
        'a2000000-0000-4000-8000-0000000000d1', 'candidate_cve', 0.7, 'r');

-- 1. Source list (service_role path; tests run as the owner).
do $$
declare
  r record;
  n integer;
  v_ids text[];
begin
  select count(*) into n
  from public.admin_source_list(timestamptz '2026-11-25 00:00:00+00', 7, 50);
  -- A and the colliding D form one source ID; B; C is older; the hashless
  -- event is skipped.
  if n <> 2 then
    raise exception 'expected 2 sources in the 7-day list, got %', n;
  end if;

  select * into strict r
  from public.admin_source_list(timestamptz '2026-11-25 00:00:00+00', 7, 1);
  if r.source_id is distinct from repeat('a', 16) or r.event_count is distinct from 4::bigint
     or r.active_days is distinct from 3
     or r.protocols is distinct from array['ftp', 'http', 'ssh']
     or r.dst_ports is distinct from array[21, 22, 80]
     or r.candidate_cve_event_count is distinct from 1::bigint
     or r.first_seen is distinct from timestamptz '2026-11-20 09:00:00+00'
     or r.last_seen is distinct from timestamptz '2026-11-24 23:30:00+00' then
    raise exception 'source A list row wrong: %', row_to_json(r);
  end if;

  -- The limit counts source IDs, so a prefix collision cannot push B out.
  select array_agg(source_id order by event_count desc) into v_ids
  from public.admin_source_list(timestamptz '2026-11-25 00:00:00+00', 7, 2);
  if v_ids is distinct from array[repeat('a', 16), repeat('b', 16)] then
    raise exception 'limit 2 returned %', v_ids;
  end if;
  -- Latest label wins (US after JP).
  if r.src_country is distinct from 'US' or r.src_asn is distinct from 'AS16509'
     or r.src_network_type is distinct from 'cloud' then
    raise exception 'source A latest label wrong: %', row_to_json(r);
  end if;

  -- B: the event at p_now is excluded (exclusive end); no label.
  select * into strict r
  from public.admin_source_list(timestamptz '2026-11-25 00:00:00+00', 7, 50)
  where source_id = repeat('b', 16);
  if r.event_count is distinct from 1::bigint or r.src_country is not null
     or r.candidate_cve_event_count is distinct from 0::bigint then
    raise exception 'source B list row wrong: %', row_to_json(r);
  end if;

  select count(*) into n
  from public.admin_source_list(timestamptz '2026-11-25 00:00:00+00', 30, 50)
  where source_id = repeat('c', 16);
  if n <> 1 then
    raise exception 'source C must be in the 30-day list';
  end if;

  -- The list never returns a full hash.
  select count(*) into n
  from public.admin_source_list(timestamptz '2026-11-25 00:00:00+00', 30, 50)
  where char_length(source_id) <> 16;
  if n <> 0 then
    raise exception 'list returned a value that is not a 16-hex source ID';
  end if;
end $$;

-- 1b. The window is elapsed hours: in a New York session, 24 hours before
-- 2026-03-08 16:00 UTC is 2026-03-07 16:00 UTC (a calendar day would start at
-- 17:00 UTC because the clocks moved forward).
set local time zone 'America/New_York';
do $$
declare
  n integer;
begin
  select count(*) into n
  from public.admin_source_list(timestamptz '2026-03-08 16:00:00+00', 1, 50)
  where source_id = repeat('e', 16);
  if n <> 1 then
    raise exception 'source E at 16:30 UTC must be inside the 24-hour window';
  end if;
end $$;
set local time zone interval '+09:00';

-- 2. Input bounds.
do $$
begin
  begin
    perform public.admin_source_list(now(), 0, 10);
    raise exception 'p_days = 0 accepted';
  exception when sqlstate '22023' then null;
  end;
  begin
    perform public.admin_source_list(now(), 31, 10);
    raise exception 'p_days = 31 accepted';
  exception when sqlstate '22023' then null;
  end;
  begin
    perform public.admin_source_list(now(), 7, 201);
    raise exception 'p_limit = 201 accepted';
  exception when sqlstate '22023' then null;
  end;
  begin
    perform public.admin_source_list(null, 7, 10);
    raise exception 'null p_now accepted';
  exception when sqlstate '22023' then null;
  end;
  begin
    perform public.admin_source_profile(repeat('a', 64));
    raise exception 'full hash accepted as a source ID';
  exception when sqlstate '22023' then null;
  end;
  begin
    perform public.admin_source_profile('AAAAAAAAAAAAAAAA');
    raise exception 'uppercase source ID accepted';
  exception when sqlstate '22023' then null;
  end;
  begin
    perform public.admin_source_profile('aaaa%');
    raise exception 'pattern accepted as a source ID';
  exception when sqlstate '22023' then null;
  end;
end $$;

-- 3. Source profile.
do $$
declare
  p jsonb;
begin
  p := public.admin_source_profile(repeat('b', 16));
  if p is null then
    raise exception 'profile B is NULL';
  end if;
  -- B over every retained event: includes the event at 2026-11-25 00:00.
  if (p->>'event_count')::int is distinct from 2 or (p->>'source_hash_count')::int is distinct from 1 then
    raise exception 'profile B summary wrong: %', p;
  end if;

  p := public.admin_source_profile(repeat('a', 16));
  if p is null then
    raise exception 'profile A is NULL';
  end if;
  -- A and the colliding D share the source ID: 4 events, 2 hashes.
  if (p->>'event_count')::int is distinct from 4 or (p->>'source_hash_count')::int is distinct from 2
     or (p->>'active_days')::int is distinct from 3
     or (p->>'service_count')::int is distinct from 3 then
    raise exception 'profile A summary wrong: %', p;
  end if;
  -- UTC days, not session-local dates.
  if p->'daily' is distinct from '[{"date_utc": "2026-11-20", "event_count": 1},
                     {"date_utc": "2026-11-23", "event_count": 1},
                     {"date_utc": "2026-11-24", "event_count": 2}]'::jsonb then
    raise exception 'profile A daily wrong: %', p->'daily';
  end if;
  if jsonb_array_length(p->'services') is distinct from 3
     or p->'services'->0->>'protocol' is distinct from 'ftp' then
    raise exception 'profile A services wrong: %', p->'services';
  end if;
  if p->'http_paths' is distinct from '[{"http_method": "GET", "path": "/developmentserver/metadatauploader", "event_count": 1, "last_seen": "2026-11-24T21:00:00+09:00"}]'::jsonb then
    raise exception 'profile A http_paths wrong: %', p->'http_paths';
  end if;
  if jsonb_array_length(p->'candidate_cves') is distinct from 1
     or p->'candidate_cves'->0->>'cve_id' is distinct from 'CVE-2025-31324'
     or (p->'candidate_cves'->0->>'event_count')::int is distinct from 1 then
    raise exception 'profile A candidate_cves wrong: %', p->'candidate_cves';
  end if;
  -- Label history, newest first: US (2 events), JP (1), unlabeled D (1).
  if jsonb_array_length(p->'labels') is distinct from 3
     or p->'labels'->0->>'src_country' is distinct from 'US'
     or (p->'labels'->0->>'event_count')::int is distinct from 2
     or p->'labels'->0->>'enrichment_db_version' is distinct from '2026-11' then
    raise exception 'profile A labels wrong: %', p->'labels';
  end if;

  -- Neither full hash (A's nor the colliding D's) appears in the profile.
  if strpos(p::text, repeat('a', 64)) > 0
     or strpos(p::text, repeat('a', 16) || repeat('d', 48)) > 0 then
    raise exception 'profile leaked a full hash';
  end if;

  if public.admin_source_profile('0123456789abcdef') is not null then
    raise exception 'unknown source must return NULL';
  end if;
end $$;

-- 4. anon and authenticated cannot execute either function.
do $$
declare
  v_role text;
  v_fn text;
begin
  foreach v_role in array array['anon', 'authenticated'] loop
    foreach v_fn in array array[
      'public.admin_source_list(timestamptz, integer, integer)',
      'public.admin_source_profile(text)'
    ] loop
      if has_function_privilege(v_role, v_fn, 'EXECUTE') then
        raise exception 'SECURITY FAILURE: % can execute %', v_role, v_fn;
      end if;
    end loop;
  end loop;
  foreach v_fn in array array[
    'public.admin_source_list(timestamptz, integer, integer)',
    'public.admin_source_profile(text)'
  ] loop
    if not has_function_privilege('service_role', v_fn, 'EXECUTE') then
      raise exception 'service_role cannot execute %', v_fn;
    end if;
  end loop;
end $$;

set local role anon;
do $$
begin
  begin
    perform public.admin_source_profile(repeat('a', 16));
    raise exception 'SECURITY FAILURE: anon executed admin_source_profile';
  exception when insufficient_privilege then null;
  end;
  begin
    perform public.admin_source_list(now(), 7, 10);
    raise exception 'SECURITY FAILURE: anon executed admin_source_list';
  exception when insufficient_privilege then null;
  end;
end $$;
reset role;

set local role authenticated;
do $$
begin
  begin
    perform public.admin_source_profile(repeat('a', 16));
    raise exception 'SECURITY FAILURE: authenticated executed admin_source_profile';
  exception when insufficient_privilege then null;
  end;
  begin
    perform public.admin_source_list(now(), 7, 10);
    raise exception 'SECURITY FAILURE: authenticated executed admin_source_list';
  exception when insufficient_privilege then null;
  end;
end $$;
reset role;

rollback;

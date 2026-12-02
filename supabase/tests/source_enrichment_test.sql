-- =============================================================================
-- Attackarium — source enrichment (#113 Phase A1) boundary tests
-- =============================================================================
\set ON_ERROR_STOP on

begin;

insert into public.sensors (id, name, type, region, is_active, last_heartbeat_at)
values ('sensor-enrich-01', 'Synthetic Enrichment Sensor', 'combined', 'us-east-1', true, now());

-- 1. commit_ingest_batch stores country, ASN, organization, network type, and provenance.
do $$
declare
  r record;
begin
  perform * from public.commit_ingest_batch(
    'sensor-enrich-01', 'req-enrich-0001', now(), now() + interval '10 minutes', 60,
    pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
      'id', 'a1b2c3d4-0000-4000-8000-000000000001',
      'observed_at', '2026-11-29T08:00:00Z',
      'protocol', 'ssh',
      'dst_port', 22,
      'event_type', 'ssh_login_attempt',
      'src_ip_hash', pg_catalog.repeat('a', 64),
      'src_country', 'US',
      'src_asn', 'AS16509',
      'src_as_org', 'Amazon.com, Inc.',
      'src_network_type', 'cloud',
      'network_type_version', 'asn-v1',
      'enrichment_source', 'dbip-lite',
      'enrichment_db_version', '2026-11',
      'metadata', '{}'::jsonb
    ))
  );
  select * into strict r from public.attack_events where id = 'a1b2c3d4-0000-4000-8000-000000000001';
  if r.src_country is distinct from 'US' or r.src_asn is distinct from 'AS16509'
     or r.src_as_org is distinct from 'Amazon.com, Inc.'
     or r.src_network_type is distinct from 'cloud' or r.network_type_version is distinct from 'asn-v1'
     or r.enrichment_source is distinct from 'dbip-lite' or r.enrichment_db_version is distinct from '2026-11' then
    raise exception 'enrichment not stored as sent: %', row_to_json(r);
  end if;

  -- The public view still hides per-event country and ASN.
  select * into strict r from public.public_events where id = 'a1b2c3d4-0000-4000-8000-000000000001';
  if r.src_country is not null or r.src_asn is not null then
    raise exception 'public_events exposed per-event country/ASN';
  end if;
end $$;

-- 1b. Events without enrichment keep every new column NULL.
do $$
declare
  r record;
begin
  perform * from public.commit_ingest_batch(
    'sensor-enrich-01', 'req-enrich-0002', now(), now() + interval '10 minutes', 60,
    pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
      'id', 'a1b2c3d4-0000-4000-8000-000000000002',
      'observed_at', '2026-11-29T08:00:01Z',
      'protocol', 'http',
      'dst_port', 80,
      'event_type', 'http_request',
      'metadata', '{}'::jsonb
    ))
  );
  select * into strict r from public.attack_events where id = 'a1b2c3d4-0000-4000-8000-000000000002';
  if r.src_as_org is not null or r.src_network_type is not null or r.network_type_version is not null
     or r.enrichment_source is not null or r.enrichment_db_version is not null then
    raise exception 'unenriched event got enrichment values: %', row_to_json(r);
  end if;
end $$;

-- 2. Column checks reject out-of-vocabulary or unsafe values.
do $$
declare
  v_case text;
  v_bad jsonb;
begin
  foreach v_case in array array[
    'src_network_type=residential',
    'enrichment_source=maxmind',
    'enrichment_db_version=2026-13',
    'network_type_version=ASN V1',
    'src_as_org=ctl'
  ] loop
    v_bad := pg_catalog.jsonb_build_object(
      'id', 'a1b2c3d4-0000-4000-8000-0000000000ff',
      'observed_at', '2026-11-29T08:00:02Z',
      'protocol', 'ssh',
      'dst_port', 22,
      'event_type', 'ssh_login_attempt',
      'metadata', '{}'::jsonb
    );
    if v_case = 'src_as_org=ctl' then
      v_bad := v_bad || pg_catalog.jsonb_build_object('src_as_org', 'Evil' || pg_catalog.chr(7) || 'Org');
    else
      v_bad := v_bad || pg_catalog.jsonb_build_object(split_part(v_case, '=', 1), split_part(v_case, '=', 2));
    end if;
    begin
      perform * from public.commit_ingest_batch(
        'sensor-enrich-01', 'req-enrich-bad-' || pg_catalog.md5(v_case), now(),
        now() + interval '10 minutes', 60, pg_catalog.jsonb_build_array(v_bad)
      );
      raise exception 'check did not reject %', v_case;
    exception
      when check_violation then null;
    end;
  end loop;
end $$;

-- 3. record_sensor_geoip: valid, null, older ignored, malformed rejected.
do $$
declare
  r record;
begin
  if not public.record_sensor_geoip('sensor-enrich-01', timestamptz '2026-11-29 08:00:00+00', '2026-11') then
    raise exception 'valid geoip report was rejected';
  end if;
  if public.record_sensor_geoip('sensor-enrich-01', timestamptz '2026-11-29 07:00:00+00', '2026-10') then
    raise exception 'an older geoip report replaced a newer one';
  end if;
  if public.record_sensor_geoip('sensor-enrich-01', timestamptz '2026-11-29 09:00:00+00', 'latest') then
    raise exception 'malformed geoip version accepted';
  end if;
  select * into strict r from public.sensors where id = 'sensor-enrich-01';
  if r.geoip_version is distinct from '2026-11'
     or r.geoip_reported_at is distinct from timestamptz '2026-11-29 08:00:00+00' then
    raise exception 'geoip version not stored as reported: %', row_to_json(r);
  end if;
  if not public.record_sensor_geoip('sensor-enrich-01', timestamptz '2026-11-29 10:00:00+00', null) then
    raise exception 'clearing report was rejected';
  end if;
  select * into strict r from public.sensors where id = 'sensor-enrich-01';
  if r.geoip_version is not null
     or r.geoip_reported_at is distinct from timestamptz '2026-11-29 10:00:00+00' then
    raise exception 'null geoip version not stored with its receive time: %', row_to_json(r);
  end if;
  -- A delayed report older than the clear must not bring a version back.
  if public.record_sensor_geoip('sensor-enrich-01', timestamptz '2026-11-29 09:00:00+00', '2026-11') then
    raise exception 'a delayed report overwrote a newer clear';
  end if;
end $$;

-- 4. geoip_releases validates rows.
insert into public.geoip_releases (
  version, country_object, country_gz_sha256, country_mmdb_sha256, country_gz_bytes, country_build_epoch,
  asn_object, asn_gz_sha256, asn_mmdb_sha256, asn_gz_bytes, asn_build_epoch
) values (
  '2026-11', 'dbip-lite/2026-11/country.mmdb.gz', pg_catalog.repeat('a', 64), pg_catalog.repeat('b', 64), 4205904, 1793501259,
  'dbip-lite/2026-11/asn.mmdb.gz', pg_catalog.repeat('c', 64), pg_catalog.repeat('d', 64), 5237630, 1793501563
);
do $$
begin
  begin
    insert into public.geoip_releases (
      version, country_object, country_gz_sha256, country_mmdb_sha256, country_gz_bytes, country_build_epoch,
      asn_object, asn_gz_sha256, asn_mmdb_sha256, asn_gz_bytes, asn_build_epoch
    ) values (
      '2026-12', '../etc/passwd', pg_catalog.repeat('a', 64), pg_catalog.repeat('b', 64), 1, 1,
      'dbip-lite/2026-12/asn.mmdb.gz', pg_catalog.repeat('c', 64), pg_catalog.repeat('d', 64), 1, 1
    );
    raise exception 'geoip_releases accepted an unexpected object path';
  exception
    when check_violation then null;
  end;
  -- Each object must belong to the row's own release.
  begin
    insert into public.geoip_releases (
      version, country_object, country_gz_sha256, country_mmdb_sha256, country_gz_bytes, country_build_epoch,
      asn_object, asn_gz_sha256, asn_mmdb_sha256, asn_gz_bytes, asn_build_epoch
    ) values (
      '2026-12', 'dbip-lite/2026-11/country.mmdb.gz', pg_catalog.repeat('a', 64), pg_catalog.repeat('b', 64), 1, 1,
      'dbip-lite/2026-12/asn.mmdb.gz', pg_catalog.repeat('c', 64), pg_catalog.repeat('d', 64), 1, 1
    );
    raise exception 'geoip_releases accepted an object from another release';
  exception
    when check_violation then null;
  end;
  if not (select relforcerowsecurity from pg_catalog.pg_class where oid = 'public.geoip_releases'::regclass) then
    raise exception 'geoip_releases does not force row level security';
  end if;
end $$;

-- 5. Never exposed publicly. The one exception is the latest network type per
-- source on public_sources (ADR-030); AS organization and versions stay private.
do $$
begin
  if exists (
    select 1 from information_schema.columns
    where table_schema = 'public'
      and table_name like 'public\_%'
      and column_name in ('src_as_org', 'src_network_type', 'network_type_version', 'enrichment_source',
                          'enrichment_db_version', 'geoip_version', 'geoip_reported_at')
      and not (table_name = 'public_sources' and column_name = 'src_network_type')
  ) then
    raise exception 'enrichment columns leaked into a public view';
  end if;
end $$;

-- 6. The dispatcher accepts the new job and still rejects unknown ones.
do $$
begin
  perform public.observation_jobs_dispatch('geoip-refresh'); -- no pg_net in CI: returns NULL
  begin
    perform public.observation_jobs_dispatch('geoip-delete');
    raise exception 'dispatcher accepted an unknown job';
  exception
    when invalid_parameter_value then null;
  end;
end $$;

-- 7. anon and authenticated cannot read releases, call the RPC, or read the new columns.
set local role anon;
do $$
begin
  perform 1 from public.geoip_releases;
  raise exception 'SECURITY FAILURE: anon read geoip_releases';
exception
  when insufficient_privilege then null;
end $$;
do $$
begin
  perform public.record_sensor_geoip('sensor-enrich-01', now(), '2026-11');
  raise exception 'SECURITY FAILURE: anon executed record_sensor_geoip';
exception
  when insufficient_privilege then null;
end $$;
do $$
begin
  perform src_as_org from public.attack_events;
  raise exception 'SECURITY FAILURE: anon read attack_events.src_as_org';
exception
  when insufficient_privilege then null;
end $$;
reset role;

set local role authenticated;
do $$
begin
  perform 1 from public.geoip_releases;
  raise exception 'SECURITY FAILURE: authenticated read geoip_releases';
exception
  when insufficient_privilege then null;
end $$;
do $$
begin
  insert into public.geoip_releases (version) values ('2027-01');
  raise exception 'SECURITY FAILURE: authenticated wrote geoip_releases';
exception
  when insufficient_privilege then null;
end $$;
do $$
begin
  perform public.record_sensor_geoip('sensor-enrich-01', now(), '2026-11');
  raise exception 'SECURITY FAILURE: authenticated executed record_sensor_geoip';
exception
  when insufficient_privilege then null;
end $$;
do $$
begin
  perform geoip_version from public.sensors;
  raise exception 'SECURITY FAILURE: authenticated read sensors.geoip_version';
exception
  when insufficient_privilege then null;
end $$;
reset role;

rollback;

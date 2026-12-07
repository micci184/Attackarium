-- =============================================================================
-- Attackarium — public source-context aggregates (#113 Phase A5)
-- =============================================================================
-- Session TimeZone is UTC+9 so a UTC day boundary is not the local midnight.
-- Fixed clock: p_now = 2026-11-25 01:30 UTC, so the windows end (exclusive)
-- at 2026-11-25 and the 1-day window is 2026-11-24.
\set ON_ERROR_STOP on

begin;

set local time zone interval '+09:00';

insert into public.sensors (id, name, type, region, is_active)
values ('sensor-srcctx-01', 'Source Context Sensor', 'combined', 'us-east-1', true);

-- 2026-11-24: US from sources a, b, c (a twice; AS16509, cloud)
--             JP from sources d, e (AS2516, unclassified)
--             unlabeled events from sources h and d (d is also a JP source)
-- 2026-11-20: DE from source f (AS24940, hosting)      -> 7- and 30-day windows only
-- 2026-11-25 00:30 UTC: US from source g               -> after the window end
insert into public.attack_events (
  id, sensor_id, observed_at, protocol, dst_port, event_type, src_ip_hash,
  src_country, src_asn, src_as_org, src_network_type, network_type_version,
  enrichment_source, enrichment_db_version
)
values
  ('e5000000-0000-4000-8000-000000000001', 'sensor-srcctx-01', timestamptz '2026-11-24 00:10:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-a', 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud', 'asn-v1', 'dbip-lite', '2026-11'),
  ('e5000000-0000-4000-8000-000000000002', 'sensor-srcctx-01', timestamptz '2026-11-24 05:00:00+00', 'http', 80, 'http_request', 'hash-a', 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud', 'asn-v1', 'dbip-lite', '2026-11'),
  ('e5000000-0000-4000-8000-000000000003', 'sensor-srcctx-01', timestamptz '2026-11-24 06:00:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-b', 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud', 'asn-v1', 'dbip-lite', '2026-11'),
  ('e5000000-0000-4000-8000-000000000004', 'sensor-srcctx-01', timestamptz '2026-11-24 23:59:00+00', 'redis', 6379, 'redis_command', 'hash-c', 'US', 'AS16509', 'Amazon Data Services', 'cloud', 'asn-v1', 'dbip-lite', '2026-11'),
  ('e5000000-0000-4000-8000-000000000005', 'sensor-srcctx-01', timestamptz '2026-11-24 07:00:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-d', 'JP', 'AS2516', 'KDDI CORPORATION', 'unclassified', 'asn-v1', 'dbip-lite', '2026-11'),
  ('e5000000-0000-4000-8000-000000000006', 'sensor-srcctx-01', timestamptz '2026-11-24 08:00:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-e', 'JP', 'AS2516', 'KDDI CORPORATION', 'unclassified', 'asn-v1', 'dbip-lite', '2026-11'),
  ('e5000000-0000-4000-8000-000000000007', 'sensor-srcctx-01', timestamptz '2026-11-24 09:00:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-h', null, null, null, null, null, null, null),
  ('e5000000-0000-4000-8000-000000000010', 'sensor-srcctx-01', timestamptz '2026-11-24 10:00:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-d', null, null, null, null, null, null, null),
  ('e5000000-0000-4000-8000-000000000008', 'sensor-srcctx-01', timestamptz '2026-11-20 12:00:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-f', 'DE', 'AS24940', 'Hetzner Online GmbH', 'hosting', 'asn-v1', 'dbip-lite', '2026-11'),
  ('e5000000-0000-4000-8000-000000000009', 'sensor-srcctx-01', timestamptz '2026-11-25 00:30:00+00', 'ssh', 22, 'ssh_login_attempt', 'hash-g', 'US', 'AS16509', 'Amazon.com, Inc.', 'cloud', 'asn-v1', 'dbip-lite', '2026-11');

select public.rollup_source_context(timestamptz '2026-11-25 01:30:00+00', 8);

-- 1. Daily history: UTC days, distinct sources, most frequent AS organization.
do $$
declare
  r record;
begin
  select * into strict r from public.source_context_daily_counts
  where date_utc = date '2026-11-24' and dimension = 'country' and dimension_key = 'US';
  if r.event_count <> 4 or r.unique_source_count <> 3 or r.as_org is not null then
    raise exception 'daily US row wrong: %', row_to_json(r);
  end if;

  select * into strict r from public.source_context_daily_counts
  where date_utc = date '2026-11-24' and dimension = 'asn' and dimension_key = 'AS16509';
  if r.as_org is distinct from 'Amazon.com, Inc.' or r.unique_source_count <> 3 then
    raise exception 'daily AS16509 row wrong: %', row_to_json(r);
  end if;

  select * into strict r from public.source_context_daily_counts
  where date_utc = date '2026-11-24' and dimension = 'network_type' and dimension_key = 'unknown';
  if r.event_count <> 2 or r.unique_source_count <> 2 then
    raise exception 'daily unknown network_type row wrong: %', row_to_json(r);
  end if;

  -- 23:59 UTC on 11-24 is 11-25 local time, but it still counts on 11-24 (UTC).
  -- 00:30 UTC on 11-25 is a separate UTC day.
  select * into strict r from public.source_context_daily_counts
  where date_utc = date '2026-11-25' and dimension = 'country' and dimension_key = 'US';
  if r.unique_source_count <> 1 then
    raise exception 'daily 11-25 US row wrong: %', row_to_json(r);
  end if;

  if not exists (
    select 1 from public.source_context_daily_counts
    where date_utc = date '2026-11-20' and dimension = 'asn' and dimension_key = 'AS24940'
  ) then
    raise exception 'daily 11-20 row missing';
  end if;
end $$;

-- 2. A bounded rebuild keeps older days (frozen history).
do $$
begin
  perform public.rebuild_source_context_daily_counts(date '2026-11-24', timestamptz '2026-11-25 01:30:00+00');
  if not exists (
    select 1 from public.source_context_daily_counts
    where date_utc = date '2026-11-20' and dimension = 'country' and dimension_key = 'DE'
  ) then
    raise exception 'bounded rebuild deleted a day before its start';
  end if;
end $$;

-- 3. Windows end at the last complete UTC day; later events are excluded.
do $$
declare
  r record;
begin
  select * into strict r from public.source_context_window_counts
  where window_days = 1 and dimension = 'country' and dimension_key = 'US';
  if r.window_start <> date '2026-11-24' or r.window_end <> date '2026-11-25'
     or r.event_count <> 4 or r.unique_source_count <> 3 then
    raise exception '1-day US window wrong: %', row_to_json(r);
  end if;

  if exists (
    select 1 from public.source_context_window_counts
    where window_days = 1 and dimension_key = 'DE'
  ) then
    raise exception '1-day window includes 11-20';
  end if;

  select * into strict r from public.source_context_window_counts
  where window_days = 7 and dimension = 'country' and dimension_key = 'DE';
  if r.window_start <> date '2026-11-18' or r.unique_source_count <> 1 then
    raise exception '7-day DE window wrong: %', row_to_json(r);
  end if;
end $$;

-- 4. Before 01:00 UTC the windows still end the day before (publication delay).
do $$
begin
  perform public.rebuild_source_context_windows(timestamptz '2026-11-25 00:59:00+00');
  if exists (
    select 1 from public.source_context_window_counts where window_end <> date '2026-11-24'
  ) then
    raise exception 'windows ending 11-25 survived before 01:00 UTC';
  end if;
  -- The 1-day window [11-23, 11-24) has no events; the 7-day one has DE.
  if exists (select 1 from public.source_context_window_counts where window_days = 1) then
    raise exception '1-day window before 01:00 UTC is not empty';
  end if;
  if not exists (
    select 1 from public.source_context_window_counts
    where window_days = 7 and dimension_key = 'DE'
  ) then
    raise exception '7-day window before 01:00 UTC lost 11-20';
  end if;
end $$;

select public.rebuild_source_context_windows(timestamptz '2026-11-25 01:30:00+00');

-- 5. Argument checks.
do $$
begin
  begin
    perform public.rollup_source_context(null, 8);
    raise exception 'null p_now was accepted';
  exception
    when invalid_parameter_value then null;
  end;
  begin
    perform public.rollup_source_context(now(), 7);
    raise exception 'window below 8 days was accepted';
  exception
    when invalid_parameter_value then null;
  end;
  begin
    perform public.rebuild_source_context_windows(null);
    raise exception 'null p_now was accepted (windows)';
  exception
    when invalid_parameter_value then null;
  end;
end $$;

-- 6. Public view as anon: k = 3 distinct sources; smaller keys merge into 'other'.
set local role anon;
do $$
declare
  r record;
  v_keys text[];
begin
  select array_agg(dimension_key order by dimension_key) into v_keys
  from public.public_source_context
  where window_days = 1 and dimension = 'country';
  if v_keys is distinct from array['US', 'other', 'total'] then
    raise exception 'anon 1-day country keys %, expected {US,other,total}', v_keys;
  end if;

  -- other = JP {d, e} and unknown {h, d}, counted as one set: 3 sources, 4 events.
  select * into strict r from public.public_source_context
  where window_days = 1 and dimension = 'country' and dimension_key = 'other';
  if r.unique_source_count <> 3 or r.event_count <> 4 or r.as_org is not null then
    raise exception 'anon 1-day other row wrong (overlapping source counted twice?): %', row_to_json(r);
  end if;

  -- total = {a, b, c, d, e, h}: d is counted once although it has two labels.
  select * into strict r from public.public_source_context
  where window_days = 1 and dimension = 'country' and dimension_key = 'total';
  if r.unique_source_count <> 6 or r.event_count <> 8 then
    raise exception 'anon 1-day total row wrong: %', row_to_json(r);
  end if;

  select * into strict r from public.public_source_context
  where window_days = 1 and dimension = 'asn' and dimension_key = 'AS16509';
  if r.as_org is distinct from 'Amazon.com, Inc.' or r.unique_source_count <> 3 then
    raise exception 'anon AS16509 row wrong: %', row_to_json(r);
  end if;

  -- A single DE source never appears by name in any window.
  if exists (
    select 1 from public.public_source_context
    where dimension_key in ('DE', 'JP', 'AS24940', 'AS2516', 'hosting', 'unknown')
  ) then
    raise exception 'SECURITY FAILURE: a key below k is public';
  end if;

  -- 7-day other = {d, e} JP + {f} DE + {h, d} unknown = {d, e, f, h}.
  select * into strict r from public.public_source_context
  where window_days = 7 and dimension = 'country' and dimension_key = 'other';
  if r.unique_source_count <> 4 then
    raise exception 'anon 7-day other row wrong: %', row_to_json(r);
  end if;

  begin
    perform 1 from public.source_context_daily_counts;
    raise exception 'SECURITY FAILURE: anon read source_context_daily_counts';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform 1 from public.source_context_window_counts;
    raise exception 'SECURITY FAILURE: anon read source_context_window_counts';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform public.rollup_source_context(now(), 8);
    raise exception 'SECURITY FAILURE: anon executed rollup_source_context';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform public.rebuild_source_context_daily_counts(null, now());
    raise exception 'SECURITY FAILURE: anon executed rebuild_source_context_daily_counts';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform public.rebuild_source_context_windows(now());
    raise exception 'SECURITY FAILURE: anon executed rebuild_source_context_windows';
  exception
    when insufficient_privilege then null;
  end;
end $$;
reset role;

set local role authenticated;
do $$
begin
  if not exists (select 1 from public.public_source_context where dimension_key = 'US') then
    raise exception 'authenticated cannot read public_source_context';
  end if;
  begin
    perform 1 from public.source_context_daily_counts;
    raise exception 'SECURITY FAILURE: authenticated read source_context_daily_counts';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform 1 from public.source_context_window_counts;
    raise exception 'SECURITY FAILURE: authenticated read source_context_window_counts';
  exception
    when insufficient_privilege then null;
  end;
  begin
    perform public.rollup_source_context(now(), 8);
    raise exception 'SECURITY FAILURE: authenticated executed rollup_source_context';
  exception
    when insufficient_privilege then null;
  end;
end $$;
reset role;

-- 6b. EXECUTE is not granted to public roles (checked directly, not only by
--     a runtime failure that a table-privilege error could also cause).
do $$
declare
  v_role text;
  v_fn text;
begin
  foreach v_role in array array['anon', 'authenticated'] loop
    foreach v_fn in array array[
      'public.rollup_source_context(timestamptz, integer)',
      'public.rebuild_source_context_daily_counts(date, timestamptz)',
      'public.rebuild_source_context_windows(timestamptz)',
      'public.write_source_context_daily_sources(date)',
      'public.refresh_source_context_daily_sources(date, timestamptz)'
    ] loop
      if has_function_privilege(v_role, v_fn, 'EXECUTE') then
        raise exception 'SECURITY FAILURE: % can execute %', v_role, v_fn;
      end if;
    end loop;
    if has_table_privilege(v_role, 'public.source_context_daily_counts', 'SELECT')
       or has_table_privilege(v_role, 'public.source_context_window_counts', 'SELECT')
       or has_table_privilege(v_role, 'public.source_context_daily_sources', 'SELECT') then
      raise exception 'SECURITY FAILURE: % can select a private source-context table', v_role;
    end if;
    if not has_table_privilege(v_role, 'public.public_source_context', 'SELECT') then
      raise exception '% cannot select public_source_context', v_role;
    end if;
  end loop;
end $$;

-- 7. The view has no hash, address, or intra-day column and is a barrier view.
do $$
begin
  if exists (
    select 1 from information_schema.columns
    where table_schema = 'public' and table_name = 'public_source_context'
      and column_name not in (
        'window_days', 'window_start', 'window_end', 'dimension', 'dimension_key',
        'as_org', 'event_count', 'unique_source_count'
      )
  ) then
    raise exception 'public_source_context exposes an unexpected column';
  end if;
  if not exists (
    select 1 from pg_class c
    where c.oid = 'public.public_source_context'::regclass
      and c.reloptions @> array['security_barrier=true']
  ) then
    raise exception 'public_source_context is not a security_barrier view';
  end if;
end $$;

-- 8. Maintenance runs the source-context rollup.
do $$
begin
  delete from public.source_context_window_counts;
  perform * from public.run_observation_maintenance(timestamptz '2026-11-25 01:30:00+00', 30, 8);
  if not exists (
    select 1 from public.source_context_window_counts
    where window_days = 1 and dimension_key = 'US'
  ) then
    raise exception 'run_observation_maintenance did not rebuild source context';
  end if;
end $$;

-- 9. The per-day source set: windows read it (not events), hashless events
--    count as events but not sources, and days past 31 are pruned.
do $$
declare
  r record;
begin
  if (select count(*) from public.source_context_daily_sources
      where date_utc = date '2026-11-24' and dimension = 'country' and src_ip_hash = 'hash-d') <> 2 then
    raise exception 'source d should have a JP row and an unknown row on 11-24';
  end if;

  -- An event added without a rebuild does not change the windows.
  insert into public.attack_events (id, sensor_id, observed_at, protocol, dst_port, event_type, src_ip_hash)
  values ('e5000000-0000-4000-8000-000000000011', 'sensor-srcctx-01', timestamptz '2026-11-23 12:00:00+00',
          'ssh', 22, 'ssh_login_attempt', null);
  perform public.rebuild_source_context_windows(timestamptz '2026-11-25 01:30:00+00');
  select * into strict r from public.source_context_window_counts
  where window_days = 7 and dimension = 'country' and dimension_key = 'total';
  if r.event_count <> 9 or r.unique_source_count <> 7 then
    raise exception '7-day total before the daily rebuild wrong: %', row_to_json(r);
  end if;

  perform public.rollup_source_context(timestamptz '2026-11-25 01:30:00+00', 8);
  select * into strict r from public.source_context_window_counts
  where window_days = 7 and dimension = 'country' and dimension_key = 'total';
  if r.event_count <> 10 or r.unique_source_count <> 7 then
    raise exception 'hashless event not counted as an event only: %', row_to_json(r);
  end if;

  insert into public.source_context_daily_sources (date_utc, dimension, dimension_key, src_ip_hash, event_count)
  values (date '2026-10-20', 'country', 'US', 'hash-old', 1);
  perform public.rebuild_source_context_daily_counts(date '2026-11-24', timestamptz '2026-11-25 01:30:00+00');
  if exists (select 1 from public.source_context_daily_sources where date_utc < date '2026-10-25') then
    raise exception 'per-day source rows older than 31 days were kept';
  end if;
  if not exists (select 1 from public.source_context_daily_sources where date_utc = date '2026-11-20') then
    raise exception 'bounded rebuild dropped a retained day';
  end if;
end $$;

-- 10. Late events after a maintenance gap, full rebuilds, and the operator
--     refresh after a label rollback.
do $$
declare
  v_total_before bigint;
  r record;
begin
  -- a. Last refresh just after 11-20 00:00 UTC; an event observed 11-12
  --    23:59:59 (validated before that scan, committed after it, so 7 days
  --    before its receipt) shows up during the gap, before the 8-day rollup
  --    start (11-17). The source set is refreshed back to 11-12 (8 days before
  --    the last refresh), so the 30-day window counts it, while the frozen
  --    daily history still starts at 11-17.
  update public.source_context_daily_counts set updated_at = timestamptz '2026-11-20 00:00:01+00';
  select event_count into strict v_total_before from public.source_context_window_counts
  where window_days = 30 and dimension = 'country' and dimension_key = 'total';
  insert into public.attack_events (
    id, sensor_id, observed_at, protocol, dst_port, event_type, src_ip_hash,
    src_country, src_asn, src_as_org, src_network_type
  )
  values ('e5000000-0000-4000-8000-000000000012', 'sensor-srcctx-01', timestamptz '2026-11-12 23:59:59+00',
          'ssh', 22, 'ssh_login_attempt', 'hash-late', 'FR', 'AS16276', 'OVH SAS', 'hosting');
  perform public.rollup_source_context(timestamptz '2026-11-25 01:30:00+00', 8);
  select * into strict r from public.source_context_window_counts
  where window_days = 30 and dimension = 'country' and dimension_key = 'total';
  if r.event_count <> v_total_before + 1 then
    raise exception 'late event missing from the 30-day window after a gap: % (before %)', row_to_json(r), v_total_before;
  end if;
  if exists (select 1 from public.source_context_daily_counts where date_utc = date '2026-11-12') then
    raise exception 'gap refresh rewrote frozen daily history before the rollup window';
  end if;

  -- b. A full rebuild derives old daily counts, then prunes the old source rows.
  insert into public.attack_events (
    id, sensor_id, observed_at, protocol, dst_port, event_type, src_ip_hash, src_country
  )
  values ('e5000000-0000-4000-8000-000000000013', 'sensor-srcctx-01', timestamptz '2026-10-01 12:00:00+00',
          'ssh', 22, 'ssh_login_attempt', 'hash-old', 'BR');
  perform public.rebuild_source_context_daily_counts(null, timestamptz '2026-11-25 01:30:00+00');
  if not exists (
    select 1 from public.source_context_daily_counts
    where date_utc = date '2026-10-01' and dimension = 'country' and dimension_key = 'BR'
  ) then
    raise exception 'full rebuild did not derive the old daily count';
  end if;
  if exists (select 1 from public.source_context_daily_sources where date_utc < date '2026-10-25') then
    raise exception 'full rebuild kept source rows past 31 days';
  end if;

  -- c. Label rollback: clear the 11-20 labels, refresh the source set, and the
  --    windows drop them while the frozen daily history keeps them.
  update public.attack_events
  set src_country = null, src_asn = null, src_as_org = null, src_network_type = null
  where id = 'e5000000-0000-4000-8000-000000000008';
  --    A start before the retention range is pruned back to 31 days.
  perform public.refresh_source_context_daily_sources(date '2026-10-01', timestamptz '2026-11-25 01:30:00+00');
  if exists (select 1 from public.source_context_daily_sources where date_utc < date '2026-10-25') then
    raise exception 'operator refresh kept source rows past 31 days';
  end if;
  perform public.rebuild_source_context_windows(timestamptz '2026-11-25 01:30:00+00');
  if exists (select 1 from public.source_context_window_counts where dimension_key in ('DE', 'AS24940')) then
    raise exception 'cleared labels still in the windows after the refresh';
  end if;
  if not exists (
    select 1 from public.source_context_daily_counts
    where date_utc = date '2026-11-20' and dimension_key = 'DE'
  ) then
    raise exception 'operator refresh rewrote the frozen daily history';
  end if;

  -- d. No refresh yet (no daily counts): the whole retained range is
  --    rewritten, so a late event before the rollup start still counts.
  delete from public.source_context_daily_counts;
  select event_count into strict v_total_before from public.source_context_window_counts
  where window_days = 30 and dimension = 'country' and dimension_key = 'total';
  insert into public.attack_events (id, sensor_id, observed_at, protocol, dst_port, event_type, src_ip_hash)
  values ('e5000000-0000-4000-8000-000000000014', 'sensor-srcctx-01', timestamptz '2026-11-01 12:00:00+00',
          'ssh', 22, 'ssh_login_attempt', 'hash-first');
  perform public.rollup_source_context(timestamptz '2026-11-25 01:30:00+00', 8);
  select * into strict r from public.source_context_window_counts
  where window_days = 30 and dimension = 'country' and dimension_key = 'total';
  if r.event_count <> v_total_before + 1 then
    raise exception 'late event missing without a refresh watermark: % (before %)', row_to_json(r), v_total_before;
  end if;

  begin
    perform public.refresh_source_context_daily_sources(null, timestamptz '2026-11-25 01:30:00+00');
    raise exception 'refresh accepted a NULL start date';
  exception when sqlstate '22023' then null;
  end;
end $$;

rollback;

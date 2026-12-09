-- =============================================================================
-- Attackarium — bounded public_events reads and counts use the hour index
-- =============================================================================
\set ON_ERROR_STOP on

begin;

insert into public.sensors (id, name, type, region, is_active)
values ('sensor-houridx-01', 'Hour Index Sensor', 'combined', 'us-east-1', true);

insert into public.attack_events (id, sensor_id, observed_at, protocol, dst_port, event_type)
select gen_random_uuid(), 'sensor-houridx-01', now() - (g * interval '1 minute'), 'ssh', 22, 'ssh_login_attempt'
from generate_series(1, 5000) as g;

analyze public.attack_events;

-- 1. The index exists and matches the view's observed_at expression.
do $$
begin
  if not exists (
    select 1 from pg_indexes
    where schemaname = 'public' and indexname = 'attack_events_observed_hour_cover_idx'
  ) then
    raise exception 'attack_events_observed_hour_cover_idx is missing';
  end if;
  if exists (
    select 1 from pg_indexes
    where schemaname = 'public' and indexname = 'attack_events_observed_hour_idx'
  ) then
    raise exception 'the uncovered hour index should be replaced';
  end if;
  -- Counts must be able to run index-only: the view's cutoff (raw
  -- observed_at) and the explorer filters are covered. Plan choice on a small
  -- test table is not stable, so the definition is checked directly.
  if pg_get_indexdef('public.attack_events_observed_hour_cover_idx'::regclass)
     !~ 'INCLUDE \(observed_at, protocol, attack_category\)' then
    raise exception 'hour index does not cover counts: %',
      pg_get_indexdef('public.attack_events_observed_hour_cover_idx'::regclass);
  end if;
end $$;

-- 2. As anon, a bounded read of public_events uses the index (no seq scan).
set local role anon;
set local enable_seqscan = off;

do $$
declare
  v_plan text := '';
  v_line text;
begin
  for v_line in
    execute 'explain (costs off) select * from public.public_events
             where observed_at >= now() - interval ''48 hours''
             order by observed_at desc limit 12'
  loop
    v_plan := v_plan || v_line || E'\n';
  end loop;
  if v_plan !~ 'attack_events_observed_hour_cover_idx' then
    raise exception 'bounded public_events read does not use the hour index:%', E'\n' || v_plan;
  end if;
end $$;

reset role;

-- attack_events is vacuumed after a small share of inserts, so index-only
-- counts through public_events stay index-only.
do $$
declare
  v_options text[];
begin
  select c.reloptions into v_options
  from pg_catalog.pg_class c
  where c.oid = 'public.attack_events'::regclass;
  if not ('autovacuum_vacuum_insert_scale_factor=0.02' = any (coalesce(v_options, '{}'))) then
    raise exception 'attack_events insert vacuum scale factor not set: %', v_options;
  end if;
end $$;

rollback;

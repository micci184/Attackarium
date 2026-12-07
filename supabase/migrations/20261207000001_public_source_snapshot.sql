-- =============================================================================
-- Precomputed public source list (ADR-030 performance follow-up)
-- =============================================================================
-- public_sources and public_source_behavior_summary aggregated up to 30 days
-- of attack_events on every read. A cold read took more than the 3 s anon
-- statement timeout once in production (2026-12-04), and the cost grows with
-- the event count. Both views now read a private snapshot table that the
-- 15-minute observation maintenance rebuilds.
--
-- Publication rules are unchanged: the snapshot uses the same cutoff (start of
-- the previous UTC hour, taken from the maintenance clock), hour-truncated
-- times, and country / network type labels only. Each view gains a trailing
-- window_end column (the cutoff the snapshot was built for), so a stale
-- snapshot after a failed maintenance run is visible rather than silent.
--
-- public_source_profiles stays computed on demand: it reads one source through
-- the source-ID index and does not scan the window.
-- =============================================================================

create table if not exists public.source_window_snapshot (
  window_days integer not null check (window_days in (1, 7, 30)),
  source_id text not null,
  window_end timestamptz not null,
  first_seen timestamptz not null,
  last_seen timestamptz not null,
  active_days integer not null,
  event_count bigint not null,
  service_count integer not null,
  protocols text[] not null,
  dst_ports integer[] not null,
  candidate_cve_event_count bigint not null,
  src_country text,
  src_network_type text,
  behavior text not null check (
    behavior in ('cve_candidate', 'web_attack', 'credential', 'path_probe', 'scan_or_other')
  ),
  primary key (window_days, source_id)
);

comment on table public.source_window_snapshot is
  'PRIVATE. Per-source rows for the 1, 7, and 30-day windows ending at the publication cutoff, rebuilt by rebuild_source_window_snapshot() in the 15-minute maintenance. Published only through public_sources and public_source_behavior_summary.';

alter table public.source_window_snapshot enable row level security;
alter table public.source_window_snapshot force row level security;
revoke all on table public.source_window_snapshot from public, anon, authenticated;
grant all on table public.source_window_snapshot to service_role;

-- -----------------------------------------------------------------------------
-- Rebuild
-- -----------------------------------------------------------------------------
create or replace function public.rebuild_source_window_snapshot(p_now timestamptz)
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_cutoff timestamptz;
  v_rows integer;
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;
  v_cutoff := pg_catalog.date_trunc('hour', (p_now at time zone 'UTC') - interval '1 hour') at time zone 'UTC';

  -- Same lock as the other rollups: a direct call never interleaves with the
  -- maintenance run's delete and insert.
  perform pg_catalog.pg_advisory_xact_lock(8217001);

  delete from public.source_window_snapshot;

  insert into public.source_window_snapshot (
    window_days, source_id, window_end, first_seen, last_seen, active_days, event_count,
    service_count, protocols, dst_ports, candidate_cve_event_count, src_country,
    src_network_type, behavior
  )
  with windowed as (
    select
      w.window_days,
      e.id,
      pg_catalog.left(e.src_ip_hash, 16) as source_id,
      e.observed_at,
      e.protocol,
      e.dst_port,
      e.attack_category,
      e.src_country,
      e.src_network_type,
      exists (select 1 from public.event_cve_matches m where m.event_id = e.id) as has_cve
    from (values (1), (7), (30)) as w(window_days)
    join public.attack_events e
      on e.observed_at >= v_cutoff - pg_catalog.make_interval(hours => 24 * w.window_days)
     and e.observed_at < v_cutoff
    where e.src_ip_hash is not null
  ),
  per_source as (
    select
      x.window_days,
      x.source_id,
      pg_catalog.min(x.observed_at) as first_seen,
      pg_catalog.max(x.observed_at) as last_seen,
      pg_catalog.count(distinct (x.observed_at at time zone 'UTC')::date)::integer as active_days,
      pg_catalog.count(*)::bigint as event_count,
      pg_catalog.count(distinct (x.protocol, x.dst_port))::integer as service_count,
      pg_catalog.array_agg(distinct x.protocol order by x.protocol) as protocols,
      pg_catalog.array_agg(distinct x.dst_port order by x.dst_port) as dst_ports,
      pg_catalog.count(*) filter (where x.has_cve)::bigint as candidate_cve_event_count,
      pg_catalog.bool_or(x.has_cve or x.attack_category = 'suspected_cve_probe') as any_cve,
      pg_catalog.bool_or(x.attack_category = 'web_attack_attempt') as any_web_attack,
      pg_catalog.bool_or(x.attack_category = 'auth_attempt') as any_credential,
      pg_catalog.bool_or(x.attack_category = 'http_path_probe') as any_path_probe
    from windowed x
    group by x.window_days, x.source_id
  ),
  latest_label as (
    select distinct on (x.window_days, x.source_id)
      x.window_days,
      x.source_id,
      x.src_country,
      x.src_network_type
    from windowed x
    where x.src_country is not null or x.src_network_type is not null
    order by x.window_days, x.source_id, x.observed_at desc
  )
  select
    ps.window_days,
    ps.source_id,
    v_cutoff,
    pg_catalog.date_trunc('hour', ps.first_seen at time zone 'UTC') at time zone 'UTC',
    pg_catalog.date_trunc('hour', ps.last_seen at time zone 'UTC') at time zone 'UTC',
    ps.active_days,
    ps.event_count,
    ps.service_count,
    ps.protocols,
    ps.dst_ports,
    ps.candidate_cve_event_count,
    ll.src_country,
    ll.src_network_type,
    case
      when ps.any_cve then 'cve_candidate'
      when ps.any_web_attack then 'web_attack'
      when ps.any_credential then 'credential'
      when ps.any_path_probe then 'path_probe'
      else 'scan_or_other'
    end
  from per_source ps
  left join latest_label ll
    on ll.window_days = ps.window_days and ll.source_id = ps.source_id;

  get diagnostics v_rows = row_count;
  return v_rows;
end;
$$;

revoke all on function public.rebuild_source_window_snapshot(timestamptz)
  from public, anon, authenticated;
grant execute on function public.rebuild_source_window_snapshot(timestamptz) to service_role;

-- -----------------------------------------------------------------------------
-- Public views over the snapshot (same columns, plus a trailing window_end)
-- -----------------------------------------------------------------------------
create or replace view public.public_sources
with (security_barrier = true) as
select
  s.window_days,
  s.source_id,
  s.first_seen,
  s.last_seen,
  s.active_days,
  s.event_count,
  s.service_count,
  s.protocols,
  s.dst_ports,
  s.candidate_cve_event_count,
  s.src_country,
  s.src_network_type,
  s.window_end
from public.source_window_snapshot s;

comment on view public.public_sources is
  'PUBLIC (ADR-030). Sources active in the last 1, 7, or 30 days (elapsed hours) before window_end, the publication cutoff of the latest 15-minute snapshot, keyed by the 16-hex source ID (prefix of the keyed source hash). Hour-precision times; country and network type only. An observed source is not an identified actor.';

alter view public.public_sources set (security_barrier = true);
revoke all on public.public_sources from public;
grant select on public.public_sources to anon, authenticated, service_role;

create or replace view public.public_source_behavior_summary
with (security_barrier = true) as
with classified as (
  select
    s.window_days,
    s.window_end,
    s.event_count,
    s.behavior,
    case
      when s.active_days = 1 then '1'
      when s.active_days <= 3 then '2-3'
      when s.active_days <= 7 then '4-7'
      else '8+'
    end as persistence,
    case
      when s.service_count = 1 then '1'
      when s.service_count = 2 then '2'
      else '3+'
    end as breadth,
    case
      when s.event_count = 1 then '1'
      when s.event_count < 10 then '2-9'
      when s.event_count < 100 then '10-99'
      else '100+'
    end as volume
  from public.source_window_snapshot s
)
select
  cl.window_days,
  d.dimension,
  d.bucket,
  pg_catalog.count(*)::bigint as source_count,
  pg_catalog.sum(cl.event_count)::bigint as event_count,
  pg_catalog.max(cl.window_end) as window_end
from classified cl
cross join lateral (values
  ('behavior', cl.behavior),
  ('persistence', cl.persistence),
  ('breadth', cl.breadth),
  ('volume', cl.volume)
) as d(dimension, bucket)
group by cl.window_days, d.dimension, d.bucket;

comment on view public.public_source_behavior_summary is
  'PUBLIC (ADR-030). Source counts per behavior, persistence, breadth, and volume bucket over the last 1, 7, or 30 days (elapsed hours) before window_end, from the latest 15-minute snapshot. No source ID, time, path, or label. Single-sensor observations, not Internet-wide trends.';

alter view public.public_source_behavior_summary set (security_barrier = true);
revoke all on public.public_source_behavior_summary from public;
grant select on public.public_source_behavior_summary to anon, authenticated, service_role;

-- -----------------------------------------------------------------------------
-- Maintenance: rebuild after the other rollups, before retention pruning
-- -----------------------------------------------------------------------------
create or replace function public.run_observation_maintenance(
  p_now timestamptz,
  p_event_retention_days integer,
  p_rollup_window_days integer default 8
)
returns table (
  deleted_events bigint,
  deleted_receipts bigint
)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  perform public.rollup_observation_aggregates(p_now, p_rollup_window_days);
  perform public.rollup_signature_daily_counts(p_now, p_rollup_window_days);
  perform public.rollup_public_pattern_eligibility(p_now, 3);
  perform public.rollup_source_context(p_now, p_rollup_window_days);
  perform public.rebuild_source_window_snapshot(p_now);
  return query
  select pruned.deleted_events, pruned.deleted_receipts
  from public.prune_observation_retention(p_now, p_event_retention_days) as pruned;
end;
$$;

-- Populate once so the views are not empty until the next maintenance run.
select public.rebuild_source_window_snapshot(pg_catalog.now());

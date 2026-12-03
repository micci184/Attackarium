-- =============================================================================
-- Public source behavior summary (ADR-030 follow-up)
-- =============================================================================
-- Aggregate view over the same publishable events as public_sources: how many
-- sources showed each behavior, how long they stayed, how many services they
-- touched, and how many events they sent. No source ID, time, path, or label
-- is returned, so this view adds nothing that public_sources and
-- public_source_profiles do not already publish per source.
--
-- One row per (window_days, dimension, bucket) with at least one source.
-- Empty buckets are absent; readers render them as 0.
--
--   behavior     Exclusive: each source is counted once under the strongest
--                category it showed in the window, in this order:
--                  cve_candidate     an event with a candidate CVE match or
--                                    the suspected_cve_probe category
--                  web_attack        web_attack_attempt
--                  credential        auth_attempt
--                  path_probe        http_path_probe
--                  scan_or_other     port_scan or not yet classified
--   persistence  Distinct UTC days with events: 1, 2-3, 4-7, 8+
--   breadth      Distinct (protocol, port) services: 1, 2, 3+
--   volume       Events: 1, 2-9, 10-99, 100+
--
-- A source is an observed sender, not an identified actor, and one sensor's
-- view is not an Internet-wide trend.
-- =============================================================================

create or replace view public.public_source_behavior_summary
with (security_barrier = true) as
with cutoff as (
  select pg_catalog.date_trunc('hour', (pg_catalog.now() at time zone 'UTC') - interval '1 hour') at time zone 'UTC' as at
),
windowed as (
  select
    w.window_days,
    pg_catalog.left(e.src_ip_hash, 16) as source_id,
    (e.observed_at at time zone 'UTC')::date as day,
    e.protocol,
    e.dst_port,
    e.attack_category,
    exists (select 1 from public.event_cve_matches m where m.event_id = e.id) as has_cve
  from (values (1), (7), (30)) as w(window_days)
  cross join cutoff c
  join public.attack_events e
    on e.observed_at >= c.at - pg_catalog.make_interval(hours => 24 * w.window_days)
   and e.observed_at < c.at
  where e.src_ip_hash is not null
),
per_source as (
  select
    x.window_days,
    x.source_id,
    pg_catalog.count(*)::bigint as event_count,
    pg_catalog.count(distinct x.day)::integer as active_days,
    pg_catalog.count(distinct (x.protocol, x.dst_port))::integer as service_count,
    pg_catalog.bool_or(x.has_cve or x.attack_category = 'suspected_cve_probe') as any_cve,
    pg_catalog.bool_or(x.attack_category = 'web_attack_attempt') as any_web_attack,
    pg_catalog.bool_or(x.attack_category = 'auth_attempt') as any_credential,
    pg_catalog.bool_or(x.attack_category = 'http_path_probe') as any_path_probe
  from windowed x
  group by x.window_days, x.source_id
),
classified as (
  select
    ps.window_days,
    ps.event_count,
    case
      when ps.any_cve then 'cve_candidate'
      when ps.any_web_attack then 'web_attack'
      when ps.any_credential then 'credential'
      when ps.any_path_probe then 'path_probe'
      else 'scan_or_other'
    end as behavior,
    case
      when ps.active_days = 1 then '1'
      when ps.active_days <= 3 then '2-3'
      when ps.active_days <= 7 then '4-7'
      else '8+'
    end as persistence,
    case
      when ps.service_count = 1 then '1'
      when ps.service_count = 2 then '2'
      else '3+'
    end as breadth,
    case
      when ps.event_count = 1 then '1'
      when ps.event_count < 10 then '2-9'
      when ps.event_count < 100 then '10-99'
      else '100+'
    end as volume
  from per_source ps
)
select
  cl.window_days,
  d.dimension,
  d.bucket,
  pg_catalog.count(*)::bigint as source_count,
  pg_catalog.sum(cl.event_count)::bigint as event_count
from classified cl
cross join lateral (values
  ('behavior', cl.behavior),
  ('persistence', cl.persistence),
  ('breadth', cl.breadth),
  ('volume', cl.volume)
) as d(dimension, bucket)
group by cl.window_days, d.dimension, d.bucket;

comment on view public.public_source_behavior_summary is
  'PUBLIC (ADR-030). Source counts per behavior, persistence, breadth, and volume bucket over the last 1, 7, or 30 days (elapsed hours) before the publication cutoff. No source ID, time, path, or label. Single-sensor observations, not Internet-wide trends.';

alter view public.public_source_behavior_summary set (security_barrier = true);
revoke all on public.public_source_behavior_summary from public;
grant select on public.public_source_behavior_summary to anon, authenticated, service_role;

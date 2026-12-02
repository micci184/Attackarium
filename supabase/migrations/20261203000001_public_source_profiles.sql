-- =============================================================================
-- Public source profiles (ADR-030)
-- =============================================================================
-- Per-source behavior, keyed by the 16-hex source ID (prefix of the keyed
-- src_ip_hash), becomes public. The operator accepted the residual
-- sensor-identification risk of a single sensor (ADR-030): someone who probes
-- a suspected address from their own address can find their own source here
-- and confirm the link. The cheap #88 controls still apply, so a unique marker
-- is not printed back verbatim:
--
--   * Only publishable events: observed before the start of the previous UTC
--     hour (the same cutoff as public_events).
--   * Times are truncated to the UTC hour.
--   * An HTTP path is shown only when it is k-eligible (3 distinct sources,
--     public_pattern_eligibility); other paths are NULL ("uncommon path").
--   * Labels are country and network type only (no ASN or AS organization),
--     recorded at observation time from DB-IP Lite.
--   * No address and no full hash. Confirming a guessed address needs
--     IP_HASH_SALT, which stays in the ingest secret store (ADR-014/022).
--
-- Views are computed on demand from attack_events (30-day retention), like the
-- operator functions (20261202000001), and reuse their source-ID index.
--
--   public_sources          One row per (window_days, source_id) for windows
--                           of 1, 7, and 30 days (elapsed hours) ending at
--                           the publication cutoff.
--   public_source_profiles  One row per source_id with a jsonb profile over
--                           every publishable retained event. Readers must
--                           filter by source_id.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Source list
-- -----------------------------------------------------------------------------
create or replace view public.public_sources
with (security_barrier = true) as
with cutoff as (
  select pg_catalog.date_trunc('hour', (pg_catalog.now() at time zone 'UTC') - interval '1 hour') at time zone 'UTC' as at
),
windowed as (
  select
    w.window_days,
    e.id,
    pg_catalog.left(e.src_ip_hash, 16) as source_id,
    e.observed_at,
    e.protocol,
    e.dst_port,
    e.src_country,
    e.src_network_type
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
    pg_catalog.min(x.observed_at) as first_seen,
    pg_catalog.max(x.observed_at) as last_seen,
    pg_catalog.count(distinct (x.observed_at at time zone 'UTC')::date)::integer as active_days,
    pg_catalog.count(*)::bigint as event_count,
    pg_catalog.count(distinct (x.protocol, x.dst_port))::integer as service_count,
    pg_catalog.array_agg(distinct x.protocol order by x.protocol) as protocols,
    pg_catalog.array_agg(distinct x.dst_port order by x.dst_port) as dst_ports,
    pg_catalog.count(*) filter (
      where exists (select 1 from public.event_cve_matches m where m.event_id = x.id)
    )::bigint as candidate_cve_event_count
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
  pg_catalog.date_trunc('hour', ps.first_seen at time zone 'UTC') at time zone 'UTC' as first_seen,
  pg_catalog.date_trunc('hour', ps.last_seen at time zone 'UTC') at time zone 'UTC' as last_seen,
  ps.active_days,
  ps.event_count,
  ps.service_count,
  ps.protocols,
  ps.dst_ports,
  ps.candidate_cve_event_count,
  ll.src_country,
  ll.src_network_type
from per_source ps
left join latest_label ll
  on ll.window_days = ps.window_days and ll.source_id = ps.source_id;

comment on view public.public_sources is
  'PUBLIC (ADR-030). Sources active in the last 1, 7, or 30 days (elapsed hours) before the publication cutoff, keyed by the 16-hex source ID (prefix of the keyed source hash). Hour-precision times; country and network type only. An observed source is not an identified actor.';

alter view public.public_sources set (security_barrier = true);
revoke all on public.public_sources from public;
grant select on public.public_sources to anon, authenticated, service_role;

-- -----------------------------------------------------------------------------
-- Source profile
-- -----------------------------------------------------------------------------
create or replace view public.public_source_profiles
with (security_barrier = true) as
with cutoff as (
  select pg_catalog.date_trunc('hour', (pg_catalog.now() at time zone 'UTC') - interval '1 hour') at time zone 'UTC' as at
),
ids as (
  select distinct pg_catalog.left(e.src_ip_hash, 16) as source_id
  from public.attack_events e
  cross join cutoff c
  where e.src_ip_hash is not null
    and e.observed_at < c.at
)
select
  i.source_id,
  p.profile
from ids i
cross join lateral (
  with src as materialized (
    select
      e.id,
      e.src_ip_hash,
      pg_catalog.date_trunc('hour', e.observed_at at time zone 'UTC') at time zone 'UTC' as observed_hour,
      (e.observed_at at time zone 'UTC')::date as day,
      e.protocol,
      e.dst_port,
      e.event_type,
      e.attack_category,
      e.http_method,
      case
        when e.http_path_redacted is null then null
        when exists (
          select 1
          from public.public_pattern_eligibility el
          cross join cutoff c
          where el.pattern_type = 'http_path'
            and el.pattern_key = e.http_path_redacted
            and el.protocol = e.protocol
            and el.crossed_at < c.at
        ) then e.http_path_redacted
        else null
      end as public_path,
      e.http_path_redacted is not null as has_path,
      e.src_country,
      e.src_network_type
    from public.attack_events e
    cross join cutoff c
    where pg_catalog.left(e.src_ip_hash, 16) = i.source_id
      and e.src_ip_hash is not null
      and e.observed_at < c.at
  )
  select pg_catalog.jsonb_build_object(
    'source_id', i.source_id,
    'source_hash_count', (select pg_catalog.count(distinct s.src_ip_hash) from src s),
    'first_seen', (select pg_catalog.min(s.observed_hour) from src s),
    'last_seen', (select pg_catalog.max(s.observed_hour) from src s),
    'event_count', (select pg_catalog.count(*) from src s),
    'active_days', (select pg_catalog.count(distinct s.day) from src s),
    'service_count', (
      select pg_catalog.count(*) from (select distinct s.protocol, s.dst_port from src s) sp
    ),
    -- Distinct CVEs before the 50-row candidate_cves cap.
    'candidate_cve_count', (
      select pg_catalog.count(distinct m.cve_id)
      from src s
      join public.event_cve_matches m on m.event_id = s.id
    ),
    'daily', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object('date_utc', d.day, 'event_count', d.n)
        order by d.day
      )
      from (select s.day, pg_catalog.count(*) as n from src s group by s.day) d
    ), '[]'::jsonb),
    'services', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'protocol', sv.protocol,
          'dst_port', sv.dst_port,
          'event_count', sv.n,
          'first_seen', sv.first_seen,
          'last_seen', sv.last_seen
        )
        order by sv.first_seen, sv.protocol, sv.dst_port
      )
      from (
        select s.protocol, s.dst_port, pg_catalog.count(*) as n,
          pg_catalog.min(s.observed_hour) as first_seen,
          pg_catalog.max(s.observed_hour) as last_seen
        from src s
        group by s.protocol, s.dst_port
        order by n desc, s.protocol, s.dst_port
        limit 200
      ) sv
    ), '[]'::jsonb),
    'event_types', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'event_type', t.event_type,
          'attack_category', t.attack_category,
          'event_count', t.n
        )
        order by t.n desc, t.event_type, t.attack_category
      )
      from (
        select s.event_type, s.attack_category, pg_catalog.count(*) as n
        from src s
        group by s.event_type, s.attack_category
        order by n desc, s.event_type, s.attack_category
        limit 50
      ) t
    ), '[]'::jsonb),
    -- Uncommon paths are merged into one NULL-path row per method.
    'http_paths', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'http_method', h.http_method,
          'path', h.public_path,
          'event_count', h.n,
          'last_seen', h.last_seen
        )
        order by h.n desc, h.public_path nulls last, h.http_method
      )
      from (
        select s.http_method, s.public_path, pg_catalog.count(*) as n,
          pg_catalog.max(s.observed_hour) as last_seen
        from src s
        where s.has_path
        group by s.http_method, s.public_path
        order by n desc, s.public_path nulls last, s.http_method
        limit 50
      ) h
    ), '[]'::jsonb),
    'candidate_cves', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'cve_id', cv.cve_id,
          'match_type', cv.match_type,
          'max_confidence', cv.max_confidence,
          'event_count', cv.n,
          'last_seen', cv.last_seen
        )
        order by cv.n desc, cv.cve_id, cv.match_type
      )
      from (
        select m.cve_id, m.match_type,
          pg_catalog.max(m.confidence) as max_confidence,
          pg_catalog.count(distinct s.id) as n,
          pg_catalog.max(s.observed_hour) as last_seen
        from src s
        join public.event_cve_matches m on m.event_id = s.id
        group by m.cve_id, m.match_type
        order by n desc, m.cve_id, m.match_type
        limit 50
      ) cv
    ), '[]'::jsonb),
    'labels', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'src_country', l.src_country,
          'src_network_type', l.src_network_type,
          'event_count', l.n,
          'first_seen', l.first_seen,
          'last_seen', l.last_seen
        )
        order by l.last_seen desc, l.src_country nulls last, l.src_network_type nulls last
      )
      from (
        select s.src_country, s.src_network_type,
          pg_catalog.count(*) as n,
          pg_catalog.min(s.observed_hour) as first_seen,
          pg_catalog.max(s.observed_hour) as last_seen
        from src s
        group by s.src_country, s.src_network_type
        order by last_seen desc
        limit 20
      ) l
    ), '[]'::jsonb)
  ) as profile
) p;

comment on view public.public_source_profiles is
  'PUBLIC (ADR-030). One source (16-hex source ID) over every publishable retained event: hour-precision times, k-eligible HTTP paths only (others NULL), country and network type only. Filter by source_id. An observed source is not an identified actor; a candidate CVE is not proof of exploitation.';

alter view public.public_source_profiles set (security_barrier = true);
revoke all on public.public_source_profiles from public;
grant select on public.public_source_profiles to anon, authenticated, service_role;

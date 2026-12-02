-- =============================================================================
-- Operator-only source profiles (#113 Phase A2, part 1)
-- =============================================================================
-- Source behavior from the keyed hash, for the operator console only. Nothing
-- here is reachable by anon or authenticated, and no new table is created:
-- profiles are computed on demand from attack_events, so they follow the
-- event retention (30 days). A salt rotation gives new observations new IDs;
-- profiles of the old IDs stay readable until retention prunes their events.
--
-- Source ID: the first 16 hex characters of src_ip_hash (64 bits). The console
-- uses it in URLs and audit entries instead of the full hash, and both
-- functions group by it, so a source appears once. On its own it
-- reveals nothing; like the full hash, it can confirm a guessed address only
-- with IP_HASH_SALT, which stays in the ingest secret store (ADR-014/022).
-- A prefix collision is possible in principle; the profile reports how many
-- full hashes share the ID (source_hash_count) so the console can say so.
--
--   admin_source_list(p_now, p_days, p_limit)   Sources active in the last
--       24 * p_days elapsed hours before p_now, most events first: first/last seen, active
--       UTC days, protocols, ports, candidate-CVE events, latest labels.
--   admin_source_profile(p_source_id)           One source over every
--       retained event: daily counts, protocol/port, event types, HTTP paths
--       (already redacted at ingest), candidate CVEs, and label history.
--       Services are capped at 200 rows (most events first) with the true
--       count in service_count; other lists are capped at 50 / 20 rows.
--
-- Both are SECURITY INVOKER with an empty search_path, executable by
-- service_role only. Inputs are bounded and validated.

create index if not exists attack_events_source_id_observed_at_idx
  on public.attack_events ((left(src_ip_hash, 16)), observed_at desc)
  where src_ip_hash is not null;

-- -----------------------------------------------------------------------------
-- Source list
-- -----------------------------------------------------------------------------
create or replace function public.admin_source_list(
  p_now timestamptz,
  p_days integer default 7,
  p_limit integer default 50
)
returns table (
  source_id text,
  first_seen timestamptz,
  last_seen timestamptz,
  active_days integer,
  event_count bigint,
  protocols text[],
  dst_ports integer[],
  candidate_cve_event_count bigint,
  src_country text,
  src_asn text,
  src_as_org text,
  src_network_type text
)
language plpgsql
stable
security invoker
set search_path = ''
as $$
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;
  if p_days is null or p_days < 1 or p_days > 30 then
    raise exception 'p_days must be between 1 and 30' using errcode = '22023';
  end if;
  if p_limit is null or p_limit < 1 or p_limit > 200 then
    raise exception 'p_limit must be between 1 and 200' using errcode = '22023';
  end if;

  return query
  with windowed as (
    select
      e.id,
      pg_catalog.left(e.src_ip_hash, 16) as source_id,
      e.observed_at,
      e.protocol,
      e.dst_port,
      e.src_country,
      e.src_asn,
      e.src_as_org,
      e.src_network_type
    from public.attack_events e
    where e.src_ip_hash is not null
      -- Elapsed hours, not calendar days: a day interval would follow the
      -- session time zone across a daylight-saving change.
      and e.observed_at >= p_now - pg_catalog.make_interval(hours => 24 * p_days)
      and e.observed_at < p_now
  ),
  per_source as (
    select
      w.source_id,
      pg_catalog.min(w.observed_at) as first_seen,
      pg_catalog.max(w.observed_at) as last_seen,
      pg_catalog.count(distinct (w.observed_at at time zone 'UTC')::date)::integer as active_days,
      pg_catalog.count(*)::bigint as event_count,
      pg_catalog.array_agg(distinct w.protocol order by w.protocol) as protocols,
      pg_catalog.array_agg(distinct w.dst_port order by w.dst_port) as dst_ports,
      pg_catalog.count(*) filter (
        where exists (
          select 1 from public.event_cve_matches m where m.event_id = w.id
        )
      )::bigint as candidate_cve_event_count
    from windowed w
    group by w.source_id
    order by event_count desc, last_seen desc, w.source_id
    limit p_limit
  ),
  latest_label as (
    select distinct on (w.source_id)
      w.source_id,
      w.src_country,
      w.src_asn,
      w.src_as_org,
      w.src_network_type
    from windowed w
    where w.source_id in (select ps.source_id from per_source ps)
      and (w.src_country is not null or w.src_asn is not null or w.src_network_type is not null)
    order by w.source_id, w.observed_at desc
  )
  select
    ps.source_id,
    ps.first_seen,
    ps.last_seen,
    ps.active_days,
    ps.event_count,
    ps.protocols,
    ps.dst_ports,
    ps.candidate_cve_event_count,
    ll.src_country,
    ll.src_asn,
    ll.src_as_org,
    ll.src_network_type
  from per_source ps
  left join latest_label ll on ll.source_id = ps.source_id
  order by ps.event_count desc, ps.last_seen desc, ps.source_id;
end;
$$;

comment on function public.admin_source_list(timestamptz, integer, integer) is
  'OPERATOR ONLY (service_role). Sources active in the last 24 * p_days (1-30) hours before p_now, keyed by the 16-hex source ID (prefix of src_ip_hash). Never expose through public views, the public dashboard, or Remote MCP.';

revoke all on function public.admin_source_list(timestamptz, integer, integer)
  from public, anon, authenticated;
grant execute on function public.admin_source_list(timestamptz, integer, integer)
  to service_role;

-- -----------------------------------------------------------------------------
-- Source profile
-- -----------------------------------------------------------------------------
create or replace function public.admin_source_profile(p_source_id text)
returns jsonb
language plpgsql
stable
security invoker
set search_path = ''
as $$
declare
  v_result jsonb;
begin
  if p_source_id is null or p_source_id !~ '^[0-9a-f]{16}$' then
    raise exception 'p_source_id must be 16 lowercase hex characters' using errcode = '22023';
  end if;

  with src as materialized (
    select
      e.id,
      e.src_ip_hash,
      e.observed_at,
      e.protocol,
      e.dst_port,
      e.event_type,
      e.attack_category,
      e.http_method,
      e.http_path_redacted,
      e.src_country,
      e.src_asn,
      e.src_as_org,
      e.src_network_type,
      e.enrichment_source,
      e.enrichment_db_version
    from public.attack_events e
    where pg_catalog.left(e.src_ip_hash, 16) = p_source_id
      and e.src_ip_hash is not null
  )
  select pg_catalog.jsonb_build_object(
    'source_id', p_source_id,
    'source_hash_count', (select pg_catalog.count(distinct s.src_ip_hash) from src s),
    'first_seen', (select pg_catalog.min(s.observed_at) from src s),
    'last_seen', (select pg_catalog.max(s.observed_at) from src s),
    'event_count', (select pg_catalog.count(*) from src s),
    'active_days', (
      select pg_catalog.count(distinct (s.observed_at at time zone 'UTC')::date) from src s
    ),
    'service_count', (
      select pg_catalog.count(*) from (select distinct s.protocol, s.dst_port from src s) sp
    ),
    'daily', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object('date_utc', d.day, 'event_count', d.n)
        order by d.day
      )
      from (
        select (s.observed_at at time zone 'UTC')::date as day, pg_catalog.count(*) as n
        from src s
        group by 1
      ) d
    ), '[]'::jsonb),
    'services', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'protocol', p.protocol,
          'dst_port', p.dst_port,
          'event_count', p.n,
          'first_seen', p.first_seen,
          'last_seen', p.last_seen
        )
        order by p.first_seen, p.protocol, p.dst_port
      )
      from (
        select s.protocol, s.dst_port, pg_catalog.count(*) as n,
          pg_catalog.min(s.observed_at) as first_seen,
          pg_catalog.max(s.observed_at) as last_seen
        from src s
        group by s.protocol, s.dst_port
        order by n desc, s.protocol, s.dst_port
        limit 200
      ) p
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
    'http_paths', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'http_method', h.http_method,
          'path', h.http_path_redacted,
          'event_count', h.n,
          'last_seen', h.last_seen
        )
        order by h.n desc, h.http_path_redacted, h.http_method
      )
      from (
        select s.http_method, s.http_path_redacted, pg_catalog.count(*) as n,
          pg_catalog.max(s.observed_at) as last_seen
        from src s
        where s.http_path_redacted is not null
        group by s.http_method, s.http_path_redacted
        order by n desc, s.http_path_redacted, s.http_method
        limit 50
      ) h
    ), '[]'::jsonb),
    'candidate_cves', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'cve_id', c.cve_id,
          'match_type', c.match_type,
          'max_confidence', c.max_confidence,
          'event_count', c.n,
          'last_seen', c.last_seen
        )
        order by c.n desc, c.cve_id, c.match_type
      )
      from (
        select m.cve_id, m.match_type,
          pg_catalog.max(m.confidence) as max_confidence,
          pg_catalog.count(distinct s.id) as n,
          pg_catalog.max(s.observed_at) as last_seen
        from src s
        join public.event_cve_matches m on m.event_id = s.id
        group by m.cve_id, m.match_type
        order by n desc, m.cve_id, m.match_type
        limit 50
      ) c
    ), '[]'::jsonb),
    'labels', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'src_country', l.src_country,
          'src_asn', l.src_asn,
          'src_as_org', l.src_as_org,
          'src_network_type', l.src_network_type,
          'enrichment_source', l.enrichment_source,
          'enrichment_db_version', l.enrichment_db_version,
          'event_count', l.n,
          'first_seen', l.first_seen,
          'last_seen', l.last_seen
        )
        order by l.last_seen desc
      )
      from (
        select s.src_country, s.src_asn, s.src_as_org, s.src_network_type,
          s.enrichment_source, s.enrichment_db_version,
          pg_catalog.count(*) as n,
          pg_catalog.min(s.observed_at) as first_seen,
          pg_catalog.max(s.observed_at) as last_seen
        from src s
        group by s.src_country, s.src_asn, s.src_as_org, s.src_network_type,
          s.enrichment_source, s.enrichment_db_version
        order by last_seen desc
        limit 20
      ) l
    ), '[]'::jsonb)
  )
  into v_result
  where exists (select 1 from src);

  return v_result;
end;
$$;

comment on function public.admin_source_profile(text) is
  'OPERATOR ONLY (service_role). Every retained event of one source (16-hex source ID = prefix of src_ip_hash), summarized; NULL when no retained event matches. Never expose through public views, the public dashboard, or Remote MCP.';

revoke all on function public.admin_source_profile(text)
  from public, anon, authenticated;
grant execute on function public.admin_source_profile(text) to service_role;

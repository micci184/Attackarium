-- =============================================================================
-- Source-context windows from a per-day source set (maintenance performance)
-- =============================================================================
-- The 15-minute observation maintenance grew from about 8 s to 30-35 s per run
-- (up to 107 s) after the 2026-12-04 Redis surge. Most of it was
-- rebuild_source_context_windows(), which re-read 30 days of attack_events and
-- expanded every event into three dimension rows on every run. Anon reads that
-- overlapped a run hit the 3 s statement timeout on the public dashboard.
--
-- Distinct-source counts cannot be summed across days, so the windows now read
-- a private per-day source set instead of events:
--
--   source_context_daily_sources  PRIVATE. One row per UTC day x dimension x
--                                 key x source (src_ip_hash, NULL when absent) x AS
--                                 organization, with its event count. Rebuilt
--                                 with source_context_daily_counts for the
--                                 trailing rollup window, reaching further back
--                                 after a maintenance gap (ingest accepts events
--                                 up to 7 days old, plus a day for in-flight
--                                 ingest), and pruned after 31 days
--                                 (the 30-day window plus the day being built).
--                                 It holds the same keyed hash as attack_events
--                                 and nothing more.
--
-- Results are unchanged: per key, events are summed, sources counted
-- distinctly, and the AS organization is the most frequent non-NULL value by
-- event count (ties to the first in sort order), which is what mode() returned
-- over the events. 'other' and 'total' are still counted as one distinct set.
-- =============================================================================

create table if not exists public.source_context_daily_sources (
  date_utc date not null,
  dimension text not null check (dimension in ('country', 'asn', 'network_type')),
  dimension_key text not null,
  -- NULL for events stored without a hash: they count as events, not sources.
  src_ip_hash text,
  as_org text,
  event_count bigint not null check (event_count > 0)
);

create index if not exists source_context_daily_sources_date_idx
  on public.source_context_daily_sources (date_utc);

comment on table public.source_context_daily_sources is
  'PRIVATE. Events per UTC day, source-context key, source (keyed hash), and AS organization for the last 31 days. Feeds source_context_daily_counts and source_context_window_counts; never published.';

alter table public.source_context_daily_sources enable row level security;
alter table public.source_context_daily_sources force row level security;
revoke all on table public.source_context_daily_sources from public, anon, authenticated;
grant all on table public.source_context_daily_sources to service_role;

-- -----------------------------------------------------------------------------
-- Source set: events -> per-day source set
-- -----------------------------------------------------------------------------
-- Writes the source rows for p_from_date onward. It does not prune: callers
-- prune once everything that reads the rows has run, so a full historical
-- rebuild can still derive old daily counts first.
create or replace function public.write_source_context_daily_sources(p_from_date date)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_from_date is null then
    raise exception 'p_from_date is required' using errcode = '22023';
  end if;

  delete from public.source_context_daily_sources s
  where s.date_utc >= p_from_date;

  insert into public.source_context_daily_sources (
    date_utc, dimension, dimension_key, src_ip_hash, as_org, event_count
  )
  select
    (e.observed_at at time zone 'UTC')::date,
    d.dimension,
    d.dimension_key,
    e.src_ip_hash,
    d.as_org,
    pg_catalog.count(*)::bigint
  from public.attack_events e
  cross join lateral (
    values
      ('country'::text, coalesce(e.src_country, 'unknown'), null::text),
      ('asn'::text, coalesce(e.src_asn, 'unknown'), e.src_as_org),
      ('network_type'::text, coalesce(e.src_network_type, 'unknown'), null::text)
  ) as d (dimension, dimension_key, as_org)
  where e.observed_at >= (p_from_date::timestamp at time zone 'UTC')
  group by 1, 2, 3, 4, 5;
end;
$$;

-- Operator refresh (for example after the label rollback in docs/RUNBOOK.md):
-- rewrites the source set from p_from_date and prunes it to 31 days. It never
-- touches the frozen daily history; the next maintenance run rebuilds the
-- windows from the refreshed set.
create or replace function public.refresh_source_context_daily_sources(
  p_from_date date,
  p_now timestamptz
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;

  -- Same lock as the other rollups and retention: never interleave with pruning.
  perform pg_catalog.pg_advisory_xact_lock(8217001);

  perform public.write_source_context_daily_sources(p_from_date);

  delete from public.source_context_daily_sources s
  where s.date_utc < ((p_now at time zone 'UTC')::date - 31);
end;
$$;

revoke all on function public.write_source_context_daily_sources(date)
  from public, anon, authenticated;
grant execute on function public.write_source_context_daily_sources(date) to service_role;
revoke all on function public.refresh_source_context_daily_sources(date, timestamptz)
  from public, anon, authenticated;
grant execute on function public.refresh_source_context_daily_sources(date, timestamptz) to service_role;

-- -----------------------------------------------------------------------------
-- Daily rebuild: per-day source set -> daily counts
-- -----------------------------------------------------------------------------
create or replace function public.rebuild_source_context_daily_counts(
  p_from_date date,
  p_now timestamptz
)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_from date := p_from_date;
  v_last_refresh timestamptz;
  v_sources_from date;
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;

  -- Same lock as the other rollups and retention: never interleave with pruning.
  perform pg_catalog.pg_advisory_xact_lock(8217001);

  if v_from is null then
    select pg_catalog.min((e.observed_at at time zone 'UTC')::date)
    into v_from
    from public.attack_events e;
  end if;

  if v_from is not null then
    -- Ingest accepts events observed up to 7 days before receipt, so after a
    -- maintenance gap an event received since the last refresh can belong to a
    -- day before v_from. The source set is rewritten from there too, with one
    -- more day for ingest that validated before the last scan but committed
    -- after it, and from the whole retained range when there is no refresh
    -- yet. The daily counts still start at v_from, so frozen daily history is
    -- never rewritten.
    select pg_catalog.max(c.updated_at)
    into v_last_refresh
    from public.source_context_daily_counts c;

    v_sources_from := least(
      v_from,
      greatest(
        coalesce(
          ((v_last_refresh at time zone 'UTC') - interval '8 days')::date,
          (p_now at time zone 'UTC')::date - 31
        ),
        (p_now at time zone 'UTC')::date - 31
      )
    );

    perform public.write_source_context_daily_sources(v_sources_from);

    delete from public.source_context_daily_counts s
    where s.date_utc >= v_from;

    insert into public.source_context_daily_counts (
      date_utc,
      dimension,
      dimension_key,
      as_org,
      event_count,
      unique_source_count,
      updated_at
    )
    with per_key as (
      select
        s.date_utc,
        s.dimension,
        s.dimension_key,
        pg_catalog.sum(s.event_count)::bigint as events,
        pg_catalog.count(distinct s.src_ip_hash)::bigint as sources
      from public.source_context_daily_sources s
      where s.date_utc >= v_from
      group by s.date_utc, s.dimension, s.dimension_key
    ),
    orgs as (
      select distinct on (o.date_utc, o.dimension_key)
        o.date_utc,
        o.dimension_key,
        o.as_org
      from (
        select s.date_utc, s.dimension_key, s.as_org, pg_catalog.sum(s.event_count) as n
        from public.source_context_daily_sources s
        where s.date_utc >= v_from
          and s.dimension = 'asn'
          and s.dimension_key <> 'unknown'
          and s.as_org is not null
        group by s.date_utc, s.dimension_key, s.as_org
      ) as o
      order by o.date_utc, o.dimension_key, o.n desc, o.as_org
    )
    select k.date_utc, k.dimension, k.dimension_key,
      case when k.dimension = 'asn' then g.as_org end,
      k.events, k.sources, p_now
    from per_key k
    left join orgs g
      on g.date_utc = k.date_utc and g.dimension_key = k.dimension_key;
  end if;

  -- Prune last: a full rebuild has already derived its old daily counts.
  delete from public.source_context_daily_sources s
  where s.date_utc < ((p_now at time zone 'UTC')::date - 31);
end;
$$;

-- -----------------------------------------------------------------------------
-- Windows: read the per-day source set, never attack_events
-- -----------------------------------------------------------------------------
create or replace function public.rebuild_source_context_windows(p_now timestamptz)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
declare
  -- Exclusive end: today (UTC), or yesterday before 01:00 UTC, so the last
  -- hour of a counted day is always past the one-hour publication delay.
  v_end date;
begin
  if p_now is null then
    raise exception 'p_now is required' using errcode = '22023';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(8217001);

  v_end := ((p_now at time zone 'UTC') - interval '1 hour')::date;

  delete from public.source_context_window_counts;

  with ev as materialized (
    select
      w.days,
      s.dimension,
      s.dimension_key,
      s.as_org,
      s.src_ip_hash,
      s.event_count
    from (values (1::smallint), (7::smallint), (30::smallint)) as w (days)
    inner join public.source_context_daily_sources s
      on s.date_utc >= v_end - w.days
      and s.date_utc < v_end
  ),
  per_key as (
    select
      ev.days,
      ev.dimension,
      ev.dimension_key,
      pg_catalog.sum(ev.event_count)::bigint as events,
      pg_catalog.count(distinct ev.src_ip_hash)::bigint as sources
    from ev
    group by ev.days, ev.dimension, ev.dimension_key
  ),
  orgs as (
    select distinct on (o.days, o.dimension_key)
      o.days,
      o.dimension_key,
      o.as_org
    from (
      select ev.days, ev.dimension_key, ev.as_org, pg_catalog.sum(ev.event_count) as n
      from ev
      where ev.dimension = 'asn' and ev.dimension_key <> 'unknown' and ev.as_org is not null
      group by ev.days, ev.dimension_key, ev.as_org
    ) as o
    order by o.days, o.dimension_key, o.n desc, o.as_org
  )
  insert into public.source_context_window_counts (
    window_days,
    window_start,
    window_end,
    dimension,
    dimension_key,
    as_org,
    event_count,
    unique_source_count,
    updated_at
  )
  select k.days, v_end - k.days, v_end, k.dimension, k.dimension_key,
    case when k.dimension = 'asn' then g.as_org end,
    k.events, k.sources, p_now
  from per_key k
  left join orgs g
    on g.days = k.days and g.dimension_key = k.dimension_key
  union all
  -- 'other': keys below k = 3 (the same k as public_source_context), counted
  -- as ONE set, so a source seen under two small keys counts once.
  select ev.days, v_end - ev.days, v_end, ev.dimension, 'other', null,
    pg_catalog.sum(ev.event_count)::bigint, pg_catalog.count(distinct ev.src_ip_hash)::bigint, p_now
  from ev
  inner join per_key k
    on k.days = ev.days and k.dimension = ev.dimension and k.dimension_key = ev.dimension_key
  where k.sources < 3
  group by ev.days, ev.dimension
  union all
  -- 'total': every source in the window (the share denominator).
  select ev.days, v_end - ev.days, v_end, ev.dimension, 'total', null,
    pg_catalog.sum(ev.event_count)::bigint, pg_catalog.count(distinct ev.src_ip_hash)::bigint, p_now
  from ev
  group by ev.days, ev.dimension;
end;
$$;

-- Backfill the source set for every retained day of the last 31, without
-- rewriting the frozen daily history (older days may be partly pruned).
select public.refresh_source_context_daily_sources(
  (pg_catalog.now() at time zone 'UTC')::date - 31,
  pg_catalog.now()
);

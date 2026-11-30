-- =============================================================================
-- Public source-context aggregates (#113 Phase A5)
-- =============================================================================
-- Phase A1 (20261129000001) stores a country, ASN, AS organization, and coarse
-- network type on each event, derived on the sensor before the address is
-- discarded. Those columns are private and never published per event: a
-- per-event country/ASN with an hour-precision time would let anyone trace one
-- source (#88). This migration publishes them only as thresholded aggregates.
--
--   source_context_daily_counts   PRIVATE. One row per observed UTC day x
--                                 dimension (country / asn / network_type) x
--                                 key. Rebuilt for the same trailing window as
--                                 the other rollups and retained long-term
--                                 (days whose events were pruned are frozen),
--                                 so trends outlive the 30-day event window.
--   source_context_window_counts  PRIVATE. Distinct sources over the last 1, 7,
--                                 and 30 COMPLETE UTC days. Distinct counts
--                                 cannot be summed across days or keys, so
--                                 windows are counted from events directly,
--                                 including two derived keys per dimension:
--                                 'other' (every key with fewer than k = 3
--                                 sources, counted as one set) and 'total'
--                                 (every source in the window).
--   public_source_context         PUBLIC. Keys with at least k = 3 distinct
--                                 sources (same k as #88), plus 'other' and
--                                 'total', so a rare country or network is
--                                 never named and shares have a true
--                                 distinct-source denominator.
--
-- Oracle controls (#88):
-- - Only complete UTC days are counted, and a day is counted only once its
--   last hour has passed the one-hour publication delay (before 01:00 UTC the
--   windows still end the day before). A probe sent now changes public
--   counts at the earliest about one day later, with day precision.
-- - k = 3: a key appears only once three distinct sources (src_ip_hash) share
--   it in the window. Residual risk (documented in docs/SECURITY.md): a source
--   that joins an already-public key raises its count by one.
-- - Ranking and the k test use distinct sources, not events, so one noisy
--   source cannot dominate a list or satisfy the threshold alone.
-- Neither table nor the view holds an address, a hash, or a per-source row.
-- 'unknown' is the key for events without a label (sensor without the
-- database, or an address that no database lists). Country and ASN labels are
-- DB-IP Lite estimates (CC BY 4.0, attribution shown on the dashboard).
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Private daily history
-- -----------------------------------------------------------------------------
create table if not exists public.source_context_daily_counts (
  date_utc date not null,
  dimension text not null check (dimension in ('country', 'asn', 'network_type')),
  dimension_key text not null,
  -- Most frequent AS organization for an ASN key that day; NULL otherwise.
  as_org text check (
    as_org is null or (char_length(as_org) between 1 and 128 and as_org !~ '[[:cntrl:]]')
  ),
  event_count bigint not null check (event_count >= 0),
  unique_source_count bigint not null check (unique_source_count >= 0),
  updated_at timestamptz not null default now(),
  primary key (date_utc, dimension, dimension_key),
  check (
    dimension_key = 'unknown'
    or (dimension = 'country' and dimension_key ~ '^[A-Z]{2}$')
    or (dimension = 'asn' and dimension_key ~ '^AS[0-9]{1,10}$')
    or (dimension = 'network_type' and dimension_key in ('cloud', 'hosting', 'unclassified'))
  ),
  check (as_org is null or dimension = 'asn')
);

comment on table public.source_context_daily_counts is
  'PRIVATE. Daily event and distinct-source counts by source country, ASN, and network type (#113 A5). No addresses or hashes. Retained long-term like the other daily aggregates.';

alter table public.source_context_daily_counts enable row level security;
alter table public.source_context_daily_counts force row level security;
revoke all on table public.source_context_daily_counts from public, anon, authenticated;
grant all on table public.source_context_daily_counts to service_role;

-- -----------------------------------------------------------------------------
-- Private rolling windows (complete UTC days)
-- -----------------------------------------------------------------------------
create table if not exists public.source_context_window_counts (
  window_days smallint not null check (window_days in (1, 7, 30)),
  window_start date not null,
  -- Exclusive: the window covers [window_start, window_end).
  window_end date not null,
  dimension text not null check (dimension in ('country', 'asn', 'network_type')),
  dimension_key text not null,
  as_org text check (
    as_org is null or (char_length(as_org) between 1 and 128 and as_org !~ '[[:cntrl:]]')
  ),
  event_count bigint not null check (event_count >= 0),
  unique_source_count bigint not null check (unique_source_count >= 0),
  updated_at timestamptz not null default now(),
  primary key (window_days, dimension, dimension_key),
  check (window_end = window_start + window_days),
  check (
    dimension_key in ('unknown', 'other', 'total')
    or (dimension = 'country' and dimension_key ~ '^[A-Z]{2}$')
    or (dimension = 'asn' and dimension_key ~ '^AS[0-9]{1,10}$')
    or (dimension = 'network_type' and dimension_key in ('cloud', 'hosting', 'unclassified'))
  ),
  check (as_org is null or dimension = 'asn')
);

comment on table public.source_context_window_counts is
  'PRIVATE. Event and distinct-source counts by source country, ASN, and network type over the last 1, 7, and 30 complete UTC days (#113 A5). Published only through public_source_context (k >= 3).';

alter table public.source_context_window_counts enable row level security;
alter table public.source_context_window_counts force row level security;
revoke all on table public.source_context_window_counts from public, anon, authenticated;
grant all on table public.source_context_window_counts to service_role;

-- -----------------------------------------------------------------------------
-- Rebuild functions
-- -----------------------------------------------------------------------------

-- Internal: rebuild every day from p_from_date (UTC) on. NULL means "from the
-- oldest day that still has events"; older days are frozen history.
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
    if v_from is null then
      return; -- no stored events: keep all history
    end if;
  end if;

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
  select
    src.date_utc,
    src.dimension,
    src.dimension_key,
    case
      when src.dimension = 'asn' and src.dimension_key <> 'unknown'
        then pg_catalog.mode() within group (order by src.as_org)
      else null
    end,
    pg_catalog.count(*)::bigint,
    pg_catalog.count(distinct src.src_ip_hash)::bigint,
    p_now
  from (
    select
      (e.observed_at at time zone 'UTC')::date as date_utc,
      d.dimension,
      d.dimension_key,
      d.as_org,
      e.src_ip_hash
    from public.attack_events e
    cross join lateral (
      values
        ('country'::text, coalesce(e.src_country, 'unknown'), null::text),
        ('asn'::text, coalesce(e.src_asn, 'unknown'), e.src_as_org),
        ('network_type'::text, coalesce(e.src_network_type, 'unknown'), null::text)
    ) as d (dimension, dimension_key, as_org)
    where e.observed_at >= (v_from::timestamp at time zone 'UTC')
  ) as src
  group by src.date_utc, src.dimension, src.dimension_key;
end;
$$;

revoke all on function public.rebuild_source_context_daily_counts(date, timestamptz)
  from public, anon, authenticated;
grant execute on function public.rebuild_source_context_daily_counts(date, timestamptz) to service_role;

-- Internal: rebuild the 1-, 7-, and 30-day windows ending at the last UTC day
-- that is complete and past the publication delay.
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

  with ev as (
    select
      w.days,
      d.dimension,
      d.dimension_key,
      d.as_org,
      e.src_ip_hash
    from (values (1::smallint), (7::smallint), (30::smallint)) as w (days)
    inner join public.attack_events e
      on e.observed_at >= ((v_end - w.days)::timestamp at time zone 'UTC')
      and e.observed_at < (v_end::timestamp at time zone 'UTC')
    cross join lateral (
      values
        ('country'::text, coalesce(e.src_country, 'unknown'), null::text),
        ('asn'::text, coalesce(e.src_asn, 'unknown'), e.src_as_org),
        ('network_type'::text, coalesce(e.src_network_type, 'unknown'), null::text)
    ) as d (dimension, dimension_key, as_org)
  ),
  per_key as (
    select
      ev.days,
      ev.dimension,
      ev.dimension_key,
      case
        when ev.dimension = 'asn' and ev.dimension_key <> 'unknown'
          then pg_catalog.mode() within group (order by ev.as_org)
        else null
      end as as_org,
      pg_catalog.count(*)::bigint as events,
      pg_catalog.count(distinct ev.src_ip_hash)::bigint as sources
    from ev
    group by ev.days, ev.dimension, ev.dimension_key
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
  select k.days, v_end - k.days, v_end, k.dimension, k.dimension_key, k.as_org, k.events, k.sources, p_now
  from per_key k
  union all
  -- 'other': keys below k = 3 (the same k as public_source_context), counted
  -- as ONE set, so a source seen under two small keys counts once.
  select ev.days, v_end - ev.days, v_end, ev.dimension, 'other', null,
    pg_catalog.count(*)::bigint, pg_catalog.count(distinct ev.src_ip_hash)::bigint, p_now
  from ev
  inner join per_key k
    on k.days = ev.days and k.dimension = ev.dimension and k.dimension_key = ev.dimension_key
  where k.sources < 3
  group by ev.days, ev.dimension
  union all
  -- 'total': every source in the window (the share denominator).
  select ev.days, v_end - ev.days, v_end, ev.dimension, 'total', null,
    pg_catalog.count(*)::bigint, pg_catalog.count(distinct ev.src_ip_hash)::bigint, p_now
  from ev
  group by ev.days, ev.dimension;
end;
$$;

revoke all on function public.rebuild_source_context_windows(timestamptz)
  from public, anon, authenticated;
grant execute on function public.rebuild_source_context_windows(timestamptz) to service_role;

create or replace function public.rollup_source_context(
  p_now timestamptz,
  p_window_days integer default 8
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
  if p_window_days is null or p_window_days < 8 or p_window_days > 30 then
    raise exception 'rollup window must be between 8 and 30 days' using errcode = '22023';
  end if;

  perform public.rebuild_source_context_daily_counts(
    ((p_now at time zone 'UTC') - pg_catalog.make_interval(days => p_window_days))::date,
    p_now
  );
  perform public.rebuild_source_context_windows(p_now);
end;
$$;

revoke all on function public.rollup_source_context(timestamptz, integer)
  from public, anon, authenticated;
grant execute on function public.rollup_source_context(timestamptz, integer) to service_role;

-- Maintenance: rollups, eligibility, source context, then retention.
-- Signature and result unchanged.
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
  return query
  select pruned.deleted_events, pruned.deleted_receipts
  from public.prune_observation_retention(p_now, p_event_retention_days) as pruned;
end;
$$;

-- -----------------------------------------------------------------------------
-- Public view
-- -----------------------------------------------------------------------------
-- k = 3 is inlined (as in #88) so anon needs no function privilege. 'other'
-- and 'total' are computed by the rollup over source identities.
create or replace view public.public_source_context
with (security_barrier = true) as
select
  w.window_days,
  w.window_start,
  w.window_end,
  w.dimension,
  w.dimension_key,
  w.as_org,
  w.event_count,
  w.unique_source_count
from public.source_context_window_counts w
where w.dimension_key in ('other', 'total')
  or w.unique_source_count >= 3;

comment on view public.public_source_context is
  'PUBLIC. Source country / ASN / network type over the last 1, 7, and 30 complete UTC days. Keys with fewer than 3 distinct sources are merged into ''other''; ''total'' counts every source once. Estimates from DB-IP Lite (CC BY 4.0); not attribution of any actor.';

alter view public.public_source_context set (security_barrier = true);
revoke all on public.public_source_context from public;
grant select on public.public_source_context to anon, authenticated, service_role;

-- One-time backfill from the oldest stored event, then the current windows.
select public.rebuild_source_context_daily_counts(null, pg_catalog.now());
select public.rebuild_source_context_windows(pg_catalog.now());

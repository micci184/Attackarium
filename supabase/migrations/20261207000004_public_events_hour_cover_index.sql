-- =============================================================================
-- Cover public_events counts with the published-hour index
-- =============================================================================
-- Exact counts on public_events (the /events total, the trends and overview
-- sample totals) filter on the published hour and on the view's own
-- publication cutoff (raw observed_at). The hour index from
-- 20261207000003 has only the hour expression, so each count fetched every
-- matching heap row: ~150k rows and 13-20k buffers for 7-30 days, which timed
-- out (3 s anon limit) on a cold cache in production on 2026-12-07.
--
-- The replacement index carries observed_at, protocol, and attack_category as
-- INCLUDE columns, so those counts are index-only scans. It holds no new data:
-- the same columns already in attack_events. Building it takes a short write
-- lock on attack_events (ingest retries).
-- =============================================================================

create index if not exists attack_events_observed_hour_cover_idx
  on public.attack_events (
    (pg_catalog.date_trunc('hour', observed_at at time zone 'UTC') at time zone 'UTC')
  )
  include (observed_at, protocol, attack_category);

comment on index public.attack_events_observed_hour_cover_idx is
  'Matches public_events.observed_at (UTC hour) and covers the publication cutoff and explorer filters, so bounded public reads and counts use index (only) scans.';

drop index if exists public.attack_events_observed_hour_idx;

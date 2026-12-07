-- =============================================================================
-- Index the hour that public_events publishes (anon statement timeouts)
-- =============================================================================
-- public_events exposes observed_at truncated to the UTC hour, so a range or
-- order on the view's observed_at is a condition on that expression, not on
-- attack_events.observed_at. Without an index on the expression every bounded
-- dashboard read (last 24 or 48 hours, the first observed day) scanned all
-- retained events, about 0.4 s warm and over the 3 s anon statement timeout
-- while the 15-minute maintenance ran.
--
-- This index matches the view expression exactly, so those reads become index
-- range scans. It holds no new data: the same column, rounded to the hour.
-- Building it takes a short write lock on attack_events (ingest retries).
-- =============================================================================

create index if not exists attack_events_observed_hour_idx
  on public.attack_events (
    (pg_catalog.date_trunc('hour', observed_at at time zone 'UTC') at time zone 'UTC')
  );

comment on index public.attack_events_observed_hour_idx is
  'Matches public_events.observed_at (UTC hour) so bounded public reads use an index range scan.';

-- =============================================================================
-- Sweeetpot — vacuum attack_events after fewer inserts
-- =============================================================================
-- attack_events is insert-mostly. With the default insert scale factor (0.2),
-- autovacuum waits for about 20% of the table in new rows (about 39k at 190k
-- rows), roughly two days of traffic. Until then the visibility map does not
-- mark the new pages all-visible, so index-only counts through public_events
-- still visit the heap: production showed 113,903 heap fetches for 191,366
-- counted rows. On the shared Free-tier CPU those extra reads push public
-- counts past the 3 s anon statement timeout.
--
-- A 2% insert scale factor vacuums after about 4-5k new rows (a few hours),
-- which keeps index-only scans index-only. The table is small (about 70 MB),
-- so each vacuum is cheap. Table storage parameters only; no data changes.
alter table public.attack_events set (
  autovacuum_vacuum_insert_scale_factor = 0.02,
  autovacuum_vacuum_insert_threshold = 1000
);

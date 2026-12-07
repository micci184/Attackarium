"use client";

import { useState } from "react";
import { Panel, PanelHeader } from "@/components/ui";
import type { WorldMapData } from "@/lib/world-map";

interface WorldGeoMapProps {
  data: WorldMapData;
  title?: string;
  subtitle?: string;
  /** Plural unit for counts, e.g. "events" or "sources". */
  unitLabel?: string;
  /** Text under the map (methodology or attribution). */
  footnote?: React.ReactNode;
  /**
   * What a gray (zero) region means, shown when it is hovered and in the
   * legend, e.g. "fewer than 3 sources or none". Gray regions are not
   * selectable.
   */
  emptyRegionNote?: string;
}

const SCALE_COLORS = [
  "#eef0f4", // 0 (no observations)
  "#e4d5f5", // low
  "#c6a4ea", // medium-low
  "#9e6cd8", // medium-high
  "#7c3fc2", // high
  "#632ca6", // peak
] as const;

/** Upper bound of each colored band as a share of the largest count. */
const BAND_UPPER_RATIOS = [0.2, 0.4, 0.65, 0.85, 1] as const;

/** Index into SCALE_COLORS: 0 for no observations, then bands 1..5. */
function bandIndex(count: number, maxCount: number): number {
  if (count <= 0 || maxCount <= 0) return 0;
  const ratio = count / maxCount;
  const band = BAND_UPPER_RATIOS.findIndex((upper) => ratio <= upper);
  return band === -1 ? SCALE_COLORS.length - 1 : band + 1;
}

function getFillColor(count: number, maxCount: number): string {
  return SCALE_COLORS[bandIndex(count, maxCount)];
}

/**
 * Legend swatches from the band of the smallest shown count up to the top
 * band, each sized by the share of the minShown..maxCount range it covers, so
 * swatch boundaries sit where the fill colors actually change. A band can
 * have a zero share when minShown sits exactly on its upper bound, so the
 * swatches also keep a minimum width and the minimum country's color stays
 * visible.
 */
function legendBandWidths(
  minShown: number,
  maxCount: number,
): { color: string; share: number }[] {
  const first = bandIndex(minShown, maxCount);
  if (first === 0) return [];
  const minRatio = Math.min(minShown / maxCount, 1);
  const span = 1 - minRatio;
  if (span <= 0) return [{ color: SCALE_COLORS[first], share: 1 }];
  return BAND_UPPER_RATIOS.slice(first - 1).map((upper, offset) => {
    const lower = first - 2 + offset < 0 ? 0 : BAND_UPPER_RATIOS[first - 2 + offset];
    return {
      color: SCALE_COLORS[first + offset],
      share: (upper - Math.max(lower, minRatio)) / span,
    };
  });
}

interface InspectedRegion {
  code: string;
  name: string;
  count: number;
}

const EMPTY_FILL = SCALE_COLORS[0];

export function WorldGeoMap({
  data,
  title = "Observed Source Regions (GeoIP Estimate)",
  subtitle = "Country/region-level choropleth heatmap (raw IPs and exact coordinates are never exposed)",
  unitLabel = "events",
  footnote = "GeoIP approximation only (includes proxies and VPS hosts; does not identify who is behind a source)",
  emptyRegionNote,
}: WorldGeoMapProps) {
  const emptyNote = emptyRegionNote ?? `no ${unitLabel} observed`;
  const [hovered, setHovered] = useState<InspectedRegion | null>(null);
  const [pinned, setPinned] = useState<InspectedRegion | null>(null);

  // Avoid dedicating large empty visual real estate when GeoIP enrichment is not
  // populated (e.g., Phase 1 MVP runs without a GeoIP database per DATA_MODEL.md).
  if (data.totalMapped === 0) {
    return (
      <Panel ariaLabel={title}>
        <PanelHeader
          title={title}
          subtitle="Country/region enrichment status"
          action={
            <span className="text-xs text-slate-500">
              Not enabled
            </span>
          }
        />
        <div className="flex flex-col gap-1.5 px-4 py-4 text-xs text-slate-600 sm:flex-row sm:items-center sm:justify-between">
          <p className="leading-relaxed">
            No country/region GeoIP metadata is populated for events in this window. The Phase 1
            observatory intentionally minimizes IP enrichment and never exposes raw source IPs.
          </p>
          <span className="shrink-0 font-mono text-[11px] tabular-nums text-slate-500">
            0 mapped regions
          </span>
        </div>
      </Panel>
    );
  }

  const activeRegion = hovered ?? pinned;
  const minShown = Math.min(
    ...[...data.countries, ...data.markers].map((r) => r.count).filter((count) => count > 0),
  );
  // The legend starts at the band of the smallest shown count, and each swatch
  // is as wide as the part of the range its color covers.
  const legendBands = legendBandWidths(minShown, data.maxCount);

  const togglePinned = (region: InspectedRegion) => {
    setPinned((curr) => (curr?.code === region.code ? null : region));
  };

  const handleRegionKeyDown = (
    event: React.KeyboardEvent<SVGElement>,
    region: InspectedRegion,
  ) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      togglePinned(region);
    } else if (event.key === "Escape") {
      setHovered(null);
      setPinned(null);
    }
  };

  const sharePct =
    activeRegion && data.totalMapped > 0
      ? ((activeRegion.count / data.totalMapped) * 100).toFixed(1)
      : "0.0";

  return (
    <Panel ariaLabel={title}>
      <PanelHeader
        title={title}
        subtitle={subtitle}
        action={
          <div
            aria-live="polite"
            className="flex h-7 items-center gap-2 rounded-md border border-slate-200 bg-white px-2.5 font-mono text-[11px] tabular-nums text-slate-700"
          >
            {activeRegion && activeRegion.count === 0 ? (
              <>
                <span translate="no" className="font-semibold text-slate-600">
                  {activeRegion.code}
                </span>
                <span className="max-w-[140px] truncate font-sans text-slate-600">
                  {activeRegion.name}
                </span>
                <span className="text-slate-300">|</span>
                <span className="font-sans text-slate-500">{emptyNote}</span>
              </>
            ) : activeRegion ? (
              <>
                <span translate="no" className="font-semibold text-[#632ca6]">
                  {activeRegion.code}
                </span>
                <span className="max-w-[140px] truncate font-sans text-slate-600">
                  {activeRegion.name}
                </span>
                <span className="text-slate-300">|</span>
                <span className="font-semibold text-slate-900">
                  {activeRegion.count.toLocaleString("en-US")}
                </span>
                <span className="text-slate-500">({sharePct}%)</span>
                {pinned && !hovered ? (
                  <button
                    type="button"
                    onClick={() => setPinned(null)}
                    aria-label={`Clear selected region ${pinned.name}`}
                    className="ml-1 rounded px-1 font-sans text-[10px] text-slate-500 transition-colors hover:bg-slate-200 hover:text-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#632ca6]"
                  >
                    Clear
                  </button>
                ) : null}
              </>
            ) : (
              <span className="font-sans text-slate-500">
                Hover or select a colored country
              </span>
            )}
          </div>
        }
      />

      <div className="bg-[#fafbfd] p-3 sm:p-4">
        <svg
          viewBox="0 0 880 420"
          role="group"
          aria-label={`World map of ${unitLabel} by country. Colored countries are buttons; select one to keep its count shown.`}
          className="h-auto w-full select-none"
        >
          <g>
            {data.countries.map((country, index) => {
              const isSelected = activeRegion?.code === country.code;
              const isPinned = pinned?.code === country.code;
              const fill = getFillColor(country.count, data.maxCount);
              const region: InspectedRegion = {
                code: country.code,
                name: country.name,
                count: country.count,
              };
              if (country.count <= 0) {
                // Not selectable: hover only explains why it is gray. Hidden
                // from assistive technology, which gets the colored countries.
                return (
                  <path
                    key={`${country.id}:${index}`}
                    d={country.d}
                    fill={isSelected ? "#dfe3ea" : fill}
                    stroke={isSelected ? "#94a3b8" : "#ffffff"}
                    strokeWidth={isSelected ? 1 : 0.6}
                    className="cursor-help"
                    aria-hidden="true"
                    onMouseEnter={() => setHovered(region)}
                    onMouseLeave={() => setHovered(null)}
                  />
                );
              }
              return (
                <path
                  key={`${country.id}:${index}`}
                  d={country.d}
                  fill={fill}
                  stroke={isSelected ? "#431a75" : "#ffffff"}
                  strokeWidth={isSelected ? 1.2 : 0.6}
                  className="cursor-pointer transition-colors hover:brightness-95 focus-visible:outline-2 focus-visible:outline-[#632ca6]"
                  role="button"
                  aria-pressed={isPinned}
                  tabIndex={0}
                  aria-label={`${country.name} (${country.code}): ${country.count} ${unitLabel}`}
                  onClick={() => togglePinned(region)}
                  onKeyDown={(e) => handleRegionKeyDown(e, region)}
                  onMouseEnter={() => setHovered(region)}
                  onMouseLeave={() => setHovered(null)}
                  onFocus={() => setHovered(region)}
                  onBlur={() => setHovered(null)}
                />
              );
            })}
          </g>

          {data.markers.length > 0 ? (
            <g>
              {data.markers.map((marker) => {
                const isSelected = activeRegion?.code === marker.code;
                const isPinned = pinned?.code === marker.code;
                const fill = getFillColor(marker.count, data.maxCount);
                const region: InspectedRegion = {
                  code: marker.code,
                  name: marker.name,
                  count: marker.count,
                };
                return (
                  <circle
                    key={marker.code}
                    cx={marker.cx}
                    cy={marker.cy}
                    r={isSelected ? 5.5 : 4.2}
                    fill={fill}
                    stroke={isSelected ? "#431a75" : "#ffffff"}
                    strokeWidth={1.2}
                    className="cursor-pointer transition-colors focus-visible:outline-2 focus-visible:outline-[#632ca6]"
                    role="button"
                    aria-pressed={isPinned}
                    tabIndex={0}
                    aria-label={`${marker.name} (${marker.code}): ${marker.count} ${unitLabel}`}
                    onClick={() => togglePinned(region)}
                    onKeyDown={(e) => handleRegionKeyDown(e, region)}
                    onMouseEnter={() => setHovered(region)}
                    onMouseLeave={() => setHovered(null)}
                    onFocus={() => setHovered(region)}
                    onBlur={() => setHovered(null)}
                  />
                );
              })}
            </g>
          ) : null}
        </svg>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 px-4 py-2.5 text-[11px] text-slate-500">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
          <div className="flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="h-2.5 w-5 rounded-sm border border-slate-300"
              style={{ backgroundColor: EMPTY_FILL }}
            />
            <span>Gray: {emptyNote}</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="capitalize">{unitLabel}:</span>
            <span className="font-mono tabular-nums text-slate-700">
              {minShown.toLocaleString("en-US")}
            </span>
            <div className="flex h-2.5 w-28 overflow-hidden rounded-sm" aria-hidden="true">
              {legendBands.map(({ color, share }) => (
                <span
                  key={color}
                  className="h-full min-w-1"
                  style={{ backgroundColor: color, flexGrow: share, flexBasis: 0 }}
                />
              ))}
            </div>
            <span className="font-mono tabular-nums text-slate-700">
              {data.maxCount.toLocaleString("en-US")}
            </span>
          </div>
        </div>
        <span>{footnote}</span>
      </div>
    </Panel>
  );
}

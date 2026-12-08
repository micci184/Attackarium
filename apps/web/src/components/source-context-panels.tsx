import { Panel, PanelHeader } from "@/components/ui";
import { WorldGeoMap } from "@/components/world-geo-map";
import { formatCount } from "@/lib/format";
import {
  countryName,
  DBIP_ATTRIBUTION_URL,
  hasSourceContext,
  networkTypeLabel,
  SOURCE_CONTEXT_MIN_SOURCES,
  sourceContextMapTotals,
  sourceContextWindowLabel,
  topEntries,
  type SourceContext,
  type SourceContextDimension,
  type SourceContextEntry,
} from "@/lib/source-context";
import { buildWorldMapData } from "@/lib/world-map";

export function DbIpAttribution() {
  return (
    <>
      Country and network labels:{" "}
      <a
        href={DBIP_ATTRIBUTION_URL}
        target="_blank"
        rel="noopener noreferrer"
        className="font-medium text-[#632ca6] underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#632ca6]"
      >
        IP Geolocation by DB-IP
      </a>{" "}
      (CC BY 4.0)
    </>
  );
}

function sharePct(count: number, total: number): string {
  if (total <= 0) return "0%";
  const pct = (count / total) * 100;
  return pct > 0 && pct < 1 ? "<1%" : `${Math.round(pct)}%`;
}

function EntryBar({
  label,
  detail,
  entry,
  maxSources,
  totalSources,
  tone,
  mono,
}: {
  label: string;
  detail?: string | null;
  entry: SourceContextEntry;
  maxSources: number;
  totalSources: number;
  tone: string;
  mono?: boolean;
}) {
  const widthPct = Math.max(Math.round((entry.uniqueSourceCount / Math.max(maxSources, 1)) * 100), 3);
  return (
    <li className="relative overflow-hidden rounded-md border border-slate-200/70 bg-slate-50/70 px-3 py-2">
      <div aria-hidden="true" className={`absolute inset-y-0 left-0 ${tone}`} style={{ width: `${widthPct}%` }} />
      <div className="relative flex items-center justify-between gap-3 text-xs">
        <span className="min-w-0 break-words">
          <span translate="no" className={`font-medium text-slate-700 ${mono ? "font-mono" : ""}`}>
            {label}
          </span>
          {detail ? <span className="ml-1.5 text-slate-500">{detail}</span> : null}
        </span>
        <span className="shrink-0 font-mono font-medium tabular-nums text-slate-900">
          {formatCount(entry.uniqueSourceCount)}
          <span className="ml-1 font-normal text-slate-500">
            ({sharePct(entry.uniqueSourceCount, totalSources)})
          </span>
        </span>
      </div>
    </li>
  );
}

function DimensionList({
  title,
  subtitle,
  dimension,
  tone,
  renderLabel,
}: {
  title: string;
  subtitle: string;
  dimension: SourceContextDimension;
  tone: string;
  renderLabel: (entry: SourceContextEntry) => { label: string; detail?: string | null; mono?: boolean };
}) {
  const maxSources = Math.max(
    ...topEntries(dimension).map((entry) => entry.uniqueSourceCount),
    dimension.other?.uniqueSourceCount ?? 0,
    dimension.unknown?.uniqueSourceCount ?? 0,
    1,
  );
  return (
    <Panel ariaLabel={title}>
      <PanelHeader title={title} subtitle={subtitle} />
      <div className="p-4">
        {dimension.entries.length === 0 ? (
          <p className="text-xs text-slate-500">
            No value reached {SOURCE_CONTEXT_MIN_SOURCES} distinct sources in this window.
          </p>
        ) : (
          <ol className="space-y-1.5">
            {topEntries(dimension).map((entry) => {
              const { label, detail, mono } = renderLabel(entry);
              return (
                <EntryBar
                  key={entry.key}
                  label={label}
                  detail={detail}
                  mono={mono}
                  entry={entry}
                  maxSources={maxSources}
                  totalSources={dimension.totalSources}
                  tone={tone}
                />
              );
            })}
          </ol>
        )}
        {dimension.other || dimension.unknown ? (
          <ul className="mt-1.5 space-y-1.5">
            {dimension.other ? (
              <EntryBar
                label="Other"
                detail={`each under ${SOURCE_CONTEXT_MIN_SOURCES} sources`}
                entry={dimension.other}
                maxSources={maxSources}
                totalSources={dimension.totalSources}
                tone="bg-slate-400/15"
              />
            ) : null}
            {dimension.unknown ? (
              <EntryBar
                label="No label"
                detail="not in the database"
                entry={dimension.unknown}
                maxSources={maxSources}
                totalSources={dimension.totalSources}
                tone="bg-slate-400/15"
              />
            ) : null}
          </ul>
        ) : null}
      </div>
    </Panel>
  );
}

/**
 * Source country, network (ASN), and network type for one complete-day
 * window. Counts are distinct sources, never addresses; values shared by
 * fewer than three sources are merged into "Other" by the database view.
 */
export function SourceContextPanels({
  context,
  showLists = true,
}: {
  context: SourceContext;
  showLists?: boolean;
}) {
  const windowLabel = sourceContextWindowLabel(context);

  if (context.status === "unavailable") {
    return (
      <p
        role="status"
        className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900"
      >
        <span className="font-medium">Source countries &amp; networks:</span> temporarily
        unavailable (the aggregate could not be read). This is not a report of zero sources.
      </p>
    );
  }

  if (!hasSourceContext(context)) {
    return (
      <p className="rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-500">
        <span className="font-medium text-slate-700">Source countries &amp; networks:</span>{" "}
        {windowLabel}: no country or network was shared by {SOURCE_CONTEXT_MIN_SOURCES} or more
        distinct sources yet. Labels are added on the sensor before the address is discarded; source
        addresses are never stored or published.
      </p>
    );
  }

  const mapData = buildWorldMapData(sourceContextMapTotals(context));
  // Map-only use (Overview): nothing to draw means nothing to render.
  if (!showLists && mapData.totalMapped === 0) return null;

  return (
    <section aria-label="Source countries and networks" className="space-y-4">
      {mapData.totalMapped > 0 ? (
        <WorldGeoMap
          data={mapData}
          title="Source Countries (GeoIP Estimate)"
          subtitle={`${windowLabel} · distinct sources per country; countries with fewer than ${SOURCE_CONTEXT_MIN_SOURCES} sources are not shown`}
          unitLabel="sources"
          emptyRegionNote={`fewer than ${SOURCE_CONTEXT_MIN_SOURCES} sources, or none`}
          footnote={
            <>
              Estimates (proxies, VPNs, and cloud hosts are common); a source&apos;s location does
              not identify who is behind it. <DbIpAttribution />
            </>
          }
        />
      ) : null}

      {showLists ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <DimensionList
            title="Source Countries"
            subtitle="Distinct sources (share of all distinct sources)"
            dimension={context.countries}
            tone="bg-blue-600/10"
            renderLabel={(entry) => ({ label: countryName(entry.key), detail: entry.key, mono: false })}
          />
          <DimensionList
            title="Source Networks (ASN)"
            subtitle="Distinct sources per autonomous system"
            dimension={context.asns}
            tone="bg-teal-600/10"
            renderLabel={(entry) => ({ label: entry.key, detail: entry.asOrg, mono: true })}
          />
          <DimensionList
            title="Network Type"
            subtitle="From a short, versioned list of cloud and hosting ASNs"
            dimension={context.networkTypes}
            tone="bg-violet-600/10"
            renderLabel={(entry) => ({ label: networkTypeLabel(entry.key) })}
          />
        </div>
      ) : null}

      {showLists ? (
        <p className="text-[11px] leading-relaxed text-slate-500">
          {windowLabel}. Counts are distinct sources (keyed hashes, never addresses), so one busy
          source counts once; shares are of all distinct sources in the window, and a source whose
          label changed can appear under two values. Values shared by fewer than {SOURCE_CONTEXT_MIN_SOURCES} distinct
          sources are grouped as Other. &ldquo;Other networks&rdquo; is not a claim that a network
          is residential or benign. Single-sensor observations, not global Internet trends.{" "}
          <DbIpAttribution />.
        </p>
      ) : null}
    </section>
  );
}

import type { ReactNode } from "react";
import { Panel, PanelHeader } from "@/components/ui";
import { formatCount } from "@/lib/format";
import type { BehaviorDimension, BehaviorSummary } from "@/lib/public-sources";

/** Shared table frame for the public source pages. */
export function SourceTable({
  title,
  subtitle,
  head,
  rows,
  empty,
  columns,
}: {
  title: string;
  subtitle?: string;
  head: ReactNode;
  rows: ReactNode[];
  empty: string;
  columns: number;
}) {
  return (
    <Panel>
      <PanelHeader title={title} subtitle={subtitle} />
      <div
        role="region"
        aria-label={`${title} table`}
        tabIndex={0}
        className="overflow-x-auto focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#632ca6] forced-colors:focus-visible:outline-2 forced-colors:focus-visible:outline-solid forced-colors:focus-visible:-outline-offset-2"
      >
        <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
          <thead className="bg-slate-50 text-slate-600">{head}</thead>
          <tbody className="divide-y divide-slate-100">
            {rows.length === 0 ? (
              <tr>
                <td colSpan={columns} className="px-4 py-4 text-slate-500">
                  {empty}
                </td>
              </tr>
            ) : (
              rows
            )}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

export const th = "px-4 py-2 font-medium";
export const td = "px-4 py-2";
export const num = "px-4 py-2 text-right tabular-nums";

export function SourceDisclaimer() {
  return (
    <p className="text-xs leading-relaxed text-slate-500">
      A source ID is the first 16 hex characters of a keyed hash of the sender
      address; no address is stored or published. A source is an observed sender,
      often a compromised host, VPN, or cloud tenant, not an identified actor. Times
      are rounded to the hour and published about one hour after the hour ends. HTTP
      paths sent by fewer than 3 distinct sources are not shown. Country and network
      type are DB-IP Lite estimates (CC BY 4.0) recorded at observation time.
    </p>
  );
}

function sharePct(count: number, total: number): string {
  if (total <= 0) return "0%";
  const pct = (count / total) * 100;
  return pct > 0 && pct < 1 ? "<1%" : `${Math.round(pct)}%`;
}

function BehaviorDimensionPanel({ dimension }: { dimension: BehaviorDimension }) {
  const max = Math.max(...dimension.buckets.map((bucket) => bucket.sourceCount), 1);
  return (
    <Panel ariaLabel={dimension.title}>
      <PanelHeader title={dimension.title} subtitle={dimension.subtitle} />
      <ol className="space-y-1.5 p-4">
        {dimension.buckets.map((bucket) => {
          const widthPct = bucket.sourceCount === 0 ? 0 : Math.max(Math.round((bucket.sourceCount / max) * 100), 3);
          return (
            <li
              key={bucket.key}
              className="relative overflow-hidden rounded-md border border-slate-200/70 bg-slate-50/70 px-3 py-2"
            >
              <div
                aria-hidden="true"
                className="absolute inset-y-0 left-0 bg-[#632ca6]/10"
                style={{ width: `${widthPct}%` }}
              />
              <div className="relative flex items-center justify-between gap-3 text-xs">
                <span className="min-w-0 break-words">
                  <span className="font-medium text-slate-700">{bucket.label}</span>
                  {bucket.detail ? <span className="ml-1.5 text-slate-500">{bucket.detail}</span> : null}
                </span>
                <span className="shrink-0 font-mono font-medium tabular-nums text-slate-900">
                  {formatCount(bucket.sourceCount)}
                  <span className="ml-1 font-normal text-slate-500">
                    ({sharePct(bucket.sourceCount, dimension.totalSources)})
                  </span>
                </span>
              </div>
            </li>
          );
        })}
      </ol>
    </Panel>
  );
}

/** Source counts per behavior, persistence, breadth, and volume bucket. */
export function BehaviorSummaryPanels({ summary }: { summary: BehaviorSummary }) {
  return (
    <div className="grid gap-4 md:grid-cols-2">
      {summary.dimensions.map((dimension) => (
        <BehaviorDimensionPanel key={dimension.key} dimension={dimension} />
      ))}
    </div>
  );
}

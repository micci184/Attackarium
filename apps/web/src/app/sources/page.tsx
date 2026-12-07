import Link from "next/link";
import { MethodologyBanner } from "@/components/methodology-banner";
import {
  BehaviorSummaryPanels,
  SourceDisclaimer,
  SourceTable,
  num,
  td,
  th,
} from "@/components/source-pages";
import { FormattedTime, TimezoneLabel } from "@/components/timezone-provider";
import { Callout, PageHeader } from "@/components/ui";
import {
  parseSourceWindowDays,
  SOURCE_LIST_LIMIT,
  SOURCE_WINDOW_DAYS,
} from "@/lib/admin-sources";
import { getPublicSupabaseClient } from "@/lib/observatory";
import { fetchPublicSourceBehavior, fetchPublicSourceList } from "@/lib/public-sources";
import { formatCount } from "@/lib/format";
import { countryName, networkTypeLabel } from "@/lib/source-context";

export const dynamic = "force-dynamic";

/** Ports shown per row; the count of the rest is shown, never hidden. */
const PORT_PREVIEW = 12;

/** The newest snapshot cutoff among the rows, or null before the first snapshot. */
function latestWindowEnd(rows: { window_end?: string }[]): string | null {
  let latest: string | null = null;
  for (const row of rows) {
    if (row.window_end && (latest === null || Date.parse(row.window_end) > Date.parse(latest))) {
      latest = row.window_end;
    }
  }
  return latest;
}

export default async function SourcesPage({
  searchParams,
}: {
  searchParams: Promise<{ days?: string | string[] }>;
}) {
  const days = parseSourceWindowDays((await searchParams).days);
  const client = getPublicSupabaseClient();
  const [result, behavior] = client
    ? await Promise.all([fetchPublicSourceList(client, days), fetchPublicSourceBehavior(client, days)])
    : [null, null];
  const windowEnd = result?.status === "ok" ? latestWindowEnd(result.data) : null;
  const windowLabel = days === 1 ? "24 hours" : `${days} days`;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Sources"
        description={`Senders observed in the last ${windowLabel}, most events first (top ${SOURCE_LIST_LIMIT})`}
        actions={
          <nav
            aria-label="Source window"
            className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 shadow-[0_1px_2px_rgba(15,23,42,0.03)]"
          >
            {SOURCE_WINDOW_DAYS.map((value) => {
              const selected = value === days;
              return (
                <Link
                  key={value}
                  href={`/sources?days=${value}`}
                  aria-current={selected ? "true" : undefined}
                  className={`rounded-md px-3 py-1.5 font-mono text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#632ca6] ${
                    selected
                      ? "bg-[#f4effa] font-semibold text-[#632ca6] ring-1 ring-inset ring-[#d8c4f0]"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                  }`}
                >
                  {value === 1 ? "24h" : `${value}d`}
                </Link>
              );
            })}
          </nav>
        }
      />

      <MethodologyBanner sourceMode={client ? "supabase" : "mock"} />
      <SourceDisclaimer />

      {behavior === null ? null : behavior.status === "error" ? (
        <Callout tone="warning" ariaLabel="Source behavior read failure">
          Source behavior counts could not be read. This is a read failure, not an empty window.
        </Callout>
      ) : (
        <section aria-labelledby="source-behavior-heading" className="space-y-3">
          <div>
            <h2 id="source-behavior-heading" className="text-sm font-semibold text-slate-900">
              How sources behaved
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              {formatCount(behavior.data.totalSources)} sources in this window, as seen by one sensor. Not an
              Internet-wide trend.
            </p>
          </div>
          <BehaviorSummaryPanels summary={behavior.data} />
        </section>
      )}

      {windowEnd ? (
        <p className="text-xs text-slate-500">
          Window ends <FormattedTime iso={windowEnd} variant="short" />
        </p>
      ) : null}

      {result === null ? (
        <Callout tone="warning" ariaLabel="Source data unavailable">
          Source profiles are not available in the synthetic preview.
        </Callout>
      ) : result.status === "error" ? (
        <Callout tone="warning" ariaLabel="Source data read failure">
          Source data could not be read. This is a read failure, not an empty window.
        </Callout>
      ) : (
        <SourceTable
          title="Sources"
          subtitle={`${result.data.length} shown · refreshed every 15 minutes`}
          columns={7}
          empty="No sources observed in this window."
          head={
            <tr>
              <th scope="col" className={th}>Source ID</th>
              <th scope="col" className={`${th} text-right`}>Events</th>
              <th scope="col" className={`${th} text-right`}>Days</th>
              <th scope="col" className={th}>Protocols / ports</th>
              <th scope="col" className={`${th} text-right`}>CVE-candidate events</th>
              <th scope="col" className={th}>Latest label</th>
              <th scope="col" className={th}>
                First / last seen (<TimezoneLabel />)
              </th>
            </tr>
          }
          rows={result.data.map((row) => (
            <tr key={row.source_id}>
              <td className={`${td} font-mono`}>
                <Link
                  href={`/sources/${row.source_id}`}
                  prefetch={false}
                  className="text-[#632ca6] underline-offset-2 hover:underline"
                >
                  {row.source_id}
                </Link>
              </td>
              <td className={num}>{row.event_count.toLocaleString("en-US")}</td>
              <td className={num}>{row.active_days}</td>
              <td className={td}>
                {row.protocols.join(", ")}
                <span className="text-slate-500">
                  {" "}
                  · {row.dst_ports.slice(0, PORT_PREVIEW).join(", ")}
                  {row.dst_ports.length > PORT_PREVIEW
                    ? ` +${row.dst_ports.length - PORT_PREVIEW} more`
                    : ""}
                </span>
              </td>
              <td className={num}>
                {row.candidate_cve_event_count > 0 ? (
                  <span className="font-medium text-amber-700">
                    {row.candidate_cve_event_count.toLocaleString("en-US")}
                  </span>
                ) : (
                  0
                )}
              </td>
              <td className={td}>
                {row.src_country || row.src_network_type ? (
                  <>
                    {row.src_country ? countryName(row.src_country) : "—"}
                    {row.src_network_type ? (
                      <span className="text-slate-500"> · {networkTypeLabel(row.src_network_type)}</span>
                    ) : null}
                  </>
                ) : (
                  <span className="text-slate-500">No label</span>
                )}
              </td>
              <td className="whitespace-nowrap px-4 py-2">
                <FormattedTime iso={row.first_seen} precision="hour" variant="short" />
                <span className="text-slate-400"> → </span>
                <FormattedTime iso={row.last_seen} precision="hour" variant="short" />
              </td>
            </tr>
          ))}
        />
      )}
    </div>
  );
}

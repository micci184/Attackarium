import Link from "next/link";
import { redirect } from "next/navigation";
import {
  appendAdminAuditLog,
  getAdminServiceClient,
  requireOperatorAdmin,
} from "@/lib/admin-auth";
import {
  fetchSourceList,
  parseSourceWindowDays,
  SOURCE_LIST_LIMIT,
  SOURCE_WINDOW_DAYS,
} from "@/lib/admin-sources";
import { countryName, networkTypeLabel } from "@/lib/source-context";
import { AdminDeniedView, AdminNoticeView } from "@/components/admin-denied";
import { FormattedTime, TimezoneLabel } from "@/components/timezone-provider";

export const dynamic = "force-dynamic";

/** Ports shown per row; the count of the rest is shown, never hidden. */
const PORT_PREVIEW = 12;

export default async function AdminSourcesPage({
  searchParams,
}: {
  searchParams: Promise<{ days?: string | string[] }>;
}) {
  const auth = await requireOperatorAdmin();
  if (!auth.ok) {
    if (auth.reason === "mfa_required") redirect("/admin/mfa");
    return (
      <AdminDeniedView detail="Source profiles are operator-only and require MFA (aal2)." />
    );
  }

  const client = getAdminServiceClient();
  if (!client) {
    return (
      <AdminNoticeView
        title="Sources — Database not configured"
        detail="Configure the server-side Supabase service credentials."
      />
    );
  }

  const days = parseSourceWindowDays((await searchParams).days);

  // Audit first: no audit entry, no per-source data.
  try {
    await appendAdminAuditLog(client, {
      actorUserId: auth.userId,
      action: "source.list.view",
      targetType: "source",
      metadata: { window_days: days },
    });
  } catch {
    return (
      <AdminNoticeView
        title="Sources — Unavailable"
        detail="The audit log could not be written, so source data is not shown."
      />
    );
  }

  const result = await fetchSourceList(client, { now: new Date(), days });

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <p className="text-xs font-medium uppercase tracking-wide text-[#632ca6]">
            Operator Only (MFA aal2) — Audited
          </p>
          <h1 className="mt-0.5 text-2xl font-semibold tracking-tight text-slate-900">
            Sources
          </h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Sources active in the last {days === 1 ? "24 hours" : `${days} days`}, most
            events first (top {SOURCE_LIST_LIMIT}). A source ID is the first 16 hex
            characters of the keyed source hash: no address is stored or shown.
            Profiles cover retained events only (30 days). A source is an observed
            sender, often a compromised host, VPN, or cloud tenant — not an
            identified actor. Every view is written to the audit log.
          </p>
        </div>
        <nav aria-label="Source window" className="flex items-center gap-2">
          {SOURCE_WINDOW_DAYS.map((value) => (
            <Link
              key={value}
              href={`/admin/sources?days=${value}`}
              prefetch={false}
              aria-current={value === days ? "page" : undefined}
              className={`rounded-md px-3 py-1.5 text-xs font-medium ${
                value === days
                  ? "bg-slate-900 text-white"
                  : "border border-slate-300 bg-white text-slate-700"
              }`}
            >
              {value === 1 ? "24h" : `${value}d`}
            </Link>
          ))}
          <Link
            href="/admin"
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Back to Admin
          </Link>
        </nav>
      </header>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        {result.status === "error" ? (
          <p className="text-sm text-red-700" role="alert">
            Source data could not be read. This is a read failure, not an empty window.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Source ID</th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">Events</th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">Days</th>
                  <th scope="col" className="px-3 py-2 font-medium">Protocols / ports</th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">CVE-candidate events</th>
                  <th scope="col" className="px-3 py-2 font-medium">Latest label</th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    First / last seen (<TimezoneLabel />)
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {result.data.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-3 py-4 text-slate-500">
                      No sources observed in this window.
                    </td>
                  </tr>
                ) : (
                  result.data.map((row) => (
                    <tr key={row.source_id}>
                      <td className="px-3 py-2 font-mono">
                        <Link
                          href={`/admin/sources/${row.source_id}`}
                          prefetch={false}
                          className="text-[#632ca6] underline-offset-2 hover:underline"
                        >
                          {row.source_id}
                        </Link>
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {row.event_count.toLocaleString()}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">{row.active_days}</td>
                      <td className="px-3 py-2">
                        {row.protocols.join(", ")}
                        <span className="text-slate-500">
                          {" "}
                          · {row.dst_ports.slice(0, PORT_PREVIEW).join(", ")}
                          {row.dst_ports.length > PORT_PREVIEW
                            ? ` +${row.dst_ports.length - PORT_PREVIEW} more`
                            : ""}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {row.candidate_cve_event_count > 0 ? (
                          <span className="font-medium text-amber-700">
                            {row.candidate_cve_event_count}
                          </span>
                        ) : (
                          0
                        )}
                      </td>
                      <td className="px-3 py-2">
                        {row.src_country || row.src_asn || row.src_network_type ? (
                          <>
                            {row.src_country ? countryName(row.src_country) : "—"}
                            {row.src_asn ? (
                              <span className="text-slate-500">
                                {" "}
                                · {row.src_asn}
                                {row.src_as_org ? ` ${row.src_as_org}` : ""}
                              </span>
                            ) : null}
                            {row.src_network_type ? (
                              <span className="text-slate-500">
                                {" "}
                                · {networkTypeLabel(row.src_network_type)}
                              </span>
                            ) : null}
                          </>
                        ) : (
                          <span className="text-slate-500">No label</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <FormattedTime iso={row.first_seen} />
                        <span className="text-slate-400"> → </span>
                        <FormattedTime iso={row.last_seen} />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

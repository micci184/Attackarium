import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import type { ReactNode } from "react";
import {
  appendAdminAuditLog,
  getAdminServiceClient,
  requireOperatorAdmin,
} from "@/lib/admin-auth";
import { fetchSourceProfile, isSourceId } from "@/lib/admin-sources";
import { countryName, networkTypeLabel } from "@/lib/source-context";
import { AdminDeniedView, AdminNoticeView } from "@/components/admin-denied";
import { FormattedTime, TimezoneLabel } from "@/components/timezone-provider";

export const dynamic = "force-dynamic";

function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = `section-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  return (
    <section aria-labelledby={id} className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
      <h2 id={id} className="text-base font-semibold text-slate-900">
        {title}
      </h2>
      <div className="mt-3 overflow-x-auto">{children}</div>
    </section>
  );
}

function Table({ head, children, empty, columns }: {
  head: ReactNode;
  children: ReactNode[];
  empty: string;
  columns: number;
}) {
  return (
    <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
      <thead className="bg-slate-50 text-slate-600">{head}</thead>
      <tbody className="divide-y divide-slate-200">
        {children.length === 0 ? (
          <tr>
            <td colSpan={columns} className="px-3 py-4 text-slate-500">
              {empty}
            </td>
          </tr>
        ) : (
          children
        )}
      </tbody>
    </table>
  );
}

const th = "px-3 py-2 font-medium";
const td = "px-3 py-2";
const num = "px-3 py-2 text-right tabular-nums";

export default async function AdminSourceProfilePage({
  params,
}: {
  params: Promise<{ sourceId: string }>;
}) {
  const auth = await requireOperatorAdmin();
  if (!auth.ok) {
    if (auth.reason === "mfa_required") redirect("/admin/mfa");
    return (
      <AdminDeniedView detail="Source profiles are operator-only and require MFA (aal2)." />
    );
  }

  const { sourceId } = await params;
  if (!isSourceId(sourceId)) notFound();

  const client = getAdminServiceClient();
  if (!client) {
    return (
      <AdminNoticeView
        title="Source profile — Database not configured"
        detail="Configure the server-side Supabase service credentials."
      />
    );
  }

  // Audit first: no audit entry, no per-source data.
  try {
    await appendAdminAuditLog(client, {
      actorUserId: auth.userId,
      action: "source.profile.view",
      targetType: "source",
      targetId: sourceId,
    });
  } catch {
    return (
      <AdminNoticeView
        title="Source profile — Unavailable"
        detail="The audit log could not be written, so source data is not shown."
      />
    );
  }

  const result = await fetchSourceProfile(client, sourceId);
  if (result.status === "error") {
    return (
      <AdminNoticeView
        title="Source profile — Read failed"
        detail="The profile could not be read. This is a read failure, not an unknown source."
      />
    );
  }
  const profile = result.data;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <p className="text-xs font-medium uppercase tracking-wide text-[#632ca6]">
            Operator Only (MFA aal2) — Audited
          </p>
          <h1 className="mt-0.5 text-2xl font-semibold tracking-tight text-slate-900">
            Source <span className="font-mono">{sourceId}</span>
          </h1>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">
            Every retained event (30 days) from this source ID. Labels are DB-IP
            Lite estimates recorded at observation time. An observed source is not
            an identified actor, and a candidate CVE is not proof of exploitation.
          </p>
        </div>
        <Link
          href="/admin/sources"
          className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          Back to Sources
        </Link>
      </header>

      {profile === null ? (
        <p className="rounded-xl border border-slate-200 bg-white p-5 text-sm text-slate-600 shadow-xs">
          No retained events for this source ID (older events have been pruned).
        </p>
      ) : (
        <>
          {profile.source_hash_count > 1 ? (
            <p role="alert" className="rounded-xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-800">
              {profile.source_hash_count} different sources share this source ID
              (prefix collision); the profile below combines them.
            </p>
          ) : null}

          <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              ["Events", profile.event_count.toLocaleString()],
              ["Active UTC days", String(profile.active_days)],
              ["Services touched", profile.service_count.toLocaleString()],
              [
              "Candidate CVEs",
              // candidate_cves is capped at 50 rows; a full list may hide more.
              `${new Set(profile.candidate_cves.map((cve) => cve.cve_id)).size}${
                profile.candidate_cves.length >= 50 ? "+" : ""
              }`,
            ],
            ].map(([label, value]) => (
              <div key={label} className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
                <dt className="text-xs font-medium text-slate-500">{label}</dt>
                <dd className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">{value}</dd>
              </div>
            ))}
          </dl>
          <p className="text-xs text-slate-600">
            First seen <FormattedTime iso={profile.first_seen} /> · last seen{" "}
            <FormattedTime iso={profile.last_seen} />
          </p>

          <Section
            title={
              profile.service_count > profile.services.length
                ? `Services (protocol / port) — top ${profile.services.length} of ${profile.service_count.toLocaleString()} by events`
                : "Services (protocol / port)"
            }
          >
            <Table
              columns={4}
              empty="No events."
              head={
                <tr>
                  <th scope="col" className={th}>Service</th>
                  <th scope="col" className={`${th} text-right`}>Events</th>
                  <th scope="col" className={th}>First seen (<TimezoneLabel />)</th>
                  <th scope="col" className={th}>Last seen (<TimezoneLabel />)</th>
                </tr>
              }
            >
              {profile.services.map((s) => (
                <tr key={`${s.protocol}-${s.dst_port}`}>
                  <td className={td}>{s.protocol} / {s.dst_port}</td>
                  <td className={num}>{s.event_count.toLocaleString()}</td>
                  <td className={td}><FormattedTime iso={s.first_seen} /></td>
                  <td className={td}><FormattedTime iso={s.last_seen} /></td>
                </tr>
              ))}
            </Table>
          </Section>

          <Section title="Events per UTC day">
            <Table
              columns={2}
              empty="No events."
              head={
                <tr>
                  <th scope="col" className={th}>UTC day</th>
                  <th scope="col" className={`${th} text-right`}>Events</th>
                </tr>
              }
            >
              {profile.daily.map((d) => (
                <tr key={d.date_utc}>
                  <td className={`${td} font-mono`}>{d.date_utc}</td>
                  <td className={num}>{d.event_count.toLocaleString()}</td>
                </tr>
              ))}
            </Table>
          </Section>

          <Section title="Event types">
            <Table
              columns={3}
              empty="No events."
              head={
                <tr>
                  <th scope="col" className={th}>Event type</th>
                  <th scope="col" className={th}>Category</th>
                  <th scope="col" className={`${th} text-right`}>Events</th>
                </tr>
              }
            >
              {profile.event_types.map((t) => (
                <tr key={`${t.event_type}-${t.attack_category ?? ""}`}>
                  <td className={`${td} font-mono`}>{t.event_type}</td>
                  <td className={td}>{t.attack_category ?? "—"}</td>
                  <td className={num}>{t.event_count.toLocaleString()}</td>
                </tr>
              ))}
            </Table>
          </Section>

          <Section title="HTTP paths (redacted)">
            <Table
              columns={3}
              empty="No HTTP requests."
              head={
                <tr>
                  <th scope="col" className={th}>Request</th>
                  <th scope="col" className={`${th} text-right`}>Events</th>
                  <th scope="col" className={th}>Last seen (<TimezoneLabel />)</th>
                </tr>
              }
            >
              {profile.http_paths.map((h) => (
                <tr key={`${h.http_method ?? ""} ${h.path}`}>
                  <td className={`${td} break-all font-mono`}>
                    {h.http_method ?? "—"} {h.path}
                  </td>
                  <td className={num}>{h.event_count.toLocaleString()}</td>
                  <td className={td}><FormattedTime iso={h.last_seen} /></td>
                </tr>
              ))}
            </Table>
          </Section>

          <Section title="Candidate CVEs (not proof of exploitation)">
            <Table
              columns={5}
              empty="No candidate CVE matches."
              head={
                <tr>
                  <th scope="col" className={th}>CVE</th>
                  <th scope="col" className={th}>Match type</th>
                  <th scope="col" className={`${th} text-right`}>Max confidence</th>
                  <th scope="col" className={`${th} text-right`}>Events</th>
                  <th scope="col" className={th}>Last seen (<TimezoneLabel />)</th>
                </tr>
              }
            >
              {profile.candidate_cves.map((c) => (
                <tr key={`${c.cve_id}-${c.match_type}`}>
                  <td className={`${td} font-mono`}>{c.cve_id}</td>
                  <td className={td}>{c.match_type}</td>
                  <td className={num}>{c.max_confidence.toFixed(2)}</td>
                  <td className={num}>{c.event_count.toLocaleString()}</td>
                  <td className={td}><FormattedTime iso={c.last_seen} /></td>
                </tr>
              ))}
            </Table>
          </Section>

          <Section title="Label history (DB-IP Lite, recorded per event)">
            <Table
              columns={5}
              empty="No events."
              head={
                <tr>
                  <th scope="col" className={th}>Country</th>
                  <th scope="col" className={th}>Network</th>
                  <th scope="col" className={th}>Database</th>
                  <th scope="col" className={`${th} text-right`}>Events</th>
                  <th scope="col" className={th}>Seen (<TimezoneLabel />)</th>
                </tr>
              }
            >
              {profile.labels.map((l, index) => (
                <tr key={index}>
                  <td className={td}>{l.src_country ? countryName(l.src_country) : "No label"}</td>
                  <td className={td}>
                    {l.src_asn ?? "—"}
                    {l.src_as_org ? ` ${l.src_as_org}` : ""}
                    {l.src_network_type ? (
                      <span className="text-slate-500"> · {networkTypeLabel(l.src_network_type)}</span>
                    ) : null}
                  </td>
                  <td className={td}>
                    {l.enrichment_source ?? "—"}
                    {l.enrichment_db_version ? ` ${l.enrichment_db_version}` : ""}
                  </td>
                  <td className={num}>{l.event_count.toLocaleString()}</td>
                  <td className="whitespace-nowrap px-3 py-2">
                    <FormattedTime iso={l.first_seen} />
                    <span className="text-slate-400"> → </span>
                    <FormattedTime iso={l.last_seen} />
                  </td>
                </tr>
              ))}
            </Table>
          </Section>
        </>
      )}
    </div>
  );
}

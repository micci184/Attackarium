import Link from "next/link";
import { notFound } from "next/navigation";
import { MethodologyBanner } from "@/components/methodology-banner";
import { SourceDisclaimer, SourceTable, num, td, th } from "@/components/source-pages";
import { FormattedTime, TimezoneLabel } from "@/components/timezone-provider";
import { Callout } from "@/components/ui";
import { isSourceId } from "@/lib/admin-sources";
import { formatEventTypeLabel, safeDisplayText } from "@/lib/format";
import { getPublicSupabaseClient } from "@/lib/observatory";
import { fetchPublicSourceProfile, type PublicSourceProfile } from "@/lib/public-sources";
import { countryName, networkTypeLabel } from "@/lib/source-context";

export const dynamic = "force-dynamic";

export default async function SourceProfilePage({
  params,
}: {
  params: Promise<{ sourceId: string }>;
}) {
  const { sourceId } = await params;
  if (!isSourceId(sourceId)) notFound();

  const client = getPublicSupabaseClient();
  const result = client ? await fetchPublicSourceProfile(client, sourceId) : null;
  if (result?.status === "ok" && result.data === null) notFound();

  return (
    <div className="space-y-5">
      <header className="border-b border-slate-200/90 pb-4">
        <Link
          href="/sources"
          className="rounded text-xs font-medium text-[#632ca6] transition-colors hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#632ca6]"
        >
          ← Back to Sources
        </Link>
        <h1 className="mt-1.5 text-xl font-semibold tracking-tight text-slate-900">
          Source <span translate="no" className="font-mono">{sourceId}</span>
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Every retained event (30 days) from this source ID
        </p>
      </header>

      <MethodologyBanner sourceMode={client ? "supabase" : "mock"} />
      <SourceDisclaimer />

      {result === null ? (
        <Callout tone="warning" ariaLabel="Source data unavailable">
          Source profiles are not available in the synthetic preview.
        </Callout>
      ) : result.status === "error" ? (
        <Callout tone="warning" ariaLabel="Source data read failure">
          The profile could not be read. This is a read failure, not an unknown source.
        </Callout>
      ) : result.data ? (
        <Profile profile={result.data} />
      ) : null}
    </div>
  );
}

function Profile({ profile }: { profile: PublicSourceProfile }) {
  return (
    <>
      {profile.source_hash_count > 1 ? (
        <Callout tone="warning" ariaLabel="Source ID collision">
          {profile.source_hash_count} different senders share this source ID (prefix
          collision); the profile below combines them.
        </Callout>
      ) : null}

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          ["Events", profile.event_count.toLocaleString("en-US")],
          ["Active UTC days", String(profile.active_days)],
          ["Services touched", profile.service_count.toLocaleString("en-US")],
          ["Candidate CVEs", String(new Set(profile.candidate_cves.map((cve) => cve.cve_id)).size)],
        ].map(([label, value]) => (
          <div key={label} className="rounded-lg border border-slate-200 bg-white px-4 py-3">
            <dt className="text-xs font-medium text-slate-500">{label}</dt>
            <dd className="mt-1 text-xl font-semibold tabular-nums text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="text-xs text-slate-600">
        First seen <FormattedTime iso={profile.first_seen} precision="hour" /> · last seen{" "}
        <FormattedTime iso={profile.last_seen} precision="hour" />
      </p>

      <SourceTable
        title="Services (protocol / port)"
        subtitle={
          profile.service_count > profile.services.length
            ? `Top ${profile.services.length} of ${profile.service_count.toLocaleString("en-US")} by events`
            : undefined
        }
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
        rows={profile.services.map((s) => (
          <tr key={`${s.protocol}-${s.dst_port}`}>
            <td className={td}>{s.protocol} / {s.dst_port}</td>
            <td className={num}>{s.event_count.toLocaleString("en-US")}</td>
            <td className={td}><FormattedTime iso={s.first_seen} precision="hour" variant="short" /></td>
            <td className={td}><FormattedTime iso={s.last_seen} precision="hour" variant="short" /></td>
          </tr>
        ))}
      />

      <SourceTable
        title="Events per UTC day"
        columns={2}
        empty="No events."
        head={
          <tr>
            <th scope="col" className={th}>UTC day</th>
            <th scope="col" className={`${th} text-right`}>Events</th>
          </tr>
        }
        rows={profile.daily.map((d) => (
          <tr key={d.date_utc}>
            <td className={`${td} font-mono`}>{d.date_utc}</td>
            <td className={num}>{d.event_count.toLocaleString("en-US")}</td>
          </tr>
        ))}
      />

      <SourceTable
        title="Event types"
        columns={3}
        empty="No events."
        head={
          <tr>
            <th scope="col" className={th}>Event type</th>
            <th scope="col" className={th}>Category</th>
            <th scope="col" className={`${th} text-right`}>Events</th>
          </tr>
        }
        rows={profile.event_types.map((t) => (
          <tr key={`${t.event_type}-${t.attack_category ?? ""}`}>
            <td className={td}>{formatEventTypeLabel(t.event_type)}</td>
            <td className={td}>{safeDisplayText(t.attack_category)}</td>
            <td className={num}>{t.event_count.toLocaleString("en-US")}</td>
          </tr>
        ))}
      />

      <SourceTable
        title="HTTP paths"
        subtitle="Paths sent by fewer than 3 distinct sources are shown as (uncommon path)"
        columns={3}
        empty="No HTTP requests."
        head={
          <tr>
            <th scope="col" className={th}>Request</th>
            <th scope="col" className={`${th} text-right`}>Events</th>
            <th scope="col" className={th}>Last seen (<TimezoneLabel />)</th>
          </tr>
        }
        rows={profile.http_paths.map((h) => (
          <tr key={`${h.http_method ?? ""} ${h.path ?? "\u0000"}`}>
            <td className={`${td} break-all font-mono`}>
              {safeDisplayText(h.http_method)}{" "}
              {h.path === null ? (
                <span className="font-sans italic text-slate-500">(uncommon path)</span>
              ) : (
                safeDisplayText(h.path)
              )}
            </td>
            <td className={num}>{h.event_count.toLocaleString("en-US")}</td>
            <td className={td}><FormattedTime iso={h.last_seen} precision="hour" variant="short" /></td>
          </tr>
        ))}
      />

      <SourceTable
        title="Candidate CVEs"
        subtitle="Rule matches on observed requests; not proof of exploitation"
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
        rows={profile.candidate_cves.map((c) => (
          <tr key={`${c.cve_id}-${c.match_type}`}>
            <td className={`${td} font-mono`}>{c.cve_id}</td>
            <td className={td}>{safeDisplayText(c.match_type)}</td>
            <td className={num}>{c.max_confidence.toFixed(2)}</td>
            <td className={num}>{c.event_count.toLocaleString("en-US")}</td>
            <td className={td}><FormattedTime iso={c.last_seen} precision="hour" variant="short" /></td>
          </tr>
        ))}
      />

      <SourceTable
        title="Label history"
        subtitle="Country and network type, DB-IP Lite (CC BY 4.0), newest first"
        columns={4}
        empty="No events."
        head={
          <tr>
            <th scope="col" className={th}>Country</th>
            <th scope="col" className={th}>Network type</th>
            <th scope="col" className={`${th} text-right`}>Events</th>
            <th scope="col" className={th}>Seen (<TimezoneLabel />)</th>
          </tr>
        }
        rows={profile.labels.map((l) => (
          <tr key={`${l.src_country ?? ""}-${l.src_network_type ?? ""}`}>
            <td className={td}>{l.src_country ? countryName(l.src_country) : "No label"}</td>
            <td className={td}>{l.src_network_type ? networkTypeLabel(l.src_network_type) : "—"}</td>
            <td className={num}>{l.event_count.toLocaleString("en-US")}</td>
            <td className="whitespace-nowrap px-4 py-2">
              <FormattedTime iso={l.first_seen} precision="hour" variant="short" />
              <span className="text-slate-400"> → </span>
              <FormattedTime iso={l.last_seen} precision="hour" variant="short" />
            </td>
          </tr>
        ))}
      />
    </>
  );
}

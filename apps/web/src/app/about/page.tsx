import type { Metadata } from "next";
import type { ReactNode } from "react";
import { PageHeader, Panel, PanelHeader } from "@/components/ui";

export const metadata: Metadata = {
  title: "About this data — Attackarium",
  description:
    "What Attackarium observes, what it never publishes, how long data is kept, and how to reach the operator.",
};

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Panel ariaLabel={title}>
      <PanelHeader title={title} />
      <div className="space-y-2 px-4 py-3 text-sm leading-relaxed text-slate-700">{children}</div>
    </Panel>
  );
}

export default function AboutPage() {
  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <PageHeader
        title="About this data"
        description="How the observations on this site are collected, limited, and kept."
      />

      <Section title="What is observed">
        <p>
          Metrics reflect unsolicited Internet probes observed on operator-managed
          low-interaction decoys in US East (N. Virginia). They show what one sensor
          sees, <strong className="font-medium text-slate-900">not global Internet attack volume</strong>.
        </p>
        <p>
          Candidate CVE, KEV, and EPSS links provide analytical context and are{" "}
          <strong className="font-medium text-slate-900">
            not proof of successful exploitation
          </strong>
          .
        </p>
      </Section>

      <Section title="What is never published">
        <p>
          Source IPs, HTTP query values, credentials, and raw payloads are excluded from
          public views and are never stored in Supabase. Sources appear only as source
          IDs, and country or network labels are GeoIP estimates that do not identify
          who is behind a source.
        </p>
      </Section>

      <Section title="Sensor identification protections">
        <p>
          To keep the sensor from being identified through this site, event times are
          rounded to the hour and published about an hour after the hour ends, and an
          HTTP path is shown only after at least 3 distinct sources sent it; rarer paths
          appear as &ldquo;(uncommon path)&rdquo;.
        </p>
      </Section>

      <Section title="Retention">
        <p>
          Raw sensor logs on EC2 are deleted within 24 hours. Sanitized events are
          retained for at least 30 days, and daily aggregates for at least 1 year.
        </p>
      </Section>

      <Section title="Site analytics">
        <p>
          Public pages are counted with cookieless, aggregate-only Vercel Web Analytics
          (page path, country, referrer, browser, and device type). Query strings are
          dropped, and sign-in, consent, and operator pages are never counted.
        </p>
      </Section>

      <Section title="Security and abuse contact">
        <p>
          For security or abuse inquiries, contact the operator via the public{" "}
          <a
            href="https://github.com/micci184/Attackarium/security"
            target="_blank"
            rel="noopener noreferrer"
            className="rounded text-[#632ca6] underline hover:text-[#53238d] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#632ca6]"
          >
            Attackarium GitHub Security page
          </a>
          . AWS infrastructure abuse notices are routed to the registered AWS account
          owner.
        </p>
      </Section>
    </div>
  );
}

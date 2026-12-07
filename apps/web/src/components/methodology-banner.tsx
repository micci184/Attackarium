import Link from "next/link";

interface MethodologyBannerProps {
  sourceMode: "mock" | "supabase";
  sensorCount?: number;
}

/**
 * The two caveats every page needs. Retention, contact, analytics, and the
 * sensor-identification protections live on /about.
 */
export function MethodologyBanner({ sourceMode, sensorCount = 1 }: MethodologyBannerProps) {
  const sensorLabel = sensorCount === 1 ? "1 sensor" : `${sensorCount} sensors`;
  return (
    <aside
      aria-label="Observation scope"
      className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs text-slate-600"
    >
      <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
        <span className="font-medium text-slate-800">Observation scope:</span>
        <span>{sensorLabel} · US East (N. Virginia) · Low-interaction honeypot.</span>
        <span>
          What one sensor sees, <strong className="font-medium text-slate-900">not a global Internet trend</strong>;
          CVE tags are{" "}
          <strong className="font-medium text-slate-900">not proof of successful exploitation</strong>.
        </span>
      </p>
      <span className="inline-flex items-center gap-3 text-[11px] font-medium">
        {sourceMode === "mock" ? (
          <span className="font-mono text-amber-700">Synthetic preview</span>
        ) : null}
        <Link
          href="/about"
          className="rounded text-[#632ca6] hover:text-[#4e2185] hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#632ca6]"
        >
          About this data →
        </Link>
      </span>
    </aside>
  );
}

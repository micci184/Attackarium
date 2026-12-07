"use client";

import { useRouter } from "next/navigation";
import { useTransition } from "react";

export default function DashboardError({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const router = useRouter();
  const [retrying, startTransition] = useTransition();

  // reset() alone only re-renders the client boundary; the failed read happened
  // in a server component, so refetch the route before resetting.
  function retry() {
    startTransition(() => {
      router.refresh();
      reset();
    });
  }

  return (
    <div role="alert" className="rounded border border-red-200 bg-white p-4">
      <h1 className="text-sm font-semibold text-gray-900">Observation data is unavailable</h1>
      <p className="mt-1 text-xs leading-relaxed text-gray-600">
        The public dashboard could not load sanitized observations. Nothing on this page should be read as an attack trend.
      </p>
      <button
        type="button"
        onClick={retry}
        disabled={retrying}
        aria-busy={retrying}
        className="mt-3 rounded border border-gray-300 px-3 py-1.5 text-xs font-medium text-gray-800 hover:bg-gray-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#632ca6] disabled:cursor-wait disabled:opacity-60"
      >
        {retrying ? "Retrying…" : "Try again"}
      </button>
    </div>
  );
}

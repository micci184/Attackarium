import Link from "next/link";

export function AdminDeniedView({ detail }: { detail: string }) {
  return (
    <section className="mx-auto max-w-xl rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
      <p className="text-xs font-medium uppercase tracking-wide text-red-700">
        403 Forbidden
      </p>
      <h1 className="mt-1 text-lg font-semibold text-slate-900">
        Operator access required
      </h1>
      <p className="mt-2 text-sm text-slate-600">{detail}</p>
      <Link
        href="/"
        className="mt-4 inline-flex items-center rounded-md border border-slate-300 px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
      >
        Return to Activity
      </Link>
    </section>
  );
}

export function AdminNoticeView({ title, detail }: { title: string; detail: string }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
      <h1 className="text-lg font-semibold text-slate-900">{title}</h1>
      <p className="mt-2 text-sm text-slate-600">{detail}</p>
      <Link
        href="/admin"
        className="mt-4 inline-flex items-center rounded-md border border-slate-300 px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
      >
        Back to Admin
      </Link>
    </section>
  );
}

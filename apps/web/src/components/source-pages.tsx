import type { ReactNode } from "react";
import { Panel, PanelHeader } from "@/components/ui";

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
      <div className="overflow-x-auto">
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

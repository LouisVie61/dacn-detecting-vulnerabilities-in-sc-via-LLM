import type { Severity } from "../api/client";
import { SEVERITY } from "../lib/labels";

/** Severity as color and text, so it never depends on color alone; with `count` for totals. */
export function SeverityPill({ severity, count }: { severity: Severity; count?: number }) {
  const { label, pill } = SEVERITY[severity];
  return (
    <span className={`shrink-0 rounded px-2 py-0.5 text-xs font-semibold whitespace-nowrap tabular-nums ${pill}`}>
      {count == null ? label : `${count} ${label}`}
    </span>
  );
}

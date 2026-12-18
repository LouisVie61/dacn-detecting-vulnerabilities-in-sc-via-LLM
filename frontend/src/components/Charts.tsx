import type { ScanReport, Step } from "../api/client";
import { CATEGORY, formatSeconds, SEVERITY, SEVERITY_ORDER, STEP } from "../lib/labels";

/** One bar split by severity, with the count and share of each severity found. Needs at least one finding. */
export function SeverityBar({ summary }: { summary: ScanReport["summary"] }) {
  const found = SEVERITY_ORDER.map((s) => ({ s, n: summary.by_severity[s] ?? 0 })).filter(({ n }) => n > 0);
  return (
    <div className="grid min-w-0 content-start gap-2">
      <div className="flex h-2 gap-0.5 overflow-hidden rounded-full" aria-hidden="true">
        {found.map(({ s, n }) => (
          <span key={s} className={`min-w-1 ${SEVERITY[s].dot}`} style={{ flexGrow: n, flexBasis: 0 }} />
        ))}
      </div>
      <ul aria-label="Findings by severity" className="flex flex-wrap gap-x-4 gap-y-1 text-sm tabular-nums">
        {found.map(({ s, n }) => (
          <li key={s} className="flex items-center gap-1.5 whitespace-nowrap">
            <span className={`h-2 w-2 rounded-full ${SEVERITY[s].dot}`} aria-hidden="true" />
            <span className="font-semibold">{n}</span> {SEVERITY[s].label}
            <span className="text-ink2">{Math.round((n / summary.total) * 100)}%</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Categories found, most frequent first. */
export function CategoryList({ summary }: { summary: ScanReport["summary"] }) {
  const rows = Object.entries(summary.by_category)
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1]);
  return (
    <ul aria-label="Findings by category" className="flex min-w-0 flex-wrap content-center gap-x-4 gap-y-1 text-sm tabular-nums">
      {rows.map(([key, n]) => (
        <li key={key}>
          <span className="font-semibold">{n}</span> <span className="text-ink2">{CATEGORY[key] ?? key}</span>
        </li>
      ))}
    </ul>
  );
}

/** Run time per step: one segmented bar and seconds per step. */
export function StepTimes({ steps }: { steps: Step[] }) {
  const timed = steps.filter((s) => (s.duration_seconds ?? 0) > 0);
  const total = timed.reduce((sum, s) => sum + (s.duration_seconds ?? 0), 0) || 1;
  return (
    <div className="grid gap-2">
      <div className="flex h-2 overflow-hidden rounded-full bg-surface2">
        {timed.map((s, i) => (
          <span
            key={s.step}
            title={STEP[s.step]}
            style={{
              width: `${((s.duration_seconds ?? 0) / total) * 100}%`,
              background: `color-mix(in srgb, var(--accent) ${40 + (60 * (i + 1)) / timed.length}%, transparent)`,
            }}
          />
        ))}
      </div>
      <ul className="grid grid-cols-2 gap-2 text-xs tabular-nums sm:grid-cols-5">
        {steps.map((s) => (
          <li key={s.step} className="grid">
            <span className="text-ink2">{STEP[s.step]}</span>
            <span className="font-medium">
              {s.status === "skipped" ? "Skipped" : formatSeconds(s.duration_seconds) || "—"}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

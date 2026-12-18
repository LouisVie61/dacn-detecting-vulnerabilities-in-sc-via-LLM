import type { ScanReport, Severity, Step } from "../api/client";
import { CATEGORY, formatSeconds, SEVERITY, SEVERITY_ORDER, STEP } from "../lib/labels";

const SEVERITY_COLOR: Record<Severity, string> = {
  high: "var(--high)",
  medium: "var(--med)",
  low: "var(--low)",
  info: "var(--info)",
};

/** Donut chart by severity: finding count and percentage. */
export function SeverityDonut({ summary }: { summary: ScanReport["summary"] }) {
  const total = summary.total;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;
  const segments = SEVERITY_ORDER.filter((s) => (summary.by_severity[s] ?? 0) > 0).map((s) => {
    const length = ((summary.by_severity[s] ?? 0) / total) * circumference;
    const segment = { s, length, offset };
    offset += length;
    return segment;
  });
  return (
    <div className="flex min-w-0 items-center gap-5">
      <svg viewBox="0 0 100 100" className="h-28 w-28 shrink-0 -rotate-90" role="img" aria-label={`Total ${total} findings`}>
        <circle cx="50" cy="50" r={radius} fill="none" stroke="var(--surface2)" strokeWidth="12" />
        {segments.map(({ s, length, offset: o }) => (
          <circle
            key={s}
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke={SEVERITY_COLOR[s]}
            strokeWidth="12"
            strokeDasharray={`${Math.max(length - 1.5, 0)} ${circumference - length + 1.5}`}
            strokeDashoffset={-o}
          />
        ))}
        <text
          x="50"
          y="50"
          transform="rotate(90 50 50)"
          textAnchor="middle"
          dominantBaseline="central"
          fill="var(--ink)"
          fontSize="22"
          fontWeight="600"
        >
          {total}
        </text>
      </svg>
      <ul className="grid min-w-0 flex-1 gap-1.5 text-sm">
        {SEVERITY_ORDER.map((s) => {
          const n = summary.by_severity[s] ?? 0;
          return (
            <li key={s} className="grid grid-cols-[auto_1fr_auto_auto] items-center gap-2 tabular-nums">
              <span className={`h-2.5 w-2.5 rounded-sm ${SEVERITY[s].dot}`} />
              <span className="truncate">{SEVERITY[s].label}</span>
              <span className="w-5 text-right font-semibold">{n}</span>
              <span className="w-11 text-right text-ink2">{total ? Math.round((n / total) * 100) : 0}%</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** Bars by category. */
export function CategoryBars({ summary }: { summary: ScanReport["summary"] }) {
  const rows = Object.entries(summary.by_category).sort((a, b) => b[1] - a[1]);
  if (rows.length === 0) return <p className="text-sm text-ink2">No findings.</p>;
  const max = Math.max(...rows.map(([, n]) => n));
  return (
    <ul className="grid gap-2 text-sm">
      {rows.map(([key, n]) => (
        <li key={key} className="grid grid-cols-[minmax(0,150px)_minmax(0,1fr)_auto] items-center gap-3 tabular-nums">
          <span className="truncate text-ink2">{CATEGORY[key] ?? key}</span>
          <span className="h-2 overflow-hidden rounded-full bg-surface2">
            <span className="block h-full rounded-full bg-accent" style={{ width: `${(n / max) * 100}%` }} />
          </span>
          <span className="w-4 text-right font-semibold">{n}</span>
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

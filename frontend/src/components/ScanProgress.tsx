import { useEffect, useState } from "react";
import type { ScanReport, Step } from "../api/client";
import { formatSeconds, STEP } from "../lib/labels";
import { Icon } from "./Icon";

function useElapsed(since: string): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 200);
    return () => window.clearInterval(id);
  }, []);
  return Math.max(0, (now - new Date(since).getTime()) / 1000);
}

function StepMark({ status }: { status: Step["status"] }) {
  const box = "grid h-6 w-6 place-items-center rounded-full ";
  if (status === "done")
    return (
      <span className={`${box} bg-ok-bg text-ok`}>
        <Icon name="check" className="h-3.5 w-3.5" />
      </span>
    );
  if (status === "failed")
    return (
      <span className={`${box} bg-high-bg text-high`}>
        <Icon name="x" className="h-3.5 w-3.5" />
      </span>
    );
  if (status === "running")
    return <span className="spin h-6 w-6 rounded-full border-2 border-accent border-t-transparent" aria-hidden="true" />;
  return <span className="h-6 w-6 rounded-full border border-dashed border-ink2" aria-hidden="true" />;
}

const STATE: Record<Step["status"], string> = {
  pending: "Waiting",
  running: "In progress",
  done: "Done",
  failed: "Failed",
  skipped: "Skipped",
};

/** Steps of a running scan, in order, with the time each one took. */
export function ScanProgress({ report, reconnecting }: { report: ScanReport; reconnecting: boolean }) {
  const elapsed = useElapsed(report.scan.created_at);
  return (
    <section className="grid max-w-2xl gap-5 rounded-xl border border-line bg-surface p-6">
      <header className="flex items-baseline gap-3">
        <h2 className="min-w-0 text-base font-semibold break-words">
          Scanning <span className="font-mono">{report.scan.main_file}</span>
        </h2>
        <span className="ml-auto shrink-0 text-ink2 tabular-nums">{formatSeconds(elapsed)}</span>
      </header>
      {reconnecting && (
        <p role="status" className="flex items-start gap-2 rounded-md bg-med-bg px-3 py-2 text-sm text-med">
          <Icon name="warn" className="mt-0.5 h-4 w-4 shrink-0" />
          Connection lost. The scan continues on the server; reconnecting…
        </p>
      )}
      <ol aria-live="polite">
        {report.steps.map((s) => (
          <li key={s.step} className="group grid grid-cols-[24px_1fr_auto] gap-x-3">
            <span className="grid grid-rows-[24px_1fr] justify-items-center">
              <StepMark status={s.status} />
              <span className="my-1 h-4 w-px bg-line group-last:hidden" />
            </span>
            <span className={`leading-6 ${s.status === "running" ? "font-semibold" : s.status === "done" ? "" : "text-ink2"}`}>
              {STEP[s.step]}
            </span>
            <span className={`text-sm leading-6 tabular-nums ${s.status === "running" ? "text-accent" : "text-ink2"}`}>
              {s.status === "done" ? formatSeconds(s.duration_seconds) : STATE[s.status]}
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}

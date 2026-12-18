import { useState } from "react";
import type { Finding, ScanReport } from "../api/client";
import { type FindingFilter, visibleFindings } from "../lib/findings";
import { formatCount, formatDateTime, formatSeconds, SEVERITY, SEVERITY_ORDER } from "../lib/labels";
import { CategoryList, SeverityBar, StepTimes } from "./Charts";
import { ExportMenu } from "./ExportMenu";
import { FilePath } from "./FilePath";
import { FindingDetail } from "./FindingDetail";
import { Icon } from "./Icon";
import { ScanProgress } from "./ScanProgress";
import { SeverityPill } from "./SeverityPill";

const BOX = "min-w-0 rounded-xl border border-line bg-surface";

function Failed({ report }: { report: ScanReport }) {
  const messages = report.compilation.messages;
  return (
    <section role="alert" className={`${BOX} grid max-w-2xl grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 p-6`}>
      <span className="grid h-8 w-8 place-items-center rounded-full bg-high-bg text-high">
        <Icon name="warn" />
      </span>
      <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-2">
        <h2 className="pt-1 text-base font-semibold wrap-anywhere">
          Could not scan <span className="font-mono">{report.scan.main_file}</span>
        </h2>
        <p className="wrap-anywhere text-ink2">{report.scan.failure_reason}</p>
        {messages.length > 0 && (
          <pre className="thin overflow-x-auto rounded-md bg-code p-3 font-mono text-xs text-ink2">{messages.join("\n")}</pre>
        )}
        <p className="text-ink2">Your code is still in the editor. Fix the cause, then scan again.</p>
      </div>
    </section>
  );
}

function InfoBar({ report }: { report: ScanReport }) {
  const [open, setOpen] = useState(false);
  const { scan, compilation } = report;
  const model = report.steps.find((s) => s.step === "reasoning")?.detail.split(",")[0];
  return (
    <div className={BOX}>
      <div className="flex items-center gap-3 p-2 pl-3">
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
          className="grid min-w-0 flex-1 grid-cols-[auto_minmax(0,1fr)] items-center gap-x-3 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-surface2"
        >
          <Icon name="down" className={"h-4 w-4 shrink-0 text-ink2 transition-transform " + (open ? "" : "-rotate-90")} />
          <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
            <FilePath path={scan.main_file} />
            <span className="tabular-nums text-ink2">{formatCount(report.summary.total, "finding")}</span>
            <span className="flex items-center gap-1 tabular-nums text-ink2">
              <Icon name="clock" className="h-3.5 w-3.5" />
              {formatSeconds(scan.duration_seconds)}
            </span>
            <span className="hidden tabular-nums text-ink2 md:inline">{formatDateTime(scan.created_at)}</span>
          </span>
        </button>
        <ExportMenu scanId={scan.id} />
      </div>
      {open && (
        <div className="grid gap-4 border-t border-line p-4">
          <dl className="grid grid-cols-2 gap-3 text-sm md:grid-cols-4">
            {[
              ["Scan id", `#${scan.id}`],
              ["Configuration", scan.config],
              ["Compiler", compilation.compiler_version ? `solc ${compilation.compiler_version}` : "—"],
              ["Model", scan.config === "C0" ? "No AI" : (model ?? "—")],
            ].map(([k, v]) => (
              <div key={k} className="grid min-w-0">
                <dt className="text-xs text-ink2">{k}</dt>
                <dd className="truncate font-mono">{v}</dd>
              </div>
            ))}
          </dl>
          <div className="grid gap-2">
            <p className="text-xs text-ink2">Run time per step</p>
            <StepTimes steps={report.steps} />
          </div>
        </div>
      )}
    </div>
  );
}

interface Selection {
  filter: FindingFilter;
  onFilter: (filter: FindingFilter) => void;
  current: Finding | null;
  onSelect: (id: string) => void;
}

const FILTER = "flex h-8 items-center gap-2 rounded-md px-3 text-sm tabular-nums transition-colors ";

function Results({ report, filter, onFilter, current, onSelect }: { report: ScanReport } & Selection) {
  const list = visibleFindings(report, filter);
  const look = (on: boolean) => (on ? "bg-surface2 font-medium text-ink" : "text-ink2 hover:text-ink");
  return (
    <div className="grid gap-4">
      <InfoBar report={report} />
      {report.summary.total > 0 && (
        <div className={`${BOX} grid gap-x-8 gap-y-3 px-4 py-3 md:grid-cols-2`}>
          <SeverityBar summary={report.summary} />
          <CategoryList summary={report.summary} />
        </div>
      )}
      <div className={`${BOX} overflow-hidden`}>
        <div role="group" aria-label="Filter by severity" className="flex flex-wrap gap-1 border-b border-line p-2">
          {([null, ...SEVERITY_ORDER] as const).map((s) => {
            const n = s ? (report.summary.by_severity[s] ?? 0) : report.summary.total;
            return (
              <button
                key={s ?? "all"}
                type="button"
                aria-pressed={filter === s}
                disabled={s != null && n === 0}
                onClick={() => onFilter(s)}
                className={`${FILTER} disabled:cursor-not-allowed disabled:opacity-50 ${look(filter === s)}`}
              >
                {s && <span className={`h-2 w-2 rounded-full ${SEVERITY[s].dot}`} />}
                {s ? SEVERITY[s].label : "All"}
                <span className="text-ink2">{n}</span>
              </button>
            );
          })}
          {report.notes.length > 0 && (
            <button
              type="button"
              aria-pressed={filter === "notes"}
              title="Good practice and owner risk, not counted as findings"
              onClick={() => onFilter("notes")}
              className={`ml-auto ${FILTER} ${look(filter === "notes")}`}
            >
              Notes
              <span className="text-ink2">{report.notes.length}</span>
            </button>
          )}
        </div>
        {list.length === 0 ? (
          <div className="grid justify-items-center gap-2 p-10 text-center">
            <span className="grid h-10 w-10 place-items-center rounded-full bg-ok-bg text-ok">
              <Icon name="check" className="h-5 w-5" />
            </span>
            <p className="font-semibold">No findings</p>
            <p className="max-w-sm text-ink2">The scan found nothing to report. This does not prove the contract is safe.</p>
          </div>
        ) : (
          <div className="grid grid-cols-[minmax(0,1fr)] 2xl:grid-cols-[300px_minmax(0,1fr)]">
            <ul aria-label="Findings list" className="grid content-start gap-1 border-b border-line p-2 2xl:border-r 2xl:border-b-0">
              {list.map((f) => {
                const on = current?.id === f.id;
                return (
                  <li key={f.id}>
                    <button
                      type="button"
                      aria-current={on}
                      onClick={() => onSelect(f.id)}
                      className={
                        "flex w-full items-start gap-3 rounded-md border-l-[3px] px-3 py-2 text-left transition-colors " +
                        (on ? `bg-surface2 ${SEVERITY[f.severity].edge}` : "border-l-transparent hover:bg-surface2")
                      }
                    >
                      <span className="grid min-w-0 flex-1 gap-0.5">
                        <span className="leading-snug font-medium break-words">{f.title}</span>
                        <span className="font-mono text-xs break-words text-ink2">
                          {f.location.function ?? f.location.file}, line {f.location.line_start}
                        </span>
                      </span>
                      <SeverityPill severity={f.severity} />
                    </button>
                  </li>
                );
              })}
            </ul>
            {current && <FindingDetail key={current.id} finding={current} report={report} />}
          </div>
        )}
      </div>
    </div>
  );
}

export function ResultPane({
  report,
  error,
  loading,
  reconnecting,
  ...selection
}: {
  report: ScanReport | null;
  error: string | null;
  /** A scan is open in the address bar, so its report is on the way. */
  loading: boolean;
  reconnecting: boolean;
} & Selection) {
  if (!report && error)
    return (
      <p role="alert" className={`${BOX} max-w-2xl p-6 text-high`}>
        {error}
      </p>
    );
  if (!report && loading) return <p className="p-6 text-center text-ink2">Loading scan…</p>;
  if (!report)
    return (
      <div className="grid h-full min-h-[240px] place-items-center text-center text-ink2">
        <div className="grid max-w-sm gap-2">
          <Icon name="scan" className="mx-auto h-8 w-8" />
          <p className="text-base font-semibold text-ink">No results yet</p>
          <p className="text-sm">
            Paste a contract or drop files into the code input, then select Scan. Findings appear here and are marked on
            their lines in the code.
          </p>
        </div>
      </div>
    );
  if (report.scan.status === "running") return <ScanProgress report={report} reconnecting={reconnecting} />;
  if (report.scan.status === "failed") return <Failed report={report} />;
  return <Results report={report} {...selection} />;
}

import { useEffect, useMemo, useState } from "react";
import type { Finding, ScanReport, Severity } from "../api/client";
import { CATEGORY, FIX_CHECK, formatDateTime, formatSeconds, SEVERITY, SEVERITY_ORDER, STEP } from "../lib/labels";
import { CategoryBars, SeverityDonut, StepTimes } from "./Charts";
import { CodeExcerpt, DiffView } from "./CodeBlocks";
import { ExportMenu } from "./ExportMenu";
import { Icon } from "./Icon";

const BOX = "min-w-0 rounded-xl border border-line bg-surface";

function useElapsed(since: string, running: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => setNow(Date.now()), 200);
    return () => window.clearInterval(id);
  }, [running]);
  return Math.max(0, (now - new Date(since).getTime()) / 1000);
}

function Running({ report }: { report: ScanReport }) {
  const elapsed = useElapsed(report.scan.created_at, true);
  return (
    <div className={`${BOX} grid max-w-2xl gap-5 p-6`}>
      <div className="flex items-center gap-3">
        <span className="spin h-5 w-5 rounded-full border-2 border-accent border-t-transparent" aria-hidden="true" />
        <span className="font-semibold">Scanning{report.scan.main_file}</span>
        <span className="ml-auto flex items-center gap-1.5 tabular-nums text-ink2">
          <Icon name="clock" />
          {formatSeconds(elapsed)}
        </span>
      </div>
      <ol className="grid gap-2" aria-live="polite">
        {report.steps.map((s) => (
          <li key={s.step} className="flex items-center gap-3 text-sm">
            <span
              className={
                "h-2.5 w-2.5 rounded-full " +
                (s.status === "done"
                  ? "bg-ok"
                  : s.status === "running"
                    ? "bg-accent"
                    : s.status === "failed"
                      ? "bg-high"
                      : "border border-dashed border-ink2")
              }
            />
            <span className={s.status === "pending" || s.status === "skipped" ? "text-ink2" : ""}>{STEP[s.step]}</span>
            <span className="ml-auto text-xs text-ink2">
              {s.status === "done" ? formatSeconds(s.duration_seconds) : s.status === "skipped" ? "Skipped" : ""}
            </span>
          </li>
        ))}
      </ol>
    </div>
  );
}

function Failed({ report }: { report: ScanReport }) {
  const messages = report.compilation.messages;
  return (
    <div className={`${BOX} grid max-w-2xl gap-2 p-6`}>
      <p className="font-semibold text-high">Could not scan{report.scan.main_file}</p>
      <p className="text-ink2">{report.scan.failure_reason}</p>
      {messages.length > 0 && (
        <pre className="thin overflow-x-auto rounded-md bg-code p-3 font-mono text-xs text-ink2">{messages.join("\n")}</pre>
      )}
    </div>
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
          className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1 rounded-md px-2 py-1.5 text-left hover:bg-surface2"
        >
          <Icon name="down" className={"h-4 w-4 shrink-0 text-ink2 transition-transform " + (open ? "" : "-rotate-90")} />
          <span className="truncate font-mono font-semibold">{scan.main_file}</span>
          <span className="tabular-nums text-ink2">{report.summary.total} findings</span>
          <span className="flex items-center gap-1 tabular-nums text-ink2">
            <Icon name="clock" className="h-3.5 w-3.5" />
            {formatSeconds(scan.duration_seconds)}
          </span>
          <span className="hidden tabular-nums text-ink2 md:inline">{formatDateTime(scan.created_at)}</span>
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

function FindingDetail({ finding, report }: { finding: Finding; report: ScanReport }) {
  const hasDiff = Boolean(finding.fix.diff);
  const [view, setView] = useState<"diff" | "code">(hasDiff ? "diff" : "code");
  useEffect(() => setView(hasDiff ? "diff" : "code"), [finding.id, hasDiff]);
  const source = report.sources.find((s) => s.path === finding.location.file);
  const { location: loc } = finding;
  return (
    <article className="grid min-w-0 content-start gap-5 p-5">
      <header className="grid gap-1.5">
        <div className="flex items-center gap-2">
          <span className={`rounded px-2 py-0.5 text-xs font-semibold ${SEVERITY[finding.severity].pill}`}>
            {SEVERITY[finding.severity].label}
          </span>
          <span className="text-xs text-ink2">{CATEGORY[finding.category] ?? finding.category}</span>
        </div>
        <h2 className="text-lg font-semibold">{finding.title}</h2>
        <span className="font-mono text-sm text-ink2">
          {loc.file} · {loc.function ? `${loc.function}() · ` : ""}line {loc.line_start}
          {loc.line_end !== loc.line_start ? `-${loc.line_end}` : ""}
        </span>
      </header>

      <div className="overflow-hidden rounded-lg border border-line bg-code">
        <div className="flex items-center gap-1 border-b border-line px-2 py-1.5">
          {hasDiff && (
            <button
              type="button"
              aria-pressed={view === "diff"}
              onClick={() => setView("diff")}
              className={"rounded px-2.5 py-1 text-xs font-medium " + (view === "diff" ? "bg-surface2 text-ink" : "text-ink2 hover:text-ink")}
            >
              Before and after the fix
            </button>
          )}
          <button
            type="button"
            aria-pressed={view === "code"}
            onClick={() => setView("code")}
            className={"rounded px-2.5 py-1 text-xs font-medium " + (view === "code" ? "bg-surface2 text-ink" : "text-ink2 hover:text-ink")}
          >
            Current code
          </button>
        </div>
        {view === "diff" && hasDiff && (
          <div className="grid gap-2 border-b border-line px-3 py-2 text-xs">
            <p className={finding.fix.check === "not_fixed" ? "text-med" : "text-ink2"}>
              {FIX_CHECK[finding.fix.check]}
            </p>
            {finding.fix.warnings.map((w) => (
              <p key={w} className="flex items-start gap-1.5 text-med">
                <Icon name="warn" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                {w}
              </p>
            ))}
          </div>
        )}
        <div className="thin overflow-x-auto">
          {view === "diff" && finding.fix.diff ? (
            <DiffView diff={finding.fix.diff} />
          ) : source ? (
            <CodeExcerpt content={source.content} lineStart={loc.line_start} lineEnd={loc.line_end} />
          ) : (
            <p className="p-4 text-sm text-ink2">No source code to display.</p>
          )}
        </div>
      </div>
      {finding.fix.check === "failed" && <p className="text-xs text-ink2">{FIX_CHECK.failed}</p>}

      <section className="grid max-w-[72ch] gap-1">
        <h3 className="font-semibold">Description</h3>
        <p className="whitespace-pre-line text-ink2">{finding.explanation}</p>
      </section>
      {finding.exploit_path.length > 0 && (
        <section className="grid max-w-[72ch] gap-1">
          <h3 className="font-semibold">Exploit path</h3>
          <ol className="grid list-decimal gap-0.5 pl-5 text-ink2">
            {finding.exploit_path.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        </section>
      )}
      <section className="grid max-w-[72ch] gap-1">
        <h3 className="font-semibold">Fix</h3>
        <p className="whitespace-pre-line text-ink2">{finding.recommendation}</p>
      </section>
    </article>
  );
}

function Results({ report }: { report: ScanReport }) {
  const [filter, setFilter] = useState<Severity | "notes" | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const list = useMemo(
    () =>
      filter === "notes" ? report.notes : report.findings.filter((f) => !filter || f.severity === filter),
    [report.findings, report.notes, filter],
  );
  const current = list.find((f) => f.id === selected) ?? list[0];
  return (
    <div className="grid gap-4">
      <InfoBar report={report} />
      <div className="grid gap-4 md:grid-cols-2">
        <div className={`${BOX} grid gap-3 p-4`}>
          <h2 className="text-sm font-semibold">By severity</h2>
          <SeverityDonut summary={report.summary} />
        </div>
        <div className={`${BOX} grid content-start gap-3 p-4`}>
          <h2 className="text-sm font-semibold">By category</h2>
          <CategoryBars summary={report.summary} />
        </div>
      </div>
      <div className={`${BOX} overflow-hidden`}>
        <div role="group" aria-label="Filter by severity" className="flex flex-wrap gap-1 border-b border-line p-2">
          {([null, ...SEVERITY_ORDER] as const).map((s) => (
            <button
              key={s ?? "all"}
              type="button"
              aria-pressed={filter === s}
              onClick={() => setFilter(s)}
              className={
                "flex h-8 items-center gap-2 rounded-md px-3 text-sm tabular-nums " +
                (filter === s ? "bg-surface2 font-medium text-ink" : "text-ink2 hover:text-ink")
              }
            >
              {s && <span className={`h-2 w-2 rounded-full ${SEVERITY[s].dot}`} />}
              {s ? SEVERITY[s].label : "All"}
              <span className="text-ink2">{s ? (report.summary.by_severity[s] ?? 0) : report.summary.total}</span>
            </button>
          ))}
          {report.notes.length > 0 && (
            <button
              type="button"
              aria-pressed={filter === "notes"}
              title="Good practice and owner risk, not counted as findings"
              onClick={() => setFilter("notes")}
              className={
                "ml-auto flex h-8 items-center gap-2 rounded-md px-3 text-sm tabular-nums " +
                (filter === "notes" ? "bg-surface2 font-medium text-ink" : "text-ink2 hover:text-ink")
              }
            >
              Notes
              <span className="text-ink2">{report.notes.length}</span>
            </button>
          )}
        </div>
        {report.findings.length === 0 && filter !== "notes" ? (
          <p className="p-8 text-center text-ink2">No findings.</p>
        ) : (
          <div className="grid 2xl:grid-cols-[300px_minmax(0,1fr)]">
            <ul aria-label="Findings list" className="grid content-start gap-1 border-b border-line p-2 2xl:border-r 2xl:border-b-0">
              {list.map((f) => {
                const on = current?.id === f.id;
                return (
                  <li key={f.id}>
                    <button
                      type="button"
                      aria-current={on}
                      onClick={() => setSelected(f.id)}
                      className={
                        "grid w-full gap-0.5 rounded-md border-l-[3px] px-3 py-2 text-left " +
                        (on ? `bg-surface2 ${SEVERITY[f.severity].edge}` : "border-l-transparent hover:bg-surface2")
                      }
                    >
                      <span className="font-medium leading-snug">{f.title}</span>
                      <span className="font-mono text-xs text-ink2">
                        {f.location.function ?? f.location.file} · line {f.location.line_start}
                      </span>
                    </button>
                  </li>
                );
              })}
              {list.length === 0 && <li className="p-4 text-center text-ink2">No findings at this severity.</li>}
            </ul>
            {current && <FindingDetail finding={current} report={report} />}
          </div>
        )}
      </div>
    </div>
  );
}

export function ResultPane({ report, error }: { report: ScanReport | null; error: string | null }) {
  if (error) return <p className={`${BOX} max-w-2xl p-6 text-high`}>{error}</p>;
  if (!report)
    return (
      <div className="grid h-full min-h-[320px] place-items-center text-center text-ink2">
        <div className="grid max-w-sm gap-2">
          <Icon name="scan" className="mx-auto h-8 w-8" />
          <p className="font-medium text-ink">No results yet</p>
          <p className="text-sm">Paste code or drop files or a folder on the left, then click Scan. Results appear here.</p>
        </div>
      </div>
    );
  if (report.scan.status === "running") return <Running report={report} />;
  if (report.scan.status === "failed") return <Failed report={report} />;
  return <Results key={report.scan.id} report={report} />;
}

import { useState } from "react";
import type { Finding, ScanReport } from "../api/client";
import { CATEGORY, FIX_CHECK } from "../lib/labels";
import { CodeExcerpt, DiffView } from "./CodeBlocks";
import { Icon } from "./Icon";
import { SeverityPill } from "./SeverityPill";

/** Everything about one finding: where it is, the proposed fix, why it matters. Give it `key={finding.id}`. */
export function FindingDetail({ finding, report }: { finding: Finding; report: ScanReport }) {
  const hasDiff = Boolean(finding.fix.diff);
  const [view, setView] = useState<"diff" | "code">(hasDiff ? "diff" : "code");
  const source = report.sources.find((s) => s.path === finding.location.file);
  const { location: loc } = finding;
  return (
    <article id="finding" aria-labelledby="finding-title" className="grid min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-5 p-4 sm:p-5">
      <header className="grid gap-1.5">
        <div className="flex items-center gap-2">
          <SeverityPill severity={finding.severity} />
          <span className="text-xs text-ink2">{CATEGORY[finding.category] ?? finding.category}</span>
        </div>
        <h2 id="finding-title" className="text-xl leading-snug font-semibold text-balance">{finding.title}</h2>
        <span className="font-mono text-sm wrap-anywhere text-ink2">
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
              className={"rounded px-2.5 py-1.5 text-xs font-medium transition-colors " + (view === "diff" ? "bg-surface2 text-ink" : "text-ink2 hover:text-ink")}
            >
              Before and after the fix
            </button>
          )}
          <button
            type="button"
            aria-pressed={view === "code"}
            onClick={() => setView("code")}
            className={"rounded px-2.5 py-1.5 text-xs font-medium transition-colors " + (view === "code" ? "bg-surface2 text-ink" : "text-ink2 hover:text-ink")}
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
        <p className="break-words whitespace-pre-line text-ink2">{finding.explanation}</p>
      </section>
      {finding.exploit_path.length > 0 && (
        <section className="grid max-w-[72ch] gap-1">
          <h3 className="font-semibold">Exploit path</h3>
          <ol className="mt-1 grid gap-2 text-ink2">
            {finding.exploit_path.map((step, i) => (
              <li key={i} className="grid grid-cols-[24px_1fr] gap-x-2.5">
                <span
                  aria-hidden="true"
                  className="grid h-6 w-6 place-items-center rounded-full bg-surface2 text-xs font-semibold text-ink tabular-nums"
                >
                  {i + 1}
                </span>
                <span className="min-w-0 pt-0.5 break-words">{step}</span>
              </li>
            ))}
          </ol>
        </section>
      )}
      <section className="grid max-w-[72ch] gap-1">
        <h3 className="font-semibold">Fix</h3>
        <p className="break-words whitespace-pre-line text-ink2">{finding.recommendation}</p>
      </section>
    </article>
  );
}


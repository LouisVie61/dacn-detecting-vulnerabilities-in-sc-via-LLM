import { type CSSProperties, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { createScan, type UploadFile } from "../api/client";
import { useScanReport } from "../api/useScanReport";
import { type Draft, InputPane } from "../components/InputPane";
import { ResultPane } from "../components/ResultPane";
import { SplitHandle } from "../components/SplitHandle";
import { useDocumentTitle } from "../lib/documentTitle";
import { nameForPastedCode } from "../lib/files";
import { currentFinding, type FindingFilter, lineMarks } from "../lib/findings";
import { formatCount } from "../lib/labels";
import { loadSplit, saveSplit, SPLIT_COLUMNS } from "../lib/split";

/** Below this width the two columns stack, so results open under the input. */
const STACKED = "(max-width: 1099px)";

/** Scan screen: input on the left, results on the right, no screen change while scanning (mockup v4). */
export function ScanPage({ draft, setDraft }: { draft: Draft; setDraft: (d: Draft) => void }) {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const { report, error, reconnecting } = useScanReport(scanId);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const submittedHere = useRef(new Set<string>());
  const results = useRef<HTMLElement>(null);
  const [split, setSplit] = useState(loadSplit);
  const [filter, setFilter] = useState<FindingFilter>(null);
  const [selected, setSelected] = useState<string | null>(null);
  useDocumentTitle(report?.scan.main_file ?? null);

  useEffect(() => {
    setFilter(null);
    setSelected(null);
  }, [scanId]);

  useEffect(() => {
    if (report && window.matchMedia(STACKED).matches) results.current?.scrollIntoView();
  }, [report?.scan.id, report?.scan.status]);

  // Opening a scan from History: put its code in the editor so the user can view and rescan.
  useEffect(() => {
    if (!report || submittedHere.current.has(report.scan.id)) return;
    const main = report.sources.find((s) => s.path === report.scan.main_file);
    if (main) setDraft({ mode: "paste", code: main.content, files: [], main: null });
    submittedHere.current.add(report.scan.id);
  }, [report?.scan.id]);

  const scan = async () => {
    setSubmitting(true);
    setSubmitError(null);
    try {
      let files: UploadFile[];
      let main: string;
      if (draft.mode === "paste") {
        main = nameForPastedCode(draft.code);
        files = [{ path: main, blob: new Blob([draft.code], { type: "text/plain" }) }];
      } else {
        files = draft.files.map((f) => ({ path: f.path, blob: f.file }));
        main = draft.main ?? "";
      }
      const created = await createScan({ files, main });
      submittedHere.current.add(created.id);
      navigate(`/scan/${created.id}`);
    } catch (e) {
      setSubmitError(e instanceof Error ? e.message : "Could not send the scan request");
    } finally {
      setSubmitting(false);
    }
  };

  const running = report?.scan.status === "running";
  const done = report?.scan.status === "done" ? report : null;
  const current = done && currentFinding(done, filter, selected);
  // Marks are only right while the editor still shows the scanned file.
  const mainFile = done?.scan.main_file;
  const scanned = done?.sources.find((s) => s.path === mainFile)?.content;
  const inSync = scanned != null && draft.mode === "paste" && draft.code === scanned;
  const marks = useMemo(
    () => (done && mainFile && inSync ? lineMarks(done.findings, mainFile) : []),
    [done, mainFile, inSync],
  );
  return (
    <div
      className="grid min-w-0 flex-1 min-[1100px]:grid-cols-(--columns)"
      style={{ "--split": `${split}%`, "--columns": SPLIT_COLUMNS } as CSSProperties}
    >
      <InputPane
        draft={draft}
        onChange={setDraft}
        onScan={() => void scan()}
        busy={submitting || running}
        error={submitError}
        marks={marks}
        active={inSync && current?.location.file === mainFile ? current : null}
        onPick={(finding) => {
          setFilter(null);
          setSelected(finding.id);
          if (window.matchMedia(STACKED).matches) document.getElementById("finding")?.scrollIntoView();
        }}
      />
      <SplitHandle
        percent={split}
        onChange={(percent) => {
          setSplit(percent);
          saveSplit(percent);
        }}
      />
      <main ref={results} aria-label="Results" className="thin min-w-0 overflow-y-auto p-4 min-[1100px]:h-screen lg:p-6">
        <h1 className="sr-only">Scan a contract</h1>
        <p role="status" className="sr-only">
          {done ? `Scan finished, ${formatCount(done.summary.total, "finding")}` : ""}
        </p>
        <ResultPane
          report={report}
          error={error}
          loading={Boolean(scanId)}
          reconnecting={reconnecting}
          filter={filter}
          onFilter={setFilter}
          current={current}
          onSelect={setSelected}
        />
      </main>
    </div>
  );
}

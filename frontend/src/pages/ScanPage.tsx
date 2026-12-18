import { useEffect, useRef, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { createScan, type UploadFile } from "../api/client";
import { useScanReport } from "../api/useScanReport";
import { type Draft, InputPane } from "../components/InputPane";
import { ResultPane } from "../components/ResultPane";
import { nameForPastedCode } from "../lib/files";

/** Scan screen: input on the left, results on the right, no screen change while scanning (mockup v4). */
export function ScanPage({ draft, setDraft }: { draft: Draft; setDraft: (d: Draft) => void }) {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const { report, error } = useScanReport(scanId);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const submittedHere = useRef(new Set<string>());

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
      const created = await createScan({ files, main, config: "C1" });
      submittedHere.current.add(created.id);
      navigate(`/scan/${created.id}`);
    } catch (e) {
      setSubmitError(e instanceof Error ? e.message : "Could not send the scan request");
    } finally {
      setSubmitting(false);
    }
  };

  const running = report?.scan.status === "running";
  return (
    <div className="grid min-w-0 flex-1 min-[1100px]:grid-cols-[minmax(380px,40%)_minmax(0,1fr)]">
      <InputPane
        draft={draft}
        onChange={setDraft}
        onScan={() => void scan()}
        busy={submitting || running}
        error={submitError}
      />
      <main aria-label="Results" className="thin min-w-0 overflow-y-auto p-4 min-[1100px]:h-screen lg:p-6">
        <ResultPane report={report} error={error} />
      </main>
    </div>
  );
}

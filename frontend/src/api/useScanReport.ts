import { useEffect, useState } from "react";
import { ApiError, getScan, type ScanReport } from "./client";

const POLL_MS = 1000;

/** Read the report of a scan; poll every second while the scan is still running. */
export function useScanReport(scanId: string | undefined) {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setReport(null);
    setError(null);
    if (!scanId) return;
    const controller = new AbortController();
    let timer: number | undefined;
    const load = async () => {
      try {
        const next = await getScan(scanId, controller.signal);
        setReport(next);
        if (next.scan.status === "running") timer = window.setTimeout(load, POLL_MS);
      } catch (e) {
        if (controller.signal.aborted) return;
        setError(e instanceof ApiError && e.status === 404 ? "Scan not found" : "Cannot connect to the server");
      }
    };
    void load();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [scanId]);

  return { report, error };
}

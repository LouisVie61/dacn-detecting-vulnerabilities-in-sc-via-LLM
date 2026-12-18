import { useEffect, useState } from "react";
import { ApiError, getScan, type ScanReport } from "./client";

const POLL_MS = 1000;

const MAX_RETRY_MS = 10_000;

/** Wait before retry number `attempt` (from 0): 1 s, 2 s, 4 s, 8 s, then every 10 s. */
export function retryDelay(attempt: number): number {
  return Math.min(POLL_MS * 2 ** attempt, MAX_RETRY_MS);
}

/** A lost connection or a server error can pass; a 4xx answer will not change. */
function canRetry(e: unknown): boolean {
  return !(e instanceof ApiError) || e.status >= 500;
}

/**
 * Read the report of a scan; poll every second while the scan is still running.
 * When the connection drops, keep the last report and retry: the scan goes on at the server.
 */
export function useScanReport(scanId: string | undefined) {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState(false);

  useEffect(() => {
    setReport(null);
    setError(null);
    setReconnecting(false);
    if (!scanId) return;
    const controller = new AbortController();
    let timer: number | undefined;
    let failures = 0;
    const load = async () => {
      try {
        const next = await getScan(scanId, controller.signal);
        failures = 0;
        setReport(next);
        setError(null);
        setReconnecting(false);
        if (next.scan.status === "running") timer = window.setTimeout(load, POLL_MS);
      } catch (e) {
        if (controller.signal.aborted) return;
        if (canRetry(e)) {
          setReconnecting(true);
          setError("Cannot connect to the server. Retrying…");
          timer = window.setTimeout(load, retryDelay(failures++));
          return;
        }
        setReconnecting(false);
        setError(e instanceof ApiError && e.status === 404 ? "Scan not found" : (e as ApiError).message);
      }
    };
    void load();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [scanId]);

  return { report, error, reconnecting };
}

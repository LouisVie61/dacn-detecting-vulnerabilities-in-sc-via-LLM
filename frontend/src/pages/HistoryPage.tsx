import { useEffect, useState } from "react";
import { Link, useLocation, useNavigationType, useSearchParams } from "react-router-dom";
import { listScans, type ScanList } from "../api/client";
import { FilePath } from "../components/FilePath";
import { Icon } from "../components/Icon";
import { SeverityPill } from "../components/SeverityPill";
import { useDocumentTitle } from "../lib/documentTitle";
import { formatCount, formatDateTime, formatSeconds, SEVERITY_ORDER } from "../lib/labels";

function Outcome({ item }: { item: ScanList["items"][number] }) {
  if (item.status === "failed") return <span className="text-high">Could not scan</span>;
  if (item.status === "running") return <span className="text-accent">Scanning…</span>;
  const found = SEVERITY_ORDER.filter((s) => (item.by_severity[s] ?? 0) > 0);
  if (found.length === 0) return <span className="text-ink2">No findings</span>;
  return (
    <span className="flex flex-wrap gap-1.5">
      {found.map((s) => (
        <SeverityPill key={s} severity={s} count={item.by_severity[s] ?? 0} />
      ))}
    </span>
  );
}

/** Page and search live in the address, so Back from a scan returns to the same list. */
export function HistoryPage() {
  const [params, setParams] = useSearchParams();
  const query = params.get("q") ?? "";
  const page = Math.max(1, Math.floor(Number(params.get("page"))) || 1);
  const [text, setText] = useState(query);
  const location = useLocation();
  const arrivedBy = useNavigationType();
  useDocumentTitle("Scan history");

  // Back and Forward change the address without typing: show that search in the box.
  useEffect(() => {
    if (arrivedBy === "POP") setText(query);
  }, [location.key]);

  const go = (next: { page: number; q: string }, replace: boolean) => {
    const search = new URLSearchParams();
    if (next.q) search.set("q", next.q);
    if (next.page > 1) search.set("page", String(next.page));
    setParams(search, { replace });
  };
  const [data, setData] = useState<ScanList | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      listScans(page, query, controller.signal)
        .then((d) => {
          setData(d);
          setError(null);
        })
        .catch(() => !controller.signal.aborted && setError("Could not load the scan history. Check that the server is running, then reload the page."));
    }, 200);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [page, query]);

  const pages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <main className="grid w-full min-w-0 content-start gap-4 p-4 lg:p-8">
      <header className="flex flex-wrap items-baseline gap-x-3">
        <h1 className="text-xl font-semibold">Scan history</h1>
        <p role="status" className="text-ink2 tabular-nums">
          {data ? formatCount(data.total, "scan") : ""}
        </p>
      </header>
      <div className="overflow-hidden rounded-xl border border-line bg-surface">
        <div className="border-b border-line p-3">
          <label className="relative block max-w-sm">
            <span className="sr-only">Search by file name</span>
            <Icon name="search" className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-ink2" />
            <input
              type="search"
              name="q"
              autoComplete="off"
              spellCheck={false}
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                go({ page: 1, q: e.target.value }, true);
              }}
              placeholder="Search by file name"
              className="h-9 w-full rounded-md border border-line bg-surface pr-3 pl-9 text-sm"
            />
          </label>
        </div>
        {error && <p role="alert" className="p-4 text-high">{error}</p>}
        <div className="thin overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-line text-left text-xs text-ink2">
                <th className="px-4 py-2.5 font-medium">File</th>
                <th className="hidden px-4 py-2.5 font-medium lg:table-cell">Configuration</th>
                <th className="hidden px-4 py-2.5 font-medium md:table-cell">Time</th>
                <th className="hidden px-4 py-2.5 text-right font-medium md:table-cell">Run time</th>
                <th className="px-4 py-2.5 font-medium">Result</th>
              </tr>
            </thead>
            <tbody>
              {data?.items.map((item) => (
                <tr
                  key={item.id}
                  className="relative border-b border-line transition-colors last:border-b-0 focus-within:bg-surface2 hover:bg-surface2"
                >
                  <td className="px-4 py-3">
                    {/* The link covers the whole row, so Ctrl+click and middle click work anywhere on it. */}
                    <Link to={`/scan/${item.id}`} className="after:absolute after:inset-0">
                      <FilePath path={item.main_file} />
                    </Link>
                    <span className="mt-0.5 block text-xs text-ink2 tabular-nums md:hidden">
                      {formatDateTime(item.created_at)}
                    </span>
                  </td>
                  <td className="hidden px-4 py-3 whitespace-nowrap text-ink2 lg:table-cell">{item.config}</td>
                  <td className="hidden px-4 py-3 whitespace-nowrap text-ink2 tabular-nums md:table-cell">
                    {formatDateTime(item.created_at)}
                  </td>
                  <td className="hidden px-4 py-3 text-right whitespace-nowrap text-ink2 tabular-nums md:table-cell">
                    {item.status === "running" ? "…" : formatSeconds(item.duration_seconds)}
                  </td>
                  <td className="px-4 py-3">
                    <Outcome item={item} />
                  </td>
                </tr>
              ))}
              {!data && !error && (
                <tr>
                  <td colSpan={5} className="px-4 py-12 text-center text-ink2">
                    Loading…
                  </td>
                </tr>
              )}
              {data && data.items.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-12 text-center text-ink2">
                    {query ? (
                      `No file name contains “${query}”.`
                    ) : (
                      <>
                        No scans yet.{" "}
                        <Link to="/" className="font-medium text-accent underline">
                          Scan a contract
                        </Link>
                      </>
                    )}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {pages > 1 && (
          <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-3 text-sm">
            <span className="tabular-nums text-ink2">
              Page {page} of {pages}
            </span>
            <div className="flex gap-1">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => go({ page: page - 1, q: query }, false)}
                aria-label="Previous page"
                className="grid h-9 w-9 place-items-center rounded-md border border-line transition-colors hover:bg-surface2 disabled:pointer-events-none disabled:opacity-40"
              >
                <Icon name="left" />
              </button>
              <button
                type="button"
                disabled={page >= pages}
                onClick={() => go({ page: page + 1, q: query }, false)}
                aria-label="Next page"
                className="grid h-9 w-9 place-items-center rounded-md border border-line transition-colors hover:bg-surface2 disabled:pointer-events-none disabled:opacity-40"
              >
                <Icon name="right" />
              </button>
            </div>
          </div>
        )}
      </div>
    </main>
  );
}

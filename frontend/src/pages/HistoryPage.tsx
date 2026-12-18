import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { listScans, type ScanList } from "../api/client";
import { Icon } from "../components/Icon";
import { formatDateTime, formatSeconds, SEVERITY, SEVERITY_ORDER } from "../lib/labels";

export function HistoryPage() {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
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
        .catch(() => !controller.signal.aborted && setError("Could not load history"));
    }, 200);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [page, query]);

  const pages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;
  const open = (id: string) => navigate(`/scan/${id}`);

  return (
    <div className="grid w-full min-w-0 content-start gap-4 p-4 lg:p-8">
      <h1 className="text-xl font-semibold">Scan history</h1>
      <div className="overflow-hidden rounded-xl border border-line bg-surface">
        <div className="border-b border-line p-3">
          <label className="relative block max-w-sm">
            <span className="sr-only">Search by file name</span>
            <Icon name="search" className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-ink2" />
            <input
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search by file name"
              className="h-9 w-full rounded-md border border-line bg-surface pr-3 pl-9 text-sm"
            />
          </label>
        </div>
        {error && <p className="p-4 text-high">{error}</p>}
        <div className="thin overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-line text-left text-xs text-ink2">
                <th className="px-4 py-2.5 font-medium">File</th>
                <th className="px-4 py-2.5 font-medium">Time</th>
                <th className="px-4 py-2.5 font-medium">Run time</th>
                <th className="px-4 py-2.5 font-medium">Result</th>
              </tr>
            </thead>
            <tbody>
              {data?.items.map((item) => (
                <tr
                  key={item.id}
                  onClick={() => open(item.id)}
                  className="cursor-pointer border-b border-line last:border-b-0 hover:bg-surface2"
                >
                  <td className="px-4 py-3">
                    <a
                      href={`/scan/${item.id}`}
                      onClick={(e) => {
                        e.preventDefault();
                        open(item.id);
                      }}
                      className="font-mono font-medium hover:text-accent"
                    >
                      {item.main_file}
                    </a>
                    <span className="ml-2 text-xs text-ink2">{item.config}</span>
                  </td>
                  <td className="px-4 py-3 whitespace-nowrap tabular-nums text-ink2">{formatDateTime(item.created_at)}</td>
                  <td className="px-4 py-3 whitespace-nowrap tabular-nums text-ink2">
                    {item.status === "running" ? "…" : formatSeconds(item.duration_seconds)}
                  </td>
                  <td className="px-4 py-3">
                    {item.status === "failed" ? (
                      <span className="text-high">Could not scan</span>
                    ) : item.status === "running" ? (
                      <span className="text-accent">Scanning…</span>
                    ) : (
                      <span className="flex items-center gap-3 whitespace-nowrap tabular-nums">
                        {SEVERITY_ORDER.map((s) => (
                          <span key={s} className="flex items-center gap-1.5" title={SEVERITY[s].label}>
                            <span className={`h-2 w-2 rounded-full ${SEVERITY[s].dot}`} />
                            {item.by_severity[s] ?? 0}
                          </span>
                        ))}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
              {!data && !error && (
                <tr>
                  <td colSpan={4} className="px-4 py-12 text-center text-ink2">
                    Loading…
                  </td>
                </tr>
              )}
              {data && data.items.length === 0 && (
                <tr>
                  <td colSpan={4} className="px-4 py-12 text-center text-ink2">
                    {query ? "No files found." : "No scans yet."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {pages > 1 && (
          <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-3 text-sm">
            <span className="tabular-nums text-ink2">
              Trang {page} / {pages}
            </span>
            <div className="flex gap-1">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage(page - 1)}
                aria-label="Previous page"
                className="grid h-8 w-8 place-items-center rounded-md border border-line disabled:opacity-40"
              >
                <Icon name="left" />
              </button>
              <button
                type="button"
                disabled={page >= pages}
                onClick={() => setPage(page + 1)}
                aria-label="Next page"
                className="grid h-8 w-8 place-items-center rounded-md border border-line disabled:opacity-40"
              >
                <Icon name="right" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

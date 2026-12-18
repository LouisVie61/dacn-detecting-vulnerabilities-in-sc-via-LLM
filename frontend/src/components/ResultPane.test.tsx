import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ScanReport } from "../api/client";
import { CategoryList, SeverityBar } from "./Charts";
import { ResultPane } from "./ResultPane";

const report = (status: "running" | "failed") =>
  ({
    scan: { id: "1", status, main_file: "Vault.sol", created_at: "2026-12-18T00:00:00Z", failure_reason: "Missing import" },
    compilation: { messages: [] },
    steps: [{ step: "compile", status: "running", detail: "", duration_seconds: null }],
  }) as unknown as ScanReport;

const text = (props: Partial<Parameters<typeof ResultPane>[0]>) =>
  renderToStaticMarkup(
    <ResultPane
      report={null}
      error={null}
      loading={false}
      reconnecting={false}
      filter={null}
      onFilter={() => {}}
      current={null}
      onSelect={() => {}}
      {...props}
    />,
  ).replace(/<[^>]+>/g, "");

describe("summary strip", () => {
  it("names only what was found, most frequent category first", () => {
    const summary = {
      total: 3,
      by_severity: { high: 2, medium: 1, low: 0, info: 0 },
      by_category: { tx_origin: 1, access_control: 2 },
    } as unknown as ScanReport["summary"];
    const plain = (node: React.ReactNode) => renderToStaticMarkup(node).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    expect(plain(<SeverityBar summary={summary} />)).toBe("2 High 67% 1 Medium 33%");
    expect(plain(<CategoryList summary={summary} />)).toBe("2 Access control 1 tx.origin authentication");
  });
});

describe("ResultPane states", () => {
  it("separates the message from the file name", () => {
    expect(text({ report: report("running") })).toContain("Scanning Vault.sol");
    expect(text({ report: report("failed") })).toContain("Could not scan Vault.sol");
  });

  it("keeps the progress on screen while reconnecting", () => {
    const shown = text({ report: report("running"), error: "Cannot connect", reconnecting: true });
    expect(shown).toContain("Scanning Vault.sol");
    expect(shown).toContain("Connection lost");
  });

  it("tells loading, error and empty apart", () => {
    expect(text({ loading: true })).toBe("Loading scan…");
    expect(text({ loading: true, error: "Scan not found" })).toBe("Scan not found");
    expect(text({})).toContain("No results yet");
  });
});

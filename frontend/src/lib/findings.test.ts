import { describe, expect, it } from "vitest";
import type { Finding, ScanReport } from "../api/client";
import { retryDelay } from "../api/useScanReport";
import { currentFinding, lineMarks, visibleFindings } from "./findings";
import { nextIndex } from "./keyboard";
import { formatCount, formatSize } from "./labels";
import { DEFAULT_SPLIT, parseSplit, splitPercent } from "./split";

const finding = (id: string, severity: Finding["severity"], line: number, file = "A.sol") =>
  ({ id, severity, title: id, location: { file, line_start: line, line_end: line } }) as Finding;

const report = {
  findings: [finding("a", "medium", 9), finding("b", "high", 3)],
  notes: [finding("n", "info", 1)],
} as ScanReport;

describe("findings", () => {
  it("filters by severity and keeps notes apart", () => {
    expect(visibleFindings(report, null).map((f) => f.id)).toEqual(["a", "b"]);
    expect(visibleFindings(report, "high").map((f) => f.id)).toEqual(["b"]);
    expect(visibleFindings(report, "notes").map((f) => f.id)).toEqual(["n"]);
  });

  it("falls back to the first finding when the filter hides the selected one", () => {
    expect(currentFinding(report, null, "b")?.id).toBe("b");
    expect(currentFinding(report, "medium", "b")?.id).toBe("a");
    expect(currentFinding(report, "low", "b")).toBeNull();
  });

  it("marks each line once with its highest severity, for the shown file only", () => {
    const marks = lineMarks([...report.findings, finding("c", "low", 3), finding("d", "high", 5, "B.sol")], "A.sol");
    expect(marks.map((m) => [m.line, m.severity, m.findings.length])).toEqual([
      [3, "high", 2],
      [9, "medium", 1],
    ]);
  });
});

describe("keyboard", () => {
  it("wraps around and ignores other keys", () => {
    expect(nextIndex("ArrowRight", 1, 2)).toBe(0);
    expect(nextIndex("ArrowUp", 0, 4)).toBe(3);
    expect(nextIndex("End", 0, 4)).toBe(3);
    expect(nextIndex("a", 0, 4)).toBeNull();
    expect(nextIndex("Home", 0, 0)).toBeNull();
  });
});

describe("column split", () => {
  it("keeps both columns usable", () => {
    expect(splitPercent(600, 1200)).toBe(50);
    expect(splitPercent(10, 1000)).toBe(38);
    expect(splitPercent(990, 1000)).toBe(52);
  });

  it("ignores a missing or broken saved width", () => {
    expect([null, "", "abc", "-5", "250"].map(parseSplit)).toEqual(Array(5).fill(DEFAULT_SPLIT));
    expect(parseSplit("55.5")).toBe(55.5);
  });
});

describe("labels and polling", () => {
  it("writes sizes and counts the same way everywhere", () => {
    expect(formatSize(1536)).toBe("1.5 KB");
    expect(formatCount(1, "finding")).toBe("1 finding");
    expect(formatCount(5158, "scan")).toBe("5,158 scans");
  });

  it("waits longer after each failure, up to 10 seconds", () => {
    expect([0, 1, 2, 3, 4, 9].map(retryDelay)).toEqual([1000, 2000, 4000, 8000, 10000, 10000]);
  });
});

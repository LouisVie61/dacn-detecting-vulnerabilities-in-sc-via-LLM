import type { Finding, ScanReport, Severity } from "../api/client";
import { SEVERITY_ORDER } from "./labels";

export type FindingFilter = Severity | "notes" | null;

export function visibleFindings(report: ScanReport, filter: FindingFilter): Finding[] {
  if (filter === "notes") return report.notes;
  return report.findings.filter((f) => !filter || f.severity === filter);
}

/** The finding shown in detail: the selected one if the filter keeps it, else the first in the list. */
export function currentFinding(report: ScanReport, filter: FindingFilter, selected: string | null): Finding | null {
  const list = visibleFindings(report, filter);
  return list.find((f) => f.id === selected) ?? list[0] ?? null;
}

export interface LineMark {
  line: number;
  /** Highest severity among the findings starting on this line. */
  severity: Severity;
  findings: Finding[];
}

/** One mark per line of `file` where at least one finding starts. */
export function lineMarks(findings: Finding[], file: string): LineMark[] {
  const byLine = new Map<number, Finding[]>();
  for (const f of findings) {
    if (f.location.file !== file) continue;
    byLine.set(f.location.line_start, [...(byLine.get(f.location.line_start) ?? []), f]);
  }
  return [...byLine.entries()]
    .sort(([a], [b]) => a - b)
    .map(([line, group]) => ({
      line,
      severity: SEVERITY_ORDER.find((s) => group.some((f) => f.severity === s)) ?? "info",
      findings: group,
    }));
}

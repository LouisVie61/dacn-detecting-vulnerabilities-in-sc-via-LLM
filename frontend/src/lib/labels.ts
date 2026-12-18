import type { Severity, Step } from "../api/client";

export const SEVERITY_ORDER: Severity[] = ["high", "medium", "low", "info"];

export const SEVERITY: Record<Severity, { label: string; dot: string; pill: string; edge: string }> = {
  high: { label: "High", dot: "bg-high", pill: "text-high bg-high-bg", edge: "border-l-high" },
  medium: { label: "Medium", dot: "bg-med-fill", pill: "text-med bg-med-bg", edge: "border-l-med" },
  low: { label: "Low", dot: "bg-low", pill: "text-low bg-low-bg", edge: "border-l-low" },
  info: { label: "Info", dot: "bg-info", pill: "text-info bg-info-bg", edge: "border-l-info" },
};

/** Same key set as the backend (VulnerabilityClass); unknown keys are shown verbatim. */
export const CATEGORY: Record<string, string> = {
  reentrancy: "Reentrancy",
  access_control: "Access control",
  tx_origin: "tx.origin authentication",
  arithmetic: "Arithmetic",
  unchecked_call: "Unchecked external call",
  denial_of_service: "Denial of service, locked funds",
  randomness_time: "Randomness and time",
  front_running: "Transaction ordering",
  input_validation: "Input validation",
  best_practice: "Best practice",
  other: "Other",
};

export const STEP: Record<Step["step"], string> = {
  compile: "Compile",
  static_analysis: "Static analysis",
  reasoning: "AI reasoning",
  verification: "Verification",
  report: "Report",
};

export const FIX_CHECK = {
  compiled: "Proposed fix, compiles. Behavior not checked, needs human review.",
  not_fixed: "Proposed fix does not resolve it: static analysis still reports the issue.",
  failed: "Proposed fix does not compile, so it is not shown.",
  none: "",
} as const;

export function formatSeconds(value: number | null | undefined): string {
  if (value == null) return "";
  return `${value.toFixed(1)} s`;
}

export function formatSize(bytes: number): string {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}

/** `1 finding`, `5,158 scans`. */
export function formatCount(n: number, noun: string): string {
  return `${n.toLocaleString("en-GB")} ${noun}${n === 1 ? "" : "s"}`;
}

export function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString("en-GB", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

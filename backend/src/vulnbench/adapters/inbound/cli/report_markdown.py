"""Markdown of the files a scored run leaves under var/benchmarks/<run>/."""

import math

from vulnbench.application.dto.scoring import CurveReport, MetricsReport, ScoreReport


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "-"


def summary_markdown(report: ScoreReport) -> str:
    lines = [
        f"# Benchmark run `{report.run_name}`",
        "",
        f"- Manifest: `{report.manifest}`, split `{report.split}`",
        f"- Config: {report.config}, model: {report.model}",
        f"- Match: same file, within {report.tolerance} lines; strict also needs the same class",
        f"- Samples scored: {report.samples_done}/{report.samples_total}",
    ]
    if not report.complete:
        lines.append("- **Incomplete run: do not report these numbers as a result.**")
    lines += [
        "",
        "## Recall by class",
        "",
        "| Layer | Variant | Class | Labels | Found (strict) | Recall strict | Found (any) | "
        "Recall any | Found (strict, one-to-one) | Recall one-to-one |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report.recall:
        lines.append(
            f"| {r.layer} | {r.variant} | {r.category} | {r.labels} | {r.detected_strict} | "
            f"{_pct(r.detected_strict, r.labels)} | {r.detected_any} | "
            f"{_pct(r.detected_any, r.labels)} | {r.detected_one_to_one} | "
            f"{_pct(r.detected_one_to_one, r.labels)} |"
        )
    lines += [
        "",
        "## Findings and cost",
        "",
        "| Layer | Variant | Samples | Findings | After merge | On a label | "
        "On a label (strict) | To grade | Unanchored | No function named | "
        "False alarms on fixed code (strict / any) | LLM calls | Tokens in | "
        "Tokens out | Seconds |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for f in report.findings:
        decoys = (
            f"{f.decoy_hits_strict}/{f.decoys} / {f.decoy_hits_any}/{f.decoys}" if f.decoys else "-"
        )
        lines.append(
            f"| {f.layer} | {f.variant} | {f.samples} | {f.findings} | {f.merged_findings} | "
            f"{f.on_label} | {f.on_label_strict} | {f.to_grade} | {f.ungrounded} | "
            f"{f.without_function} | {decoys} | {f.llm_calls} | "
            f"{f.input_tokens} | {f.output_tokens} | {f.seconds} |"
        )
    lines += [
        "",
        "Precision needs the blind grades of the findings listed in `to-grade.json` "
        "(build a sheet with `vulnbench bench grade-sheet --sample N`).",
        "",
    ]
    return "\n".join(lines)


def curve_markdown(report: CurveReport) -> str:
    lines = [
        f"# Recall against cost: `{report.run_name}`",
        "",
        f"- Config: {report.config}",
        f"- Samples: {report.samples_done}/{report.samples_total}",
        "- Row k: what the run would have reported had every audit stopped after turn k.",
    ]
    if not report.complete:
        lines.append(
            f"- **Incomplete ({report.samples_without_trace} samples without a trace): do not "
            "report these numbers as a result.**"
        )
    lines += [
        "",
        "| Layer | Variant | Turns | Labels | Recall strict | Recall any | Findings | "
        "Merged away | LLM calls | Tokens in | Tokens out |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report.rows:
        lines.append(
            f"| {r.layer} | {r.variant} | {r.turns} | {r.labels} | "
            f"{_pct(r.detected_strict, r.labels)} | {_pct(r.detected_any, r.labels)} | "
            f"{r.findings} | {r.merged_away} | {r.llm_calls} | {r.input_tokens} | "
            f"{r.output_tokens} |"
        )
    return "\n".join([*lines, ""])


def _ci(value: tuple[float, float, float]) -> str:
    point, low, high = value
    if math.isnan(point):
        return "-"
    if math.isnan(low):
        return f"{100 * point:.1f}%"
    return f"{100 * point:.1f}% [{100 * low:.1f}, {100 * high:.1f}]"


def _num(value: float, digits: int = 1) -> str:
    return "-" if math.isnan(value) else f"{value:.{digits}f}"


def metrics_markdown(report: MetricsReport) -> str:
    lines = [
        f"# Metrics `{report.run_name}`",
        "",
        f"- Manifest: `{report.manifest}`, split `{report.split}`; config {report.config}, "
        f"model: {report.model or '-'}",
        f"- Samples: {report.samples_done}/{report.samples_total}; match within "
        f"{report.tolerance} lines; graded findings used: {report.graded}",
        f"- Intervals: 95%, bootstrap over sample groups and graded findings "
        f"({report.replicates} replicates, seed {report.seed}); false alarms: Wilson",
    ]
    if not report.complete:
        lines.append("- **Incomplete run: do not report these numbers as a result.**")
    lines += [
        "",
        "## Recall, precision, F1",
        "",
        "Strict: a hit needs the right class. Location: any class within the line tolerance.",
        "",
        "| Layer | Variant | Samples | Labels | Recall strict | Precision strict | F1 strict | "
        "Recall location | Precision location | F1 location | Macro recall strict / location |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report.rows:
        m = r.metrics
        lines.append(
            f"| {r.layer} | {r.variant} | {m.samples} | {m.labels} | {_ci(m.recall_strict)} | "
            f"{_ci(m.precision_strict)} | {_ci(m.f1_strict)} | {_ci(m.recall_any)} | "
            f"{_ci(m.precision)} | {_ci(m.f1)} | {_num(100 * m.macro_recall_strict)}% / "
            f"{_num(100 * m.macro_recall_any)}% |"
        )
    lines += [
        "",
        "## Findings, grading, false alarms, cost",
        "",
        "| Layer | Variant | Findings | Per sample | On a label | Not on a label | Graded "
        "(real) | False alarms on fixed code: strict / any | Seconds per sample |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report.rows:
        m = r.metrics
        alarms = (
            f"{_ci(m.false_alarm_strict)} / {_ci(m.false_alarm_any)} (n={m.decoys})"
            if m.decoys
            else "-"
        )
        lines.append(
            f"| {r.layer} | {r.variant} | {m.findings} | {_num(m.findings_per_sample)} | "
            f"{m.on_label} | {m.unlabeled} | {m.graded} ({m.graded_real}) | {alarms} | "
            f"{_num(m.seconds_per_sample, 2)} |"
        )
    lines += [
        "",
        "Precision location = (findings on a label + other findings x share graded real in "
        "their class) / all findings. Precision strict counts only findings on a label of the "
        "same class; the rest take the graded share. Grades are pooled per layer.",
        "",
    ]
    return "\n".join(lines)

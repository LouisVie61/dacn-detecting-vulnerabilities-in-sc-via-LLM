"""Commands `vulnscan dataset ...` and `vulnscan bench ...`.

Use cases are built lazily (factories) because building them reads datasets or opens an LLM
client; `--help` should not.
"""

import json
import math
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated

import typer

from vulnbench.application.dto.benchmark import (
    BenchmarkRunRequest,
    BuildDatasetRequest,
    CurveReport,
    CurveRequest,
    DeriveDatasetRequest,
    GradeSheetRequest,
    MergeRunsRequest,
    MetricsReport,
    MetricsRequest,
    ScoreReport,
    ScoreRequest,
)
from vulnbench.application.experiments.dataset_plan import (
    MATCH_TOLERANCE_LINES,
    OPTION_B,
    OPTION_B_FULL,
)
from vulnbench.application.ports.inbound.evaluation_ports import (
    BudgetCurvePort,
    BuildDatasetPort,
    BuildGradeSheetPort,
    ComputeMetricsPort,
    DeriveDatasetPort,
    MergeRunsPort,
    ReadGradesPort,
    RunBenchmarkPort,
    ScoreBenchmarkPort,
)
from vulnbench.application.ports.outbound.grading_store_port import RunNotScored
from vulnbench.application.usecases.merge_runs import MergeRefused
from vulnbench.domain.value_objects.dataset_layer import DatasetLayer, DatasetSplit
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass

PLANS = {OPTION_B.name: OPTION_B, OPTION_B_FULL.name: OPTION_B_FULL}


@dataclass
class BatchServices:
    build_dataset: Callable[[], BuildDatasetPort]
    derive_dataset: Callable[[], DeriveDatasetPort]
    run_benchmark: Callable[[ScanConfig], RunBenchmarkPort]
    score_benchmark: Callable[[], ScoreBenchmarkPort]
    compute_metrics: Callable[[], ComputeMetricsPort]
    build_grade_sheet: Callable[[], BuildGradeSheetPort]
    read_grades: Callable[[], ReadGradesPort]
    merge_runs: Callable[[], MergeRunsPort]
    budget_curve: Callable[[], BudgetCurvePort]
    output_dir: Path
    model: str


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
        "Recall any |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ]
    for r in report.recall:
        lines.append(
            f"| {r.layer} | {r.variant} | {r.category} | {r.labels} | {r.detected_strict} | "
            f"{_pct(r.detected_strict, r.labels)} | {r.detected_any} | "
            f"{_pct(r.detected_any, r.labels)} |"
        )
    lines += [
        "",
        "## Findings and cost",
        "",
        "| Layer | Variant | Samples | Findings | After merge | On a label | "
        "On a label (strict) | To grade | Unanchored | False alarms on fixed code (strict / any) | "
        "LLM calls | Tokens in | "
        "Tokens out | Seconds |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for f in report.findings:
        decoys = (
            f"{f.decoy_hits_strict}/{f.decoys} / {f.decoy_hits_any}/{f.decoys}" if f.decoys else "-"
        )
        lines.append(
            f"| {f.layer} | {f.variant} | {f.samples} | {f.findings} | {f.merged_findings} | "
            f"{f.on_label} | {f.on_label_strict} | {f.to_grade} | {f.ungrounded} | {decoys} | "
            f"{f.llm_calls} | {f.input_tokens} | {f.output_tokens} | {f.seconds} |"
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


def build_app(services: BatchServices) -> tuple[typer.Typer, typer.Typer]:
    dataset = typer.Typer(add_completion=False, help="Build the frozen evaluation dataset.")
    bench = typer.Typer(add_completion=False, help="Run and score benchmark runs.")

    @dataset.command("build")
    def build_command(
        name: Annotated[
            str, typer.Option("--name", help="Manifest name, e.g. v1-5-layers-unfiltered")
        ],
        plan: Annotated[str, typer.Option("--plan")] = OPTION_B.name,
    ) -> None:
        """Clean, compile-check, sample and freeze the dataset (takes several minutes)."""
        if plan not in PLANS:
            raise typer.BadParameter(f"Unknown plan {plan!r}; known: {', '.join(PLANS)}")
        report = services.build_dataset().execute(BuildDatasetRequest(PLANS[plan], name))
        typer.echo(f"Manifest {report.manifest_name} sha256 {report.manifest_sha256}")
        for key, count in report.counts.items():
            typer.echo(f"  {key}: {count}")
        typer.echo(f"Dropped: {len(report.dropped)}")
        for d in report.dropped:
            typer.echo(f"  {d.sample_id}: {d.reason}")
        typer.echo(f"Near duplicates across layers: {report.near_duplicates}")
        typer.echo(f"Identifiers renamed in clean variants: {report.renamed_identifiers}")

    @dataset.command("derive")
    def derive_command(
        parent: Annotated[str, typer.Option("--from", help="Frozen manifest to start from")],
        name: Annotated[
            str, typer.Option("--name", help="New manifest name, e.g. v2-5-layers-slither-filtered")
        ],
        require_static_analysis: Annotated[
            bool,
            typer.Option(
                "--require-static-analysis/--no-require-static-analysis",
                help="Drop samples the static analyzer (C0) cannot run on",
            ),
        ] = True,
        relabel: Annotated[
            list[str] | None,
            typer.Option(
                "--relabel", help="SOURCE_CATEGORY=class, e.g. Unchecked-Send=access_control"
            ),
        ] = None,
        note: Annotated[str, typer.Option("--note", help="Why the dataset was derived")] = "",
        drop: Annotated[
            list[str] | None,
            typer.Option("--drop", help="Sample id to leave out; repeatable"),
        ] = None,
        keep_variance_subset: Annotated[
            bool,
            typer.Option(
                "--keep-variance-subset",
                help="Reuse the parent's variance subset (repeat runs already made stay valid)",
            ),
        ] = False,
    ) -> None:
        """Copy a frozen dataset, drop samples C0 cannot analyze and/or fix label classes; every
        other sample keeps its id, files, labels and split."""
        mapping: dict[str, VulnerabilityClass] = {}
        for item in relabel or []:
            category, _, cls = item.partition("=")
            try:
                mapping[category] = VulnerabilityClass(cls)
            except ValueError as exc:
                raise typer.BadParameter(f"Bad --relabel {item!r}: {exc}") from exc
        report = services.derive_dataset().execute(
            DeriveDatasetRequest(
                parent=parent,
                name=name,
                require_static_analysis=require_static_analysis,
                relabel=mapping,
                variance_subset_size=OPTION_B_FULL.variance_subset_size,
                note=note,
                drop_ids=tuple(drop or ()),
                keep_variance_subset=keep_variance_subset,
            )
        )
        typer.echo(f"Manifest {report.manifest_name} sha256 {report.manifest_sha256}")
        for key, count in report.counts.items():
            typer.echo(f"  {key}: {count}")
        typer.echo(f"Dropped: {len(report.dropped)}")
        for d in report.dropped:
            typer.echo(f"  {d.sample_id}: {d.reason}")
        typer.echo(f"Labels relabeled: {report.relabeled_labels}")

    @bench.command("run")
    def run_command(
        manifest: Annotated[str, typer.Option("--manifest")],
        run: Annotated[str, typer.Option("--run", help="Run name; reuse it to resume")],
        config: Annotated[ScanConfig, typer.Option("--config", "-c")],
        split: Annotated[DatasetSplit, typer.Option("--split")] = DatasetSplit.DEV,
        layer: Annotated[list[DatasetLayer] | None, typer.Option("--layer")] = None,
        variance: Annotated[
            bool, typer.Option("--variance", help="Only the variance subset")
        ] = False,
        fresh: Annotated[
            bool, typer.Option("--fresh", help="Bypass the LLM cache (repeat runs)")
        ] = False,
        limit: Annotated[int | None, typer.Option("--limit")] = None,
    ) -> None:
        """Scan every sample of a split; stops cleanly at the daily quota, resume by rerunning."""
        summary = services.run_benchmark(config).execute(
            BenchmarkRunRequest(
                manifest=manifest,
                run_name=run,
                config=config,
                split=split,
                variance_only=variance,
                layers=tuple(layer or ()),
                limit=limit,
                bypass_llm_cache=fresh,
            )
        )
        typer.echo(
            f"{summary.run_name}: {summary.done}/{summary.total} done, {summary.error} error, "
            f"{summary.quota_stopped} stopped by quota, {summary.pending} pending; "
            f"{summary.llm_calls} LLM calls, {summary.input_tokens} tokens in, "
            f"{summary.output_tokens} tokens out"
        )
        if summary.stopped_reason:
            typer.echo(f"Stopped: {summary.stopped_reason}")
            raise typer.Exit(code=3)

    @bench.command("score")
    def score_command(
        run: Annotated[str, typer.Option("--run")],
        tolerance: Annotated[int, typer.Option("--tolerance")] = MATCH_TOLERANCE_LINES,
    ) -> None:
        """Write summary.md, summary.json and to-grade.json under var/benchmarks/<run>/."""
        report = services.score_benchmark().execute(ScoreRequest(run, tolerance))
        out = services.output_dir / run
        out.mkdir(parents=True, exist_ok=True)
        (out / "summary.md").write_text(summary_markdown(report), encoding="utf-8")
        data = asdict(report)
        grading = data.pop("grading")
        (out / "summary.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        (out / "to-grade.json").write_text(json.dumps(grading, indent=1), encoding="utf-8")
        typer.echo(f"{report.samples_done}/{report.samples_total} samples scored -> {out}")
        if not report.complete:
            typer.echo("Incomplete run: finish it before reporting numbers.")

    @bench.command("metrics")
    def metrics_command(
        run: Annotated[str, typer.Option("--run")],
        grades: Annotated[
            list[Path] | None,
            typer.Option("--grades", help="Graded sheet folder (sheet.csv + key.csv); repeatable"),
        ] = None,
        tolerance: Annotated[int, typer.Option("--tolerance")] = MATCH_TOLERANCE_LINES,
        replicates: Annotated[int, typer.Option("--replicates")] = 1000,
    ) -> None:
        """Final numbers with 95% intervals -> var/benchmarks/<run>/metrics.{md,json}."""
        verdicts = services.read_grades().execute([str(g) for g in grades or []], run)
        report = services.compute_metrics().execute(
            MetricsRequest(run, tolerance, verdicts, replicates=replicates)
        )
        out = services.output_dir / run
        out.mkdir(parents=True, exist_ok=True)
        (out / "metrics.md").write_text(metrics_markdown(report), encoding="utf-8")
        data = asdict(report) | {"complete": report.complete}
        (out / "metrics.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        typer.echo(
            f"{report.samples_done}/{report.samples_total} samples, {report.graded} graded "
            f"findings used -> {out / 'metrics.md'}"
        )
        if not report.complete:
            typer.echo("Incomplete run: finish it before reporting numbers.")

    @bench.command("merge")
    def merge_command(
        run: Annotated[list[str], typer.Option("--run", help="Repeat for every run to merge")],
        name: Annotated[str, typer.Option("--name", help="Name of the merged run")],
    ) -> None:
        """Merge K runs of one config into one run (equal-budget baseline, e.g. C1x4)."""
        try:
            report = services.merge_runs().execute(MergeRunsRequest(tuple(run), name))
        except MergeRefused as exc:
            raise typer.BadParameter(str(exc)) from exc
        typer.echo(
            f"{report.run_name} ({report.config}): {report.samples_merged} samples merged, "
            f"{report.samples_skipped} skipped; findings {report.findings_before} -> "
            f"{report.findings_after}; {report.llm_calls} LLM calls, "
            f"{report.input_tokens} tokens in, {report.output_tokens} tokens out"
        )

    @bench.command("curve")
    def curve_command(
        run: Annotated[str, typer.Option("--run")],
        tolerance: Annotated[int, typer.Option("--tolerance")] = MATCH_TOLERANCE_LINES,
    ) -> None:
        """Recall against cost, turn by turn -> var/benchmarks/<run>/curve.{md,json}."""
        report = services.budget_curve().execute(CurveRequest(run, tolerance))
        out = services.output_dir / run
        out.mkdir(parents=True, exist_ok=True)
        (out / "curve.md").write_text(curve_markdown(report), encoding="utf-8")
        data = asdict(report) | {"complete": report.complete}
        (out / "curve.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        typer.echo(f"{report.samples_done}/{report.samples_total} samples -> {out / 'curve.md'}")
        if not report.complete:
            typer.echo("Incomplete: finish the run before reporting numbers.")

    @bench.command("grade-sheet")
    def grade_sheet_command(
        run: Annotated[list[str], typer.Option("--run", help="Repeat for every run to mix")],
        name: Annotated[str, typer.Option("--name")],
        seed: Annotated[int, typer.Option("--seed")] = 1,
        sample: Annotated[
            int | None,
            typer.Option(
                "--sample",
                help="Grade a random sample of this size: split evenly over layers, in "
                "proportion to class within a layer. L1 `original` is left out when its "
                "`clean` twin is there (same contracts).",
            ),
        ] = None,
    ) -> None:
        """Mix unmatched findings of several runs into one shuffled sheet with no config names,
        plus a separate key file to join grades back."""
        try:
            report = services.build_grade_sheet().execute(
                GradeSheetRequest(tuple(run), name, seed=seed, sample=sample)
            )
        except RunNotScored as exc:
            raise typer.BadParameter(str(exc)) from exc
        typer.echo(f"{report.findings} findings -> {report.sheet} (key: {report.key})")

    return dataset, bench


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

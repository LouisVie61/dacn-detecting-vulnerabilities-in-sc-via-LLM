"""Commands `vulnbench bench ...`."""

import json
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from vulnbench.adapters.inbound.cli.batch_services import BatchServices
from vulnbench.adapters.inbound.cli.report_markdown import (
    curve_markdown,
    metrics_markdown,
    summary_markdown,
)
from vulnbench.application.dto.benchmark_run import BenchmarkRunRequest, MergeRunsRequest
from vulnbench.application.dto.grading import GradeSheetRequest
from vulnbench.application.dto.scoring import CurveRequest, MetricsRequest, ScoreRequest
from vulnbench.application.experiments.dataset_plan import MATCH_TOLERANCE_LINES
from vulnbench.application.ports.outbound.grading_store_port import RunNotScored
from vulnbench.application.usecases.running.merge_runs import MergeRefused
from vulnbench.domain.value_objects.dataset_layer import DatasetLayer, DatasetSplit
from vulnscan.application.experiments.configurations import ScanConfig

WithoutNotes = Annotated[
    bool,
    typer.Option(
        "--without-notes",
        help="Leave out notes, for any config; files get the suffix -no-notes",
    ),
]


def _suffix(without_notes: bool) -> str:
    return "-no-notes" if without_notes else ""


def build_bench_app(services: BatchServices) -> typer.Typer:
    bench = typer.Typer(add_completion=False, help="Run and score benchmark runs.")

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
        without_notes: WithoutNotes = False,
    ) -> None:
        """Write summary.md, summary.json and to-grade.json under var/benchmarks/<run>/."""
        report = services.score_benchmark().execute(ScoreRequest(run, tolerance, without_notes))
        out = services.output_dir / run
        end = _suffix(without_notes)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"summary{end}.md").write_text(summary_markdown(report), encoding="utf-8")
        data = asdict(report)
        grading = data.pop("grading")
        (out / f"summary{end}.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        (out / f"to-grade{end}.json").write_text(json.dumps(grading, indent=1), encoding="utf-8")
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
        without_notes: WithoutNotes = False,
        replicates: Annotated[int, typer.Option("--replicates")] = 1000,
    ) -> None:
        """Final numbers with 95% intervals -> var/benchmarks/<run>/metrics.{md,json}."""
        verdicts = services.read_grades().execute([str(g) for g in grades or []], run)
        report = services.compute_metrics().execute(
            MetricsRequest(
                run, tolerance, verdicts, replicates=replicates, without_notes=without_notes
            )
        )
        out = services.output_dir / run
        end = _suffix(without_notes)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"metrics{end}.md").write_text(metrics_markdown(report), encoding="utf-8")
        data = asdict(report) | {"complete": report.complete}
        (out / f"metrics{end}.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        typer.echo(
            f"{report.samples_done}/{report.samples_total} samples, {report.graded} graded "
            f"findings used -> {out / f'metrics{end}.md'}"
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
        without_notes: WithoutNotes = False,
    ) -> None:
        """Recall against cost, turn by turn -> var/benchmarks/<run>/curve.{md,json}."""
        report = services.budget_curve().execute(CurveRequest(run, tolerance, without_notes))
        out = services.output_dir / run
        end = _suffix(without_notes)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"curve{end}.md").write_text(curve_markdown(report), encoding="utf-8")
        data = asdict(report) | {"complete": report.complete}
        (out / f"curve{end}.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
        path = out / f"curve{end}.md"
        typer.echo(f"{report.samples_done}/{report.samples_total} samples -> {path}")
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

    return bench

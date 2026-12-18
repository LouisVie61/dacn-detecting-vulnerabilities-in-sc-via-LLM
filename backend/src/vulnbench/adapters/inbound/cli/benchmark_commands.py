"""Commands `vulnscan dataset ...` and `vulnscan bench ...`.

Use cases are built lazily (factories) because building them reads datasets or opens an LLM
client; `--help` should not.
"""

import csv
import json
import math
import random
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated

import typer

from vulnbench.application.dto.benchmark import (
    BenchmarkRunRequest,
    BuildDatasetRequest,
    DeriveDatasetRequest,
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
    BuildDatasetPort,
    ComputeMetricsPort,
    DeriveDatasetPort,
    RunBenchmarkPort,
    ScoreBenchmarkPort,
)
from vulnbench.domain.services.metrics import parse_verdict
from vulnbench.domain.services.stratified_sampling import allocate_equal, stratified_pick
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
        "| Layer | Variant | Samples | Findings | On a label | On a label (strict) | To grade | "
        "Unanchored | False alarms on fixed code (strict / any) | LLM calls | Tokens in | "
        "Tokens out | Seconds |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for f in report.findings:
        decoys = (
            f"{f.decoy_hits_strict}/{f.decoys} / {f.decoy_hits_any}/{f.decoys}" if f.decoys else "-"
        )
        lines.append(
            f"| {f.layer} | {f.variant} | {f.samples} | {f.findings} | {f.on_label} | "
            f"{f.on_label_strict} | {f.to_grade} | {f.ungrounded} | {decoys} | {f.llm_calls} | "
            f"{f.input_tokens} | {f.output_tokens} | {f.seconds} |"
        )
    lines += [
        "",
        "Precision needs the blind grades of the findings listed in `to-grade.json` "
        "(build a sheet with `vulnbench bench grade-sheet --sample N`).",
        "",
    ]
    return "\n".join(lines)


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
        verdicts = _read_grades(grades or [], run)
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
        rows: list[dict[str, object]] = []
        for run_name in run:
            path = services.output_dir / run_name / "to-grade.json"
            if not path.is_file():
                raise typer.BadParameter(f"Score {run_name} first: {path} is missing")
            info = json.loads((services.output_dir / run_name / "summary.json").read_text())
            for item in json.loads(path.read_text(encoding="utf-8")):
                rows.append({**item, "run_name": run_name, "config": info["config"]})
        rng = random.Random(seed)
        out = services.output_dir / "grading" / name
        out.mkdir(parents=True, exist_ok=True)
        if sample is not None:
            rows, design = _sample_rows(rows, sample, rng)
            (out / "sample.json").write_text(
                json.dumps({"seed": seed, "size": sample, "runs": run, **design}, indent=1),
                encoding="utf-8",
            )
        rng.shuffle(rows)
        # Blind sheet: no config, no sample id, and no file name where it can name the labeled
        # bug (SmartBugs files such as `reentrancy_bonus.sol`); those stay in key.csv.
        sheet = [
            "grade_id",
            "file",
            "lines",
            "category",
            "severity",
            "title",
            "explanation",
            "excerpt",
            "verdict",
            "note",
        ]
        key = ["grade_id", "run_name", "config", "sample_id", "scan_id", "finding_id"]
        with (
            (out / "sheet.csv").open("w", newline="", encoding="utf-8") as fs,
            (out / "key.csv").open("w", newline="", encoding="utf-8") as fk,
        ):
            ws, wk = csv.writer(fs), csv.writer(fk)
            ws.writerow(sheet)
            wk.writerow(key)
            for i, r in enumerate(rows, start=1):
                gid = f"G{i:04d}"
                ws.writerow(
                    [
                        gid,
                        r["file"] if _shows_file(r) else "main contract",
                        f"{r['line_start']}-{r['line_end']}",
                        r["category"],
                        r["severity"],
                        r["title"],
                        _blind(str(r["explanation"]), r),
                        r["excerpt"],
                        "",
                        "",
                    ]
                )
                wk.writerow(
                    [gid, r["run_name"], r["config"], r["sample_id"], r["scan_id"], r["finding_id"]]
                )
        typer.echo(f"{len(rows)} findings -> {out / 'sheet.csv'} (key: {out / 'key.csv'})")

    return dataset, bench


# Layers whose samples bundle several files; the file name is shown to the grader there.
_MULTI_FILE = ("L3-", "L4-")


def _shows_file(row: Mapping[str, object]) -> bool:
    return str(row.get("layer", "")).startswith(_MULTI_FILE)


def _blind(text: str, row: Mapping[str, object]) -> str:
    """Hide the file name in the analyzer's text where the sheet hides it (it can name the bug)."""
    if _shows_file(row):
        return text
    name = str(row["file"]).rsplit("/", 1)[-1]
    return text.replace(name, "main.sol").replace(name.removesuffix(".sol"), "Main")


def _sample_rows(
    rows: list[dict[str, object]], size: int, rng: random.Random
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Stratified grading sample, and its design (population and picks per stratum) so
    precision can be weighted back to the full set of findings."""
    clean_twins = {
        (r["run_name"], str(r["sample_id"]).rsplit(":", 1)[0])
        for r in rows
        if r.get("variant") == "clean"
    }
    pool = [
        r
        for r in rows
        if not (
            r.get("variant") == "original"
            and (r["run_name"], str(r["sample_id"]).rsplit(":", 1)[0]) in clean_twins
        )
    ]
    by_layer: dict[str, list[dict[str, object]]] = {}
    for r in pool:
        by_layer.setdefault(f"{r['run_name']}|{r['layer']}", []).append(r)
    quota = allocate_equal({k: len(v) for k, v in by_layer.items()}, size)
    picked: list[dict[str, object]] = []
    population: dict[str, int] = {}
    chosen: dict[str, int] = {}
    for key in sorted(by_layer):
        items = by_layer[key]
        got = stratified_pick(items, lambda r: str(r["category"]), quota[key], rng)
        picked += got
        for r in items:
            stratum = f"{key}|{r['category']}"
            population[stratum] = population.get(stratum, 0) + 1
        for r in got:
            stratum = f"{key}|{r['category']}"
            chosen[stratum] = chosen.get(stratum, 0) + 1
    return picked, {"population": population, "picked": chosen}


def _read_grades(folders: list[Path], run: str) -> dict[tuple[str, str], bool]:
    """Verdicts of graded findings of `run`; unsure or empty verdicts are left out."""
    verdicts: dict[tuple[str, str], bool] = {}
    for folder in folders:
        with (folder / "key.csv").open(encoding="utf-8", newline="") as fk:
            keys = {r["grade_id"]: r for r in csv.DictReader(fk)}
        with (folder / "sheet.csv").open(encoding="utf-8-sig", newline="") as fs:
            for row in csv.DictReader(fs):
                key = keys.get(row["grade_id"])
                verdict = parse_verdict(row.get("verdict") or "")
                if key is not None and key["run_name"] == run and verdict is not None:
                    verdicts[(key["sample_id"], key["finding_id"])] = verdict
    return verdicts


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

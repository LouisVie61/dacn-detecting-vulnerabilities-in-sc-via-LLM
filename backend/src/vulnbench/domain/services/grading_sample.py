"""Blind grading sheet rules: what a grader may see, which findings are sampled, and how
verdicts are read back. Rows are the findings listed for grading by the scoring step.
"""

import random
from collections.abc import Mapping, Sequence

from vulnbench.domain.services.metrics import parse_verdict
from vulnbench.domain.services.stratified_sampling import allocate_equal, stratified_pick

Row = Mapping[str, object]

# Layers whose samples bundle several files; the file name is shown to the grader there.
_MULTI_FILE = ("L3-", "L4-")


def shows_file(row: Row) -> bool:
    return str(row.get("layer", "")).startswith(_MULTI_FILE)


def blind(text: str, row: Row) -> str:
    """Hide the file name in the analyzer's text where the sheet hides it (it can name the bug)."""
    if shows_file(row):
        return text
    name = str(row["file"]).rsplit("/", 1)[-1]
    return text.replace(name, "main.sol").replace(name.removesuffix(".sol"), "Main")


def _twin(row: Row) -> tuple[object, str]:
    return row["run_name"], str(row["sample_id"]).rsplit(":", 1)[0]


def sample_rows(
    rows: Sequence[Row], size: int, rng: random.Random
) -> tuple[list[Row], dict[str, dict[str, int]]]:
    """Stratified grading sample, and its design (population and picks per stratum) so
    precision can be weighted back to the full set of findings. An L1 `original` finding is left
    out when its `clean` twin is there (same contracts)."""
    clean_twins = {_twin(r) for r in rows if r.get("variant") == "clean"}
    pool = [r for r in rows if not (r.get("variant") == "original" and _twin(r) in clean_twins)]
    by_layer: dict[str, list[Row]] = {}
    for r in pool:
        by_layer.setdefault(f"{r['run_name']}|{r['layer']}", []).append(r)
    quota = allocate_equal({k: len(v) for k, v in by_layer.items()}, size)
    picked: list[Row] = []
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


def run_verdicts(
    keys: Sequence[Mapping[str, str]], sheet: Sequence[Mapping[str, str]], run: str
) -> dict[tuple[str, str], bool]:
    """Verdicts of graded findings of `run`; unsure or empty verdicts are left out."""
    by_id = {r["grade_id"]: r for r in keys}
    verdicts: dict[tuple[str, str], bool] = {}
    for row in sheet:
        key = by_id.get(row["grade_id"])
        verdict = parse_verdict(row.get("verdict") or "")
        if key is not None and key["run_name"] == run and verdict is not None:
            verdicts[(key["sample_id"], key["finding_id"])] = verdict
    return verdicts

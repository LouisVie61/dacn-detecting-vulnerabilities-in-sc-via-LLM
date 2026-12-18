"""Recall, precision, F1 and their uncertainty for one configuration on one layer.

Inputs are per-sample outcomes, already matched against the labels:
- every label: found by a finding of the same class (`strict`) and/or at its place (`any`);
- every finding: on a label (`on_label`), or not; findings on no label were graded by a person
  on a random sample, which gives a share of real issues per stratum (layer x class);
- every decoy (the fixed twin of an injected bug): flagged or not.

Precision counts a finding as correct when it is on a label or, for the rest, by the graded share
of its stratum: (on label + sum over strata of unlabeled x share real) / all findings. F1 uses
location matching for both sides.

Strict precision counts a finding as correct on a label only when its class matches; a finding
that only lands near a label (a naming warning next to an injected bug) is treated like an
unlabeled finding of its class and takes the graded share. Where labels are dense (SolidiFI puts
dozens of bugs in one file) location precision is inflated and strict precision is the honest
number. Strict F1 pairs it with strict recall.

Uncertainty: a bootstrap that resamples groups (samples sharing code: a contract and its
variants, one contest, one host) and, for precision, also resamples the graded findings of each
stratum, so both the data and the grading sample are reflected. Rates on decoys use the Wilson
interval. All randomness goes through the `random.Random` passed in.
"""

import math
import random
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

Interval = tuple[float, float, float]  # point, low, high
NAN = float("nan")


@dataclass(frozen=True, slots=True)
class LabelOutcome:
    category: str
    strict: bool
    any: bool


@dataclass(frozen=True, slots=True)
class FindingOutcome:
    category: str
    on_label: bool
    on_label_strict: bool = False  # on a label of the same class


@dataclass(frozen=True, slots=True)
class SampleOutcome:
    group: str
    labels: tuple[LabelOutcome, ...]
    findings: tuple[FindingOutcome, ...]
    decoys_hit_strict: int = 0
    decoys_hit_any: int = 0
    decoys: int = 0
    seconds: float = 0.0


Grades = Mapping[str, Sequence[bool]]  # class -> graded verdicts of unlabeled findings (True=real)


def _ratio(part: float, whole: float) -> float:
    return part / whole if whole else NAN


def recall(outcomes: Sequence[SampleOutcome], strict: bool) -> float:
    labels = [lbl for o in outcomes for lbl in o.labels]
    return _ratio(sum(lbl.strict if strict else lbl.any for lbl in labels), len(labels))


def macro_recall(outcomes: Sequence[SampleOutcome], strict: bool) -> float:
    """Mean over classes of the recall within each class (classes with at least one label)."""
    by_class: dict[str, list[bool]] = defaultdict(list)
    for o in outcomes:
        for lbl in o.labels:
            by_class[lbl.category].append(lbl.strict if strict else lbl.any)
    if not by_class:
        return NAN
    return sum(sum(v) / len(v) for v in by_class.values()) / len(by_class)


def real_share(grades: Grades) -> dict[str, float]:
    """Share of real issues per class; classes with no grade take the share of all grades."""
    every = [v for verdicts in grades.values() for v in verdicts]
    overall = _ratio(sum(every), len(every))
    return {c: (_ratio(sum(v), len(v)) if v else overall) for c, v in grades.items()} | {
        "*": overall
    }


def precision(
    outcomes: Sequence[SampleOutcome], shares: Mapping[str, float], strict: bool = False
) -> float:
    findings = [f for o in outcomes for f in o.findings]
    if not findings:
        return NAN
    fallback = shares.get("*", NAN)
    correct = 0.0
    for f in findings:
        if f.on_label_strict if strict else f.on_label:
            correct += 1
        else:
            share = shares.get(f.category, fallback)
            if math.isnan(share):
                return NAN  # unlabeled findings with no grade at all: precision unknown
            correct += share
    return correct / len(findings)


def f1(p: float, r: float) -> float:
    if math.isnan(p) or math.isnan(r) or p + r == 0:
        return NAN
    return 2 * p * r / (p + r)


def wilson(successes: int, trials: int, z: float = 1.96) -> Interval:
    if trials == 0:
        return (NAN, NAN, NAN)
    p = successes / trials
    denom = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denom
    half = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denom
    return (p, max(0.0, centre - half), min(1.0, centre + half))


def _percentiles(values: list[float]) -> tuple[float, float]:
    clean = sorted(v for v in values if not math.isnan(v))
    if not clean:
        return (NAN, NAN)
    lo = clean[int(0.025 * (len(clean) - 1))]
    hi = clean[math.ceil(0.975 * (len(clean) - 1))]
    return (lo, hi)


@dataclass(frozen=True, slots=True)
class LayerMetrics:
    samples: int
    labels: int
    recall_strict: Interval
    recall_any: Interval
    macro_recall_strict: float
    macro_recall_any: float
    findings: int
    on_label: int
    unlabeled: int
    graded: int
    graded_real: int
    precision: Interval
    f1: Interval
    precision_strict: Interval
    f1_strict: Interval
    decoys: int
    false_alarm_strict: Interval
    false_alarm_any: Interval
    findings_per_sample: float
    seconds_per_sample: float


def layer_metrics(
    outcomes: Sequence[SampleOutcome],
    grades: Grades,
    rng: random.Random,
    replicates: int = 1000,
) -> LayerMetrics:
    shares = real_share(grades)
    r_strict, r_any = recall(outcomes, True), recall(outcomes, False)
    p = precision(outcomes, shares)
    ps = precision(outcomes, shares, strict=True)

    by_group: dict[str, list[SampleOutcome]] = defaultdict(list)
    for o in outcomes:
        by_group[o.group].append(o)
    groups = sorted(by_group)
    boot: dict[str, list[float]] = defaultdict(list)
    for _ in range(replicates if groups else 0):
        drawn = [o for g in rng.choices(groups, k=len(groups)) for o in by_group[g]]
        regraded = {c: rng.choices(list(v), k=len(v)) if v else [] for c, v in grades.items()}
        boot_shares = real_share(regraded)
        bp = precision(drawn, boot_shares)
        bps = precision(drawn, boot_shares, strict=True)
        br, brs = recall(drawn, False), recall(drawn, True)
        boot["rs"].append(brs)
        boot["ra"].append(br)
        boot["p"].append(bp)
        boot["f1"].append(f1(bp, br))
        boot["ps"].append(bps)
        boot["f1s"].append(f1(bps, brs))

    def interval(point: float, key: str) -> Interval:
        lo, hi = _percentiles(boot[key])
        return (point, lo, hi)

    findings = [f for o in outcomes for f in o.findings]
    decoys = sum(o.decoys for o in outcomes)
    graded = [v for verdicts in grades.values() for v in verdicts]
    n = len(outcomes)
    return LayerMetrics(
        samples=n,
        labels=sum(len(o.labels) for o in outcomes),
        recall_strict=interval(r_strict, "rs"),
        recall_any=interval(r_any, "ra"),
        macro_recall_strict=macro_recall(outcomes, True),
        macro_recall_any=macro_recall(outcomes, False),
        findings=len(findings),
        on_label=sum(f.on_label for f in findings),
        unlabeled=sum(not f.on_label for f in findings),
        graded=len(graded),
        graded_real=sum(graded),
        precision=interval(p, "p"),
        f1=interval(f1(p, r_any), "f1"),
        precision_strict=interval(ps, "ps"),
        f1_strict=interval(f1(ps, r_strict), "f1s"),
        decoys=decoys,
        false_alarm_strict=wilson(sum(o.decoys_hit_strict for o in outcomes), decoys),
        false_alarm_any=wilson(sum(o.decoys_hit_any for o in outcomes), decoys),
        findings_per_sample=_ratio(len(findings), n),
        seconds_per_sample=_ratio(sum(o.seconds for o in outcomes), n),
    )


VerdictParser = Callable[[str], bool | None]


def parse_verdict(text: str) -> bool | None:
    """`real`/`tp`/`yes` -> True, `false`/`fp`/`no` -> False, `unsure` or empty -> None."""
    value = text.strip().lower()
    if value in {"real", "tp", "true", "yes", "y", "1"}:
        return True
    if value in {"false", "fp", "no", "n", "0", "false alarm"}:
        return False
    return None

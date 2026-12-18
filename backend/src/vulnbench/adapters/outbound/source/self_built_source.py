"""Self-built data (L5): bug snippets injected into contracts written for this study.

Hosts (`hosts/*.sol`) and templates (`templates/<class>.{bug,fix}.sol.tmpl`) live in
`backend/data/l5_self_built/`; nothing here came from a public dataset or from Gemini, so no
model under test can have seen the code. Every host gets five of the eight templates, in a fixed
rotation so each class appears three or four times. Each pick yields a pair at the same place in
the same host: the `bug` sample, labeled on the template's `//@bug` lines, and the `fix` sample,
with no label and a decoy on its `//@spot` lines (a finding of that class there is a false
alarm on patched code). Names in the snippet are drawn from neutral word lists and never say
what the code does wrong.
"""

import hashlib
import random
from datetime import date
from pathlib import Path

from vulnbench.application.dto.benchmark import SourceRevision
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.services.bug_injection import (
    inject,
    insertion_points,
    placeholders,
    render,
)
from vulnbench.domain.value_objects.dataset_layer import (
    DatasetLayer,
    LabelOrigin,
    SampleVariant,
)
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

BUILT_ON = date(2026, 11, 16)
DATE_BASIS = "written for this study (after both model cutoffs)"
TEMPLATES_PER_HOST = 5

_VERBS = (
    "settle",
    "route",
    "sweep",
    "claim",
    "credit",
    "release",
    "lodge",
    "tally",
    "forward",
    "stage",
    "draw",
    "collect",
    "pay",
    "fund",
    "seal",
    "close",
)
_NOUNS = (
    "Pool",
    "Ledger",
    "Purse",
    "Share",
    "Pot",
    "Kitty",
    "Float",
    "Escrow",
    "Reserve",
    "Tab",
    "Batch",
    "Round",
    "Slot",
    "Draw",
    "Quota",
    "Fund",
)
_STATE = (
    "deposits",
    "holdings",
    "pledges",
    "credits",
    "stakes",
    "balancesOf",
    "tickets",
    "entries",
    "backers",
    "queue",
    "operator",
    "custodian",
    "commitment",
    "consumed",
)


def _digest(*parts: str) -> int:
    return int(hashlib.sha256("|".join(parts).encode()).hexdigest()[:16], 16)


class SelfBuiltSource:
    def __init__(self, root: Path, seed: int) -> None:
        self._root = root
        self._seed = seed

    def revision(self) -> SourceRevision:
        digest = hashlib.sha256()
        for path in sorted(self._root.rglob("*")):
            if path.is_file():
                digest.update(path.relative_to(self._root).as_posix().encode())
                digest.update(path.read_bytes())
        return SourceRevision(
            "l5-self-built", "backend/data/l5_self_built", digest.hexdigest()[:16]
        )

    def _templates(self) -> list[str]:
        names = {p.name.split(".")[0] for p in (self._root / "templates").glob("*.sol.tmpl")}
        return sorted(names)

    def load(self) -> tuple[BenchmarkSample, ...]:
        templates = self._templates()
        hosts = sorted((self._root / "hosts").glob("*.sol"))
        samples: list[BenchmarkSample] = []
        for index, host_path in enumerate(hosts):
            host = host_path.read_text(encoding="utf-8")
            picked = [
                templates[(index * TEMPLATES_PER_HOST + k) % len(templates)]
                for k in range(TEMPLATES_PER_HOST)
            ]
            for template in picked:
                samples += self._pair(host_path.stem, host, template)
        return tuple(samples)

    def _names(self, host: str, keys: set[str], rng: random.Random) -> dict[str, str]:
        taken = set(host.replace("(", " ").replace(")", " ").replace(".", " ").split())
        names: dict[str, str] = {}
        for key in sorted(keys):
            while True:
                if key.startswith("fn"):
                    name = rng.choice(_VERBS) + rng.choice(_NOUNS)
                else:
                    name = rng.choice(_STATE) + rng.choice(_NOUNS)
                if name not in taken and name not in names.values():
                    break
            names[key] = name
        return names

    def _pair(self, host_name: str, host: str, template: str) -> list[BenchmarkSample]:
        rng = random.Random(_digest(str(self._seed), host_name, template))
        bug_text = (self._root / "templates" / f"{template}.bug.sol.tmpl").read_text("utf-8")
        fix_text = (self._root / "templates" / f"{template}.fix.sol.tmpl").read_text("utf-8")
        names = self._names(host, placeholders(bug_text) | placeholders(fix_text), rng)
        after = rng.choice(insertion_points(host))
        category = VulnerabilityClass(template)
        path = f"{host_name}.sol"
        group = f"l5:{host_name}"
        out: list[BenchmarkSample] = []
        for kind, text in (("bug", bug_text), ("fix", fix_text)):
            code, marked = inject(host, render(text, names), after)
            mark = GroundTruthLabel(path, marked, category, f"injected:{template}")
            out.append(
                BenchmarkSample(
                    id=f"l5:{host_name}/{template}/{kind}:{SampleVariant.ORIGINAL}",
                    layer=DatasetLayer.L5_SELF_BUILT,
                    variant=SampleVariant.ORIGINAL,
                    group=group,
                    source="l5-self-built",
                    original_id=f"{host_name}+{template}.{kind}",
                    files=(SourceFile(path, code),),
                    main_path=path,
                    labels=(mark,) if kind == "bug" else (),
                    decoys=(mark,) if kind == "fix" else (),
                    label_origin=LabelOrigin.INJECTED,
                    category=category,
                    source_date=BUILT_ON,
                    date_basis=DATE_BASIS,
                )
            )
        return out

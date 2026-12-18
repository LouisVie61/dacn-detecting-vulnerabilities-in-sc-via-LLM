"""SmartBugs-curated (Durieux et al., ICSE 2020): 143 contracts labeled by people.

Labels come from `vulnerabilities.json` (line numbers and DASP category per vulnerability), the
dataset's own machine-readable form of the `// <yes> <report>` comments in the code.
"""

import json
from datetime import date
from pathlib import Path, PurePosixPath

from vulnbench.adapters.outbound.source.git_revision import head_commit
from vulnbench.application.dto.benchmark import SourceRevision
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.value_objects.dataset_layer import (
    DatasetLayer,
    LabelOrigin,
    SampleVariant,
)
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

URL = "https://github.com/smartbugs/smartbugs-curated"

# DASP 10 categories of the dataset mapped to the scanner's classes.
CATEGORY_MAP: dict[str, VulnerabilityClass] = {
    "access_control": VulnerabilityClass.ACCESS_CONTROL,
    "arithmetic": VulnerabilityClass.ARITHMETIC,
    "bad_randomness": VulnerabilityClass.RANDOMNESS_TIME,
    "denial_of_service": VulnerabilityClass.DENIAL_OF_SERVICE,
    "front_running": VulnerabilityClass.FRONT_RUNNING,
    "other": VulnerabilityClass.OTHER,
    "reentrancy": VulnerabilityClass.REENTRANCY,
    "short_addresses": VulnerabilityClass.OTHER,
    "time_manipulation": VulnerabilityClass.RANDOMNESS_TIME,
    "unchecked_low_level_calls": VulnerabilityClass.UNCHECKED_CALL,
}

# Contracts are older than the dataset; its release is an upper bound for every sample.
RELEASE_DATE = date(2019, 10, 1)
DATE_BASIS = "upper bound: dataset release (arXiv 1910.10601)"


class SmartBugsCuratedSource:
    def __init__(self, root: Path) -> None:
        self._root = root

    def revision(self) -> SourceRevision:
        return SourceRevision("smartbugs-curated", URL, head_commit(self._root))

    def load(self) -> tuple[BenchmarkSample, ...]:
        entries = json.loads((self._root / "vulnerabilities.json").read_text(encoding="utf-8"))
        samples = []
        for entry in sorted(entries, key=lambda e: e["path"]):
            rel = PurePosixPath(entry["path"])
            folder = rel.parent.name
            name = rel.name
            text = (self._root / rel).read_text(encoding="utf-8", errors="replace")
            labels = tuple(
                GroundTruthLabel(
                    file=name,
                    lines=tuple(sorted(v["lines"])),
                    category=CATEGORY_MAP[v["category"]],
                    source_category=v["category"],
                )
                for v in entry["vulnerabilities"]
            )
            key = f"sb:{folder}/{rel.stem}"
            samples.append(
                BenchmarkSample(
                    id=f"{key}:{SampleVariant.ORIGINAL}",
                    layer=DatasetLayer.L1_SMARTBUGS,
                    variant=SampleVariant.ORIGINAL,
                    group=key,
                    source="smartbugs-curated",
                    original_id=str(rel),
                    files=(SourceFile(name, text),),
                    main_path=name,
                    labels=labels,
                    label_origin=LabelOrigin.HUMAN,
                    category=CATEGORY_MAP[folder],
                    source_date=RELEASE_DATE,
                    date_basis=DATE_BASIS,
                )
            )
        return tuple(samples)

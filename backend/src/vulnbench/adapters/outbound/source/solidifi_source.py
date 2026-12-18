"""SolidiFI benchmark (Ghaleb and Pattabiraman, ISSTA 2020): bugs injected into 50 contracts.

Each bug type folder holds `buggy_N.sol` and `BugLog_N.csv` (`loc,length,bug type,approach`);
`loc` is the 1-based first line of an injected snippet and `length` its number of lines. The
`bug type` column is badly encoded in the files, so the folder name gives the type. File N in
every folder is built on the same base contract N, hence `group`.
"""

import csv
import io
from datetime import date
from pathlib import Path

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

URL = "https://github.com/smartbugs/SolidiFI-benchmark"

CATEGORY_MAP: dict[str, VulnerabilityClass] = {
    "Overflow-Underflow": VulnerabilityClass.ARITHMETIC,
    "Re-entrancy": VulnerabilityClass.REENTRANCY,
    "TOD": VulnerabilityClass.FRONT_RUNNING,
    "Timestamp-Dependency": VulnerabilityClass.RANDOMNESS_TIME,
    # Injected as `function f() payable public { msg.sender.transfer(1 ether); }`: anyone can
    # withdraw Ether (SWC-105, unprotected withdrawal), so access control, not a return value.
    "Unchecked-Send": VulnerabilityClass.ACCESS_CONTROL,
    "Unhandled-Exceptions": VulnerabilityClass.UNCHECKED_CALL,
    "tx.origin": VulnerabilityClass.TX_ORIGIN,
}

RELEASE_DATE = date(2020, 6, 1)
DATE_BASIS = "upper bound: benchmark repository release"


class SolidiFiSource:
    def __init__(self, root: Path) -> None:
        self._root = root

    def revision(self) -> SourceRevision:
        return SourceRevision("SolidiFI-benchmark", URL, head_commit(self._root))

    def load(self) -> tuple[BenchmarkSample, ...]:
        samples = []
        base = self._root / "buggy_contracts"
        for bug_type in sorted(CATEGORY_MAP):
            folder = base / bug_type
            for code_path in sorted(folder.glob("buggy_*.sol"), key=_number):
                number = _number(code_path)
                text = code_path.read_text(encoding="utf-8", errors="replace")
                name = code_path.name
                labels = tuple(
                    GroundTruthLabel(
                        file=name,
                        lines=tuple(range(loc, loc + length)),
                        category=CATEGORY_MAP[bug_type],
                        source_category=bug_type,
                    )
                    for loc, length in _bug_log(folder / f"BugLog_{number}.csv")
                )
                key = f"solidifi:{bug_type}/buggy_{number}"
                samples.append(
                    BenchmarkSample(
                        id=f"{key}:{SampleVariant.ORIGINAL}",
                        layer=DatasetLayer.L2_SOLIDIFI,
                        variant=SampleVariant.ORIGINAL,
                        group=f"solidifi:base-{number}",
                        source="SolidiFI-benchmark",
                        original_id=f"buggy_contracts/{bug_type}/{name}",
                        files=(SourceFile(name, text),),
                        main_path=name,
                        labels=labels,
                        label_origin=LabelOrigin.INJECTED,
                        category=CATEGORY_MAP[bug_type],
                        source_date=RELEASE_DATE,
                        date_basis=DATE_BASIS,
                    )
                )
        return tuple(samples)


def _number(path: Path) -> int:
    return int(path.stem.rsplit("_", 1)[1])


def _bug_log(path: Path) -> list[tuple[int, int]]:
    rows = csv.reader(io.StringIO(path.read_text(encoding="utf-8", errors="replace")))
    next(rows, None)  # header
    return [(int(row[0]), int(row[1])) for row in rows if row and row[0].strip()]

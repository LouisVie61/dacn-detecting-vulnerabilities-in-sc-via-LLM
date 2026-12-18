"""Mix the unmatched findings of several runs into one shuffled sheet with no config names,
plus a separate key to join the grades back."""

import random

from vulnbench.application.dto.benchmark import GradeSheetReport, GradeSheetRequest
from vulnbench.application.ports.outbound.grading_store_port import GradingSheet, GradingStorePort
from vulnbench.domain.services.grading_sample import Row, blind, sample_rows, shows_file

_SHEET = (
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
)
_KEY = ("grade_id", "run_name", "config", "sample_id", "scan_id", "finding_id")


class BuildGradeSheet:
    def __init__(self, grading: GradingStorePort) -> None:
        self._grading = grading

    def execute(self, request: GradeSheetRequest) -> GradeSheetReport:
        """No sample id, and no file name where it can name the labeled bug (SmartBugs files
        such as `reentrancy_bonus.sol`); those stay in the key. Same seed, same sheet."""
        rows: list[Row] = [r for run in request.runs for r in self._grading.candidates(run)]
        rng = random.Random(request.seed)
        design: dict[str, object] | None = None
        if request.sample is not None:
            rows, picks = sample_rows(rows, request.sample, rng)
            design = {"seed": request.seed, "size": request.sample, "runs": list(request.runs)}
            design.update(picks)
        rng.shuffle(rows)
        sheet: list[tuple[object, ...]] = []
        key: list[tuple[object, ...]] = []
        for i, r in enumerate(rows, start=1):
            gid = f"G{i:04d}"
            sheet.append(
                (
                    gid,
                    r["file"] if shows_file(r) else "main contract",
                    f"{r['line_start']}-{r['line_end']}",
                    r["category"],
                    r["severity"],
                    r["title"],
                    blind(str(r["explanation"]), r),
                    r["excerpt"],
                    "",
                    "",
                )
            )
            key.append((gid, *(r[c] for c in _KEY[1:])))
        location = self._grading.save(
            request.name, GradingSheet(_SHEET, tuple(sheet), _KEY, tuple(key), design)
        )
        return GradeSheetReport(len(rows), location.sheet, location.key)

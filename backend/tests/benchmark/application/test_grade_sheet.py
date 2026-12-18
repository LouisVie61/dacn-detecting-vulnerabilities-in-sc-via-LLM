from collections.abc import Mapping, Sequence

from vulnbench.application.dto.grading import GradeSheetRequest
from vulnbench.application.ports.outbound.grading_store_port import GradingSheet, SheetLocation
from vulnbench.application.usecases.grading.build_grade_sheet import BuildGradeSheet
from vulnbench.application.usecases.grading.read_grades import ReadGrades


def _row(
    i: int, run: str, layer: str = "L1-smartbugs", variant: str = "clean"
) -> dict[str, object]:
    return {
        "run_name": run,
        "config": "C2a-v2",
        "sample_id": f"s{i}:{variant}",
        "scan_id": f"scan{i}",
        "finding_id": f"F-{i:02d}",
        "file": "reentrancy_bonus.sol",
        "line_start": 1,
        "line_end": 2,
        "category": "reentrancy",
        "severity": "high",
        "title": "t",
        "explanation": "reentrancy_bonus.sol is unsafe",
        "excerpt": "1 | x",
        "layer": layer,
        "variant": variant,
    }


class FakeGrading:
    def __init__(self, rows: Sequence[Mapping[str, object]]) -> None:
        self.rows = rows
        self.saved: GradingSheet | None = None
        self.graded: tuple[list[dict[str, str]], list[dict[str, str]]] = ([], [])

    def candidates(self, run: str) -> Sequence[Mapping[str, object]]:
        return [r for r in self.rows if r["run_name"] == run]

    def save(self, name: str, sheet: GradingSheet) -> SheetLocation:
        self.saved = sheet
        return SheetLocation("sheet.csv", "key.csv")

    def load_graded(
        self, folder: str
    ) -> tuple[Sequence[Mapping[str, str]], Sequence[Mapping[str, str]]]:
        return self.graded


def test_sheet_is_blind_and_reproducible() -> None:
    rows = [_row(1, "a"), _row(2, "b", layer="L3-c4")]
    first, second = FakeGrading(rows), FakeGrading(rows)
    request = GradeSheetRequest(("a", "b"), "n", seed=5)
    BuildGradeSheet(first).execute(request)
    BuildGradeSheet(second).execute(request)
    assert first.saved == second.saved
    assert first.saved is not None
    shown = {r[1]: r[6] for r in first.saved.rows}
    assert shown["main contract"] == "main.sol is unsafe"
    assert "reentrancy_bonus.sol" in shown  # multi-file layer keeps the name
    assert "C2a-v2" not in str(first.saved.rows)


def test_sample_leaves_out_original_when_clean_twin_is_there() -> None:
    clean = _row(1, "a")
    original = {**_row(1, "a", variant="original"), "finding_id": "F-99"}
    store = FakeGrading([clean, original])
    report = BuildGradeSheet(store).execute(GradeSheetRequest(("a",), "n", sample=2))
    assert report.findings == 1
    assert store.saved is not None and store.saved.design is not None


def test_read_grades_keeps_only_clear_verdicts_of_the_run() -> None:
    store = FakeGrading([])
    keys = [
        {"grade_id": g, "run_name": r, "sample_id": s, "finding_id": "F-01"}
        for g, r, s in (("G1", "a", "s1"), ("G2", "a", "s2"), ("G3", "b", "s3"))
    ]
    sheet = [
        {"grade_id": "G1", "verdict": "real"},
        {"grade_id": "G2", "verdict": ""},
        {"grade_id": "G3", "verdict": "real"},
    ]
    store.graded = (keys, sheet)
    assert ReadGrades(store).execute(["folder"], "a") == {("s1", "F-01"): True}

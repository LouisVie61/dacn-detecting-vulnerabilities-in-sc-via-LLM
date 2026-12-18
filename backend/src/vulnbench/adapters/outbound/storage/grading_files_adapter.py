"""Grading sheets as files under the benchmark output directory: CSV for the grader and the
key, JSON for the sample design."""

import csv
import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from vulnbench.application.ports.outbound.grading_store_port import (
    GradingSheet,
    RunNotScored,
    SheetLocation,
)


class LocalFsGradingStore:
    def __init__(self, output_dir: Path) -> None:
        self._dir = output_dir

    def candidates(self, run: str) -> Sequence[Mapping[str, object]]:
        path = self._dir / run / "to-grade.json"
        if not path.is_file():
            raise RunNotScored(f"Score {run} first: {path} is missing")
        info = json.loads((self._dir / run / "summary.json").read_text(encoding="utf-8"))
        return [
            {**item, "run_name": run, "config": info["config"]}
            for item in json.loads(path.read_text(encoding="utf-8"))
        ]

    def save(self, name: str, sheet: GradingSheet) -> SheetLocation:
        out = self._dir / "grading" / name
        out.mkdir(parents=True, exist_ok=True)
        if sheet.design is not None:
            (out / "sample.json").write_text(
                json.dumps(dict(sheet.design), indent=1), encoding="utf-8"
            )
        with (
            (out / "sheet.csv").open("w", newline="", encoding="utf-8") as fs,
            (out / "key.csv").open("w", newline="", encoding="utf-8") as fk,
        ):
            ws, wk = csv.writer(fs), csv.writer(fk)
            ws.writerow(sheet.columns)
            wk.writerow(sheet.key_columns)
            ws.writerows(sheet.rows)
            wk.writerows(sheet.key_rows)
        return SheetLocation(str(out / "sheet.csv"), str(out / "key.csv"))

    def load_graded(
        self, folder: str
    ) -> tuple[Sequence[Mapping[str, str]], Sequence[Mapping[str, str]]]:
        root = Path(folder)
        with (root / "key.csv").open(encoding="utf-8", newline="") as fk:
            keys = list(csv.DictReader(fk))
        with (root / "sheet.csv").open(encoding="utf-8-sig", newline="") as fs:
            sheet = list(csv.DictReader(fs))
        return keys, sheet

"""Read the human verdicts of one run back from graded sheets."""

from collections.abc import Sequence

from vulnbench.application.ports.outbound.grading_store_port import GradingStorePort
from vulnbench.domain.services.grading_sample import run_verdicts


class ReadGrades:
    def __init__(self, grading: GradingStorePort) -> None:
        self._grading = grading

    def execute(self, folders: Sequence[str], run: str) -> dict[tuple[str, str], bool]:
        """(sample id, finding id) -> True real issue / False false alarm. Later folders win."""
        verdicts: dict[tuple[str, str], bool] = {}
        for folder in folders:
            keys, sheet = self._grading.load_graded(folder)
            verdicts.update(run_verdicts(keys, sheet, run))
        return verdicts

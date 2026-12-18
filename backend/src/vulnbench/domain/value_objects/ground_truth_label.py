from dataclasses import dataclass

from vulnbench.domain.errors import InvalidBenchmarkSample
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass


@dataclass(frozen=True, slots=True)
class GroundTruthLabel:
    """One known vulnerability: the lines that show it, and its class.

    It counts as detected when a finding touches any of `lines` (within the matching tolerance).
    `source_category` keeps the dataset's own name for the class, for the mapping table.
    """

    file: str
    lines: tuple[int, ...]
    category: VulnerabilityClass
    source_category: str

    def __post_init__(self) -> None:
        if not self.lines or min(self.lines) < 1:
            raise InvalidBenchmarkSample(f"Label in {self.file} needs line numbers from 1")

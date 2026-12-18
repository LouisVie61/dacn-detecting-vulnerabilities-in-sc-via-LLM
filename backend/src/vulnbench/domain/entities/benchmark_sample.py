from dataclasses import dataclass
from datetime import date

from vulnbench.domain.errors import InvalidBenchmarkSample
from vulnbench.domain.value_objects.dataset_layer import (
    DatasetLayer,
    LabelOrigin,
    SampleVariant,
)
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle, SourceFile


@dataclass(frozen=True, slots=True)
class BenchmarkSample:
    """One unit the scanner is run on, with its known vulnerabilities.

    `group` ties together samples that share code (two variants of one contract, SolidiFI files
    built on the same base contract); dev and test never share a group.
    `category` is the stratum used for sampling: the main class of the sample.
    """

    id: str
    layer: DatasetLayer
    variant: SampleVariant
    group: str
    source: str
    original_id: str
    files: tuple[SourceFile, ...]
    main_path: str
    labels: tuple[GroundTruthLabel, ...]
    label_origin: LabelOrigin
    category: VulnerabilityClass
    source_date: date
    date_basis: str
    # Lines known to be safe (the fixed twin of an injected bug): a finding of the same class
    # there is a false alarm. Not labels: they never count toward recall.
    decoys: tuple[GroundTruthLabel, ...] = ()

    def __post_init__(self) -> None:
        bundle = self.bundle()
        for label in (*self.labels, *self.decoys):
            source = bundle.file(label.file)
            if source is None:
                raise InvalidBenchmarkSample(f"{self.id}: label points to missing {label.file}")
            if max(label.lines) > len(source.content.splitlines()):
                raise InvalidBenchmarkSample(f"{self.id}: label line beyond end of {label.file}")

    def bundle(self) -> CodeBundle:
        return CodeBundle(self.files, self.main_path)

    @property
    def loc(self) -> int:
        """Non-blank lines over all files."""
        return sum(1 for f in self.files for line in f.content.splitlines() if line.strip())

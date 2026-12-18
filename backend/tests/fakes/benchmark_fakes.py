"""In-memory stand-ins for the evaluation ports."""

from dataclasses import replace
from datetime import date

from vulnbench.application.dto.dataset import BenchmarkManifest
from vulnbench.application.ports.outbound.benchmark_checkpoint_port import (
    BenchmarkRunInfo,
    SampleCheckpoint,
)
from vulnbench.application.ports.outbound.quota_budget_port import QuotaUsage
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.value_objects.dataset_layer import (
    DatasetLayer,
    LabelOrigin,
    SampleVariant,
)
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.source.code_bundle import SourceFile


def make_sample(
    key: str,
    *,
    group: str | None = None,
    layer: DatasetLayer = DatasetLayer.L1_SMARTBUGS,
    category: VulnerabilityClass = VulnerabilityClass.REENTRANCY,
    source_category: str = "reentrancy",
    content: str = "contract A {\n  function f() public {}\n}\n",
    label_lines: tuple[int, ...] = (2,),
) -> BenchmarkSample:
    return BenchmarkSample(
        id=f"{key}:original",
        layer=layer,
        variant=SampleVariant.ORIGINAL,
        group=group or key,
        source="fake",
        original_id=key,
        files=(SourceFile("A.sol", content),),
        main_path="A.sol",
        labels=(GroundTruthLabel("A.sol", label_lines, category, source_category),),
        label_origin=LabelOrigin.HUMAN,
        category=category,
        source_date=date(2020, 1, 1),
        date_basis="test",
    )


class MemoryManifestStore:
    def __init__(self) -> None:
        self.saved: dict[str, BenchmarkManifest] = {}

    def save(self, manifest: BenchmarkManifest) -> str:
        if manifest.name in self.saved:
            raise FileExistsError(manifest.name)
        self.saved[manifest.name] = manifest
        return f"sha-{manifest.name}"

    def load(self, name: str) -> BenchmarkManifest:
        return self.saved[name]

    def digest(self, name: str) -> str:
        if name not in self.saved:
            raise KeyError(name)
        return f"sha-{name}"


class MemoryCheckpoints:
    def __init__(self) -> None:
        self.runs: dict[str, BenchmarkRunInfo] = {}
        self.samples: dict[tuple[str, str], SampleCheckpoint] = {}

    def get_run(self, run_name: str) -> BenchmarkRunInfo | None:
        return self.runs.get(run_name)

    def save_run(self, info: BenchmarkRunInfo) -> None:
        self.runs[info.run_name] = info

    def get(self, run_name: str, sample_id: str) -> SampleCheckpoint | None:
        return self.samples.get((run_name, sample_id))

    def save(self, checkpoint: SampleCheckpoint) -> None:
        self.samples[(checkpoint.run_name, checkpoint.sample_id)] = checkpoint

    def list(self, run_name: str) -> tuple[SampleCheckpoint, ...]:
        return tuple(v for (r, _), v in sorted(self.samples.items()) if r == run_name)


class MemoryBudget:
    def __init__(self) -> None:
        self.usage: dict[str, QuotaUsage] = {}

    def today(self, model: str) -> QuotaUsage:
        return self.usage.get(model, QuotaUsage())

    def record(self, model: str, input_tokens: int, output_tokens: int, requests: int = 1) -> None:
        u = self.today(model)
        self.usage[model] = replace(
            u,
            calls=u.calls + requests,
            input_tokens=u.input_tokens + input_tokens,
            output_tokens=u.output_tokens + output_tokens,
        )

    def mark_exhausted(self, model: str) -> None:
        self.usage[model] = replace(self.today(model), exhausted=True)

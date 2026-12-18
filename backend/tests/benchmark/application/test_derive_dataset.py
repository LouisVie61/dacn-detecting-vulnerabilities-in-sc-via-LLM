from dataclasses import replace
from datetime import UTC, datetime

from fakes import FakeCompiler
from fakes.benchmark_fakes import MemoryManifestStore, make_sample
from vulnbench.application.dto.dataset import (
    BenchmarkManifest,
    BuildDatasetRequest,
    DeriveDatasetRequest,
    ManifestSample,
)
from vulnbench.application.experiments.dataset_plan import DatasetPlan, LayerPlan
from vulnbench.application.usecases.dataset.build_dataset import BuildDataset
from vulnbench.application.usecases.dataset.derive_dataset import DeriveDataset
from vulnbench.domain.value_objects.dataset_layer import (
    CutoffSide,
    DatasetLayer,
    DatasetSplit,
    SampleVariant,
)
from vulnscan.application.ports.outbound.analysis.static_analyzer_port import StaticAnalysisFailed
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass as V
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

T0 = datetime(2026, 11, 16, tzinfo=UTC)


class CrashOn:
    """Static analyzer that cannot run on code containing a marker word."""

    def __init__(self, marker: str) -> None:
        self.marker = marker

    def analyze(self, bundle: CodeBundle) -> list[Finding]:
        if self.marker in bundle.main.content:
            raise StaticAnalysisFailed("internal error")
        return []


def _parent() -> BenchmarkManifest:
    ok = make_sample("ok", content="contract A {\n  f();\n}\n")
    crash = make_sample("crash", content="contract Crash {\n  f();\n}\n")
    send = make_sample(
        "send",
        layer=DatasetLayer.L2_SOLIDIFI,
        category=V.UNCHECKED_CALL,
        source_category="Unchecked-Send",
        content="contract S {\n  f();\n}\n",
    )
    return BenchmarkManifest(
        name="v3",
        plan="p",
        seed=7,
        created_at=T0,
        sources=(),
        samples=tuple(
            ManifestSample(s, split, True, "<100", "0.8.19", {"m": CutoffSide.BEFORE})
            for s, split in (
                (ok, DatasetSplit.TEST),
                (crash, DatasetSplit.DEV),
                (send, DatasetSplit.TEST),
            )
        ),
    )


def test_derive_drops_unanalyzable_relabels_and_keeps_the_rest() -> None:
    store = MemoryManifestStore()
    parent = _parent()
    store.save(parent)
    report = DeriveDataset(FakeCompiler(), CrashOn("Crash"), store, clock=lambda: T0).execute(
        DeriveDatasetRequest(
            parent="v3",
            name="v4",
            require_static_analysis=True,
            relabel={"Unchecked-Send": V.ACCESS_CONTROL},
            variance_subset_size=1,
            note="test",
        )
    )
    child = store.load("v4")
    assert [d.sample_id for d in report.dropped] == ["crash:original"]
    assert report.relabeled_labels == 1
    by_id = {m.sample.id: m for m in child.samples}
    assert set(by_id) == {"ok:original", "send:original"}
    assert by_id["ok:original"].sample == parent.samples[0].sample  # untouched
    assert by_id["ok:original"].split is DatasetSplit.TEST
    send = by_id["send:original"].sample
    assert send.labels[0].category is V.ACCESS_CONTROL and send.category is V.ACCESS_CONTROL
    assert send.labels[0].source_category == "Unchecked-Send"
    assert sum(m.variance_subset for m in child.samples) == 1
    assert child.derivation is not None
    assert child.derivation["parent"] == "v3" and child.derivation["relabeled_labels"] == 1
    assert child.seed == parent.seed


def test_derive_drops_chosen_ids_and_keeps_the_variance_subset() -> None:
    store = MemoryManifestStore()
    parent = _parent()
    store.save(
        replace(
            parent,
            samples=tuple(
                replace(m, variance_subset=m.sample.id == "ok:original") for m in parent.samples
            ),
        )
    )
    report = DeriveDataset(FakeCompiler(), CrashOn("Crash"), store, clock=lambda: T0).execute(
        DeriveDatasetRequest(
            parent="v3",
            name="v5",
            require_static_analysis=False,
            relabel={},
            variance_subset_size=1,
            note="too large for the free tier",
            drop_ids=("crash:original",),
            keep_variance_subset=True,
        )
    )
    child = store.load("v5")
    assert [d.sample_id for d in report.dropped] == ["crash:original"]
    assert {m.sample.id for m in child.samples} == {"ok:original", "send:original"}
    assert [m.sample.id for m in child.samples if m.variance_subset] == ["ok:original"]


def test_derive_refuses_to_drop_an_unknown_id() -> None:
    store = MemoryManifestStore()
    store.save(_parent())
    try:
        DeriveDataset(FakeCompiler(), CrashOn("Crash"), store, clock=lambda: T0).execute(
            DeriveDatasetRequest("v3", "v5", False, {}, 1, drop_ids=("nope:original",))
        )
    except ValueError as exc:
        assert "nope:original" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_build_drops_candidates_the_analyzer_cannot_run_on() -> None:
    class Source:
        def revision(self):  # type: ignore[no-untyped-def]
            from vulnbench.application.dto.dataset import SourceRevision

            return SourceRevision("fake", "u", "c")

        def load(self):  # type: ignore[no-untyped-def]
            return (
                make_sample("a", content="contract A {\n  f();\n}\n"),
                make_sample("b", content="contract Crash {\n  f();\n}\n"),
            )

    plan = DatasetPlan(
        name="t",
        seed=1,
        dev_share=0.0,
        variance_subset_size=0,
        near_duplicate_threshold=0.99,
        buffer_months=1,
        layers=(LayerPlan(DatasetLayer.L1_SMARTBUGS, (SampleVariant.ORIGINAL,), None, r"(?!)"),),
        model_cutoffs={},
    )
    store = MemoryManifestStore()
    report = BuildDataset(
        [Source()], FakeCompiler(), store, analyzer=CrashOn("Crash"), clock=lambda: T0
    ).execute(BuildDatasetRequest(plan, "v1"))
    assert [d.sample_id for d in report.dropped] == ["b:original"]
    assert "static analyzer cannot run" in report.dropped[0].reason
    assert [m.sample.id for m in store.load("v1").samples] == ["a:original"]


def test_manifest_store_keeps_the_derivation(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from vulnbench.adapters.outbound.storage.manifest_store_adapter import LocalFsManifestStore

    store = LocalFsManifestStore(tmp_path / "m", tmp_path / "p")
    manifest = replace(_parent(), derivation={"parent": "v2", "dropped": [], "note": "x"})
    store.save(manifest)
    assert store.load("v3").derivation == {"parent": "v2", "dropped": [], "note": "x"}

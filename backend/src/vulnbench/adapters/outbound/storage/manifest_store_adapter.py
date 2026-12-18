"""Frozen datasets on disk.

The manifest (metadata, labels, sha256 of every file) is a JSON file meant to be committed; the
sample code goes to a private, git-ignored folder. Loading checks every file against its sha256,
so a changed sample is caught before it is scanned or scored.
"""

import hashlib
import json
import os
from datetime import date, datetime
from pathlib import Path
from typing import Any

from vulnbench.application.dto.benchmark import BenchmarkManifest, ManifestSample, SourceRevision
from vulnbench.application.ports.outbound.manifest_store_port import (
    ManifestIntegrityError,
)
from vulnbench.domain.entities.benchmark_sample import BenchmarkSample
from vulnbench.domain.value_objects.dataset_layer import (
    CutoffSide,
    DatasetLayer,
    DatasetSplit,
    LabelOrigin,
    SampleVariant,
)
from vulnbench.domain.value_objects.ground_truth_label import GroundTruthLabel
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

FORMAT_VERSION = 1


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _folder(sample_id: str) -> str:
    """Folder for one sample's files. Long ids (Code4rena paths) get a short hashed name so the
    stored path stays well under the Windows limit; L1/L2 ids are short and keep their name."""
    name = sample_id.replace(":", "__").replace("/", "__")
    if len(name) <= 60:
        return name
    return f"{name[:40]}_{hashlib.sha256(sample_id.encode()).hexdigest()[:10]}"


def _os_path(path: Path) -> Path:
    """On Windows, the extended-length form, for deep bundle paths (`@openzeppelin/...`)."""
    return Path("\\\\?\\" + str(path.resolve())) if os.name == "nt" else path


class LocalFsManifestStore:
    def __init__(self, manifests_dir: Path, samples_dir: Path) -> None:
        self._manifests = manifests_dir
        self._samples = samples_dir

    def _manifest_path(self, name: str) -> Path:
        if not name or "/" in name or "\\" in name or name.startswith("."):
            raise ValueError(f"Invalid manifest name: {name!r}")
        return self._manifests / f"{name}.json"

    def save(self, manifest: BenchmarkManifest) -> str:
        path = self._manifest_path(manifest.name)
        root = self._samples / manifest.name
        if path.exists() or root.exists():
            raise FileExistsError(
                f"Manifest {manifest.name!r} exists; frozen data is not rewritten"
            )
        samples = []
        for item in manifest.samples:
            files = []
            for f in item.sample.files:
                data = f.content.encode("utf-8")
                stored = f"{manifest.name}/{_folder(item.sample.id)}/{f.path}"
                target = _os_path(self._samples / stored)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                files.append({"path": f.path, "sha256": _sha256(data), "stored_as": stored})
            samples.append(_sample_json(item, files))
        document = {
            "format": FORMAT_VERSION,
            "name": manifest.name,
            "plan": manifest.plan,
            "seed": manifest.seed,
            "created_at": manifest.created_at.isoformat(),
            "sources": [
                {"name": s.name, "url": s.url, "commit": s.commit} for s in manifest.sources
            ],
            **({"derivation": dict(manifest.derivation)} if manifest.derivation else {}),
            "samples": samples,
        }
        data = (json.dumps(document, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return _sha256(data)

    def digest(self, name: str) -> str:
        path = self._manifest_path(name)
        if not path.is_file():
            raise KeyError(name)
        return _sha256(path.read_bytes())

    def load(self, name: str) -> BenchmarkManifest:
        path = self._manifest_path(name)
        if not path.is_file():
            raise KeyError(name)
        document = json.loads(path.read_text(encoding="utf-8"))
        samples = tuple(self._load_sample(s) for s in document["samples"])
        return BenchmarkManifest(
            name=document["name"],
            plan=document["plan"],
            seed=document["seed"],
            created_at=datetime.fromisoformat(document["created_at"]),
            sources=tuple(SourceRevision(**s) for s in document["sources"]),
            samples=samples,
            derivation=document.get("derivation"),
        )

    def _load_sample(self, raw: dict[str, Any]) -> ManifestSample:
        files = []
        for f in raw["files"]:
            target = _os_path(self._samples / f["stored_as"])
            if not target.is_file():
                raise ManifestIntegrityError(f"{raw['id']}: missing {target}")
            data = target.read_bytes()
            if _sha256(data) != f["sha256"]:
                raise ManifestIntegrityError(f"{raw['id']}: {f['path']} changed since freezing")
            files.append(SourceFile(f["path"], data.decode("utf-8")))
        sample = BenchmarkSample(
            id=raw["id"],
            layer=DatasetLayer(raw["layer"]),
            variant=SampleVariant(raw["variant"]),
            group=raw["group"],
            source=raw["source"],
            original_id=raw["original_id"],
            files=tuple(files),
            main_path=raw["main_path"],
            labels=tuple(_label(lbl) for lbl in raw["labels"]),
            label_origin=LabelOrigin(raw["label_origin"]),
            category=VulnerabilityClass(raw["category"]),
            source_date=date.fromisoformat(raw["source_date"]),
            date_basis=raw["date_basis"],
            decoys=tuple(_label(lbl) for lbl in raw.get("decoys", [])),
        )
        return ManifestSample(
            sample=sample,
            split=DatasetSplit(raw["split"]),
            variance_subset=raw["variance_subset"],
            loc_bucket=raw["loc_bucket"],
            compiler_version=raw["compiler_version"],
            cutoff={model: CutoffSide(side) for model, side in raw["cutoff"].items()},
            renamed=dict(raw["renamed"]),
            near_duplicate_of=raw["near_duplicate_of"],
        )


def _label(raw: dict[str, Any]) -> GroundTruthLabel:
    return GroundTruthLabel(
        file=raw["file"],
        lines=tuple(raw["lines"]),
        category=VulnerabilityClass(raw["category"]),
        source_category=raw["source_category"],
    )


def _label_json(lbl: GroundTruthLabel) -> dict[str, Any]:
    return {
        "file": lbl.file,
        "lines": list(lbl.lines),
        "category": lbl.category.value,
        "source_category": lbl.source_category,
    }


def _sample_json(item: ManifestSample, files: list[dict[str, str]]) -> dict[str, Any]:
    s = item.sample
    extra = {"decoys": [_label_json(d) for d in s.decoys]} if s.decoys else {}
    return {
        "id": s.id,
        "layer": s.layer.value,
        "variant": s.variant.value,
        "group": s.group,
        "source": s.source,
        "original_id": s.original_id,
        "main_path": s.main_path,
        "label_origin": s.label_origin.value,
        "category": s.category.value,
        "source_date": s.source_date.isoformat(),
        "date_basis": s.date_basis,
        "split": item.split.value,
        "variance_subset": item.variance_subset,
        "loc": s.loc,
        "loc_bucket": item.loc_bucket,
        "compiler_version": item.compiler_version,
        "cutoff": {model: side.value for model, side in item.cutoff.items()},
        "renamed": dict(item.renamed),
        "near_duplicate_of": item.near_duplicate_of,
        "files": files,
        "labels": [_label_json(lbl) for lbl in s.labels],
        **extra,
    }

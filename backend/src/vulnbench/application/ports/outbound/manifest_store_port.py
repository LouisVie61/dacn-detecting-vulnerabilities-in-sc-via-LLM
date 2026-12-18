from typing import Protocol

from vulnbench.application.dto.benchmark import BenchmarkManifest


class ManifestIntegrityError(Exception):
    """A stored sample no longer matches the sha256 recorded in its manifest."""


class ManifestStorePort(Protocol):
    """Frozen datasets: metadata plus the code of every sample."""

    def save(self, manifest: BenchmarkManifest) -> str:
        """Store the manifest and sample code; refuse to overwrite. Returns the manifest sha256."""
        ...

    def load(self, name: str) -> BenchmarkManifest:
        """Raises `KeyError` if unknown, `ManifestIntegrityError` if a file changed."""
        ...

    def digest(self, name: str) -> str:
        """sha256 of the stored manifest file."""
        ...

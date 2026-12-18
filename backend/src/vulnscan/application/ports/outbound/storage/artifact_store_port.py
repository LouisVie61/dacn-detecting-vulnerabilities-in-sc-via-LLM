from typing import Protocol


class ArtifactStorePort(Protocol):
    """Blob store: inputs by hash, generated reports, run logs."""

    def put(self, key: str, data: bytes) -> None: ...

    def get(self, key: str) -> bytes | None: ...

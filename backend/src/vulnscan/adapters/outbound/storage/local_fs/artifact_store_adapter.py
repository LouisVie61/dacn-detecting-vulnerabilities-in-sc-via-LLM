import os
import tempfile
from pathlib import Path, PurePosixPath


class InvalidArtifactKey(ValueError):
    pass


class LocalFsArtifactStore:
    """Each key is a file under `root`. Keys use `/` and must not escape `root`."""

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        pure = PurePosixPath(key)
        if not key or pure.is_absolute() or ".." in pure.parts or "\\" in key or ":" in key:
            raise InvalidArtifactKey(f"Invalid key: {key!r}")
        path = (self._root / pure).resolve()
        if not path.is_relative_to(self._root):
            raise InvalidArtifactKey(f"Key escapes the store: {key!r}")
        return path

    def put(self, key: str, data: bytes) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def get(self, key: str) -> bytes | None:
        path = self._path(key)
        return path.read_bytes() if path.is_file() else None

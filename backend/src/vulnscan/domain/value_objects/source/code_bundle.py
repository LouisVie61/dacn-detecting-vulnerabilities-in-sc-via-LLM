import hashlib
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from vulnscan.domain.errors import InvalidCodeBundle


@dataclass(frozen=True, slots=True)
class SourceFile:
    """A Solidity file in the input. `path` is a relative path using `/`."""

    path: str
    content: str

    def lines(self) -> list[str]:
        return self.content.splitlines()


def _check_relative_path(path: str) -> None:
    pure = PurePosixPath(path)
    if not path or pure.is_absolute() or ".." in pure.parts or "\\" in path or ":" in path:
        raise InvalidCodeBundle(f"Invalid path: {path!r}")


@dataclass(frozen=True, slots=True)
class CodeBundle:
    """All code of one scan: one or more files, one of which is the main file."""

    files: tuple[SourceFile, ...]
    main_path: str

    def __post_init__(self) -> None:
        if not self.files:
            raise InvalidCodeBundle("Input contains no files")
        paths = [f.path for f in self.files]
        for p in paths:
            _check_relative_path(p)
        if len(set(paths)) != len(paths):
            raise InvalidCodeBundle("Two files share the same path")
        if self.main_path not in paths:
            raise InvalidCodeBundle(f"Main file {self.main_path!r} is not in the input")

    @property
    def main(self) -> SourceFile:
        found = self.file(self.main_path)
        assert found is not None  # guaranteed by __post_init__
        return found

    def file(self, path: str) -> SourceFile | None:
        return next((f for f in self.files if f.path == path), None)

    def content_hash(self) -> str:
        """sha256 over all files, sorted by path; storage key and reproducibility check."""
        digest = hashlib.sha256()
        for f in sorted(self.files, key=lambda x: x.path):
            digest.update(f.path.encode())
            digest.update(b"\0")
            digest.update(f.content.encode())
            digest.update(b"\0")
        return digest.hexdigest()

    def with_file_content(self, path: str, content: str) -> "CodeBundle":
        if self.file(path) is None:
            raise InvalidCodeBundle(f"No file {path!r} to replace")
        files = tuple(replace(f, content=content) if f.path == path else f for f in self.files)
        return replace(self, files=files)

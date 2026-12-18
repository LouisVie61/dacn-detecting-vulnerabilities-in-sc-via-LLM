"""Collect a Solidity file and everything it imports from a cloned project, as one bundle.

Each file gets a *bundle path*, the name solc will see. Files of the project keep their path
relative to the project root; a non-relative import (`@openzeppelin/...`, `forge-std/...`) keeps
its import text as the bundle path, and its own relative imports stay relative to that. Written
to a temp folder and compiled from that folder, the bundle needs no remappings (checked on solc
0.5.17, 0.6.12, 0.7.6 and 0.8.20).

Non-relative imports are found through, in order: the project's remappings (`remappings.txt`,
`foundry.toml`), the project root, `node_modules` of the project and the repository,
Foundry-style `lib/<name>/{src,contracts,}` folders, then extra dependency roots (packages
fetched separately for projects that need `npm install`).
"""

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

_IMPORT = re.compile(
    r"""^\s*import\s+(?:[^"';]*?\bfrom\s+)?["']([^"']+)["']""",
    re.MULTILINE,
)
_PROJECT_MARKERS = (
    "foundry.toml",
    "remappings.txt",
    "hardhat.config.ts",
    "hardhat.config.js",
    "package.json",
)
_OZ = (
    ("@openzeppelin/contracts-upgradeable/", "openzeppelin-contracts-upgradeable/contracts/"),
    ("@openzeppelin/contracts/", "openzeppelin-contracts/contracts/"),
)


def imports_of(source: str) -> list[str]:
    return _IMPORT.findall(_strip_comments(source))


def _strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), source, flags=re.S)
    return re.sub(r"//[^\n]*", "", source)


def _normalize(path: PurePosixPath) -> str | None:
    parts: list[str] = []
    for part in path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts) if parts else None


def project_root(repo: Path, file: Path) -> Path:
    """Nearest folder above `file` (inside `repo`) holding a build configuration."""
    current = file.parent
    repo = repo.resolve()
    while True:
        if any((current / marker).is_file() for marker in _PROJECT_MARKERS):
            return current
        if current.resolve() == repo or current.parent == current:
            return repo
        current = current.parent


def read_remappings(root: Path) -> list[tuple[str, str]]:
    """(prefix, target relative to root), longest prefix first; context prefixes are ignored."""
    entries: list[str] = []
    txt = root / "remappings.txt"
    if txt.is_file():
        entries += txt.read_text(encoding="utf-8", errors="replace").splitlines()
    toml = root / "foundry.toml"
    if toml.is_file():
        try:
            config = tomllib.loads(toml.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            config = {}
        for profile in config.get("profile", {}).values():
            if isinstance(profile, dict):
                entries += [str(e) for e in profile.get("remappings", []) or []]
    pairs: list[tuple[str, str]] = []
    for entry in entries:
        entry = entry.strip().strip('"').strip("'")
        if not entry or entry.startswith("#") or "=" not in entry:
            continue
        prefix, target = entry.split("=", 1)
        if ":" in prefix:
            prefix = prefix.split(":", 1)[1]
        pairs.append((prefix.strip(), target.strip()))
    return sorted(pairs, key=lambda p: len(p[0]), reverse=True)


@dataclass
class ClosureResult:
    """`files`: bundle path -> content. `physical`: bundle path -> file on disk.
    `missing`: import texts that could not be found."""

    files: dict[str, str] = field(default_factory=dict)
    physical: dict[str, Path] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)

    def bundle_path_of(self, file: Path) -> str | None:
        target = file.resolve()
        return next((b for b, p in self.physical.items() if p.resolve() == target), None)


class ImportResolver:
    def __init__(self, repo: Path, extra_roots: tuple[Path, ...] = ()) -> None:
        self._repo = repo
        self._extra = extra_roots

    def closure(self, main: Path, max_files: int = 400) -> ClosureResult:
        root = project_root(self._repo, main)
        remaps = read_remappings(root)
        result = ClosureResult()
        main_bundle = self._bundle_path_in_project(root, main)
        queue: list[tuple[str, Path]] = [(main_bundle, main)]
        while queue and len(result.files) < max_files:
            bundle_path, file = queue.pop(0)
            if bundle_path in result.files:
                continue
            text = file.read_text(encoding="utf-8", errors="replace")
            result.files[bundle_path] = text
            result.physical[bundle_path] = file
            for literal in imports_of(text):
                found = self._resolve(literal, bundle_path, file, root, remaps)
                if found is None:
                    result.missing.append(literal)
                else:
                    queue.append(found)
        return result

    def _bundle_path_in_project(self, root: Path, file: Path) -> str:
        try:
            return file.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return file.resolve().relative_to(self._repo.resolve()).as_posix()

    def _resolve(
        self,
        literal: str,
        importer_bundle: str,
        importer: Path,
        root: Path,
        remaps: list[tuple[str, str]],
    ) -> tuple[str, Path] | None:
        if literal.startswith(("./", "../")):
            bundle = _normalize(PurePosixPath(importer_bundle).parent / literal)
            physical = importer.parent / literal
            if bundle is None or not physical.is_file():
                return None
            return bundle, physical.resolve()
        bundle = _normalize(PurePosixPath(literal))
        if bundle is None:
            return None
        for candidate in self._candidates(literal, root, remaps):
            if candidate.is_file():
                inside = self._inside_project(root, candidate)
                return (inside or bundle), candidate.resolve()
        return None

    @staticmethod
    def _inside_project(root: Path, file: Path) -> str | None:
        """Bundle path for a project file reached through a non-relative import, so the same
        file never appears under two names (solc would see duplicate declarations)."""
        try:
            rel = file.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return None
        return None if "node_modules/" in rel or rel.startswith("lib/") else rel

    def _candidates(self, literal: str, root: Path, remaps: list[tuple[str, str]]) -> list[Path]:
        out: list[Path] = []
        for prefix, target in remaps:
            if literal.startswith(prefix):
                out.append(root / (target + literal[len(prefix) :]))
                break
        out.append(root / literal)
        bases = [root, self._repo, *self._extra]
        for base in bases:
            out.append(base / "node_modules" / literal)
        first, _, rest = literal.partition("/")
        for base in (root, self._repo):
            for sub in ("src/", "contracts/", ""):
                out.append(base / "lib" / first / (sub + rest))
            for prefix, folder in _OZ:
                if literal.startswith(prefix):
                    out.append(base / "lib" / (folder + literal[len(prefix) :]))
        for base in self._extra:
            out.append(base / literal)
        return out

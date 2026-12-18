"""Pick the solc version from the main file's `pragma solidity`, install via solc-select if needed.

Supports common forms: `0.8.19`, `=0.8.19`, `^0.8.0`, `~0.8.0`, `>=0.8.0 <0.9.0`, `^0.8`, and `||`.
Tries versions in a fixed order over all solc releases, regardless of which are installed: the
**lowest** satisfying the condition, then the **highest**. The lowest matches the author's
minimum; the highest rescues code written for a newer compiler inside a wide range
(`>=0.4.22 <0.6.0` with 0.5 syntax) and very old pragmas whose lowest builds are pre-release
on some platforms. Same code, same order, same result (reproducibility). The version that
compiled is remembered so the static analyzer uses the same one.
"""

import hashlib
import re
import threading
from collections.abc import Callable, Iterable
from pathlib import Path

Version = tuple[int, int, int]

_PRAGMA = re.compile(r"pragma\s+solidity\s+([^;]+);")
_COMPARATOR = re.compile(r"(\^|~|>=|<=|>|<|=)?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def parse_version(text: str) -> Version:
    major, minor, patch = (int(x) for x in text.split("."))
    return (major, minor, patch)


def pragma_constraint(source: str) -> str | None:
    match = _PRAGMA.search(source)
    return match.group(1).strip() if match else None


def _comparator_ok(version: Version, op: str, target: Version, parts: int) -> bool:
    major, minor, patch = target
    if op == "^":
        if major > 0:
            upper = (major + 1, 0, 0)
        elif minor > 0 or parts < 3:
            upper = (0, minor + 1, 0)
        else:
            upper = (0, 0, patch + 1)
        return target <= version < upper
    if op == "~":
        upper = (major, minor + 1, 0) if parts >= 2 else (major + 1, 0, 0)
        return target <= version < upper
    if op == ">=":
        return version >= target
    if op == ">":
        return version > target
    if op == "<=":
        return version <= target
    if op == "<":
        return version < target
    if parts < 3:  # "0.8" means 0.8.x
        return version[:parts] == target[:parts]
    return version == target


def satisfies(version: Version, constraint: str) -> bool:
    for alternative in constraint.split("||"):
        comparators = list(_COMPARATOR.finditer(alternative))
        if not comparators:
            continue
        ok = True
        for m in comparators:
            parts = sum(1 for g in m.groups()[1:] if g is not None)
            target = (int(m.group(2)), int(m.group(3) or 0), int(m.group(4) or 0))
            if not _comparator_ok(version, m.group(1) or "=", target, parts):
                ok = False
                break
        if ok:
            return True
    return False


def best_version(constraint: str, available: Iterable[str]) -> str | None:
    """Lowest version satisfying the condition."""
    candidates = [v for v in available if satisfies(parse_version(v), constraint)]
    return min(candidates, key=parse_version) if candidates else None


def candidate_versions(constraint: str, available: Iterable[str]) -> list[str]:
    """Versions to try, in order: lowest, then highest (if different)."""
    matching = sorted(
        {v for v in available if satisfies(parse_version(v), constraint)}, key=parse_version
    )
    return matching[:1] + matching[-1:] if len(matching) > 1 else matching


def _candidates_for_all(
    constraint: str, also: tuple[str, ...], available: Iterable[str]
) -> list[str]:
    """Candidates for the main pragma that every other pragma accepts too."""
    pool = list(available)
    if also:
        shared = [v for v in pool if all(satisfies(parse_version(v), c) for c in also)]
        if candidate_versions(constraint, shared):
            pool = shared
    return candidate_versions(constraint, pool)


def _key(source: str) -> str:
    return hashlib.sha256(source.encode()).hexdigest()


class SolcVersionResolver:
    """Return the solc path matching the code; cache the version list for the process lifetime."""

    def __init__(
        self,
        installed: Callable[[], list[str]],
        installable: Callable[[], list[str]],
        install: Callable[[list[str]], bool],
        binary_path: Callable[[str], Path],
    ) -> None:
        self._installed = installed
        self._installable = installable
        self._install = install
        self._binary_path = binary_path
        self._known: list[str] | None = None
        self._confirmed: dict[str, str] = {}  # sha256 of main source -> version that compiled
        self._lock = threading.Lock()

    @classmethod
    def from_solc_select(cls) -> "SolcVersionResolver":
        from solc_select import solc_select as s

        return cls(
            s.installed_versions, s.get_installable_versions, s.install_artifacts, s.artifact_path
        )

    def resolve(
        self, source: str, attempt: int = 0, also: tuple[str, ...] = ()
    ) -> tuple[str, Path] | None:
        """(version, binary path) of the `attempt`-th candidate, or None when there is no pragma
        or no candidate left. Attempt 0 returns the version confirmed for this source, if any.
        `also`: pragmas of the imported files; candidates must satisfy them too (falls back to
        the main pragma alone when no version satisfies all)."""
        constraint = pragma_constraint(source)
        if constraint is None:
            return None
        with self._lock:
            installed = self._installed()
            confirmed = self._confirmed.get(_key(source)) if attempt == 0 else None
            if self._known is None:
                try:
                    self._known = sorted(set(installed) | set(self._installable()))
                except Exception:  # no network: use only installed versions, no caching
                    offline = _candidates_for_all(constraint, also, installed)
                    version = confirmed or (offline[attempt] if attempt < len(offline) else None)
                    return (version, self._binary_path(version)) if version else None
            candidates = _candidates_for_all(constraint, also, self._known)
            version = confirmed or (candidates[attempt] if attempt < len(candidates) else None)
            if version is None:
                return None
            if version not in installed and not self._install([version]):
                return None
            return version, self._binary_path(version)

    def confirm(self, source: str, version: str) -> None:
        """Record the version that compiled `source`; later `resolve` calls return it."""
        with self._lock:
            self._confirmed[_key(source)] = version

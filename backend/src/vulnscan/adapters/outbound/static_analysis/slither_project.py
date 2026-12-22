"""Open a code bundle as a Slither project: pick solc, write the files to a temporary directory,
parse. Shared by the detector adapter (C0) and the Facts adapter (C2b), so that both read the
same project the same way.
"""

import logging
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

SolcLocator = Callable[[str], tuple[str, Path] | None]


class SlitherProjectError(Exception):
    """The bundle cannot be opened as a Slither project (no solc, or Slither failed)."""


@contextmanager
def slither_project(bundle: CodeBundle, solc_for: SolcLocator) -> Iterator[tuple[Any, Path]]:
    """Yield the parsed Slither object and the temporary directory that holds the files. Both are
    valid only inside the `with` block: the directory is deleted on exit."""
    resolved = solc_for(bundle.main.content)
    if resolved is None:
        raise SlitherProjectError("No solc matches the pragma")
    _, solc_path = resolved
    with tempfile.TemporaryDirectory(prefix="vulnscan-slither-") as tmp:
        root = Path(tmp)
        for source in bundle.files:
            target = root / source.path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.content.encode("utf-8"))  # keep line endings as-is
        yield _open(bundle.main_path, root, solc_path), root


def _open(main: str, root: Path, solc: Path) -> Any:
    """`main` is relative to `root`; solc runs from `root` (see the compiler adapter)."""
    from slither import Slither

    for name in ("Slither", "CryticCompile", "Detectors"):
        logging.getLogger(name).setLevel(logging.ERROR)
    try:
        try:
            return Slither(main, solc=str(solc), solc_working_dir=str(root))
        except Exception as exc:
            if "Stack too deep" not in str(exc):
                raise
            return Slither(
                main, solc=str(solc), solc_working_dir=str(root), solc_args="--via-ir --optimize"
            )
    except Exception as exc:
        raise SlitherProjectError(f"Slither could not run: {exc}") from exc

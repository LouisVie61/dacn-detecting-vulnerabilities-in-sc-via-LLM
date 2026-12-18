"""C0: run all Slither detectors, turn results into Findings."""

import logging
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Any

from vulnscan.application.ports.outbound.analysis.static_analyzer_port import StaticAnalysisFailed
from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass as V
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin
from vulnscan.domain.value_objects.source.code_bundle import CodeBundle

SolcLocator = Callable[[str], tuple[str, Path] | None]

_SEVERITY: Mapping[str, Severity] = MappingProxyType(
    {
        "High": Severity.HIGH,
        "Medium": Severity.MEDIUM,
        "Low": Severity.LOW,
        "Informational": Severity.INFO,
    }
)

_CATEGORY: Mapping[str, V] = MappingProxyType(
    {
        **dict.fromkeys(
            [
                "reentrancy-eth",
                "reentrancy-no-eth",
                "reentrancy-benign",
                "reentrancy-events",
                "reentrancy-unlimited-gas",
                "reentrancy-balance",
            ],
            V.REENTRANCY,
        ),
        "tx-origin": V.TX_ORIGIN,
        **dict.fromkeys(
            [
                "arbitrary-send-eth",
                "arbitrary-send-erc20",
                "arbitrary-send-erc20-permit",
                "suicidal",
                "unprotected-upgrade",
                "controlled-delegatecall",
                "protected-vars",
                "events-access",
            ],
            V.ACCESS_CONTROL,
        ),
        **dict.fromkeys(
            [
                "unchecked-lowlevel",
                "unchecked-send",
                "unchecked-transfer",
                "low-level-calls",
                "return-bomb",
            ],
            V.UNCHECKED_CALL,
        ),
        **dict.fromkeys(
            [
                "divide-before-multiply",
                "tautology",
                "incorrect-exp",
                "incorrect-shift",
                "events-maths",
            ],
            V.ARITHMETIC,
        ),
        **dict.fromkeys(["weak-prng", "timestamp", "block-timestamp"], V.RANDOMNESS_TIME),
        **dict.fromkeys(
            ["calls-loop", "costly-loop", "msg-value-loop", "delegatecall-loop", "locked-ether"],
            V.DENIAL_OF_SERVICE,
        ),
        **dict.fromkeys(["missing-zero-check", "uninitialized-local"], V.INPUT_VALIDATION),
        **dict.fromkeys(
            [
                "solc-version",
                "pragma",
                "naming-convention",
                "external-function",
                "constable-states",
                "immutable-states",
                "dead-code",
                "missing-inheritance",
                "unused-state",
                "similar-names",
                "too-many-digits",
                "assembly",
                "cyclomatic-complexity",
            ],
            V.BEST_PRACTICE,
        ),
    }
)


class SlitherAnalyzer:
    def __init__(self, solc_for: SolcLocator) -> None:
        self._solc_for = solc_for

    def analyze(self, bundle: CodeBundle) -> Sequence[Finding]:
        resolved = self._solc_for(bundle.main.content)
        if resolved is None:
            raise StaticAnalysisFailed("No solc matches the pragma")
        _, solc_path = resolved
        with tempfile.TemporaryDirectory(prefix="vulnscan-slither-") as tmp:
            root = Path(tmp)
            for source in bundle.files:
                target = root / source.path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.content.encode("utf-8"))  # keep line endings as-is
            results, detectors = _run_slither(bundle.main_path, root, solc_path)
            findings = [_to_finding(r, detectors, root) for r in results]
        known = {s.path for s in bundle.files}
        return [f for f in findings if f is not None and f.span.file in known]


def _run_slither(main: str, root: Path, solc: Path) -> tuple[list[dict[str, Any]], dict[str, type]]:
    """`main` is relative to `root`; solc runs from `root` (see the compiler adapter)."""
    from slither import Slither
    from slither.detectors import all_detectors
    from slither.detectors.abstract_detector import AbstractDetector

    for name in ("Slither", "CryticCompile", "Detectors"):
        logging.getLogger(name).setLevel(logging.ERROR)
    try:
        try:
            slither = Slither(main, solc=str(solc), solc_working_dir=str(root))
        except Exception as exc:
            if "Stack too deep" not in str(exc):
                raise
            slither = Slither(
                main, solc=str(solc), solc_working_dir=str(root), solc_args="--via-ir --optimize"
            )
    except Exception as exc:
        raise StaticAnalysisFailed(f"Slither could not run: {exc}") from exc
    detectors: dict[str, type] = {}
    for obj in vars(all_detectors).values():
        if (
            isinstance(obj, type)
            and issubclass(obj, AbstractDetector)
            and obj is not AbstractDetector
        ):
            slither.register_detector(obj)
            detectors[str(getattr(obj, "ARGUMENT", obj.__name__))] = obj
    results = [r for group in slither.run_detectors() for r in group]
    return results, detectors


def _pick_element(elements: list[dict[str, Any]]) -> dict[str, Any] | None:
    located = [e for e in elements if e.get("source_mapping", {}).get("lines")]
    nodes = [e for e in located if e.get("type") == "node"]
    picked = nodes or located
    return picked[0] if picked else None


def _function_of(element: dict[str, Any]) -> str | None:
    if element.get("type") == "function":
        return str(element["name"]).split("(")[0]
    parent = element.get("type_specific_fields", {}).get("parent", {})
    if parent.get("type") == "function":
        return str(parent["name"]).split("(")[0]
    return None


def _clean_paths(text: str, result: dict[str, Any], root: Path) -> str:
    """Replace the temp directory path in Slither descriptions with the path within the bundle."""
    for element in result.get("elements", []):
        mapping = element.get("source_mapping") or {}
        shown = mapping.get("filename_relative")
        absolute = mapping.get("filename_absolute")
        if not shown or not absolute:
            continue
        try:
            rel = Path(absolute).resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            continue
        text = text.replace(str(shown), rel)
    return text


def _to_finding(result: dict[str, Any], detectors: dict[str, type], root: Path) -> Finding | None:
    severity = _SEVERITY.get(str(result.get("impact")))
    element = _pick_element(result.get("elements", []))
    if severity is None or element is None:  # drop "Optimization" and results without a location
        return None
    mapping = element["source_mapping"]
    try:
        rel = Path(mapping["filename_absolute"]).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None  # file outside the code bundle (library)
    lines = mapping["lines"]
    check = str(result["check"])
    detector = detectors.get(check)
    return Finding(
        title=str(getattr(detector, "WIKI_TITLE", "") or check),
        severity=severity,
        category=_CATEGORY.get(check, V.OTHER),
        span=SourceSpan(rel, min(lines), max(lines)),
        function=_function_of(element),
        explanation=_clean_paths(str(result.get("description", "")), result, root).strip(),
        recommendation=str(getattr(detector, "WIKI_RECOMMENDATION", "") or "").strip(),
        origin=Origin.STATIC_ANALYSIS,
    )

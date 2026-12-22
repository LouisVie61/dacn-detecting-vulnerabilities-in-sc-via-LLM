"""Turn one finding written by the LLM (JSON object) into a `Finding`.

Structure is checked here with stdlib (application does not use Pydantic).
"""

from vulnscan.domain.entities.finding import Finding
from vulnscan.domain.errors import DomainError
from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass
from vulnscan.domain.value_objects.fix.fix_edit import FixEdit
from vulnscan.domain.value_objects.location.source_span import SourceSpan
from vulnscan.domain.value_objects.provenance import Origin


class MalformedFinding(ValueError):
    pass


def parse_findings(items: list[object], default_file: str) -> tuple[list[Finding], list[str]]:
    """Malformed elements are dropped with a reason."""
    findings: list[Finding] = []
    rejected: list[str] = []
    for index, item in enumerate(items):
        try:
            findings.append(parse_finding(item, default_file))
        except (MalformedFinding, DomainError) as exc:
            rejected.append(f"Element {index}: {exc}")
    return findings, rejected


def parse_finding(item: object, default_file: str) -> Finding:
    """Raises `MalformedFinding` or `DomainError`."""
    if not isinstance(item, dict):
        raise MalformedFinding("not an object")
    severity = _enum(Severity, _text(item, "severity"))
    category = _enum(VulnerabilityClass, _text(item, "category"))
    function = item.get("function")
    if function is not None and not isinstance(function, str):
        raise MalformedFinding("function must be a string")
    file = item.get("file") or default_file
    if not isinstance(file, str):
        raise MalformedFinding("file must be a string")
    return Finding(
        title=_text(item, "title"),
        severity=severity,
        category=category,
        span=SourceSpan(file, _int(item, "line_start"), _int(item, "line_end")),
        function=function or None,
        explanation=_text(item, "explanation"),
        recommendation=_text(item, "recommendation"),
        exploit_path=tuple(_text_list(item.get("exploit_path", []), "exploit_path")),
        fix_edits=tuple(_fix_edits(item.get("fix_edits", []))),
        origin=Origin.LLM,
        fact_ids=tuple(_fact_ids(item.get("fact_ids"))),
    )


def _fact_ids(value: object) -> list[str]:
    """Not required: a missing or odd value means none cited. Whether a code exists is checked
    later, against the Facts that were sent."""
    if not isinstance(value, list):
        return []
    return [v.strip() for v in value if isinstance(v, str) and v.strip()]


def _text(item: dict[str, object], key: str) -> str:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise MalformedFinding(f"missing {key}")
    return value.strip()


def _int(item: dict[str, object], key: str) -> int:
    value = item.get(key)
    # Function call arguments may carry whole numbers as floats.
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, bool) or not isinstance(value, int):
        raise MalformedFinding(f"{key} must be an integer")
    return value


def _enum[E: (Severity, VulnerabilityClass)](kind: type[E], value: str) -> E:
    try:
        return kind(value.lower())
    except ValueError as exc:
        raise MalformedFinding(f"value {value!r} is not in {kind.__name__}") from exc


def _text_list(value: object, key: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise MalformedFinding(f"{key} must be a list of strings")
    return [v for v in value if v.strip()]


def _fix_edits(value: object) -> list[FixEdit]:
    if not isinstance(value, list):
        raise MalformedFinding("fix_edits must be a list")
    edits = []
    for raw in value:
        if not isinstance(raw, dict) or not isinstance(raw.get("replacement"), str):
            raise MalformedFinding("fix_edits has wrong structure")
        edits.append(FixEdit(_int(raw, "line_start"), _int(raw, "line_end"), raw["replacement"]))
    return edits

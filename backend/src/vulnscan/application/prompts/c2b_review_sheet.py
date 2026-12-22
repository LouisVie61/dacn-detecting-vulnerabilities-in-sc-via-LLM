"""Prompt of the review sheet when the first call carries Facts (C2b-F1a).

Without Facts it returns exactly the constants of C2a-v2, so that the call is the same call and
the cache answers it. With Facts it adds a short rule to the system prompt and `fact_ids` to
the finding schema.
"""

import copy
from collections.abc import Mapping
from dataclasses import dataclass

from vulnscan.application.prompts import c2a_v2_review_sheet as base

SHEET_FACTS_VERSION = "c2b-sheet-v1"

_FACTS_RULES = """
# Facts

After the code, the input lists Facts that a static analysis tool read. Use them as you would a
colleague's notes: they point at places worth checking, and they can be incomplete. A Fact
never replaces reading the code, and its absence is no proof that something is safe. When a
finding relies on a Fact, put its code (for example `FA-12`) in `fact_ids`; leave `fact_ids`
empty when no Fact was used. Never invent a code.
"""


@dataclass(frozen=True, slots=True)
class SheetPrompt:
    system: str
    schema: Mapping[str, object]
    version: str


def sheet_prompt(with_facts: bool) -> SheetPrompt:
    if not with_facts:
        return SheetPrompt(base.SHEET_SYSTEM_PROMPT, base.SHEET_SCHEMA, base.SHEET_VERSION)
    return SheetPrompt(
        _add_rules(base.SHEET_SYSTEM_PROMPT), _add_fact_ids(base.SHEET_SCHEMA), SHEET_FACTS_VERSION
    )


def _add_rules(system: str) -> str:
    marker = "\nReturn ONLY a JSON object"
    head, tail = system.split(marker)
    return head + _FACTS_RULES + marker + tail


def _add_fact_ids(schema: Mapping[str, object]) -> Mapping[str, object]:
    out = copy.deepcopy(dict(schema))
    field = {"type": "array", "items": {"type": "string"}}
    props = out["properties"]
    assert isinstance(props, dict)
    props["contract_level"]["items"]["properties"]["fact_ids"] = field
    function_findings = props["functions"]["items"]["properties"]["findings"]
    function_findings["items"]["properties"]["fact_ids"] = copy.deepcopy(field)
    return out

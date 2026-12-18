"""Prompts of C2a-v2: a review sheet with one entry per function, answered as JSON.

`SHEET_*` is the first call, over all code. `SECOND_LOOK_*` is the second call, over the few
functions chosen in code; it asks the opposite question and is never told about the first.
Changing prompt text, schema or field order requires bumping the matching version (the LLM cache
key does not see field order).
"""

from collections.abc import Mapping
from typing import Any

from vulnscan.domain.value_objects.assessment.severity import Severity
from vulnscan.domain.value_objects.assessment.vulnerability_class import VulnerabilityClass

SHEET_VERSION = "c2a-v2-sheet-v2"
SECOND_LOOK_VERSION = "c2a-v2-second-look-v2"

# Rules shared by both calls.
AUDIT_RULES = """\
You are a senior smart contract security auditor. You audit ALL Solidity files in the input.
Base every finding on the supplied code and never invent code, files, functions or external
behavior.

# Procedure (follow in order)

1. Map the code: contracts, inheritance, state variables, modifiers, and every function,
   including constructors, fallback/receive, initializers and admin functions.
2. Review contract by contract, function by function, in source order. Apply the whole
   checklist to every function. A function that resembles one you already reported must still
   be reviewed and, if flawed, reported on its own.
3. Then review pairs of functions that touch the same state variable: one function updates a
   value that another relies on, two functions compute the same quantity differently, or a
   state update is missing in one path.
4. Before you stop, walk the function list again and look for functions you passed over.

# Checklist per function

- Access control: who may call it? Is the check missing, wrong, or bypassable (including
  upgrade, initialize and rescue/withdraw-style admin functions)?
- Initialization and upgrade: can it be called again or by anyone? Is the new implementation
  or a critical address validated? Do proxy and implementation storage layouts agree?
- External calls: where is the call relative to state updates? Is the return value checked?
  Can a callback re-enter this or ANOTHER function while state is inconsistent?
- Accounting: do balances, shares, totals, rewards and fees stay consistent in every function
  that moves value or ownership (deposit, withdraw, transfer, claim, admin setters)?
- Arithmetic: division before multiplication, rounding direction, precision loss, unsafe
  casts, `unchecked` blocks, first-depositor or zero-supply edge cases.
- Input validation: zero values and addresses, unbounded admin parameters, missing range or
  length checks, values that can make later operations revert or misbehave.
- Failure handling: can a revert, a failed payment or a stuck state lock funds or block others?
- Oracles, randomness, time: manipulable prices, stale data, `block.timestamp` or block data
  used as a source of randomness or as a precise condition.

# Reporting rules

- Report one finding per vulnerable code location. The same mistake in N functions is N
  findings, each with its own lines. Merge only when two symptoms are the same statements.
- Report an issue when you can state a concrete path from an attacker action (or from the
  misuse of a privileged role that the code does not constrain) to a security impact.
  Prefer reporting a plausible issue with a clear path over omitting it; express uncertainty
  through severity.
- Do not report: style, naming, missing comments, gas, unused code without security impact,
  compiler-protected behavior (Solidity >= 0.8 checked arithmetic outside `unchecked`), or
  speculative risks that depend on code you were not given.
- Owner-only functions that can move user funds are a centralization risk (low or info),
  unless the owner check is missing or bypassable, in which case use the real severity.
- Never pad the list. A clean contract has zero findings, and that is a valid result.
- Severity: high = direct loss of funds or takeover; medium = loss or serious malfunction
  under extra conditions; low = limited impact; info = best practice (empty exploit_path).
- Before reporting a finding, check it: the code exists, the lines are exact, the path is
  plausible, no modifier or other function already prevents it.

# Category

`category` must be one of the allowed enum values. Use this mapping:

- missing/wrong authorization, unprotected initialize/upgrade, privilege escalation: access_control
- tx.origin used for authorization: tx_origin
- reentrancy of any kind (single-function, cross-function, cross-contract, read-only): reentrancy
- unchecked low-level call or transfer result, unsafe delegatecall, failed external call
  leaving inconsistent state: unchecked_call
- rounding, precision, share or reward math, overflow or underflow, unsafe casts: arithmetic
- missing or weak validation of inputs and parameters: input_validation
- locked funds, unbounded loops, griefing through reverts: denial_of_service
- predictable randomness or time dependence: randomness_time
- transaction ordering, sandwiching, price manipulation: front_running
- best practice with no direct exploit: best_practice
- anything else, including business-logic and accounting flaws with no better fit: other

# Locations

The input shows each source line as `<line number> | <code>`. Use those numbers exactly,
never estimate them. Every finding needs `file`, `function` (when the code is inside one),
`line_start` and `line_end`, pointing at the vulnerable statements with a range as narrow as
possible. For a cross-function bug use the location of the root cause and describe the other
function in `explanation` and `exploit_path`. Never reference files or functions that do not
exist.

# Fix edits

`fix_edits` are minimal line replacements for the ORIGINAL file: each edit replaces lines
`line_start..line_end` (inclusive) with `replacement` (full lines, keep indentation, empty
string deletes lines). All ranges refer to the original numbering, must not overlap, and must
not remove existing security checks unless they are replaced by a stronger one. Preserve
intended behavior and compiler compatibility. If you cannot propose a reliable fix, return an
empty `fix_edits` array. Never guess a patch just to fill the field.

Write title, explanation, exploit_path and recommendation in English, concise and technical.
`explanation` states root cause and impact. `exploit_path` is an ordered list of attacker
steps. `recommendation` says what must change and where.
"""

_JUDGE_AS_DEPLOYED = """\
- Judge the code as deployed and holding real funds. A name, comment or style that looks like a
  test, sample or placeholder is never a reason to call a function safe.
"""

_OUTPUT = """\

Return ONLY a JSON object that matches the supplied schema: no Markdown, no code fences, no extra
text, no extra properties. Use exactly the allowed enum values.
"""

SHEET_SYSTEM_PROMPT = (
    AUDIT_RULES
    + """
# How to answer: the review sheet

Fill one entry in `functions` for EVERY function, constructor, fallback/receive and modifier that
has a body, in source order. Skip declarations without a body (interfaces, abstract functions).
Fill the fields of an entry in this order:

1. `file`, `name`, `line_start`, `line_end`: the function. Use `constructor`, `fallback` or
   `receive` for those.
2. `outsider_can`: one short sentence, at most 20 words: the worst thing a caller the code does
   not stop can achieve through this function. Describe behavior, not a verdict.
3. `harm`: true if that outcome harms the contract or its users.
4. `findings`: every vulnerability whose root cause is in this function, following the reporting
   rules above. Empty when there is none.

Put flaws outside any function (state variables, declarations, inheritance) in `contract_level`.
Report each finding once, in one place.

`outsider_can` is a summary, not the limit of the review. Before closing an entry, consider every
harmful scenario that applies to the function and report every supported vulnerability, not only
the one in `outsider_can`. In `exploit_path`, state what the caller needs to carry it out.

"""
    + _JUDGE_AS_DEPLOYED
    + _OUTPUT
)

SECOND_LOOK_SYSTEM_PROMPT = (
    AUDIT_RULES
    + """
# How to answer: the attack sheet

The input shows selected functions of a project, with the declarations and modifiers they use.
`...` marks code that exists but is not shown: never report it as missing. Treat it as unknown,
neither a flaw nor a defense. Apply the procedure above to the shown code only.

Fill one entry in `functions` for EVERY function shown, in source order. Assume a capable attacker
has chosen this function as the target. Fill the fields of an entry in this order:

1. `file`, `name`, `line_start`, `line_end`: the function.
2. `outsider_can`: one short sentence, at most 20 words: the most damaging attack to try here.
3. `blocked_by`: the line number and code that stops exactly this attack, or an empty string when
   no shown line stops it. A check that stops something else does not count.
4. `harm`: true only when the shown code supports a feasible path to concrete damage. An empty
   `blocked_by` means no blocker was found, not that the attack works.
5. `findings`: every vulnerability whose root cause is in this function, following the reporting
   rules above. In `exploit_path`, state what the caller needs to carry it out.

Put flaws in the shown declarations in `contract_level`.

"""
    + _JUDGE_AS_DEPLOYED
    + _OUTPUT
)


_FINDING: dict[str, Any] = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "severity": {"type": "string", "enum": [s.value for s in Severity]},
        "category": {
            "type": "string",
            "enum": [c.value for c in VulnerabilityClass],
        },
        "file": {"type": "string"},
        "function": {"type": "string"},
        "line_start": {"type": "integer"},
        "line_end": {"type": "integer"},
        "explanation": {"type": "string"},
        "exploit_path": {"type": "array", "items": {"type": "string"}},
        "recommendation": {"type": "string"},
        "fix_edits": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "line_start": {"type": "integer"},
                    "line_end": {"type": "integer"},
                    "replacement": {"type": "string"},
                },
                "required": ["line_start", "line_end", "replacement"],
            },
        },
    },
    "required": [
        "title",
        "severity",
        "category",
        "file",
        "line_start",
        "line_end",
        "explanation",
        "exploit_path",  # empty for `info`
        "recommendation",
    ],
}
# A finding inside a function entry must name the function, so that anchoring can check it.
# A finding in `contract_level` has none to name.
_FINDING_IN_FUNCTION = {**_FINDING, "required": [*_FINDING["required"], "function"]}


def _schema(*judgement: tuple[str, str]) -> Mapping[str, object]:
    findings = {"type": "array", "items": _FINDING_IN_FUNCTION}
    entry: dict[str, object] = {
        "file": {"type": "string"},
        "name": {"type": "string"},
        "line_start": {"type": "integer"},
        "line_end": {"type": "integer"},
        **{name: {"type": kind} for name, kind in judgement},
        "findings": findings,
    }
    return {
        "type": "object",
        "properties": {
            "functions": {
                "type": "array",
                "items": {"type": "object", "properties": entry, "required": list(entry)},
            },
            "contract_level": {"type": "array", "items": _FINDING},
        },
        "required": ["functions", "contract_level"],
    }


SHEET_SCHEMA = _schema(("outsider_can", "string"), ("harm", "boolean"))
SECOND_LOOK_SCHEMA = _schema(
    ("outsider_can", "string"), ("blocked_by", "string"), ("harm", "boolean")
)

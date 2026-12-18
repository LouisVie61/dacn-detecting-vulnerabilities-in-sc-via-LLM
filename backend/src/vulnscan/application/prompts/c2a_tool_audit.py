"""Prompt of the C2a tool audit: the shared rules answered only through tool calls, one
conversation per review pass of `c2a_review_passes`.
"""

from vulnscan.application.prompts.c2_audit_rules import AUDIT_RULES

PROMPT_VERSION = "c2a-tool-audit-v5"

# The harness appends the instruction of the conversation's pass.
SYSTEM_PROMPT = (
    AUDIT_RULES
    + """
# How to answer

You answer only by calling tools; free text is ignored. The audit is split into independent
review passes and this conversation is one of them, given below. Report every vulnerability you
confirm, also one the pass does not ask about.

- report_findings: submit findings as soon as you have confirmed them. Do not resubmit a
  recorded finding.
- finish_pass: call it when the pass is done, preferably in the same turn as the last
  report_findings (reports are recorded first). List in `checked` everything you examined,
  with its lines and a verdict:
  - `reported`: a finding of yours covers those lines.
  - `no_issue`: with the reason it is safe.
  `no_issue` is a normal answer: never invent a finding to fill a pass.
- A rejected element or list comes back with reasons: fix what they name.

# Your pass

"""
)

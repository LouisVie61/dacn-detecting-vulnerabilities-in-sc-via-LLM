"""Review passes of the C2a harness: each angle of the audit gets a conversation of its own.

Against fitting the harness to whatever contract it was tried on, every review question is quoted
from the C1 prompt, which was written before such tries (a test enforces the quoting and that no
checklist item is left out). Only the wording that says what to list belongs to the harness.
Changing this text requires bumping the prompt version of the tool audit.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ReviewPass:
    name: str
    title: str
    questions: tuple[str, ...]
    list_what: str  # one `checked` item per this

    @property
    def instruction(self) -> str:
        questions = "\n".join(f"- {q}" for q in self.questions)
        return (
            f"Pass `{self.name}`: {self.title}.\n"
            f"Work through these questions over all the code:\n{questions}\n"
            "Report every finding, then close the pass with finish_pass, with one "
            f"`checked` item per {self.list_what}."
        )


REVIEW_PASSES = (
    ReviewPass(
        "functions",
        "review every function on its own",
        (
            "Access control: who may call it? Is the check missing, wrong, or bypassable "
            "(including upgrade, initialize and rescue/withdraw-style admin functions)?",
            "Initialization and upgrade: can it be called again or by anyone? Is the new "
            "implementation or a critical address validated?",
            "External calls: where is the call relative to state updates? Is the return value "
            "checked?",
            "Failure handling: can a revert, a failed payment or a stuck state lock funds or "
            "block others?",
            "Oracles, randomness, time: manipulable prices, stale data, `block.timestamp` or "
            "block data used as a source of randomness or as a precise condition.",
        ),
        "function",
    ),
    ReviewPass(
        "shared_state",
        "review what functions share",
        (
            "look at pairs of functions that touch the same state variable.",
            "one function updates a value that another one relies on, or two functions compute "
            "the same quantity differently, or a state update is missing in one path.",
            "Can a callback re-enter this or ANOTHER function while state is inconsistent?",
            "Accounting: do balances, shares, totals, rewards and fees stay consistent in every "
            "function that moves value or ownership (deposit, withdraw, transfer, claim, admin "
            "setters)?",
            "Do proxy and implementation storage layouts agree?",
        ),
        "state variable",
    ),
    ReviewPass(
        "values",
        "review calculations and values coming from outside",
        (
            "Arithmetic: division before multiplication, rounding direction, precision loss, "
            "unsafe casts, `unchecked` blocks, first-depositor or zero-supply edge cases.",
            "Input validation: zero values and addresses, unbounded admin parameters, missing "
            "range or length checks, values that can make later operations revert or misbehave.",
        ),
        "arithmetic expression and per value set from outside",
    ),
)

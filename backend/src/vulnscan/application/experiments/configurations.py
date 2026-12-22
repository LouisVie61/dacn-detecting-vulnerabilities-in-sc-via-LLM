"""Experiment configurations: which parts of the pipeline each one switches on.

A configuration is a row of switches, not a branch in the code: the use case turns the switches
into parameters of the stages, and the stages never look at the configuration.
"""

from enum import StrEnum

# One retry of a broken JSON answer.
ANSWER_ATTEMPTS = 2


class ScanConfig(StrEnum):
    C0 = "C0"  # static analysis only (plain Slither)
    C2A_V2 = "C2a-v2"  # review sheet per function, then a second look at doubtful ones
    C2B_F1A = "C2b-F1a"  # C2a-v2 with Facts from Slither in the first call

    @property
    def uses_static_analysis(self) -> bool:
        """Detector warnings as findings."""
        return self is ScanConfig.C0

    @property
    def uses_llm(self) -> bool:
        return self is not ScanConfig.C0

    @property
    def facts_in_review_sheet(self) -> bool:
        """Facts appended to the first call."""
        return self is ScanConfig.C2B_F1A

    @property
    def uses_facts(self) -> bool:
        """Facts are read from Slither before the model runs."""
        return self.facts_in_review_sheet

    @property
    def max_llm_calls(self) -> int:
        """Worst case for one sample, used to keep a sample inside the daily quota."""
        calls = {ScanConfig.C0: 0, ScanConfig.C2A_V2: 2, ScanConfig.C2B_F1A: 2}[self]
        return calls * ANSWER_ATTEMPTS

    @property
    def separates_notes(self) -> bool:
        """Good practice and owner risk are listed apart (`domain.services.review_triage`)."""
        return self is not ScanConfig.C0

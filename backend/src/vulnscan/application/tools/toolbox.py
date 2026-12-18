"""The tools of one review-pass conversation and how a call to each is run. The conversation
covers that pass only and ends when `finish_pass` is accepted.
"""

from dataclasses import dataclass

from vulnscan.application.ports.outbound.reasoning.llm_port import ToolCall, ToolSpec
from vulnscan.application.tools import finish_pass, report_findings

# Run after the other calls of a turn, so findings of the same turn are recorded first.
CLOSING_TOOLS = (finish_pass.NAME,)
TOOL_SPECS: tuple[ToolSpec, ...] = (report_findings.SPEC, finish_pass.SPEC)


@dataclass(frozen=True, slots=True)
class Execution:
    result: dict[str, object]
    recorded: tuple[report_findings.Recorded, ...] = ()
    rejected: tuple[report_findings.Rejected, ...] = ()
    submission: finish_pass.Submission | None = None


class Toolbox:
    def __init__(
        self,
        default_file: str,
        max_recorded: int,
        review: finish_pass.PassReview,
        first_number: int = 1,  # number of the first record id, unique over the whole audit
    ) -> None:
        self.recorder = report_findings.FindingRecorder(default_file, max_recorded, first_number)
        self.review = review
        self.specs = TOOL_SPECS
        self.finished = False

    def execute(self, call: ToolCall, turn: int) -> Execution:
        if call.name not in {s.name for s in self.specs}:
            return Execution({"error": f"unknown tool {call.name}"})
        if call.name == report_findings.NAME:
            result, recorded, rejected = self.recorder.run(call.arguments, turn)
            return Execution(result, tuple(recorded), tuple(rejected))
        if self.review.done:
            return Execution({"error": "this pass is already closed"})
        submission = self.review.submit(
            call.arguments, {r.record_id: r.finding.span for r in self.recorder.recorded}
        )
        self.finished = self.review.done
        return Execution(submission.result, submission=submission)

"""Cost and findings per turn, from the run log.

Cost is logical: a turn answered from the LLM cache counts its tokens too, so a resumed run and
a fresh one cost the same, and a request the adapter resent after a 429 or 503 counts once, so
configs compare on what their design asks for, not on how busy the provider was. Requests
actually sent are tracked by the quota budget.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from vulnscan.application.ports.outbound.storage.run_log_port import RunEvent

# Identifies a finding within one scan. Review passes may each record the same key; the merger
# keeps the first, so the first turn counts.
FindingKey = tuple[str, int, int, str]


@dataclass(slots=True)
class TurnCost:
    calls: int = 0  # pipeline calls, failed ones included; adapter resends are not
    input_tokens: int = 0
    output_tokens: int = 0
    merged_away: int = 0  # findings recorded in this turn that the merger dropped


@dataclass(frozen=True, slots=True)
class ScanTrace:
    turns: Mapping[int, TurnCost] = field(default_factory=dict)
    found_in: Mapping[FindingKey, int] = field(default_factory=dict)

    @property
    def present(self) -> bool:
        return bool(self.turns)

    @property
    def last_turn(self) -> int:
        return max(self.turns, default=1)

    def total(self, upto: int | None = None) -> TurnCost:
        total = TurnCost()
        for turn, cost in self.turns.items():
            if upto is None or turn <= upto:
                total.calls += cost.calls
                total.input_tokens += cost.input_tokens
                total.output_tokens += cost.output_tokens
                total.merged_away += cost.merged_away
        return total


def _int(data: Mapping[str, object], key: str, default: int = 0) -> int:
    value = data.get(key, default)
    return value if isinstance(value, int) else default


def read_trace(events: Sequence[RunEvent]) -> ScanTrace:
    turns: dict[int, TurnCost] = {}
    found_in: dict[FindingKey, int] = {}
    turn_of_record: dict[str, int] = {}
    for event in events:
        data = event.data
        if event.kind == "llm.call":
            # Logs written before turns existed hold one successful call without these fields.
            cost = turns.setdefault(_int(data, "turn", 1), TurnCost())
            cost.calls += 1
            cost.input_tokens += _int(data, "input_tokens")
            cost.output_tokens += _int(data, "output_tokens")
        elif event.kind == "finding.recorded":
            turn = _int(data, "turn", 1)
            key = (
                str(data["file"]),
                _int(data, "line_start"),
                _int(data, "line_end"),
                str(data["category"]),
            )
            found_in.setdefault(key, turn)
            turn_of_record[str(data["record_id"])] = turn
        elif event.kind == "finding.merged":
            turn = turn_of_record.get(str(data.get("record_id")), 1)
            turns.setdefault(turn, TurnCost()).merged_away += 1
    return ScanTrace(turns, found_in)

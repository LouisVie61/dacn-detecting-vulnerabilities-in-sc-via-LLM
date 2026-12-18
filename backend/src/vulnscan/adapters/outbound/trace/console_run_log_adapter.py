"""Print run log events as they happen: every pipeline step, and in full every JSON the model
produces and every tool result sent back to it.

Level `steps` leaves out what is sent to the model (prompt, code, tool declarations); `full`
prints it too. The opaque provider state is never printed; it is in the run log file.
"""

import json
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from vulnscan.adapters.outbound.trace.terminal_writer import TerminalWriter


class _Block(str):
    """Content printed exactly as it is, without time and scan id, so it can be copied."""


def _pretty(value: object) -> str:
    return _Block(json.dumps(value, ensure_ascii=False, indent=2, default=str))


class ConsoleRunLog:
    def __init__(
        self,
        writer: TerminalWriter,
        level: str = "steps",
        log_dir: Path | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._writer = writer
        self._full = level == "full"
        self._log_dir = log_dir
        self._clock = clock or datetime.now

    def record(self, scan_id: str, kind: str, data: Mapping[str, object]) -> None:
        try:
            lines = self._format(scan_id, kind, dict(data))
        except Exception as exc:  # a printing bug must not fail a scan
            lines = [f"TRACE    cannot show {kind}: {type(exc).__name__}"]
        if not lines:
            return
        short = scan_id[:6]
        stamp = self._clock().strftime("%H:%M:%S")
        # Step lines carry time and scan id; block titles ("---") and block content do not.
        text = "\n".join(
            line
            if isinstance(line, _Block) or line.startswith("---")
            else f"{stamp} [{short}] {line}"
            for line in lines
        )
        self._writer.write(text)

    def _format(self, scan_id: str, kind: str, d: dict[str, Any]) -> list[str]:
        short = scan_id[:6]
        if kind == "scan.started":
            return [
                f"INPUT    {d['main_file']}, {len(d['files'])} file(s), "
                f"{d.get('lines', '?')} lines, config {d['config']}, "
                f"sha256 {str(d['input_sha256'])[:12]}"
            ]
        if kind == "compile":
            head = (
                f"COMPILE  {d['status']}, solc {d['compiler_version'] or '-'}, "
                f"{d['functions']} functions"
            )
            return [head, *(f"           {m}" for m in d["messages"])]
        if kind == "step":
            took = f", {d['seconds']:.1f}s" if d.get("seconds") is not None else ""
            return [f"STEP     {d['step']} {d['status']}{took}  {d.get('detail') or ''}"]
        if kind == "static.result":
            return [f"STATIC   {len(d['findings'])} warnings"] + [
                f"  ! {f['severity']} {f['category']} {f['file']}:{f['lines']} "
                f"{f.get('function') or '-'}  {f['title']}"
                for f in d["findings"]
            ]
        if kind == "llm.request":
            return self._request(short, d)
        if kind == "llm.call":
            return self._call(short, d)
        if kind == "review.sheet":
            return [
                f"REVIEW   call {d['turn']}: {d['functions']} functions, "
                f"{d['harm']} marked harmful, {d['findings']} findings, "
                f"{len(d['rejected'])} malformed"
            ]
        if kind == "review.contested":
            names = ", ".join(f"{f['function']}:{f['lines']}" for f in d["functions"]) or "none"
            return [f"REVIEW   look again at {len(d['functions'])} functions: {names}"]
        if kind in ("finding.recorded", "finding.merged"):
            where = f"{d['file']}:{d['line_start']}-{d['line_end']} {d.get('function') or '-'}"
            if kind == "finding.merged":
                return [f"MERGE    {d['record_id']} into {d['into_record_id']}  ({where})"]
            return [f"  + {d['record_id']} {d['severity']} {d['category']} {where}  {d['title']}"]
        if kind == "finding.verified":
            where = f"{d['file']}:{d['lines']} {d.get('function') or '-'}"
            if d["status"] == "ungrounded":
                return [f"VERIFY   ungrounded: {d['reason']}  ({where})"]
            warnings = f", warnings {d['fix_warnings']}" if d["fix_warnings"] else ""
            return [
                f"VERIFY   {d['finding_id']} anchored, fix: {d['fix_check']}{warnings}  ({where})"
            ]
        if kind == "scan.finished":
            total = d.get("duration_seconds")
            done = (
                f"DONE     {d['status']}, {len(d['findings'])} findings, "
                f"{len(d['ungrounded'])} ungrounded"
                + (f", {total:.1f}s" if total is not None else "")
            )
            lines = [done]
            if d.get("failure_reason"):
                lines.append(f"FAILED   {d['failure_reason']}")
            if self._log_dir is not None:
                lines.append(f"LOG      {self._log_dir / f'{scan_id}.jsonl'}")
            return lines
        return [f"EVENT    {kind}"]

    def _request(self, short: str, d: dict[str, Any]) -> list[str]:
        tools = d.get("tools")
        suffix = f", tools: {', '.join(tools)}" if tools else ""
        lines = [f"LLM >    turn {d['turn']} attempt {d['attempt']}, waiting{suffix}"]
        if self._full:
            shown = {k: d[k] for k in ("tool_declarations", "response_schema") if d.get(k)}
            if shown:
                lines += [f"--- [{short}] turn {d['turn']} declarations ---", _pretty(shown)]
            for message in d["messages"]:
                # Model turns and tool results are already printed as they happen.
                if message["role"] in ("system", "user"):
                    lines += [
                        f"--- [{short}] turn {d['turn']} input: {message['role']} ---",
                        _Block(message["content"]),
                    ]
        return lines

    def _call(self, short: str, d: dict[str, Any]) -> list[str]:
        retries = [f"           retried: {e}" for e in d.get("provider_errors", [])]
        if d["outcome"] == "error":
            return [
                f"LLM x    turn {d['turn']}, {d['latency_ms'] / 1000:.1f}s, "
                f"{d['error_type']}: {d['error']}",
                *retries,
            ]
        calls = d.get("tool_calls") or []
        head = (
            f"LLM <    turn {d['turn']}, {d['latency_ms'] / 1000:.1f}s, in {d['input_tokens']}, "
            f"out {d['output_tokens']}, {len(calls)} tool call(s)"
            + (", cached" if d.get("cached") else "")
            + (f", {d['finish_reason']}" if d.get("finish_reason") else "")
        )
        lines = [head, *retries, f"--- [{short}] turn {d['turn']} model output ---"]
        if calls:
            output: dict[str, object] = {
                "tool_calls": [{"name": c["name"], "arguments": c["arguments"]} for c in calls]
            }
            if d.get("response"):
                output["text"] = d["response"]
            lines.append(_pretty(output))
        else:
            text = str(d.get("response") or "")
            try:
                lines.append(_pretty(json.loads(text)))
            except json.JSONDecodeError as exc:
                lines += [_Block(text), f"--- (not valid JSON: {exc}) ---"]
        return lines

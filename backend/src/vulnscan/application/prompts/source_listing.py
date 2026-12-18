"""The user message shared by every LLM configuration: all original code with line numbers.
Changing it changes every prompt version."""

from vulnscan.domain.value_objects.source.code_bundle import CodeBundle


def build_user_message(bundle: CodeBundle) -> str:
    parts = [f"Main file: {bundle.main_path}", ""]
    for source in bundle.files:
        parts.append(f"=== File: {source.path} ===")
        lines = source.lines()
        width = len(str(len(lines)))
        parts.extend(f"{i:>{width}} | {line}" for i, line in enumerate(lines, start=1))
        parts.append("")
    return "\n".join(parts)

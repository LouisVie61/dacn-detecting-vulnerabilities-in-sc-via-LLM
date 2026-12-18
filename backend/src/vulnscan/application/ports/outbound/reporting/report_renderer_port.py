from collections.abc import Mapping
from typing import Any, Protocol


class ReportRendererPort(Protocol):
    """Convert report JSON (`application.dto.scan_report`) to a format for reading or submission."""

    @property
    def extension(self) -> str:
        """File extension, e.g. `md`, `html`."""
        ...

    def render(self, report: Mapping[str, Any]) -> str: ...

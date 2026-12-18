"""Write whole blocks to the terminal, one at a time (scans run on a background thread next to
web requests). Characters the console cannot show are replaced; printing never fails a scan."""

import sys
import threading
from collections.abc import Callable
from typing import TextIO


class TerminalWriter:
    def __init__(self, stream: Callable[[], TextIO] = lambda: sys.stdout) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    def write(self, block: str) -> None:
        with self._lock:
            try:
                out = self._stream()
                encoding = out.encoding or "utf-8"
                out.write(block.encode(encoding, errors="replace").decode(encoding) + "\n")
                out.flush()
            except (OSError, ValueError, LookupError):
                return

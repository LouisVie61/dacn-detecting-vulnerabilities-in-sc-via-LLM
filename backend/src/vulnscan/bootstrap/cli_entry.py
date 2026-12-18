"""Entry point of the `vulnscan` command: read settings, wire real adapters, run the CLI."""

import sys
import warnings

# The google-genai SDK has a bad escape string in a docstring: SyntaxWarning on first import.
warnings.filterwarnings("ignore", category=SyntaxWarning)

from vulnscan.adapters.inbound.cli.scan_command import CliServices, build_app  # noqa: E402
from vulnscan.bootstrap.container import build_app as build_container  # noqa: E402
from vulnscan.bootstrap.settings import load_settings  # noqa: E402


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")
    settings = load_settings()
    container = build_container(settings, trace_default="steps")
    services = CliServices(
        scan=container.scan_contract,
        export=container.export_report,
        history=container.list_scans,
        verify_audit=container.verify_audit,
        reports_dir=settings.reports_dir,
    )
    app = build_app(services)
    app()


if __name__ == "__main__":
    main()

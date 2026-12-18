"""Entry point of the `vulnscan-web` command: wire real adapters, run FastAPI with uvicorn."""

import logging
import warnings
from concurrent.futures import Executor

warnings.filterwarnings("ignore", category=SyntaxWarning)  # SDK google-genai, xem cli_entry

from fastapi import FastAPI  # noqa: E402

from vulnscan.adapters.inbound.web.app import WebServices, create_app  # noqa: E402
from vulnscan.adapters.inbound.web.job_runner import ScanJobRunner  # noqa: E402
from vulnscan.bootstrap.container import AppContainer  # noqa: E402
from vulnscan.bootstrap.container import build_app as build_container  # noqa: E402
from vulnscan.bootstrap.settings import Settings, load_settings  # noqa: E402


def build_web_app(
    settings: Settings, container: AppContainer, executor: Executor | None = None
) -> tuple[FastAPI, ScanJobRunner]:
    runner = ScanJobRunner(container.scan_contract, executor)
    services = WebServices(
        runner=runner,
        report=container.get_report,
        export=container.export_report,
        history=container.list_scans,
        actions=container.record_action,
    )
    app = create_app(
        services,
        cors_origins=list(settings.cors_origins),
        static_dir=settings.frontend_dist,
    )
    app.router.on_shutdown.append(runner.shutdown)
    return app, runner


def main() -> None:
    import uvicorn

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    settings = load_settings()
    app, _ = build_web_app(settings, build_container(settings, trace_default="steps"))
    # No per-request access log: the UI polls every second. User actions show as [audit] lines.
    uvicorn.run(app, host=settings.web_host, port=settings.web_port, access_log=False)


if __name__ == "__main__":
    main()

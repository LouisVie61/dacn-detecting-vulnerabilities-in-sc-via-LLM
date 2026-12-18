"""Print the OpenAPI of the web API to stdout; no server or real adapters needed.

Used to generate TypeScript types for the frontend:
    uv run python -m vulnscan.bootstrap.openapi_dump > ../frontend/openapi.json
"""

import json
import sys
from typing import cast

from vulnscan.adapters.inbound.web.app import WebServices, create_app
from vulnscan.adapters.inbound.web.job_runner import ScanJobRunner
from vulnscan.application.ports.inbound.export_report_port import ExportReportPort
from vulnscan.application.ports.inbound.get_scan_report_port import GetScanReportPort
from vulnscan.application.ports.inbound.list_scans_port import ListScansPort
from vulnscan.application.ports.inbound.record_user_action_port import RecordUserActionPort


def main() -> None:
    # Only routes and schemas are needed; the services are never called.
    services = WebServices(
        runner=cast(ScanJobRunner, None),
        report=cast(GetScanReportPort, None),
        export=cast(ExportReportPort, None),
        history=cast(ListScansPort, None),
        actions=cast(RecordUserActionPort, None),
    )
    json.dump(create_app(services).openapi(), sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

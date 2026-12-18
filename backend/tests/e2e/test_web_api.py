"""Web API via bootstrap, with fake compile, static analysis and LLM; real storage in a temp dir."""

import json
from collections.abc import Callable, Iterator
from concurrent.futures import Executor, Future
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from fakes import FakeCompiler, FakeStaticAnalyzer
from fakes.scripted_llm import Reply, ScriptedLlm, sheet_reply
from vulnscan.adapters.inbound.web.job_runner import MAX_PENDING
from vulnscan.adapters.outbound.llm.cached_llm_adapter import CachedLlmAdapter
from vulnscan.application.dto.scan_request import ScanRequest
from vulnscan.application.experiments.configurations import ScanConfig
from vulnscan.bootstrap.container import build_app
from vulnscan.bootstrap.settings import Settings
from vulnscan.bootstrap.web_entry import build_web_app
from vulnscan.domain.value_objects.source.code_bundle import SourceFile

CODE = "pragma solidity ^0.8.19;\ncontract A {\n  function f() external {}\n}\n"
FINDING: dict[str, object] = {
    "title": "Sample finding",
    "severity": "high",
    "category": "reentrancy",
    "file": "A.sol",
    "function": "f",
    "line_start": 3,
    "line_end": 3,
    "explanation": "e",
    "recommendation": "r",
    "exploit_path": ["b1"],
    "fix_edits": [{"line_start": 3, "line_end": 3, "replacement": "  function f() internal {}"}],
}


REPLIES: tuple[Reply, ...] = (sheet_reply(FINDING),)


class InlineExecutor(Executor):
    """Run the job as soon as it is submitted: tests do not wait for the background thread."""

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        future: Future[Any] = Future()
        try:
            future.set_result(fn(*args, **kwargs))
        except Exception as exc:
            future.set_exception(exc)
        return future


class HeldExecutor(Executor):
    """Hold the job back to see the just-accepted state, not yet running."""

    def __init__(self) -> None:
        self.jobs: list[Callable[[], Any]] = []

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        self.jobs.append(lambda: fn(*args, **kwargs))
        return Future()


def test_history_counts_the_same_findings_as_the_report(tmp_path: Path) -> None:
    note = FINDING | {"severity": "low", "category": "access_control"}
    sheet = {"functions": [], "contract_level": [FINDING, note]}
    with _client(tmp_path, [json.dumps(sheet)], InlineExecutor(), scan=ScanConfig.C2A_V2) as c:
        (item,) = c.get("/api/scans").json()["items"]
        report = c.get(f"/api/scans/{item['id']}").json()
    assert len(report["notes"]) == 1
    assert item["by_severity"] == report["summary"]["by_severity"]
    assert item["by_severity"]["low"] == 0


def _client(
    tmp_path: Path, replies: list[Reply], executor: Executor, scan: ScanConfig | None = None
) -> TestClient:
    """`scan`: a scan of this configuration is already stored, as the CLI would leave it."""
    settings = Settings(
        google_api_key=None,
        gemini_model="scripted",
        llm_min_interval_seconds=0,
        var_dir=tmp_path,
        debug=False,
    )
    container = build_app(
        settings,
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=ScriptedLlm(replies),
    )
    if scan is not None:
        container.scan_contract.execute(
            ScanRequest((SourceFile("A.sol", CODE),), "A.sol", config=scan)
        )
    app, _ = build_web_app(settings, container, executor)
    return TestClient(app)


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with _client(tmp_path, list(REPLIES), InlineExecutor()) as c:
        yield c


def _upload(client: TestClient, files: dict[str, str], **form: Any) -> Any:
    payload = [
        ("files", (name.split("/")[-1], body.encode(), "text/plain"))
        for name, body in files.items()
    ]
    data: dict[str, Any] = dict(form)
    if len(files) > 1 or any("/" in n for n in files):
        data["paths"] = list(files)
    return client.post("/api/scans", files=payload, data=data)


def test_paste_flow_matches_the_ui(client: TestClient) -> None:
    created = _upload(client, {"A.sol": CODE})
    assert created.status_code == 202
    body = created.json()
    assert body["main_file"] == "A.sol"
    scan_id = body["id"]

    report = client.get(f"/api/scans/{scan_id}").json()
    assert report["scan"]["status"] == "done"
    assert report["scan"]["config"] == "C2a-v2"  # the UI sends no config
    assert [s["status"] for s in report["steps"]] == ["done", "skipped", "done", "done", "done"]
    assert report["summary"]["by_severity"]["high"] == 1
    finding = report["findings"][0]
    assert finding["fix"]["check"] == "compiled"
    assert finding["fix"]["diff"].startswith("--- a/A.sol")
    assert report["sources"] == [{"path": "A.sol", "content": CODE}]
    assert "origin" not in finding or finding["origin"] is None

    history = client.get("/api/scans", params={"q": "a.sol"}).json()
    assert history["total"] == 1
    assert history["items"][0]["by_severity"]["high"] == 1

    exported = client.get(f"/api/scans/{scan_id}/export", params={"format": "html"})
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("text/html")
    assert f"A-{scan_id}.html" in exported.headers["content-disposition"]
    assert "<!doctype html>" in exported.text


def test_folder_upload_with_paths_and_main(client: TestClient) -> None:
    files = {
        "src/A.sol": CODE,
        "src/lib/L.sol": "pragma solidity ^0.8.19;\ncontract L {}\n",
        "README.md": "not solidity",
    }
    response = _upload(client, files, main="src/A.sol", config="C0")
    assert response.status_code == 202, response.text
    assert response.json()["files"] == ["src/A.sol", "src/lib/L.sol"]


@pytest.mark.parametrize(
    ("files", "form", "code", "message"),
    [
        ({"README.md": "x"}, {}, 400, "No .sol files"),
        ({"A.sol": CODE, "B.sol": CODE}, {}, 400, "choose the main file"),
        ({"A.sol": CODE}, {"main": "Z.sol"}, 400, "is not in the input"),
        ({"../evil.sol": CODE}, {"main": "../evil.sol"}, 400, "Invalid path"),
        ({"A.sol": "x" * 1_000_001}, {}, 413, "exceeds"),
    ],
)
def test_rejects_bad_uploads(
    client: TestClient, files: dict[str, str], form: dict[str, str], code: int, message: str
) -> None:
    response = _upload(client, files, **form)
    assert response.status_code == code
    assert message in response.json()["detail"]


def test_unknown_scan_and_bad_format(client: TestClient) -> None:
    assert client.get("/api/scans/nope").status_code == 404
    assert client.get("/api/scans/..%2Fx").status_code == 404
    scan_id = _upload(client, {"A.sol": CODE}).json()["id"]
    assert client.get(f"/api/scans/{scan_id}/export", params={"format": "pdf"}).status_code == 422


def test_scan_is_visible_while_queued_and_export_waits(tmp_path: Path) -> None:
    executor = HeldExecutor()
    with _client(tmp_path, list(REPLIES), executor) as client:
        scan_id = _upload(client, {"A.sol": CODE}).json()["id"]
        report = client.get(f"/api/scans/{scan_id}").json()
        assert report["scan"]["status"] == "running"
        assert {s["status"] for s in report["steps"]} == {"pending"}
        assert client.get(f"/api/scans/{scan_id}/export").status_code == 409

        executor.jobs[0]()
        assert client.get(f"/api/scans/{scan_id}").json()["scan"]["status"] == "done"
        assert client.get(f"/api/scans/{scan_id}/export").status_code == 200


def test_llm_failure_ends_as_failed_scan(tmp_path: Path) -> None:
    with _client(tmp_path, ["not json", "still not json"], InlineExecutor()) as client:
        scan_id = _upload(client, {"A.sol": CODE}).json()["id"]
        report = client.get(f"/api/scans/{scan_id}").json()
        assert report["scan"]["status"] == "failed"
        assert "no JSON matching the schema" in report["scan"]["failure_reason"]


def test_web_scans_never_answer_from_the_cache(tmp_path: Path) -> None:
    inner = ScriptedLlm([*REPLIES, *REPLIES])
    settings = Settings(
        google_api_key=None,
        gemini_model="scripted",
        llm_min_interval_seconds=0,
        var_dir=tmp_path,
        debug=False,
    )
    container = build_app(
        settings,
        compiler=FakeCompiler(),
        static_analyzer=FakeStaticAnalyzer(),
        llm=CachedLlmAdapter(inner, "scripted", settings.llm_cache_dir),
    )
    app, _ = build_web_app(settings, container, InlineExecutor())
    with TestClient(app) as client:
        for _ in range(2):  # the same code twice
            scan_id = _upload(client, {"A.sol": CODE}).json()["id"]
            assert client.get(f"/api/scans/{scan_id}").json()["scan"]["status"] == "done"
    assert len(inner.requests) == 2 * len(REPLIES)


def test_c0_can_be_asked_for(tmp_path: Path) -> None:
    with _client(tmp_path, [], InlineExecutor()) as client:
        scan_id = _upload(client, {"A.sol": CODE}, config="C0").json()["id"]
        report = client.get(f"/api/scans/{scan_id}").json()
        assert (report["scan"]["config"], report["summary"]["total"]) == ("C0", 0)


def test_openapi_exposes_the_report_schema(client: TestClient) -> None:
    schema = client.get("/openapi.json").json()
    assert {"/api/scans", "/api/scans/{scan_id}", "/api/scans/{scan_id}/export"} <= set(
        schema["paths"]
    )
    assert "ScanReport" in schema["components"]["schemas"]


def test_serves_the_built_frontend_with_spa_fallback(tmp_path: Path) -> None:
    from vulnscan.adapters.inbound.web.app import WebServices, create_app

    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<div id=root></div>", encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("must not leak", encoding="utf-8")
    actions = SimpleNamespace(execute=lambda *args, **kwargs: None)
    services = WebServices(runner=None, report=None, export=None, history=None, actions=actions)  # type: ignore[arg-type]
    client = TestClient(create_app(services, static_dir=dist))
    assert client.get("/").text == "<div id=root></div>"
    assert client.get("/history").text == "<div id=root></div>"
    assert client.get("/scan/abc123").text == "<div id=root></div>"
    assert client.get("/assets/app.js").text == "console.log(1)"
    assert client.get("/api/khong-co").status_code == 404
    assert "must not leak" not in client.get("/../secret.txt").text


def test_a_full_queue_refuses_new_scans_without_storing_them(tmp_path: Path) -> None:
    with _client(tmp_path, [], HeldExecutor()) as c:
        codes = [_upload(c, {"A.sol": CODE}).status_code for _ in range(MAX_PENDING + 1)]
        assert codes == [202] * MAX_PENDING + [429]
        assert c.get("/api/scans").json()["total"] == MAX_PENDING


class ClosedExecutor(Executor):
    """Refuses work, as a pool does while the server shuts down."""

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        raise RuntimeError("cannot schedule new futures after shutdown")


def test_a_scan_that_cannot_be_queued_is_marked_failed(tmp_path: Path) -> None:
    with _client(tmp_path, [], ClosedExecutor()) as c:
        for _ in range(MAX_PENDING + 1):  # the slot is given back every time
            with pytest.raises(RuntimeError):
                _upload(c, {"A.sol": CODE})
        history = c.get("/api/scans", params={"page_size": 100}).json()
        assert history["total"] == MAX_PENDING + 1
        assert {item["status"] for item in history["items"]} == {"failed"}
        assert history["items"][0]["failure_reason"] == "The scan could not be queued"

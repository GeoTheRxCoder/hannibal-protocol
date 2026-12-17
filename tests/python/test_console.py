"""Lab Console server: local-only guards, the single allowlisted action, and read-only API."""
import http.client
import json
import threading

import pytest

from eval_fixture import make_run
from evaluation import cli, evidence
from console import server as console

TOKEN = "test-token-0123456789"


@pytest.fixture()
def srv(tmp_path):
    runs = tmp_path / "runs"
    run = make_run(runs)
    evidence.seal(run)
    cli.finalize(run, import_db=False)
    httpd = console.make_server(port=0, runs=runs, token=TOKEN)
    state = httpd.RequestHandlerClass.state
    state._toolchain = {"dotnet_sdk": None, "python": "test", "platform": "test", "windows": False}
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield state
    httpd.shutdown()
    httpd.server_close()


def call(state, method, path, body=None, host=None, **headers):
    conn = http.client.HTTPConnection("127.0.0.1", state.port, timeout=10)
    hdrs = {"Host": f"127.0.0.1:{state.port}" if host is None else host} | headers
    data = None if body is None else (body if isinstance(body, (bytes, str)) else json.dumps(body))
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = raw.decode("utf-8", "replace")
    return resp.status, dict(resp.getheaders()), payload


def post(state, body, **headers):
    base = {"X-Hannibal-Token": TOKEN, "Content-Type": "application/json"}
    return call(state, "POST", "/api/runs", body, **(base | headers))


def test_page_carries_token_and_security_headers(srv):
    status, headers, page = call(srv, "GET", "/")
    assert status == 200
    assert TOKEN in page and "__HANNIBAL_TOKEN__" not in page
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert call(srv, "GET", "/", host=f"localhost:{srv.port}")[0] == 200


@pytest.mark.parametrize("host", ["evil.example", "evil.example:8765", "127.0.0.1:1", "localhost", ""])
def test_foreign_host_is_refused(srv, host):
    # DNS rebinding: a page on another name that resolves to 127.0.0.1 sends its own Host header.
    assert call(srv, "GET", "/api/runs", host=host)[0] == 403
    assert post(srv, {}, Host=host)[0] == 403


@pytest.mark.parametrize("headers, expect", [
    ({"X-Hannibal-Token": ""}, "token"),
    ({"X-Hannibal-Token": "wrong"}, "token"),
    ({"Origin": "http://evil.example"}, "foreign origin"),
    ({"Sec-Fetch-Site": "cross-site"}, "cross-site"),
    ({"Content-Type": "text/plain"}, "content type"),
])
def test_post_guards(srv, monkeypatch, headers, expect):
    started = []
    monkeypatch.setattr(srv, "start_run", lambda opts: started.append(opts) or "never")
    status, _, payload = post(srv, {}, **headers)
    assert status == 403 and expect in payload["error"]
    assert started == []


@pytest.mark.parametrize("body", [
    {"cmd": "rm -rf /"}, {"replays": 0}, {"replays": 6}, {"replays": True}, {"replays": "2"},
    {"suites": "yes"}, {"attack": 1}, [1, 2], "not json{",
])
def test_post_rejects_anything_but_the_allowlisted_options(srv, monkeypatch, body):
    started = []
    monkeypatch.setattr(srv, "start_run", lambda opts: started.append(opts) or "never")
    status, _, _ = post(srv, body)
    assert status == 400 and started == []


def test_post_starts_one_run_then_409_while_busy(srv, monkeypatch):
    started, busy = [], [False]
    monkeypatch.setattr(srv, "start_run", lambda opts: (started.append(opts), busy.__setitem__(0, True))[0] or "console-x")
    monkeypatch.setattr(srv, "busy", lambda: busy[0])
    status, _, payload = post(srv, {"suites": True, "replays": 3, "attack": False})
    assert status == 202 and payload["run_id"] == "console-x"
    assert started == [{"suites": True, "replays": 3, "attack": False}]
    assert post(srv, {})[0] == 409
    assert len(started) == 1


def test_other_methods_and_paths_are_refused(srv):
    assert call(srv, "PUT", "/api/runs", "{}")[0] == 405
    assert call(srv, "DELETE", "/api/runs/fixture-run")[0] == 405
    status, _, _ = call(srv, "POST", "/api/status", "{}", **{"X-Hannibal-Token": TOKEN, "Content-Type": "application/json"})
    assert status == 404


@pytest.mark.parametrize("path", [
    "/api/runs/..%2F..%2Fetc/snapshot", "/api/runs/../../etc/passwd", "/fonts/../server.py", "/../server.py",
    "/api/runs/fixture-run/scenarios/..%2F..%2Frun_manifest.json", "/api/runs/fixture-run/gates/G99",
    "/api/runs/no-such-run", "/app.js/../server.py", "/console/server.py",
])
def test_paths_outside_the_allowlist_are_404(srv, path):
    assert call(srv, "GET", path)[0] == 404


def test_read_api_serves_the_fixture_run(srv):
    status, _, runs = call(srv, "GET", "/api/runs")
    assert status == 200 and [r["run_id"] for r in runs] == ["fixture-run"]
    assert runs[0]["state"] == "completed" and runs[0]["evidence_class"] == "engineering_simulation"
    assert runs[0]["headline"]["recall"][1] > 0

    status, _, run = call(srv, "GET", "/api/runs/latest")
    assert status == 200 and run["summary"]["run_id"] == "fixture-run"
    assert run["report"]["efficacy"]["prevention_rate"]["value"] is None
    assert {d["gate_id"] for d in run["gates"]} >= {"G0", "G1", "G2", "G6", "G7"}
    assert all(d["record_kind"] == "draft" and d["independent_reviewer"] is None and d["product_owner"] is None
               and d["signed_utc"] is None for d in run["gates"])

    status, _, ev = call(srv, "GET", "/api/runs/fixture-run/scenarios/SIM-N004")
    assert status == 200 and ev["scenario_id"] == "SIM-N004"
    status, headers, md = call(srv, "GET", "/api/runs/fixture-run/gates/G2")
    assert status == 200 and headers["Content-Type"].startswith("text/plain") and "G2" in md
    status, _, ver = call(srv, "GET", "/api/runs/fixture-run/verify")
    assert status == 200 and ver["ok"] is True


def test_status_corpus_and_registry(srv):
    status, _, st = call(srv, "GET", "/api/status")
    assert status == 200 and st["busy"] is False and "not native Windows validation" in st["evidence_note"]
    status, _, corpus = call(srv, "GET", "/api/corpus")
    assert status == 200 and len(corpus["scenarios"]) >= 20
    status, _, reg = call(srv, "GET", "/api/registry")
    assert status == 200 and reg["gates"] and reg["metrics"]

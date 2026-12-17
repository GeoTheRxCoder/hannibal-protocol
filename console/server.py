"""Hannibal Lab Console: a local, read-mostly web view of evaluation runs.

Security model (the console is a test tool, never a product control surface):

* Binds to 127.0.0.1 only. Requests whose Host header is not this loopback
  address and port are refused (DNS-rebinding defence).
* The only state-changing request is POST /api/runs, which starts ONE fixed,
  allowlisted program: ``python -m evaluation run`` with validated options.
  There is no route that talks to an installed Hannibal service, the broker or
  the operating system (product decision #2: the UI has no command channel).
* Every POST needs the per-launch token (sent in the page, required in the
  X-Hannibal-Token header) and, when the browser sends one, a loopback Origin.
* One run at a time; a second POST while one runs gets 409.
* Responses carry a strict Content-Security-Policy; the page inserts data with
  textContent only.

Standard library only. Run:  python -m console.server [--port 8765] [--no-browser]
"""
from __future__ import annotations

import argparse
import hmac
import json
import mimetypes
import platform
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
WEB = Path(__file__).resolve().parent / "web"
sys.path.insert(0, str(ROOT))

from evaluation import RUN_ID_RE, __version__, runs_dir  # noqa: E402
from evaluation.orchestrate import new_run_id  # noqa: E402

DEFAULT_CORPUS = ROOT / "scenarios" / "corpus-sim-0.1"
ATTACK_DB = ROOT / ".cache" / "attack-kg.db"
SCENARIO_RE = re.compile(r"^SIM-[A-Z][0-9]{3}$")
GATE_RE = re.compile(r"^(G[0-9]|CR)$")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
FONTS = {name: ROOT / "src" / "Hannibal.Desktop" / "Fonts" / name for name in
         ("DMSans-Regular.ttf", "DMSans-Medium.ttf", "DMSans-Bold.ttf",
          "IBMPlexMono-Regular.ttf", "IBMPlexMono-Medium.ttf")}
LOGO = ROOT / "src" / "Hannibal.Desktop" / "Assets" / "maneuver-reversed.png"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
MAX_BODY = 4096


class ConsoleState:
    def __init__(self, port: int, runs: Path, token: str | None = None):
        self.port = port
        self.runs = runs
        self.token = token or secrets.token_urlsafe(32)
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.current: str | None = None
        self._toolchain: dict | None = None

    @property
    def allowed_hosts(self) -> set[str]:
        return {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    @property
    def allowed_origins(self) -> set[str]:
        return {f"http://{h}" for h in self.allowed_hosts}

    def busy(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def toolchain(self) -> dict:
        if self._toolchain is None:
            dotnet = shutil.which("dotnet")
            sdk = None
            if dotnet:
                try:
                    sdk = subprocess.run([dotnet, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
                except (OSError, subprocess.SubprocessError):
                    sdk = None
            self._toolchain = {"dotnet_sdk": sdk, "python": platform.python_version(),
                               "platform": platform.platform(), "windows": platform.system() == "Windows"}
        return self._toolchain

    def start_run(self, options: dict) -> str:
        """Start the one allowlisted action. Caller holds the lock and has checked busy()."""
        run_id = new_run_id("console")
        argv = [sys.executable, "-m", "evaluation", "run", "--run-id", run_id,
                "--corpus", str(DEFAULT_CORPUS), "--replays", str(options["replays"])]
        if not options["suites"]:
            argv.append("--no-suites")
        if options["attack"] and ATTACK_DB.exists():
            argv += ["--attack-db", str(ATTACK_DB)]
        self.runs.mkdir(parents=True, exist_ok=True)
        launch_log = self.runs / f".console-{run_id}.log"
        with open(launch_log, "w", encoding="utf-8") as fh:
            self.proc = subprocess.Popen(argv, cwd=ROOT, stdout=fh, stderr=subprocess.STDOUT,
                                         stdin=subprocess.DEVNULL, env=_child_env(self.runs))
        self.current = run_id
        return run_id


def _child_env(runs: Path) -> dict:
    import os
    env = dict(os.environ)
    env["HANNIBAL_RUNS_DIR"] = str(runs)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"          # the run log is read back as UTF-8, also on Windows
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _tail(path: Path, lines: int = 200) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
    except OSError:
        return []


def run_summary(run_dir: Path) -> dict:
    status = _load(run_dir / "status.json") or {}
    manifest = _load(run_dir / "run_manifest.json") or {}
    report = _load(run_dir / "derived" / "evaluation_report.json")
    headline = None
    if report:
        e, g = report["efficacy"], report["engineering"]
        headline = {"recall": [e["detection_recall"]["numerator"], e["detection_recall"]["denominator"]],
                    "benign": [e["benign_correctness"]["numerator"], e["benign_correctness"]["denominator"]],
                    "m006": [g["M006"]["numerator"], g["M006"]["denominator"]],
                    "unexplained_gaps": g["M002"]["unexplained_gaps"],
                    "replay": [g["M010"]["numerator"], g["M010"]["denominator"]]}
    return {"run_id": run_dir.name, "state": status.get("state") or ("completed" if report else "unknown"),
            "started_utc": status.get("started_utc") or manifest.get("started_utc"),
            "ended_utc": status.get("ended_utc") or manifest.get("ended_utc"),
            "evidence_class": manifest.get("evidence_class"), "product_mode": manifest.get("product_mode"),
            "source_commit": manifest.get("source_commit"), "source_dirty": manifest.get("source_dirty"),
            "evidence_manifest_sha256": manifest.get("evidence_manifest_sha256"),
            "windows_build": (_load(run_dir / "windows_build.json") or {}).get("succeeded"),
            "headline": headline}


def list_runs(runs: Path) -> list[dict]:
    if not runs.is_dir():
        return []
    out = [run_summary(p) for p in runs.iterdir() if p.is_dir() and RUN_ID_RE.match(p.name)]
    return sorted(out, key=lambda r: r.get("started_utc") or "", reverse=True)


def corpus() -> dict:
    index = _load(DEFAULT_CORPUS / "corpus.json") or {}
    items = []
    for name in index.get("scenarios", []):
        d = _load(DEFAULT_CORPUS / name) or {}
        items.append({k: d.get(k) for k in ("scenario_id", "title", "category", "threat_family", "ground_truth",
                                            "severity", "cluster", "expected_harm", "known_gap", "notes")}
                     | {"expect": d.get("expect"), "steps": len(d.get("steps", []))})
    return {"corpus_id": index.get("corpus_id"), "description": index.get("description"), "scenarios": items}


class Handler(BaseHTTPRequestHandler):
    server_version = "HannibalLabConsole"
    sys_version = ""
    state: ConsoleState  # set by make_server

    def log_message(self, fmt, *args):  # quiet: one line per request to stderr
        sys.stderr.write("[console] %s %s\n" % (self.address_string(), fmt % args))

    # ------------------------------------------------------------- responses
    def _headers(self, status: int, ctype: str, length: int, cache: str = "no-store") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()

    def _json(self, status: int, data) -> None:
        body = json.dumps(data).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    def _file(self, path: Path, ctype: str, cache: str = "no-store") -> None:
        try:
            body = path.read_bytes()
        except OSError:
            return self._error(404, "not found")
        self._headers(200, ctype, len(body), cache)
        self.wfile.write(body)

    # ----------------------------------------------------------------- guards
    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in self.state.allowed_hosts

    def _post_ok(self) -> str | None:
        token = self.headers.get("X-Hannibal-Token", "")
        if not hmac.compare_digest(token.encode(), self.state.token.encode()):
            return "missing or wrong console token"
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.state.allowed_origins:
            return "foreign origin"
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            return "cross-site request"
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return "content type must be application/json"
        return None

    # ----------------------------------------------------------------- routes
    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._error(403, "host not allowed")
        path = urlsplit(self.path).path
        if path in STATIC:
            name, ctype = STATIC[path]
            if name == "index.html":
                html = (WEB / name).read_text(encoding="utf-8").replace("__HANNIBAL_TOKEN__", self.state.token)
                body = html.encode("utf-8")
                self._headers(200, ctype, len(body))
                return self.wfile.write(body)
            return self._file(WEB / name, ctype)
        if path.startswith("/fonts/") and path[7:] in FONTS:
            return self._file(FONTS[path[7:]], "font/ttf", "max-age=86400")
        if path == "/assets/logo.png":
            return self._file(LOGO, "image/png", "max-age=86400")
        if path.startswith("/api/"):
            return self._api_get(path[5:].strip("/").split("/"))
        return self._error(404, "not found")

    def _api_get(self, parts: list[str]) -> None:
        st = self.state
        if parts == ["status"]:
            with st.lock:
                busy, current = st.busy(), st.current
            git = _git()
            return self._json(200, {"version": __version__, "toolchain": st.toolchain(), "git": git,
                                    "busy": busy, "current_run": current, "runs_dir": str(st.runs),
                                    "attack_db": ATTACK_DB.exists(),
                                    "evidence_note": ("Runs started here are engineering simulation evidence. "
                                                      "They are not native Windows validation.")})
        if parts == ["runs"]:
            return self._json(200, list_runs(st.runs))
        if parts == ["corpus"]:
            return self._json(200, corpus())
        if parts == ["registry"]:
            return self._json(200, {"metrics": _load(ROOT / "evaluation" / "registry" / "metrics.json"),
                                    "gates": _load(ROOT / "evaluation" / "registry" / "gates.json")})
        if len(parts) >= 2 and parts[0] == "runs":
            run_id = parts[1]
            if run_id == "latest":
                done = [r for r in list_runs(st.runs) if r["state"] == "completed"]
                if not done:
                    return self._error(404, "no completed run yet")
                run_id = done[0]["run_id"]
            if not RUN_ID_RE.match(run_id) or not (st.runs / run_id).is_dir():
                return self._error(404, "no such run")
            rd = st.runs / run_id
            rest = parts[2:]
            if not rest:
                return self._json(200, {"summary": run_summary(rd), "status": _load(rd / "status.json"),
                                        "manifest": _load(rd / "run_manifest.json"),
                                        "report": _load(rd / "derived" / "evaluation_report.json"),
                                        "gates": _load(rd / "derived" / "gate_drafts.json"),
                                        "suites": _load(rd / "suite_results.json"),
                                        "windows_build": _load(rd / "windows_build.json"),
                                        "log": _tail(rd / "orchestrator.log")
                                        or _tail(st.runs / f".console-{run_id}.log")})
            if rest == ["snapshot"]:
                snap = _load(rd / "snapshot.json")
                return self._json(200, snap) if snap else self._error(404, "no snapshot")
            if rest == ["lifecycle"]:
                lc = _load(rd / "derived" / "lifecycle.json")
                return self._json(200, lc) if lc else self._error(404, "no lifecycle view")
            if rest == ["report.md"]:
                p = rd / "derived" / "report.md"
                return self._file(p, "text/plain; charset=utf-8") if p.exists() else self._error(404, "no report")
            if len(rest) == 2 and rest[0] == "scenarios" and SCENARIO_RE.match(rest[1]):
                ev = _load(rd / "scenarios" / rest[1] / "evidence.json")
                return self._json(200, ev) if ev else self._error(404, "no such scenario")
            if len(rest) == 2 and rest[0] == "gates" and GATE_RE.match(rest[1]):
                p = rd / "derived" / "gates" / f"{rest[1]}.md"
                return self._file(p, "text/plain; charset=utf-8") if p.exists() else self._error(404, "no draft")
            if rest == ["verify"]:
                from evaluation.evidence import verify
                return self._json(200, verify(rd))
        return self._error(404, "not found")

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._error(403, "host not allowed")
        problem = self._post_ok()
        if problem:
            return self._error(403, problem)
        if urlsplit(self.path).path != "/api/runs":
            return self._error(404, "not found")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._error(400, "bad length")
        if length > MAX_BODY:
            return self._error(413, "body too large")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._error(400, "body must be JSON")
        if not isinstance(body, dict) or set(body) - {"suites", "replays", "attack"}:
            return self._error(400, "allowed fields: suites, replays, attack")
        suites, replays, attack = body.get("suites", False), body.get("replays", 2), body.get("attack", False)
        if not isinstance(suites, bool) or not isinstance(attack, bool) or type(replays) is not int \
                or not 1 <= replays <= 5:
            return self._error(400, "suites and attack are booleans; replays is an integer 1-5")
        with self.state.lock:
            if self.state.busy():
                return self._json(409, {"error": "a run is already in progress", "run_id": self.state.current})
            run_id = self.state.start_run({"suites": suites, "replays": replays, "attack": attack})
        return self._json(202, {"run_id": run_id})

    def do_PUT(self):  # noqa: N802
        self._error(405, "method not allowed")

    do_DELETE = do_PATCH = do_PUT


def _git() -> dict:
    from evaluation.orchestrate import git_info
    return git_info()


def make_server(port: int = 8765, runs: Path | None = None, token: str | None = None) -> ThreadingHTTPServer:
    state = ConsoleState(port, Path(runs) if runs else runs_dir(), token)
    handler = type("BoundHandler", (Handler,), {"state": state})
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    httpd.daemon_threads = True
    if port == 0:  # tests: learn the real port
        state.port = httpd.server_address[1]
    return httpd


def main() -> int:
    ap = argparse.ArgumentParser(description="Hannibal Lab Console (local, read-mostly)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    mimetypes.add_type("font/ttf", ".ttf")
    try:
        httpd = make_server(a.port)
    except OSError as exc:
        print(f"Cannot listen on 127.0.0.1:{a.port}: {exc}. Try --port 8766.", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"Hannibal Lab Console on {url}  (loopback only; Ctrl+C to stop)", flush=True)
    if not a.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        time.sleep(0.1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

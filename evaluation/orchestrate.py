"""One-command evaluation run: build, test, scenario corpus, seal, compute, draft gates, import.

Every external program is started with a fixed argument list (never a shell). Progress
is written atomically to ``<run>/status.json`` so the Lab Console can show it, and every
step's output goes to ``<run>/logs/<step>.log``.

Nothing here installs services, changes system settings or needs administrator rights.
"""
from __future__ import annotations

import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from . import REPO_ROOT, RUN_ID_RE, runs_dir
from .evidence import seal, write_json_atomic

DEFAULT_CORPUS = REPO_ROOT / "scenarios" / "corpus-sim-0.1"
SIMULATOR = "src/Hannibal.Simulator"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_run_id(prefix: str = "sim") -> str:
    return f"{prefix}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"


def git_info() -> dict:
    git = shutil.which("git")
    if not git:
        return {"commit": "unknown (git not found)", "dirty": None, "branch": None}
    def out(*args: str) -> str | None:
        try:
            r = subprocess.run([git, *args], cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)
            return r.stdout.strip() if r.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            return None
    commit = out("rev-parse", "HEAD") or "unknown (not a git checkout)"
    status = out("status", "--porcelain")
    return {"commit": commit, "dirty": bool(status) if status is not None else None,
            "branch": out("rev-parse", "--abbrev-ref", "HEAD")}


_EDITIONS = {"Core": "Home", "CoreSingleLanguage": "Home Single Language", "CoreN": "Home N",
             "Professional": "Pro", "ProfessionalN": "Pro N", "ProfessionalWorkstation": "Pro for Workstations",
             "Enterprise": "Enterprise", "Education": "Education"}


def windows_host() -> dict | None:
    """Edition and build of the Windows host, read from the registry (no admin needed)."""
    if platform.system() != "Windows":
        return None
    try:
        import winreg  # type: ignore[import-not-found]
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            def val(name: str):
                try:
                    return winreg.QueryValueEx(k, name)[0]
                except OSError:
                    return None
            build = int(val("CurrentBuildNumber") or val("CurrentBuild") or 0)
            ubr = val("UBR")
            edition_id = val("EditionID") or "unknown"
            display = val("DisplayVersion") or val("ReleaseId") or ""
            installation = val("InstallationType") or "unknown"
        # Windows Server shares build numbers with Windows 11 (e.g. 26100), so the
        # installation type, not the build, decides whether this is a client OS.
        client = installation == "Client"
        if not client:
            family = "Windows Server"
        else:
            family = "Windows 11" if build >= 22000 else "Windows 10" if build >= 10240 else "Windows"
        return {"edition": f"{family} {_EDITIONS.get(edition_id, edition_id)}".strip(),
                "edition_id": edition_id, "installation_type": installation,
                "windows_11_client": client and build >= 22000,
                "build": f"{build}.{ubr}" if ubr is not None else str(build),
                "display_version": display}
    except Exception as exc:  # noqa: BLE001 - host description is best effort
        return {"edition": "Windows (edition unreadable)", "build": platform.version(), "error": str(exc)}


def host_description() -> dict:
    win = windows_host()
    if win:
        return {"edition": win["edition"], "build": win["build"], "windows": win}
    try:
        osr = platform.freedesktop_os_release()
        build = osr.get("PRETTY_NAME") or platform.platform()
    except (OSError, AttributeError):
        build = platform.platform()
    return {"edition": "none (non-Windows host)", "build": build, "windows": None}


class Orchestrator:
    def __init__(self, run_id: str, run_dir: Path, steps: list[tuple[str, str]], options: dict):
        self.run_id = run_id
        self.run_dir = run_dir
        self.logs = run_dir / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.status = {"run_id": run_id, "state": "running", "started_utc": now_utc(), "ended_utc": None,
                       "pid": os.getpid(), "options": options, "error": None,
                       "steps": [{"id": sid, "label": label, "state": "pending", "started_utc": None,
                                  "ended_utc": None, "detail": None} for sid, label in steps]}
        self._log = open(run_dir / "orchestrator.log", "a", encoding="utf-8")
        self.flush()

    def say(self, msg: str) -> None:
        line = f"[{now_utc()}] {msg}"
        print(line, flush=True)
        self._log.write(line + "\n")
        self._log.flush()

    def flush(self) -> None:
        write_json_atomic(self.run_dir / "status.json", self.status)

    def step(self, sid: str) -> dict:
        return next(s for s in self.status["steps"] if s["id"] == sid)

    def begin(self, sid: str) -> None:
        s = self.step(sid)
        s.update(state="running", started_utc=now_utc())
        self.say(f"== {s['label']}")
        self.flush()

    def end(self, sid: str, state: str, detail: str | None = None) -> None:
        s = self.step(sid)
        s.update(state=state, ended_utc=now_utc(), detail=detail)
        self.say(f"   {state}{': ' + detail if detail else ''}")
        self.flush()

    def skip(self, sid: str, detail: str) -> None:
        s = self.step(sid)
        s.update(state="skipped", detail=detail)
        self.flush()

    def exec(self, name: str, argv: list[str], timeout: int) -> tuple[int, float]:
        """Run a fixed argv with output to logs/<name>.log. Returns (exit code, seconds)."""
        env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1",
                   DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1", PYTHONDONTWRITEBYTECODE="1")
        log = self.logs / f"{name}.log"
        t0 = time.monotonic()
        with open(log, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(f"$ {' '.join(argv)}\n\n")
            fh.flush()
            try:
                r = subprocess.run(argv, cwd=REPO_ROOT, stdout=fh, stderr=subprocess.STDOUT, env=env,
                                   timeout=timeout, stdin=subprocess.DEVNULL)
                code = r.returncode
            except subprocess.TimeoutExpired:
                fh.write(f"\n[orchestrator] timed out after {timeout} s\n")
                code = 124
            except OSError as exc:
                fh.write(f"\n[orchestrator] could not start: {exc}\n")
                code = 127
        return code, time.monotonic() - t0

    def finish(self, state: str, error: str | None = None) -> None:
        self.status.update(state=state, ended_utc=now_utc(), error=error)
        for s in self.status["steps"]:
            if s["state"] in ("pending", "running"):
                s["state"] = "skipped" if state == "completed" else "not_run"
        self.flush()
        self._log.close()


def run(run_id: str | None = None, corpus: Path = DEFAULT_CORPUS, replays: int = 2, suites: bool = True,
        windows_build: str = "auto", attack_db: Path | None = None, out_root: Path | None = None) -> Path:
    """Execute a full evaluation run and return its directory. Raises on invalid arguments."""
    run_id = run_id or new_run_id()
    corpus = Path(corpus).resolve()
    if not (corpus / "corpus.json").is_file():
        raise FileNotFoundError(f"no corpus.json in {corpus}")
    if not RUN_ID_RE.match(run_id):
        raise ValueError("run id must be 1-64 letters, digits or hyphens")
    if not 1 <= replays <= 5:
        raise ValueError("replays must be between 1 and 5")
    root = Path(out_root) if out_root else runs_dir()
    run_dir = root / run_id
    if run_dir.exists():
        raise FileExistsError(f"run directory already exists: {run_dir}")
    run_dir.mkdir(parents=True)
    on_windows = platform.system() == "Windows"
    do_win_build = windows_build == "yes" or (windows_build == "auto" and on_windows)

    steps = [("preflight", "Check toolchain and record provenance"),
             ("build", "Build the solution" if do_win_build else "Build the simulator")]
    if suites:
        steps += [("pytest", "Python test suite"), ("core-tests", "Core runtime tests"),
                  ("smoke-tests", "Safety policy smoke tests"), ("drill", "Synthetic drill")]
    steps += [("scenarios", "Scenario corpus (engineering simulation)"), ("seal", "Seal evidence manifest"),
              ("compute", "Compute metrics and draft gates"), ("lifecycle", "CTI lifecycle view"),
              ("import", "Import into the evaluation store")]
    options = {"corpus": str(corpus), "replays": replays, "suites": suites,
               "windows_build": "yes" if do_win_build else "no", "attack_db": str(attack_db) if attack_db else None}
    o = Orchestrator(run_id, run_dir, steps, options)
    try:
        _run_steps(o, Path(corpus), replays, suites, do_win_build, on_windows, attack_db)
        o.finish("completed")
    except Exception as exc:  # noqa: BLE001 - recorded for the console, then re-raised
        o.say("run failed: " + "".join(traceback.format_exception_only(type(exc), exc)).strip())
        o.finish("failed", str(exc))
        raise
    return run_dir


class StepFailed(RuntimeError):
    pass


def _run_steps(o: Orchestrator, corpus: Path, replays: int, suites: bool, do_win_build: bool,
               on_windows: bool, attack_db: Path | None) -> None:
    run_dir = o.run_dir
    # -- preflight
    o.begin("preflight")
    dotnet = shutil.which("dotnet")
    if not dotnet:
        o.end("preflight", "failed", "dotnet not found on PATH (install the .NET 10 SDK)")
        raise StepFailed("dotnet not found on PATH")
    sdk = subprocess.run([dotnet, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
    git = git_info()
    host = host_description()
    provenance = {"run_id": o.run_id, "recorded_utc": now_utc(), "git": git, "host": host,
                  "python": sys.version.split()[0], "dotnet_sdk": sdk, "platform": platform.platform(),
                  "corpus": str(corpus.relative_to(REPO_ROOT) if corpus.is_relative_to(REPO_ROOT) else corpus)}
    write_json_atomic(run_dir / "provenance.json", provenance)
    o.end("preflight", "passed", f".NET SDK {sdk}, Python {provenance['python']}, commit {git['commit'][:12]}"
                                 f"{' (uncommitted changes)' if git['dirty'] else ''}")

    # -- build
    o.begin("build")
    target = "HannibalProtocol.sln" if do_win_build else SIMULATOR
    code, secs = o.exec("build", [dotnet, "build", target, "-c", "Release"], timeout=1800)
    if do_win_build:
        wb = {"evidence_class": "native_windows_build" if on_windows else "engineering_simulation",
              "succeeded": code == 0, "exit_code": code, "duration_s": round(secs, 1), "target": target,
              "windows_edition": host["edition"], "windows_build": host["build"],
              "windows_11_client": bool((host.get("windows") or {}).get("windows_11_client")), "dotnet_sdk": sdk,
              "source_commit": git["commit"], "source_dirty": git["dirty"], "log": "logs/build.log",
              "recorded_utc": now_utc(),
              "meaning": ("The full solution, including the ETW collectors, services and the WPF dashboard, "
                          "compiled on this Windows host. Compilation only: it says nothing about runtime "
                          "behaviour on Windows.")}
        write_json_atomic(run_dir / "windows_build.json", wb)
    if code != 0:
        o.end("build", "failed", f"exit {code}; see logs/build.log")
        raise StepFailed("build failed")
    o.end("build", "passed", f"{target} in {secs:.0f} s")

    # -- suites
    if suites:
        results = []
        py = sys.executable
        suite_defs = [
            ("pytest", "Python test suite", [py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/python"], 1200),
            ("core-tests", "Core runtime tests",
             [dotnet, "run", "--project", "tests/Hannibal.Core.Tests", "-c", "Release"], 1200),
            ("smoke-tests", "Safety policy smoke tests",
             [dotnet, "run", "--project", "tests/Hannibal.SmokeTests", "-c", "Release"], 900),
            ("drill", "Synthetic drill",
             [dotnet, "run", "--project", SIMULATOR, "-c", "Release", "--no-build", "--", str(run_dir / "drill")], 600),
        ]
        for sid, label, argv, timeout in suite_defs:
            o.begin(sid)
            code, secs = o.exec(sid, argv, timeout)
            state = "passed" if code == 0 else "failed"
            tail = _tail(o.logs / f"{sid}.log")
            results.append({"name": sid, "label": label, "status": state, "exit_code": code,
                            "duration_s": round(secs, 1), "log": f"logs/{sid}.log", "summary": tail})
            o.end(sid, state, tail)
        write_json_atomic(run_dir / "suite_results.json",
                          {"run_id": o.run_id, "source_commit": git["commit"], "source_dirty": git["dirty"],
                           "evidence_class": "engineering_simulation", "suites": results})

    # -- scenarios
    o.begin("scenarios")
    argv = [dotnet, "run", "--project", SIMULATOR, "-c", "Release", "--no-build", "--",
            "scenarios", str(corpus), str(run_dir), "--run-id", o.run_id, "--source-commit", git["commit"],
            "--host-edition", host["edition"], "--host-build", host["build"], "--replays", str(replays)]
    code, secs = o.exec("scenarios", argv, timeout=900)
    if code != 0 or not (run_dir / "run_manifest.json").exists():
        o.end("scenarios", "failed", f"exit {code}; see logs/scenarios.log")
        raise StepFailed("scenario harness failed")
    manifest_path = run_dir / "run_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["source_dirty"] = git["dirty"]
    manifest["host"] = {"dotnet_sdk": sdk, "python": provenance["python"], "windows": host["windows"]}
    write_json_atomic(manifest_path, manifest)
    o.end("scenarios", "passed", _tail(o.logs / "scenarios.log", 2))

    # -- seal
    o.begin("seal")
    digest = seal(run_dir)
    o.end("seal", "passed", f"evidence_manifest_sha256 {digest[:16]}…")

    # -- compute + gate drafts
    o.begin("compute")
    from .cli import finalize  # local import: cli imports this module
    summary = finalize(run_dir, import_db=False)
    o.end("compute", "passed", summary)

    # -- lifecycle (CTI hypotheses, display only)
    o.begin("lifecycle")
    try:
        sys.path.insert(0, str(REPO_ROOT))
        from kg.lifecycle import write_run_lifecycle  # type: ignore[import-not-found]
        detail = write_run_lifecycle(run_dir, attack_db)
        o.end("lifecycle", "passed", detail)
    except ImportError:
        o.end("lifecycle", "skipped", "kg.lifecycle not available")

    # -- import
    o.begin("import")
    from .cli import import_run_dir
    db_path = import_run_dir(run_dir)
    o.end("import", "passed", str(db_path))


def _tail(path: Path, lines: int = 1) -> str:
    try:
        text = [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        return " | ".join(text[-lines:])[:300] if text else ""
    except OSError:
        return ""

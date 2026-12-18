"""Agent fault injection stays in the engineering simulation (Method Addenda item 4, slice B2).

Core accepts an AgentFaultPlan only through its constructor. Only the simulator, the shared test
fixtures and the Core tests may create one: no installed host, desktop app, broker or console code
may reference it, so no configuration file, IPC message or console route can inject a fault.
"""
from pathlib import Path

from evaluation import REPO_ROOT

ALLOWED = {
    "src/Hannibal.Core/Agents/AgentSupervisor.cs",   # defines it
    "src/Hannibal.Core/Agents/CoreRuntime.cs",       # accepts it in the constructor
}
ALLOWED_DIRS = ("src/Hannibal.Simulator/", "tests/Shared/", "tests/Hannibal.Core.Tests/")
NEVER = ("src/Hannibal.Windows/", "src/Hannibal.Windows.Etw/", "src/Hannibal.CoreService/", "src/Hannibal.Desktop/",
         "src/Hannibal.ContainmentBroker/", "src/Hannibal.Overwatch/", "src/Hannibal.Contracts/", "console/", "deploy/")


def _sources():
    for pattern in ("*.cs", "*.py", "*.js", "*.ps1", "*.json", "*.html"):
        for path in REPO_ROOT.rglob(pattern):
            rel = path.relative_to(REPO_ROOT).as_posix()
            if any(part in ("bin", "obj", ".venv", "runs", "node_modules") for part in path.parts):
                continue
            if rel.startswith("tests/python/"):
                continue
            yield rel, path


def test_fault_plan_is_referenced_only_by_core_the_simulator_and_tests():
    users = sorted(rel for rel, path in _sources() if "AgentFaultPlan" in path.read_text(encoding="utf-8", errors="ignore"))
    assert users, "the fault plan type should exist"
    for rel in users:
        assert rel in ALLOWED or rel.startswith(ALLOWED_DIRS), f"{rel} references AgentFaultPlan"
        assert not rel.startswith(NEVER), rel


def test_installed_host_builds_core_without_a_fault_plan():
    hosts = (REPO_ROOT / "src" / "Hannibal.Windows" / "Hosts.cs").read_text(encoding="utf-8")
    calls = [line for line in hosts.splitlines() if "new CoreRuntime(" in line]
    assert calls and all("fault" not in line.lower() for line in calls)


def test_core_refuses_any_mode_but_simulation():
    runtime = (REPO_ROOT / "src" / "Hannibal.Core" / "Agents" / "CoreRuntime.cs").read_text(encoding="utf-8")
    assert "if (options.Mode != OperatingMode.Simulation)" in runtime
    assert "throw new NotSupportedException" in runtime

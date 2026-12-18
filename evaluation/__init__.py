"""Hannibal Protocol evaluation package (SPEC-001 Gathering Results v1.1).

Turns scenario-harness runs into metric observations, evidence manifests and
*draft* gate decisions. Tooling never signs a gate: a named independent
reviewer and the product owner do (gate_decision_template.md).
"""
from __future__ import annotations

import os
import re
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
REGISTRY_DIR = PACKAGE_DIR / "registry"
TEMPLATES_DIR = PACKAGE_DIR / "templates"
SCHEMAS_DIR = PACKAGE_DIR / "schemas"


def _version() -> str:
    props = REPO_ROOT / "Directory.Build.props"
    try:
        m = re.search(r"<Version>([^<]+)</Version>", props.read_text(encoding="utf-8"))
        return m.group(1) if m else "0.0.0"
    except OSError:
        return "0.0.0"


__version__ = _version()


def runs_dir() -> Path:
    """Where run directories live (gitignored). Override with HANNIBAL_RUNS_DIR."""
    return Path(os.environ.get("HANNIBAL_RUNS_DIR") or REPO_ROOT / "runs")


def evidence_dir() -> Path:
    """Milestone evidence repository (gitignored). Override with HANNIBAL_EVIDENCE_DIR."""
    return Path(os.environ.get("HANNIBAL_EVIDENCE_DIR") or REPO_ROOT / "evidence-store")


RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")

"""Protected scope: what the learning system may never change (Method Addenda item 2).

The manifest is evaluation/registry/protected_scope.json. A promotion candidate
declares the kinds of change it makes and, where known, the files it changes.
`check_changes` fails closed: a candidate is allowed only if it declares at least
one kind, every kind is a learnable kind, and no changed path is protected.

This module only checks. It never signs, promotes or deploys anything.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import REGISTRY_DIR, REPO_ROOT

MANIFEST_PATH = REGISTRY_DIR / "protected_scope.json"
REASON = "PROTECTED_INVARIANT"


def load(path: Path = MANIFEST_PATH) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _norm(p: str) -> str:
    p = str(p).replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def protected_paths(manifest: dict | None = None) -> list[tuple[str, str]]:
    """(scope_id, path) pairs. A path ending in '/' protects everything under it."""
    manifest = manifest or load()
    return [(s["scope_id"], _norm(p)) for s in manifest["scopes"] for p in s["paths"]]


def scope_of_path(path: str, manifest: dict | None = None) -> str | None:
    p = _norm(path)
    for scope_id, q in protected_paths(manifest):
        if (q.endswith("/") and p.startswith(q)) or p == q:
            return scope_id
    return None


def scope_of_kind(kind: str, manifest: dict | None = None) -> str | None:
    manifest = manifest or load()
    for s in manifest["scopes"]:
        if kind in s["protected_change_kinds"]:
            return s["scope_id"]
    return None


def check_changes(change_kinds: list[str] | None, changed_paths: list[str] | None = None,
                  manifest: dict | None = None) -> dict:
    """Check a candidate's declared changes against the protected scope. Fails closed."""
    manifest = manifest or load()
    learnable = set(manifest["learnable_change_kinds"])
    violations: list[dict] = []
    kinds = [str(k).strip() for k in (change_kinds or []) if str(k).strip()]
    if not kinds:
        violations.append({"code": REASON, "scope": None, "item": None,
                           "reason": "The candidate does not declare what it changes"})
    for k in kinds:
        scope = scope_of_kind(k, manifest)
        if scope:
            violations.append({"code": REASON, "scope": scope, "item": k,
                               "reason": f"Change kind {k!r} is in the protected scope {scope!r}"})
        elif k not in learnable:
            violations.append({"code": REASON, "scope": None, "item": k,
                               "reason": f"Change kind {k!r} is not a declared learnable kind "
                                         f"({', '.join(sorted(learnable))})"})
    for p in changed_paths or []:
        if not str(p).strip():
            continue
        scope = scope_of_path(p, manifest)
        if scope:
            violations.append({"code": REASON, "scope": scope, "item": _norm(p),
                               "reason": f"File {_norm(p)!r} is in the protected scope {scope!r}"})
    return {"allowed": not violations, "change_kinds": kinds,
            "changed_paths": [_norm(p) for p in (changed_paths or []) if str(p).strip()],
            "violations": violations, "manifest": manifest.get("registry")}


def missing_paths(manifest: dict | None = None, root: Path = REPO_ROOT) -> list[str]:
    """Manifest paths that do not exist in the repository (a stale manifest)."""
    return [p for _, p in protected_paths(manifest) if not (root / p).exists()]


def codeowners_paths(path: Path = REPO_ROOT / ".github" / "CODEOWNERS") -> list[str]:
    """Paths named in CODEOWNERS, without the leading '/'."""
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(_norm(line.split()[0]))
    return out

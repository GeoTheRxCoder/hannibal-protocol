"""Evidence manifests and gate evidence bundles (SPEC-001 Gathering Results v1.1 §9.1, §9.2).

``seal`` hashes every raw evidence file of a run into ``evidence_manifest.json`` and
writes the SHA-256 of that manifest file into ``run_manifest.json`` as
``evidence_manifest_sha256``. Files that are written after sealing (the run
manifest itself, orchestration status and log, and ``derived/`` outputs) are
not part of the sealed set; derived outputs reference the sealed digest instead.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from . import evidence_dir

MANIFEST = "evidence_manifest.json"
UNSEALED = {"run_manifest.json", MANIFEST, "status.json", "orchestrator.log"}
UNSEALED_DIRS = {"derived"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _evidence_files(run_dir: Path) -> list[Path]:
    out = []
    for p in sorted(run_dir.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(run_dir)
        if rel.parts[0] in UNSEALED_DIRS or (len(rel.parts) == 1 and rel.name in UNSEALED):
            continue
        out.append(p)
    return out


def write_json_atomic(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def seal(run_dir: str | Path) -> str:
    """Hash the run's evidence files and record the manifest digest in run_manifest.json."""
    run_dir = Path(run_dir)
    manifest_path = run_dir / "run_manifest.json"
    run_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = [{"path": p.relative_to(run_dir).as_posix(), "sha256": sha256_file(p), "bytes": p.stat().st_size}
             for p in _evidence_files(run_dir)]
    evidence = {"run_id": run_manifest["run_id"], "algorithm": "sha256",
                "sealed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "files": files}
    write_json_atomic(run_dir / MANIFEST, evidence)
    digest = sha256_file(run_dir / MANIFEST)
    run_manifest["evidence_manifest_sha256"] = digest
    write_json_atomic(manifest_path, run_manifest)
    return digest


def verify(run_dir: str | Path) -> dict:
    """Recompute every hash. Returns {"ok": bool, "problems": [...], "files": n}."""
    run_dir = Path(run_dir)
    problems: list[str] = []
    mpath = run_dir / MANIFEST
    if not mpath.exists():
        return {"ok": False, "problems": ["run is not sealed: evidence_manifest.json missing"], "files": 0}
    run_manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    digest = sha256_file(mpath)
    if run_manifest.get("evidence_manifest_sha256") != digest:
        problems.append("run_manifest.json evidence_manifest_sha256 does not match evidence_manifest.json")
    listed = json.loads(mpath.read_text(encoding="utf-8"))
    seen = set()
    for f in listed["files"]:
        p = run_dir / f["path"]
        seen.add(f["path"])
        if not p.is_file():
            problems.append(f"missing: {f['path']}")
        elif sha256_file(p) != f["sha256"]:
            problems.append(f"changed: {f['path']}")
    for p in _evidence_files(run_dir):
        rel = p.relative_to(run_dir).as_posix()
        if rel not in seen:
            problems.append(f"added after sealing: {rel}")
    return {"ok": not problems, "problems": problems, "files": len(listed["files"]), "evidence_manifest_sha256": digest}


def bundle(run_dir: str | Path, gate_id: str, draft: dict, draft_md: str, store: Path | None = None) -> Path:
    """Copy a gate evidence bundle into the milestone evidence repository (§9.2 items 1-4).

    Layout: <store>/<gate_id>/<run_id>/ with the run and evidence manifests, scenario list,
    raw results, the computed report and the draft decision. Items 5-7 (native logs, security
    findings, reviewer decision) are added by people; README.txt lists what is still missing."""
    run_dir = Path(run_dir)
    store = Path(store) if store else evidence_dir()
    run_manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    dest = store / gate_id / run_manifest["run_id"]
    dest.mkdir(parents=True, exist_ok=True)
    copies = ["run_manifest.json", MANIFEST, "scenario_results.csv", "scenario_checks.json",
              "suite_results.json", "windows_build.json", "derived/evaluation_report.json",
              "derived/metric_observations.json"]
    copied = []
    for rel in copies:
        src = run_dir / rel
        if src.exists():
            target = dest / Path(rel).name
            shutil.copy2(src, target)
            copied.append(Path(rel).name)
    write_json_atomic(dest / "gate_draft.json", draft)
    (dest / "gate_draft.md").write_text(draft_md, encoding="utf-8")
    index = {"gate_id": gate_id, "run_id": run_manifest["run_id"],
             "evidence_manifest_sha256": run_manifest.get("evidence_manifest_sha256"),
             "evidence_class": run_manifest.get("evidence_class"),
             "files": {name: sha256_file(dest / name) for name in sorted(copied + ["gate_draft.json", "gate_draft.md"])}}
    write_json_atomic(dest / "bundle_index.json", index)
    (dest / "README.txt").write_text(
        f"Gate evidence bundle for {gate_id}, run {run_manifest['run_id']} "
        f"({run_manifest.get('evidence_class')}).\n\n"
        "Included (SPEC-001 GR v1.1 9.2 items 1-4): run manifest, evidence manifest, scenario list and raw\n"
        "results, metric calculations with denominators, intervals and exclusions, and a DRAFT decision.\n\n"
        "Still to be added by people before signing (items 5-7):\n"
        "  - Windows-native logs, event-gap reports, screenshots and broker receipts\n"
        "  - security findings, severity, remediation, retest result and residual risk\n"
        "  - the independent reviewer's decision and the exact feature scope approved\n\n"
        "The full raw evidence stays in the run directory; evidence_manifest.json lists every file and hash.\n",
        encoding="utf-8")
    return dest

"""CSVSE: Continuous Security Validation and Simulation Engine (Method Addenda item 22).

Owner decisions R18–R20 (docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md): CSVSE is
the scenario harness and the evaluation orchestrator plus

  change validation   compare a run's decisions, scenario by scenario, with the committed
                      baseline and report every change before anything is promoted
  channel ablation    re-run the corpus with one capture channel removed at a time and report
                      which scenarios lose their detection
  rollback drill      restore a known-good model release without the failed one, and record
                      the release and rollback in a scratch evaluation store

It starts from the command line and CI only (R19, R20): there is no Lab Console action and no
scheduled task. Every result is engineering simulation evidence. Ablation counts show how much
each channel contributes to these synthetic scenarios; they are not detection rates.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import REGISTRY_DIR, REPO_ROOT, runs_dir
from .evidence import write_json_atomic
from .stats import wilson

SIMULATOR = "src/Hannibal.Simulator"
DEFAULT_CORPUS = REPO_ROOT / "scenarios" / "corpus-sim-0.1"
BASELINE_DIR = REGISTRY_DIR / "baselines"
BASELINE_FORMAT = "csvse-baseline/1"
EVIDENCE_CLASS = "engineering_simulation"
PROCESS_CHANNEL = "etw-kernel-process"

# Keys that hold wall-clock or run-specific values. The harness clock starts at the real run
# start time, so these differ between runs even when every decision is the same.
_VOLATILE_SUFFIXES = ("_ms", "_utc")
_VOLATILE_KEYS = {"latency", "latency_ms", "evidence_sha256", "signatures", "definition_sha256"}
# Written into every folder CSVSE creates. CSVSE clears an existing output folder only if it
# carries this marker, so a mistyped --out can never delete someone's files.
OUTPUT_MARKER = ".csvse-output"


def _load(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _stable(obj):
    """Drop timing and run-specific values, keep every decision-bearing value."""
    if isinstance(obj, dict):
        return {k: _stable(v) for k, v in obj.items()
                if k not in _VOLATILE_KEYS and not k.endswith(_VOLATILE_SUFFIXES)}
    if isinstance(obj, list):
        return [_stable(v) for v in obj]
    return obj


def fresh_output_dir(out: Path) -> Path:
    """Return `out` as an empty CSVSE output folder (absolute). Refuses to clear anything else."""
    out = Path(out).resolve()
    if out.exists():
        if not out.is_dir():
            raise SystemExit(f"{out} exists and is not a folder")
        if (out / OUTPUT_MARKER).exists():
            shutil.rmtree(out)
        elif any(out.iterdir()):
            raise SystemExit(f"refusing to clear {out}: it is not empty and was not made by CSVSE. "
                             "Choose a new or empty folder for --out.")
    out.mkdir(parents=True, exist_ok=True)
    (out / OUTPUT_MARKER).write_text("Made by python -m evaluation csvse; cleared on the next run.\n",
                                     encoding="utf-8")
    return out


def corpus_name(corpus_id: str) -> str:
    return str(corpus_id).split("@", 1)[0]


# ------------------------------------------------------------------ change validation --

def decision_signature(run_dir: Path) -> dict:
    """The decisions of one harness run, scenario by scenario, without timing values."""
    run_dir = Path(run_dir)
    checks = _load(run_dir / "scenario_checks.json")
    manifest = _load(run_dir / "run_manifest.json")
    out = {}
    for c in checks["scenarios"]:
        sid = c["scenario_id"]
        ev = _load(run_dir / "scenarios" / sid / "evidence.json")
        out[sid] = _stable({
            "outcome": c["outcome"],
            "hannibal_detected": c["hannibal_detected"],
            "baseline_validated": c["baseline_validated"],
            "containment_approved_simulated": ev.get("containment_approved_simulated"),
            "negative_outcome": c.get("negative_outcome"),
            "inconclusive_reason": ev.get("inconclusive_reason", ""),
            "expectations_met": c["expectations_met"],
            "replay_consistent": c.get("replay_consistent"),
            "decisions": ev.get("decisions", []),
            "actions": ev.get("actions", []),
            "incidents": ev.get("incidents", []),
            "sentry_health": ev.get("sentry_health"),
            "ingest": [_ingest_entry(e) for e in ev.get("ledger", [])],
            **_fabric_entries(ev),
        })
    return {"corpus_id": manifest["scenario_corpus_id"], "ablated_channel": manifest.get("ablated_channel"),
            "source_commit": manifest.get("source_commit"), "source_dirty": manifest.get("source_dirty"),
            "test_harness_version": manifest.get("test_harness_version"), "scenarios": out}


def _fabric_entries(ev: dict) -> dict:
    """Slice B2 parts of the signature, present only in scenarios that use them, so the signatures of
    scenarios without agent faults or peer devices (all of corpus-sim-0.1) are unchanged: how each
    faulted agent stage ended, and how the peer intake answered each peer message."""
    out = {}
    agents = ev.get("agents") or {}
    if agents.get("faulted"):
        out["agent_faults"] = {name: {k: st.get(k) for k in ("state", "restarts", "crashes")}
                               for name, st in sorted((agents.get("stages") or {}).items())}
    if ev.get("peer_ledger"):
        out["peer_ingest"] = [{k: e.get(k) for k in ("op", "device", "kind", "accepted", "code", "late_reason",
                                                     "order_uncertain")} for e in ev["peer_ledger"]]
    return out


def _ingest_entry(e: dict) -> dict:
    """One ledger entry of the decision signature. A flood step's entry also carries its count; single
    ingests have no count, so signatures of runs made before flood steps existed are unchanged."""
    entry = {k: e.get(k) for k in ("op", "channel", "kind", "accepted", "code")}
    if "count" in e:
        entry["count"] = e["count"]
    return entry


def baseline_path(corpus_id: str) -> Path:
    return BASELINE_DIR / f"{corpus_name(corpus_id)}.json"


def make_baseline(run_dir: Path, out: Path | None = None) -> Path:
    sig = decision_signature(run_dir)
    if sig["ablated_channel"]:
        raise SystemExit("an ablation run cannot be a baseline")
    out = Path(out) if out else baseline_path(sig["corpus_id"])
    doc = {
        "format": BASELINE_FORMAT,
        "corpus_id": sig["corpus_id"],
        "evidence_class": EVIDENCE_CLASS,
        "recorded_from": {"source_commit": sig["source_commit"], "source_dirty": sig["source_dirty"],
                          "test_harness_version": sig["test_harness_version"]},
        "note": ("Expected decisions for every scenario, without timing values. CSVSE change validation fails on "
                 "any difference. This file is in the protected scope (evaluation/registry/): replacing it is a "
                 "reviewed change, made only when a decision change is intended and explained."),
        "scenarios": sig["scenarios"],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return out


def _diff(a, b, path: str = "") -> list[dict]:
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            out += _diff(a.get(k), b.get(k), f"{path}.{k}" if path else k)
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += _diff(x, y, f"{path}[{i}]")
        return out
    return [] if a == b else [{"field": path, "baseline": a, "candidate": b}]


def check_changes(run_dir: Path, baseline: Path | None = None) -> dict:
    """Compare a run with the baseline. `changed` is empty only if every decision matches."""
    sig = decision_signature(run_dir)
    baseline = Path(baseline) if baseline else baseline_path(sig["corpus_id"])
    if not baseline.exists():
        raise SystemExit(f"no baseline at {baseline}: record one with `python -m evaluation csvse baseline <run>`")
    base = _load(baseline)
    notes = []
    if corpus_name(base["corpus_id"]) != corpus_name(sig["corpus_id"]):
        raise SystemExit(f"baseline is for {base['corpus_id']}, the run is {sig['corpus_id']}")
    if base["corpus_id"] != sig["corpus_id"]:
        notes.append("The corpus digest differs from the baseline's (for example line endings on a Windows "
                     "checkout); decisions are still compared scenario by scenario.")
    if sig["ablated_channel"]:
        notes.append(f"This is an ablation run ({sig['ablated_channel']} removed); differences are expected.")
    changed, missing, added = {}, [], []
    for sid, expected in base["scenarios"].items():
        got = sig["scenarios"].get(sid)
        if got is None:
            missing.append(sid)
            continue
        d = _diff(expected, got)
        if d:
            changed[sid] = d
    added = sorted(set(sig["scenarios"]) - set(base["scenarios"]))
    return {
        "check": "csvse_change_validation", "evidence_class": EVIDENCE_CLASS,
        "run": str(run_dir), "baseline": str(baseline.relative_to(REPO_ROOT) if baseline.is_relative_to(REPO_ROOT) else baseline),
        "corpus_id": sig["corpus_id"], "baseline_corpus_id": base["corpus_id"],
        "scenarios_compared": len(base["scenarios"]) - len(missing),
        "unchanged": not (changed or missing or added),
        "changed": changed, "missing_from_run": missing, "not_in_baseline": added, "notes": notes,
    }


# ------------------------------------------------------------------------ simulator --

def _dotnet() -> str:
    d = shutil.which("dotnet")
    if not d:
        raise SystemExit("dotnet not found on PATH (install the .NET 10 SDK)")
    return d


def simulator(args: list[str], log: Path, build: bool = False, timeout: int = 1800) -> int:
    """Run the simulator with a fixed argument list (never a shell); output goes to `log`."""
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1", DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1")
    argv = [_dotnet(), "run", "--project", SIMULATOR, "-c", "Release", *([] if build else ["--no-build"]), "--", *args]
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "w", encoding="utf-8", errors="replace") as fh:
        fh.write("$ " + " ".join(argv) + "\n\n")
        fh.flush()
        try:
            return subprocess.run(argv, cwd=REPO_ROOT, stdout=fh, stderr=subprocess.STDOUT, env=env,
                                  timeout=timeout, stdin=subprocess.DEVNULL).returncode
        except subprocess.TimeoutExpired:
            fh.write(f"\n[csvse] timed out after {timeout} s\n")
            return 124


# ------------------------------------------------------------------ channel ablation --

def corpus_channels(corpus: Path) -> list[str]:
    """Capture channels the corpus's scenarios emit on, in first-use order."""
    corpus = Path(corpus)
    seen: list[str] = []
    for f in _load(corpus / "corpus.json")["scenarios"]:
        for st in _load(corpus / f).get("steps", []):
            ch = PROCESS_CHANNEL if st.get("op") == "process" else st.get("channel")
            if ch and ch not in seen:
                seen.append(ch)
    return seen


def _detections(checks: dict) -> dict:
    by = {c["scenario_id"]: c for c in checks["scenarios"]}
    mal = [s for s, c in by.items() if c["ground_truth"] == "malicious"]
    ben = [s for s, c in by.items() if c["ground_truth"] == "benign"]
    return {"by": by, "malicious": mal, "benign": ben,
            "detected": sorted(s for s in mal if by[s]["hannibal_detected"]),
            "false_positive": sorted(s for s in ben if by[s]["outcome"] == "false_positive")}


def _count(k: int, n: int) -> dict:
    ci = wilson(k, n)
    return {"numerator": k, "denominator": n, "ci95": list(ci) if ci else None, "ci_method": "wilson"}


def ablate(corpus: Path = DEFAULT_CORPUS, out: Path | None = None, channels: list[str] | None = None,
           build: bool = False, say=print) -> dict:
    # Absolute paths: the simulator runs with the repository as its working folder.
    corpus = Path(corpus).resolve()
    out = fresh_output_dir(Path(out) if out else runs_dir() / "csvse" / "ablation")
    channels = channels or corpus_channels(corpus)
    say(f"CSVSE channel ablation over {corpus.name}: reference run, then {len(channels)} channel(s) removed one at a time")
    code = simulator(["scenarios", str(corpus), str(out / "reference"), "--run-id", "csvse-reference",
                      "--replays", "1"], out / "logs" / "reference.log", build=build)
    if code != 0:
        raise SystemExit(f"reference run failed (exit {code}); see {out / 'logs' / 'reference.log'}")
    ref = _detections(_load(out / "reference" / "scenario_checks.json"))
    rows = []
    for ch in channels:
        code = simulator(["scenarios", str(corpus), str(out / f"ablate-{ch}"), "--run-id", f"csvse-ablate-{ch}",
                          "--replays", "1", "--ablate", ch], out / "logs" / f"ablate-{ch}.log")
        if code != 0:
            raise SystemExit(f"ablation run for {ch} failed (exit {code}); see {out / 'logs' / f'ablate-{ch}.log'}")
        got = _detections(_load(out / f"ablate-{ch}" / "scenario_checks.json"))
        lost = sorted(set(ref["detected"]) - set(got["detected"]))
        gained = sorted(set(got["detected"]) - set(ref["detected"]))
        outcome_changes = {s: {"reference": ref["by"][s]["outcome"], "ablated": got["by"][s]["outcome"]}
                           for s in ref["by"] if s in got["by"] and ref["by"][s]["outcome"] != got["by"][s]["outcome"]}
        rows.append({"channel": ch,
                     "malicious_detected": _count(len(got["detected"]), len(got["malicious"])),
                     "lost_detection": lost, "gained_detection": gained,
                     "benign_false_positives": _count(len(got["false_positive"]), len(got["benign"])),
                     "outcome_changes": outcome_changes})
        say(f"  without {ch:<22} detected {len(got['detected'])}/{len(got['malicious'])} malicious scenarios"
            f"; lost {len(lost)}{': ' + ', '.join(lost) if lost else ''}")
    report = {
        "check": "csvse_channel_ablation", "evidence_class": EVIDENCE_CLASS, "corpus": corpus.name,
        "reference": {"malicious_detected": _count(len(ref["detected"]), len(ref["malicious"])),
                      "benign_false_positives": _count(len(ref["false_positive"]), len(ref["benign"]))},
        "channels": rows,
        "note": ("Counts on a synthetic corpus show which scenarios depend on each capture channel. They are not "
                 "detection rates and say nothing about real-world protection. Channels with no collector in the "
                 "harness (for example the WFP network-event channel) cannot be ablated here."),
    }
    write_json_atomic(out / "ablation_report.json", report)
    say(f"Ablation report: {out / 'ablation_report.json'}")
    return report


# -------------------------------------------------------------------- rollback drill --

def rollback_drill(out: Path | None = None, build: bool = False, say=print) -> dict:
    """Run the simulator's rollback drill, then record it in a scratch evaluation store."""
    import sqlite3

    from . import store
    out = fresh_output_dir(Path(out) if out else runs_dir() / "csvse" / "rollback-drill")
    code = simulator(["rollback-drill", str(out)], out / "logs" / "rollback-drill.log", build=build)
    receipt_path = out / "rollback_drill.json"
    if not receipt_path.exists():
        raise SystemExit(f"rollback drill wrote no receipt (exit {code}); see {out / 'logs' / 'rollback-drill.log'}")
    r = _load(receipt_path)
    checks = [{"check": c["check"], "passed": c["passed"], "detail": c["detail"], "where": "simulator"}
              for c in r["checks"]]

    def note(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "passed": passed, "detail": detail, "where": "evaluation store"})

    db_path = out / "drill_store.db"
    if not r["passed"] or not all(r[k]["artifact_sha256"] for k in ("known_good", "failed", "restored")):
        note("store_steps", False, "skipped: the simulator drill failed, so there is no restore to record")
        return _drill_report(out, code, checks, db_path, r, say)
    with store.connect(db_path) as db:
        good, bad = "drill-model-v3", "drill-model-v4"
        for rid, part, prev in ((good, r["known_good"], None), (bad, r["failed"], good)):
            store.record_release(db, release_id=rid, candidate_id=rid, artifact_type=r["artifact_type"],
                                 version=str(part["version"]), artifact_hash=part["artifact_sha256"],
                                 signature=f"bundle-sha256:{part['bundle_sha256']}", evidence_class=EVIDENCE_CLASS,
                                 change_kinds=["model_weights"], stage="offline_evaluation", previous_release_id=prev)
            store.record_gate_result(db, gate_result_id=f"{rid}-offline", release_id=rid, gate_name="offline_evaluation",
                                     result="PASS", metrics={"source": "rollback drill fixture"},
                                     evidence_class=EVIDENCE_CLASS)
            store.promote(db, rid, "shadow")
        try:
            store.record_rollback(db, rollback_id="drill-wrong-hash", release_id=bad, previous_release_id=good,
                                  trigger_reason="negative check", initiated_by="csvse", simulated=True,
                                  evidence_class=EVIDENCE_CLASS, restored_artifact_hash=r["failed"]["artifact_sha256"],
                                  verification={})
            note("store_refuses_wrong_restore", False, "a rollback to the failed artifact was accepted")
        except sqlite3.IntegrityError as exc:
            note("store_refuses_wrong_restore", True, f"refused: {exc}")
        store.record_gate_result(db, gate_result_id=f"{bad}-shadow", release_id=bad, gate_name="shadow",
                                 result="PASS", metrics={"source": "rollback drill fixture"},
                                 evidence_class=EVIDENCE_CLASS)
        try:
            store.promote(db, bad, "controlled_pilot")
            note("store_refuses_simulated_pilot", False, "a simulation release reached the pilot stage")
        except sqlite3.IntegrityError as exc:
            note("store_refuses_simulated_pilot", True,
                 f"refused even after a shadow PASS (simulation evidence, no human approval): {exc}")
        store.record_rollback(db, rollback_id="drill-rollback", release_id=bad, previous_release_id=good,
                              trigger_reason=r["trigger_reason"], initiated_by="csvse", simulated=True,
                              evidence_class=EVIDENCE_CLASS, restored_artifact_hash=r["restored"]["artifact_sha256"],
                              verification={"receipt": "rollback_drill.json", "passed": r["passed"],
                                            "restored_version": r["restored"]["version"]})
        note("rollback_recorded", [x["rollback_id"] for x in store.rollbacks(db)] == ["drill-rollback"],
             "restored artifact equals the known-good release artifact")
    return _drill_report(out, code, checks, db_path, r, say)


def _drill_report(out: Path, code: int, checks: list[dict], db_path: Path, r: dict, say) -> dict:
    passed = code == 0 and all(c["passed"] for c in checks)
    report = {"check": "csvse_rollback_drill", "evidence_class": EVIDENCE_CLASS, "simulated": True,
              "passed": passed, "checks": checks, "store": str(db_path.name), "limits": r["limits"]}
    write_json_atomic(out / "rollback_drill_report.json", report)
    for c in checks:
        say(f"  {'PASS' if c['passed'] else 'FAIL'} {c['check']}: {c['detail']}")
    say(f"Rollback drill {'passed' if passed else 'FAILED'}. Report: {out / 'rollback_drill_report.json'}")
    return report


# ------------------------------------------------------------------------------ CLI --

def _short(v, limit: int = 140) -> str:
    if isinstance(v, list):
        return f"[{len(v)} item{'s' if len(v) != 1 else ''}]" if len(json.dumps(v)) > limit else json.dumps(v)
    t = json.dumps(v)
    return t if len(t) <= limit else t[:limit - 3] + "..."


def main(a) -> int:
    from .cli import _resolve_run
    if a.csvse_cmd == "baseline":
        path = make_baseline(_resolve_run(a.run), Path(a.out) if a.out else None)
        print(f"wrote {path}")
        return 0
    if a.csvse_cmd == "check":
        rep = check_changes(_resolve_run(a.run), Path(a.baseline) if a.baseline else None)
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            write_json_atomic(Path(a.out), rep)
        for n in rep["notes"]:
            print("note: " + n)
        if rep["unchanged"]:
            print(f"CSVSE change validation: no decision changed in {rep['scenarios_compared']} scenarios "
                  f"(baseline {rep['baseline']})")
            return 0
        print(f"CSVSE change validation: decisions CHANGED against {rep['baseline']}")
        for sid, diffs in rep["changed"].items():
            for d in diffs[:10]:
                print(f"  {sid} {d['field']}: {_short(d['baseline'])} -> {_short(d['candidate'])}")
            if len(diffs) > 10:
                print(f"  {sid}: {len(diffs) - 10} more differences")
        for sid in rep["missing_from_run"]:
            print(f"  {sid}: missing from the run")
        for sid in rep["not_in_baseline"]:
            print(f"  {sid}: not in the baseline")
        print("If the change is intended, explain it in the commit and record a new baseline "
              "(a protected, reviewed change).")
        return 1
    if a.csvse_cmd == "ablate":
        channels = [c for c in (a.channels or "").split(",") if c.strip()] or None
        ablate(Path(a.corpus), Path(a.out) if a.out else None, channels, build=a.build)
        return 0
    if a.csvse_cmd == "rollback-drill":
        return 0 if rollback_drill(Path(a.out) if a.out else None, build=a.build)["passed"] else 1
    print(f"unknown csvse command {a.csvse_cmd}", file=sys.stderr)
    return 2


def add_parser(sub) -> None:
    c = sub.add_parser("csvse", help="CSVSE: change validation, channel ablation and the rollback drill")
    cs = c.add_subparsers(dest="csvse_cmd", required=True)
    b = cs.add_parser("baseline", help="record a run's decisions as the change-validation baseline")
    b.add_argument("run", help="run directory or run id")
    b.add_argument("--out", help=f"default: {BASELINE_DIR.relative_to(REPO_ROOT)}/<corpus>.json")
    k = cs.add_parser("check", help="compare a run's decisions with the baseline; exit 1 on any change")
    k.add_argument("run", help="run directory or run id")
    k.add_argument("--baseline")
    k.add_argument("--out", help="write the comparison as JSON")
    ab = cs.add_parser("ablate", help="re-run the corpus with each capture channel removed in turn")
    ab.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    ab.add_argument("--channels", help="comma-separated channels (default: every channel the corpus uses)")
    ab.add_argument("--out", help="default: <runs>/csvse/ablation")
    ab.add_argument("--build", action="store_true", help="build the simulator first")
    rd = cs.add_parser("rollback-drill", help="restore a known-good model release and record the rollback")
    rd.add_argument("--out", help="default: <runs>/csvse/rollback-drill")
    rd.add_argument("--build", action="store_true", help="build the simulator first")
    c.set_defaults(fn=main)

"""Command line: python -m evaluation <command> ...

  run        full run: build, test suites, scenario corpus, seal, compute, gate drafts, import
  new-run    scaffold a run directory for evidence collected by hand (for example on a Windows VM)
  seal       hash a run's evidence files into evidence_manifest.json
  verify     re-check every hash of a sealed run
  compute    compute metrics, observations and gate drafts into <run>/derived and import them
  gate-draft print the gate drafts; --bundle copies a gate evidence bundle to the evidence store
  report     print the Markdown report
  validate   validate a run directory or a scenario corpus against the JSON Schemas
  registry-doc  regenerate docs/GATE_REGISTRY.md from the JSON registry (--check in CI)
  csvse      CSVSE: change validation against the baseline, channel ablation, rollback drill
"""
from __future__ import annotations

import argparse
import csv
import json
import shutil
import sys
from pathlib import Path

from . import REPO_ROOT, RUN_ID_RE, TEMPLATES_DIR, __version__, runs_dir
from .evidence import bundle, seal, verify, write_json_atomic


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def finalize(run_dir: Path, import_db: bool = True) -> str:
    """Compute the report, observations and gate drafts for a run into <run>/derived."""
    from . import gates, metrics, report as report_md, store
    run_dir = Path(run_dir)
    rep = metrics.compute(run_dir)
    manifest = _load(run_dir / "run_manifest.json")
    signed = set()
    db_path = run_dir.parent / "evaluation.db"
    if db_path.exists():
        with store.connect(db_path) as db:
            signed = gates.signed_passes(store.signed_decisions(db))
    drafts = gates.draft_all(rep, manifest, _load(run_dir / "suite_results.json"),
                             _load(run_dir / "windows_build.json"), signed)
    out = run_dir / "derived"
    out.mkdir(exist_ok=True)
    write_json_atomic(out / "evaluation_report.json", rep)
    write_json_atomic(out / "metric_observations.json", rep["metric_observations"])
    write_json_atomic(out / "gate_drafts.json", drafts)
    gates.write_drafts(out, drafts, manifest, rep)
    (out / "report.md").write_text(report_md.render(rep, drafts), encoding="utf-8")
    if import_db:
        import_run_dir(run_dir)
    e = rep["efficacy"]
    g = rep["engineering"]
    return (f"recall {e['detection_recall']['numerator']}/{e['detection_recall']['denominator']}, "
            f"benign {e['benign_correctness']['numerator']}/{e['benign_correctness']['denominator']}, "
            f"M006 {g['M006']['numerator']}/{g['M006']['denominator']}, "
            f"unexplained gaps {g['M002']['unexplained_gaps']}")


def import_run_dir(run_dir: Path) -> Path:
    from . import metrics, store
    run_dir = Path(run_dir)
    run = metrics.load_run(run_dir)
    detail = {s["scenario_id"]: s for s in run.checks.get("scenarios", [])}
    obs = _load(run_dir / "derived" / "metric_observations.json") or []
    drafts = _load(run_dir / "derived" / "gate_drafts.json") or []
    db_path = run_dir.parent / "evaluation.db"
    with store.connect(db_path) as db:
        store.import_run(db, run.manifest, run.rows, detail, obs, drafts)
    return db_path


def _resolve_run(arg: str) -> Path:
    p = Path(arg)
    if p.is_dir():
        return p
    if RUN_ID_RE.match(arg) and (runs_dir() / arg).is_dir():
        return runs_dir() / arg
    raise SystemExit(f"no such run directory: {arg}")


def cmd_run(a) -> int:
    from .orchestrate import StepFailed, run
    attack_db = Path(a.attack_db) if a.attack_db else None
    try:
        run_dir = run(a.run_id, Path(a.corpus), a.replays, not a.no_suites, a.windows_build, attack_db)
    except StepFailed as exc:
        # The orchestrator has already recorded the failure in status.json and orchestrator.log.
        print(f"\nRun failed: {exc}. See the step logs under the run's logs/ folder, or open the Lab Console.",
              file=sys.stderr)
        return 1
    print(f"\nRun complete: {run_dir}")
    print(f"Report: {run_dir / 'derived' / 'report.md'}")
    return 0


def cmd_new_run(a) -> int:
    if not RUN_ID_RE.match(a.run_id):
        raise SystemExit("run id must be 1-64 letters, digits or hyphens")
    run_dir = runs_dir() / a.run_id
    if run_dir.exists():
        raise SystemExit(f"already exists: {run_dir}")
    run_dir.mkdir(parents=True)
    manifest = json.loads((TEMPLATES_DIR / "evaluation_run_template.json").read_text(encoding="utf-8"))
    manifest.update(run_id=a.run_id, spec_version="1.1", evidence_class=a.evidence_class,
                    product_mode=a.product_mode)
    write_json_atomic(run_dir / "run_manifest.json", manifest)
    shutil.copy2(TEMPLATES_DIR / "scenario_results_template.csv", run_dir / "scenario_results.csv")
    (run_dir / "README.txt").write_text(
        f"Run {a.run_id} ({a.evidence_class}, product mode {a.product_mode}).\n"
        "1. Fill run_manifest.json (SPEC-001 GR v1.1 9.1) and add one row per scenario to scenario_results.csv.\n"
        "2. Put raw evidence (logs, exports, screenshots) in this folder.\n"
        f"3. python -m evaluation validate {a.run_id}\n"
        f"4. python -m evaluation seal {a.run_id}\n"
        f"5. python -m evaluation compute {a.run_id}\n", encoding="utf-8")
    print(run_dir)
    return 0


def cmd_seal(a) -> int:
    print(seal(_resolve_run(a.run)))
    return 0


def cmd_verify(a) -> int:
    result = verify(_resolve_run(a.run))
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


def cmd_compute(a) -> int:
    run_dir = _resolve_run(a.run)
    if not (run_dir / "evidence_manifest.json").exists():
        print("warning: run is not sealed; gate criteria that need a sealed manifest will not be met", file=sys.stderr)
    print(finalize(run_dir, import_db=not a.no_import))
    print(f"wrote {run_dir / 'derived'}")
    return 0


def cmd_gate_draft(a) -> int:
    from . import gates
    run_dir = _resolve_run(a.run)
    drafts = _load(run_dir / "derived" / "gate_drafts.json")
    if drafts is None:
        finalize(run_dir, import_db=False)
        drafts = _load(run_dir / "derived" / "gate_drafts.json")
    selected = [d for d in drafts if not a.gate or d["gate_id"] == a.gate]
    if a.bundle:
        if not a.gate:
            raise SystemExit("--bundle needs --gate")
        rep = _load(run_dir / "derived" / "evaluation_report.json")
        manifest = _load(run_dir / "run_manifest.json")
        dest = bundle(run_dir, a.gate, selected[0], gates.render_markdown(selected[0], manifest, rep))
        print(f"bundle: {dest}")
    for d in selected:
        print(f"{d['gate_id']:<3} {d['status']:<8} {d['gate_name']}")
        for b in d["blocking"]:
            print(f"      - {b}")
    return 0


def cmd_report(a) -> int:
    run_dir = _resolve_run(a.run)
    md = run_dir / "derived" / "report.md"
    if not md.exists():
        finalize(run_dir, import_db=False)
    sys.stdout.write(md.read_text(encoding="utf-8"))
    return 0


def cmd_validate(a) -> int:
    from .validate import validate_corpus, validate_run
    problems = validate_corpus(a.corpus) if a.corpus else validate_run(_resolve_run(a.run))
    for p in problems:
        print(p)
    print("valid" if not problems else f"{len(problems)} problem(s)")
    return 0 if not problems else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m evaluation", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"hannibal-evaluation {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="full evaluation run")
    r.add_argument("--run-id")
    r.add_argument("--corpus", default=str(REPO_ROOT / "scenarios" / "corpus-sim-0.1"))
    r.add_argument("--replays", type=int, default=2)
    r.add_argument("--no-suites", action="store_true", help="skip pytest, Core tests, smoke tests and the drill")
    r.add_argument("--windows-build", choices=["auto", "yes", "no"], default="auto",
                   help="build the full solution (auto: only on Windows)")
    r.add_argument("--attack-db", help="ATT&CK knowledge graph (kg/build_attack_kg.py output) for lifecycle hypotheses")
    r.set_defaults(fn=cmd_run)

    n = sub.add_parser("new-run", help="scaffold a run for hand-collected evidence")
    n.add_argument("run_id")
    n.add_argument("--evidence-class", required=True,
                   choices=["native_windows_build", "native_windows_vm", "native_windows_physical", "engineering_simulation"])
    n.add_argument("--product-mode", default="B1", choices=["B0", "B1", "B2", "B3", "B4"])
    n.set_defaults(fn=cmd_new_run)

    for name, fn, helptext in [("seal", cmd_seal, "seal evidence"), ("verify", cmd_verify, "verify hashes"),
                               ("report", cmd_report, "print the Markdown report")]:
        s = sub.add_parser(name, help=helptext)
        s.add_argument("run", help="run directory or run id")
        s.set_defaults(fn=fn)

    c = sub.add_parser("compute", help="compute metrics and gate drafts")
    c.add_argument("run")
    c.add_argument("--no-import", action="store_true")
    c.set_defaults(fn=cmd_compute)

    g = sub.add_parser("gate-draft", help="show gate drafts")
    g.add_argument("run")
    g.add_argument("--gate")
    g.add_argument("--bundle", action="store_true", help="copy the gate evidence bundle to the evidence store")
    g.set_defaults(fn=cmd_gate_draft)

    v = sub.add_parser("validate", help="validate a run or a corpus")
    v.add_argument("run", nargs="?")
    v.add_argument("--corpus")
    v.set_defaults(fn=cmd_validate)

    d = sub.add_parser("registry-doc", help="regenerate docs/GATE_REGISTRY.md from the JSON registry")
    d.add_argument("--check", action="store_true", help="fail if the committed document is out of date")
    d.set_defaults(fn=lambda a: __import__("evaluation.registry_doc", fromlist=["main"]).main(check=a.check))

    from . import csvse
    csvse.add_parser(sub)

    a = p.parse_args(argv)
    if a.cmd == "validate" and not (a.run or a.corpus):
        p.error("validate needs a run or --corpus")
    return a.fn(a)

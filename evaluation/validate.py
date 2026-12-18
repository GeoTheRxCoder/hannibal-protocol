"""Schema validation for run directories and scenario corpora."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from . import SCHEMAS_DIR


def _validator(name: str):
    from jsonschema import Draft202012Validator
    schema = json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)


def _errors(validator, instance, where: str) -> list[str]:
    return [f"{where}: {'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}"
            for e in sorted(validator.iter_errors(instance), key=lambda e: list(map(str, e.absolute_path)))]


def validate_run(run_dir: str | Path) -> list[str]:
    run_dir = Path(run_dir)
    problems: list[str] = []
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    problems += _errors(_validator("evaluation_run.schema.json"), manifest, "run_manifest.json")
    rv = _validator("scenario_result.schema.json")
    with open(run_dir / "scenario_results.csv", newline="", encoding="utf-8") as fh:
        for i, row in enumerate(csv.DictReader(fh), start=2):
            problems += _errors(rv, row, f"scenario_results.csv line {i} ({row.get('scenario_id')})")
            if manifest.get("evidence_class") == "engineering_simulation" and (
                    row.get("outcome") == "prevented" or row.get("hannibal_prevented") == "true"):
                problems.append(f"scenario_results.csv line {i}: prevention recorded in an engineering simulation run")
    em = run_dir / "evidence_manifest.json"
    if em.exists():
        problems += _errors(_validator("evidence_manifest.schema.json"), json.loads(em.read_text(encoding="utf-8")),
                            "evidence_manifest.json")
    derived = run_dir / "derived"
    if (derived / "metric_observations.json").exists():
        mv = _validator("metric_observation.schema.json")
        for o in json.loads((derived / "metric_observations.json").read_text(encoding="utf-8")):
            problems += _errors(mv, o, f"metric_observations {o.get('observation_id')}")
    if (derived / "gate_drafts.json").exists():
        gv = _validator("gate_decision.schema.json")
        for d in json.loads((derived / "gate_drafts.json").read_text(encoding="utf-8")):
            problems += _errors(gv, d, f"gate_drafts {d.get('gate_id')}")
    return problems


def validate_corpus(corpus_dir: str | Path) -> list[str]:
    corpus_dir = Path(corpus_dir)
    problems: list[str] = []
    index = json.loads((corpus_dir / "corpus.json").read_text(encoding="utf-8"))
    sv = _validator("scenario_definition.schema.json")
    seen = set()
    for entry in index.get("scenarios", []):
        name = entry if isinstance(entry, str) else entry.get("file")
        path = corpus_dir / name
        if not path.is_file():
            problems.append(f"corpus.json lists a missing file: {name}")
            continue
        definition = json.loads(path.read_text(encoding="utf-8"))
        problems += _errors(sv, definition, name)
        sid = definition.get("scenario_id")
        if sid in seen:
            problems.append(f"duplicate scenario_id {sid}")
        seen.add(sid)
    return problems

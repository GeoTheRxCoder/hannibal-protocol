"""Draft gate decisions (SPEC-001 Gathering Results v1.1 §8, gate_decision_template.md).

This module only *drafts*. Every draft has ``record_kind: "draft"`` and empty
reviewer, owner and signature fields. A gate passes only when a named
independent reviewer and the product owner sign the record.

Criterion statuses:

* ``MET`` / ``NOT_MET``: evaluated from evidence of an allowed class.
* ``NOT_EVALUATED``: needs human review, or the evidence was not produced in this run.
* ``EVIDENCE_CLASS_INSUFFICIENT``: the run has no evidence of a class the criterion
  accepts (for example, engineering simulation for a native Windows criterion).

A draft's proposed status is BLOCKED unless every criterion is MET and every
prerequisite gate has a signed PASS. Tooling never proposes
CONDITIONAL_GO_WITH_REDUCED_SCOPE: reducing scope is a reviewer's decision.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import REGISTRY_DIR, TEMPLATES_DIR
from .metrics import compare, metric_value

MANIFEST_REQUIRED = ["run_id", "spec_version", "source_commit", "build_sha256", "windows_edition", "windows_build",
                     "defender_version", "feature_flags", "policy_version", "scenario_corpus_id",
                     "test_harness_version", "started_utc", "ended_utc", "evidence_manifest_sha256"]
FLAGS = ["containment_enabled", "firewall_effects_enabled", "quarantine_enabled", "cloud_enabled"]


def load_registry() -> dict:
    return json.loads((REGISTRY_DIR / "gates.json").read_text(encoding="utf-8"))


def available_classes(run_manifest: dict, windows_build: dict | None) -> set[str]:
    classes = {run_manifest.get("evidence_class", "engineering_simulation")}
    if windows_build and windows_build.get("evidence_class") == "native_windows_build":
        classes.add("native_windows_build")
    return classes


def _criterion(c: dict, ctx: dict) -> dict:
    check = c["check"]
    allowed = set(c["evidence_classes"])
    have = ctx["classes"]
    base = {"criterion_id": c["criterion_id"], "text": c["text"], "check": check["type"],
            "provisional": c.get("provisional", False), "allowed_evidence_classes": sorted(allowed)}
    if not allowed & have:
        return {**base, "status": "EVIDENCE_CLASS_INSUFFICIENT",
                "detail": f"needs {' or '.join(sorted(allowed))}; this run has {', '.join(sorted(have))}"}
    t = check["type"]
    if t == "manual":
        return {**base, "status": "NOT_EVALUATED",
                "detail": "requires human review" + ("" if "engineering_simulation" in allowed else " of native evidence")}
    if t == "suites_passed":
        suites = ctx.get("suite_results")
        if not suites:
            return {**base, "status": "NOT_EVALUATED", "detail": "suites were not run as part of this run"}
        failed = [s["name"] for s in suites.get("suites", []) if s.get("status") != "passed"]
        return {**base, "status": "NOT_MET" if failed else "MET",
                "detail": f"failed or not run: {failed}" if failed else
                f"{len(suites.get('suites', []))} suites passed on {suites.get('source_commit', '?')[:12]}"}
    if t == "windows_build_succeeded":
        wb = ctx.get("windows_build")
        if not wb:
            return {**base, "status": "NOT_EVALUATED", "detail": "no Windows build recorded"}
        where = f"{wb.get('windows_edition', '?')} build {wb.get('windows_build', '?')}"
        if not wb.get("succeeded"):
            return {**base, "status": "NOT_MET", "detail": f"{where}: build failed"}
        if c.get("requires_windows_11_client") and not wb.get("windows_11_client"):
            # Windows Server (for example a CI runner) compiles the same code but is not the target OS.
            return {**base, "status": "NOT_MET",
                    "detail": f"{where}: build succeeded, but the criterion needs a Windows 11 client host"}
        return {**base, "status": "MET", "detail": f"{where}: build succeeded"}
    if t == "manifest_complete":
        m = ctx["run_manifest"]
        missing = [k for k in MANIFEST_REQUIRED if m.get(k) in (None, "", {})]
        if m.get("model_id") is None and m.get("product_mode") not in ("B0", "B1"):
            missing.append("model_id")
        if m.get("source_dirty"):
            missing.append("source_commit (working tree had uncommitted changes)")
        return {**base, "status": "NOT_MET" if missing else "MET",
                "detail": f"missing or not reproducible: {missing}" if missing else "all §9.1 fields present; clean source tree"}
    if t == "feature_flags_off":
        flags = ctx["run_manifest"].get("feature_flags", {})
        on = [f for f in FLAGS if flags.get(f) is not False]
        return {**base, "status": "NOT_MET" if on else "MET",
                "detail": f"not off: {on}" if on else "containment, firewall effects, quarantine and cloud all off"}
    if t == "metric":
        value = metric_value(ctx["report"], check["metric_id"], check["field"])
        if value is None:
            return {**base, "status": "NOT_EVALUATED", "detail": f"{check['metric_id']} has no value in this run"}
        ok = compare(value, check["op"], check["value"])
        return {**base, "status": "MET" if ok else "NOT_MET",
                "detail": f"{check['metric_id']}.{check['field']} = {value} (rule {check['op']} {check['value']})"}
    return {**base, "status": "NOT_EVALUATED", "detail": f"unknown check type {t}"}


def draft(gate: dict, ctx: dict, signed_pass: set[str]) -> dict:
    criteria = [_criterion(c, ctx) for c in gate["criteria"]]
    blocking = []
    for pre in gate.get("prerequisites", []):
        if pre not in signed_pass:
            blocking.append(f"prerequisite {pre} has no signed PASS decision")
    for c in criteria:
        if c["status"] != "MET":
            blocking.append(f"{c['criterion_id']} {c['status']}: {c['detail']}")
    counts = {s: sum(1 for c in criteria if c["status"] == s)
              for s in ("MET", "NOT_MET", "NOT_EVALUATED", "EVIDENCE_CLASS_INSUFFICIENT")}
    m = ctx["run_manifest"]
    report = ctx["report"]
    return {
        "decision_id": f"draft:{gate['gate_id']}:{m['run_id']}",
        "gate_id": gate["gate_id"],
        "gate_name": gate["name"],
        "record_kind": "draft",
        "status": "PASS" if not blocking else "BLOCKED",
        "status_meaning": ("Proposed by tooling for review. Not a decision until signed by the independent "
                           "reviewer and the product owner."),
        "run_id": m["run_id"],
        "evidence_class": sorted(ctx["classes"]),
        "evidence_manifest_sha256": m.get("evidence_manifest_sha256"),
        "provisional_definition": gate.get("provisional", False),
        "definition_source": gate.get("definition_source"),
        "prerequisites": gate.get("prerequisites", []),
        "criteria": criteria,
        "criteria_counts": counts,
        "engineering_criteria_met": all(c["status"] == "MET" for c in criteria
                                        if "engineering_simulation" in c["allowed_evidence_classes"]
                                        and c["check"] != "manual"),
        "blocking": blocking,
        "unresolved_findings": [f"{f['scenario_id']}: {f['check']}" for f in report.get("expectation_failures", [])],
        "exclusions": report["efficacy"]["population"]["excluded"],
        "known_gaps": report.get("known_gaps", []),
        "independent_reviewer": None,
        "product_owner": None,
        "signed_utc": None,
        "release_scope": None,
    }


def draft_all(report: dict, run_manifest: dict, suite_results: dict | None = None,
              windows_build: dict | None = None, signed_pass: set[str] | None = None) -> list[dict]:
    reg = load_registry()
    ctx = {"report": report, "run_manifest": run_manifest, "suite_results": suite_results,
           "windows_build": windows_build, "classes": available_classes(run_manifest, windows_build)}
    signed_pass = signed_pass or set()
    out = [draft(g, ctx, signed_pass) for g in reg["gates"]]
    out += [draft({**t, "gate_id": t["track_id"]}, ctx, signed_pass) for t in reg.get("tracks", [])]
    return out


def render_markdown(d: dict, run_manifest: dict, report: dict) -> str:
    """Fill gate_decision_template.md. Signature fields stay blank."""
    template = (TEMPLATES_DIR / "gate_decision_template.md").read_text(encoding="utf-8")
    flags = run_manifest.get("feature_flags", {})
    eff = report["efficacy"]
    values = {
        "Gate ID": f"{d['gate_id']} ({d['gate_name']})",
        "Milestone": "not recorded in this repository (Milestones v1.0 pending)",
        "Decision": f"DRAFT, proposed {d['status']} (tooling cannot decide; see blocking items below)",
        "Product build digest": run_manifest.get("build_sha256", ""),
        "Source commit": run_manifest.get("source_commit", "") + (" (dirty tree)" if run_manifest.get("source_dirty") else ""),
        "Windows editions/builds": f"{run_manifest.get('windows_edition', '')} / {run_manifest.get('windows_build', '')}",
        "Enabled feature set": ", ".join(f"{k}={v}" for k, v in flags.items()) + f"; product mode {run_manifest.get('product_mode')}",
        "Test corpus and harness versions": f"{run_manifest.get('scenario_corpus_id', '')}; {run_manifest.get('test_harness_version', '')}",
        "Evidence manifest SHA-256": run_manifest.get("evidence_manifest_sha256") or "NOT SEALED",
        "Test results": "; ".join(f"{c['criterion_id']} {c['status']}" for c in d["criteria"]),
        "Exclusions and inconclusive cases": "; ".join(f"{e['scenario_id']} ({e['reason']})" for e in eff["population"]["excluded"]) or "none",
        "Open findings and residual risks": "; ".join(d["unresolved_findings"] + [f"{g['scenario_id']}: {g['known_gap']}" for g in d["known_gaps"]]) or "none recorded",
        "Remediation and retest references": "",
        "Independent reviewer": "",
        "Product owner": "",
        "Signed decision timestamp": "",
        "Exact authorized release scope": "",
    }
    lines = []
    for line in template.splitlines():
        key = line[2:].split(":", 1)[0] if line.startswith("- ") else None
        if key in values:
            lines.append(f"- {key}: {values[key]}".rstrip())
        else:
            lines.append(line)
    header = (f"<!-- DRAFT generated by the Hannibal evaluation tooling for run {d['run_id']}. "
              f"Evidence class: {', '.join(d['evidence_class'])}. Not a signed decision. -->\n\n")
    detail = ["", "## Criteria (draft)", "",
              "| Criterion | Status | Detail |", "|---|---|---|"]
    for c in d["criteria"]:
        detail.append(f"| {c['criterion_id']}{' (provisional)' if c['provisional'] else ''} | {c['status']} | "
                      f"{c['text']}: {c['detail']} |")
    detail += ["", "## Blocking items", ""] + ([f"- {b}" for b in d["blocking"]] or ["- none"])
    if d["provisional_definition"]:
        detail += ["", f"Gate definition is provisional: {d['definition_source']}"]
    return header + "\n".join(lines) + "\n" + "\n".join(detail) + "\n"


def signed_passes(decisions: list[dict]) -> set[str]:
    return {d["gate_id"] for d in decisions if d.get("record_kind") == "signed" and d.get("status") == "PASS"}


def write_drafts(out_dir: Path, drafts: list[dict], run_manifest: dict, report: dict) -> None:
    gates_dir = out_dir / "gates"
    gates_dir.mkdir(parents=True, exist_ok=True)
    for d in drafts:
        (gates_dir / f"{d['gate_id']}.md").write_text(render_markdown(d, run_manifest, report), encoding="utf-8")

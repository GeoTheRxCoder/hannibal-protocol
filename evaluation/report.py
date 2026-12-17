"""Human-readable evaluation report (Markdown) from the computed JSON report."""
from __future__ import annotations


def _pct(v) -> str:
    return "n/a" if v is None else f"{100 * v:.1f}%"


def _ci(p: dict) -> str:
    ci = p.get("ci95")
    s = f"[{_pct(ci[0])}, {_pct(ci[1])}]" if ci else "no interval"
    cl = p.get("cluster_conservative")
    if cl and cl.get("ci95"):
        s += f"; over {cl['clusters']} cluster{'s' if cl['clusters'] != 1 else ''} [{_pct(cl['ci95'][0])}, {_pct(cl['ci95'][1])}]"
    return s


def _prop(name: str, p: dict) -> str:
    if p.get("value") is None and p.get("reason"):
        return f"| {name} | n/a | {p['reason']} |"
    return f"| {name} | {p.get('numerator')}/{p.get('denominator')} = {_pct(p.get('value'))} | 95% CI {_ci(p)} |"


def render(report: dict, drafts: list[dict] | None = None) -> str:
    e = report["efficacy"]
    g = report["engineering"]
    m = report["manifest"]
    lines = [
        f"# Hannibal evaluation report: {report['run_id']}",
        "",
        f"> **{report['evidence_class']}** · product mode {report['product_mode']} · spec v{report['spec_version']}",
        f"> {report['framing']}",
        "",
        "## Provenance",
        "",
        f"- Source commit: `{m.get('source_commit')}`{' (uncommitted changes)' if m.get('source_dirty') else ''}",
        f"- Build SHA-256: `{m.get('build_sha256')}`",
        f"- Host: {m.get('windows_edition')} / {m.get('windows_build')}",
        f"- Corpus: `{m.get('scenario_corpus_id')}`; harness `{m.get('test_harness_version')}`; replays {m.get('replays')}",
        f"- Evidence manifest SHA-256: `{report.get('evidence_manifest_sha256') or 'NOT SEALED'}`",
        f"- Window: {m.get('started_utc')} to {m.get('ended_utc')}",
        "",
        "## Detection and benign results (§4.2)",
        "",
        e["population"]["definition"],
        "",
        "| Measure | Result | Uncertainty |",
        "|---|---|---|",
        _prop("Detection recall", e["detection_recall"]),
        _prop("False-negative rate", e["false_negative_rate"]),
        _prop("Detection-only rate", e["detection_only_rate"]),
        _prop("Prevention rate", e["prevention_rate"]),
        _prop("Detection precision (scenario mix)", e["detection_precision"]),
        _prop("Benign correctness (M014)", e["benign_correctness"]),
        "",
        "### Recall by threat family (M013)",
        "",
        "| Family | Detected | 95% CI | Scenarios |",
        "|---|---|---|---|",
    ]
    for f in e["recall_by_family"]:
        lines.append(f"| {f['threat_family']} | {f['numerator']}/{f['denominator']} | {_ci(f)} | {', '.join(f['scenarios'])} |")
    lines += ["", "### Benign scenarios by family", "", "| Family | Correct | 95% CI |", "|---|---|---|"]
    for f in e["benign_by_family"]:
        lines.append(f"| {f['threat_family']} | {f['numerator']}/{f['denominator']} | {_ci(f)} |")
    lines += ["", "### Excluded from efficacy (reported separately)", ""]
    lines += [f"- {x['scenario_id']} ({x['category']}): {x['reason']}" for x in e["population"]["excluded"]] or ["- none"]
    lines += ["", "### False positives and misses", ""]
    lines += [f"- False positive {x['scenario_id']} ({x['threat_family']}, {x['severity']}): {x['known_gap'] or 'no note'}"
              for x in e["false_positives"]]
    lines += [f"- {x['outcome']} {x['scenario_id']} ({x['threat_family']}): {x['known_gap'] or 'no note'}"
              for x in e["misses"]]
    if not e["false_positives"] and not e["misses"]:
        lines.append("- none")
    lines += [
        "",
        "## Trust, telemetry and replay",
        "",
        "| Metric | Result | Rule |",
        "|---|---|---|",
        f"| M002 event completeness | {g['M002']['expected_events']} expected, {g['M002']['received']} received, "
        f"{g['M002']['missing']} dropped by sensor ({g['M002']['reported_lost']} reported lost), "
        f"**{g['M002']['unexplained_gaps']} unexplained** | {g['M002']['rule']} |",
        f"| M006 evidence-independence negative corpus | {g['M006']['numerator']}/{g['M006']['denominator']} "
        f"rejected or downgraded, 95% CI {_ci(g['M006'])} | {g['M006']['rule']} |",
        f"| M010 deterministic replay | {g['M010']['numerator']}/{g['M010']['denominator']} identical over "
        f"{g['M010']['replays_per_scenario']} replays | same decisions on every replay |",
        f"| M011 origin references | {g['M011']['numerator']}/{g['M011']['denominator']} | every claim and finding carries roots and time |",
        f"| M012 missing-telemetry visibility | {g['M012']['numerator']}/{g['M012']['denominator']} | {g['M012']['rule']} |",
        f"| Latency (engineering) | p50 {g['latency']['p50_ms']} ms, p95 {g['latency']['p95_ms']} ms, "
        f"{g['latency']['within_5s']['numerator']}/{g['latency']['within_5s']['denominator']} within 5 s | {g['latency']['meaning']} |",
        "",
        "## Metric coverage",
        "",
        "| Metric | Status | Summary |",
        "|---|---|---|",
    ]
    for s in report["metric_status"]:
        lines.append(f"| {s['metric_id']} {s['metric_name']}{' (provisional)' if s['provisional'] else ''} | "
                     f"{s['status']} | {s['summary']} |")
    if drafts:
        lines += ["", "## Gate drafts (not decisions)", "",
                  "| Gate | Proposed | Met | Not met | Not evaluated | Evidence class insufficient |",
                  "|---|---|---|---|---|---|"]
        for d in drafts:
            c = d["criteria_counts"]
            lines.append(f"| {d['gate_id']} {d['gate_name']} | {d['status']} | {c['MET']} | {c['NOT_MET']} | "
                         f"{c['NOT_EVALUATED']} | {c['EVIDENCE_CLASS_INSUFFICIENT']} |")
        lines += ["", "Every gate needs a signed decision by an independent reviewer and the product owner. "
                      "Engineering simulation evidence never satisfies a native Windows criterion."]
    if report.get("expectation_failures"):
        lines += ["", "## Scenario expectations not met", ""]
        lines += [f"- {x['scenario_id']} {x['check']}: expected {x['expected']}, observed {x['observed']}"
                  for x in report["expectation_failures"]]
    if report.get("warnings"):
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in report["warnings"]]
    return "\n".join(lines) + "\n"

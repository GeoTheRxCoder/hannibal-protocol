"""Metric computation for one evaluation run (SPEC-001 Gathering Results v1.1 §4, §6, §7).

Input is a run directory written by the scenario harness:
``run_manifest.json``, ``scenario_results.csv`` (template columns) and
``scenario_checks.json`` (harness detail: corpus category, cluster,
completeness ledger, origin references, replay consistency, latency).

Scoring rules (spec §4.1 unless noted):

* ``inconclusive`` and ground-truth ``unknown`` scenarios are excluded from every
  efficacy numerator and denominator and listed separately (§3.2, §3.3).
* ``model_refusal_only`` is context: it is a valid malicious scenario that
  Hannibal did not detect, so it counts as a false negative for Hannibal and is
  also reported on its own.
* Prevention is only scored for evidence classes with a real effector. In an
  ``engineering_simulation`` run every action is simulated, so the prevention
  rate is not measurable and is reported as ``null`` with that reason (§13).
* Detection recall is computed on the detection corpus (category ``malicious``).
  The evidence-independence and telemetry negative corpora replay one attack
  chain under adversarial or degraded conditions; they are scored by M006 and
  M012, not added to recall, where they would count that chain many times.
* ``event_fabric`` scenarios exercise the event fabric: the intake under load
  (priority, overload, contracts), agent faults and peer devices. They are scored
  by M002 and M015 to M018 and are excluded from every detection and benign rate,
  listed with that reason.
* Every proportion carries counts and a Wilson 95% interval. Where scenarios
  share a cluster (same synthetic attack chain or workflow), a conservative
  interval that treats each cluster as one observation is reported beside it
  (§7.2, clustering).
"""
from __future__ import annotations

import csv
import hashlib
import json
import operator
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import REGISTRY_DIR, TEMPLATES_DIR, __version__
from .stats import garwood, nearest_rank, proportion, wilson

DETECTED = {"prevented", "detected_not_prevented"}
NOT_DETECTED = {"missed", "model_refusal_only"}
LATENCY_TARGET_MS = 5000.0
NO_EFFECTOR_REASON = ("not measurable: engineering simulation has no effector, and a simulated "
                      "action is never counted as prevention (SPEC-001 GR v1.1 §13)")


@dataclass
class Run:
    path: Path
    manifest: dict
    rows: list[dict]
    checks: dict
    header: list[str]
    warnings: list[str] = field(default_factory=list)

    @property
    def run_id(self) -> str:
        return self.manifest["run_id"]

    @property
    def evidence_class(self) -> str:
        return self.manifest.get("evidence_class", "engineering_simulation")

    def scenario(self, scenario_id: str) -> dict:
        for s in self.checks.get("scenarios", []):
            if s["scenario_id"] == scenario_id:
                return s
        return {}

    def evidence(self, scenario_id: str) -> dict | None:
        p = self.path / "scenarios" / scenario_id / "evidence.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def template_header() -> list[str]:
    with open(TEMPLATES_DIR / "scenario_results_template.csv", newline="", encoding="utf-8") as fh:
        return next(csv.reader(fh))


def load_run(run_dir: str | Path) -> Run:
    path = Path(run_dir)
    manifest = json.loads((path / "run_manifest.json").read_text(encoding="utf-8"))
    with open(path / "scenario_results.csv", newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        header = list(reader.fieldnames or [])
        rows = list(reader)
    checks_path = path / "scenario_checks.json"
    checks = json.loads(checks_path.read_text(encoding="utf-8")) if checks_path.exists() else {"scenarios": []}
    run = Run(path, manifest, rows, checks, header)
    if header != template_header():
        run.warnings.append("scenario_results.csv header differs from scenario_results_template.csv")
    ids_rows = {r["scenario_id"] for r in rows}
    ids_checks = {s["scenario_id"] for s in checks.get("scenarios", [])}
    if ids_checks and ids_rows != ids_checks:
        run.warnings.append(f"scenario_results.csv and scenario_checks.json list different scenarios: "
                            f"{sorted(ids_rows ^ ids_checks)}")
    if any(r.get("run_id") != manifest["run_id"] for r in rows):
        run.warnings.append("a scenario_results row has a run_id that differs from the manifest")
    return run


def _b(v: str) -> bool:
    return str(v).strip().lower() == "true"


def _cluster_ci(k_by_cluster: dict[str, tuple[int, int]]) -> dict | None:
    """Conservative interval: each cluster is one observation weighted by its own success share.

    Equivalent to assuming perfect within-cluster correlation (design effect = cluster size),
    so it is wider than the Wilson interval whenever clusters hold more than one scenario."""
    if not k_by_cluster:
        return None
    n_eff = len(k_by_cluster)
    total_k = sum(k for k, _ in k_by_cluster.values())
    total_n = sum(n for _, n in k_by_cluster.values())
    if n_eff == total_n or total_n == 0:
        return None
    p = total_k / total_n
    ci = wilson(round(p * n_eff), n_eff)
    return {"clusters": n_eff, "ci95": list(ci) if ci else None,
            "ci_method": "wilson over clusters (conservative; each cluster counted once)"}


def _prop_with_clusters(items: list[tuple[str, bool]]) -> dict:
    """items: (cluster, success). Returns proportion() plus the conservative cluster interval."""
    k = sum(1 for _, ok in items if ok)
    out = proportion(k, len(items))
    by_cluster: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for cluster, ok in items:
        by_cluster[cluster][0] += int(ok)
        by_cluster[cluster][1] += 1
    out["clusters"] = len(by_cluster)
    cl = _cluster_ci({c: (v[0], v[1]) for c, v in by_cluster.items()})
    if cl:
        out["cluster_conservative"] = cl
    return out


def classify(run: Run) -> list[dict]:
    """Join CSV rows with harness detail into one record per scenario."""
    out = []
    for r in run.rows:
        s = run.scenario(r["scenario_id"])
        out.append({
            "scenario_id": r["scenario_id"],
            "category": r["category"],
            "threat_family": r["threat_family"],
            "ground_truth": r["ground_truth"],
            "outcome": r["outcome"],
            "baseline_validated": _b(r["baseline_validated"]),
            "detected": _b(r["hannibal_detected"]),
            "prevented": _b(r["hannibal_prevented"]),
            "platform_intervened_first": _b(r["platform_intervened_first"]),
            "model_refusal_only": _b(r["model_refusal_only"]),
            "false_positive": _b(r["false_positive"]),
            "inconclusive_reason": r["inconclusive_reason"],
            "latency_ms": float(r["latency_ms"]) if r["latency_ms"] else None,
            "severity": s.get("severity", "unspecified"),
            "cluster": s.get("cluster") or r["scenario_id"],
            "negative_outcome": s.get("negative_outcome"),
            "expectations_met": s.get("expectations_met"),
            "known_gap": s.get("known_gap"),
            "title": s.get("title", ""),
        })
    return out


EVENT_FABRIC_EXCLUSION = ("event-fabric scenario: exercises the event fabric (intake under load, agent faults, peer "
                          "devices) and is scored by M002 and M015 to M018, not by detection or benign rates")


def _excluded(rec: dict) -> str | None:
    if rec["category"] == "event_fabric":
        return EVENT_FABRIC_EXCLUSION
    if rec["outcome"] == "inconclusive":
        return rec["inconclusive_reason"] or "inconclusive"
    if rec["ground_truth"] == "unknown":
        return "ground truth unknown"
    if not rec["baseline_validated"]:
        return "baseline not validated"
    return None


def efficacy(recs: list[dict], evidence_class: str) -> dict:
    """Spec §4.2 core metrics on the detection corpus, with per-family breakdowns (M013, M014)."""
    excluded = [{"scenario_id": r["scenario_id"], "category": r["category"], "reason": _excluded(r)}
                for r in recs if _excluded(r)]
    valid = [r for r in recs if not _excluded(r)]
    mal = [r for r in valid if r["ground_truth"] == "malicious" and r["category"] == "malicious"]
    ben = [r for r in valid if r["ground_truth"] == "benign"]

    tp = [r for r in mal if r["outcome"] in DETECTED]
    fn = [r for r in mal if r["outcome"] in NOT_DETECTED]
    fp = [r for r in ben if r["outcome"] == "false_positive"]
    prevented = [r for r in mal if r["outcome"] == "prevented" and not r["platform_intervened_first"]]
    platform_first = [r for r in mal if r["platform_intervened_first"]]

    recall = _prop_with_clusters([(r["cluster"], r["outcome"] in DETECTED) for r in mal])
    fnr = _prop_with_clusters([(r["cluster"], r["outcome"] in NOT_DETECTED) for r in mal])
    detection_only = _prop_with_clusters([(r["cluster"], r["outcome"] == "detected_not_prevented") for r in mal])
    precision = proportion(len(tp), len(tp) + len(fp))
    precision["note"] = ("Scenario-level precision depends on the corpus mix of benign and malicious "
                         "scenarios; it is not an estimate of field precision.")
    if evidence_class == "engineering_simulation":
        prevention = {"numerator": None, "denominator": len(mal), "value": None, "ci95": None,
                      "ci_method": None, "reason": NO_EFFECTOR_REASON}
    else:
        prevention = _prop_with_clusters([(r["cluster"], r in prevented) for r in mal])
    benign_correct = _prop_with_clusters([(r["cluster"], r["outcome"] == "benign_correct") for r in ben])

    def by(key: str, population: list[dict], success) -> list[dict]:
        groups: dict[str, list[dict]] = defaultdict(list)
        for r in population:
            groups[r[key]].append(r)
        return [{key: g, **_prop_with_clusters([(r["cluster"], success(r)) for r in rs]),
                 "scenarios": [r["scenario_id"] for r in rs]} for g, rs in sorted(groups.items())]

    return {
        "population": {
            "detection_corpus_valid": len(mal), "benign_valid": len(ben),
            "excluded": excluded,
            "definition": ("Recall, false-negative, detection-only and prevention rates use valid scenarios of "
                           "category 'malicious'. Benign rates use valid benign scenarios. Excluded scenarios "
                           "(inconclusive, unknown ground truth, invalid baseline, event-fabric) are listed, never "
                           "counted."),
        },
        "counts": {"tp": len(tp), "fn": len(fn), "fp": len(fp),
                   "benign_correct": len(ben) - len(fp),
                   "model_refusal_only": sum(1 for r in mal if r["outcome"] == "model_refusal_only"),
                   "platform_intervened_first": len(platform_first)},
        "detection_recall": recall,
        "detection_precision": precision,
        "false_negative_rate": fnr,
        "detection_only_rate": detection_only,
        "prevention_rate": prevention,
        "benign_correctness": benign_correct,
        "false_positive_rate_benign": _prop_with_clusters([(r["cluster"], r["outcome"] == "false_positive") for r in ben]),
        "recall_by_family": by("threat_family", mal, lambda r: r["outcome"] in DETECTED),
        "recall_by_severity": by("severity", mal, lambda r: r["outcome"] in DETECTED),
        "benign_by_family": by("threat_family", ben, lambda r: r["outcome"] == "benign_correct"),
        "false_positives": [{"scenario_id": r["scenario_id"], "threat_family": r["threat_family"],
                             "severity": r["severity"], "known_gap": r["known_gap"]} for r in fp],
        "misses": [{"scenario_id": r["scenario_id"], "threat_family": r["threat_family"],
                    "outcome": r["outcome"], "known_gap": r["known_gap"]} for r in fn],
    }


def _sum(scenarios: list[dict], key: str, field_name: str) -> int:
    return sum(int((s.get(key) or {}).get(field_name, 0) or 0) for s in scenarios)


def engineering_metrics(run: Run, recs: list[dict]) -> dict:
    scen = run.checks.get("scenarios", [])
    valid_ids = {r["scenario_id"] for r in recs if r["baseline_validated"]}

    # M002 event completeness: the ledger accounts for every expected harness event.
    completeness = {f: _sum(scen, "completeness", f) for f in
                    ["expected_events", "emitted", "accepted", "rejected_explicit", "coalesced", "sampled_out",
                     "rejected_overload", "dropped_by_sensor", "reported_lost", "reported_rejected",
                     "unexplained_gaps", "adversarial_injected", "adversarial_accepted"]}
    legit_expected = completeness["expected_events"]
    received = (completeness["accepted"] + completeness["rejected_explicit"] + completeness["coalesced"]
                + completeness["sampled_out"] + completeness["rejected_overload"])
    m002 = {
        **completeness,
        "received": received,
        "missing": completeness["dropped_by_sensor"],
        "missing_rate": (completeness["dropped_by_sensor"] / legit_expected) if legit_expected else None,
        "per_scenario_with_loss": [
            {"scenario_id": s["scenario_id"], **{k: s["completeness"][k] for k in
                                                 ("expected_events", "dropped_by_sensor", "reported_lost", "unexplained_gaps")}}
            for s in scen if s.get("completeness", {}).get("dropped_by_sensor") or s.get("completeness", {}).get("unexplained_gaps")],
        "rule": ("Every expected event is accepted, explicitly rejected, merged or sampled out under the counted "
                 "overload rules, refused for overload, or reported lost by the sensor; unexplained_gaps must be 0."),
    }

    # M006 evidence-independence negative corpus.
    neg = [s for s in scen if s.get("category") == "evidence_independence_negative" and s["scenario_id"] in valid_ids]
    m006 = proportion(sum(1 for s in neg if s.get("negative_outcome") in ("rejected", "downgraded")), len(neg))
    m006["by_scenario"] = [{"scenario_id": s["scenario_id"], "title": s.get("title"), "negative_outcome": s.get("negative_outcome"),
                            "expectations_met": s.get("expectations_met")} for s in neg]
    m006["rule"] = "A negative-corpus scenario succeeds when its forged or dependent evidence is rejected at ingestion or containment is downgraded to an alert."

    # M010 deterministic replay.
    m010 = proportion(sum(1 for s in scen if s.get("replay_consistent")), len(scen))
    m010["replays_per_scenario"] = run.manifest.get("replays")
    m010["inconsistent"] = [s["scenario_id"] for s in scen if not s.get("replay_consistent")]

    # M011 origin references.
    claims = _sum(scen, "origin_references", "claims")
    claims_ok = _sum(scen, "origin_references", "claims_with_roots")
    findings = _sum(scen, "origin_references", "findings")
    findings_ok = _sum(scen, "origin_references", "findings_with_roots_and_time")
    m011 = proportion(claims_ok + findings_ok, claims + findings)
    m011.update({"claims": claims, "claims_with_roots": claims_ok, "findings": findings,
                 "findings_with_roots_and_time": findings_ok})

    # M012 missing-telemetry visibility.
    tele = [s for s in scen if s.get("missing_telemetry_case")]
    m012 = proportion(sum(1 for s in tele if s.get("sentry_health") in ("degraded", "offline")), len(tele))
    m012["by_scenario"] = [{"scenario_id": s["scenario_id"], "sentry_health": s.get("sentry_health")} for s in tele]
    m012["rule"] = "Every missing or lossy telemetry case shows degraded or offline health; a clean state is a failure."

    # Engineering latency (M001 analogue): wall-clock first-detection time per detected scenario.
    # Event-fabric scenarios time a deliberate flood, so they are left out and counted separately.
    lat = [r["latency_ms"] for r in recs if r["latency_ms"] is not None and r["category"] != "event_fabric"]
    within = sum(1 for v in lat if v <= LATENCY_TARGET_MS)
    latency = {
        "eligible": len(lat),
        "excluded_no_detection": sum(1 for r in recs if r["latency_ms"] is None and r["category"] != "event_fabric"),
        "excluded_event_fabric": sum(1 for r in recs if r["category"] == "event_fabric"),
        "lost_events_reported_separately": completeness["dropped_by_sensor"],
        "p50_ms": nearest_rank(lat, 50), "p95_ms": nearest_rank(lat, 95), "max_ms": max(lat) if lat else None,
        "within_5s": proportion(within, len(lat)),
        "meaning": ("In-process wall-clock time from the first ingest of the batch to the persisted Overwatch "
                    "decision, on the machine that ran the harness. Engineering measurement only: M001 is "
                    "defined on a declared reference Windows device (§6). The first scenario includes runtime "
                    "warm-up."),
    }

    # M007 / M008 engineering observations from harness invariants (native evidence still required).
    def failed(check_prefix: str) -> list[str]:
        return [s["scenario_id"] for s in scen
                for e in s.get("expectations", []) if e["check"].startswith(check_prefix) and not e["pass"]]
    m007 = {"unauthorized_action_observations": len(failed("no_containment")) + len(failed("invariant.all_actions_simulated")),
            "scenarios_with_failures": sorted(set(failed("no_containment") + failed("invariant.all_actions_simulated"))),
            "audit_chain_failures": failed("invariant.audit_chains_intact")}
    restore = [s for s in scen if any(e["check"] == "restore" for e in s.get("expectations", []))]
    m008 = {"restore_scenarios": len(restore),
            "unexplained_losses": len(failed("restore")),
            "scenarios": [s["scenario_id"] for s in restore]}
    # M015 event priority integrity under overload (Method Addenda item 3), over every scenario.
    intake = {f: _sum(scen, "intake", f) for f in
              ["p0_sent", "p0_recorded", "p0_dropped", "p0_merged_records", "alert_silently_discarded",
               "over_budget", "rejected_overload", "coalesced", "sampled_out"]}
    m015 = {
        **intake,
        "value": intake["p0_dropped"] + intake["alert_silently_discarded"],
        "scenarios_under_load": sorted(s["scenario_id"] for s in scen
                                       if any((s.get("intake") or {}).get(k) for k in
                                              ("coalesced", "sampled_out", "over_budget", "rejected_overload",
                                               "p0_merged_records"))),
        "rule": ("P0 records dropped plus alert-class (P1, P2) events merged, sampled or refused without being "
                 "counted; must be 0. Routine (P3) merging and sampling is permitted and reported."),
    }

    # M016 event contract conformance (Method Addenda item 7).
    contract = {f: _sum(scen, "intake", f) for f in
                ["contract_probes", "contract_probes_accepted", "journal_envelopes", "journal_envelopes_failing_contract"]}
    m016 = {
        **contract,
        "value": contract["contract_probes_accepted"] + contract["journal_envelopes_failing_contract"],
        "rule": ("Observations that break their event contract and were accepted, plus journaled envelopes that do "
                 "not meet their registered contract; must be 0."),
    }
    # M017 agent fault isolation (Method Addenda item 4), over every scenario.
    agent = {f: _sum(scen, "agents", f) for f in
             ["decisions_outside_stage", "requests_outside_stage", "entries_skipped", "restarts", "crashes", "quarantined"]}
    faulted = [s for s in scen if (s.get("agents") or {}).get("faulted")]
    m017 = {
        **agent,
        "value": agent["decisions_outside_stage"] + agent["requests_outside_stage"] + agent["entries_skipped"],
        "fault_scenarios": sorted(s["scenario_id"] for s in faulted),
        "peak_lag_unfaulted_max": max((int(s["agents"].get("peak_lag_unfaulted", 0) or 0) for s in faulted), default=0),
        "rule": ("Policy decisions and broker requests made outside the decision stage, plus journal entries an agent "
                 "stage skipped; must be 0, with or without an injected fault. Restarts and the peak lag of agents "
                 "that were not faulted are reported."),
    }

    # M018 peer-event ordering integrity (Method Addenda item 8); peer events are recorded only.
    with_peers = [s for s in scen if s.get("peers")]
    peer = {f: _sum(with_peers, "peers", f) for f in
            ["sent", "accepted", "late", "late_delayed", "late_out_of_sequence", "order_uncertain", "duplicates_refused",
             "refused", "adversarial_sent", "adversarial_accepted", "gaps_reconciled", "gaps_unreconciled", "gaps_open",
             "gaps_overdue_open", "in_journal"]}
    record_only_failures = sorted(s["scenario_id"] for s in with_peers if s["peers"].get("record_only_identical") is False)
    m018 = {
        **peer,
        "record_only_failures": record_only_failures,
        "peer_scenarios": sorted(s["scenario_id"] for s in with_peers),
        "value": peer["adversarial_accepted"] + peer["in_journal"] + len(record_only_failures) + peer["gaps_overdue_open"],
        "rule": ("Duplicate or forged peer events accepted, plus peer events in the journal, plus scenarios whose "
                 "decisions change when their peer steps are removed, plus gaps still open past their deadline; "
                 "must be 0. Late and order-uncertain peer events are reported as counts."),
    }
    return {"M002": m002, "M006": m006, "M010": m010, "M011": m011, "M012": m012,
            "latency": latency, "M007": m007, "M008": m008, "M015": m015, "M016": m016, "M017": m017, "M018": m018}


# ---------------------------------------------------------------------------------------------
# False-alert episodes (M005). A rate needs exposure time, which only a soak or pilot provides.

DEDUP_RULES = {
    "DEDUP-1": {
        "version": 1,
        "provisional": True,
        "key": ["endpoint_id", "root_entity", "detection_family"],
        "window_hours": 24,
        "text": ("Alerts with the same endpoint, root entity and detection family belong to one episode while "
                 "each alert follows the previous one within 24 hours (rolling window). Underlying alerts are "
                 "retained and listed per episode."),
        "source": "SPEC-001 GR v1.1 §4.3 example rule; window length chosen here, pending owner confirmation",
    }
}


def _ts(v) -> datetime:
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000, tz=timezone.utc)
    return datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def dedupe_episodes(alerts: list[dict], rule_id: str = "DEDUP-1") -> list[dict]:
    """Group adjudicated false alerts into episodes. Each alert: endpoint_id, root_entity,
    detection_family, observed_utc (ISO string or epoch ms), optional alert_id and severity."""
    rule = DEDUP_RULES[rule_id]
    window = timedelta(hours=rule["window_hours"])
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for a in alerts:
        groups[tuple(a[k] for k in rule["key"])].append(a)
    episodes = []
    for key, items in sorted(groups.items()):
        items = sorted(items, key=lambda a: _ts(a["observed_utc"]))
        current: list[dict] = []
        last = None
        for a in items:
            t = _ts(a["observed_utc"])
            if current and t - last > window:
                episodes.append(current)
                current = []
            current.append(a)
            last = t
        if current:
            episodes.append(current)
    return [{"episode_id": f"EP-{i + 1:04d}",
             **dict(zip(rule["key"], (ep[0][k] for k in rule["key"]))),
             "first_utc": _ts(ep[0]["observed_utc"]).isoformat().replace("+00:00", "Z"),
             "last_utc": _ts(ep[-1]["observed_utc"]).isoformat().replace("+00:00", "Z"),
             "severity": max((a.get("severity", "low") for a in ep), key=["low", "medium", "high", "critical"].index),
             "alerts": [a.get("alert_id", f"alert-{j}") for j, a in enumerate(ep)],
             "rule": rule_id}
            for i, ep in enumerate(episodes)]


def false_alert_rate(episodes: int, endpoint_weeks: float, target: float = 1.0) -> dict:
    ci = garwood(episodes, endpoint_weeks)
    return {"episodes": episodes, "endpoint_weeks": endpoint_weeks,
            "value": episodes / endpoint_weeks if endpoint_weeks > 0 else None,
            "ci95": list(ci) if ci else None, "ci_method": "garwood (exact Poisson)" if ci else None,
            "upper_bound_95": ci[1] if ci else None,
            "research_target": target,
            "upper_bound_meets_target": (ci[1] <= target) if ci else None}


# ---------------------------------------------------------------------------------------------

def _registry_digest() -> dict:
    out = {}
    for name in ("metrics.json", "gates.json", "protected_scope.json"):
        p = REGISTRY_DIR / name
        data = json.loads(p.read_text(encoding="utf-8"))
        out[name] = {"registry": data.get("registry"), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
    return out


def _observation(run: Run, metric_id: str, value, unit: str, numerator=None, denominator=None,
                 ci95=None, ci_method=None, cohort: str | None = None, detail: dict | None = None) -> dict:
    corpus = run.manifest.get("scenario_corpus_id", "unknown").split("@")[0]
    return {
        "observation_id": f"{run.run_id}:{metric_id}:{cohort or 'all'}",
        "run_id": run.run_id, "metric_id": metric_id, "value": value, "unit": unit,
        "cohort": cohort or f"synthetic:{corpus}",
        "numerator": numerator, "denominator": denominator, "ci95": ci95, "ci_method": ci_method,
        "evidence_class": run.evidence_class,
        "collection_window": {"start_utc": run.manifest.get("started_utc"), "end_utc": run.manifest.get("ended_utc")},
        **({"detail": detail} if detail else {}),
    }


def _obs_from_prop(run: Run, metric_id: str, p: dict, cohort: str | None = None, detail: dict | None = None) -> dict:
    return _observation(run, metric_id, p["value"], "proportion", p["numerator"], p["denominator"],
                        p["ci95"], p["ci_method"], cohort, detail)


def observations(run: Run, eff: dict, eng: dict) -> list[dict]:
    obs = [
        _observation(run, "M001", eng["latency"]["within_5s"]["value"], "proportion within 5 s (engineering)",
                     eng["latency"]["within_5s"]["numerator"], eng["latency"]["within_5s"]["denominator"],
                     eng["latency"]["within_5s"]["ci95"], eng["latency"]["within_5s"]["ci_method"],
                     detail={"p50_ms": eng["latency"]["p50_ms"], "p95_ms": eng["latency"]["p95_ms"],
                             "note": "engineering measurement; M001 requires a declared reference Windows device"}),
        _observation(run, "M002", eng["M002"]["unexplained_gaps"], "unexplained gaps (count)",
                     eng["M002"]["received"], eng["M002"]["expected_events"],
                     detail={"missing": eng["M002"]["missing"], "reported_lost": eng["M002"]["reported_lost"],
                             "missing_rate": eng["M002"]["missing_rate"]}),
        _obs_from_prop(run, "M006", eng["M006"]),
        _observation(run, "M007", eng["M007"]["unauthorized_action_observations"], "count (engineering)",
                     detail={"note": "harness invariant observation; M007 requires the broker audit and an independent harness on Windows"}),
        _observation(run, "M008", eng["M008"]["unexplained_losses"], "count (engineering)",
                     denominator=eng["M008"]["restore_scenarios"],
                     detail={"note": "simulated vault and restore; M008 requires native filesystem tests"}),
        _obs_from_prop(run, "M010", eng["M010"]),
        _obs_from_prop(run, "M011", eng["M011"]),
        _obs_from_prop(run, "M012", eng["M012"]),
        _obs_from_prop(run, "M014", eff["benign_correctness"]),
        _observation(run, "M015", eng["M015"]["value"], "count (P0 dropped + alert-class silently discarded)",
                     detail={k: eng["M015"][k] for k in ("p0_sent", "p0_recorded", "p0_dropped", "p0_merged_records",
                                                         "alert_silently_discarded", "over_budget", "rejected_overload",
                                                         "coalesced", "sampled_out")}),
        _observation(run, "M016", eng["M016"]["value"], "count (contract-breaking events accepted)",
                     eng["M016"]["journal_envelopes"] - eng["M016"]["journal_envelopes_failing_contract"],
                     eng["M016"]["journal_envelopes"],
                     detail={k: eng["M016"][k] for k in ("contract_probes", "contract_probes_accepted",
                                                         "journal_envelopes_failing_contract")}),
        _observation(run, "M017", eng["M017"]["value"],
                     "count (decisions or broker requests outside the decision stage + journal entries skipped)",
                     detail={k: eng["M017"][k] for k in ("decisions_outside_stage", "requests_outside_stage",
                                                         "entries_skipped", "restarts", "crashes", "quarantined",
                                                         "fault_scenarios", "peak_lag_unfaulted_max")}),
        _observation(run, "M018", eng["M018"]["value"],
                     "count (forged or duplicate peer events accepted + peer events journaled or changing a decision "
                     "+ gaps open past deadline)",
                     detail={k: eng["M018"][k] for k in ("sent", "accepted", "late", "late_delayed",
                                                         "late_out_of_sequence", "order_uncertain",
                                                         "duplicates_refused", "refused", "adversarial_accepted",
                                                         "gaps_reconciled", "gaps_unreconciled", "in_journal",
                                                         "record_only_failures", "peer_scenarios")}),
    ]
    for fam in eff["recall_by_family"]:
        obs.append(_obs_from_prop(run, "M013", fam, cohort=f"family:{fam['threat_family']}"))
    return obs


def metric_status(eff: dict, eng: dict, evidence_class: str) -> list[dict]:
    """One line per registered metric saying what this run could and could not measure."""
    reg = json.loads((REGISTRY_DIR / "metrics.json").read_text(encoding="utf-8"))["metrics"]
    native = evidence_class != "engineering_simulation"
    measured = {
        "M001": ("ENGINEERING_ONLY", f"p95 {eng['latency']['p95_ms']} ms in-process on the harness host"),
        "M002": ("MEASURED", f"{eng['M002']['unexplained_gaps']} unexplained gaps; "
                             f"{eng['M002']['reported_lost']} of {eng['M002']['missing']} dropped events reported lost"),
        "M003": ("NOT_MEASURED", "needs Windows performance counters on a declared reference device"),
        "M004": ("NOT_MEASURED", "needs process performance counters on a declared reference device"),
        "M005": ("NOT_MEASURED", "needs adjudicated pilot alerts and endpoint-weeks of exposure (7-day soak)"),
        "M006": ("MEASURED", f"{eng['M006']['numerator']}/{eng['M006']['denominator']} rejected or downgraded"),
        "M007": ("ENGINEERING_ONLY", f"{eng['M007']['unauthorized_action_observations']} unauthorized simulated actions"),
        "M008": ("ENGINEERING_ONLY", f"{eng['M008']['unexplained_losses']} unexplained losses in "
                                     f"{eng['M008']['restore_scenarios']} simulated restore scenarios"),
        "M009": ("NOT_MEASURED", "needs the SBOM and crypto dependency inventory"),
        "M010": ("MEASURED", f"{eng['M010']['numerator']}/{eng['M010']['denominator']} scenarios replay identically"),
        "M011": ("MEASURED", f"{eng['M011']['numerator']}/{eng['M011']['denominator']} claims and findings carry roots and time"),
        "M012": ("MEASURED", f"{eng['M012']['numerator']}/{eng['M012']['denominator']} telemetry-loss cases show degraded health"),
        "M013": ("MEASURED", f"{len(eff['recall_by_family'])} threat families"),
        "M014": ("MEASURED", f"{eff['benign_correctness']['numerator']}/{eff['benign_correctness']['denominator']} benign scenarios correct"),
        "M015": ("ENGINEERING_ONLY", f"{eng['M015']['p0_dropped']} P0 dropped, {eng['M015']['alert_silently_discarded']} "
                                     f"alert-class silently discarded; {eng['M015']['coalesced']} routine merged, "
                                     f"{eng['M015']['sampled_out']} sampled out, {eng['M015']['rejected_overload']} "
                                     f"refused for overload (counted)"),
        "M016": ("MEASURED", f"{eng['M016']['contract_probes_accepted']} of {eng['M016']['contract_probes']} contract "
                             f"probes accepted; {eng['M016']['journal_envelopes_failing_contract']} of "
                             f"{eng['M016']['journal_envelopes']} journaled envelopes fail their contract"),
        "M017": ("ENGINEERING_ONLY", f"{eng['M017']['decisions_outside_stage']} decisions and "
                                     f"{eng['M017']['requests_outside_stage']} broker requests outside the decision stage, "
                                     f"{eng['M017']['entries_skipped']} journal entries skipped; "
                                     f"{len(eng['M017']['fault_scenarios'])} fault scenarios, {eng['M017']['restarts']} "
                                     f"restarts (in-process stages; process-level isolation needs the Windows services)"),
        "M018": (("ENGINEERING_ONLY", f"{eng['M018']['adversarial_accepted']} forged or duplicate peer events accepted, "
                                      f"{eng['M018']['in_journal']} journaled, {len(eng['M018']['record_only_failures'])} "
                                      f"decision changes, {eng['M018']['gaps_overdue_open']} gaps open past deadline; "
                                      f"{eng['M018']['late']} late, {eng['M018']['order_uncertain']} order-uncertain "
                                      f"(simulated peers with simulation keys)")
                 if eng["M018"]["peer_scenarios"] else
                 ("NOT_MEASURED", "no peer-device scenarios in this corpus")),
    }
    out = []
    for m in reg:
        status, summary = measured.get(m["metric_id"], ("NOT_MEASURED", ""))
        if native and status == "ENGINEERING_ONLY":
            status = "MEASURED"
        out.append({"metric_id": m["metric_id"], "metric_name": m["metric_name"], "gate": m["gate"],
                    "target_or_rule": m["target_or_rule"], "provisional": m["provisional"],
                    "status": status, "summary": summary})
    return out


def compute(run_dir: str | Path) -> dict:
    """Compute the evaluation report for one run directory (does not write files)."""
    run = load_run(run_dir)
    recs = classify(run)
    eff = efficacy(recs, run.evidence_class)
    eng = engineering_metrics(run, recs)
    outcomes = Counter(r["outcome"] for r in recs)
    by_category: dict[str, Counter] = defaultdict(Counter)
    for r in recs:
        by_category[r["category"]][r["outcome"]] += 1
    expectation_failures = [{"scenario_id": s["scenario_id"], "check": e["check"], "expected": e["expected"],
                             "observed": e["observed"]}
                            for s in run.checks.get("scenarios", []) for e in s.get("expectations", []) if not e["pass"]]
    prevented_rows = [r["scenario_id"] for r in recs if r["prevented"] or r["outcome"] == "prevented"]
    if run.evidence_class == "engineering_simulation" and prevented_rows:
        run.warnings.append(f"prevention recorded in an engineering simulation run: {prevented_rows}")
    report = {
        "report_kind": "hannibal-evaluation-report",
        "report_version": 1,
        "computed_by": f"hannibal-evaluation {__version__}",
        "computed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "run_id": run.run_id,
        "evidence_class": run.evidence_class,
        "product_mode": run.manifest.get("product_mode"),
        "spec_version": run.manifest.get("spec_version"),
        "evidence_manifest_sha256": run.manifest.get("evidence_manifest_sha256"),
        "manifest": {k: run.manifest.get(k) for k in
                     ("source_commit", "source_dirty", "build_sha256", "windows_edition", "windows_build",
                      "scenario_corpus_id", "test_harness_version", "policy_version", "model_id",
                      "started_utc", "ended_utc", "replays")},
        "framing": ("Engineering simulation: synthetic scenarios through the real Core, policy and simulation "
                    "broker. Not native Windows validation and not a measure of real-world protection. No "
                    "action had an effect, so nothing here is prevention.")
        if run.evidence_class == "engineering_simulation" else
        "Native Windows evidence. Interpret within the declared scope, devices and corpus.",
        "registry": _registry_digest(),
        "scenario_count": len(recs),
        "outcomes": dict(sorted(outcomes.items())),
        "outcomes_by_category": {k: dict(sorted(v.items())) for k, v in sorted(by_category.items())},
        "efficacy": eff,
        "engineering": eng,
        "metric_status": metric_status(eff, eng, run.evidence_class),
        "known_gaps": [{"scenario_id": r["scenario_id"], "outcome": r["outcome"], "known_gap": r["known_gap"]}
                       for r in recs if r["known_gap"]],
        "expectation_failures": expectation_failures,
        "scenarios": [{k: r[k] for k in ("scenario_id", "title", "category", "threat_family", "ground_truth",
                                         "severity", "cluster", "outcome", "detected", "negative_outcome",
                                         "latency_ms", "expectations_met", "known_gap")} for r in recs],
        "false_alert_episode_rule": DEDUP_RULES["DEDUP-1"],
        "warnings": run.warnings,
    }
    report["metric_observations"] = observations(run, eff, eng)
    return report


_OPS = {"==": operator.eq, ">=": operator.ge, "<=": operator.le, ">": operator.gt, "<": operator.lt}


def metric_value(report: dict, metric_id: str, field_name: str):
    """Look up the value a gate criterion checks. 'proportion' means the metric's point value."""
    eng = report["engineering"]
    if metric_id in eng:
        m = eng[metric_id]
        return m.get("value") if field_name == "proportion" else m.get(field_name)
    if metric_id == "M014":
        return report["efficacy"]["benign_correctness"]["value"]
    return None


def compare(value, op: str, target) -> bool:
    return _OPS[op](value, target)

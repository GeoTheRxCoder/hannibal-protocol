"""Shadow-mode promotion gate (the Relay: curate -> evaluate -> shadow -> review).

Decides whether a candidate model may be PROPOSED for a signed release. It
never activates, signs or deploys anything, and a "pass" still needs a human
reviewer and the independent release pipeline.

Promotion rule (SPEC-001 Gathering Results v1.1 §4.2, retained from v0.6): the
lower 95% confidence bound of the candidate-minus-incumbent incident-recall
difference, from a paired grouped bootstrap on the same held-out set, must be no
worse than -2 percentage points. The §4.5 data requirement (three endpoint
cohorts, 300 benign endpoint-days) must also be met.

Inputs:
  --report                  : output of ml/compare_detectors.py (its incumbent must be --incumbent)
  --incumbent / --candidate : detector entries in that report
  --shadow                  : JSON summary of the candidate's shadow period:
                              {"days": 21, "endpoints": 40,
                               "false_alert_episodes_per_endpoint_week": 0.6,
                               "drift_out_of_support_fraction": 0.004,
                               "poisoning_review_passed": true}
  --changes                 : what the candidate changes, comma-separated learnable kinds
                              (model_weights, feature_set, candidate_algorithm,
                              analytic_parameter). Required in effect: a candidate that
                              declares nothing is rejected.
  --changed-files           : optional file with one changed repository path per line
                              (for example from `git diff --name-only`)

Self-improvement boundary (Method Addenda item 2; evaluation/registry/protected_scope.json):
the gate rejects, with reason PROTECTED_INVARIANT, any candidate that declares no change
kind, an unknown kind or a protected kind, or that changes a protected file.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from evaluation.protected_scope import REASON as PROTECTED_INVARIANT  # noqa: E402
from evaluation.protected_scope import check_changes  # noqa: E402

GATES = {
    "min_shadow_days": 14,
    "min_shadow_endpoints": 10,
    "max_false_alert_episodes_per_endpoint_week": 1.0,
    "min_average_precision_gain": 0.01,
    "min_recall_difference_lower_ci": -0.02,  # SPEC-001 GR v1.1 §4.2
    "max_out_of_support_fraction": 0.02,
}


def decide(incumbent: dict, candidate: dict, shadow: dict, same_heldout: bool, gates: dict = GATES,
           recall_difference: dict | None = None, data_sufficiency: dict | None = None,
           changes: list[str] | None = None, changed_paths: list[str] | None = None) -> dict:
    reasons = []
    boundary = check_changes(changes, changed_paths)
    for v in boundary["violations"]:
        reasons.append(f"{PROTECTED_INVARIANT}: {v['reason']}")
    if not same_heldout:
        reasons.append("Candidate and incumbent were not evaluated on the same held-out set")
    if not data_sufficiency:
        reasons.append("Data sufficiency (SPEC-001 GR v1.1 §4.5) not recorded")
    elif not data_sufficiency.get("sufficient"):
        reasons.append("Insufficient evaluation data: " + "; ".join(data_sufficiency.get("reasons", [])))
    if shadow.get("days", 0) < gates["min_shadow_days"]:
        reasons.append(f"Shadow period {shadow.get('days', 0)} d < {gates['min_shadow_days']} d")
    if shadow.get("endpoints", 0) < gates["min_shadow_endpoints"]:
        reasons.append(f"Shadow cohort {shadow.get('endpoints', 0)} endpoints < {gates['min_shadow_endpoints']}")
    fae = shadow.get("false_alert_episodes_per_endpoint_week")
    if fae is None or fae > gates["max_false_alert_episodes_per_endpoint_week"]:
        reasons.append(f"False alert episodes per endpoint-week {fae} exceeds {gates['max_false_alert_episodes_per_endpoint_week']}")
    if not shadow.get("poisoning_review_passed", False):
        reasons.append("Training-data poisoning review not recorded as passed")
    oos = shadow.get("drift_out_of_support_fraction", 1.0)
    if oos > gates["max_out_of_support_fraction"]:
        reasons.append(f"Out-of-support fraction {oos} exceeds {gates['max_out_of_support_fraction']}")
    gain = candidate["average_precision"] - incumbent["average_precision"]
    if gain < gates["min_average_precision_gain"]:
        reasons.append(f"Average-precision gain {gain:.4f} below {gates['min_average_precision_gain']}")
    ci = (recall_difference or {}).get("ci95")
    if not ci:
        reasons.append("Paired incident-recall difference interval missing (re-run compare_detectors.py)")
    elif ci[0] < gates["min_recall_difference_lower_ci"]:
        reasons.append(f"Lower 95% bound of the recall difference {ci[0]:+.4f} is below "
                       f"{gates['min_recall_difference_lower_ci']:+.2f} (SPEC-001 GR v1.1 §4.2)")
    return {
        "decision": "propose_for_review" if not reasons else "reject",
        "reasons": reasons,
        "average_precision_gain": gain,
        "recall_difference": recall_difference,
        "boundary": boundary,
        "rule": "lower 95% CI of (candidate - incumbent) incident recall >= -0.02 on the same grouped holdout",
        "gates": gates,
        "note": "A proposal is not an activation. Signing and staged rollout happen in the release pipeline.",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", required=True, help="output of compare_detectors.py")
    ap.add_argument("--incumbent", required=True, help="detector name in the report, e.g. rules_only")
    ap.add_argument("--candidate", required=True, help="detector name in the report, e.g. kmeans_k8")
    ap.add_argument("--shadow", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--changes", default="", help="comma-separated change kinds, e.g. model_weights,feature_set")
    ap.add_argument("--changed-files", help="file listing changed repository paths, one per line")
    a = ap.parse_args()
    changes = [c for c in a.changes.split(",") if c.strip()]
    paths = (pathlib.Path(a.changed_files).read_text(encoding="utf-8").splitlines()
             if a.changed_files else None)
    report = json.loads(pathlib.Path(a.report).read_text())
    d = report["detectors"]
    same = report.get("incumbent") == a.incumbent
    diff = report.get("paired_recall_difference", {}).get(a.candidate) if same else None
    result = decide(d[a.incumbent], d[a.candidate], json.loads(pathlib.Path(a.shadow).read_text()), True,
                    recall_difference=diff, data_sufficiency=report.get("data_sufficiency"),
                    changes=changes, changed_paths=paths)
    if not same:
        result["decision"] = "reject"
        result["reasons"].append(f"Report incumbent is {report.get('incumbent')!r}, not {a.incumbent!r}: "
                                 "re-run compare_detectors.py --incumbent " + a.incumbent)
    result.update({"incumbent": a.incumbent, "candidate": a.candidate, "heldout_sha256": report["heldout_sha256"]})
    pathlib.Path(a.out).write_text(json.dumps(result, indent=2) + "\n")
    print(result["decision"], *result["reasons"], sep="\n  ")
    return 0 if result["decision"] == "propose_for_review" else 2


if __name__ == "__main__":
    raise SystemExit(main())

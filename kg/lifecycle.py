"""CTI-grounded attack-lifecycle hypotheses (display only; no LLM, no authority).

Research context: LANCE (IEEE TMLCN 2026, DOI 10.1109/TMLCN.2026.3736372) reports
that grounding alert correlation in threat intelligence is what makes lifecycle
prediction useful. This module keeps that idea and leaves out the language model.
It reads ATT&CK group -> technique "uses" relationships from the local knowledge
graph (kg/build_attack_kg.py) and, for an incident, ranks:

  * possible next tactics: among ATT&CK groups whose tactic profile is consistent
    with every finding, the share whose next tactic in kill-chain order is t;
  * possibly missed earlier tactics: tactics before the latest observed one that
    most consistent groups also use, as prompts for where to look for evidence.

Both are labelled hypotheses. Nothing but the Lab Console reads them: they are
not an input to Overwatch, the broker or any score, and never authorize or
escalate an action.

Limits: ATT&CK "uses" relationships say what groups have been reported to do,
not in what order. Kill-chain order (taken from the ATT&CK matrix in the graph)
is an assumption, so the held-out evaluation measures ranking quality on group
tactic profiles, not prediction of real intrusion timelines.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import pathlib
import sqlite3
from collections import Counter

# Enterprise matrix order in ATT&CK v20 (Defense Evasion became Stealth and Defense
# Impairment). A loaded knowledge graph supplies its own order, which takes precedence.
DEFAULT_TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                        "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
                        "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]

# ATT&CK tactics of the techniques in kg/hannibal_rule_map.json, used when no knowledge
# graph is loaded (checked against Enterprise ATT&CK collection 20.1). A loaded graph is
# authoritative.
FALLBACK_TECHNIQUE_TACTICS = {
    "T1486": ["impact"],
    "T1083": ["discovery"],
    "T1547.001": ["persistence", "privilege-escalation"],
    "T1053.005": ["execution", "persistence", "privilege-escalation"],
    "T1543.003": ["persistence", "privilege-escalation"],
    "T1071": ["command-and-control"],
}
RULE_MAP = pathlib.Path(__file__).with_name("hannibal_rule_map.json")
HYPOTHESIS_LABEL = ("Hypothesis from ATT&CK group tactic profiles. Not a detection, not a statement about "
                    "this attacker's intent, and never an input to policy or action.")


def _label(shortname: str) -> str:
    return " ".join(w if w == "and" else w.capitalize() for w in shortname.split("-"))


class Knowledge:
    """Technique -> tactics, group tactic profiles and the tactic order."""

    def __init__(self, technique_tactics: dict[str, list[str]], groups: dict[str, dict], source: str,
                 order: list[str] | None = None, labels: dict[str, str] | None = None):
        self.technique_tactics = technique_tactics
        self.groups = groups  # stix_id -> {"name", "external_id", "tactics": set}
        self.source = source
        self.order = list(order or DEFAULT_TACTIC_ORDER)
        for g in groups.values():  # tactics missing from the matrix go last, in a stable order
            for t in sorted(g["tactics"]):
                if t not in self.order:
                    self.order.append(t)
        self.labels = {t: (labels or {}).get(t) or _label(t) for t in self.order}

    def pos(self, tactic: str) -> int:
        return self.order.index(tactic) if tactic in self.order else len(self.order)

    @classmethod
    def fallback(cls) -> "Knowledge":
        return cls(dict(FALLBACK_TECHNIQUE_TACTICS), {}, "fallback table (no ATT&CK knowledge graph loaded)")

    @classmethod
    def from_kg(cls, kg_path: str | pathlib.Path) -> "Knowledge":
        with sqlite3.connect(str(kg_path)) as db:
            rows = list(db.execute("SELECT stix_id, external_id, tactics FROM kg_nodes WHERE node_type='Technique'"))
            tactics_of = {sid: [t for t in (tac or "").split(",") if t] for sid, _, tac in rows}
            technique_tactics = {ext: tactics_of[sid] for sid, ext, _ in rows if ext}
            groups = {sid: {"name": name, "external_id": ext, "tactics": set()}
                      for sid, name, ext in db.execute(
                          "SELECT stix_id, name, external_id FROM kg_nodes WHERE node_type='Group'")}
            for src, dst in db.execute("SELECT src, dst FROM kg_edges WHERE relation='uses'"):
                if src in groups and dst in tactics_of:
                    groups[src]["tactics"].update(tactics_of[dst])
            meta = dict(db.execute("SELECT key, value FROM kg_meta"))
        order, labels = None, None
        if meta.get("tactic_order"):
            tac = json.loads(meta["tactic_order"])
            order = [t["shortname"] for t in tac if t.get("shortname")]
            labels = {t["shortname"]: t["name"] for t in tac if t.get("shortname") and t.get("name")}
        groups = {k: v for k, v in groups.items() if v["tactics"]}
        return cls(technique_tactics, groups,
                   f"ATT&CK knowledge graph (collection {meta.get('attack_collection_version', 'unknown')}, "
                   f"{len(groups)} groups with technique use)", order, labels)

    def tactics_for_rule(self, rule: str, rule_map: dict) -> list[str]:
        out: list[str] = []
        for tid in rule_map["rules"].get(rule, {}).get("attack", []):
            for t in self.technique_tactics.get(tid) or FALLBACK_TECHNIQUE_TACTICS.get(tid, []):
                if t not in out:
                    out.append(t)
        return sorted(out, key=self.pos)

    # ------------------------------------------------------------------ ranking

    def consistent(self, findings: list[set[str]], groups: list[set[str]]) -> list[set[str]]:
        """Groups that use at least one candidate tactic of every finding."""
        return [g for g in groups if all(g & f for f in findings if f)]

    def next_after(self, group: set[str], last: int, observed: set[str]) -> str | None:
        later = [t for t in group if self.pos(t) > last and t not in observed]
        return min(later, key=self.pos) if later else None

    def stage(self, findings: list[set[str]]) -> tuple[int, set[str]]:
        """Conservative position of an incident and the tactics it has certainly shown.

        A finding whose technique maps to several tactics (a decoy touch: Discovery or Impact)
        only places the incident at its earliest candidate; its later candidates stay possible
        next steps. A tactic counts as shown only when it is some finding's sole candidate."""
        last = max((min(self.pos(t) for t in f) for f in findings if f), default=-1)
        definite = {next(iter(f)) for f in findings if len(f) == 1}
        return last, definite

    def rank_next(self, findings: list[set[str]], groups: list[set[str]], top: int = 3) -> dict:
        """P(next tactic in kill-chain order = t) among groups consistent with every finding."""
        last, definite = self.stage(findings)
        possible = set().union(*findings) if findings else set()
        matched = self.consistent(findings, groups)
        basis = matched or groups
        nexts = Counter(n for g in basis if (n := self.next_after(g, last, definite)))
        total = len(basis)
        ranked = sorted(nexts.items(), key=lambda kv: (-kv[1], self.pos(kv[0])))[:top]
        earlier = Counter(t for g in basis for t in g if self.pos(t) < last and t not in possible)
        return {
            "stage": self.order[last] if 0 <= last < len(self.order) else None,
            "stage_label": self.labels.get(self.order[last]) if 0 <= last < len(self.order) else None,
            "matched_groups": len(matched),
            "basis": "groups consistent with every finding" if matched else "all groups (none consistent)",
            "candidates": [{"tactic": t, "label": self.labels.get(t, _label(t)), "share": c / total}
                           for t, c in ranked],
            "possibly_missed_earlier": [{"tactic": t, "label": self.labels.get(t, _label(t)), "share": c / total}
                                        for t, c in sorted(earlier.items(), key=lambda kv: (-kv[1], self.pos(kv[0])))[:3]],
        }

    def popularity_rank(self, groups: list[set[str]], observed: set[str], top: int = 3) -> list[str]:
        counts = Counter(t for g in groups for t in g if t not in observed)
        return [t for t, _ in sorted(counts.items(), key=lambda kv: (-kv[1], self.pos(kv[0])))[:top]]

    def killchain_rank(self, observed: set[str], top: int = 3, last: int | None = None) -> list[str]:
        if last is None:
            last = max((self.pos(t) for t in observed), default=-1)
        return [t for t in self.order[last + 1:] if t not in observed][:top]


def _holdout(stix_id: str) -> bool:
    return int(hashlib.sha256(stix_id.encode()).hexdigest(), 16) % 5 == 0


def _wilson(k: int, n: int, z: float = 1.959963984540054):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def evaluate(knowledge: Knowledge) -> dict:
    """Held-out (hash-split about 80/20 by group) hit@1 / hit@3 for the next tactic.

    Each held-out group with at least three tactics contributes one case per prefix of its
    tactics in kill-chain order (length two or more); the target is the next tactic. The
    ranker sees only training groups. Baselines: overall tactic popularity, and the next
    tactic in the matrix order."""
    train = [g["tactics"] for sid, g in knowledge.groups.items() if not _holdout(sid)]
    test = [g["tactics"] for sid, g in knowledge.groups.items() if _holdout(sid) and len(g["tactics"]) >= 3]
    methods = ("cti_next_tactic", "popularity", "killchain_next")
    hits = {m: {1: 0, 3: 0} for m in methods}
    cases = 0
    for tactics in test:
        seq = sorted(tactics, key=knowledge.pos)
        for k in range(2, len(seq)):
            observed, target = seq[:k], seq[k]
            cases += 1
            preds = {
                "cti_next_tactic": [c["tactic"] for c in knowledge.rank_next([{t} for t in observed], train)["candidates"]],
                "popularity": knowledge.popularity_rank(train, set(observed)),
                "killchain_next": knowledge.killchain_rank(set(observed)),
            }
            for m, p in preds.items():
                hits[m][1] += int(p[:1] == [target])
                hits[m][3] += int(target in p[:3])
    results = {}
    for m, h in hits.items():
        results[m] = {}
        for k, v in h.items():
            results[m][f"hit@{k}"] = v / cases if cases else None
            results[m][f"hit@{k}_ci95"] = _wilson(v, cases)
    return {"knowledge": knowledge.source, "tactic_order": knowledge.order, "train_groups": len(train),
            "test_groups": len(test), "cases": cases,
            "split": "sha256(group stix_id) mod 5 == 0 is held out (about 20%)", "methods": results,
            "note": "Cases share groups, so the Wilson intervals (which assume independent cases) are optimistic.",
            "limits": ("Group tactic profiles from ATT&CK 'uses' relationships, ordered by the ATT&CK matrix. They "
                       "are not observed intrusion timelines; the score measures ranking quality on that proxy.")}


def incident_view(evidence: dict, knowledge: Knowledge, rule_map: dict) -> list[dict]:
    """Time-ordered tactic view and next-tactic hypothesis for each incident in a scenario."""
    groups = [g["tactics"] for g in knowledge.groups.values()]
    out = []
    for inc in evidence.get("incidents", []):
        steps, findings = [], []
        for item in sorted(inc.get("timeline", []), key=lambda x: x.get("observed_ms", 0)):
            tactics = knowledge.tactics_for_rule(item["rule"], rule_map)
            steps.append({"observed_ms": item.get("observed_ms"), "rule": item["rule"],
                          "capture_channel": item.get("capture_channel"), "trust": item.get("trust"),
                          "tactics": tactics, "tactic_labels": [knowledge.labels.get(t, t) for t in tactics],
                          "attribution": "technique mapping" if tactics else "no technique attribution"})
            if tactics:
                findings.append(set(tactics))
        observed = sorted(set().union(*findings), key=knowledge.pos) if findings else []
        hypothesis = None
        if observed and groups:
            hypothesis = {"label": HYPOTHESIS_LABEL, "method": "ATT&CK group tactic profiles",
                          **knowledge.rank_next(findings, groups)}
        elif observed:
            last, definite = knowledge.stage(findings)
            hypothesis = {"label": HYPOTHESIS_LABEL, "method": "matrix order only (no ATT&CK graph loaded)",
                          "stage": knowledge.order[last], "stage_label": knowledge.labels.get(knowledge.order[last]),
                          "matched_groups": 0, "basis": "tactic order",
                          "candidates": [{"tactic": t, "label": knowledge.labels.get(t, t), "share": None}
                                         for t in knowledge.killchain_rank(definite, last=last)],
                          "possibly_missed_earlier": []}
        out.append({"incident": inc.get("incident"), "status": inc.get("status"), "timeline": steps,
                    "observed_tactics": observed,
                    "observed_labels": [knowledge.labels.get(t, t) for t in observed],
                    "hypothesis": hypothesis})
    return out


def write_run_lifecycle(run_dir: str | pathlib.Path, kg_path: str | pathlib.Path | None = None) -> str:
    run_dir = pathlib.Path(run_dir)
    knowledge = Knowledge.from_kg(kg_path) if kg_path and pathlib.Path(kg_path).exists() else Knowledge.fallback()
    rule_map = json.loads(RULE_MAP.read_text(encoding="utf-8"))
    scenarios = []
    for ev_path in sorted((run_dir / "scenarios").glob("*/evidence.json")):
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        incidents = incident_view(ev, knowledge, rule_map)
        if incidents:
            scenarios.append({"scenario_id": ev.get("scenario_id"), "title": ev.get("title"), "incidents": incidents})
    out = {"knowledge": knowledge.source, "authority": "none (display only)", "label": HYPOTHESIS_LABEL,
           "tactic_order": knowledge.order, "tactic_labels": knowledge.labels,
           "evaluation": evaluate(knowledge) if knowledge.groups else None, "scenarios": scenarios}
    (run_dir / "derived").mkdir(exist_ok=True)
    (run_dir / "derived" / "lifecycle.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    n = sum(len(s["incidents"]) for s in scenarios)
    return f"{n} incident timelines; {knowledge.source}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("evaluate", help="held-out ranking evaluation against the baselines")
    e.add_argument("--kg", required=True, help="SQLite output of kg/build_attack_kg.py")
    r = sub.add_parser("run", help="write <run>/derived/lifecycle.json")
    r.add_argument("run_dir")
    r.add_argument("--kg")
    a = ap.parse_args()
    if a.cmd == "evaluate":
        print(json.dumps(evaluate(Knowledge.from_kg(a.kg)), indent=2))
    else:
        print(write_run_lifecycle(a.run_dir, a.kg))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

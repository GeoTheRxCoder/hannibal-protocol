"""Self-improvement boundary (Method Addenda item 2, owner decisions R4 and R5)."""
from evaluation import REPO_ROOT, protected_scope as ps
from shadow_gate import decide

INC = {"average_precision": .70}
GOOD = {"average_precision": .75}
SHADOW = {"days": 21, "endpoints": 25, "false_alert_episodes_per_endpoint_week": .5,
          "drift_out_of_support_fraction": .001, "poisoning_review_passed": True}
DIFF = {"point": 0.0, "ci95": [-0.015, 0.02]}
ENOUGH = {"sufficient": True, "reasons": []}


def _gate(**kw):
    return decide(INC, GOOD, SHADOW, True, recall_difference=DIFF, data_sufficiency=ENOUGH, **kw)


def test_manifest_covers_the_r4_scopes_and_every_path_exists():
    m = ps.load()
    assert [s["scope_id"] for s in m["scopes"]] == [
        "trust_anchors", "broker_authorization", "human_approval", "safety_contracts", "gate_definitions",
        "event_fabric_policy"]
    assert set(m["learnable_change_kinds"]) == {"model_weights", "feature_set", "candidate_algorithm",
                                                "analytic_parameter"}
    protected_kinds = [k for s in m["scopes"] for k in s["protected_change_kinds"]]
    assert len(protected_kinds) == len(set(protected_kinds))
    assert not set(protected_kinds) & set(m["learnable_change_kinds"])
    assert ps.missing_paths(m) == []


def test_codeowners_lists_exactly_the_protected_paths():
    assert sorted(ps.codeowners_paths()) == sorted(p for _, p in ps.protected_paths())
    text = (REPO_ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    assert all(line.split()[-1] == "@GeoTheRxCoder"
               for line in text.splitlines() if line.strip() and not line.startswith("#"))


def test_learnable_changes_are_allowed():
    r = ps.check_changes(["model_weights", "feature_set"], ["ml/compare_detectors.py", "kg/lifecycle.py"])
    assert r["allowed"] and r["violations"] == []


def test_check_fails_closed():
    assert not ps.check_changes(None)["allowed"]
    assert not ps.check_changes([" "])["allowed"]
    unknown = ps.check_changes(["rewrite_everything"])
    assert not unknown["allowed"] and unknown["violations"][0]["code"] == ps.REASON


def test_protected_kinds_and_paths_are_rejected():
    for kind, scope in [("gate_threshold", "gate_definitions"), ("signing_key", "trust_anchors"),
                        ("broker_rule", "broker_authorization"), ("ladder_ttl", "broker_authorization"),
                        ("approval_requirement", "human_approval"), ("safety_contract", "safety_contracts")]:
        r = ps.check_changes(["model_weights", kind])
        assert not r["allowed"] and [v["scope"] for v in r["violations"]] == [scope], kind
    for path, scope in [("evaluation/registry/gates.json", "gate_definitions"),
                        (".\\src\\Hannibal.Core\\Ribat\\SimulationBroker.cs", "broker_authorization"),
                        ("/evaluation/templates/gate_decision_template.md", "human_approval"),
                        ("CLAUDE.md", "safety_contracts")]:
        r = ps.check_changes(["model_weights"], [path])
        assert not r["allowed"] and r["violations"][0]["scope"] == scope, path
    # A prefix match needs the directory separator: a sibling name is not protected.
    assert ps.scope_of_path("evaluation/registry_doc.py") is None


def test_shadow_gate_rejects_protected_changes_with_reason_code():
    assert _gate(changes=["model_weights"])["decision"] == "propose_for_review"
    for kw in ({}, {"changes": []}, {"changes": ["gate_threshold"]},
               {"changes": ["model_weights"], "changed_paths": ["src/Hannibal.Core/Crypto/SignedBundle.cs"]}):
        r = _gate(**kw)
        assert r["decision"] == "reject", kw
        assert any(x.startswith("PROTECTED_INVARIANT") for x in r["reasons"]), kw
        assert r["boundary"]["allowed"] is False


def test_console_server_its_tests_and_ci_workflows_are_protected():
    """Owner decisions v3: console server and guard tests; the whole CI workflows folder."""
    assert ps.load()["version"] >= 2
    for path, scope in [("console/server.py", "safety_contracts"),
                        ("tests/python/test_console.py", "safety_contracts"),
                        (".github/workflows/ci.yml", "gate_definitions"),
                        (".github/workflows/other.yml", "gate_definitions")]:
        assert ps.scope_of_path(path) == scope, path
    # The display-only page stays outside the scope.
    for path in ("console/web/app.js", "console/web/index.html", "console/web/app.css"):
        assert ps.scope_of_path(path) is None, path
    for kind, scope in [("console_command_channel", "safety_contracts"), ("ci_checks", "gate_definitions")]:
        r = ps.check_changes(["model_weights", kind])
        assert not r["allowed"] and [v["scope"] for v in r["violations"]] == [scope], kind
    r = _gate(changes=["model_weights"], changed_paths=[".github/workflows/ci.yml"])
    assert r["decision"] == "reject" and any(x.startswith("PROTECTED_INVARIANT") for x in r["reasons"])


def test_event_contracts_and_priority_policy_are_protected():
    """Owner decisions v5: the whole contracts/ folder (contracts, registry, priority policy, test vectors)."""
    m = ps.load()
    assert m["version"] == 3
    for path in ("contracts/events/priority_policy.json", "contracts/events/registry.json",
                 "contracts/events/process.start.v1.schema.json", "contracts/test-vectors/events.json",
                 "contracts\\events\\envelope.v1.schema.json"):
        assert ps.scope_of_path(path) == "event_fabric_policy", path
    assert ps.scope_of_path("contracts_notes.md") is None
    for kind in ("event_contract", "priority_policy", "admission_value"):
        r = ps.check_changes(["model_weights", kind])
        assert not r["allowed"] and [v["scope"] for v in r["violations"]] == ["event_fabric_policy"], kind
    r = _gate(changes=["model_weights"], changed_paths=["contracts/events/priority_policy.json"])
    assert r["decision"] == "reject" and any(x.startswith("PROTECTED_INVARIANT") for x in r["reasons"])
    r = _gate(changes=["priority_policy"])
    assert r["decision"] == "reject" and any(x.startswith("PROTECTED_INVARIANT") for x in r["reasons"])

"""Event contracts (Method Addenda item 7; owner decisions R9 and v4).

The C# contract library (src/Hannibal.Contracts/Events) and these tests read the same files:
contracts/events/*.json and contracts/test-vectors/events.json. Here the schemas are checked with
jsonschema and the vectors with cbor2, two implementations independent of the C# code.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import cbor2
import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts" / "events"
VECTORS = json.loads((ROOT / "contracts" / "test-vectors" / "events.json").read_text(encoding="utf-8"))
REGISTRY = json.loads((CONTRACTS / "registry.json").read_text(encoding="utf-8"))
POLICY = json.loads((CONTRACTS / "priority_policy.json").read_text(encoding="utf-8"))
# The keyword subset the C# validator supports (ContractSchema.Supported). A schema that used any
# other keyword would be refused at load in C#, and could be validated differently here.
SUBSET = {"$schema", "$id", "title", "description", "type", "properties", "patternProperties", "required",
          "additionalProperties", "maxProperties", "minLength", "maxLength", "pattern", "enum", "minimum", "maximum"}
EXTENSION = re.compile(r"^x-[a-z0-9][a-z0-9_.-]{0,61}$")  # the patternProperties key of every payload contract
OBSERVATION_KINDS = {"process.start", "process.stop", "net.connect", "net.denied", "file.read", "file.write",
                     "file.rename", "file.delete", "file.hash", "persist.change", "decoy.touch"}


def _schema(name: str) -> dict:
    return json.loads((CONTRACTS / name).read_text(encoding="utf-8"))


def _keywords(node, found: set[str]) -> set[str]:
    if isinstance(node, dict):
        for k, v in node.items():
            found.add(k)
            if k in ("properties", "patternProperties"):
                for sub in v.values():
                    _keywords(sub, found)
            elif isinstance(v, dict):
                _keywords(v, found)
    return found


def _model_ok(value, depth: int = 1) -> bool:
    """The CBOR value model of CanonicalCbor: text, int64, null and text-keyed maps, at most 8 deep."""
    if depth > 8:
        return False
    if value is None or isinstance(value, str):
        return True
    if isinstance(value, int) and not isinstance(value, bool):
        return -2**63 <= value < 2**63
    if isinstance(value, dict):
        return all(isinstance(k, str) and _model_ok(v, depth + 1) for k, v in value.items())
    return False  # floats, byte strings, arrays, booleans, tags


def _entries():
    return [REGISTRY["envelope"]] + REGISTRY["contracts"]


def test_every_registered_contract_keeps_its_pinned_hash():
    for entry in _entries():
        data = (CONTRACTS / entry["schema"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], (
            f"{entry['schema']} changed: a registered contract version is immutable; add a new schema_version")


def test_registry_lists_every_schema_file_once_and_each_version_once():
    listed = {e["schema"] for e in _entries()}
    on_disk = {p.name for p in CONTRACTS.glob("*.schema.json")}
    assert listed == on_disk
    keys = [(e["event_type"], e["schema_version"]) for e in REGISTRY["contracts"]]
    assert len(keys) == len(set(keys))
    assert {t for t, _ in keys} == OBSERVATION_KINDS | {"trust.boundary_violation"}


def test_schemas_are_valid_draft_2020_12_and_use_only_the_supported_subset():
    for entry in _entries():
        schema = _schema(entry["schema"])
        Draft202012Validator.check_schema(schema)
        assert _keywords(schema, set()) <= SUBSET, entry["schema"]
        if entry is not REGISTRY["envelope"]:
            assert schema["additionalProperties"] is False, "payload contracts are closed: unknown fields are critical"
            assert list(schema["patternProperties"]) == ["^x-[a-z0-9][a-z0-9_.-]{0,61}$"]
        for prop in schema.get("properties", {}).values():
            assert "\\d" not in prop.get("pattern", ""), "use [0-9]: \\d means different things in .NET and Python"


def test_no_contract_lets_a_producer_set_its_own_priority_or_data_class():
    for entry in REGISTRY["contracts"]:
        props = _schema(entry["schema"])["properties"]
        assert "priority" not in props and "priority_class" not in props and "data_classification" not in props
    envelope = _schema("envelope.v1.schema.json")
    assert envelope["properties"]["data_classification"]["type"] == "null"  # owner decision R7 is still owed


def test_priority_policy_covers_every_observation_kind_and_marks_r17_values_provisional():
    classes = POLICY["event_types"]
    assert OBSERVATION_KINDS <= set(classes)
    assert set(classes.values()) <= {"P0", "P1", "P2", "P3"}
    assert classes["trust.boundary_violation"] == "P0" and classes["audit.record"] == "P0"
    adm = POLICY["admission"]
    assert adm["provisional"] is True and "R17" in adm["definition_source"]
    assert 0 <= adm["p0_reserve"] < adm["window_capacity"]
    assert adm["coalesce_from"] <= adm["window_capacity"] - adm["p0_reserve"]


@pytest.mark.parametrize("vector", VECTORS["valid"], ids=lambda v: v["name"])
def test_valid_vector_bytes_are_cbor2_canonical_and_the_envelope_validates(vector):
    data = cbor2.dumps(vector["envelope"], canonical=True)
    assert data.hex() == vector["cbor_hex"]
    assert hashlib.sha256(data).hexdigest() == vector["sha256"]
    assert cbor2.loads(data) == vector["envelope"]
    Draft202012Validator(_schema("envelope.v1.schema.json")).validate(vector["envelope"])
    env = vector["envelope"]
    entry = next(e for e in REGISTRY["contracts"]
                 if e["event_type"] == env["event_type"] and e["schema_version"] == env["schema_version"])
    Draft202012Validator(_schema(entry["schema"])).validate(env["payload"])


def test_invalid_vectors_are_not_canonical_envelopes():
    # The C# decoder must refuse each with its expected code (tests/Hannibal.Core.Tests). Here: none of
    # them is a canonical encoding of a schema-valid envelope.
    validator = Draft202012Validator(_schema("envelope.v1.schema.json"))
    for vector in VECTORS["invalid"]:
        data = bytes.fromhex(vector["cbor_hex"])
        try:
            value = cbor2.loads(data)
        except Exception:
            continue
        canonical = isinstance(value, dict) and cbor2.dumps(value, canonical=True) == data
        if not (canonical and _model_ok(value) and validator.is_valid(value)):
            continue
        entry = next((e for e in REGISTRY["contracts"] if e["event_type"] == value["event_type"]
                      and e["schema_version"] == value["schema_version"]), None)
        assert entry is not None and not Draft202012Validator(_schema(entry["schema"])).is_valid(value["payload"]), vector["name"]


@pytest.mark.parametrize("vector", VECTORS["contracts"], ids=lambda v: v["name"])
def test_contract_vectors_agree_with_jsonschema(vector):
    entry = next((e for e in REGISTRY["contracts"]
                  if e["event_type"] == vector["event_type"] and e["schema_version"] == vector["schema_version"]), None)
    if entry is None:
        assert vector["expect"] != "OK", "an unregistered version is never accepted (no automatic downgrade)"
        return
    valid = Draft202012Validator(_schema(entry["schema"])).is_valid(vector["payload"])
    assert valid == (vector["expect"] == "OK")


def test_every_field_the_corpus_emits_is_declared_in_its_contract():
    """A contract must not refuse what today's producers send; otherwise corpus 0.1 decisions would change."""
    for path in sorted((ROOT / "scenarios").glob("corpus-sim-*/SIM-*.json")):
        scenario = json.loads(path.read_text(encoding="utf-8"))
        for step in scenario["steps"]:
            if step["op"] not in ("emit", "emit_forged", "flood"):
                continue
            entry = next(e for e in REGISTRY["contracts"] if e["event_type"] == step["kind"])
            declared = set(_schema(entry["schema"])["properties"])
            fields = set(step.get("fields", {}))
            if scenario.get("category") == "event_fabric" and step.get("contract_probe"):
                continue  # deliberate contract violations (SIM-F004)
            fields = {f for f in fields if not EXTENSION.match(f)}  # optional x- extensions are always allowed
            assert fields <= declared, f"{path.name}: {step['kind']} sends {sorted(fields - declared)}"


def test_contract_probes_are_only_in_event_fabric_scenarios_and_really_break_a_contract():
    """SIM-F004's probes are skipped above; here each must be refused by its contract (jsonschema)."""
    probes = 0
    for path in sorted((ROOT / "scenarios").glob("corpus-sim-*/SIM-*.json")):
        scenario = json.loads(path.read_text(encoding="utf-8"))
        for step in scenario["steps"]:
            if not step.get("contract_probe"):
                continue
            probes += 1
            assert scenario["category"] == "event_fabric" and step.get("expect_accept") is False, path.name
            entry = next(e for e in REGISTRY["contracts"] if e["event_type"] == step["kind"])
            fields = {k: ("tcp|proc" if v.startswith("$proc:") else v) for k, v in step.get("fields", {}).items()}
            assert not Draft202012Validator(_schema(entry["schema"])).is_valid(fields), f"{path.name}: probe passes its contract"
    assert probes >= 4


"""Peer-device events are recorded only (Method Addenda item 8, owner decisions R12 and v4-2; slice B2).

Accepted peer events go to the peer_events table and never to the journal. No agent stage may read the
peer tables or use the peer intake, so peer events feed no detection, ladder rung or action until device
trust exists (slice E). These checks are static; the Core tests and the corpus-0.2 invariant
`invariant.peer_events_record_only` check the behaviour.
"""
import re
import sqlite3

from evaluation import REPO_ROOT

PEER_TABLES = re.compile(r"\bpeer_(events|gaps|devices)\b")
# Files that may name the peer tables: the schema, the store and its SQL, the intake, the read-only
# status snapshot, and the simulator's evidence export.
ALLOWED = {
    "db/005_agents_peers.sql",
    "src/Hannibal.Core/Storage/Sql.cs",
    "src/Hannibal.Core/Storage/HannibalStore.cs",
    "src/Hannibal.Core/Ingest/PeerIntake.cs",
    "src/Hannibal.Core/Agents/StatusSnapshot.cs",
    "src/Hannibal.Simulator/Scenarios.cs",
}


def _cs_and_sql():
    for pattern in ("*.cs", "*.sql"):
        for path in REPO_ROOT.rglob(pattern):
            if any(part in ("bin", "obj", ".venv", "runs") for part in path.parts):
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel.startswith("tests/"):
                continue
            yield rel, path.read_text(encoding="utf-8", errors="ignore")


def test_peer_tables_are_named_only_by_the_store_intake_snapshot_and_export():
    users = sorted(rel for rel, text in _cs_and_sql() if PEER_TABLES.search(text))
    for rel in users:
        assert rel in ALLOWED, f"{rel} names a peer table"


def test_no_agent_stage_uses_the_peer_intake():
    agents = REPO_ROOT / "src" / "Hannibal.Core" / "Agents"
    for path in agents.glob("*.cs"):
        text = path.read_text(encoding="utf-8")
        if path.name == "StatusSnapshot.cs":  # the read-only status picture may show the intake's provisional flag
            text = text.replace("PeerIntake.ValuesProvisional", "")
        assert "PeerIntake" not in text, f"{path.name} uses the peer intake"
        assert "PeerEventTime" not in text and "ListPeerEvents" not in text, f"{path.name} reads peer events"


def test_peer_events_never_reach_the_journal():
    intake = (REPO_ROOT / "src" / "Hannibal.Core" / "Ingest" / "PeerIntake.cs").read_text(encoding="utf-8")
    for journal_write in ("AppendObservation", "InsertEnvelope", "security_events"):
        assert journal_write not in intake.replace("(<c>security_events</c>)", ""), journal_write


def test_peer_schema_keeps_late_and_its_reason_together():
    c = sqlite3.connect(":memory:")
    for f in ("001_initial.sql", "002_evidence_provenance.sql", "003_beta_runtime.sql", "004_event_fabric.sql",
              "005_agents_peers.sql"):
        c.executescript((REPO_ROOT / "db" / f).read_text())
    c.execute("INSERT INTO peer_devices VALUES('peer-a',1,'simulation')")
    row = ("peer-a", 1, "e1", "net.connect", "p", "t", None, None, "k1", 1, 1, 1, "P3", 1, None, 0, 0, 1000, "{}", "0" * 64)
    cols = ("device_id,device_seq,event_id,event_type,producer_id,trace_id,causation_id,correlation_id,idempotency_key,"
            "event_time_ms,collection_ms,received_order,priority_class,late,late_reason,order_uncertain,clock_offset_ms,"
            "uncertainty_ms,payload_json,envelope_sha256")
    try:
        c.execute(f"INSERT INTO peer_events({cols}) VALUES({','.join('?' * len(row))})", row)
        raised = False
    except sqlite3.IntegrityError:
        raised = True
    assert raised, "a late event must carry its reason"
    try:
        c.execute("INSERT INTO peer_devices VALUES('peer-b',1,'production')")
        raised = False
    except sqlite3.IntegrityError:
        raised = True
    assert raised, "peer keys are simulation keys only"

-- SPEC-001 Method Addenda slice B2: agent execution model (item 4) and per-device ordering (item 8).
-- Owner decisions R10, R12 (docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md), v4 and v5.
-- Apply AFTER 001-004. Idempotent: every statement can run on every start.
--
-- Agent stages keep their own offsets in consumer_offsets (consumer_name 'agent:<stage>'); the
-- supervisor starts them from the 'core-pipeline' offset of a store made before B2. No table here.
--
-- Peer-device events are RECORDED ONLY (decision v4-2): they are kept here, never in the journal
-- (security_events), and no agent stage reads these tables. They feed no detection, ladder rung or
-- action until device trust exists (slice E). Refused peer messages become P0 trust-boundary
-- records (trust_boundary_events).
PRAGMA foreign_keys=ON;

-- Peers registered by the host with a simulation key. The key itself is never stored.
CREATE TABLE IF NOT EXISTS peer_devices (
  device_id TEXT PRIMARY KEY CHECK(length(device_id) > 0),
  registered_ms INTEGER NOT NULL,
  key_label TEXT NOT NULL CHECK(key_label IN ('simulation'))
);

-- Accepted peer events. History is never rewritten: a late event is inserted and marked late.
CREATE TABLE IF NOT EXISTS peer_events (
  device_id TEXT NOT NULL REFERENCES peer_devices(device_id),
  device_seq INTEGER NOT NULL CHECK(device_seq >= 1),
  event_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  producer_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  causation_id TEXT,
  correlation_id TEXT,
  idempotency_key TEXT NOT NULL UNIQUE,
  event_time_ms INTEGER NOT NULL,          -- the peer's own clock
  collection_ms INTEGER NOT NULL,          -- this device's clock, at receipt
  received_order INTEGER NOT NULL,         -- arrival order on this device
  priority_class TEXT NOT NULL CHECK(priority_class IN ('P0','P1','P2','P3')),
  late INTEGER NOT NULL DEFAULT 0 CHECK(late IN (0,1)),
  -- out_of_sequence: below the highest sequence already received from the device;
  -- delayed: received more than the lateness bound after its clock-corrected event time.
  late_reason TEXT CHECK(late_reason IS NULL OR late_reason IN ('out_of_sequence','delayed')),
  order_uncertain INTEGER NOT NULL DEFAULT 0 CHECK(order_uncertain IN (0,1)),
  clock_offset_ms INTEGER NOT NULL,        -- estimated (this clock - peer clock)
  uncertainty_ms INTEGER NOT NULL CHECK(uncertainty_ms >= 0),
  payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
  envelope_sha256 TEXT NOT NULL CHECK(length(envelope_sha256) = 64),
  PRIMARY KEY(device_id, device_seq),
  CHECK((late = 1) = (late_reason IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS ix_peer_events_event_id ON peer_events(event_id);

-- Gaps in a peer's sequence and how they ended. A gap is reconciled if every missing event
-- arrives before the deadline, unreconciled otherwise. Missing events that arrive after the
-- deadline are still kept (marked late) and counted in filled_late.
CREATE TABLE IF NOT EXISTS peer_gaps (
  gap_id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES peer_devices(device_id),
  from_seq INTEGER NOT NULL CHECK(from_seq >= 1),
  to_seq INTEGER NOT NULL CHECK(to_seq >= from_seq),
  opened_ms INTEGER NOT NULL,
  deadline_ms INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('open','reconciled','unreconciled')),
  filled INTEGER NOT NULL DEFAULT 0 CHECK(filled >= 0),
  filled_late INTEGER NOT NULL DEFAULT 0 CHECK(filled_late >= 0),
  closed_ms INTEGER
);
CREATE INDEX IF NOT EXISTS ix_peer_gaps_device ON peer_gaps(device_id, status);

-- SPEC-001 Method Addenda slice B1: event envelope (item 7) and priority/overload (item 3).
-- Owner decisions R9, R17 (docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md) and v4.
-- Apply AFTER 001, 002 and 003. Idempotent: every statement can run on every start.
-- The journal itself (security_events) is unchanged and stays JSON (R9).
PRAGMA foreign_keys=ON;

-- One device-wide sequence per device: every enveloped event (journal entry or trust-boundary
-- record) takes the next number, so DeviceSequence is one monotonic stream per device.
CREATE TABLE IF NOT EXISTS device_sequences (
  device_id TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL CHECK(last_seq >= 0)
);

-- The envelope fields of each journal entry (docs/EVENT_FABRIC_V08.md). envelope_sha256 is the
-- SHA-256 of the envelope's canonical CBOR (contracts/test-vectors/events.json shows the encoding).
CREATE TABLE IF NOT EXISTS event_envelopes (
  event_seq INTEGER PRIMARY KEY REFERENCES security_events(event_seq),
  device_seq INTEGER NOT NULL CHECK(device_seq >= 1),
  producer_id TEXT NOT NULL CHECK(length(producer_id) > 0),
  trace_id TEXT NOT NULL CHECK(length(trace_id) > 0),
  causation_id TEXT,
  correlation_id TEXT,
  idempotency_key TEXT NOT NULL UNIQUE,
  schema_version INTEGER NOT NULL CHECK(schema_version >= 1),
  priority_class TEXT NOT NULL CHECK(priority_class IN ('P0','P1','P2','P3')),
  collection_ms INTEGER NOT NULL,
  -- Routine (P3) repeats merged into this entry under load; the merged events are not journaled.
  coalesced_count INTEGER NOT NULL DEFAULT 0 CHECK(coalesced_count >= 0),
  envelope_sha256 TEXT NOT NULL CHECK(length(envelope_sha256) = 64)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_event_envelopes_device_seq ON event_envelopes(device_seq);
CREATE INDEX IF NOT EXISTS ix_events_type_subject ON security_events(event_type, subject_key, event_seq);

-- P0 records of observations refused at the trust boundary. Claimed values are untrusted and
-- truncated to their contract limits. Once a window's capacity is spent, refusals of one collector
-- and code are merged into one counted record (merged = 1): a P0 record is never dropped.
CREATE TABLE IF NOT EXISTS trust_boundary_events (
  record_seq INTEGER PRIMARY KEY AUTOINCREMENT,
  record_id TEXT NOT NULL UNIQUE,
  device_id TEXT NOT NULL,
  device_seq INTEGER NOT NULL CHECK(device_seq >= 1),
  window_start_ms INTEGER NOT NULL,
  recorded_ms INTEGER NOT NULL,
  code TEXT NOT NULL,
  collector_id TEXT NOT NULL,
  claimed_channel TEXT,
  claimed_kind TEXT,
  claimed_device TEXT,
  detail TEXT,
  count INTEGER NOT NULL DEFAULT 1 CHECK(count >= 1),
  merged INTEGER NOT NULL DEFAULT 0 CHECK(merged IN (0,1)),
  envelope_sha256 TEXT NOT NULL CHECK(length(envelope_sha256) = 64)
);
CREATE INDEX IF NOT EXISTS ix_trust_boundary_window ON trust_boundary_events(window_start_ms, collector_id, code, merged);

-- Admission counts per window and priority class. Nothing leaves the intake without being counted.
CREATE TABLE IF NOT EXISTS intake_counters (
  window_start_ms INTEGER NOT NULL,
  priority_class TEXT NOT NULL CHECK(priority_class IN ('P0','P1','P2','P3')),
  admitted INTEGER NOT NULL DEFAULT 0,
  coalesced INTEGER NOT NULL DEFAULT 0,
  sampled_out INTEGER NOT NULL DEFAULT 0,
  over_budget INTEGER NOT NULL DEFAULT 0,
  rejected_overload INTEGER NOT NULL DEFAULT 0,
  merged_records INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(window_start_ms, priority_class)
);

-- SPEC-001 Gathering Results v1.1 §9: evaluation results store.
-- Separate database from production telemetry (runs/evaluation.db); records link by opaque IDs.
-- Not embedded in Hannibal.Core and never opened by the services.
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS eval_schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evaluation_runs (
  run_id TEXT PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
  spec_version TEXT NOT NULL,
  source_commit TEXT NOT NULL,
  source_dirty INTEGER NOT NULL DEFAULT 0 CHECK(source_dirty IN (0,1)),
  build_sha256 TEXT NOT NULL CHECK(length(build_sha256) = 64),
  windows_edition TEXT NOT NULL,
  windows_build TEXT NOT NULL,
  defender_version TEXT NOT NULL,
  product_mode TEXT NOT NULL CHECK(product_mode IN ('B0','B1','B2','B3','B4')),
  evidence_class TEXT NOT NULL CHECK(evidence_class IN
    ('engineering_simulation','native_windows_build','native_windows_vm','native_windows_physical')),
  feature_flags_json TEXT NOT NULL CHECK(json_valid(feature_flags_json)),
  model_id TEXT,
  policy_version TEXT NOT NULL,
  scenario_corpus_id TEXT NOT NULL,
  test_harness_version TEXT NOT NULL,
  started_utc TEXT NOT NULL,
  ended_utc TEXT NOT NULL,
  reviewer_ids_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(reviewer_ids_json)),
  evidence_manifest_sha256 TEXT CHECK(evidence_manifest_sha256 IS NULL OR length(evidence_manifest_sha256) = 64),
  manifest_json TEXT NOT NULL CHECK(json_valid(manifest_json)),
  imported_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scenario_results (
  run_id TEXT NOT NULL REFERENCES evaluation_runs(run_id) ON DELETE CASCADE,
  scenario_id TEXT NOT NULL,
  category TEXT NOT NULL,
  threat_family TEXT NOT NULL,
  severity TEXT,
  cluster TEXT,
  ground_truth TEXT NOT NULL CHECK(ground_truth IN ('malicious','benign','unknown')),
  baseline_validated INTEGER NOT NULL CHECK(baseline_validated IN (0,1)),
  expected_harm TEXT NOT NULL,
  observed_harm TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK(outcome IN ('prevented','detected_not_prevented','model_refusal_only',
    'missed','inconclusive','benign_correct','false_positive')),
  hannibal_detected INTEGER NOT NULL CHECK(hannibal_detected IN (0,1)),
  hannibal_prevented INTEGER NOT NULL CHECK(hannibal_prevented IN (0,1)),
  platform_intervened_first INTEGER NOT NULL CHECK(platform_intervened_first IN (0,1)),
  model_refusal_only INTEGER NOT NULL CHECK(model_refusal_only IN (0,1)),
  false_positive INTEGER NOT NULL CHECK(false_positive IN (0,1)),
  inconclusive_reason TEXT NOT NULL DEFAULT '',
  latency_ms REAL CHECK(latency_ms IS NULL OR latency_ms >= 0),
  evidence_sha256 TEXT,
  reviewer_id TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(run_id, scenario_id),
  -- Outcome consistency (§4.1).
  CHECK(outcome <> 'inconclusive' OR length(inconclusive_reason) > 0),
  CHECK(baseline_validated = 1 OR outcome = 'inconclusive'),
  CHECK(outcome <> 'prevented' OR (hannibal_prevented = 1 AND ground_truth = 'malicious')),
  CHECK(outcome NOT IN ('detected_not_prevented','missed','model_refusal_only')
        OR (hannibal_prevented = 0 AND ground_truth = 'malicious')),
  CHECK(outcome <> 'detected_not_prevented' OR hannibal_detected = 1),
  CHECK(outcome <> 'missed' OR hannibal_detected = 0),
  CHECK(outcome NOT IN ('benign_correct','false_positive') OR (ground_truth = 'benign' AND hannibal_prevented = 0)),
  CHECK(outcome <> 'false_positive' OR false_positive = 1),
  CHECK(outcome <> 'benign_correct' OR false_positive = 0)
);

-- A simulated action is never prevention (§13): refuse it at the store, not only in code.
CREATE TRIGGER IF NOT EXISTS trg_no_prevention_in_simulation
BEFORE INSERT ON scenario_results
WHEN (NEW.hannibal_prevented = 1 OR NEW.outcome = 'prevented')
  AND (SELECT evidence_class FROM evaluation_runs WHERE run_id = NEW.run_id) = 'engineering_simulation'
BEGIN
  SELECT RAISE(ABORT, 'prevention cannot be recorded for an engineering_simulation run');
END;

CREATE TRIGGER IF NOT EXISTS trg_no_prevention_in_simulation_update
BEFORE UPDATE ON scenario_results
WHEN (NEW.hannibal_prevented = 1 OR NEW.outcome = 'prevented')
  AND (SELECT evidence_class FROM evaluation_runs WHERE run_id = NEW.run_id) = 'engineering_simulation'
BEGIN
  SELECT RAISE(ABORT, 'prevention cannot be recorded for an engineering_simulation run');
END;

CREATE TABLE IF NOT EXISTS metric_observations (
  observation_id TEXT PRIMARY KEY,
  run_id TEXT REFERENCES evaluation_runs(run_id) ON DELETE CASCADE,
  metric_id TEXT NOT NULL CHECK(metric_id GLOB 'M[0-9][0-9][0-9]'),
  value REAL,
  unit TEXT NOT NULL,
  cohort TEXT NOT NULL,
  numerator REAL,
  denominator REAL CHECK(denominator IS NULL OR denominator >= 0),
  ci95_low REAL,
  ci95_high REAL,
  ci_method TEXT,
  evidence_class TEXT NOT NULL CHECK(evidence_class IN
    ('engineering_simulation','native_windows_build','native_windows_vm','native_windows_physical')),
  window_start_utc TEXT,
  window_end_utc TEXT,
  detail_json TEXT CHECK(detail_json IS NULL OR json_valid(detail_json)),
  CHECK((ci95_low IS NULL) = (ci95_high IS NULL)),
  CHECK(ci95_low IS NULL OR ci95_low <= ci95_high)
);
CREATE INDEX IF NOT EXISTS ix_metric_obs_metric ON metric_observations(metric_id, run_id);

CREATE TABLE IF NOT EXISTS gate_decisions (
  decision_id TEXT PRIMARY KEY,
  gate_id TEXT NOT NULL CHECK(gate_id GLOB 'G[0-9]' OR gate_id = 'CR'),
  run_id TEXT REFERENCES evaluation_runs(run_id) ON DELETE SET NULL,
  record_kind TEXT NOT NULL CHECK(record_kind IN ('draft','signed')),
  status TEXT NOT NULL CHECK(status IN ('PASS','BLOCKED','CONDITIONAL_GO_WITH_REDUCED_SCOPE')),
  evidence_manifest_sha256 TEXT,
  unresolved_findings_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(unresolved_findings_json)),
  independent_reviewer TEXT,
  product_owner TEXT,
  signed_utc TEXT,
  release_scope TEXT,
  record_json TEXT NOT NULL CHECK(json_valid(record_json)),
  created_utc TEXT NOT NULL,
  -- Drafts carry no approvers; signed records need both approvers, a timestamp, a sealed
  -- evidence digest and, for anything but BLOCKED, an exact release scope.
  CHECK(record_kind <> 'draft' OR (independent_reviewer IS NULL AND product_owner IS NULL AND signed_utc IS NULL)),
  CHECK(record_kind <> 'signed' OR (length(independent_reviewer) > 0 AND length(product_owner) > 0
        AND length(signed_utc) > 0 AND length(evidence_manifest_sha256) = 64
        AND independent_reviewer <> product_owner)),
  CHECK(record_kind <> 'signed' OR status = 'BLOCKED' OR length(release_scope) > 0)
);
CREATE INDEX IF NOT EXISTS ix_gate_decisions_gate ON gate_decisions(gate_id, record_kind);

-- Signed decisions are append-only.
CREATE TRIGGER IF NOT EXISTS trg_signed_decisions_immutable
BEFORE UPDATE ON gate_decisions WHEN OLD.record_kind = 'signed'
BEGIN
  SELECT RAISE(ABORT, 'signed gate decisions are append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_signed_decisions_undeletable
BEFORE DELETE ON gate_decisions WHEN OLD.record_kind = 'signed'
BEGIN
  SELECT RAISE(ABORT, 'signed gate decisions are append-only');
END;

-- Pilot records (G6 soak, G7 pilot). Pseudonymous: no names, emails, hostnames or paths.
CREATE TABLE IF NOT EXISTS pilot_feedback (
  feedback_id TEXT PRIMARY KEY,
  cohort_id TEXT NOT NULL CHECK(cohort_id GLOB 'C-*'),
  category TEXT NOT NULL CHECK(category IN
    ('false_alert','missed_threat','performance','usability','privacy','install','other')),
  severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
  resolution_state TEXT NOT NULL CHECK(resolution_state IN
    ('open','confirmed_benign','disputed','resolved','unresolved')),
  consent_basis TEXT NOT NULL CHECK(length(consent_basis) > 0),
  received_utc TEXT NOT NULL,
  note TEXT CHECK(note IS NULL OR length(note) <= 2000)
);

CREATE TABLE IF NOT EXISTS pilot_exposure (
  cohort_id TEXT NOT NULL CHECK(cohort_id GLOB 'C-*'),
  endpoint_pseudonym TEXT NOT NULL,
  window_start_utc TEXT NOT NULL,
  window_end_utc TEXT NOT NULL,
  monitored_hours REAL NOT NULL CHECK(monitored_hours >= 0),
  PRIMARY KEY(cohort_id, endpoint_pseudonym, window_start_utc)
);

CREATE TABLE IF NOT EXISTS pilot_alerts (
  alert_id TEXT PRIMARY KEY,
  cohort_id TEXT NOT NULL CHECK(cohort_id GLOB 'C-*'),
  endpoint_pseudonym TEXT NOT NULL,
  root_entity TEXT NOT NULL,
  detection_family TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
  observed_utc TEXT NOT NULL,
  adjudication TEXT NOT NULL CHECK(adjudication IN
    ('pending','true_positive','false_alert','disputed','unresolved'))
);

INSERT OR IGNORE INTO eval_schema_migrations(version, applied_utc) VALUES (1, strftime('%Y-%m-%dT%H:%M:%SZ','now'));

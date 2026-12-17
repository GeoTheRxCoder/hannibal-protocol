-- Governed detection-engine promotion records (SPEC-001 Method Addenda item 1, owner decision R16).
-- Applied on every connect. Triggers whose rules changed after they were first published are
-- dropped and re-created, so stores made by an earlier copy of this file get the current rules.
-- Releases, promotion gate results and rollback events. Applied after eval_001.sql in the same
-- evaluation store; never opened by the services. Rebuilt from the addendum's proposed schema:
-- UUID columns are TEXT, and the stage rules below are enforced in the store, not only in code.
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS detection_releases (
  release_id TEXT PRIMARY KEY CHECK(length(release_id) BETWEEN 1 AND 64),
  candidate_id TEXT NOT NULL CHECK(length(candidate_id) > 0),
  artifact_type TEXT NOT NULL CHECK(artifact_type IN ('model','rules','policy','configuration')),
  version TEXT NOT NULL CHECK(length(version) BETWEEN 1 AND 32),
  artifact_hash TEXT NOT NULL CHECK(length(artifact_hash) = 64 AND artifact_hash NOT GLOB '*[^0-9a-f]*'),
  signature TEXT NOT NULL CHECK(length(signature) > 0),
  promotion_stage TEXT NOT NULL CHECK(promotion_stage IN
    ('research_candidate','offline_evaluation','shadow','controlled_pilot','production')),
  evidence_class TEXT NOT NULL CHECK(evidence_class IN
    ('engineering_simulation','native_windows_build','native_windows_vm','native_windows_physical')),
  -- What the candidate changes (evaluation/registry/protected_scope.json). Never empty.
  change_kinds_json TEXT NOT NULL CHECK(json_valid(change_kinds_json)
    AND json_type(change_kinds_json) = 'array' AND json_array_length(change_kinds_json) > 0),
  evaluation_report_id TEXT,
  -- Set only by a person through the release pipeline. Tooling never fills it.
  approval_id TEXT,
  previous_release_id TEXT REFERENCES detection_releases(release_id),
  created_utc TEXT NOT NULL,
  CHECK(previous_release_id IS NULL OR previous_release_id <> release_id),
  -- A pilot or production release needs a human approval and native Windows evidence from
  -- endpoints (a VM or physical hardware), never simulation or a build record alone.
  CHECK(promotion_stage NOT IN ('controlled_pilot','production')
        OR (COALESCE(length(approval_id), 0) > 0 AND evidence_class IN ('native_windows_vm','native_windows_physical')))
);
CREATE INDEX IF NOT EXISTS ix_releases_candidate ON detection_releases(candidate_id, created_utc);

-- A release starts as a research candidate or in offline evaluation. Later stages are reached
-- only by promotion (below), one stage at a time.
CREATE TRIGGER IF NOT EXISTS trg_release_starts_early
BEFORE INSERT ON detection_releases
WHEN NEW.promotion_stage NOT IN ('research_candidate','offline_evaluation')
BEGIN
  SELECT RAISE(ABORT, 'a release is recorded as a research candidate or in offline evaluation, then promoted');
END;

-- What was released, and the evidence it was released on, cannot be rewritten. (Without
-- evidence_class here, a simulation release could be relabelled as native and piloted.)
DROP TRIGGER IF EXISTS trg_release_identity_immutable;
CREATE TRIGGER trg_release_identity_immutable
BEFORE UPDATE OF release_id, candidate_id, artifact_type, version, artifact_hash, signature,
  evidence_class, change_kinds_json, evaluation_report_id, previous_release_id, created_utc ON detection_releases
BEGIN
  SELECT RAISE(ABORT, 'release identity, artifact hash, signature and evidence class are immutable');
END;

-- A human approval, once recorded, is never replaced or removed.
CREATE TRIGGER IF NOT EXISTS trg_release_approval_immutable
BEFORE UPDATE OF approval_id ON detection_releases
WHEN OLD.approval_id IS NOT NULL AND NEW.approval_id IS NOT OLD.approval_id
BEGIN
  SELECT RAISE(ABORT, 'a recorded approval cannot be changed');
END;

CREATE TRIGGER IF NOT EXISTS trg_release_undeletable
BEFORE DELETE ON detection_releases
BEGIN
  SELECT RAISE(ABORT, 'release records are append-only');
END;

-- Promotion moves forward exactly one stage, and only when the LATEST result for the gate of
-- the stage being left is PASS: a later BLOCKED re-evaluation overrides an earlier PASS.
-- Production also needs its own gate's latest result to be PASS. A failed release is not
-- demoted: it is replaced by a rollback event.
DROP TRIGGER IF EXISTS trg_release_promotion_order;
CREATE TRIGGER trg_release_promotion_order
BEFORE UPDATE OF promotion_stage ON detection_releases
WHEN NEW.promotion_stage <> OLD.promotion_stage
BEGIN
  SELECT RAISE(ABORT, 'promotion moves forward one stage at a time')
  WHERE (CASE NEW.promotion_stage WHEN 'research_candidate' THEN 0 WHEN 'offline_evaluation' THEN 1
           WHEN 'shadow' THEN 2 WHEN 'controlled_pilot' THEN 3 WHEN 'production' THEN 4 END)
     <> (CASE OLD.promotion_stage WHEN 'research_candidate' THEN 0 WHEN 'offline_evaluation' THEN 1
           WHEN 'shadow' THEN 2 WHEN 'controlled_pilot' THEN 3 WHEN 'production' THEN 4 END) + 1;
  SELECT RAISE(ABORT, 'promotion needs a PASS as the latest result on the gate of the stage being left')
  WHERE OLD.promotion_stage <> 'research_candidate' AND (
    SELECT g.result FROM promotion_gate_results g
    WHERE g.release_id = NEW.release_id AND g.gate_name = OLD.promotion_stage
    ORDER BY g.rowid DESC LIMIT 1) IS NOT 'PASS';
  SELECT RAISE(ABORT, 'production needs a PASS as the latest result on the production gate')
  WHERE NEW.promotion_stage = 'production' AND (
    SELECT g.result FROM promotion_gate_results g
    WHERE g.release_id = NEW.release_id AND g.gate_name = 'production'
    ORDER BY g.rowid DESC LIMIT 1) IS NOT 'PASS';
END;

CREATE TABLE IF NOT EXISTS promotion_gate_results (
  gate_result_id TEXT PRIMARY KEY CHECK(length(gate_result_id) BETWEEN 1 AND 64),
  release_id TEXT NOT NULL REFERENCES detection_releases(release_id),
  gate_name TEXT NOT NULL CHECK(gate_name IN ('offline_evaluation','shadow','controlled_pilot','production')),
  result TEXT NOT NULL CHECK(result IN ('PASS','BLOCKED')),
  metrics_json TEXT NOT NULL CHECK(json_valid(metrics_json)),
  evidence_class TEXT NOT NULL CHECK(evidence_class IN
    ('engineering_simulation','native_windows_build','native_windows_vm','native_windows_physical')),
  -- A person. Tooling never fills it.
  reviewer_id TEXT,
  evaluated_utc TEXT NOT NULL,
  -- Pilot and production gates are decided by a named reviewer on native endpoint evidence.
  CHECK(gate_name NOT IN ('controlled_pilot','production')
        OR (COALESCE(length(reviewer_id), 0) > 0 AND evidence_class IN ('native_windows_vm','native_windows_physical')))
);
CREATE INDEX IF NOT EXISTS ix_gate_results_release ON promotion_gate_results(release_id, gate_name);

CREATE TRIGGER IF NOT EXISTS trg_gate_results_immutable
BEFORE UPDATE ON promotion_gate_results
BEGIN
  SELECT RAISE(ABORT, 'promotion gate results are append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_gate_results_undeletable
BEFORE DELETE ON promotion_gate_results
BEGIN
  SELECT RAISE(ABORT, 'promotion gate results are append-only');
END;

CREATE TABLE IF NOT EXISTS rollback_events (
  rollback_id TEXT PRIMARY KEY CHECK(length(rollback_id) BETWEEN 1 AND 64),
  -- The release that failed, and the earlier known-good release that was restored.
  release_id TEXT NOT NULL REFERENCES detection_releases(release_id),
  previous_release_id TEXT NOT NULL REFERENCES detection_releases(release_id),
  trigger_reason TEXT NOT NULL CHECK(length(trigger_reason) > 0),
  initiated_by TEXT NOT NULL CHECK(length(initiated_by) BETWEEN 1 AND 64),
  simulated INTEGER NOT NULL CHECK(simulated IN (0,1)),
  evidence_class TEXT NOT NULL CHECK(evidence_class IN
    ('engineering_simulation','native_windows_build','native_windows_vm','native_windows_physical')),
  -- The hash of what is running after the rollback. It must be the known-good artifact.
  restored_artifact_hash TEXT NOT NULL CHECK(length(restored_artifact_hash) = 64),
  verification_json TEXT NOT NULL CHECK(json_valid(verification_json)),
  started_utc TEXT NOT NULL,
  completed_utc TEXT,
  CHECK(release_id <> previous_release_id),
  -- A drill in simulation is a simulated rollback, never a real one.
  CHECK(evidence_class <> 'engineering_simulation' OR simulated = 1)
);

CREATE TRIGGER IF NOT EXISTS trg_rollback_restores_known_good
BEFORE INSERT ON rollback_events
BEGIN
  SELECT RAISE(ABORT, 'the restored artifact must be the known-good release artifact')
  WHERE NEW.restored_artifact_hash IS NOT (SELECT artifact_hash FROM detection_releases WHERE release_id = NEW.previous_release_id);
  SELECT RAISE(ABORT, 'a rollback restores a release of the same artifact type')
  WHERE (SELECT artifact_type FROM detection_releases WHERE release_id = NEW.previous_release_id)
     IS NOT (SELECT artifact_type FROM detection_releases WHERE release_id = NEW.release_id);
END;

CREATE TRIGGER IF NOT EXISTS trg_rollbacks_immutable
BEFORE UPDATE ON rollback_events
BEGIN
  SELECT RAISE(ABORT, 'rollback events are append-only');
END;
CREATE TRIGGER IF NOT EXISTS trg_rollbacks_undeletable
BEFORE DELETE ON rollback_events
BEGIN
  SELECT RAISE(ABORT, 'rollback events are append-only');
END;

-- eval_001's sign-off CHECKs use length(x) > 0, which SQL's three-valued logic lets pass when x is
-- NULL: a "signed" gate decision with no reviewer, no owner or no release scope was accepted.
-- These triggers close that for new and existing stores alike (CREATE TABLE cannot be altered),
-- on INSERT and on an UPDATE that turns a draft into a signed record.
CREATE TRIGGER IF NOT EXISTS trg_signed_decisions_need_approvers
BEFORE INSERT ON gate_decisions
WHEN NEW.record_kind = 'signed' AND (
  COALESCE(length(NEW.independent_reviewer), 0) = 0 OR COALESCE(length(NEW.product_owner), 0) = 0
  OR COALESCE(length(NEW.signed_utc), 0) = 0 OR COALESCE(length(NEW.evidence_manifest_sha256), 0) <> 64
  OR NEW.independent_reviewer = NEW.product_owner
  OR (NEW.status <> 'BLOCKED' AND COALESCE(length(NEW.release_scope), 0) = 0))
BEGIN
  SELECT RAISE(ABORT, 'a signed gate decision needs a reviewer, a different product owner, a signing time, a sealed evidence digest and, unless BLOCKED, a release scope');
END;
CREATE TRIGGER IF NOT EXISTS trg_draft_decisions_carry_no_approvers
BEFORE INSERT ON gate_decisions
WHEN NEW.record_kind = 'draft' AND (NEW.independent_reviewer IS NOT NULL OR NEW.product_owner IS NOT NULL
  OR NEW.signed_utc IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'a draft gate decision carries no approvers');
END;

CREATE TRIGGER IF NOT EXISTS trg_signed_decisions_need_approvers_update
BEFORE UPDATE ON gate_decisions
WHEN NEW.record_kind = 'signed' AND (
  COALESCE(length(NEW.independent_reviewer), 0) = 0 OR COALESCE(length(NEW.product_owner), 0) = 0
  OR COALESCE(length(NEW.signed_utc), 0) = 0 OR COALESCE(length(NEW.evidence_manifest_sha256), 0) <> 64
  OR NEW.independent_reviewer = NEW.product_owner
  OR (NEW.status <> 'BLOCKED' AND COALESCE(length(NEW.release_scope), 0) = 0))
BEGIN
  SELECT RAISE(ABORT, 'a signed gate decision needs a reviewer, a different product owner, a signing time, a sealed evidence digest and, unless BLOCKED, a release scope');
END;
CREATE TRIGGER IF NOT EXISTS trg_draft_decisions_carry_no_approvers_update
BEFORE UPDATE ON gate_decisions
WHEN NEW.record_kind = 'draft' AND (NEW.independent_reviewer IS NOT NULL OR NEW.product_owner IS NOT NULL
  OR NEW.signed_utc IS NOT NULL)
BEGIN
  SELECT RAISE(ABORT, 'a draft gate decision carries no approvers');
END;

INSERT OR IGNORE INTO eval_schema_migrations(version, applied_utc) VALUES (2, strftime('%Y-%m-%dT%H:%M:%SZ','now'));

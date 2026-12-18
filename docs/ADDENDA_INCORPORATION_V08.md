# SPEC-001 Method Addenda: incorporation plan and review questions (0.8)

| | |
| --- | --- |
| Status | **Answered.** The owner accepted every recommendation in §4 (`docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md`). Slices A and B are built (slice B in parts B1 and B2; decisions v4 and v5); slices C–E are not |
| Date | 17 December 2026 |
| Basis | `docs/spec/source/SPEC-001_METHOD_ADDENDA.md` and the owner's decisions in `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v1.md` |
| Research inputs | `docs/RESEARCH_LANCE_2026.md` (version 2, full paper) and `docs/RESEARCH_ADAPTIVE_SECURITY_2026.md` |
| Next step | Slice C (§3): TECE and TACRE. Owner inputs still owed: R7 definitions, R13 key holders, R17 reserve values |

The owner approved or included all 22 items of the SPEC-001 Method Addenda and asked for
review questions before any of them goes into test code. This document maps each item
onto the code as it stands in 0.7.0-beta.1. For each item it proposes a simulation-scope
build and how to test it, and it lists the questions whose answers change what gets built.

## 1. Ground rules for every slice

These come from `CLAUDE.md`, Gathering Results v1.1 and the addenda themselves. The
addenda make most of the new engines read-only and advisory in their own text.

- **Simulation only.** No new code blocks traffic, moves or deletes files, terminates
  processes, changes firewall or Defender settings, or installs software. A step that
  would act on an endpoint produces a simulated receipt and changes nothing.
- **A simulated action is never prevention.** Corpus results carry the evidence class
  `engineering_simulation`.
- **No model or engine with authority.** TECE, TACRE, UESPAE, PDDCE and CDCG-AE outputs
  are labelled hypotheses or advisories. They feed no policy, no ladder rung and no action.
- **Nothing simulated is reported as verified hardware evidence**, as the HAL addendum
  requires: "Unsupported facilities must not be simulated or falsely reported as verified."
- **Corpus `corpus-sim-0.1` stays frozen.** New scenarios go into `corpus-sim-0.2`.
- **New metrics are provisional.** Their `definition_source` points to the addenda. No
  target threshold is set without the owner.
- **Tooling drafts; people decide.** No reviewer, owner or signature field is filled in by code.

## 2. Item-by-item map

Each item lists:
- **Today:** what exists in 0.7.0-beta.1.
- **Build:** the proposed simulation build.
- **Test:** how it is shown to work.
- **Out of scope:** what stays out of the simulation scope.

### 1. Governed Detection-Engine Promotion v1.0
- **Today:**
  - ModelLab compares detectors and runs the shadow-promotion gate (`ml/compare_detectors.py`, `ml/shadow_gate.py`).
  - Models load signed and shadow-only (`src/Hannibal.Core/Relay/ModelAndCoverage.cs`).
  - Signed bundles have pinned keys, a signature threshold, expiry and a monotonic version (`src/Hannibal.Core/Crypto/SignedBundle.cs`).
- **Build:**
  - Release records as a new evaluation-store migration, `db/eval_002.sql`. The tables are `detection_releases`, `promotion_gate_results` and `rollback_events`, from the schema the addendum proposes.
  - A promotion-stage field.
  - A simulated rollback drill that restores the previous known-good bundle without relying on the failed engine.
- **Test:** store and gate tests, and a rollback drill run by CSVSE (item 22).
- **Out of scope:** the controlled pilot and production stages, which need native endpoints and a signed human approval.

### 2. Recursive self-improvement boundaries (owner decision 1: build)
- **Today:** there is no explicit list. In practice policy arrives only in signed bundles, models stay shadow-only unless signed, and gate sign-off fields are never filled by code.
- **Build:**
  - A protected-scope manifest, `evaluation/registry/protected_scope.json`. It names trust anchors and signing keys, broker authorization rules, human-approval requirements, safety contracts, and gate definitions and thresholds (R4).
  - Every promotion candidate declares what it changes. The promotion gate rejects any candidate that touches a protected scope, with reason `PROTECTED_INVARIANT`.
  - Optionally, a `CODEOWNERS` entry for the protected files (R5).
- **Test:** a candidate that changes a threshold, a key or a broker rule is rejected. One that changes only model weights goes on to the normal gate.
- **Out of scope:** the governance of a future root-key ceremony.

### 3. Event Priority and Overload Policy v1.1
- **Today:** events carry no priority, and the journal takes them in arrival order.
- **Build:**
  - `PriorityClass` P0–P3, assigned by event-type policy, never by the agent that emits the event.
  - Bounded intake with reserved P0 capacity, using provisional values (R17).
  - Documented P3 coalescing.
  - A visible degraded-security state when P0 persistence fails.
- **Test:** a flood scenario in corpus 0.2 checks that:
  - P0 is never dropped.
  - P2 is never silently dropped.
  - P3 is coalesced and counted.

  A failing-store test checks that the degraded state is entered.
- **Out of scope:** none.

### 4. Agent execution model
- **Today:** the seven agents run as one in-process pipeline (`src/Hannibal.Core/Agents/CoreRuntime.cs`).
- **Build:** per-agent bounded queues, resource limits and a restart policy, inside the process (R10).
- **Test:** slow-agent and crashing-agent scenarios. The other agents keep processing, and no agent gains another agent's authority.
- **Out of scope:** process-level isolation and service accounts. These belong to the Windows service layer and need native evidence.

### 5. Three-Part Constitutional Trust Architecture
- **Today:** signed bundles verified against pinned roots. There is no Charter Enforcement Service (CES) and no Constitutional Recovery Authority (CRA).
- **Build:** library-level CES and CRA as separate components with separate keys (R13).
  - CES verifies the charter version, agent identities and capabilities.
  - CRA restores the last valid approved state and records the recovery.
- **Test:**
  - CES cannot change policy or trust roots.
  - CRA restores the last valid state after a corrupted charter.
  - Recovery does not depend on CES.
- **Out of scope:** the offline Root of Trust signer and hardware key storage.

### 6. Root-key authorization, 2 of 3
- **Today:** `TrustRoot` already supports several keys with a threshold (`src/Hannibal.Core/Crypto/SignedBundle.cs`).
- **Build:** charter and amendment bundles verified against a three-key root with threshold 2, using labelled simulation test keys only.
- **Test:**
  - One signature fails with `ThresholdNotMet`.
  - Two signatures pass.
  - Two signatures from the same key count once.
- **Out of scope:** real key holders and the key ceremony (R13).

### 7. Event Serialization and Contract Validation
- **Today:**
  - `SecurityEvent` carries EventId, SchemaVersion, DeviceId, EventType, ObservedMs, CorrelationId, EventSeq, PrivacyClass and a JSON payload (`src/Hannibal.Contracts/Contracts.cs`).
  - Event IDs are deterministic, derived from collector, session and sequence (`src/Hannibal.Core/Ingest/TrustedIngestor.cs`).
  - JSON Schemas exist only for evaluation records (`evaluation/schemas/`).
- **Build:**
  - The addendum's remaining envelope fields: ProducerId, DeviceSequence, TraceId, CausationId, IdempotencyKey, EventTime vs CollectionTime, PriorityClass and DataClassification.
  - A JSON Schema per event type.
  - Canonical CBOR for hashing and signing, with test vectors (R9).
- **Test:**
  - The same bytes come out on every run and platform.
  - Duplicate map keys, unknown critical fields and over-limit nesting are rejected.
- **Out of scope:** switching the journal and IPC transport to CBOR (R9).

### 8. Per-device ordering with causal references
- **Today:** each collector has its own sequence.
  - A duplicate or reordered observation from the same collector is rejected (`DUPLICATE_OR_REORDERED`).
  - Gaps are counted as lost events (`src/Hannibal.Core/Ingest/TrustedIngestor.cs`).
- **Build:**
  - Per-device DeviceSequence, with CausationId and CorrelationId.
  - Late events from another device are kept and marked late, never rewriting history.
  - Gap reconciliation records (R12).
- **Test:** multi-device scenarios with clock skew, an offline device and late arrival.
- **Out of scope:** none.

### 9. Hardware-backed Attestation Layer (HAL)
- **Today:** none.
- **Build:** a HAL interface whose simulation provider reports `NOT_AVAILABLE` for every hardware facility (R3).
- **Test:** no simulation path yields a verified attestation.
- **Out of scope:** TPM, Secure Boot and measured-boot evidence. These come only from native Windows 11.

### 10. Secure Boot and measured boot required for T3
- **Today:** there are no device trust levels.
- **Build:** a Device Trust Assessment rule that allows T3 only with verified HAL evidence, and T1 or T2 otherwise. The level definitions come from R7.
- **Test:** a simulated device is capped at T2.
- **Out of scope:** none.

### 11. Tiered Witness Verification Quorum
- **Today:** a local append-only hash chain (`src/Hannibal.Core/Storage/AuditChain.cs`). There are no external witnesses.
- **Build:**
  - Checkpoints witnessed by simulated peer devices (R14), at levels W1–W3.
  - `QUORUM_UNAVAILABLE` recorded when quorum is missing.
  - An independence rule: several identities controlled by one trust domain count once.
- **Test:**
  - Duplicate acknowledgements don't count.
  - Missing quorum is recorded.
  - Local protection continues without quorum.
- **Out of scope:** real independent witnesses on other machines or services.

### 12. Witness acknowledgement deadlines
- **Today:** none.
- **Build:** deadlines on the simulated clock: W1 24 h, W2 1 h, W3 5 min. Delivery is retried without changing the original timestamps.
- **Test:** clock-advance tests.
- **Out of scope:** none.

### 13. Evidence Graph Query Cache (EGQC)
- **Today:** graph queries in `src/Hannibal.Core/Graph/Investigator.cs`, with no cache.
- **Build:** proposed deferral until idle CPU (M003) and working set (M004) are measured on a reference device (R15). Design notes only.
- **Test:** none until built.
- **Out of scope:** none.

### 14. Evidence graph incremental indexing (with the Graph Integrity Validator)
- **Today:** no separate index.
- **Build:** deferred together with EGQC (R15).
- **Test:** none until built.
- **Out of scope:** none.

### 15. Temporal Evidence Correlation Engine (TECE)
- **Today:** incidents correlate by process lineage within one device. There is no temporal classification.
- **Build:** a read-only analysis over sealed run evidence, in Python like `kg/lifecycle.py` (R11). It produces:
  - Uncertainty intervals.
  - The addendum's seven classifications, from `CAUSAL_CONFIRMED` to `INSUFFICIENT_EVIDENCE`.
  - A directed temporal relationship graph, with contradictions kept.
  - A versioned reconstruction certificate inside the sealed evidence.
- **Test:**
  - Corpus 0.2 covers clock drift, an offline device, reordered events, missing sequence numbers, conflicting causal references, replayed evidence and timestamp manipulation.
  - The addendum's own measures become provisional metrics: reconstruction accuracy, uncertainty calibration, false causal classifications and processing latency.
- **Out of scope:** any authority. TECE cannot modify evidence, set device trust or authorise containment (addendum §5).

### 16. Temporal Attack-Chain Reconstruction Engine (TACRE) (owner decision 3)
- **Today:** `kg/lifecycle.py` gives each incident an ATT&CK stage and a top-3 next-tactic hypothesis from public CTI.
- **Build:** a chain reconstruction built on TECE and the incident graph (R23).
  - Chains are graphs, so forks, merges and concurrent chains are allowed.
  - Each stage is marked observed, inferred or hypothetical-missing.
  - Top-3 next-stage hypotheses.
  - The output stays "insufficient evidence" until a stage is unambiguous.
  - A case bundle ties every stage to its evidence roots.
- **Test:**
  - Technique-recovery ratio per chain, and next-stage hit@1 and hit@3, with Wilson intervals.
  - LCS and matrix-order baselines.
  - Short and long chains reported separately.
  - Channel ablation (`docs/RESEARCH_LANCE_2026.md` §2).
- **Out of scope:** any ladder, policy or action input. This follows `CLAUDE.md` rule 7 and the addendum itself: "not authorization for counteraction".

### 17. Automated Patch Intelligence and Remediation Coordination Engine (APIRCE) (owner decision 3)
- **Today:** none.
- **Build:** plan and simulate only (R1, R2):
  - Synthetic software-inventory and update fixtures.
  - Verify fixture signatures (test keys) and security-version floors.
  - Assess, then simulate in the scenario harness.
  - Produce a remediation plan that needs user approval.
  - "Deploy" and "Recover" produce simulated receipts.
- **Test:** scenarios for a valid update, a bad signature, a downgrade attempt, an incompatible update, and a failed update with simulated rollback.
- **Out of scope:** any real installation, rollback or call to a vendor update service.

### 18. Patch deployment authority: user-approved by default
- **Today:** none.
- **Build:** a deployment policy object. User approval is the default. The automatic path for critical updates is modelled but disabled in simulation.
- **Test:** no plan proceeds without a recorded approval.
- **Out of scope:** turning on automatic deployment.

### 19. Unified Endpoint Security Posture Assessment Engine (UESPAE)
- **Today:**
  - Axis coverage reported as watched, degraded or unwatched (`AxisCoverage` in `src/Hannibal.Core/Relay/ModelAndCoverage.cs`).
  - Agent health in `src/Hannibal.Core/Agents/StatusSnapshot.cs`.
- **Build:** posture reported per dimension, shown in the Lab Console.
  - Dimensions: inventory, vulnerability exposure, behaviour, integrity, hardening, network enforcement, device trust and remediation.
  - Each with status, confidence, evidence coverage and freshness.
  - States run from `ASSURED` to `STALE`.
  - No overall score, as the addendum requires.
- **Test:** missing or old evidence gives `UNVERIFIED` or `STALE`, never `ASSURED`.
- **Out of scope:** any authority. UESPAE is read-only and advisory (addendum).

### 20. Posture Drift Detection and Correlation Engine (PDDCE)
- **Today:** none.
- **Build:** compare posture with an approved baseline and the last verified state. Expected changes, such as an approved update, are kept apart from unexplained degradation, and the evidence goes to UESPAE.
- **Test:** drift scenarios: an approved update versus an unexplained degradation.
- **Out of scope:** none.

### 21. Continuous Detection Coverage and Gap Analysis Engine (CDCG-AE)
- **Today:** corpus results per scenario, and a rule-to-ATT&CK map (`kg/hannibal_rule_map.json`).
- **Build:** coverage per ATT&CK technique and capture channel, taken from tested results rather than rule existence.
  - Classes: `COVERED`, `PARTIALLY_COVERED`, `UNCOVERED`, `UNTESTED` and `UNVERIFIABLE`.
  - A gap report with each `python -m evaluation run`.
- **Test:** classification tests, and the report section in each run.
- **Out of scope:** integration with UTDEE, ADRE, PTHHE and ILPE, which are undefined (R6).

### 22. Continuous Security Validation and Simulation Engine (CSVSE) (owner decision 2)
- **Today:**
  - Scenario harness (`src/Hannibal.Simulator/Scenarios.cs`) and the frozen corpus.
  - Evaluation orchestrator (`evaluation/orchestrate.py`).
  - CI on every push.
- **Build:** formalise these as CSVSE (R18), and add:
  - **Change validation:** run the corpus on the baseline and on a candidate policy, rule set or model, and report every changed decision before promotion.
  - **Channel-ablation runs.**
  - **Rollback and recovery drills.**
  - **Agent-coordination scenarios.**

  CSVSE starts from the CLI and CI only (R19, R20).
- **Test:** a CI job and a report section.
- **Out of scope:** live malware, real phishing, and anything outside an isolated, non-production environment (addendum).

## 3. Proposed build order

Each slice is its own commits with tests, provisional registry entries and green CI. No
slice makes a native Windows claim.

| Slice | Items | Why this order | Status |
| --- | --- | --- | --- |
| A. Guard rails and validation | 2 boundaries, 22 CSVSE, 1 release and rollback records | Puts the protections and the validation loop in place before anything learns or changes | **Built** (see below) |
| B. Event fabric | 7 envelope, 3 priority, 4 agent queues, 8 multi-device ordering; first corpus-0.2 families | Later engines need the new fields and more than one device | **Built** in parts B1 and B2 (see below) |
| C. Temporal analysis | 15 TECE, 16 TACRE | Needs slice B's causal fields and devices | Next |
| D. Posture and coverage | 19 UESPAE, 20 PDDCE, 21 CDCG-AE, 17–18 APIRCE (simulated) | Reads the outputs of A–C | Not started |
| E. Trust and witnesses | 5, 6, 9, 10, 11, 12; 13–14 deferred (R15) | Mostly library work. Its hardware parts wait for native Windows 11 | Not started |

**Slice A as built** (engineering simulation evidence only):
- Item 2: `evaluation/registry/protected_scope.json`, `evaluation/protected_scope.py`, the fail-closed check in `ml/shadow_gate.py` (`PROTECTED_INVARIANT`) and `.github/CODEOWNERS`.
- Item 1: `db/eval_002.sql` and the release, gate-result, promotion and rollback functions in `evaluation/store.py`.
- Item 22: `evaluation/csvse.py` (`python -m evaluation csvse check | ablate | rollback-drill | baseline`), the harness option `--ablate`, the simulator command `rollback-drill` and the baseline `evaluation/registry/baselines/corpus-sim-0.1.json`. All run in CI.
- Not in slice A: agent-coordination scenarios (R18) need slice B's agent queues and come with corpus 0.2.

**Slice B, part B1 as built** (engineering simulation evidence only; design note
`docs/EVENT_FABRIC_V08.md`, owner decisions v4):
- Item 7: the event envelope on every journal entry (`db/004_event_fabric.sql`), event contracts and their registry (`contracts/events/`), canonical CBOR hashing with `System.Formats.Cbor` and shared test vectors (`contracts/test-vectors/events.json`), cross-checked with `cbor2` in the Python tests.
- Item 3: the priority policy (`contracts/events/priority_policy.json`), admission control with provisional R17 values (`src/Hannibal.Core/Ingest/AdmissionControl.cs`), trust-boundary records, and the degraded-security state with its hash-chained spool (`src/Hannibal.Core/Storage/CriticalPersistence.cs`).
- Corpus 0.2 draft (`scenarios/corpus-sim-0.2/`): corpus 0.1 unchanged plus SIM-F001–F004, with its own CSVSE baseline. Provisional metrics M015 and M016 (gate "Report").

**Slice B, part B2 as built** (engineering simulation evidence only; design note
`docs/AGENTS_DEVICES_V08.md`, owner decisions v5):
- Item 4 (R10): the agent supervisor (`src/Hannibal.Core/Agents/AgentSupervisor.cs`): per-stage offsets and transactions, dependency order, restart with backoff, quarantine, and decision-stage-only authority. Fault injection for the simulation only. Values provisional.
- Item 8 (R12): peer-device intake (`src/Hannibal.Core/Ingest/PeerIntake.cs`, `db/005_agents_peers.sql`): authenticated, ordered per device, late and gap records, clock offset with uncertainty, order uncertainty. Peer events are recorded only (decision v4-2).
- R18: the agent-coordination scenarios (a slow, a crashing and a stalled agent) are SIM-F005–F007.
- Corpus 0.2 frozen with SIM-F005–F011 and its baseline re-recorded. Provisional metrics M017 and M018 (gate "Report"). Read-only console cards (decision v5-4). Protected scope version 3 adds `contracts/` (decision v5-1).
- The R25 families below that are not about the event fabric (interleaved and multi-stage chains, beaconing, phishing-initiated, patch, posture drift, witness quorum) need a new corpus ID, with the slice that needs them.

**Proposed `corpus-sim-0.2` families (R25):**
- Multi-stage chains.
- Two chains interleaved in one window.
- An attack step embedded in benign beaconing (LANCE's reported failure case).
- A synthetic phishing-initiated chain (R21).
- Clock skew, an offline device, late arrival and replay (TECE).
- An event flood (priority).
- A slow agent and a crashing agent.
- Patch scenarios (APIRCE).
- Posture drift (PDDCE).
- Witness quorum unavailable.

## 4. Review questions for the product owner

Answer in a reply or by editing this file. A blank answer means the recommendation
stands. The answers become owner decisions version 2 in a new file.

**Answered on 17 December 2026.** The owner replied "Accept recommendations", so every
recommendation below stands. The answers are recorded in
`docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md`.

### Scope and safety

**R1. APIRCE in a simulation beta.** Several steps act on a real endpoint:
- APIRCE's Deploy and Recover steps.
- The optional automatic critical updates.
- Acting on containment requests.

Should 0.8 build them as plan-and-simulate only, with simulated receipts, leaving real
installation for a later enforcing-build spec?
- Why it matters: `CLAUDE.md` rule 1 needs an approved, versioned enforcing-build spec. The addenda approve the design, not an enforcing build.
- Recommended: yes, simulate only.
- Answer:

**R2. Software inventory.** APIRCE and UESPAE need a list of installed software. Should
0.8 use synthetic inventory only?
- Why it matters: reading the real list on a test PC is read-only but personal data.
- Recommended: synthetic only in 0.8. A native, read-only inventory comes later as a consented test that stays local.
- Answer:

**R3. Attestation in simulation.** Should simulated HAL report `NOT_AVAILABLE` and cap
device trust at T2?
- Why it matters: the HAL addendum forbids reporting simulated facilities as verified.
- Recommended: yes. No simulation path can produce T3.
- Answer:

**R4. What the learning system can never change.** Proposed protected scope:
- Trust anchors and signing keys.
- Containment Broker authorization rules: no effector, protected targets and ladder TTLs.
- Human-approval requirements: gate sign-off and promotion approval.
- Safety contracts.
- Gate definitions and thresholds.

Learning may change only model weights, features, candidate algorithms and analytic
parameters, and only through governed promotion. Add or remove anything?
- Recommended: the list as written.
- Answer:

**R5. Repository review of protected files.** Should a `CODEOWNERS` file name you as
required reviewer for the protected files?
- Why it matters: GitHub would then ask for your review on any pull request that touches them.
- Recommended: yes.
- Answer:

### Definitions

**R6. Components the addenda name without defining.** These have no definition in any
committed document:
- RIV.
- QRVS.
- R5 Discovery.
- DSDTE (Defensive Simulation and Digital Twin Engine).
- SSLCD (Security Lifecycle Command Dashboard).
- EGQI.
- UTDEE, ADRE, PTHHE and ILPE.
- The Cooperative Intelligence Charter.

Supply their text, or mark them undefined and out of scope for 0.8? And may the Lab
Console stand in for SSLCD, and the scenario harness for DSDTE?
- Recommended: mark them undefined for 0.8, with those two stand-ins.
- Answer:

**R7. Data classes C0–C4 and trust levels T0–T3.** The addenda use both but define
neither. Today every event has privacy class `local_only`.
- Why it matters: the definitions are needed before code uses them.
- Recommended: you supply short definitions. I don't invent them.
- Answer:

**R8. Relation to Method Part 3 v0.8.** The trust addendum says "approved for inclusion
in the Method chapter". Are the addenda part of the missing Method Part 3 v0.8, or a
separate document?
- Why it matters: v0.8 is also expected to define the H01–H20 tests.
- Recommended: keep them separate until v0.8's text is committed.
- Answer:

### Architecture

**R9. Event envelope and encoding.** Should 0.8 add the envelope fields and per-type
JSON Schemas, and use canonical CBOR only for hashing, signing and test vectors? The
journal and IPC would stay JSON for now. Separately, the addendum asks for random
UUIDv7 event IDs, but today's IDs are deterministic.
- Why it matters: deterministic IDs are what make replay consistency (M010) testable.
- Recommended:
  - Yes on the fields, schemas and CBOR-for-signing.
  - Keep deterministic IDs in simulation, or derive UUIDv7 from the simulated clock and a fixed seed.
- Answer:

**R10. Agent isolation.** Should 0.8 give each agent a bounded queue and a restart
policy inside the process, leaving process-level isolation to the Windows service layer?
- Recommended: yes.
- Answer:

**R11. Where TECE and TACRE run.** Should they start as read-only Python over sealed run
evidence, like the lifecycle view, with a port into Core later?
- Why it matters: in Python they cannot affect a decision by construction.
- Recommended: yes.
- Answer:

**R12. Several devices in the simulator.** Should the harness simulate 3 to 5 devices
with independent clocks and injected skew? Late events from another device would be kept
and marked late. Within one collector a reordered sequence would stay rejected, as the
trusted ingestor does now.
- Recommended: yes.
- Answer:

**R13. Trust services and keys.** Should CES, CRA and 2-of-3 verification be built at
library level with labelled simulation test keys? Who will eventually hold the three
real keys?
- Recommended: library level now. Key holders are decided before any enforcing build.
- Answer:

**R14. Witnesses.** In simulation, should the witnesses be simulated peer devices, with
deadlines on the simulated clock?
- Recommended: yes.
- Answer:

**R15. Cache and incremental indexing.** Should EGQC and incremental indexing wait until
CPU and memory (M003, M004) are measured on a reference device?
- Why it matters: they are performance features, and nothing yet shows a need.
- Recommended: defer.
- Answer:

**R16. Release and rollback records.** Should 0.8 add the addendum's release, gate-result
and rollback tables to the evaluation store, with a simulated rollback drill?
- Recommended: yes.
- Answer:

**R17. Priority reserves.** The priority policy reserves capacity for Critical events but
gives no numbers. Should tests use provisional values, marked provisional, until you set
them?
- Recommended: yes.
- Answer:

### CSVSE

**R18. CSVSE scope.** Should CSVSE be the scenario harness and evaluation orchestrator
plus four additions: change validation (baseline versus candidate, before promotion),
channel-ablation runs, rollback and recovery drills, and agent-coordination scenarios?
- Recommended: yes.
- Answer:

**R19. How CSVSE is started.** Should it run from the CLI and CI only?
- Why it matters: the Lab Console runs exactly one fixed action (`CLAUDE.md` rule 6). A console button would widen that rule.
- Recommended: CLI and CI only.
- Answer:

**R20. What "continuous" means.** Should CSVSE run on every CI push and on demand, with
no scheduled task on your PC?
- Recommended: yes.
- Answer:

**R21. Human-layer scenarios.** Should corpus 0.2 include synthetic phishing-initiated
chains: a lure, a user opening an attachment, then endpoint activity?
- Why it matters: this follows the Adaptive Security note. No personal data is used and no message is sent to anyone.
- Recommended: yes, synthetic only.
- Answer:

**R22. Attack emulation for sequenced ground truth.** LANCE replayed ATT&CK lifecycles
with a public emulation framework in snapshotted VMs. Should Hannibal allow this?
- Why it matters: TACRE needs time-stamped, ground-truthed chains that public CTI cannot provide.
- Recommended: allow it only as a later native step, under Gathering Results v1.1 §3.4:
  - An isolated, snapshotted Windows 11 VM.
  - No live malware.
  - A documented lab safety plan.
  - Never in CI.
- Answer:

### TACRE and evaluation

**R23. TACRE output.** Should TACRE show the top 3 next-stage hypotheses, mark each stage
observed, inferred or missing, and feed no ladder or policy?
- Recommended: yes.
- Answer:

**R24. Targets.** Should TACRE and TECE metrics have no target thresholds until
sequenced data exists, with results labelled engineering-only?
- Recommended: yes.
- Answer:

**R25. Corpus 0.2 families.** Are the families listed in §3 the right set?
- Recommended: yes.
- Answer:

# Unreleased: 0.8 work (Method Addenda, slices A and B)

Still a simulation beta, still version 0.7.0-beta.1. Built against the owner's
decisions v2 (`docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md`), which
accept every recommendation in review questions R1–R25, decisions v4, which
start slice B, and decisions v5, from the check-in between its two parts. No
effector, no native Windows claim, no new console action.

## New
- **Self-improvement boundary** (addenda item 2, R4, R5):
  - `evaluation/registry/protected_scope.json` lists what the learning system may never change: trust anchors and signing keys, broker authorization rules, human-approval requirements, safety contracts, and gate definitions and thresholds.
  - The shadow-promotion gate (`ml/shadow_gate.py`) now fails closed. A candidate must declare its change kinds (`--changes model_weights,...`). It is rejected with `PROTECTED_INVARIANT` if it declares nothing, an unknown kind or a protected kind, or changes a protected file (`--changed-files`).
  - `.github/CODEOWNERS` names the owner for every protected path. A test keeps it in step with the manifest.
  - After reviewing slice A, the owner widened the scope (decisions v3, protected scope version 2): the Lab Console server (`console/server.py`) with its guard tests, and the whole `.github/workflows/` folder. The display-only console page stays outside it.
- **Release and rollback records** (addenda item 1, R16): `db/eval_002.sql` adds detection releases, promotion gate results and rollback events to the evaluation store. The store enforces:
  - Promotion one stage at a time, only after a PASS.
  - A human approval, a named reviewer and native endpoint evidence for the pilot and production stages.
  - A rollback restores the known-good artifact hash.
  - Append-only records.
- **CSVSE** (addenda item 22, R18–R20): `python -m evaluation csvse`.
  - `check`: compares every scenario decision with a committed baseline (`evaluation/registry/baselines/`) and fails on any change.
  - `ablate`: re-runs the corpus with one capture channel removed at a time (`HannibalSimulator scenarios ... --ablate CHANNEL`).
  - `rollback-drill`: restores a known-good model release without the failed one (`HannibalSimulator rollback-drill`) and records it in a scratch store.

  All three run on every CI push. There is no console action and no scheduled task.

### Slice B, part B1: event fabric (addenda items 3 and 7, decisions v4)
Design note: `docs/EVENT_FABRIC_V08.md`.
- **Event envelope** on every journal entry (`db/004_event_fabric.sql`): producer, device sequence, causation, trace, correlation, idempotency key, event and collection times, priority class, and the SHA-256 of the envelope's canonical CBOR (`System.Formats.Cbor`, MIT). The journal and IPC stay JSON; event IDs are unchanged (R9). The data class stays empty until the owner defines C0–C4 (R7).
- **Event contracts** (`contracts/events/`): one schema per event type with an immutable, hash-pinned registry. An event that breaks its contract, carries an undeclared field or sets its own priority is refused before the journal and recorded as a P0 trust-boundary record. Shared test vectors (`contracts/test-vectors/events.json`) are checked by the .NET tests and, with `cbor2` (MIT, test only), by the Python tests.
- **Priority and overload** (`contracts/events/priority_policy.json`, `AdmissionControl`): P0–P3 by event type. Under overload, routine events (P3) are merged or sampled out with counts; alert-class events (P1, P2) are never merged or sampled and are refused only explicitly (`OVERLOAD_REJECTED`) and counted; P0 records are never dropped. The window, capacity, reserve and overflow values are provisional until the owner sets them (R17). Below the threshold nothing changes.
- **Degraded-security state:** if a critical write fails, Core says so in the status snapshot and keeps the records in a hash-chained spool beside the database, then verifies and replays them. A spool that does not verify is set aside for review and recorded. New trust gate "Critical-event persistence" and a read-only "Event intake" card in the Lab Console.
- **Corpus 0.2, draft** (`scenarios/corpus-sim-0.2/`): the 21 corpus-0.1 scenarios unchanged plus SIM-F001–F004 (routine flood, forged flood, alert flood past the hard cap, contract violations). Event-fabric scenarios are excluded from detection and benign rates and listed. Its own CSVSE baseline. Default runs and the console stay on corpus 0.1; CI runs both.
- **Harness:** a `flood` step, contract probes, an `intake` expectation, and three invariants checked in every scenario: no P0 record dropped, no alert-class event silently discarded, every journaled envelope meets its contract. Each scenario's envelopes are sealed into its evidence (`events.json`).
- **Metrics M015 and M016** (provisional, gate "Report"): event priority integrity under overload, and event contract conformance.

### Slice B, part B2: agents and peer devices (addenda items 4 and 8, decisions v5)
Design note: `docs/AGENTS_DEVICES_V08.md`.
- **Protected scope version 3** (decision v5-1): `contracts/` (event contracts, their registry, the priority and overload policy, the CBOR test vectors) joins the protected scope, with CODEOWNERS and a shadow-gate test.
- **Agent supervisor** (`AgentSupervisor`, R10): Reconnaissance, ThreatDetection and TacticalML each keep their own journal offset and transaction; the decision stage (ThreatAnalysis, Overwatch, CounterOffensive) works a queue of touched incidents. A slow, crashing or stalled stage holds back only the stages that need it. A crash restarts that stage after a backoff (1 s doubling to 60 s) and rebuilds its state; 5 crashes in 5 minutes quarantine it. Only the decision stage can decide or ask the broker. With no fault, the work order is exactly the old one. Values provisional. Fault injection exists only in the simulation.
- **Peer devices, recorded only** (`PeerIntake`, R12, decision v4-2): simulated peers send canonical-CBOR envelopes with an HMAC. Unknown device, bad MAC, malformed or non-canonical bytes, device mismatch, contract failure, a self-set priority and replays are refused as P0 trust-boundary records. Accepted events go to `peer_events` (`db/005_agents_peers.sql`), never to the journal; no agent reads them. Each is ordered per device, marked late (`out_of_sequence` or `delayed`), recorded against sequence gaps (reconciled or unreconciled after a 5-minute deadline), and kept with a clock offset and uncertainty; cross-device causes within that uncertainty are marked order-uncertain.
- **Corpus 0.2 frozen** with SIM-F005–F011 (slow, crashing and stalled agents; clock skew, an offline peer, replay and forgery, sequence gaps), and its CSVSE baseline re-recorded for the seven new scenarios. Three new invariants in every scenario: only the decision stage decides, no journal entry skipped, and peer events change no decision (the scenario is re-run without its peer steps and compared).
- **Metrics M017 and M018** (provisional, gate "Report"): agent fault isolation and peer-event ordering integrity.
- **Lab Console:** the Agents card shows each agent's lag and restarts, and a read-only "Agent faults and peer devices" card shows M017, M018 and a per-device table. No action added; the console server is unchanged.

## Fixed
- The evaluation store accepted a "signed" gate decision with no reviewer, no owner or no release scope. `eval_001.sql`'s checks use `length(x) > 0`, which SQL's three-valued logic passes when `x` is NULL. New triggers in `eval_002.sql` refuse it, in new and existing stores alike.

### Fixed in the slice A review
A review pass reproduced six faults in the first slice A commit, and fixed each one with a test:
1. A release's evidence class could be rewritten after it was recorded, so a simulation release could be relabelled as native and piloted. It is now immutable.
2. A recorded approval could be swapped or removed. It is now fixed once set.
3. An earlier PASS still allowed promotion after a later BLOCKED re-evaluation. Promotion now needs the latest result on the gate to be PASS.
4. A draft gate decision could be updated into a "signed" one without approvers. That update is now refused, like the insert.
5. `csvse ablate` and `csvse rollback-drill` deleted any existing `--out` folder. They now clear only a folder CSVSE made (it carries a `.csvse-output` marker) and refuse anything else.
6. A relative `--out` path, used from a folder other than the repository, sent the simulator's output into the repository folder. Paths are now made absolute.

The rollback drill also now writes a failing receipt instead of crashing if a bundle does not load. Stores made by the first commit get the corrected rules on their next connection.

## Found
Channel ablation on corpus-sim-0.1 covers the 15 scenarios whose ground truth is malicious. Without `etw-kernel-file`, 1 of 15 is detected, against 14 of 15 with every channel. Without `file-hash-probe`, SIM-M003 is lost. No other channel changes a detection. The corpus leans heavily on decoy file access, and corpus 0.2 (R25) should widen it. These are counts on synthetic scenarios, not detection rates.

## Verified in the build environment (Linux, .NET 10, Python 3.13)
Slice A: 146 core checks, 11 policy smoke checks, 160 Python tests. A full
evaluation run with CSVSE change validation (21 of 21 scenarios unchanged),
channel ablation and the rollback drill (10 of 10 checks). Two separate harness
runs gave identical decisions.

Slice B part B1: 187 core checks, the policy smoke checks and 218 Python tests
pass, and the Windows layer builds.
- **Corpus 0.1:** three runs; `csvse check` reports no changed decision in 21 scenarios each time. Channel ablation and the rollback drill give the same results as slice A.
- **Corpus 0.2:** all 25 scenarios meet their expectations; `csvse check` reports no changed decision in 25 scenarios against its baseline. M015 and M016 are both 0.
- **CBOR:** 7726 envelope hashes from a corpus-0.2 run, recomputed with `cbor2`, match.

Slice B part B2: 219 core checks, the 11 policy smoke checks, the drill and 249
Python tests pass, and the Windows layer builds.
- **Corpus 0.1:** two runs after all B2 changes; `csvse check` reports no changed decision in 21 scenarios each time, and every new invariant holds in all 21. Channel ablation and the rollback drill (10 of 10) give the same results as slice A.
- **Corpus 0.2 (frozen):** all 32 scenarios meet their expectations; verify OK; `csvse check` reports no changed decision in 32 scenarios against the re-recorded baseline. M015, M016, M017 and M018 are all 0. Fault scenarios: 2 crashes, 2 restarts, 0 quarantines, peak lag 0 for the stages not faulted. Peers: 26 events sent, 22 accepted, 4 refused (1 replay, 3 forgeries), 4 late, 2 order-uncertain, gaps 1 reconciled and 1 unreconciled, 0 in the journal, 0 decisions changed by peer steps.
- **Record-only check:** a peer event deliberately leaked into the journal during development made `peer_events_record_only` fail, so the invariant can catch a leak. The leak was removed.
- **Console:** the Agents card and the "Agent faults and peer devices" card checked in Chromium, with no page errors.

These are counts on synthetic scenarios, not detection or protection rates.

## Not verified
Nothing in this section has run on Windows 11. Agent stages are isolated within one process only; process-level isolation needs the Windows services. GitHub CI runs the CSVSE steps on Linux only; it runs the .NET tests, including the CBOR test vectors, on Windows Server, which is not Windows 11 evidence. The admission values and B2's restart, gap and clock values have not been measured on any device (R17 is owed; decision v5-2).

---

# Hannibal Protocol 0.7.0-beta.1 — release notes (17 Dec 2026)

**Evaluation increment, still a simulation beta.** Implements the tooling that
SPEC-001 *Gathering Results* v1.1 asks for: result schemas, a milestone evidence
repository and an evaluation dashboard. No containment action changes the
device. Nothing here is native Windows validation or a protection claim.

## New
- SPEC-001 Gathering Results v1.1 and its templates in the repository, with a document register (`docs/DOCUMENT_REGISTER.md`).
- SPEC-001 Method Addenda, the owner's design decision record, converted to Markdown (`docs/spec/source/SPEC-001_METHOD_ADDENDA.md`). Design reference only: it changes no code, gate or threshold.
- Owner decisions on the Method Addenda (`docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v1.md`): all 22 items approved or included. A proposed incorporation plan with review questions R1–R25 (`docs/ADDENDA_INCORPORATION_V08.md`) comes before any code.
- Gate outcome terms stated in the registry: `PASS` corresponds to v1.1 §8's `GO` and `BLOCKED` to `NO_GO`.
- Scenario harness (`HannibalSimulator scenarios`) and a 21-scenario corpus: benign, malicious, evidence-independence negatives, telemetry negatives and an ambiguous case.
- `evaluation/` package:
  - §4.2 outcome taxonomy and Wilson intervals; Garwood bound for false-alert episodes.
  - Metrics M001–M014, each labelled measured, engineering-only or not measured.
  - Draft gate decisions for G0–G7 and the CR track.
  - SHA-256 evidence sealing and verification, and per-gate evidence bundles.
  - JSON Schemas and the `db/eval_001.sql` evaluation store.
  - A one-command run orchestrator (`python -m evaluation run`).
- Gate and metric registry (`evaluation/registry/`, `docs/GATE_REGISTRY.md`). Definitions not yet backed by a committed source document are marked provisional.
- ModelLab promotion follows §4.2: the paired recall difference must have a lower 95% bound of at least −2 pp. Data-sufficiency minimums are enforced (≥ 3 cohorts, ≥ 300 benign endpoint-days).
- Deterministic CTI lifecycle view (`kg/lifecycle.py`). It reads the tactic order from the ATT&CK v20 matrix (Stealth, Defense Impairment) and is evaluated against held-out groups and baselines. Hypothesis only.
- **Lab Console** (`console/`): local web UI for runs, results, gates, telemetry, lifecycle and run history. Loopback only, token-protected, one fixed action.
- One-command launchers: `run-simulation.ps1` (Windows) and `run-simulation.sh`.
- Research note on LANCE (IEEE TMLCN 2026), version 2 from the full paper: `docs/RESEARCH_LANCE_2026.md`. Research note on Adaptive Security's human-layer simulation: `docs/RESEARCH_ADAPTIVE_SECURITY_2026.md`.
- `CLAUDE.md` and the `hannibal-simulation` Claude Code skill: standing rules and run steps for future sessions.

## Changed
- The status snapshot takes its version from the build instead of a hard-coded string.
- Beta test plan: the 14-day soak is replaced by the v1.1 split, a 7-day G6 monitoring soak and a 14-day G7 containment pilot.

## Verified in the build environment (Linux, .NET 10.0.116, Python 3.13)
142 core checks, 11 policy smoke checks, 134 Python tests, synthetic drill,
21-scenario corpus (all expectations met, 21/21 deterministic replays). Both
launchers ran end to end, the PowerShell one under PowerShell 7.6.

## Verified in GitHub CI on Windows Server 2025
The full solution builds; 143 core checks pass (ML-DSA-65 included).
`run-simulation.ps1` runs end to end under Windows PowerShell 5.1: full-solution
build, 21 scenarios, sealed evidence. CI found and fixed a 5.1-only quoting bug
in the launcher's Python check.

## Not yet verified
- **Windows 11**: build and runtime of the ETW collectors, services, installer
  and dashboard. Windows Server builds do not count for gate G0-C2; Windows 11
  evidence comes from running `run-simulation.ps1` on a Windows 11 PC.

## Not included
Any effector, cloud features, language model, code signing. The SPEC-001
documents Method Part 3 v0.8, Implementation v0.9 and Milestones v1.0 are not
in the repository yet.

---

# Hannibal Protocol 0.6.0-beta.1 — release notes (14 Nov 2026)

**Simulation beta for Windows 11 test machines.** No containment action changes
the device. Runs alongside Microsoft Defender.

## New
- Seven-agent Core runtime on a crash-consistent SQLite journal.
- Trusted ingestion with authenticated collectors and canonical raw roots.
- Decoy files and decoy credential exports (opt-in, elevated installer step).
- The Maneuver isolation ladder (TTL-bound, one rung per evaluation).
- Containment Broker in simulation: authenticated IPC, replay protection, independent re-verification, intent log, rollback.
- Signed policy, indicator and model bundles (ECDSA P-256; ML-DSA-65 where supported) and an offline signing tool.
- Tamper-evident audit hash chains in both services.
- WPF operations dashboard per brand guide v1.0 (read-only), with embedded DM Sans / IBM Plex Mono.
- ModelLab: detector comparison with grouped bootstrap; shadow-promotion gate.
- Local ATT&CK knowledge-graph builder; evidence-bound explanations.
- Design metaphor model: Hannibal, Scipio, Fu Hao, Abu Yusuf Ya'qub al-Mansur, Hatshepsut.

## Verified in the build environment (Linux, .NET 10.0.115)
142 core checks, 11 policy smoke checks, 75 Python tests, synthetic drill.

## Not yet verified
Windows build and runtime of the ETW collectors, services, installer and
dashboard. See `docs/BETA_TEST_PLAN.md`.

## Not included
Any effector (network block, quarantine move, termination), cloud features,
language model, code signing. See `docs/METHOD_PART3_V06.md` §6.

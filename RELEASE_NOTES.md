# Unreleased: 0.8 work (Method Addenda, slice A)

Still a simulation beta, still version 0.7.0-beta.1. Built against the owner's
decisions v2 (`docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md`), which
accept every recommendation in review questions R1–R25. No effector, no native
Windows claim, no new console action.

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
146 core checks, 11 policy smoke checks, 160 Python tests. A full evaluation run
with CSVSE change validation (21 of 21 scenarios unchanged), channel ablation
and the rollback drill (10 of 10 checks). Two separate harness runs gave
identical decisions.

## Not verified
Nothing in this section has run on Windows 11. GitHub CI runs the CSVSE steps on Linux only.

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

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

# SPEC-001 Method Addenda: owner decisions, version 2

| | |
| --- | --- |
| Date | 17 December 2026 |
| Decided by | The product owner, stated in a Claude Code session |
| Applies to | Review questions R1–R25 in `docs/ADDENDA_INCORPORATION_V08.md` (§4), as committed in f9b38fe |
| Supersedes | Nothing. Version 1 (`SPEC-001_METHOD_ADDENDA_DECISIONS_v1.md`) stays in force; this file adds the answers it waited for |
| Signature | Not signed. This file records what the owner stated. It is not a signed gate decision |
| Status | Approved design direction. Slice A (§3 of the incorporation plan) is the first code built against it |

## The owner's words

> Accept recommendations

This was the owner's answer to the question "Answer review questions R1–R25 now, or
review the documents first?". It accepts the recommended answer of every review question,
as written in the incorporation plan.

## Decisions

| # | Question | Decision |
| --- | --- | --- |
| R1 | APIRCE in a simulation beta | Plan and simulate only. Deploy and Recover produce simulated receipts and change nothing. Real installation, automatic critical updates and acting on containment requests wait for an approved, versioned enforcing-build spec |
| R2 | Software inventory | Synthetic inventory only in 0.8. A native, read-only inventory comes later as a consented test that stays local |
| R3 | Attestation in simulation | Simulated HAL reports `NOT_AVAILABLE` and caps device trust at T2. No simulation path can produce T3 |
| R4 | Protected scope | As written: trust anchors and signing keys; Containment Broker authorization rules (no effector, protected targets, ladder TTLs); human-approval requirements (gate sign-off, promotion approval); safety contracts; gate definitions and thresholds. Learning may change only model weights, features, candidate algorithms and analytic parameters, through governed promotion |
| R5 | Repository review of protected files | Yes: a `CODEOWNERS` file names the owner as reviewer of the protected files |
| R6 | Components named without definitions | Marked undefined and out of scope for 0.8: RIV, QRVS, R5 Discovery, DSDTE, SSLCD, EGQI, UTDEE, ADRE, PTHHE, ILPE and the Cooperative Intelligence Charter. The Lab Console stands in for SSLCD and the scenario harness for DSDTE |
| R7 | Data classes C0–C4 and trust levels T0–T3 | The owner supplies short definitions. Nothing is invented. Until then no code uses them |
| R8 | Relation to Method Part 3 v0.8 | Kept separate until the text of Method Part 3 v0.8 is committed |
| R9 | Event envelope and encoding | Yes to the envelope fields, per-type JSON Schemas and canonical CBOR for hashing, signing and test vectors. The journal and IPC stay JSON. Event IDs stay deterministic in simulation, or are UUIDv7 derived from the simulated clock and a fixed seed |
| R10 | Agent isolation | Each agent gets a bounded queue and a restart policy inside the process. Process-level isolation is left to the Windows service layer |
| R11 | Where TECE and TACRE run | Read-only Python over sealed run evidence first, like the lifecycle view. A port into Core comes later |
| R12 | Several devices in the simulator | 3 to 5 simulated devices with independent clocks and injected skew. Late events from another device are kept and marked late; within one collector a reordered sequence stays rejected |
| R13 | Trust services and keys | CES, CRA and 2-of-3 verification at library level with labelled simulation test keys. The holders of the three real keys are decided before any enforcing build |
| R14 | Witnesses | Simulated peer devices, with deadlines on the simulated clock |
| R15 | Cache and incremental indexing | Deferred until CPU and memory (M003, M004) are measured on a reference device |
| R16 | Release and rollback records | Yes: release, gate-result and rollback tables in the evaluation store, with a simulated rollback drill |
| R17 | Priority reserves | Provisional values, marked provisional, until the owner sets them |
| R18 | CSVSE scope | The scenario harness and evaluation orchestrator plus change validation, channel-ablation runs, rollback and recovery drills, and agent-coordination scenarios |
| R19 | How CSVSE is started | CLI and CI only. No new Lab Console action |
| R20 | What "continuous" means | Every CI push and on demand. No scheduled task on the owner's PC |
| R21 | Human-layer scenarios | Synthetic phishing-initiated chains in corpus 0.2. No personal data, and no message is sent to anyone |
| R22 | Attack emulation | Allowed only as a later native step under Gathering Results v1.1 §3.4: an isolated, snapshotted Windows 11 VM, no live malware, a documented lab safety plan, and never in CI |
| R23 | TACRE output | Top 3 next-stage hypotheses; each stage marked observed, inferred or missing; no ladder or policy input |
| R24 | Targets | No target thresholds for TACRE and TECE metrics until sequenced data exists. Results are labelled engineering-only |
| R25 | Corpus 0.2 families | The families listed in §3 of the incorporation plan |

## Still owed by the owner

These answers accept a recommendation that itself asks the owner for something. Code that
needs them waits:

- **R7:** short definitions of data classes C0–C4 and trust levels T0–T3.
- **R13:** the holders of the three root keys, before any enforcing build.
- **R17:** the Critical-event reserve values, when the owner chooses to set them.
- **R6:** text for any of the undefined components the owner later wants built.

## What this decision does and does not change

- **It allows the slices in §3 of the incorporation plan to be built**, one at a time,
  each with tests, provisional registry entries and green CI.
- **It does not authorise an effector** (R1; `CLAUDE.md`, safety rule 1). Every step that
  would act on a real endpoint stays a simulated step that produces a receipt and changes
  nothing.
- **It sets no gate threshold** and no TACRE or TECE target (R24).
- **It makes no native Windows claim.** Results from these slices are
  `engineering_simulation` evidence.
- **It does not define gates G0–G7 or tests H01–H20.** Those stay provisional
  (`docs/DOCUMENT_REGISTER.md`).

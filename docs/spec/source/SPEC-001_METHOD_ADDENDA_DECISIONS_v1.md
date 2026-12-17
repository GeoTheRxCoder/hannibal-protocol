# SPEC-001 Method Addenda: owner decisions, version 1

| | |
| --- | --- |
| Date | 17 December 2026 |
| Decided by | The product owner, stated in a Claude Code session |
| Applies to | `docs/spec/source/SPEC-001_METHOD_ADDENDA.md` |
| Signature | Not signed. This file records what the owner stated. It is not a signed gate decision |
| Status | Approved design direction. Not implemented. Code waits for the owner's answers to the review questions in `docs/ADDENDA_INCORPORATION_V08.md` |

## The owner's words

> Include all elements of  SPEC Addenda & CSVSE, for the proposed and not stated
> separately items (1. Recursive self-improvement boundaries - YES, build, 2,. CSVE -
> Adopt, YES, 3. TACRE/APIRCE - both should be considered approved) Provide questions
> for review for me before incorporating into production test code.

"CSVE" is read as CSVSE, the Continuous Security Validation and Simulation Engine,
the only item of that kind in the addenda.

## Resulting status

| # | Item | Recorded in the source | Status after this decision |
| --- | --- | --- | --- |
| 1 | Governed Detection-Engine Promotion v1.0 | "Decision confirmed" | Approved |
| 2 | Recursive self-improvement boundaries | Recommendation; no answer | **Approved: build** (decision 1) |
| 3 | Event Priority and Overload Policy v1.1 | Approved with Alert class added | Approved |
| 4 | Agent execution model | Approved | Approved |
| 5 | Three-Part Constitutional Trust Architecture | Approved for inclusion | Approved |
| 6 | Root-key authorization, 2 of 3 | Approved | Approved |
| 7 | Event Serialization and Contract Validation | Stated as adopted | **Included** ("include all elements") |
| 8 | Per-device ordering with causal references | Approved | Approved |
| 9 | Hardware-backed Attestation Layer (HAL) | Stated as adopted | **Included** |
| 10 | Secure Boot and measured boot required for T3 | Approved | Approved |
| 11 | Tiered Witness Verification Quorum | Stated as adopted | **Included** |
| 12 | Witness acknowledgement deadlines | Approved | Approved |
| 13 | Evidence Graph Query Cache (EGQC) | Stated as adopted | **Included** |
| 14 | Evidence graph incremental indexing | Approved | Approved |
| 15 | Temporal Evidence Correlation Engine (TECE) | Stated as adopted | **Included** |
| 16 | Temporal Attack-Chain Reconstruction Engine (TACRE) | Unclear | **Approved** (decision 3) |
| 17 | Automated Patch Intelligence and Remediation Coordination Engine (APIRCE) | "Approved" under its heading | **Approved** (decision 3) |
| 18 | Patch deployment authority: user-approved by default | Approved | Approved |
| 19 | Unified Endpoint Security Posture Assessment Engine (UESPAE) | Stated as planned | **Included** |
| 20 | Posture Drift Detection and Correlation Engine (PDDCE) | Approved | Approved |
| 21 | Continuous Detection Coverage and Gap Analysis Engine (CDCG-AE) | Stated as planned | **Included** |
| 22 | Continuous Security Validation and Simulation Engine (CSVSE) | Question; no answer | **Adopted** (decision 2) |

Decision 1 approves the boundary as the source recommends it: the learning system may
improve its own analytical methods, agent coordination and candidate algorithms, but
"never alter its own trust boundaries, signing roots, broker authorization rules, or
human-approval requirements". Changes to those need a separately governed architecture
and security review.

## What this decision does and does not change

- **It sets the design direction** for the next increment. The proposed build order,
  item by item, is in `docs/ADDENDA_INCORPORATION_V08.md`.
- **It changes no code, gate, metric or threshold today.** Each item is built and tested
  in later commits, after the owner answers the review questions.
- **It does not authorise an effector.** The current builds are simulation betas
  (`CLAUDE.md`, safety rule 1). These steps act on a real endpoint and need an
  approved, versioned spec for an enforcing build:
  - APIRCE's Deploy and Recover steps.
  - The optional automatic deployment of critical updates.
  - Acting on containment requests.

  Until then they are built as simulated steps that produce receipts and change
  nothing. Review question R1 asks the owner to confirm this.
- **It does not define the components the addenda name without text**, such as RIV,
  QRVS, DSDTE, the Cooperative Intelligence Charter, data classes C0–C4 and trust levels
  T0–T3 (review questions R6 and R7).
- **It does not define gates G0–G7 or tests H01–H20.** Those stay provisional
  (`docs/DOCUMENT_REGISTER.md`).

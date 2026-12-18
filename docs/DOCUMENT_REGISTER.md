# SPEC-001 document register

From 0.7.0 onward this repository is the system of record for Hannibal Protocol.
A document counts only once it is committed here. Changes come from commits by
the project's programmers or Claude Code sessions, never from notes held elsewhere.

**How to change a controlled document:** add a new versioned file (do not edit an
approved one in place), add a row here, say what it supersedes and why, and update
any registry entry it changes (`evaluation/registry/*.json`, then
`python -m evaluation registry-doc`). Thresholds and gate definitions must never be
changed after looking at holdout results (Gathering Results v1.1 §15).

## Specification chapters

| Document | Version | In repo | Status | Notes |
| --- | --- | --- | --- | --- |
| Method Part 2 | v0.4 | `docs/METHOD_PART2.md` | Superseded where v0.5 conflicts | |
| Method Part 2, security-strengthened revision | v0.5 | `docs/METHOD_PART2_REVIEW_V05.md` | In force | v0.5 safety rules still apply |
| Method Part 2 | v0.6 | **No** | Referenced as an approved dependency of Gathering Results v1.1 | The repo holds v0.4 and the v0.5 revision. The v0.6 changes to Part 2, if any, are missing. The v0.6 *beta implementation* is Method Part 3 v0.6 |
| Method Part 3, beta implementation | v0.6 | `docs/METHOD_PART3_V06.md` | Implemented in 0.6.0-beta.1 | |
| Method Part 3 | v0.8 | **No** | Referenced; not available | Defines service identity, IPC, provenance and release boundaries, and the H01–H20 native Windows tests |
| Implementation | v0.9 | **No** | Referenced; not available | |
| Milestones | v1.0 | **No** | Referenced; not available | Defines gates G0–G7. The gate registry rebuilds them from v1.1 and marks them *provisional* |
| Gathering Results | v1.1 | `docs/spec/SPEC-001_GATHERING_RESULTS_v1.1.md` | Proposed for approval | Imported verbatim. The evaluation baseline for 0.7.0 |
| Gathering Results templates | v1.1 | `evaluation/templates/` | Proposed with v1.1 | Imported unchanged: metric catalog, scenario results CSV, run manifest, gate decision record |
| Method Addenda, design decision record | Undated record, supplied 17 Dec 2026 | `docs/spec/source/SPEC-001_METHOD_ADDENDA.md` | Design reference. All items approved or included by the owner (next row) | Supplied by the product owner as a Word file and converted to Markdown. Not a versioned chapter. Authorises no effector in the simulation beta. Does not define G0–G7, H01–H20 or gate outcome terms |
| Method Addenda, owner decisions | v1, 17 Dec 2026 | `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v1.md` | Approved by the owner (stated in a session; not signed) | Decides the three open items (recursive self-improvement boundaries: build; CSVSE: adopt; TACRE and APIRCE: approved) and includes the items stated as adopted. Design direction only: changes no code, gate or threshold, and authorises no effector |
| Method Addenda, owner decisions | v2, 17 Dec 2026 | `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md` | Approved by the owner (stated in a session; not signed) | Answers R1–R25 by accepting every recommendation. Adds to v1, supersedes nothing. Still owed: C0–C4 and T0–T3 definitions (R7), root-key holders (R13), priority reserve values (R17) |
| Method Addenda, owner decisions | v3, 17 Dec 2026 | `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v3.md` | Approved by the owner (stated in a session; not signed) | After reviewing slice A: adds the Lab Console server with its guard tests, and the whole CI workflows folder, to the protected scope. Widens R4; narrows nothing |
| Method Addenda, owner decisions | v4, 17 Dec 2026 | `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v4.md` | Approved by the owner (stated in a session; not signed) | Starts slice B: two parts with a check-in; peer-device events recorded only; corpus 0.2 = corpus 0.1 unchanged plus event-fabric scenarios, default runs stay on 0.1; canonical CBOR with `System.Formats.Cbor`. Adds to v1–v3, supersedes nothing, changes no gate or threshold |
| Method Addenda, owner decisions | v5, 18 Dec 2026 | `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v5.md` | Approved by the owner (stated in a session; not signed) | At the check-in after slice B part B1: adds `contracts/` to the protected scope; keeps the R17 admission values, and B2's new values, provisional; adds M017 and M018 (provisional, gate "Report"); console shows agent and peer state read-only. Adds to v1–v4, supersedes nothing, changes no gate or threshold |
| Method Addenda, incorporation plan and review questions | 0.8 draft | `docs/ADDENDA_INCORPORATION_V08.md` | Answered (decisions v2). Slices A and B built; slice C next | Maps all 22 items onto the code, sets the simulation build order in slices A–E, and records review questions R1–R25 |
| Protected scope (self-improvement boundary) | 3 | `evaluation/registry/protected_scope.json`, `.github/CODEOWNERS` | In force for the simulation beta | Method Addenda item 2, scope from R4 and R5; version 3 adds `contracts/` (event contracts, their registry, the priority and overload policy, the CBOR test vectors; decisions v5). Version 2 added the console server, its guard tests and the CI workflows (decisions v3). Version 1 was the R4 list. Rendered in `docs/GATE_REGISTRY.md`. The shadow-promotion gate rejects a protected change with `PROTECTED_INVARIANT`. Code-owner review is required only once the owner turns on that branch-protection setting |
| CSVSE change-validation baseline | corpus-sim-0.1 | `evaluation/registry/baselines/corpus-sim-0.1.json` | In force for the simulation beta | Expected decisions per scenario, without timing values. In the protected scope: replaced only for an intended, explained decision change |
| CSVSE change-validation baseline | corpus-sim-0.2 (frozen) | `evaluation/registry/baselines/corpus-sim-0.2.json` | In force for the simulation beta | Re-recorded once, when slice B2 added SIM-F005–F011 and corpus 0.2 was frozen (decision v4-3), from a clean commit; the only change was the seven new scenarios. Its 21 shared scenarios match the corpus-0.1 baseline exactly. The slice-B1 version covered 25 scenarios |
| Scenario corpus | corpus-sim-0.2 (frozen) | `scenarios/corpus-sim-0.2/` | Frozen at the end of slice B | Corpus 0.1 unchanged plus event-fabric scenarios SIM-F001–F011 (decision v4-3). Any change needs a new corpus ID. Default runs and the console still use corpus 0.1 |
| Event fabric design note (slice B, part B1) | 0.8 | `docs/EVENT_FABRIC_V08.md` | Built in simulation; for the owner's review | Event envelope, contracts, canonical CBOR, priority classes, admission control with provisional R17 values, the degraded-security state, corpus-0.2 event-fabric scenarios, M015 and M016. Lists what is not built |
| Agents and devices design note (slice B, part B2) | 0.8 | `docs/AGENTS_DEVICES_V08.md` | Built in simulation; for the owner's review | The agent supervisor (per-stage offsets, restart and backoff, quarantine, decision-stage-only authority), peer devices recorded only (authentication, per-device order, late and gap records, clock offset), corpus-0.2 scenarios SIM-F005–F011, M017 and M018. All new values provisional. Lists what is not built. Supersedes two limits listed in the B1 note: no agent queues and no peer devices |
| Event contract registry and priority policy | 1 | `contracts/events/registry.json`, `contracts/events/*.schema.json`, `contracts/events/priority_policy.json`, `contracts/test-vectors/events.json` | Draft (not signed) | Method Addenda items 3 and 7. A registered contract version is immutable (pinned SHA-256). Admission values are provisional until the owner sets them (R17) |
| Evaluation increment (this build) | v0.7 | `docs/EVALUATION_V07.md` | Simulation beta | What 0.7.0 built against Gathering Results v1.1, decisions and gaps |
| Gate and metric registry | 1 | `evaluation/registry/`, `docs/GATE_REGISTRY.md` (generated) | Draft | Machine-readable G0–G7, CR track, M001–M018, H01–H20 slots |
| Design metaphor model | 0.6.0-beta.1 | `docs/DESIGN_METAPHOR_MODEL.md` | Design reference | |
| Research note: LANCE (IEEE TMLCN 2026) | 2 | `docs/RESEARCH_LANCE_2026.md` | Advisory | Version 2 is based on the full paper (version 1: abstract only). The paper is open access under CC BY 4.0; it is not committed and is cited by DOI |
| Research note: Adaptive Security | 1 | `docs/RESEARCH_ADAPTIVE_SECURITY_2026.md` | Advisory | Human-layer attack simulation. Based on the vendor's own descriptions via web search; the site could not be read directly. Vendor claims not verified |

## Missing inputs: what is blocked until they arrive

The design-framework file supplied in December 2026 held only links to private
chat conversations, which cannot be read from the repository or a build machine.
The owner has since supplied design text in a Word file, committed as
`docs/spec/source/SPEC-001_METHOD_ADDENDA.md`. It holds the Method addenda only.
Until the text of Method Part 3 v0.8, Implementation v0.9 and Milestones v1.0 is
committed here:

1. **Gate definitions are provisional.** G0–G5 criteria and all gate
   prerequisites are rebuilt from Gathering Results v1.1. Each one says where it
   came from (`definition_source`) and is marked `provisional: true`. G6 and G7
   follow v1.1 §8 as written.
2. **The H01–H20 tests have IDs only.** Their definitions are in Method Part 3
   v0.8 / Milestones v1.0. The registry lists the areas v1.1 §5.1 says they cover.
3. **Metric IDs M010–M018 are provisional.** v1.1 names M010–M014 but gives them
   no ID; M015 and M016 come from the Method Addenda (decisions v4), and M017 and
   M018 from decisions v5.

To close this, commit the documents' text (Markdown is best) under
`docs/spec/source/`, then reconcile `evaluation/registry/gates.json` against them
in a separate, reviewed commit. **The repository is public:** remove personal
details, private links and anything confidential before committing.

## Terminology

**Gate outcome terms.** Gate decision records use `PASS`, `BLOCKED` and
`CONDITIONAL_GO_WITH_REDUCED_SCOPE` (gate_decision_template.md). Gathering
Results v1.1 §8 states the G6 and G7 release outcomes as `GO`,
`CONDITIONAL_GO_WITH_REDUCED_SCOPE` and `NO_GO`. The terms are equivalent:
`PASS` corresponds to `GO` and `BLOCKED` to `NO_GO`. Evaluation records use the
template terms.

## Open questions for the product owner

1. **Which documents define G0–G5 and H01–H20.** See *Missing inputs* above.
2. **Definitions owed after decisions v2.** Short definitions of data classes
   C0–C4 and trust levels T0–T3 (R7); the holders of the three root keys, before
   any enforcing build (R13); the Critical-event reserve values, when you choose to
   set them (R17). Code that needs them waits.
3. **Branch protection for code owners.** `.github/CODEOWNERS` names you for every
   protected file. GitHub requires that review only once branch protection on
   `main` has "Require review from Code Owners" turned on. That is your setting.

Decided on 17 December 2026:
- `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v1.md`: the recursive
  self-improvement boundaries (build), CSVSE (adopt), and TACRE and APIRCE
  (approved).
- `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v2.md`: review questions
  R1–R25, every recommendation accepted.
- `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v3.md`: the Lab Console
  server with its guard tests, and the CI workflows, join the protected scope.
- `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v4.md`: how slice B is built
  (two parts, peer events recorded only, corpus 0.2, canonical CBOR).

Decided on 18 December 2026:
- `docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v5.md`: `contracts/` joins the
  protected scope; admission values stay provisional; M017 and M018; read-only console
  cards for agents and peer devices.

## External references (not stored here)

| Reference | Use |
| --- | --- |
| Y.-D. Lin et al., "LLM-Driven Alert Correlation and Lifecycle Prediction With Threat Intelligence for Attack Forensics" (LANCE), *IEEE Trans. Machine Learning in Communications and Networking*, 2026, DOI 10.1109/TMLCN.2026.3736372 | Research advice; see `docs/RESEARCH_LANCE_2026.md`. Open access, CC BY 4.0 |
| MITRE ATT&CK Enterprise (STIX 2.1), downloaded at run time to `.cache/` | Local knowledge graph and lifecycle hypotheses. Not committed; MITRE ATT&CK Terms of Use apply |
| NIST, AMTSO and FIPS references | Listed in Gathering Results v1.1 §14 |

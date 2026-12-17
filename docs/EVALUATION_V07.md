# SPEC-001 — Hannibal Protocol
## Evaluation increment v0.7 (0.7.0-beta.1)

**Status:** simulation beta. This release implements the tooling that SPEC-001
*Gathering Results* v1.1 (`docs/spec/`) asks for in §15: *"the beta evaluation
dashboard, machine-readable result schemas, and milestone evidence repository"*.
It produces engineering simulation evidence only. Everything in Method Part 3 v0.6
and the v0.5 safety rules still applies.

## 1. What changed from 0.6.0

| Area | 0.6.0-beta.1 | 0.7.0-beta.1 |
| --- | --- | --- |
| Evaluation specification | Not in repo | Gathering Results v1.1 and its templates, imported unchanged; document register |
| Scenario evidence | One fixed drill | `HannibalSimulator scenarios`: 21 declarative scenarios (`scenarios/corpus-sim-0.1`) run through the unchanged Core, ingestor, policy engine and simulation broker. Per-scenario evidence, an event ledger, latency and replays; the CSV is in the template's exact columns |
| Metrics | ModelLab only | `evaluation/`: §4.2 outcome taxonomy, Wilson intervals (plus a cluster-level interval), Garwood bound for false-alert episodes, M001–M014 coverage, each metric labelled measured, engineering-only or not measured |
| Gates | Checklist prose | Machine-readable registry (G0–G7, CR track, H01–H20 slots) and **draft** gate decisions. A person decides |
| Evidence | Drill snapshot | Every run sealed with a SHA-256 manifest. Its digest goes in the run manifest; `verify` detects changed, missing or added files; evidence-store bundles per gate |
| Results store | — | `db/eval_001.sql`: a SQLite evaluation store kept separate from production telemetry. Triggers block prevention in simulation runs and make signed decisions append-only |
| ML promotion | Heuristic shadow gate | §4.2 rule: lower 95% bound of the paired, grouped-bootstrap recall difference ≥ −2 pp, plus the data-sufficiency minimums (≥ 3 cohorts, ≥ 300 benign endpoint-days) |
| Research | — | Deterministic CTI lifecycle view (`kg/lifecycle.py`) with a held-out evaluation; see `docs/RESEARCH_LANCE_2026.md` |
| UI | WPF dashboard (unbuilt) | **Lab Console**: a local web console (`console/`) for runs, results, gates, telemetry, lifecycle and history. The WPF dashboard is unchanged |
| Running it | Separate commands | `run-simulation.ps1` / `run-simulation.sh`: one command from clone to console |
| Version | Hard-coded in the snapshot | The snapshot reads the version from the build (`Directory.Build.props`) |

## 2. Decisions

1. **A simulated action is never prevention.** The harness cannot record
   `prevented` or `hannibal_prevented=true` in an engineering simulation run, the
   metrics report prevention as *not measurable*, and the evaluation store
   rejects it in a trigger (§13).
2. **Engineering evidence never satisfies a native criterion.** Each gate criterion
   lists the evidence classes that can satisfy it. A full-solution build on a
   Windows 11 client is `native_windows_build`. A build on Windows Server (a CI
   runner) compiles the same code but does not meet G0-C2.
3. **Tooling drafts; people decide.** Drafts propose `PASS` or `BLOCKED` only.
   A gate cannot pass before its prerequisites have **signed** PASS decisions.
   Reviewer, owner, signature and release scope stay blank for a person to fill.
   `CONDITIONAL_GO_WITH_REDUCED_SCOPE` is never proposed by tooling.
4. **Exclusions are reported, never counted.** Inconclusive scenarios, unknown
   ground truth and invalid baselines are listed separately. `model_refusal_only`
   counts as a miss. The platform gets the credit when it intervened first.
5. **Negative corpora prove the trust rules.** M006 needs every forged or
   dependent-evidence scenario rejected at ingestion or downgraded to an alert.
   M012 needs every missing-telemetry case to show degraded health, never a clean
   state.
6. **Known gaps stay visible.** SIM-B005 (a decoy changed through the shell)
   is a known false-positive source, and SIM-M004 (standalone persistence by an
   unsigned program) is a known miss. They stay in the corpus as measured gaps,
   not hidden failures.
7. **Provisional definitions are labelled.** Where Milestones v1.0 or Method
   Part 3 v0.8 would define something that is not in the repository, the
   registry rebuilds it from v1.1, marks it provisional and names its source
   (`docs/GATE_REGISTRY.md`).
8. **The Lab Console is local and nearly read-only.** It binds to 127.0.0.1 and
   checks the Host header, which blocks DNS rebinding. It requires a per-launch
   token on its one write endpoint, rejects cross-site requests, and sets a
   strict Content Security Policy. It can start exactly one fixed action (a
   corpus run) with three bounded options. It has no connection to installed
   services, so v0.6 decision 2 (no UI command channel) still holds.
9. **The lifecycle view is a hypothesis, not an input.** It is computed from
   public ATT&CK group profiles and shown beside a matrix-order baseline it does
   not beat. It feeds no policy decision.
10. **Gate outcome terms.** Gate decision records use `PASS`, `BLOCKED` and
    `CONDITIONAL_GO_WITH_REDUCED_SCOPE` (gate_decision_template.md). Gathering
    Results v1.1 §8 states the G6 and G7 release outcomes as `GO`,
    `CONDITIONAL_GO_WITH_REDUCED_SCOPE` and `NO_GO`. The terms are equivalent:
    `PASS` corresponds to `GO` and `BLOCKED` to `NO_GO`. Evaluation records use
    the template terms.

## 3. Results of the reference run (Linux build host, engineering simulation)

| Measure | Result |
| --- | --- |
| Detection recall (malicious scenarios) | 3/4 (Wilson 95% 30–95%) |
| Benign correctness (M014) | 4/5 (38–96%) |
| Prevention | not measurable (no effector) |
| M002 event completeness | 0 unexplained gaps; every dropped event reported lost |
| M006 evidence-independence negative corpus | 9/9 rejected or downgraded |
| M010 deterministic replay | 21/21 identical |
| M011 origin references | all claims and findings |
| M012 missing-telemetry visibility | 2/2 degraded |
| Latency (in-process, engineering) | p95 under 40 ms; all within 5 s. **Not M001**, which is defined on a reference Windows device |
| Gate drafts | All BLOCKED: no signed prerequisites, and G3–G7 need native evidence |

With 4 malicious and 5 benign scenarios, the intervals are wide by design. The
corpus checks that the rules behave as specified; it is not a detection-rate
estimate.

## 4. Gaps (stated plainly)

- **Missing source documents.** Method Part 2 v0.6, Method Part 3 v0.8,
  Implementation v0.9 and Milestones v1.0 are not in the repository. Gates G0–G5
  are provisional, and H01–H20 have IDs but no definitions
  (`docs/DOCUMENT_REGISTER.md`). The SPEC-001 Method Addenda design record is now
  in `docs/spec/source/`, but it defines no gates or tests.
- **No native Windows runtime evidence yet.** The first Windows 11 build record
  comes from running `run-simulation.ps1` on a Windows 11 PC.
- **Not measured:** M003/M004 (CPU and memory on a reference device), M005
  (false-alert episodes; needs the 7-day G6 soak), M009 (crypto inventory),
  prevention (needs an effector, which is out of scope for the beta).
- **The `os-denied-connections` axis is still unwatched.** A WFP/Security Audit
  collector is the top G1 telemetry priority (see the research note).
- **The lifecycle view has no sequenced ground truth.** It ties a trivial
  baseline on public CTI.
- **The corpus is small and synthetic.** Its scenarios are Hannibal-shaped
  observations, not replayed real telemetry.

## 5. Next steps

1. Run `run-simulation.ps1` on a Windows 11 PC and commit nothing from `runs\`.
   Send back `windows_build.json` and `derived\report.md`. This is G0-C2 evidence.
2. Commit the missing SPEC-001 documents (text, with personal details and
   private links removed) and reconcile the gate registry.
3. On a snapshotted Windows 11 VM, work through `docs/BETA_TEST_PLAN.md` §2–§7.
   Record results with `python -m evaluation new-run <id> --evidence-class native_windows_vm`.
4. Build the WFP/Security Audit collector so the denied-connections axis is watched.
5. Grow the corpus with replayed, native telemetry before any precision or recall claim.
6. ~~Answer the Method Addenda review questions R1–R25.~~ Answered on
   17 December 2026 (decisions v2); slice A is built. Next is slice B
   (`docs/ADDENDA_INCORPORATION_V08.md` §3).

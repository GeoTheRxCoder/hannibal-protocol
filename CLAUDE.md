# Hannibal Protocol: working rules for Claude Code

Hannibal Protocol is a local-first, multi-agent endpoint-security package for
Windows 11 (GneissLife Innovations, GPL-3.0). Current build: **0.7.0-beta.1,
simulation beta**. The repository is **public** and is the **system of record**:
specifications, decisions and results count only once they are committed here.

## Safety and honesty rules (do not relax)

1. **Simulation only.** The Containment Broker has **no effector**. Do not add
   code that blocks network traffic, moves or deletes files, terminates
   processes or changes firewall/Defender settings unless an approved,
   versioned spec explicitly authorises that capability for an enforcing
   build. Process termination stays disabled.
2. **A simulated action is never prevention** (Gathering Results v1.1 §13). Never
   record `prevented` or `hannibal_prevented=true` for an
   `engineering_simulation` run, and never describe simulation results as
   protection.
3. **Engineering evidence is not Windows validation.** Label every result with
   its evidence class (`engineering_simulation`, `native_windows_build`,
   `native_windows_vm`, `native_windows_physical`). Linux/CI results never
   satisfy a criterion that needs native Windows evidence. A Windows Server
   build is not Windows 11 evidence.
4. **No protection or detection-rate claims** from the synthetic corpus. Report
   counts with Wilson intervals, and list exclusions.
5. **Tooling drafts; people decide.** Gate decisions are drafts until a named
   independent reviewer and the product owner sign them. Never fill in
   reviewer, owner, signature or release-scope fields, and never propose
   `CONDITIONAL_GO_WITH_REDUCED_SCOPE` from code.
6. **The UI has no command channel** to installed services (Method Part 3 v0.6
   decision 2). The Lab Console binds to 127.0.0.1, checks the Host header,
   needs its per-launch token on POST, and runs only its fixed allowlisted action.
   Keep it that way.
7. **No language model with authority.** The lifecycle view and any future
   model output are labelled hypotheses with no policy, ladder or action input
   (v0.6 decision 9; `docs/RESEARCH_LANCE_2026.md` §4).
8. **Protected scope.** `evaluation/registry/protected_scope.json` (Method Addenda
   item 2) lists what the learning system may never change: trust anchors and
   signing keys, broker authorization rules, human-approval requirements, safety
   contracts, and gate definitions and thresholds; since owner decisions v3 also the
   Lab Console server (`console/server.py`) with its guard tests
   (`tests/python/test_console.py`), and every CI workflow (`.github/workflows/`);
   since owner decisions v5 also the event contracts, their registry, the event
   priority and overload policy and the CBOR test vectors (`contracts/`).
   Promotion candidates declare
   their change kinds, and the shadow gate fails closed with `PROTECTED_INVARIANT`.
   Do not narrow the scope, add learnable kinds or weaken that check without the
   owner's versioned decision. Protected files are listed in `.github/CODEOWNERS`.
9. **Public repository hygiene.** Never commit `runs/`, `evidence-store/`,
   `.cache/` (ATT&CK data), `.venv/`, signing keys, personal details, private chat
   links or copyrighted papers. Cite papers by DOI.

## Changing the specification

- Add a new versioned file; do not edit an approved document in place. Record
  it in `docs/DOCUMENT_REGISTER.md`.
- Gate and metric definitions live in `evaluation/registry/*.json`. After any
  change, run `python -m evaluation registry-doc` (CI checks it with `--check`).
  State the reason, and never change a threshold after looking at holdout results.
- Items not backed by a committed source document stay `provisional: true` with a
  `definition_source`.
- Corpus changes get a new corpus ID (`scenarios/corpus-sim-0.2`, …) rather than
  silently editing a corpus that existing runs reference.

## Build and test

```
pip install -r ml/requirements.txt -r evaluation/requirements.txt pytest cryptography "cbor2>=5.6,<7"
python -m pytest -q tests/python
dotnet run --project tests/Hannibal.Core.Tests -c Release
dotnet run --project tests/Hannibal.SmokeTests -c Release
dotnet run --project src/Hannibal.Simulator -c Release -- drill-out
dotnet build src/Hannibal.Windows -c Release        # type-checks the Windows layer on Linux
python -m evaluation run --no-suites                # corpus, metrics, gate drafts, sealed evidence
python -m evaluation validate --corpus scenarios/corpus-sim-0.1
python -m evaluation validate --corpus scenarios/corpus-sim-0.2
python -m evaluation run --no-suites --corpus scenarios/corpus-sim-0.2   # event-fabric corpus (frozen); CI runs it too
python -m evaluation registry-doc --check
python -m evaluation csvse check <run>              # every scenario decision vs the committed baseline of the run's corpus
python -m evaluation csvse ablate                   # one capture channel removed at a time
python -m evaluation csvse rollback-drill           # known-good model restored without the failed one
```

- CSVSE runs from the CLI and CI only (owner decisions R19, R20); never add a
  console action or a scheduled task for it. A `csvse check` failure is a finding.
  Record a new baseline (`csvse baseline <run>`) only for an intended, explained
  decision change: the baseline is in the protected scope.
- Default runs and the console use corpus 0.1, which is frozen. Corpus 0.2 is corpus 0.1
  unchanged plus event-fabric scenarios (owner decisions v4); it was frozen when slice B
  ended. Event-fabric scenarios are excluded from detection and benign rates.
- Peer-device events are recorded only (decision v4-2): never journaled, never read by an
  agent stage, no input to any detection, ladder rung or action until slice E. Agent fault
  injection (`AgentFaultPlan`) exists only in the simulation; nothing installed may set it.
- Event contracts in `contracts/events/` are immutable once registered: a change is a new
  schema version with its own file and pinned hash. Admission values in
  `priority_policy.json` are provisional (R17); priority is never set by a producer.

- Build a project before using `--no-build`.
- Windows PowerShell 5.1 does not escape embedded double quotes in native
  command arguments. Keep quote characters out of arguments passed to python or
  dotnet in `.ps1` files. CI runs the launcher under 5.1 on Windows.
- One-command run plus the console: `./run-simulation.sh` (Linux/macOS) or
  `run-simulation.ps1` (Windows). Run outputs go to `runs/`, or to
  `$HANNIBAL_RUNS_DIR` if set.
- To run the console: `python -m console.server --port 8765 --no-browser`.
  Stop it when done.
- The `hannibal-simulation` skill (`.claude/skills/`) has the full run procedure.

## Where things are

| Path | What |
| --- | --- |
| `src/Hannibal.Core` | Journal, trusted ingestion, seven agents, ladder, decoys, simulation broker, snapshot |
| `src/Hannibal.Simulator` | Drill and the scenario harness (`scenarios <corpus> <out>`) |
| `scenarios/` | Declarative scenario corpora |
| `contracts/` | Event contracts, their registry, the priority and overload policy, and canonical CBOR test vectors |
| `evaluation/` | SPEC-001 evaluation package (metrics, gates, evidence, store, orchestrator, registry, protected scope, CSVSE) |
| `db/` | Core journal schemas (`001`–`004`; `004_event_fabric.sql` holds event envelopes, trust-boundary records and intake counters) and evaluation store schemas: `eval_001.sql` (runs, results, gates), `eval_002.sql` (releases, promotion gates, rollbacks) |
| `console/` | Lab Console (stdlib server + vanilla web UI) |
| `kg/` | ATT&CK knowledge graph and the CTI lifecycle view |
| `ml/` | ModelLab: detector comparison and shadow-promotion gate |
| `docs/spec/` | SPEC-001 chapters (verbatim) |
| `docs/spec/source/` | Design records supplied by the product owner (Method Addenda) and the owner's decision records. Design reference only; they authorise no effector |
| `docs/DOCUMENT_REGISTER.md` | Which spec documents exist; open questions |

## Commit conventions

- Work on a feature branch; do not push to `main` without the owner's approval.
- Keep commit messages factual: what changed and what was verified. Say what was
  *not* verified (for example "not run on Windows").

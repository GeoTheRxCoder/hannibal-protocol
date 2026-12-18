# Hannibal Protocol — 0.7.0-beta.1 (simulation)

*Strategic intelligence. Bounded defense.* A local-first, multi-agent endpoint
security package for Windows 11. This beta runs in **simulation mode**: it
observes, correlates, decides and records, and its containment broker has no
effector. It runs alongside Microsoft Defender and does not replace it.

**Run the test simulation on your PC (Windows):** see `docs/LOCAL_TEST_SIMULATION.md`, or

```
powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1
```

This builds everything, runs all test suites and the 21-scenario corpus,
computes the SPEC-001 metrics and draft gate decisions, and opens the **Lab
Console** at http://127.0.0.1:8765/. It needs no administrator rights and
installs nothing. Its results are engineering simulation evidence, not Windows
validation. On Linux or macOS use `./run-simulation.sh`.

Start here:
- `docs/LOCAL_TEST_SIMULATION.md` — run the simulation and the Lab Console on your PC
- `docs/EVALUATION_V07.md` — what 0.7.0 built against SPEC-001 Gathering Results v1.1
- `docs/DOCUMENT_REGISTER.md` — which SPEC-001 documents are in the repo, and which are missing
- `docs/GATE_REGISTRY.md` — gates G0–G7 and metrics M001–M014 (generated from `evaluation/registry/`)
- `docs/ADDENDA_INCORPORATION_V08.md` — Method Addenda build plan and the owner's answered review questions (slice A built)
- `docs/RESEARCH_LANCE_2026.md` — research advice: CTI grounding, telemetry, lifecycle prediction
- `docs/BETA_README.md` — install, drill, uninstall, expected behaviour
- `docs/DESIGN_METAPHOR_MODEL.md` — Hannibal, Scipio, Fu Hao, Abu Yusuf Ya'qub al-Mansur, Hatshepsut
- `docs/METHOD_PART3_V06.md` — what was built, decisions, gaps
- `docs/BETA_TEST_PLAN.md` — Windows validation checklist
- `docs/METHOD_PART2_REVIEW_V05.md` — the v0.5 safety rules, still in force

## Layout

| Path | Contents | Built and tested here? |
| --- | --- | --- |
| `src/Hannibal.Contracts` | Shared records and interfaces | Yes |
| `src/Hannibal.Overwatch` | Safe policy engine, K-Means scorer | Yes |
| `src/Hannibal.Core` | Journal, ingestion, agents, ladder, decoys, broker, bundles, snapshot | Yes |
| `src/Hannibal.Simulator` | Synthetic end-to-end drill; scenario harness (`scenarios`, with `--ablate`); CSVSE rollback drill; decoy cleanup for uninstall | Yes |
| `src/Hannibal.Windows` | Authenticode, file identity, ACL'd pipes, decoy deployment, service bodies | Type-checked |
| `src/Hannibal.Windows.Etw` | ETW collectors (TraceEvent) | Written; validate on Windows |
| `src/Hannibal.CoreService`, `src/Hannibal.ContainmentBroker` | Windows service hosts | Written; validate on Windows |
| `src/Hannibal.Desktop` | WPF dashboard (brand guide v1.0) | Written; validate on Windows |
| `db/` | SQLite migrations 001–004 (004: event envelopes, trust-boundary records, intake counters), broker schema, evaluation store `eval_001.sql` and `eval_002.sql` (releases, promotion gates, rollbacks) | Yes |
| `ml/` | Trainer, evaluator, detector comparison, shadow gate | Yes |
| `graph/` | Python time-respecting investigator | Yes |
| `kg/` | ATT&CK knowledge-graph builder, rule map, CTI lifecycle view | Yes |
| `tools/` | Offline signing, indicator payloads, beta bootstrap, dashboard preview renderer | Yes |
| `docs/images/` | Dashboard preview rendered from a drill snapshot | Yes |
| `deploy/` | publish / install / uninstall (PowerShell) | Written; validate on Windows |
| `scenarios/` | Declarative scenario corpora: `corpus-sim-0.1` (benign, malicious, evidence-independence and telemetry negatives; the default) and `corpus-sim-0.2` (draft: 0.1 unchanged plus event-fabric scenarios) | Yes |
| `contracts/` | Event contracts and their registry, the event priority and overload policy, canonical CBOR test vectors | Yes |
| `evaluation/` | SPEC-001 evaluation: schemas, metrics, gate drafts, evidence sealing, store, run orchestrator, registry, protected scope, CSVSE | Yes |
| `console/` | Lab Console: local web UI and loopback-only server for runs, results, gates and lifecycle | Yes |
| `docs/spec/` | SPEC-001 chapters, imported verbatim | — |
| `tests/` | C# runners, Python tests, cross-language signature fixtures | Yes |

## Build and test

```
python -m pytest -q tests/python
dotnet run --project tests/Hannibal.Core.Tests
dotnet run --project tests/Hannibal.SmokeTests
dotnet run --project src/Hannibal.Simulator -- drill-out
python -m evaluation run            # all of the above + corpus, metrics, gate drafts, sealed evidence
python -m console.server            # Lab Console on http://127.0.0.1:8765/
```

Python packages: `pip install -r ml/requirements.txt -r evaluation/requirements.txt pytest cryptography "cbor2>=5.6,<7"` (`cbor2` is used by the tests only).

On Windows: `python tools/bootstrap_beta_signing.py`, then `pwsh deploy/publish.ps1`.

## Licence and use

Copyright GneissLife Innovations. Licensed under the GNU General Public License
v3.0; see `LICENSE`. Third-party components keep their own licences; see
`THIRD_PARTY_NOTICES.md`. Arrange explicit ownership terms with any contractor
before production use. Use only on devices you own or are authorised to test.

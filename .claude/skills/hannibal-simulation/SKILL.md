---
name: hannibal-simulation
description: Run, test and demonstrate Hannibal Protocol's engineering simulation. Use it to run or start the app, run the test suites, run the scenario corpus or an evaluation run, compute SPEC-001 metrics or gate drafts, open or screenshot the Lab Console, or check that a change works end to end. Covers prerequisites, the one-command launchers, each step on its own, reading the outputs, and the safety rules for reporting results.
---

# Hannibal Protocol: run the engineering simulation

Read `CLAUDE.md` first; its safety rules apply to everything here. The rules for
reporting results:

- Results from these steps are **engineering simulation** evidence. Never call
  them Windows validation, protection or prevention.
- Report counts with their intervals and exclusions. Never turn the synthetic
  corpus into a detection-rate claim.
- Gate outputs are **drafts**. Say "proposed BLOCKED (draft)", not "G2 failed"
  or "G2 passed".

## 1. Prerequisites

- .NET 10 SDK (`dotnet --list-sdks` shows `10.x`) and Python 3.11 or newer.
- Python packages:
  `pip install -r ml/requirements.txt -r evaluation/requirements.txt pytest cryptography "cbor2>=5.6,<7"`
  (`cbor2` is test-only: it cross-checks the canonical CBOR test vectors)
  (the launchers do this inside `.venv`).
- Optional: the ATT&CK knowledge graph at `.cache/attack-kg.db`, for lifecycle
  hypotheses. Build it with `--with-attack` / `-WithAttack`, or by hand:
  download `enterprise-attack.json` from the mitre-attack/attack-stix-data
  repository into `.cache/`, then
  `python -m kg.build_attack_kg --attack-stix .cache/enterprise-attack.json --out .cache/attack-kg.db`.
  Never commit `.cache/`.

## 2. One command (preferred)

- Linux/macOS (and this cloud container): `./run-simulation.sh [--no-suites] [--with-attack] [--replays N] [--port N] [--no-browser] [--console-only]`
- Windows: `powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1 [-NoSuites] [-WithAttack] [-Replays N] [-Port N] [-NoBrowser] [-ConsoleOnly] [-NoWindowsBuild]`

Each runs one evaluation run and then serves the Lab Console. The console
blocks the terminal, so in an agent session run the launcher in the
background with `--no-browser`, and stop the console process when done. Stop
only processes you started.

On Windows the build step compiles the full solution and writes
`runs/<id>/windows_build.json`. That is native build evidence for G0-C2, but
only on a Windows 11 client (`windows_11_client: true`).

## 3. Step by step

| Step | Command | Expect |
| --- | --- | --- |
| Python tests | `python -m pytest -q tests/python` | all pass |
| Core tests | `dotnet run --project tests/Hannibal.Core.Tests -c Release` | `187 passed, 0 failed` (or more) |
| Smoke tests | `dotnet run --project tests/Hannibal.SmokeTests -c Release` | `All safety policy smoke checks passed.` |
| Drill | `dotnet run --project src/Hannibal.Simulator -c Release -- drill-out` | completes; audit chains intact. Writes `drill-out/` (git-ignored) |
| Windows layer type-check | `dotnet build src/Hannibal.Windows -c Release` | succeeds on Linux too |
| Corpus validation | `python -m evaluation validate --corpus scenarios/corpus-sim-0.1` (and `corpus-sim-0.2`) | valid |
| Full evaluation run | `python -m evaluation run [--no-suites] [--attack-db .cache/attack-kg.db] [--run-id X] [--corpus scenarios/corpus-sim-0.2]` | every step `passed`; prints the run folder. Default corpus: 0.1 |
| Recompute a run | `python -m evaluation compute <run-id-or-dir>` | rewrites `derived/` |
| Gate drafts | `python -m evaluation gate-draft <run> [--gate G2] [--bundle]` | drafts only |
| Verify evidence | `python -m evaluation verify <run>` | `ok: true` unless files changed after sealing |
| Registry document | `python -m evaluation registry-doc --check` | matches; else regenerate without `--check` |
| CSVSE change validation | `python -m evaluation csvse check <run> [--out file.json]` | `no decision changed in 21 scenarios` (32 on corpus 0.2); exit 1 lists every changed field |
| CSVSE channel ablation | `python -m evaluation csvse ablate [--channels a,b] [--build]` | one line per channel; `runs/csvse/ablation/ablation_report.json` |
| CSVSE rollback drill | `python -m evaluation csvse rollback-drill [--build]` | every check `PASS`; `runs/csvse/rollback-drill/` |
| Lifecycle evaluation | `python -m kg.lifecycle evaluate --kg .cache/attack-kg.db` | hit@1/hit@3 against two baselines |
| Console only | `python -m console.server --port 8765 --no-browser` | `Hannibal Lab Console on http://127.0.0.1:8765/` |

Runs go to `runs/` (git-ignored), or to `$HANNIBAL_RUNS_DIR` if set. For
throwaway checks, point `HANNIBAL_RUNS_DIR` at a scratch folder.

## 4. Read the outputs

In `runs/<run-id>/`:

- `status.json`: the state of each step (the console polls it); `orchestrator.log`; `logs/<step>.log`.
- `run_manifest.json`: §9.1 provenance (commit, dirty flag, build digest, host, corpus digest, `evidence_manifest_sha256`).
- `scenario_results.csv`: template columns, one row per scenario.
- `scenarios/<SIM-ID>/evidence.json`: event ledger, decisions, expectations.
- `evidence_manifest.json`: SHA-256 of every evidence file.
- `derived/report.md`: the human summary. Start here.
- `derived/evaluation_report.json`, `metric_observations.json`, `gate_drafts.json`, `gates/G*.md`, `lifecycle.json`.

Baseline on corpus-sim-0.1:
- Recall 3/4. SIM-M004 is a known miss.
- Benign correctness 4/5. SIM-B005 is a known false-positive source.
- SIM-U001 is excluded.
- M006 9/9, M002 0 unexplained gaps, M010 all identical, M012 2/2.
- All gate drafts BLOCKED.

A change in any of these is a finding: explain it before you accept it.
`python -m evaluation csvse check <run>` checks every scenario decision against
the baseline of the run's corpus, `evaluation/registry/baselines/<corpus>.json`.
Those files are in the protected scope: record a new baseline (`csvse baseline <run>`) only for an
intended, explained decision change, and say so in the commit.

Corpus-sim-0.2 (frozen at the end of slice B, owner decisions v4) is corpus 0.1
unchanged plus the event-fabric scenarios SIM-F001–F011. On it:
- The 21 shared scenarios make the same decisions as on corpus 0.1.
- SIM-F001–F011 are excluded from detection and benign rates and listed as `event_fabric`.
- M015 (P0 dropped plus alert-class events silently discarded), M016 (events breaking their contract that were accepted), M017 (decisions outside the decision stage plus skipped journal entries) and M018 (forged or duplicate peer events accepted, peer events in the journal, decisions changed by peer steps, overdue gaps) are all 0.
- Every scenario also checks the slice B invariants: `p0_never_dropped`, `no_silent_alert_discard`, `journal_meets_contracts`, `only_decision_stage_decides`, `no_entry_skipped` and `peer_events_record_only` (a scenario with peers is run again without its peer steps, in `<scenario>-record-only`, and compared).
- The `intake`, `agents` and `peers` blocks of each scenario in `scenario_checks.json` and `scenarios/<SIM-ID>/evidence.json`, each scenario's `events.json` (envelopes with their SHA-256) and, with peers, `peer_events.json` show what happened.

The designs are in `docs/EVENT_FABRIC_V08.md` (B1) and `docs/AGENTS_DEVICES_V08.md` (B2).
The admission values and B2's restart, gap and clock values are provisional (R17, decision v5-2).
Peer events are recorded only: never describe them as detecting or preventing anything.

Channel ablation on corpus-sim-0.1 (counts, not rates), over the 15 scenarios
whose ground truth is malicious (the M, N and T families): removing
`etw-kernel-file` drops detection from 14/15 to 1/15, and removing
`file-hash-probe` loses SIM-M003. The other channels change no detection in
this corpus, which leans heavily on decoy file access.

## 5. Check the Lab Console in a browser

With the console running, use Playwright (preinstalled in the cloud container:
`require('playwright')`, `chromium.launch()`):

1. Load `http://127.0.0.1:<port>/#/overview`, then each view: `scenarios`,
   `results`, `gates`, `telemetry`, `lifecycle`, `runs`.
2. Optionally click **Run scenario corpus** and wait for "Completed".
3. Take screenshots and look at them for layout problems.
4. Check that a `fetch('/api/runs', {method: 'POST'})` without the token gets 403.

# Running the test simulation on your Windows PC

This guide runs Hannibal Protocol's **engineering simulation** on a Windows 10 or
11 PC and opens the **Lab Console** in your browser. It takes about 15 minutes the
first time, mostly downloads and the first build.

**What it does:** builds the code, runs every automated test suite, drives
21 synthetic scenarios through the real decision engine and simulation broker,
computes the SPEC-001 metrics and draft gate decisions, and shows it all in a
local web console.

**What it does not do:** it installs no Windows service, needs no administrator
rights, changes no system setting, places no decoy files and blocks nothing.
Every containment action is simulated. The results are *engineering simulation*
evidence. They are not Windows validation and not a measure of protection.
The installed-service beta (`deploy/install.ps1`) is a separate step for a test
VM only; see `docs/BETA_README.md`.

## 1. Install the tools (once)

Open **PowerShell** (Start, type *PowerShell*) and run these three commands,
one at a time. Each one asks for confirmation; accept it.

```powershell
winget install Git.Git
```

```powershell
winget install Microsoft.DotNet.SDK.10
```

```powershell
winget install Python.Python.3.12
```

Then **close PowerShell and open a new window**, so it picks up the new tools.

If `winget` is missing, install the three tools from their websites instead:
git-scm.com, dotnet.microsoft.com (the .NET 10 **SDK**) and python.org (tick
*Add python.exe to PATH*).

## 2. Get the code (once)

```powershell
cd $HOME\Documents
```

```powershell
git clone https://github.com/GeoTheRxCoder/hannibal-protocol.git
```

```powershell
cd hannibal-protocol
```

```powershell
git checkout cc/wizardly-franklin-luxl6m
```

The last command selects the branch holding this build (0.7.0-beta.1). Once
it is merged into `main`, skip it.

To pick up later updates, run `git pull` from the `hannibal-protocol` folder.

## 3. Run it

From the `hannibal-protocol` folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1
```

`-ExecutionPolicy Bypass` applies to this one command only; it does not change
your PC's PowerShell settings.

The script prints each step:

1. Checks for .NET 10 and Python 3.11+.
2. Creates a private Python environment in `.venv` and installs the packages.
3. Runs one evaluation run:
   preflight → **build the full solution** → test suites → 21 scenarios →
   seal the evidence (SHA-256) → compute metrics and gate drafts → lifecycle
   view → record in the local evaluation database.
4. Opens **http://127.0.0.1:8765/** in your browser.

Leave the PowerShell window open while you use the console. Press **Ctrl+C** in
it to stop.

### Options

| Option | Effect |
| --- | --- |
| `-WithAttack` | Downloads MITRE ATT&CK (about 55 MB) once into `.cache\` and builds the local knowledge graph. This turns on the CTI lifecycle hypotheses in the console |
| `-NoSuites` | Skips the test suites (faster re-runs) |
| `-NoWindowsBuild` | Builds only the simulator, not the full Windows solution |
| `-Replays 3` | Replays each scenario 3 times to check determinism (1–5; default 2) |
| `-Port 8766` | Uses another local port if 8765 is busy |
| `-ConsoleOnly` | Opens the console on existing runs without a new run |
| `-NoBrowser` | Does not open the browser automatically |

For example: `powershell -ExecutionPolicy Bypass -File .\run-simulation.ps1 -WithAttack`

### Optional: CSVSE checks

CSVSE (Continuous Security Validation and Simulation Engine) runs on every CI
push. You can also run it after a run, from the same folder, with the private
Python environment the launcher created:

```powershell
.\.venv\Scripts\python -m evaluation csvse check <run-id>
```

```powershell
.\.venv\Scripts\python -m evaluation csvse ablate
```

```powershell
.\.venv\Scripts\python -m evaluation csvse rollback-drill
```

- `check` compares every scenario decision of a run with the committed baseline
  (`evaluation\registry\baselines\corpus-sim-0.1.json`) and fails on any change.
  A note about a different corpus digest is normal on a Windows checkout
  (line endings); the decisions are still compared one by one.
- `ablate` re-runs the corpus with one capture channel removed at a time and
  writes `runs\csvse\ablation\ablation_report.json`. The counts show which
  scenarios depend on which channel. They are not detection rates.
- `rollback-drill` replaces a failed model release with the previous known-good
  one, without the failed one, and writes `runs\csvse\rollback-drill\`.

All three are engineering simulation and change nothing on your PC. There is no
console button for them (owner decision R19).

### Optional: the event-fabric corpus (0.2)

The launcher and the console use corpus 0.1. Corpus 0.2 (frozen) holds the same 21
scenarios plus eleven event-fabric scenarios: four that flood the event intake and
break event contracts (`docs/EVENT_FABRIC_V08.md`), three that slow, crash or stall
an agent, and four with simulated peer devices: skewed clocks, an offline device,
replay and forgery, and sequence gaps (`docs/AGENTS_DEVICES_V08.md`). To run it,
validate it, and check its decisions against its own baseline:

```powershell
.\.venv\Scripts\python -m evaluation validate --corpus scenarios\corpus-sim-0.2
```

```powershell
.\.venv\Scripts\python -m evaluation run --no-suites --corpus scenarios\corpus-sim-0.2
```

```powershell
.\.venv\Scripts\python -m evaluation csvse check <run-id>
```

- The run takes longer than corpus 0.1 (a flood scenario sends a few thousand
  synthetic events).
- The eleven event-fabric scenarios (SIM-F001 to SIM-F011) are excluded from
  detection and benign rates; the report lists them with the reason.
- The report's M015 and M016 lines show whether any critical record was dropped,
  any alert-class event silently discarded, or any event that breaks its contract
  accepted. All three should be 0.
- M017 shows whether any stage other than the decision stage decided, or any agent
  skipped a journal entry, while an agent was faulted. M018 shows whether any forged
  or replayed peer event was accepted, any peer event reached the journal, any
  decision changed because of peer events, or any gap stayed open past its deadline.
  All should be 0. Open this run in the console to see the "Agent faults and peer
  devices" card.
- Peer-device events are recorded only. They are kept as evidence and affect no
  detection or action.
- The capacity, restart, gap and clock values are provisional (owner decisions R17
  and v5) and were chosen for the simulation, not measured on a PC.

## 4. Use the Lab Console

| View | What it shows |
| --- | --- |
| **Overview** | Headline measures, gate drafts, event intake, agent faults and peer devices (read-only), the seven agents with their lag and restarts, the showcase incident and the trust gates, from the run's status snapshot |
| **Scenarios and runs** | The scenario corpus. **Run scenario corpus** starts a new run and shows each step live |
| **Results** | Recall, detection-only rate and benign correctness with 95% intervals, by threat family, plus every scenario. Click a row for its expectations, policy decisions and event ledger |
| **Gates** | Draft decisions for G0–G7 and the CR track, criterion by criterion. Drafts only: a person signs gates |
| **Telemetry and trust** | Event completeness (M002), sentry health under missing telemetry (M012), the evidence-independence negative corpus (M006), latency and observation axes |
| **Lifecycle (CTI)** | Incident timelines and the likely-next-tactic hypothesis (needs `-WithAttack`) |
| **Run history** | Every run, with its evidence digest and a **Verify hashes** button |

The console listens on 127.0.0.1 only, so other computers cannot reach it. It
can start one fixed action (a corpus run) and reads results; it has no connection
to any installed Hannibal service.

## 5. What to expect on Windows

- **The build step** compiles everything, including the ETW collectors, both
  services and the WPF dashboard. On a Windows 11 PC it writes
  `runs\<run-id>\windows_build.json`. That file is the project's **first native
  Windows 11 build evidence** and can satisfy gate criterion G0-C2. (GitHub's
  Windows CI already compiles the solution, but on Windows Server 2025, which
  does not count for G0-C2.)
- **Gates G0 to G2 stay BLOCKED.** No person has signed them yet, and some
  criteria need native test evidence. This is expected and correct.
- **G3 to G7 show "Native evidence needed".** Those gates need tests on
  Windows 11 VMs and real devices (`docs/BETA_TEST_PLAN.md`).
- **"Working tree had uncommitted changes"** appears under G0-C3 if you edited
  any file. Run from a clean checkout for evidence you want to keep.

## 6. Send back the results

From `runs\<run-id>\` (the newest folder), please send:

1. `windows_build.json`: whether the full solution built, with your Windows edition and build
2. `derived\report.md`: the run report
3. `logs\build.log`, if the build failed
4. `status.json` and `orchestrator.log`, if any step failed

Do not send the whole `runs` folder; it is local evidence. Nothing in `runs\`,
`.venv\` or `.cache\` is committed to Git.

## 7. Troubleshooting

| Symptom | Fix |
| --- | --- |
| `.NET 10 SDK not found` | Install the SDK (not just the runtime), then open a new PowerShell window |
| `Python 3.11+ not found`, or Python opens the Microsoft Store | Install Python 3.12 with winget, open a new window. Optionally turn off *App execution aliases* for python.exe in Windows Settings |
| `running scripts is disabled on this system` | Use the full command with `-ExecutionPolicy Bypass` shown above |
| The build fails restoring packages | Check your internet connection or proxy; the first build downloads NuGet packages |
| `Cannot listen on 127.0.0.1:8765` | Add `-Port 8766` |
| Windows Defender or SmartScreen warns about a build output | Nothing here is code-signed yet. No malware sample or test file is involved: the EICAR scenario uses only the test file's published SHA-256 hash. Record the warning and send it back |

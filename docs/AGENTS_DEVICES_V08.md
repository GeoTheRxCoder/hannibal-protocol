# Agents and devices, part B2: agent supervision and peer devices, record only (0.8 design note)

| | |
| --- | --- |
| Status | **Built in simulation (slice B, part B2).** For the owner's review. Engineering simulation evidence only |
| Date | 18 December 2026 |
| Basis | SPEC-001 Method Addenda items 4 (agent queues and supervision) and 8 (multi-device ordering); owner decisions v2 (R10, R12), v4 (peer events recorded only; corpus 0.2) and v5 (`docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v5.md`) |
| Plan | `docs/ADDENDA_INCORPORATION_V08.md` §3, slice B |
| Before this | Part B1: `docs/EVENT_FABRIC_V08.md` (envelope, contracts, priority and overload) |
| Next | Slice C: TECE and TACRE (items 15 and 16), which need these causal fields and devices |

This note describes what part B2 adds to the simulation beta. Nothing in it acts on an
endpoint: the Containment Broker still has no effector, and process termination stays
disabled. No result here is Windows 11 evidence, and no number here is a protection or
detection rate.

## 1. What B2 adds, in one paragraph

Core's agents no longer read the journal in one shared pass. A **supervisor** gives each
agent stage its own place in the journal and its own transaction, so a slow, crashing or
stalled agent holds back only the agents that need its output. A crashed stage restarts
after a backoff and rebuilds its state; one that keeps crashing is quarantined. Only the
decision stage can decide or ask the broker for a (simulated) action, whatever else fails.
Separately, Core can now receive events from **simulated peer devices**. Each one is
authenticated, ordered per device, marked late or gapped when it arrives out of order, and
kept with its clock offset. Peer events are **recorded only**: they never enter the
journal, and no agent reads them, so they change no detection, ladder rung or action until
device trust exists (slice E). Corpus 0.2 gains seven scenarios for this and is now frozen.
Two provisional metrics (M017, M018) report it, and the Lab Console shows it read-only.

## 2. Agent supervision (item 4, R10)

Code: `src/Hannibal.Core/Agents/AgentSupervisor.cs`, driven by `CoreRuntime.Pump` and `Tick`.
The agents' own logic is unchanged; the supervisor decides when each stage runs.

| Stage | Agents | Reads | Waits for |
| --- | --- | --- | --- |
| Reconnaissance | Reconnaissance | The journal | Nothing |
| ThreatDetection | ThreatDetection | The journal | Reconnaissance (it needs the process tree) |
| TacticalML | TacticalML | The journal | Reconnaissance |
| Decision | ThreatAnalysis, then Overwatch (the only decider), then CounterOffensive | A queue of incidents touched by new findings | ThreatDetection |

Sentry is not a stage: it is the trusted ingestor in front of the journal (part B1).

**Offsets.** Each journal stage keeps its own consumer offset (`agent:Reconnaissance`,
`agent:ThreatDetection`, `agent:TacticalML`) and commits it in the same transaction as its
work on each entry. A store made before B2 starts all three from its old `core-pipeline`
offset, so nothing is processed twice or skipped. `core-pipeline` is still written: it is
the offset every journal stage has passed.

**Work order.** Each round visits journal entries in order; a stage takes an entry only
once the stage it waits for has passed it. With no fault, this is exactly the order before
B2: Reconnaissance, ThreatDetection and TacticalML for each entry, then the decision stage.
The corpus-0.1 baseline checks this: no decision changed in its 21 scenarios.

**Bounds.** At most 500 entries per stage per round, as before. The incident queue has a
bound of 1000; past it the decision stage shows as `backlogged`. Nothing is dropped:
incidents are persisted, and the queue keeps every touched incident in order.

**Crashes and restarts.**
- An unexpected exception in a stage crashes **only that stage**. It writes an
  `AGENT_CRASH` audit record and restarts after a backoff on the simulated clock: 1 s,
  2 s, 4 s and so on, capped at 60 s. The restart writes `AGENT_RESTART`.
- On restart, Reconnaissance rebuilds the process tree from the journal up to its offset.
  TacticalML drops any half-filled window and resumes counting at the next minute
  boundary; this removes B1's known limit of counting an event twice after a store failure.
  ThreatDetection and the decision stage keep only caches of persisted rows and the
  incident queue, which survive a restart.
- After 5 crashes within 5 minutes a stage is **quarantined** (`AGENT_QUARANTINED`) until
  Core restarts. Its agent's health shows Degraded with the reason, and the stages that
  need it wait.
- A store failure is not a crash. It takes B1's degraded-security path instead.
- The backoff, quarantine and queue values are **provisional** (decision v5-2), like the
  R17 admission values.

**Authority.** Only the decision stage calls Overwatch and the broker client
(`RequireDecisionStage`). A stalled or crashed decision stage means no decision and no
simulated action until it resumes; no other stage takes over. The harness checks this in
every scenario (§4).

**Health.** Each agent's heartbeat now carries its stage's state (`healthy`, `slow`,
`stalled`, `crashed`, `quarantined` or `backlogged`), its lag (journal entries behind, or
incidents waiting for the decision stage) and its restart count. An agent whose stage is not
healthy shows as Degraded, with the reason as its detail. The status snapshot shows these,
and so does the console's Agents card.

**Fault injection is simulation only.** `AgentFaultPlan` (slow: at most N entries per
round; crash: throw on the next K attempts; stall: do nothing until a time) can be given
only to the `CoreRuntime` constructor, and Core refuses any mode but simulation. No
configuration file, IPC message or console route can create one.
`tests/python/test_agent_faults.py` checks that only Core, the simulator and the tests name
the type, and that the installed host builds Core without one.

## 3. Peer devices, record only (item 8, R12)

Code: `src/Hannibal.Core/Ingest/PeerIntake.cs`, kept apart from the local
`TrustedIngestor`. Tables: `peer_devices`, `peer_events` and `peer_gaps` in
`db/005_agents_peers.sql`. A local collector that claims another device's ID is still
refused with `FOREIGN_DEVICE`, as before.

**Registration.** `RegisterPeer` takes a device ID and a simulation key of at least
256 bits. The key stays in memory; the table records only `key_label = 'simulation'`.
The local device cannot register itself as a peer.

**What a peer sends.** A B1 event envelope in canonical CBOR, plus an HMAC-SHA256 over
those exact bytes. Checks run in this order; the first that fails refuses the event:

| # | Check | Refusal code |
| --- | --- | --- |
| 1 | The claimed device is registered | `PEER_UNKNOWN_DEVICE` |
| 2 | The input is not too large | `PEER_MALFORMED` (`INPUT_TOO_LARGE`) |
| 3 | The MAC matches, compared in constant time | `PEER_BAD_MAC` |
| 4 | Strict CBOR decoding, and the bytes re-encode identically | B1's decoder codes, or `PEER_MALFORMED` (`NON_CANONICAL`) |
| 5 | The envelope's device is the claimed device | `PEER_DEVICE_MISMATCH` |
| 6 | The payload meets its registered contract | `CONTRACT_VIOLATION` or `UNKNOWN_CRITICAL_FIELD` |
| 7 | The priority class is the one the policy gives that event type | `CONTRACT_VIOLATION` |
| 8 | Not seen before, by device sequence or idempotency key (this is what refuses a replay) | `PEER_DUPLICATE` |

Every refusal is a P0 trust-boundary record (producer `peer:<device>`, channel `peer`),
written on the same path as B1's refusals.

**Where accepted events go.** To `peer_events` only. They never enter the journal
(`security_events`), and no agent stage reads the peer tables.
`tests/python/test_peer_record_only.py` checks this from the source: only the store, the
intake, the status snapshot and the harness export may name the peer tables; no agent
file uses the peer intake; the intake never writes to the journal.

**Ordering, per device.** History is never rewritten.

| Case | What is recorded |
| --- | --- |
| A sequence number below the highest seen, not seen before | Accepted and marked late, reason `out_of_sequence` |
| An event that arrives more than 60 s after the device's clock says it happened, after the clock offset is allowed for | Accepted and marked late, reason `delayed` |
| A sequence number that jumps ahead | Accepted; the missing range becomes a `peer_gaps` row with a deadline 5 minutes ahead on the simulated clock. The first event from a device, if above 1, opens a gap from 1 |
| The missing events arrive before the deadline | The gap becomes `reconciled` |
| The deadline passes first | The gap becomes `unreconciled`. A missing event that arrives later is still kept, marked late, and counted as a late fill |

**Clock offset.** For each device, the offset is the smallest (collection time minus event
time) over its last 32 events that were not late; the uncertainty is the spread of that
window, at least 1 s. Each peer event stores both. An event whose cause is on another
device (another peer, or the local journal) is marked `order_uncertain` when, after the
offset is applied, it is no further from its cause than the two clocks' combined
uncertainty. A cause on the same device is ordered by sequence and is never uncertain.
Order that contradicts the causal chain outright is left to TECE (slice C).

**Store failures.** If writing a peer event fails, the event goes to B1's critical spool
and Core shows the degraded state, as for a local critical record.

The gap deadline, the late threshold, the clock window and the minimum uncertainty are
provisional (decision v5-2).

## 4. Scenario harness and corpus 0.2 (final)

**New steps** (`src/Hannibal.Simulator/Scenarios.cs`; schema
`evaluation/schemas/scenario_definition.schema.json`):

| Step | What it does |
| --- | --- |
| `agent_fault` | Makes one stage slow (`per_round`), crash (`count` times) or stall (`for_ms`) |
| `peers` | Registers the peer devices, each with a clock skew |
| `peer_emit` | Sends a signed peer event, with optional sequence number, time offset, label and cause (a labelled peer event, or `$journal_last` for the latest local journal entry) |
| `peer_offline`, `peer_online` | Holds a device's events, then delivers them, optionally in reverse order |
| `peer_replay` | Sends a device's last event again |
| `peer_forge` | Sends a bad MAC, an unknown device, or a device mismatch |

Any step can take a `checkpoint`, which records decisions, incidents, actions, journal
entries and peer events at that point. New expectations: `agents` (state and bounds per
stage), `checkpoints`, `peers`, `peer_clock_offsets` and `audit_records`. Each scenario's
sealed evidence now includes `peer_events.json` when it has peers.

**New invariants, checked in every scenario:**
- `invariant.only_decision_stage_decides`: no policy decision or broker request from any
  other stage.
- `invariant.no_entry_skipped`: after the last pump, every journal stage is at the journal
  head and has processed every entry.
- `invariant.peer_events_record_only`: the scenario is run a second time with its peer
  steps removed, and its outcome, detections, approvals, decisions, actions, incidents and
  local ingest must be identical. To check that this invariant can fail, a peer event was
  made to leak into the journal during development: the invariant reported the difference
  and failed. The leak was then removed.

**Corpus 0.2 adds seven scenarios** (category `event_fabric`, so they stay out of the
detection and benign rates):

| Scenario | What it checks |
| --- | --- |
| SIM-F005 | TacticalML is slow during a decoy-touch chain. The detection and the decision are as before; ML lags, then catches up |
| SIM-F006 | ThreatDetection crashes twice and restarts with backoff. The detection lands after the restart, no entry is skipped, and the audit chain has two crash and two restart records |
| SIM-F007 | The decision stage is stalled for a minute. Findings and incidents are recorded; there is no decision until it resumes, then exactly one |
| SIM-F008 | Three peers, with clock skews of 0, +90 s and −45 s. Each offset is estimated, and two cross-device events are marked order-uncertain |
| SIM-F009 | A peer is offline for ten minutes. Its buffered events arrive late, are kept and marked `delayed` |
| SIM-F010 | Peer replay and three forgeries during a local decoy-touch chain. All four are refused as P0 records; the local decisions are unchanged |
| SIM-F011 | One sequence gap is filled in time (reconciled), one is not (unreconciled); the late fill is kept |

**Corpus 0.2 is frozen** (decision v4-3). Any change now needs a new corpus ID. Its CSVSE
baseline (`evaluation/registry/baselines/corpus-sim-0.2.json`) was re-recorded from a clean
commit; the only differences are the seven new scenarios. Its 21 scenarios shared with
corpus 0.1 still match the corpus-0.1 baseline exactly (a test checks this). Default runs
and the console still use corpus 0.1.

## 5. Metrics M017 and M018 (provisional, gate "Report")

Both are in `evaluation/registry/metrics.json` and computed in `evaluation/metrics.py` from
the harness evidence. They report; they gate nothing (decision v5-3).

| Metric | Must be 0 | Also reported |
| --- | --- | --- |
| M017 Agent fault isolation | Decisions and broker requests outside the decision stage, plus journal entries an agent stage skipped | Restarts, crashes, quarantines, the fault scenarios, and the peak lag of the stages that were not faulted |
| M018 Peer-event ordering integrity | Forged or duplicate peer events accepted, plus peer events in the journal, plus scenarios whose decisions change without their peer steps, plus gaps still open past their deadline | Sent, accepted, late (by reason), order-uncertain, refused, and gaps reconciled and unreconciled |

M018 is `NOT_MEASURED` in a run with no peer scenario, such as a corpus-0.1 run.

## 6. Status snapshot and Lab Console (read-only)

- `StatusSnapshot`: each agent view gains its stage, state, lag and restarts (Sentry has
  none). A new peers view, present only when peers exist, gives per device: accepted, late,
  order-uncertain, highest sequence, clock offset and uncertainty, duplicates refused,
  refusals, and gaps open, reconciled and unreconciled. It is marked record only and
  provisional.
- Lab Console overview (`console/web/app.js`): the Agents card gains Lag and Restarts
  columns. A new card, "Agent faults and peer devices", shows M017 and M018 for the run
  and, for each peer scenario, a per-device table read from that scenario's sealed
  evidence. It is display only. No action was added, and `console/server.py` (protected)
  was not changed.

## 7. Verification (Linux, engineering simulation)

| Check | Result |
| --- | --- |
| Core tests | 219 passed, 0 failed. New sections: "Agent supervisor" (the unchanged work order, a slow, crashed and stalled stage, backoff doubling, quarantine, the process-tree rebuild, decision-stage authority, the offset carry-over from a pre-B2 store, the snapshot's agent view) and "Peer devices, record only" (authentication, each refusal code, duplicates, late reasons, gaps reconciled and unreconciled, clock offset, order uncertainty, record only, the snapshot's peers view) |
| Smoke tests and drill | Pass |
| Windows layer | Builds on Linux (type check only; not run on Windows) |
| Python tests | 249 passed |
| `registry-doc --check` | Matches |
| Corpus 0.1 | Two runs after all B2 changes; each `csvse check` against the committed baseline reports no changed decision in 21 scenarios. Every new invariant holds in all 21. Channel ablation and the rollback drill (10 of 10) give the same results as slice A |
| Corpus 0.2 | 32 scenarios, all expectations met, verify OK. Recall 3 of 4 and benign 4 of 5 on the shared scenarios, the same as corpus 0.1. `csvse check` against the re-recorded baseline: no changed decision in 32 scenarios |
| M017 on corpus 0.2 | 0. Fault scenarios SIM-F005, F006, F007: 2 crashes, 2 restarts, 0 quarantines; peak lag of the stages not faulted 0 |
| M018 on corpus 0.2 | 0. 26 peer events sent, 22 accepted, 4 refused (1 replay, 3 forgeries; 0 adversarial accepted); 4 late (2 out of sequence, 2 delayed); 2 order-uncertain; gaps 1 reconciled, 1 unreconciled, 0 overdue; 0 in the journal; 0 scenarios changed by their peer steps |
| Console | Both cards checked in a browser screenshot on a corpus-0.2 run, with no page errors |

These counts come from a synthetic corpus of 32 scenarios. They show that the mechanisms
behave as designed on this corpus. They are not detection or protection rates.

## 8. Known limits and what is not built

- **All B2 values are provisional:** backoff, quarantine threshold and window, queue bound,
  gap deadline, late threshold, clock window and minimum uncertainty.
- **Stages are isolated within one process.** Process-level isolation, service accounts and
  per-agent resource limits need the Windows service layer and native evidence.
- **ThreatDetection and decision caches are kept across a restart.** They hold only copies
  of persisted rows, so this is safe here, but a native build should rebuild them.
- **After a TacticalML restart, counting resumes at the next minute boundary,** so the
  window that was open at the crash is not scored.
- **A slow TacticalML defers closing its windows only while the fault is active.**
- **Peers are a fixed simulated set with simulation keys held in memory.** There is no peer
  admission control, no key rotation and no device trust; those wait for slice E.
- **The first event from a peer, if above sequence 1, opens a gap from 1.**
- **If a peer's first event is delayed, the delay is absorbed into its offset estimate**
  until enough on-time events arrive to correct it.
- **`order_uncertain` covers overlap only.** An order that contradicts the causal chain is
  for TECE (slice C).
- **A spooled peer event is replayed only into the audit chain** (as
  `CORE_PERSISTENCE_FAILURE`), not into `peer_events`.
- **Peer events affect nothing** until slice E (decision v4-2). That is the design, not a gap.

## 9. Owed by the owner

- **R17:** the B1 admission values, and on the same terms the B2 values above.
- **R7:** C0–C4 and T0–T3 definitions. `data_classification` stays `null`.
- **R13:** root-key holders (slice E), which peer-device trust also needs.

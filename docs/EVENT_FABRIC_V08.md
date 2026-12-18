# Event fabric, part B1: envelope, contracts, priority and overload (0.8 design note)

| | |
| --- | --- |
| Status | **Built in simulation (slice B, part B1).** For the owner's review. Engineering simulation evidence only |
| Date | 17 December 2026 |
| Basis | SPEC-001 Method Addenda items 3 (Event Priority and Overload Policy v1.1) and 7 (Event Serialization and Contract Validation); owner decisions v2 (R9, R17) and v4 (`docs/spec/source/SPEC-001_METHOD_ADDENDA_DECISIONS_v4.md`) |
| Plan | `docs/ADDENDA_INCORPORATION_V08.md` §3, slice B |
| Next | Part B2: agent queues and supervision (item 4), multi-device ordering (item 8), the remaining corpus-0.2 scenarios. It starts after the owner's check-in |

This note describes what part B1 adds to the simulation beta. Nothing in it acts on an
endpoint: the Containment Broker still has no effector, and process termination stays
disabled. No result here is Windows 11 evidence, and no number here is a protection or
detection rate.

## 1. What B1 adds, in one paragraph

Every event that enters the journal now carries an **event envelope**: who produced it,
its place in the device's sequence, what caused it, which trace it belongs to, its
priority class and the SHA-256 of its canonical CBOR encoding. Before an event reaches
any agent, its payload is checked against a **registered contract** for its event type.
An event that breaks its contract is refused and recorded. In front of the journal,
**admission control** applies the priority policy: under overload, routine telemetry
(P3) may be merged or sampled with counts kept; alert-class events (P1, P2) are never
merged or sampled and are refused only explicitly and counted; critical records (P0) are
never dropped. If a critical write fails, Core enters a visible **degraded state** and
keeps the record in a hash-chained spool until it can be replayed. Corpus 0.2 adds four
scenarios that exercise all of this, and two provisional metrics (M015, M016) report it.

## 2. The event envelope (item 7)

Schema: `contracts/events/envelope.v1.schema.json`. Library type:
`src/Hannibal.Contracts/Events/EventEnvelope.cs`. Table: `event_envelopes` in
`db/004_event_fabric.sql`, one row per journal entry.

| Envelope field | Filled from (in `src/Hannibal.Core/Ingest/TrustedIngestor.cs`) |
| --- | --- |
| `event_id` | The existing event ID. Not changed to UUIDv7 (R9) |
| `event_type` | The observation kind, for example `process.start` |
| `schema_version` | The registered contract version for that type (1 for every type today) |
| `device_id` | The device the store belongs to |
| `producer_id` | The collector ID |
| `device_sequence` | A device-wide counter in `device_sequences`. One device's store has a single writer, so it rises without gaps for accepted events |
| `causation_id` | For `process.start`: the parent's start event. For other events: the start event of the acting process (`process_key`), when it is known |
| `trace_id` | Inherited from the causation event's envelope, so a whole process tree shares one trace. Otherwise `trace-<event_id>` |
| `correlation_id` | The existing root event ID, which groups one OS event seen on several channels |
| `idempotency_key` | The event ID. Appending to the journal was already idempotent on it |
| `event_time_ms` | The claimed observation time |
| `collection_time_ms` | The time of ingest |
| `priority_class` | P0–P3 from the priority policy (§4). Never from the producer |
| `data_classification` | Always `null`. The schema allows only `null` until the owner defines C0–C4 (R7) |
| `payload` | The observation's fields |

**Canonical CBOR is used for hashing and test vectors only** (R9). The journal and IPC stay
JSON. `src/Hannibal.Contracts/Events/CanonicalCbor.cs` encodes with Microsoft's
`System.Formats.Cbor` (MIT, pinned to 10.0.16) in canonical mode: RFC 8949 §4.2.3
length-first map-key order, the same order as `cbor2` with `canonical=True`.
`EnvelopeHash` is the SHA-256 of those bytes and is stored as `envelope_sha256`.

The strict decoder refuses, each with its own code: duplicate keys (`DUPLICATE_KEY`),
non-canonical or indefinite-length encodings (`NON_CANONICAL`, `INDEFINITE_LENGTH`), tags
(`TAG_NOT_ALLOWED`), nesting deeper than 8 (`NESTING_TOO_DEEP`), text over 4096 bytes,
maps over 64 entries and input over 64 KiB (`TEXT_TOO_LONG`, `MAP_TOO_LARGE`,
`TOO_LARGE`), integers outside int64 (`INTEGER_OUT_OF_RANGE`), non-text keys, trailing
bytes, invalid UTF-8, and unknown, missing or ill-typed envelope fields. A
`data_classification` other than `null` is refused with `DATA_CLASSIFICATION_UNDEFINED`.

**Test vectors** (`contracts/test-vectors/events.json`): 4 valid envelopes with their
expected CBOR hex and SHA-256, 17 invalid encodings with their expected error codes and 17
contract cases. The .NET Core tests check them on Linux and on Windows in CI;
`tests/python/test_event_contracts.py` checks the same vectors with `cbor2`, a test-only
dependency.

## 3. Event contracts (item 7)

Folder: `contracts/events/` (embedded in `Hannibal.Contracts`). One JSON Schema per event
type, `<type>.v1.schema.json`, for the 11 observation kinds and `trust.boundary_violation`.

- **Registry.** `contracts/events/registry.json` lists each `(event_type, schema_version)`
  with the SHA-256 of its schema file. A registered version is immutable: a change is a new
  version with its own file and entry, and retired versions stay listed. The Python tests
  check every pin.
- **Schema subset.** The validator (`ContractSchema.cs`) supports `type`, `required`,
  `properties`, `maxLength`, `enum`, `pattern` and `additionalProperties`. The Python
  tests check that every schema is valid JSON Schema (draft 2020-12), uses only that
  subset, and gives the same verdict as the .NET validator on the contract vectors.
- **Required fields.** A field is required only if every producer always sets it: the ETW
  collectors (`src/Hannibal.Windows.Etw/EtwCollectors.cs`), the test fixtures and the
  corpus.
- **Unknown fields.** A payload field must be declared or be named `x-…` (an optional
  extension that consumers may ignore). Any other field is an unknown critical field, and
  the event is refused with `UNKNOWN_CRITICAL_FIELD`. A producer that sends its own
  `priority` is refused the same way.
- **Compatibility.** Adding an optional field is compatible. Adding a required field, or
  removing, narrowing or retyping one, needs a new version (`ContractRegistry.cs`).
- **Where the check runs.** After the MAC, device, channel and sequence checks, and before
  the event is appended to the journal, so before any agent sees it. A failure is refused
  with `CONTRACT_VIOLATION` or `UNKNOWN_CRITICAL_FIELD` and becomes a P0 trust-boundary
  record.

## 4. Priority classes (item 3)

Policy file: `contracts/events/priority_policy.json`. Priority is assigned by event type,
never by the producer or an agent, and it does not establish trust.

| Class | Meaning (addendum) | Event types |
| --- | --- | --- |
| P0 Critical | Persist immediately; never silently drop; reserved capacity | `trust.boundary_violation`, `incident.opened`, `policy.decision`, `containment.request`, `audit.record` |
| P1 High | Prompt processing; bounded retries | `decoy.touch`, `file.read`, `file.write`, `file.rename`, `file.delete`, `agent.finding` |
| P2 Alert | Never silently discarded; distinguishable from Routine | `persist.change`, `net.denied` |
| P3 Routine | Coalescing or sampling permitted under documented rules | `process.start`, `process.stop`, `net.connect`, `file.hash`, `agent.heartbeat` |

An event type missing from the policy is treated as P2, so it is never merged or sampled.
The file collector forwards only decoy paths, so every file event it reports is a decoy
touch (P1).

**Trust-boundary records.** These ingest refusals each become a P0
`trust.boundary_violation` record (table `trust_boundary_events`): `UNKNOWN_COLLECTOR`,
`CHANNEL_MISMATCH`, `UNKNOWN_KIND`, `INVALID_SUBJECT`, `INVALID_FIELDS`, `BAD_MAC`,
`FOREIGN_DEVICE`, `OBSERVED_IN_FUTURE`, `STALE_OBSERVATION`, `DUPLICATE_OR_REORDERED`,
`CONTRACT_VIOLATION` and `UNKNOWN_CRITICAL_FIELD`.

## 5. Admission control (item 3)

Code: `src/Hannibal.Core/Ingest/AdmissionControl.cs`. It sits in front of the journal
append, works in fixed windows on the simulated clock, and persists its counts per window
and class in `intake_counters`.

**Provisional values** (R17 is owed; marked `provisional: true` in the policy file, chosen
for the simulation only and not measured on any device):

| Value | Setting |
| --- | --- |
| Window | 1000 ms |
| Shared capacity per window | 2000 events |
| P0 reserve | 200 events (P3 may not use the last 200) |
| P3 coalescing starts at | 1000 events used in the window |
| P1/P2 overflow allowance | 2000 events per window |
| Retries on a busy store (P0, P1) | 3 |

**Rules, by class:**

| Class | Below the threshold | Under load |
| --- | --- | --- |
| P0 | Admitted | May use the whole capacity, including the reserve. Past it, further records are merged into one counted record (`p0_merged_records`). None is dropped |
| P1, P2 | Admitted | Past the shared capacity: admitted over budget from the overflow allowance (`over_budget`). Past that: refused explicitly with `OVERLOAD_REJECTED` and counted (`rejected_overload`). Never merged or sampled |
| P3 | Admitted | Once 1000 events are used, a repeat of an event already seen this window is merged into it, with the merged count stored (`COALESCED`, `coalesced`). The key is collector, type, subject, `process_key` and `path`. Past capacity minus the P0 reserve, new P3 events are sampled out and counted (`SAMPLED_OUT`, `sampled_out`) |

**Below the threshold everything is admitted in arrival order, exactly as before.** This is
why corpus 0.1 makes the same decisions as before B1 (§9).

## 6. Degraded-security state

Code: `src/Hannibal.Core/Storage/CriticalPersistence.cs`.

- **Entering it.** If a critical write fails with an `SqliteException` (a trust-boundary
  record, or the incident, decision, audit or finding writes of the agent pump), Core enters
  a visible `degraded` state. Busy or locked store errors on P0 and P1 writes are first
  retried up to 3 times.
- **The spool.** While degraded, P0–P2 events and the failed records go to a hash-chained
  spool beside the database, `<db>.p0-spool.jsonl` (ingest result `SPOOLED`). P3 events
  are not spooled: they are counted as lost to the store failure (`STORE_UNAVAILABLE`).
  Agent pumping and the timer tick do nothing while degraded.
- **Recovery.** `TryRecover` runs at the start of the next ingest, pump or tick. It checks
  the spool's hash chain, replays every record in one transaction (a core failure is
  replayed as the audit record `CORE_PERSISTENCE_FAILURE`), writes `P0_SPOOL_RECOVERED`
  to the audit chain and archives the spool as `.recovered-<ms>`.
- **A spool that does not verify** is not replayed. Core writes `P0_SPOOL_UNVERIFIED` to
  the audit chain, sets the file aside as `.unverified-<ms>` for review and carries on.
- **Where it shows.** The status snapshot has an `intake` section (state, reason, spooled
  records, counts by class, P0 reserve used) and a trust gate, "Critical-event
  persistence": Healthy; High while degraded; Review while an unverified spool waits. The
  Lab Console shows the same in a read-only "Event intake" card on the overview. No console
  action was added, and `console/server.py` was not changed.
- **How it is tested.** The Core tests make the store refuse writes with
  `PRAGMA query_only=ON`. There is no fault-injection hook in the product.

## 7. Scenario harness and corpus 0.2

**Harness** (`src/Hannibal.Simulator/Scenarios.cs`):

- **`flood` step:** a count, a channel and kind, a subject and fields with `{i}`
  templates, a number of distinct values, and optional forgery (`bad_mac`,
  `unknown_collector`, signed with a separate key). Its ledger entry carries a `count`.
- **`contract_probe` steps:** authenticated events that break their contract.
- **`pump` with `until_idle`:** pumps until the journal is drained.
- **`intake` expectation:** exact values, or a lower bound with a `min_` prefix.
- **Three invariants in every scenario:**
  - `invariant.p0_never_dropped`: every refusal that should be a trust-boundary record is one;
  - `invariant.no_silent_alert_discard`: no P1 or P2 event is merged, sampled or lost, and every `OVERLOAD_REJECTED` is counted;
  - `invariant.journal_meets_contracts`: every journaled envelope still meets its contract, and no contract probe was accepted.
- **Completeness ledger:** `coalesced`, `sampled_out` and `rejected_overload` are counted
  as explained, so `unexplained_gaps` stays 0.
- **Evidence:** each scenario writes `events.json`, its envelopes with their hashes, into
  its sealed evidence. `evidence.event_envelopes` names the file, its SHA-256 and its
  counts.

**Corpus `scenarios/corpus-sim-0.2/`** (draft; it grows in B2 and is frozen when slice B
ends):

- The 21 corpus-0.1 files copied byte for byte. Corpus 0.1 itself is unchanged and frozen.
- Four event-fabric scenarios (category `event_fabric`). They are excluded from detection
  and benign rates and listed as exclusions with their reason
  (`EVENT_FABRIC_EXCLUSION` in `evaluation/metrics.py`).

| Scenario | What it checks |
| --- | --- |
| SIM-F001 | A trusted sync client floods 3500 routine connections in one window. P3 is merged and sampled, with counts. The decoy rename (P1) and the Run-key change (P2) still arrive, from the overflow allowance, and are detected |
| SIM-F002 | A forger without the session key sends 2500 observations in one window. All are refused (`BAD_MAC`) and become P0 records; past the capacity they are merged into a counted record. None is lost. The decoy rename (P1) is kept and detected |
| SIM-F003 | A backup agent retries a firewall-blocked connection 4000 times (P2). Past the capacity they use the overflow allowance, then are refused explicitly with `OVERLOAD_REJECTED` and counted. Nothing is merged or sampled; no detection is expected |
| SIM-F004 | Four authenticated probes break their contract (a producer-set priority, an undeclared field, a missing required field, a value that fails its pattern). Each is refused and recorded as P0. An event with an `x-` extension field is accepted |

**Defaults.** Default runs and the Lab Console stay on corpus 0.1 (decision v4-3). CI also
validates and runs corpus 0.2, verifies the run and checks it with `csvse check` against
its own baseline, `evaluation/registry/baselines/corpus-sim-0.2.json`.

## 8. Metrics M015 and M016 (provisional, gate "Report")

Both are in `evaluation/registry/metrics.json`, marked `provisional: true`. They report; they
gate nothing.

| ID | Name | Rule | Value reported |
| --- | --- | --- | --- |
| M015 | Event priority integrity under overload | 0 P0 records dropped and 0 alert-class events silently discarded under overload; P3 merging and sampling reported with counts | P0 dropped plus alert-class events silently discarded, over the scenarios run, with the P0, over-budget, refused, merged and sampled counts beside it. Engineering only |
| M016 | Event contract conformance | 0 events that break their registered contract are accepted into the journal | Contract probes accepted plus journaled envelopes that fail their contract |

## 9. Verification (Linux, engineering simulation)

| Check | Result |
| --- | --- |
| Core tests | 187 passed, 0 failed. 30 new checks in "Event envelope, priority and overload" |
| Smoke tests and drill | Pass. The drill's snapshot shows the intake section and a Healthy persistence gate |
| Windows layer | Builds on Linux (type check only; not run on Windows) |
| Python tests | Pass (see the PR for the count at the commit) |
| `registry-doc --check` | Matches |
| Corpus 0.1 | Three runs; each `csvse check` against the committed baseline reports no changed decision in 21 scenarios |
| Corpus 0.2 | 25 scenarios, all expectations met, replays consistent, verify OK. Recall 3 of 4 and benign 4 of 5 on the shared scenarios, the same as corpus 0.1. `csvse check` against its baseline: no changed decision in 25 scenarios. The 21 shared scenarios match the corpus-0.1 baseline exactly |
| M015, M016 on corpus 0.2 | Both 0. P0: 2509 sent, 2509 recorded, 503 merged. Alert-class: 2003 over budget, 202 refused and counted. P3: 1504 merged, 201 sampled out. Contracts: 0 of 4 probes accepted; 0 of 5719 journaled envelopes failing |
| CBOR cross-check | 7726 envelope hashes from a corpus-0.2 run recomputed with `cbor2`: 0 mismatches |

These counts come from a synthetic corpus of 25 scenarios. They show that the mechanisms
behave as designed on this corpus. They are not detection or protection rates.

## 10. Known limits and what is not built

- **Admission state is in memory.** The counts are persisted, but a restart in the middle of
  a window starts that window's budget again.
- **Only observations and trust-boundary records pass through admission.** Incidents,
  decisions, audit records and findings are written directly; their failures are what enter
  the degraded state.
- **P3 "admitted" can include events later lost to a store failure.** Those are counted
  separately as `STORE_UNAVAILABLE`.
- **After a store failure, the in-memory ML window can count an event twice** when the
  pump reads it again. No corpus scenario makes the store fail; the Core tests do. It is
  noted for B2's agent supervisor, which gives each agent its own offset and transaction.
- **While degraded, recovery is attempted on every ingest.** This is cheap in the
  simulation; a native build would want a backoff.
- **The contract registry is not signed.** Signed registry releases through the governed
  update pipeline wait for the trust work in slice E.
- **Event IDs are not UUIDv7**, and the journal and IPC stay JSON (R9).
- **Data classes C0–C4 are not used** until the owner defines them (R7).
- **No peer devices yet.** `device_sequence` is per local device; multi-device ordering is B2.
- **No agent queues yet.** Agents still read the journal in one pump; per-agent offsets,
  restart and backoff are B2.

## 11. Owed by the owner

- **R17:** the admission values in §5. They stay provisional until set.
- **R7:** C0–C4 and T0–T3 definitions. `data_classification` stays `null` until then.
- **R13:** root-key holders (slice E).

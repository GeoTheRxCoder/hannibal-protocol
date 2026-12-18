# SPEC-001 Method Addenda: owner decisions, version 4

| | |
| --- | --- |
| Date | 17 December 2026 |
| Decided by | The product owner, stated in a Claude Code session when starting slice B |
| Applies to | Slice B of the incorporation plan (`docs/ADDENDA_INCORPORATION_V08.md` §3): Method Addenda items 3 (event priority and overload), 4 (agent execution model), 7 (event serialization and contract validation) and 8 (multi-device ordering), and the corpus-0.2 scenarios |
| Supersedes | Nothing. Versions 1, 2 and 3 stay in force; this file adds to them |
| Signature | Not signed. This file records what the owner stated. It is not a signed gate decision |
| Status | Approved. Part B1 built (see `docs/EVENT_FABRIC_V08.md`); part B2 waits for the owner's check-in |

## The owner's words

> Start Slice B

Four questions followed. Each answer below is the option the owner chose, quoted with the
question as it was asked.

| # | Question | Answer chosen | What the option said |
| --- | --- | --- | --- |
| B-1 | Slice B covers four addenda items (event envelope, priority and overload, agent queues, multi-device ordering) plus new corpus-0.2 scenarios. How should I deliver it? | "Two parts, check in (Recommended)" | B1: event envelope, contracts, CBOR, priority and overload. B2: agent queues, multi-device ordering, corpus-0.2 scenarios. Each part is tested, pushed to PR #1 with green CI, and reported to the owner before the next starts |
| B-2 | Slice B simulates 3–5 peer devices sending events to this device. Should those peer events affect this device's detections yet? | "Record only (Recommended)" | Peer events are authenticated with simulation keys, ordered per device, marked late or gapped, and kept in sealed evidence for TECE (slice C). They feed no detection, ladder rung or action until device trust exists (slice E) |
| B-3 | Corpus 0.1 stays frozen, so new scenarios go into corpus 0.2. What should 0.2 contain, and which corpus should default runs use? | "0.1 plus new; default 0.1 (Recommended)" | 0.2 = the 21 frozen 0.1 scenarios unchanged plus the new event-fabric scenarios, which are excluded from detection rates and listed. Default runs and the Lab Console keep 0.1. CI also runs 0.2 and checks it against its own baseline |
| B-4 | Canonical CBOR (deterministic bytes for hashing and test vectors) needs an encoder in the .NET contracts library. Which? | "Microsoft package (Recommended)" | `System.Formats.Cbor`: Microsoft's official .NET package, MIT licence, one new dependency. Test vectors are cross-checked in the Python tests with `cbor2` (MIT), a test-only dependency |

The owner then approved the plan for part B1.

## Decision

1. **Slice B is built in two parts with a check-in between them.** Part B1 is the event
   envelope, event contracts, canonical CBOR, and priority and overload. Part B2 is agent
   queues and supervision, multi-device ordering, and the remaining corpus-0.2 scenarios.
   B2 starts only after the owner has seen B1.
2. **Peer-device events are recorded only** (applies in B2). They are authenticated,
   ordered per device and kept as evidence. They feed no detection, ladder rung or action
   until device trust exists (slice E).
3. **Corpus 0.2 is corpus 0.1 unchanged plus event-fabric scenarios.** The 21 corpus-0.1
   files are copied byte for byte. Event-fabric scenarios (category `event_fabric`) are
   excluded from detection and benign rates and listed as exclusions with their reason.
   Default runs and the Lab Console stay on corpus 0.1. CI also runs corpus 0.2 and checks
   it against its own CSVSE baseline. Corpus 0.2 is a draft until slice B ends; then it is
   frozen and its baseline re-recorded, with the reason stated.
4. **Canonical CBOR uses `System.Formats.Cbor`** (MIT), pinned in
   `src/Hannibal.Contracts/Hannibal.Contracts.csproj`. `cbor2` (MIT) is a test-only
   dependency that cross-checks the vectors. As decided in R9 (version 2), CBOR is used for
   envelope hashing and test vectors; the journal and IPC stay JSON, and event IDs are not
   changed.

## What this decision does and does not change

- **It changes no gate or threshold** and authorises no effector. The broker still only
  simulates; process termination stays disabled.
- **Two metrics are added with provisional IDs, gate "Report":** M015 (event priority
  integrity under overload) and M016 (event contract conformance). They report; they gate
  nothing.
- **It sets no owed value.** The admission values (window, capacity, Critical reserve,
  overflow, retries) are provisional and labelled so until the owner sets them (R17). No
  code uses data classes C0–C4 until the owner defines them (R7); the envelope's
  `DataClassification` stays empty.
- **Corpus 0.1 and its baseline are unchanged.** A `csvse check` of a corpus-0.1 run against
  the committed baseline reports no changed decision.

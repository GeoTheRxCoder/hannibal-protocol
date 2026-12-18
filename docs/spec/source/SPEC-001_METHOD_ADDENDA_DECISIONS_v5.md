# SPEC-001 Method Addenda: owner decisions, version 5

| | |
| --- | --- |
| Date | 18 December 2026 |
| Decided by | The product owner, stated in a Claude Code session at the check-in after slice B part B1 |
| Applies to | Slice B part B2 of the incorporation plan (`docs/ADDENDA_INCORPORATION_V08.md` §3), and the protected scope (Method Addenda item 2) |
| Supersedes | Nothing. Versions 1–4 stay in force; this file adds to them |
| Signature | Not signed. This file records what the owner stated. It is not a signed gate decision |
| Status | Approved |

## Context

Part B1 (event envelope, event contracts, canonical CBOR, priority and overload) was built,
pushed to PR #1 and reported to the owner, as decision v4-1 requires. At that check-in four
questions were asked. Each answer below is the option the owner chose, quoted with the
question as it was asked. The owner then approved the plan for part B2.

| # | Question | Answer chosen | What the option said |
| --- | --- | --- | --- |
| B-5 | The event contracts and the priority policy (contracts/events/) decide which events may be merged, sampled or refused under overload. They are not in the protected scope today, so a future learning candidate could propose changing them. Should B2 add them to the protected scope (recorded as owner decisions v5)? | "Add to scope (Recommended)" | Widens the protected scope to `contracts/`. CODEOWNERS names the owner as reviewer, and the shadow-promotion gate refuses any candidate that touches them (`PROTECTED_INVARIANT`). Nothing is narrowed |
| B-6 | The B1 overload values (window 1000 ms, capacity 2000 events, critical reserve 200, merging from 1000, alert overflow 2000, 3 retries) are placeholders chosen for the simulation, not measured on any PC. This is owed item R17. How should B2 treat them? | "Keep provisional (Recommended)" | They stay labelled provisional until they are measured on a Windows 11 PC. R17 stays open |
| B-7 | B2 adds agent-fault scenarios (a slow, crashing or stalled agent) and peer-device scenarios (clock skew, an offline device, late arrival, replay, a sequence gap). Should these get their own provisional metric IDs, like M015 and M016 in B1? | "Add M017 and M018 (Recommended)" | M017: agent fault isolation. M018: peer-event ordering integrity. Both provisional with gate "Report", so they report and gate nothing |
| B-8 | Should the Lab Console show the new B2 state, meaning each agent's backlog, restarts and health, and each peer device's late events and open gaps? | "Read-only cards (Recommended)" | Display-only cards on the overview, built the same way as B1's Event intake card. No new action. `console/server.py` is not changed |

## Decision

1. **The protected scope widens to `contracts/`** (protected scope version 3). A new scope,
   `event_fabric_policy`, covers the event contracts, their registry, the event priority and
   overload policy, and the canonical CBOR test vectors, with the protected change kinds
   `event_contract`, `priority_policy` and `admission_value`. The learning system may not
   change them; a change is made by people, through a reviewed pull request. Nothing is
   narrowed.
2. **The admission values stay provisional.** R17 stays open until the values are measured
   on a Windows 11 PC. B2's own new values (agent restart backoff, quarantine threshold,
   incident-queue bound, peer gap deadline) are provisional on the same terms.
3. **Two metrics are added with provisional IDs, gate "Report":** M017 (agent fault
   isolation) and M018 (peer-event ordering integrity). They report; they gate nothing.
4. **The Lab Console shows agent and peer-device state read-only.** No action is added and
   the console server is not changed.

## What this decision does and does not change

- **It changes no gate or threshold** and authorises no effector. The broker still only
  simulates; process termination stays disabled.
- **Peer-device events stay recorded only** (decision v4-2): they feed no detection, ladder
  rung or action until device trust exists (slice E).
- **It sets no owed value.** R7 (C0–C4 and T0–T3), R13 (root-key holders) and R17 stay owed.
- **Corpus 0.1 and its baseline are unchanged.** Corpus 0.2 is frozen when part B2 ends
  (decision v4-3), and its baseline is re-recorded then, with the reason stated.

# SPEC-001 Method Addenda: owner decisions, version 3

| | |
| --- | --- |
| Date | 17 December 2026 |
| Decided by | The product owner, stated in a Claude Code session after reviewing slice A |
| Applies to | The protected scope of Method Addenda item 2 (`evaluation/registry/protected_scope.json`), as set by review question R4 in version 2 |
| Supersedes | Nothing. Versions 1 and 2 stay in force; this file widens the R4 scope |
| Signature | Not signed. This file records what the owner stated. It is not a signed gate decision |
| Status | Approved. Built as protected scope version 2 |

## The owner's words

> Add console and CI

This answered the question "Start Slice B, or change the protected list first?". It followed
the review note that two things were not on the R4 list: the Lab Console server, which
enforces `CLAUDE.md` rule 6, and the CI workflow, which runs every check.

Asked how much of each to protect, the owner chose:
- **Console:** "Server and its tests". That covers `console/server.py` and its guard tests,
  `tests/python/test_console.py`. The display-only page files (`console/web/`) stay outside
  the scope.
- **CI:** "Whole workflows folder". That covers `.github/workflows/`, so adding a new
  workflow also needs the owner's review.

## Decision

| Added to scope | Paths | Protected change kind | Why there |
| --- | --- | --- | --- |
| `safety_contracts` | `console/server.py`, `tests/python/test_console.py` | `console_command_channel` | The console server enforces safety rule 6: loopback only, Host check, token on POST, one fixed action, no command channel to installed services |
| `gate_definitions` | `.github/workflows/` | `ci_checks` | The workflows run the checks that enforce the gates: tests, registry-doc check, evaluation run, CSVSE |

The scope IDs and names stay as approved in R4.

## What this decision does and does not change

- **It widens the protected scope and narrows nothing.** The learning system may change
  neither the console server, its guard tests, nor any CI workflow. A promotion candidate
  that declares either new kind, or changes one of these paths, is rejected with
  `PROTECTED_INVARIANT`.
- **It adds the paths to `.github/CODEOWNERS`.** GitHub requires the owner's review on
  them only once branch protection on `main` has "Require review from Code Owners" turned
  on, which is the owner's setting.
- **People still change these files**, through reviewed pull requests. Later slices that
  add CI steps will touch a protected file and so ask for the owner's review.
- **It changes no gate, metric or threshold**, and authorises no effector.

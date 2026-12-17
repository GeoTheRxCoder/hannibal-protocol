# Research note: LANCE and what it means for Hannibal Protocol

**Paper:** Y.-D. Lin et al., "LLM-Driven Alert Correlation and Lifecycle Prediction
With Threat Intelligence for Attack Forensics," *IEEE Transactions on Machine
Learning in Communications and Networking*, 2026. DOI 10.1109/TMLCN.2026.3736372.

**Basis of this note:** only the first page (title block and abstract) was available.
The full paper is not stored here (copyright). Everything below is advice drawn
from the abstract; nothing is a claim about the paper's methods beyond what the
abstract says. Revisit this note if the full text becomes available.

## 1. What the paper reports (abstract)

- LANCE (Lifecycle Analysis with Neural Correlation Engine) uses a large language
  model to merge alerts from different sources (firewalls, intrusion detection and
  others) into time-ordered sequences. It then predicts the MITRE ATT&CK lifecycle
  and the techniques likely to come next.
- **Cyber threat intelligence (CTI) provides the grounding.** Without CTI the best
  accuracy reported is **27.82%**. With CTI it is **64.76%**.
- **Telemetry breadth matters.** All sources together give the best accuracy.
  Removing even one, such as **firewall logs**, lowers accuracy by **nearly 30%**.
- The backbone is a Gemma 3 4B model with low-rank adaptation, chosen for
  real-time cost.

## 2. Advice for Hannibal Protocol

| Finding | What it supports | What it does not change |
| --- | --- | --- |
| CTI grounding more than doubles accuracy | Keep building on the local ATT&CK knowledge graph (`kg/`). Every explanation and hypothesis stays tied to evidence roots and ATT&CK references | 64.76% means about one prediction in three is wrong. That is fine for an analyst's hint and unacceptable as a basis for action |
| Losing one telemetry source costs about 30% | **The `os-denied-connections` axis (Windows Filtering Platform / Security Audit) is the top G1 telemetry priority.** It reports *unwatched* today. A missing source must show as *degraded*, never a clean state (M012) | Telemetry completeness (M002) is a gate input in its own right, not just a model feature |
| Time-ordered narratives help | Incident timelines ordered by first observation, shown in the Lab Console | |
| An LLM does the correlating | Nothing yet. A local model stays deferred (Method Part 3 v0.6, decision 9) | No model gets decision, policy or action authority, in line with the CISA et al. (Dec 2025) guidance cited in v0.6 |

## 3. What 0.7.0 adopted: a deterministic CTI lifecycle view (no LLM)

`kg/lifecycle.py` builds a lifecycle view for each incident from the ATT&CK
knowledge graph:

- **Stage.** Each detection rule maps to its ATT&CK techniques and their
  tactics. The stage is conservative: for each finding the earliest tactic it
  could belong to, and across findings the latest of those. A tactic is
  *definite* only when the finding has a single candidate.
- **Likely next tactic: a labelled hypothesis.** Among ATT&CK groups whose
  profiles contain every definite tactic observed, the distribution of the next
  tactic after the current stage. It is shown only in the Lab Console as
  "Hypothesis from public CTI". It feeds no policy, no Overwatch input, no ladder
  rung and no action.
- **Possibly missed earlier tactics.** Tactics such groups usually show before
  the current stage, as prompts for the analyst to look back.

The tactic order is read from the ATT&CK Enterprise matrix in the downloaded
bundle. ATT&CK v20 split Defense Evasion into **Stealth** (TA0005) and
**Defense Impairment** (TA0112), and a hard-coded order would have missed that.

### Held-out evaluation (ATT&CK Enterprise 20.1, 174 groups with technique use)

Groups were split about 80/20 by a hash of their identifier: 139 for training
and 32 held out, giving 258 next-tactic cases. Intervals are Wilson 95%. They
are optimistic, because cases from the same group are not independent.

| Method | Hit@1 | Hit@3 |
| --- | --- | --- |
| CTI next tactic (this model) | 87.2% (82.6–90.7) | 95.3% (92.0–97.3) |
| Baseline: tactic popularity | 31.0% (25.7–36.9) | 82.6% (77.5–86.7) |
| Baseline: next tactic in matrix order | 87.2% (82.6–90.7) | 96.9% (94.0–98.4) |

**Honest reading:** the CTI ranker beats popularity by a wide margin. It
**ties** the simple matrix-order baseline at hit@1 and is slightly behind it at
hit@3. The reason is that ATT&CK group profiles are sets of tactics, not
observed intrusion timelines. Sorting them by matrix order makes "next in
matrix order" almost the right answer by construction. **Public CTI alone cannot
show that lifecycle prediction works.** That needs sequenced incident data
(time-stamped, ground-truthed intrusions), such as native test runs, purple-team
exercises or a consented pilot. Until then the view stays a hypothesis and the
matrix-order baseline is reported beside it.

Reproduce:
`python -m kg.lifecycle evaluate --kg .cache/attack-kg.db` (after
`run-simulation.ps1 -WithAttack` has built the graph).

## 4. Conditions before any local language model is reconsidered

1. **Role: rephrasing only.** It may rephrase the evidence-bound claim list
   and nothing else. No tool access, no action access, no policy input.
2. **Input is data.** Endpoint strings stay sanitised and quoted as untrusted
   data, as now.
3. **Evaluation gate.** On a held-out, sequenced incident set it must beat the
   deterministic CTI view and the matrix-order baseline. The test is the paired
   difference with a confidence interval, the same discipline as the
   model-promotion rule in Gathering Results v1.1 §4.2. It must also introduce
   no claim that lacks an evidence root.
4. **Telemetry first.** The WFP/Security Audit collector and Sysmon ingestion come
   before any model work, because the paper's own result shows missing sources
   cost more than model choice.
5. **Local only.** No cloud inference by default, in line with the local-first
   product rule.

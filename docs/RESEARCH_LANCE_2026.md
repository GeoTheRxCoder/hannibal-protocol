# Research note: LANCE and what it means for Hannibal Protocol

**Version 2, 17 December 2026.** Based on the full paper (22 pages). Version 1 was based
on the abstract only. Sections 3 and 4 are unchanged from version 1.

**Paper:** Y.-D. Lin et al., "LLM-Driven Alert Correlation and Lifecycle Prediction
With Threat Intelligence for Attack Forensics," *IEEE Transactions on Machine
Learning in Communications and Networking*, vol. 4, 2026. DOI 10.1109/TMLCN.2026.3736372.

**Licence:** open access under Creative Commons Attribution 4.0 (CC BY 4.0). The PDF is
not stored here; cite it by DOI. The authors' code is public and linked from the paper.
Hannibal does not use it.

## 1. What the paper did and found

**Task.** LANCE (Lifecycle Analysis with Neural Correlation Engine) does two things:
- **Alert correlation.** It maps a time window of alerts from four sensors to the most
  likely MITRE ATT&CK technique and lifecycle. The sensors are a firewall, an intrusion
  detection system (IDS), network detection and response (NDR), and endpoint detection
  and response (EDR).
- **Partial lifecycle prediction.** From the techniques seen so far, it predicts the next
  technique, or "none" when the lifecycle has ended.

**Method.**
- Two small LoRA adapters sit on a frozen language model. The backbones tried were
  Gemma 3-4B, Llama 3-8B and a security-tuned 8B model, all run locally in 4-bit form.
- Prompts were chosen by a grid search over six role statements and six output rules,
  scored by negative log-likelihood.
- **Supervision is curated CTI:** 600 ATT&CK technique sequences extracted from threat
  reports.

**Data.**
- The 600 lifecycles were replayed with a public attack-emulation framework in a
  snapshotted virtual-machine lab (Windows Server 2008 R2 targets).
- The lab's own security tools logged the replays in their native formats.
- **Normalisation.** Sensor fields were mapped to a shared schema: timestamp, sensor,
  abstracted entities and a summary. Repeated alerts were merged.
- **Anonymisation.** IP addresses were replaced by aliases and absolute times by relative
  offsets. This roughly halved the token count.
- **Labels.** A window stays labelled `T0000: Nothing` until its evidence unambiguously
  matches a technique. The label then freezes.
- **Imbalance.**
  - About 6% of the 58,157 windows held a technique.
  - Training duplicated positive windows to about 1:7.
  - **Testing used the untouched chronology:** 20,054 windows with 1,240 techniques,
    about 1:15.
- **Split by lifecycle.** 450 lifecycles for training and 150 for testing, so most test
  orderings were unseen.

**Metrics.**
- Correlation: for each test lifecycle, the fraction of its techniques recovered,
  averaged over lifecycles.
- Prediction: exact match of the next technique.

**Results** (as reported; synthetic replay data, technique level):

| Finding | Numbers |
| --- | --- |
| Without CTI, correlation fails | Longest-common-subsequence (LCS) matching against reference lifecycles: 27.82%. Language models without CTI supervision: 0%. They echo an input technique and add no order |
| With CTI supervision | Gemma 3-4B 64.76%, security-tuned 8B 64.19%, Llama 3-8B 61.37%. A two-stage Bi-LSTM baseline reaches 48.55% |
| Sensor coverage dominates model choice | Removing any one sensor drops correlation by 15–30 points. Llama 3-8B depends most on firewall data |
| Short vs long lifecycles | About 72–77% when the lifecycle fits one window; about 57–60% for longer ones |
| Top-3 candidates | Correlation rises from 64.76% to 80.24% (Gemma) at about 2 s. Top-5 adds about 3–4 points at about 4 s. Prediction rises from about 64–65% to 75–77% at top-3, under 2 s |
| Decoding | Beam width 3 is enough. Wider beams mostly add latency. A repetition penalty near 1.0 is best |
| Reported failure case | The first step of a chain (WMI execution) sat inside a window that looked like benign UDP beaconing. The model answered "nothing" |

**The authors' stated limits:**
- Replay-based, synthetic data with possible dataset bias.
- One lifecycle per window and one next step per prefix.
- Lifecycles modelled as sequences, not graphs, so forks, merges and parallel paths are
  missed.
- Reproducibility across organisations is unknown.
- Possible overlap between the backbones' pretraining and public emulation material.

**The authors' future work** includes mapping predicted techniques to remediation
actions, such as micro-segmentation, privilege revocation and indicator blocking, run
"either manually or automatically". Hannibal does not follow this (§2).

**These numbers are not comparable with Hannibal's.** LANCE predicts techniques from
replayed telemetry. Hannibal's lifecycle view (§3) predicts tactics from ATT&CK group
profiles. Different task, data and level.

## 2. What Hannibal takes from it

Hannibal adopts only what fits the current build and its rules: deterministic code, no
language model, no authority over actions. The items refer to
`docs/ADDENDA_INCORPORATION_V08.md`.

| Paper finding | Adopt in Hannibal | Where |
| --- | --- | --- |
| Losing one telemetry source costs 15–30 points | **Channel-ablation runs**: re-run the corpus with one capture channel removed and report the change in detection and chain recovery. The `os-denied-connections` axis (WFP / Security Audit), the closest endpoint counterpart of firewall data, stays the top telemetry priority. A missing channel must show as degraded, never a clean state (M012) | CSVSE, item 22; R18 |
| Three candidates capture most of the attainable accuracy | TACRE shows its top 3 next-stage hypotheses, as the lifecycle view already does | TACRE, item 16; R23 |
| A "nothing" label until the evidence is unambiguous | TECE and TACRE stay `INSUFFICIENT_EVIDENCE` until a stage is unambiguous | Items 15–16 |
| Failure case: an attack step hidden in benign beaconing | A corpus-0.2 scenario with an attack step embedded in benign periodic traffic | R25 |
| Test on the untouched chronology; rebalance only for training | Never rebalance a test corpus. Report class balance beside every result | §1 ground rules |
| Per-chain recovery ratio and exact next step, with an LCS baseline and a short vs long split | TACRE evaluation: technique-recovery ratio per chain, next-stage hit@1 and hit@3 with Wilson intervals, LCS and matrix-order baselines, short and long chains reported separately | Item 16; R24 |
| Sequences miss forks and parallel paths; one lifecycle per window | TACRE chains are graphs. Corpus 0.2 includes two interleaved chains | Item 16; R25 |
| Split by lifecycle so most test orderings are unseen | Hold out by chain identity, as the lifecycle evaluation holds out by ATT&CK group | Item 16 |
| Each technique is tied to concrete telemetry: a forensic case bundle | A TACRE case bundle ties every stage to its evidence roots, inside the sealed run evidence | Item 16 |
| IP aliases and relative timestamps | Any exported case bundle or extract uses aliases and relative times. Raw evidence stays local | Item 16 |
| Replayed CTI lifecycles give sequenced ground truth | A possible route to the sequenced data §3 says is missing, but only in an isolated, snapshotted Windows 11 VM under Gathering Results v1.1 §3.4 | R22 |
| Local, open-weight models because telemetry cannot leave the site | Consistent with local-first. No cloud inference | §4 |

**Not adopted:**
- **Language-model inference** for correlation or prediction. A local model stays
  deferred (Method Part 3 v0.6, decision 9), under the conditions in §4. The paper itself
  shows models fail without CTI grounding and broad telemetry.
- **Automatic remediation from predictions** (the paper's future work). It conflicts with
  `CLAUDE.md` rule 1 and with TACRE's own text: "not authorization for counteraction".
- **IDS and NDR sensors.** They are network-side tools, outside a local endpoint product's
  scope today.
- **The paper's accuracy figures as targets.** Different task and data. Hannibal sets no
  TACRE target until it has sequenced data (R24).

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

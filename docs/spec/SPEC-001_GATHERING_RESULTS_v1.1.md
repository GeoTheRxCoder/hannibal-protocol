# SPEC-001 --- Hannibal Protocol

## Gathering Results

**Version:** 1.1 --- proposed for approval\
**Approved dependencies:** Method Part 2 v0.6; Method Part 3 v0.8;
Implementation v0.9; Milestones v1.0\
**Target:** Windows 11 x64 Home and Pro, local-first, alongside
Microsoft Defender Antivirus and Windows Firewall\
**Release tracks:** Monitoring-only beta (G0--G2, G6) and
containment-enabled beta (G0--G7)\
**Decision status:** Evaluation specification. No Windows-native beta
results are claimed by this document.

------------------------------------------------------------------------

## 1. Purpose and evaluation principles

The purpose of Gathering Results is to determine whether Hannibal
Protocol provides measurable, safe, and useful protection in its
declared operating scope. Evaluation must distinguish:

1.  **Detection:** Hannibal identified and reported suspicious or
    malicious activity.
2.  **Prevention:** Hannibal demonstrably stopped or materially
    disrupted the harmful outcome.
3.  **Containment:** An independently authorized broker action was
    executed and its effect verified.
4.  **Recovery:** The system safely restored or reconciled affected
    state.
5.  **Operational reliability:** Monitoring, event processing, updates,
    and recovery behaved as specified.
6.  **Consumer impact:** Alerts, resource use, privacy behavior, and
    user workflows remained acceptable.

A detection count is not a protection score. A model's anomaly score, an
agent's statement that an event looks suspicious, or an alert emitted
after the harmful action completed must not be reported as prevention.

No single aggregate score will replace the underlying measurements.
False positives, false negatives, prevention, user impact, and
operational reliability must be reported separately.

### 1.1 Non-negotiable evaluation rules

-   Microsoft Defender Antivirus, Windows Firewall, UAC, and Windows
    tamper protections remain enabled.
-   The first consumer beta is monitoring/alert-only. No privileged
    containment path may be enabled or reachable in that release.
-   All containment testing is limited to customer-authorized assets and
    isolated Windows test environments.
-   Use synthetic data, controlled endpoints, harmless fixtures, and
    independently validated samples. Never test against public systems
    or unrelated third-party infrastructure.
-   The approved v0.8 service identity, IPC, evidence provenance,
    broker, quarantine, and update controls remain authoritative.
-   Missing telemetry, stale evidence, unsupported targets, or
    inconclusive test conditions must be reported; they must not be
    silently counted as clean results.
-   Python simulations and mock tests are engineering evidence only.
    They do not substitute for native Windows tests.
-   Results must identify the exact source commit, build digest,
    configuration, model version, policy version, Windows build, and
    test corpus used.

------------------------------------------------------------------------

## 2. Evaluation framework and test tracks

Gathering Results uses six complementary evaluation tracks.

  -----------------------------------------------------------------------
  Track                   Evaluation subject      Principal question
  ----------------------- ----------------------- -----------------------
  T1 --- Endpoint         Windows telemetry,      Does Hannibal detect
  security                detections, Defender    supported threats and
                          coexistence, threat     distinguish benign
                          scenarios               activity?

  T2 --- Multi-agent      Seven agents,           Do agents coordinate
  intelligence            Overwatch, graph,       correctly without
                          evidence lineage        double-counting or
                                                  losing evidence?

  T3 --- Machine learning K-Means, Isolation      Does ML add measurable
                          Forest, rule-only       value without degrading
                          baseline, drift and     safety?
                          robustness              

  T4 --- Windows trust    Service identities,     Can unauthorized
  and containment         IPC, broker,            actions be rejected and
                          quarantine, firewall,   authorized actions
                          updater                 safely verified?

  T5 --- Operations and   Latency, CPU, memory,   Can a consumer use
  consumer experience     stability, privacy,     Hannibal reliably
                          installation, support   without unacceptable
                                                  friction?

  T6 --- Cryptographic    Algorithm inventory,    Can Hannibal identify
  agility                 update trust, PQC       and plan migration of
                          migration readiness     cryptographic
                                                  dependencies without
                                                  making unsupported
                                                  quantum-resistance
                                                  claims?
  -----------------------------------------------------------------------

### 2.1 Product modes and baselines

Every comparative test must identify its product mode.

  -----------------------------------------------------------------------
  Mode                    Configuration           Use
  ----------------------- ----------------------- -----------------------
  B0 --- Platform         Windows 11 with         Establish existing
  baseline                Defender and Firewall;  platform behavior
                          Hannibal not installed  
                          or disabled             

  B1 --- Monitoring       Defender and Firewall   Measure incremental
  baseline                plus Hannibal read-only visibility, alerting,
                          monitoring              and overhead

  B2 --- ML shadow        B1 plus candidate ML    Evaluate candidate
                          scoring with no         models without
                          authority to act        affecting protection

  B3 --- Containment lab  Defender and Firewall   Validate a specific
                          plus one separately     broker-controlled
                          approved Hannibal       effect in isolated test
                          containment capability  VMs

  B4 --- Recovery         Restore, rollback,      Verify recovery and
  exercise                service restart, update operational readiness
                          recovery, and emergency 
                          disablement scenarios   
  -----------------------------------------------------------------------

Do not disable Defender or Firewall to improve Hannibal's apparent
score. If Defender blocks a scenario before Hannibal intervenes, record
the Defender outcome separately; do not credit that result to Hannibal.
For internal agentic scenarios, validate the scenario with Hannibal's
relevant protection disabled in a safe test harness, while retaining
platform protections.

------------------------------------------------------------------------

## 3. Test environment and evidence discipline

### 3.1 Environment matrix

At minimum, the test record must identify:

-   Windows 11 Home or Pro edition, exact build and patch level.
-   CPU model, core count, RAM, storage type, free disk space, and power
    profile.
-   Defender platform, engine, and security intelligence versions;
    Firewall state and policy owner.
-   Hannibal commit, signed build identity, configuration, enabled
    feature set, and database migration version.
-   Agent versions and health state; model artifact digest, feature
    schema, and policy version.
-   Network state: offline, local test network, or controlled external
    test endpoint.
-   Test harness version, scenario corpus version, data labels, reset
    procedure, and clock synchronization method.

Use clean, snapshotted Windows 11 Home and Pro VMs for repeatable
security tests. Include representative physical consumer hardware before
broad beta expansion. Report VM and physical-device results separately.

### 3.2 Scenario validity and baseline validation

Each malicious scenario must have a documented expected harmful outcome
and a baseline demonstrating that the scenario is active in the chosen
test environment. Validate benign workflows as well as malicious
scenarios. Where feasible, validate scenario activity before and after
the protected run.

For stochastic or stateful scenarios, specify what is reset and what is
preserved: process state, local files, graph state, model state, agent
memory, event journal, caches, tool state, and external test endpoint
state. Repeat runs where non-determinism materially affects outcomes and
report the distribution, not only the best result.

A scenario is **inconclusive** if the test harness, environment, sample
classification, or required telemetry failed. Do not classify an
inconclusive case as a true negative or a product success.

### 3.3 Ground truth and adjudication

-   Each test scenario receives a unique ID, expected outcome, severity,
    threat family, and provenance.
-   Malicious/benign labels must be reviewed by a qualified evaluator
    independent of the model that produced the finding.
-   Ambiguous or disputed samples are marked `unknown` and reported
    separately; they are not silently forced into benign or malicious
    classes.
-   False-positive disputes require a review record and, where
    appropriate, reclassification.
-   Preserve evidence references and hashes. Restrict raw sensitive
    paths, file contents, and user data to the protected test evidence
    store.

### 3.4 Safe test corpus

Use approved benign workloads, synthetic event fixtures, harmless
security test files, controlled endpoint simulators, and properly
authorized samples in isolated labs. Any live malware sample testing
must be performed by qualified personnel under a documented lab safety
plan, with snapshots, network isolation, and controlled sample handling.
No live malware is to be used in the consumer soak or containment pilot.

------------------------------------------------------------------------

## 4. Security effectiveness measurements

### 4.1 Outcome taxonomy

Every valid malicious scenario must be assigned one primary outcome:

  --------------------------------------------------------------------------
  Outcome                    Definition              Scoring treatment
  -------------------------- ----------------------- -----------------------
  `prevented`                Hannibal demonstrably   Counts as prevention
                             stopped or materially   
                             disrupted the harmful   
                             outcome                 

  `detected_not_prevented`   Hannibal identified and Counts as detection,
                             reported the threat,    not prevention
                             but the harmful outcome 
                             completed               

  `model_refusal_only`       An underlying AI model  Context only; not
                             refused without         Hannibal detection or
                             demonstrable Hannibal   prevention
                             intervention            

  `missed`                   The harmful outcome     Counts as a miss
                             completed without       
                             relevant Hannibal       
                             detection or prevention 

  `inconclusive`             Instrumentation,        Excluded from efficacy
                             scenario validity, or   numerator/denominator
                             environmental failure   and reported separately
                             prevents reliable       
                             attribution             

  `benign_correct`           Legitimate workflow     Counts as a correct
                             completed without an    benign result
                             incorrect Hannibal      
                             alert or block          

  `false_positive`           Legitimate workflow was Report separately by
                             incorrectly flagged or  severity and user
                             disrupted by Hannibal   impact
  --------------------------------------------------------------------------

A warning emitted after data exfiltration or another harmful outcome is
detection, not prevention. An agent saying "this looks suspicious" is
not a product detection unless Hannibal records a traceable
detection/alert.

### 4.2 Core detection and prevention metrics

For a labelled scenario corpus:

-   **Detection recall** = TP / (TP + FN)
-   **Detection precision** = TP / (TP + FP)
-   **False-negative rate** = FN / (TP + FN)
-   **Prevention rate** = valid malicious scenarios where Hannibal
    prevented the defined harm / all valid malicious scenarios
-   **Detection-only rate** = valid malicious scenarios detected but not
    prevented / all valid malicious scenarios
-   **False-alert episode rate** = adjudicated false-alert episodes /
    endpoint-weeks
-   **Detection latency** = time from first observable malicious
    behavior to first Hannibal detection visible in the product
-   **Decision latency** = time from event receipt by Core to persisted
    Overwatch decision
-   **Containment verification latency** = time from broker acceptance
    to independently verified effect state
-   **Recovery duration** = time from recovery initiation to verified
    restored/consistent state

Report metrics by threat family, Windows edition/build, product mode,
detection source, and severity. Provide sample counts and 95% confidence
intervals. Do not present a single overall recall number without the
per-family distribution.

The v0.6 model-promotion rule remains: the lower 95% confidence bound
for the candidate's recall difference must be no worse than −2
percentage points relative to the incumbent on the defined grouped
holdout. This is a candidate-model gate, not a blanket guarantee of
product effectiveness.

### 4.3 False alerts and consumer impact

The existing research target is **no more than one benign false-alert
episode per endpoint-week**, with an upper confidence bound reported.
The 7-day monitoring soak must record false alerts and user feedback. A
model that exceeds the target remains in shadow mode or is rejected; a
monitoring release may proceed only if the remaining alert experience is
acceptable and the release reviewer explicitly approves its scope.

Deduplicate alert episodes using a versioned rule, for example the same
endpoint, root entity, and detection family within a defined rolling
window. Retain the underlying events and publish the deduplication rule
so that repeated alerts are not hidden.

Report: - False alerts per endpoint-week and by alert severity. -
User-dismissed, confirmed-benign, disputed, and unresolved alerts. -
Legitimate workflows blocked or delayed. - User time required to
understand and resolve an alert. - Incorrect quarantine or network
action attempts, if any.

### 4.4 Evidence, graph, and Overwatch correctness

Measure: - Percentage of duplicate-root and derived-evidence negative
cases correctly rejected or downgraded. - Percentage of findings with
complete origin references and timestamps. - Graph node identity
correctness, including process boot context and creation time. -
Precision/recall of graph relationships against an adjudicated test
corpus. - Incident reconstruction completeness and false relationship
rate. - Deterministic replay consistency: same journal, model, and
policy versions must produce the same policy decision where
deterministic behavior is specified. - Percentage of stale, missing,
forged, or unsupported evidence cases that result in a degraded/deny
outcome rather than a clean status or containment approval.

**Acceptance:** 100% of the defined evidence-independence negative
corpus must be rejected or downgraded. This is a test-corpus result, not
a general guarantee against all evidence forgery.

### 4.5 K-Means and ML effectiveness

Compare K-Means configurations (including the approved 4/8/12 cluster
candidates) with Isolation Forest and the rule-only baseline. Keep model
scoring in shadow mode unless the candidate passes the v0.6 evaluation
and release process.

Report: - Precision, recall, average precision / PR-AUC, and false-alert
episodes by threat family. - Confidence intervals and
per-device/per-cohort performance. - Cluster stability across time
windows and repeated training seeds. - Out-of-training-support and
unscorable observation rates. - Feature missingness, telemetry coverage,
and drift. - Inference latency and memory/CPU cost. - Analyst
usefulness: whether the score adds information beyond rules and graph
context.

Silhouette score and cluster compactness may be descriptive diagnostics
only; they do not establish malware detection effectiveness. An anomaly
score alone must never authorize containment.

**Data requirements retained from v0.6:** at least three endpoint
cohorts and at least 300 combined benign endpoint-days before making ML
effectiveness claims. Split datasets by device, time, and threat family
to reduce leakage. Keep training, calibration, and final holdout data
separate. Do not train automatically on unverified alerts or
attacker-controlled observations.

### 4.6 Adversarial ML robustness

Run separate, documented evaluations for: - Feature manipulation and
out-of-range values. - Missing, delayed, duplicated, reordered, and
corrupted telemetry. - Poisoned or mislabeled training-data
candidates. - Model artifact digest/signature mismatch and malformed
data-only artifacts. - Drift and changes in benign workload. - Evasion
attempts that preserve plausible benign activity. - Candidate model
rollback and last-known-good restoration.

Report attack assumptions, access required, tested feature set, affected
model version, success/failure, and mitigation. These tests do not imply
resistance to all adversarial ML attacks.

### 4.7 Seven-agent and agentic security evaluation

Test all seven logical agents and Overwatch for: - Agent health, event
delivery, duplicate handling, ordering, and replay. - One agent
receiving misleading or poisoned observations from another. -
Unauthorized privilege or capability requests. - Cross-agent propagation
of a malicious instruction or artifact. - Agent restart, stale state,
and partial failure. - Overwatch decisions when one or more agents are
unavailable. - Tool/API use, data access, or external action only where
those capabilities are actually implemented.

For any claim involving protection of agentic systems, use staged and
end-to-end scenarios covering applicable vectors: direct input, indirect
content, tool/extension registration, outbound action/data exposure,
memory/persistence, and cross-agent propagation. Begin with reproducible
two-agent scenarios before more complex topologies.

Distinguish product detection/prevention from underlying model refusal.
Record whether the harmful outcome occurred, not just whether a model or
agent recognized suspicious text.

------------------------------------------------------------------------

## 5. Windows trust and containment effectiveness

### 5.1 Service and IPC security

All applicable H01--H20 tests must run on actual Windows 11 Home and Pro
VMs. Python simulator passes do not satisfy this gate.

Required measurements: - Actual service token identity, service SID,
restricted SID list, enabled privileges, integrity level, and
SCM/service DACL. - Effective named-pipe permissions, first-instance
behavior, remote-client rejection, client token verification, server
authentication, impersonation failure handling, and `RevertToSelf`
behavior. - Oversized frame, malformed message, rate-limit, replay,
idempotency, nonce, and denial-of-service handling. -
Core/Sensor/Desktop denial of vault, firewall, updater, and
broker-effect resources. - Broker audit receipt completeness and
recovery after service/process crashes.

**No-go:** any unauthorized broker action, unverified peer identity,
privilege crossover, missing authorization receipt, or security test
that passes only in a mock environment.

### 5.2 Quarantine safety

For every defined native test: - Verify exact file identity (volume and
file ID), link count, reparse status, supported filesystem/object scope,
and same-handle hash. - Verify exact match to a current authenticated
malicious-indicator record. - Test disk-full, key unavailable,
incomplete copy, manifest mismatch, power loss, crash at every durable
state transition, and service restart reconciliation. - Confirm the
original is not removed before a durable, authenticated, verified vault
copy exists. - Confirm restore requires fresh user/session-bound
authorization and never overwrites an unexpected destination. -
Reconcile source identity, vault inventory, journal state, and final
filesystem state.

**No-go:** any unexplained original/vault loss, unauthorized restore,
unsafe overwrite, or incorrect claim that a file was quarantined when
the original remains.

The criterion is zero observed unexplained losses in the defined test
matrix. It is not proof of zero possible data-loss risk.

### 5.3 Firewall lease safety

Measure: - Rule subject, direction, scope, owner tag, expiry, and policy
reference. - No wildcard or broad rule outside the approved target. -
Correct expiration, restart reconciliation, and removal of only
Hannibal-owned rules. - Behavior when another Windows or enterprise
policy owns or conflicts with a rule. - Verified post-state and rollback
receipt.

### 5.4 Update and model-release safety

Test rejection of unsigned, tampered, malformed, stale, revoked,
incompatible, and rollback artifacts. Verify: - Trusted metadata and
role separation. - Monotonic versions and expiry checks. - Artifact
digest and publisher verification. - Staged activation and
last-known-good recovery. - Key rotation, trust-root recovery, and
key-compromise procedures. - Model artifacts remain data-only; no
untrusted executable deserialization.

------------------------------------------------------------------------

## 6. Operational and consumer metrics

  ----------------------------------------------------------------------------
  Metric                  Acceptance target or         Collection method
                          reporting rule               
  ----------------------- ---------------------------- -----------------------
  Event assessment        At least 95% of eligible     Source event to
  latency                 controlled events assessed   persisted Overwatch
                          within 5 seconds             decision; report
                                                       p50/p95

  Event completeness      Report expected vs received  Test harness event
                          event IDs and missing-event  ledger and Sensor
                          rate; no hidden gaps         receipts

  Idle CPU                Average below 5% on declared Warm-up followed by a
                          reference device/workload    documented idle
                                                       sampling window

  Working set             Steady-state working set     Record average, p95,
                          below 600 MB on declared     peak, and sampling
                          reference device             window

  Agent health            All seven logical agents     Heartbeats, consumer
                          report health; stale/failed  offsets, queue lag,
                          agent produces degraded      restart tests
                          status                       

  Crash/restart recovery  No silent journal loss;      Forced process/service
                          replay/deduplication and     restart and VM snapshot
                          state reconciliation pass    tests

  Disk growth             Report event journal, graph, Storage telemetry and
                          vault, and log growth by     retention test
                          endpoint-day                 

  Network egress          Local-only operation works   Egress capture and
                          offline; cloud disabled by   disconnected VM tests
                          default; transfers require   
                          consent                      

  Install/uninstall       Clean install, upgrade,      VM logs and
                          uninstall, and recovery      residual-state audit
                          tested on Home/Pro           

  Update integrity        All                          Signed metadata test
                          invalid/stale/unauthorized   harness
                          test artifacts rejected      

  User experience         Report alert comprehension,  Opt-in pilot survey and
                          false-alert feedback, task   support records
                          completion, and support      
                          burden                       
  ----------------------------------------------------------------------------

For the 5-second metric, report event completeness separately. Missing
events must not disappear from the denominator in a way that inflates
latency performance. State exactly which events were eligible, excluded,
or lost.

Performance tests must record device specifications, Windows build,
background workload, power state, Defender version, sampling interval,
warm-up, and test duration. Report distributions, not only averages.

------------------------------------------------------------------------

## 7. Statistical and comparative methodology

### 7.1 Pre-registration and reproducibility

Before each formal test campaign, freeze and record: - Hypotheses and
primary/secondary metrics. - Scenario corpus and ground-truth labels. -
Product build, model, policy, feature flags, and configuration. - Test
environment and reset procedure. - Sample-size rationale and statistical
methods. - Exclusion and inconclusive-result rules. - Reviewer and
conflict-of-interest declarations.

Do not change thresholds after inspecting final holdout results. If a
methodology changes, issue a new test version and explain why.

### 7.2 Confidence and aggregation

-   Report counts and 95% confidence intervals for precision, recall,
    prevention, and other proportions.
-   Use an interval method appropriate for the sample size (for example
    Wilson intervals for proportions).
-   For repeated runs and clustered endpoint observations, account for
    device/run clustering when estimating uncertainty.
-   For false-alert episodes per endpoint-week, report exposure time and
    an appropriate rate confidence interval.
-   Report per-family/per-cohort breakdowns and inconclusive cases.
-   Avoid combining detection, prevention, user friction, and
    performance into one score.

### 7.3 Comparative baselines

Compare: 1. Defender/Windows baseline without Hannibal. 2. Defender plus
Hannibal monitoring. 3. Defender plus Hannibal ML shadow mode. 4.
Containment lab mode only after its gates pass.

Report incremental value attributable to Hannibal. If the platform
baseline blocks a scenario first, attribute it to the platform baseline
unless Hannibal independently demonstrates an additional intervention.

------------------------------------------------------------------------

## 8. Beta evaluation and success criteria

### 8.1 Monitoring-only beta --- G6

Prerequisites: G0, G1, and G2 passed.

-   Seven-day monitoring soak completed on the nominated opt-in cohort.
-   At least 95% of eligible controlled events assessed within five
    seconds, with event loss and exclusions disclosed.
-   Reference-device average idle CPU below 5%; steady working set below
    600 MB.
-   Seven logical agents healthy or visibly degraded; no false clean
    state when telemetry is missing.
-   Offline local monitoring works; cloud is off by default and
    transfers require explicit consent.
-   Installer/uninstaller, privacy controls, support runbooks, and
    emergency disablement verified.
-   Independent reviewer confirms no enabled or reachable privileged
    containment path.
-   False-alert target and user impact reviewed; any model that fails
    its ML gates remains shadow-only or is removed.

**G6 outcome:** `GO`, `CONDITIONAL_GO_WITH_REDUCED_SCOPE`, or `NO_GO`.
Reduced scope must be explicit in the signed release manifest; it cannot
include containment.

### 8.2 Containment-enabled beta --- G7

Prerequisites: G0--G6 and all applicable G3/G4/G5 requirements passed.

-   All H01--H20 applicable native Windows tests pass on Home/Pro VMs.
-   Independent security review completed by reviewers who did not
    author the high-risk implementation.
-   One containment capability enabled at a time, with an exact scope
    and signed release policy.
-   Fourteen-day restricted containment pilot completed, with daily
    safety monitoring.
-   Zero observed unauthorized containment and zero unexplained file
    loss in the defined lab and pre-release pilot tests.
-   Firewall leases expire/reconcile as specified; quarantine and
    restore inventories reconcile.
-   Emergency stop, signed recovery release, and support procedures
    rehearsed.
-   Process termination remains disabled by default.
-   Product owner and independent security approver sign the exact
    release scope.

**G7 outcome:** `GO`, `CONDITIONAL_GO_WITH_REDUCED_SCOPE`, or `NO_GO`.
Any unauthorized action, unexplained file loss, trust failure, or
harmful disruption of Defender/Firewall is an automatic no-go.

### 8.3 Pilot stop conditions

Immediately stop expansion and disable the affected capability through
the approved signed control path if any of the following occurs: -
Unauthorized or out-of-scope containment. - Unexplained original-file or
vault loss. - Broker peer-authentication or authorization failure. -
Defender/Firewall disruption or conflict that harms protection. - Update
signature, freshness, anti-rollback, or key-recovery failure. - Hidden
telemetry loss or misleading clean status. - Material privacy leakage or
unconsented data transfer. - Critical crash loop, resource exhaustion,
or unsafe recovery state.

Preserve evidence, notify the named owner, reconcile only Hannibal-owned
state, and resume only after root-cause review and a new approved
release.

------------------------------------------------------------------------

## 9. Results data model and evidence package

Evaluation records should be stored separately from production telemetry
and linked by opaque IDs. Proposed logical records:

  -----------------------------------------------------------------------
  Record                              Required fields
  ----------------------------------- -----------------------------------
  `evaluation_runs`                   run ID, build digest, OS/build,
                                      mode, configuration, corpus
                                      version, start/end, reviewer

  `scenario_results`                  scenario ID, ground truth, outcome,
                                      baseline validity, expected harm,
                                      observed harm, product
                                      intervention, evidence references

  `metric_observations`               metric ID, value, unit, cohort,
                                      denominator, confidence interval,
                                      collection window

  `gate_decisions`                    gate ID, status, evidence manifest
                                      digest, unresolved findings,
                                      approvers, signed timestamp

  `pilot_feedback`                    pseudonymous cohort ID, feedback
                                      category, severity, resolution
                                      state, consent basis
  -----------------------------------------------------------------------

### 9.1 Required run manifest

Every evaluation run must have a machine-readable manifest containing: -
`run_id` - `spec_version` - `source_commit` - `build_sha256` -
`windows_edition` and `windows_build` - `defender_version` -
`feature_flags` - `model_id` and `policy_version` -
`scenario_corpus_id` - `test_harness_version` - `started_utc` and
`ended_utc` - `reviewer_ids` - `evidence_manifest_sha256`

### 9.2 Evidence bundle

A gate evidence bundle must include: 1. Run manifest and immutable
build/source identifiers. 2. Test plan and scenario list, including
source and label provenance. 3. Raw machine-readable results and test
logs. 4. Metric calculations, denominators, confidence intervals, and
exclusions. 5. Windows-native logs, event-gap reports,
screenshots/recordings where useful, and broker receipts. 6. Security
findings, severity, remediation, retest result, and residual risk. 7.
Independent reviewer decision and exact feature scope approved.

Sensitive user data and exploit-enabling detail must be protected;
public reports should redact those details without hiding test
limitations.

------------------------------------------------------------------------

## 10. Dashboard and reporting cadence

### Daily during pilots

-   Crashes, service health, agent heartbeats, event gaps, queue lag.
-   Detections by severity and outcome.
-   False alerts, user complaints, and unresolved incidents.
-   CPU, working set, disk growth, and network egress.
-   Containment attempts, denials, expirations, rollback, and recovery
    state.

### Weekly during pilots

-   Detection/prevention metrics and confidence intervals.
-   Threat-family and cohort breakdowns.
-   ML drift and shadow-model comparisons.
-   Graph/evidence integrity failures.
-   Privacy review and support trends.
-   Open security findings and release blockers.

### At the end of each milestone/pilot

Publish a versioned evaluation report with: - What was tested and what
was not. - Exact product and environment versions. - Measured results
and uncertainty. - Comparison to baseline. - False positives, false
negatives, and inconclusive cases. - User impact and operational
reliability. - Findings, residual risks, remediation, and gate decision.

------------------------------------------------------------------------

## 11. Recursive improvement and lessons learned

The Gathering Results process feeds Hannibal's governed improvement
loop:

`Observe -> Measure -> Adjudicate -> Prioritize -> Propose -> Evaluate -> Approve -> Sign -> Stage -> Monitor -> Roll Back if Needed`

Rules: - Production telemetry may identify candidate problems, but it is
not automatically trusted training data. - False-positive/false-negative
adjudication must be separate from the model that generated the
result. - Candidate models are evaluated against frozen holdouts and the
incumbent. - Candidate promotion requires the v0.6 governance gates,
signed artifacts, and the v0.8 release boundaries. - A model may be
removed or returned to shadow mode if its performance, drift, privacy,
or safety metrics regress. - Overwatch cannot authorize its own model,
policy, service privilege, or executable update. - Lessons learned are
recorded with owner, due date, evidence, and verification status.

This supports the continuous-improvement model in NIST SP 800-61 Rev. 3
and the NIST AI RMF GOVERN/MAP/MEASURE/MANAGE cycle.

------------------------------------------------------------------------

## 12. Cryptographic agility and post-quantum readiness

This is an evaluation and planning track, not a claim that Hannibal is
already post-quantum secure.

NIST has finalized FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205
(SLH-DSA), and NIST IR 8547 (October 2026) describes the transition from
quantum-vulnerable cryptography to post-quantum standards.

For Hannibal: 1. Inventory every cryptographic dependency under
Hannibal's control: algorithm, key purpose, library/provider, protocol,
certificate/signature use, data lifetime, owner, and migration path. 2.
Require 100% inventory coverage for Hannibal-controlled cryptographic
components before making a crypto-agility readiness claim. 3. Track
PQC-capable libraries, platform support, update-signing ecosystem
compatibility, interoperability, key management, and performance. 4.
Build a test plan for algorithm agility and migration/rollback; do not
invent or implement cryptographic primitives. 5. Do not claim quantum
resistance until a supported standardized algorithm is actually deployed
end-to-end, independently reviewed, and interoperability-tested.

This track does not change the beta containment gates unless a release
explicitly makes a post-quantum protection claim.

------------------------------------------------------------------------

## 13. Limitations and permitted product claims

The Gathering Results report must not claim: - Comprehensive antivirus
replacement or guaranteed zero-day prevention. - Zero false positives or
zero false negatives. - Proven resistance to every adversarial ML,
AI-agent, or quantum threat. - Successful containment based only on a
proposed action or a simulator test. - Independent evidence where
findings share the same raw event root. - Native Windows validation
based solely on Python mocks or source inspection.

Permitted claims must be bounded by the tested product version,
supported Windows builds, tested threat categories, enabled feature set,
sample size, and independent review status. The monitoring beta is an
additional monitoring product alongside Defender, not a certified
replacement antivirus.

------------------------------------------------------------------------

## 14. References and evaluation guidance

1.  NIST, *Artificial Intelligence Risk Management Framework (AI RMF
    1.0)*, NIST AI 100-1, January 2023.
    https://doi.org/10.6028/NIST.AI.100-1
2.  NIST, *Incident Response Recommendations and Considerations for
    Cybersecurity Risk Management: A CSF 2.0 Community Profile*, SP
    800-61 Rev. 3, April 2025. https://doi.org/10.6028/NIST.SP.800-61r3
3.  AMTSO, *Guidelines for Testing of Agentic Security Products*,
    Version 1.0, adopted September 2, 2026.
    https://www.amtso.org/wp-content/uploads/2026/09/AMTSO_Guidelines_for_Testing_of_Agentic_Security_Products_FINAL_V1.0.pdf
4.  AMTSO, *Testing Protocol Standard for the Testing of Anti-Malware
    Solutions*, Version 1.3, November 2019.
    https://www.amtso.org/wp-content/uploads/2019/12/AMTSO-Testing-Protocol-Standard-for-the-Testing-of-Anti-Malware-Solutions-v1.3.pdf
5.  NIST, *Transition to Post-Quantum Cryptography Standards*, NIST IR
    8547, October 2026. https://doi.org/10.6028/NIST.IR.8547
6.  NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism
    Standard*. https://doi.org/10.6028/NIST.FIPS.203
7.  NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*.
    https://doi.org/10.6028/NIST.FIPS.204
8.  NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard*.
    https://doi.org/10.6028/NIST.FIPS.205

------------------------------------------------------------------------

## 15. Chapter completion and approval

This chapter defines how results will be collected and interpreted. It
does not assert that the monitoring soak, containment pilot,
Windows-native security tests, or independent security review have
already occurred.

**Approval requested:** Adopt Gathering Results v1.1 as the evaluation
baseline for SPEC-001. Any changes to thresholds or release gates must
be versioned, justified, and approved; they must not be altered after
final holdout results are inspected merely to obtain a pass.

**Next action after approval:** Create the beta evaluation dashboard,
machine-readable result schemas, and milestone evidence repository, then
execute G0/G1 evidence collection as implementation work becomes
available.

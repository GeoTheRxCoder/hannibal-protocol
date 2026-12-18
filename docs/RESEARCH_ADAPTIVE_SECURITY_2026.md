# Research note: Adaptive Security (human-layer attack simulation)

**Version 1, 17 December 2026. Advisory.** The product owner suggested Adaptive Security
as a company whose approach may be similar or useful.

**Basis and limits.** The company's website could not be read directly: the build
environment's network allowlist blocks it. This note rests on a web search that
summarised the company's own product pages. Everything below about the product is
**the vendor's own description, not verified**. Funding and founder details appeared
only on third-party listings and are left out.

Sources (vendor pages, as returned by the search):
- [Phishing simulation product page](https://www.adaptivesecurity.com/products/phishing-simulation)
- [Phishing simulations page](https://www.adaptivesecurity.com/phishing-simulations)
- [Blog: AI phishing simulation](https://www.adaptivesecurity.com/blog/ai-phishing-simulation)

## 1. What the vendor describes

- **What they sell.** A security-awareness platform for organisations, built around
  simulated social-engineering attacks and training.
- **Channels.** Simulations by email, SMS and voice, plus deepfake video and audio. They
  also run multi-channel attack chains.
- **Personalisation.** AI generates each simulation from public (OSINT) data about the
  targeted employee.
- **Risk scoring.** Each employee has a risk score that updates as results come in:
  simulation outcomes, training completion and reported phishing.
- **Integrations.** Identity, email and ticketing systems.

## 2. How it relates to Hannibal Protocol

Adaptive Security works on the **human layer**: it tests whether people fall for a lure.
Hannibal works on the **endpoint layer**: it observes what happens on the device once
something runs. The two meet at initial access, where a lure becomes a process on an
endpoint.

| Idea | Use in Hannibal | Where |
| --- | --- | --- |
| Continuous simulation as the way to validate defences, rather than occasional tests | Matches the owner's decision to adopt CSVSE: the corpus and change validation run on every CI push | `docs/ADDENDA_INCORPORATION_V08.md`, item 22; R20 |
| Multi-channel attack chains that start with a lure | **Synthetic** phishing-initiated chains in corpus 0.2: a lure, a user opening an attachment, then endpoint activity. TACRE should reconstruct the chain from the endpoint side | R21, R25 |
| Scores that update from simulation outcomes | Only in the form the addenda allow: UESPAE reports posture **per dimension** with status, confidence, coverage and freshness, and no overall score | Item 19 |

**Not adopted:**
- **OSINT about real people.** Hannibal's simulations use synthetic data only. No profile
  of a real person is built, and no message is sent to anyone.
- **Generating deepfakes** of real people's voices or faces.
- **A single per-person risk score.** UESPAE rules out one opaque overall score. A score
  about an individual is also personal data, which a local-first endpoint product should
  not create.
- **Claims of effectiveness.** None of the vendor's results claims was checked, and none
  is used.

If a fuller review is wanted, the website can be read once its host is allowed in the
build environment's network settings.

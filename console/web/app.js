// Hannibal Lab Console. Vanilla JS, no build step, no third-party code.
// Every value from the server is inserted with textContent (via h()); nothing is parsed as HTML.
"use strict";

const TOKEN = document.querySelector('meta[name="hannibal-token"]').content;
const app = { status: null, runs: [], runId: null, run: null, corpus: null, poll: null, view: "overview",
              selectedScenario: null, lifecycleScenario: null };

// ------------------------------------------------------------------ helpers
function h(tag, props, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "style") Object.assign(e.style, v);
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}
const pct = (v, d = 1) => (v === null || v === undefined ? "n/a" : (100 * v).toFixed(d) + "%");
const frac = (p) => (p && p.denominator !== null && p.denominator !== undefined ? `${p.numerator}/${p.denominator}` : "n/a");
const ciText = (ci) => (ci ? `${pct(ci[0])} to ${pct(ci[1])}` : "no interval");
const short = (s, n = 12) => (s ? String(s).slice(0, n) : "");
const when = (iso) => (iso ? iso.replace("T", " ").replace(/\.\d+Z$/, "Z") : "");

async function api(path, opts) {
  const r = await fetch("/api/" + path, opts);
  const body = r.headers.get("Content-Type")?.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw Object.assign(new Error(body.error || r.statusText), { status: r.status, body });
  return body;
}

// Status chips: shape + word + color (brand rule: color never alone).
const STATUS = {
  healthy: ["●", "healthy", "Healthy"], Healthy: ["●", "healthy", "Healthy"], MET: ["●", "healthy", "Met"],
  PASS: ["●", "healthy", "Pass"], passed: ["●", "healthy", "Passed"], completed: ["●", "healthy", "Completed"],
  benign_correct: ["●", "healthy", "Benign correct"], rejected: ["●", "healthy", "Rejected"],
  downgraded: ["●", "healthy", "Downgraded"], watched: ["●", "healthy", "Watched"],
  Review: ["▲", "review", "Review"], degraded: ["▲", "review", "Degraded"],
  EVIDENCE_CLASS_INSUFFICIENT: ["▲", "review", "Native evidence needed"], BLOCKED: ["▲", "review", "Blocked"],
  detected_not_prevented: ["▲", "review", "Detected, not prevented"], inconclusive: ["◆", "info", "Inconclusive"],
  High: ["■", "high", "High"], NOT_MET: ["■", "high", "Not met"], failed: ["■", "high", "Failed"],
  offline: ["■", "high", "Offline"], missed: ["■", "high", "Missed"], false_positive: ["■", "high", "False positive"],
  FAILED: ["■", "high", "Failed"], unwatched: ["■", "high", "Unwatched"], not_run: ["◆", "info", "Not run"],
  Info: ["◆", "info", "Info"], NOT_EVALUATED: ["◆", "info", "Not evaluated"], running: ["◆", "info", "Running"],
  pending: ["◆", "info", "Pending"], skipped: ["◆", "info", "Skipped"], model_refusal_only: ["◆", "info", "Model refusal only"],
};
function chip(status, label) {
  const [g, cls, word] = STATUS[status] || ["◆", "info", String(status)];
  return h("span", { class: "chip" }, h("span", { class: "glyph " + cls, "aria-hidden": "true" }, g), label || word);
}

// One shared tooltip; values lead, labels follow; also shown on keyboard focus.
const tip = document.getElementById("tooltip");
function attachTip(el, value, label) {
  const show = (x, y) => {
    tip.replaceChildren(h("div", { class: "tv" }, value), h("div", { class: "tl" }, label));
    tip.hidden = false;
    const r = tip.getBoundingClientRect();
    tip.style.left = Math.min(x + 14, window.innerWidth - r.width - 8) + "px";
    tip.style.top = Math.max(8, y - r.height - 10) + "px";
  };
  el.addEventListener("pointermove", (ev) => show(ev.clientX, ev.clientY));
  el.addEventListener("pointerleave", () => { tip.hidden = true; });
  el.addEventListener("focus", () => { const r = el.getBoundingClientRect(); show(r.left + r.width / 2, r.top); });
  el.addEventListener("blur", () => { tip.hidden = true; });
}

// Interval rows: one series (one hue), dot = point estimate, whisker = Wilson 95% CI.
function intervals(rows, labelKey, unitWord) {
  const grid = h("div", { class: "intervals" });
  for (const r of rows) {
    const ci = r.ci95;
    const plot = h("div", { class: "plot" },
      [0, 0.5, 1].map((x) => h("div", { class: "gridline", style: { left: x * 100 + "%" } })),
      ci ? h("div", { class: "ci", style: { left: ci[0] * 100 + "%", width: Math.max(0.4, (ci[1] - ci[0]) * 100) + "%" } }) : null,
      r.value !== null && r.value !== undefined ? h("div", { class: "dot", style: { left: r.value * 100 + "%" } }) : null);
    const hit = h("div", { class: "hit", tabindex: "0", role: "img",
      "aria-label": `${r[labelKey]}: ${frac(r)} ${unitWord}, ${pct(r.value)}, 95% CI ${ciText(ci)}` });
    plot.append(hit);
    let cl = "";
    if (r.cluster_conservative && r.cluster_conservative.ci95) {
      cl = `; counting each of ${r.cluster_conservative.clusters} clusters once: ${ciText(r.cluster_conservative.ci95)}`;
    }
    attachTip(hit, `${pct(r.value)}  (${frac(r)} ${unitWord})`, `${r[labelKey]} · 95% CI ${ciText(ci)}${cl}`);
    grid.append(h("div", { class: "row-label" }, r[labelKey]), plot,
                h("div", { class: "row-value" }, `${frac(r)} · ${pct(r.value, 0)}`));
  }
  const axis = h("div", { class: "axis" }, h("div"),
    h("div", { class: "ticks" }, h("span", { style: { left: "0%" } }, "0%"), h("span", { style: { left: "50%" } }, "50%"),
      h("span", { style: { left: "100%" } }, "100%")), h("div", { class: "label" }, "count · share"));
  return h("div", {}, grid, axis);
}

function meters(rows) {
  const total = rows.reduce((a, r) => a + r.count, 0) || 1;
  return h("div", { class: "meters" }, rows.map((r) => [
    h("div", {}, r.node || r.label),
    h("div", { class: "meter", role: "img", "aria-label": `${r.label}: ${r.count} of ${total}` },
      h("span", { style: { width: (100 * r.count) / total + "%" } })),
    h("div", { class: "num mono" }, String(r.count)),
  ]));
}

function tile(label, value, sub, note) {
  return h("div", { class: "tile" }, h("div", { class: "label" }, label),
    h("div", { class: "value" }, value, sub ? h("small", {}, sub) : null), note ? h("div", { class: "note" }, note) : null);
}
function card(title, ...body) { return h("section", { class: "card" }, title ? h("h2", {}, title) : null, ...body); }
function table(headers, rows, opts = {}) {
  return h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, headers.map((x) => h("th", { class: opts.num?.includes(x) ? "num" : null }, x)))),
    h("tbody", {}, rows)));
}
const empty = (text) => h("div", { class: "empty" }, text);
const needRun = () => empty("No completed run yet. Open “Scenarios and runs” and start one, or run run-simulation.ps1.");

// ------------------------------------------------------------------ data
async function refreshRuns(selectLatest) {
  app.runs = await api("runs");
  const sel = document.getElementById("run-select");
  sel.replaceChildren(...(app.runs.length ? app.runs.map((r) =>
    h("option", { value: r.run_id }, `${r.run_id} · ${r.state}`)) : [h("option", { value: "" }, "No runs yet")]));
  const done = app.runs.filter((r) => r.state === "completed");
  if (selectLatest || !app.runId || !app.runs.some((r) => r.run_id === app.runId)) {
    app.runId = (done[0] || app.runs[0] || {}).run_id || null;
  }
  if (app.runId) sel.value = app.runId;
  await loadRun();
}
async function loadRun() {
  app.run = null;
  if (!app.runId) return;
  try {
    app.run = await api("runs/" + encodeURIComponent(app.runId));
  } catch (e) { app.run = null; }
}

// ------------------------------------------------------------------ views
const views = {};

views.overview = async () => {
  const r = app.run?.report;
  const out = [h("h1", {}, "Overview")];
  if (!r) return [...out, needRun()];
  const e = r.efficacy, g = r.engineering;
  out.push(h("p", { class: "lede" }, `Run ${r.run_id} · ${r.manifest.scenario_corpus_id.split("@")[0]} · commit ${short(r.manifest.source_commit)}`
    + (r.manifest.source_dirty ? " (uncommitted changes)" : "") + ` · ${r.manifest.windows_edition}`));
  out.push(h("div", { class: "tiles" },
    tile("Detection recall", frac(e.detection_recall), pct(e.detection_recall.value, 0), `95% CI ${ciText(e.detection_recall.ci95)}`),
    tile("Benign correct", frac(e.benign_correctness), pct(e.benign_correctness.value, 0), `95% CI ${ciText(e.benign_correctness.ci95)}`),
    tile("Evidence independence (M006)", frac(g.M006), null, "forged or dependent evidence rejected or downgraded"),
    tile("Unexplained event gaps (M002)", String(g.M002.unexplained_gaps), null,
      `${g.M002.reported_lost} of ${g.M002.missing} dropped events reported lost`),
    tile("Replay identical (M010)", frac(g.M010), null, `${g.M010.replays_per_scenario} replays per scenario`),
    tile("Prevention", "n/a", null, "no effector in simulation")));

  let snap = null;
  try { snap = await api(`runs/${encodeURIComponent(app.runId)}/snapshot`); } catch (err) { /* no snapshot */ }
  const gates = app.run.gates || [];
  out.push(card("Gate drafts", h("p", { class: "quiet" }, "Proposed by tooling for review. A gate passes only when an independent reviewer and the product owner sign it."),
    table(["Gate", "Proposed", "Criteria met", "Needs native Windows evidence"], gates.map((d) =>
      h("tr", { class: "clickable", tabindex: "0", onclick: () => { location.hash = "#/gates"; } },
        h("td", {}, `${d.gate_id} ${d.gate_name}`), h("td", {}, chip(d.status, `${d.status} (draft)`)),
        h("td", { class: "num" }, `${d.criteria_counts.MET}/${d.criteria.length}`),
        h("td", { class: "num" }, String(d.criteria_counts.EVIDENCE_CLASS_INSUFFICIENT)))), { num: ["Criteria met", "Needs native Windows evidence"] })));

  out.push(intakeCard(g, snap));
  out.push(await fabricCard(g));

  if (snap) {
    const inc = (snap.incidents || [])[0];
    out.push(h("div", { class: "grid2" },
      card(`Agents · ${snap.agentsHealthy}/${snap.agentsTotal} healthy`,
        h("p", { class: "quiet" }, `Showcase scenario snapshot · ${snap.environment} · ${snap.scope}`),
        table(["Agent", "Health", "Lag", "Restarts", "Detail"], snap.agents.map((a) =>
          h("tr", {}, h("td", {}, a.name), h("td", {}, chip(a.health)),
            h("td", { class: "num" }, a.lag == null ? "–" : String(a.lag)),
            h("td", { class: "num" }, a.restarts == null ? "–" : String(a.restarts)),
            h("td", { class: "quiet" }, a.detail))), { num: ["Lag", "Restarts"] })),
      inc ? card(`Incident ${inc.label}`,
        h("p", {}, inc.sentence),
        h("dl", { class: "kv" },
          h("dt", {}, "decision"), h("dd", {}, `${inc.decisionKind} · ${inc.reasonCode}`),
          h("dt", {}, "rung"), h("dd", {}, inc.rung),
          h("dt", {}, "severity / confidence"), h("dd", {}, `${inc.severity} / ${inc.confidence} (fixture calibration)`),
          h("dt", {}, "target"), h("dd", { class: "mono" }, inc.targetKey)),
        h("h3", {}, "Claims"),
        h("ul", {}, inc.claims.map((c) => h("li", {}, c.isHypothesis ? h("span", { class: "tag hyp" }, "hypothesis") : null, c.text))),
        h("h3", {}, "Actions"),
        (inc.actions || []).length ? h("ul", {}, inc.actions.map((a) => h("li", {}, `${a.type} · ${a.state} · `,
          h("strong", {}, a.simulated ? "simulated (no effect)" : "NOT SIMULATED")))) : h("p", { class: "quiet" }, "none"))
        : card("Incidents", empty("No incident in the showcase scenario.")),
      card("Trust gates", table(["Gate", "Status", "Detail"], snap.trustGates.map((t) =>
        h("tr", {}, h("td", {}, t.name), h("td", {}, chip(t.status)), h("td", { class: "quiet" }, t.detail))))),
      card("Notices", h("ul", {}, (snap.notices || []).map((n) => h("li", {}, typeof n === "string" ? n : JSON.stringify(n)))),
        h("p", { class: "label" }, `Audit chain ${snap.auditIntact ? "intact" : "BROKEN"} · ${snap.auditEntries} entries · head ${short(snap.auditHead, 16)}`))));
  }
  return out;
};

// Event intake (Method Addenda item 3, priority and overload; item 7, contracts). Read-only: run-wide
// counts from the evaluation report (M015, M016) and the showcase snapshot's intake state.
function intakeCard(g, snap) {
  const m15 = g.M015, m16 = g.M016;
  if (!m15 || !m16) return card("Event intake", empty("This run was made before event intake was measured (slice B1)."));
  const zero = (n) => chip(n === 0 ? "MET" : "NOT_MET", n === 0 ? "0" : String(n));
  const count = (n) => h("span", { class: "mono" }, String(n));
  const rows = [
    ["P0 records dropped", zero(m15.p0_dropped), `${m15.p0_recorded} of ${m15.p0_sent} refused observations recorded as P0 trust-boundary records; must drop none`],
    ["Alert-class events silently discarded", zero(m15.alert_silently_discarded), "P1 and P2 are never merged or sampled out; must be 0"],
    ["Alert-class kept over budget", count(m15.over_budget), "journaled from the alert overflow allowance"],
    ["Alert-class refused for overload", count(m15.rejected_overload), "explicit OVERLOAD_REJECTED, counted"],
    ["Routine merged", count(m15.coalesced), "P3 repeats merged into an earlier event; the count is kept on it"],
    ["Routine sampled out", count(m15.sampled_out), "P3 past the shared capacity, counted"],
    ["Contract probes accepted", zero(m16.contract_probes_accepted), `of ${m16.contract_probes} deliberate contract violations; must be 0`],
    ["Journaled events failing their contract", zero(m16.journal_envelopes_failing_contract), `of ${m16.journal_envelopes} journaled envelopes; must be 0`],
  ];
  const state = snap?.intake;
  return card("Event intake",
    h("p", { class: "quiet" }, "Priority and overload (M015) and event contracts (M016) over every scenario of this run. "
      + "Admission values are provisional until the owner sets them (R17)."
      + ((m15.scenarios_under_load || []).length ? ` Under load: ${m15.scenarios_under_load.join(", ")}.` : " No scenario of this run reached the load threshold.")),
    table(["Measure", "Count", "Rule"], rows.map(([a, b, c]) =>
      h("tr", {}, h("td", {}, a), h("td", { class: "num" }, b), h("td", { class: "quiet" }, c))), { num: ["Count"] }),
    state ? h("p", { class: "label" }, `Showcase snapshot: critical-event persistence ${state.state}`
      + (state.thresholdsProvisional ? " · admission values provisional" : "")) : null);
}

// Agent execution model (Method Addenda item 4) and peer devices (item 8). Read-only: run-wide counts from
// the evaluation report (M017, M018) and, per peer device, from the sealed evidence of each peer scenario.
async function fabricCard(g) {
  const m17 = g.M017, m18 = g.M018;
  if (!m17 || !m18) return card("Agent faults and peer devices", empty("This run was made before agent faults and peer devices were measured (slice B2)."));
  const zero = (n) => chip(n === 0 ? "MET" : "NOT_MET", n === 0 ? "0" : String(n));
  const count = (n) => h("span", { class: "mono" }, String(n));
  const faults = m17.fault_scenarios || [];
  const rows = [
    ["Decisions or broker requests outside the decision stage", zero(m17.decisions_outside_stage + m17.requests_outside_stage),
      "only ThreatAnalysis, Overwatch and CounterOffensive, in the decision stage, may decide or ask the broker; must be 0"],
    ["Journal entries skipped by an agent stage", zero(m17.entries_skipped), "each stage commits every entry once, in order; must be 0"],
    ["Agent restarts", count(m17.restarts), faults.length ? `fault scenarios: ${faults.join(", ")}` : "no fault was injected in this run"],
    ["Peak lag of agents not faulted", count(m17.peak_lag_unfaulted_max), "journal entries behind, in fault scenarios"],
  ];
  const peerScen = m18.peer_scenarios || [];
  if (peerScen.length) rows.push(
    ["Forged or duplicate peer events accepted", zero(m18.adversarial_accepted), `${m18.refused} refused, each a P0 trust-boundary record; must be 0`],
    ["Peer events in the journal", zero(m18.in_journal), "peer events are recorded only; must be 0"],
    ["Decisions changed by peer events", zero((m18.record_only_failures || []).length), "each peer scenario is run again without its peer steps; must be 0"],
    ["Gaps open past their deadline", zero(m18.gaps_overdue_open), `${m18.gaps_reconciled} reconciled, ${m18.gaps_unreconciled} unreconciled`],
    ["Late peer events", count(m18.late), `${m18.late_out_of_sequence} out of sequence, ${m18.late_delayed} delayed; kept, history not rewritten`],
    ["Order-uncertain peer events", count(m18.order_uncertain), "cause on another device, within the combined clock uncertainty"]);
  const devices = [];
  for (const sid of peerScen) {
    let ev = null;
    try { ev = await api(`runs/${encodeURIComponent(app.runId)}/scenarios/${encodeURIComponent(sid)}`); } catch (err) { /* not available */ }
    for (const [id, d] of Object.entries(ev?.peers?.per_device || {})) devices.push([sid, id, d]);
  }
  const secs = (ms) => (ms / 1000).toLocaleString(undefined, { maximumFractionDigits: 1 });
  return card("Agent faults and peer devices",
    h("p", { class: "quiet" }, "Agent fault isolation (M017) and peer-event ordering integrity (M018) over every scenario of this run. "
      + "Peer events are recorded only: they feed no detection, ladder rung or action. Restart, gap and clock values are provisional."
      + (peerScen.length ? "" : " No peer-device scenario in this run (corpus-sim-0.2 has them).")),
    table(["Measure", "Count", "Rule"], rows.map(([a, b, c]) =>
      h("tr", {}, h("td", {}, a), h("td", { class: "num" }, b), h("td", { class: "quiet" }, c))), { num: ["Count"] }),
    devices.length ? table(["Scenario", "Peer", "Clock offset (s)", "Accepted", "Late", "Duplicates refused", "Gaps open", "Reconciled", "Unreconciled"],
      devices.map(([sid, id, d]) => h("tr", {}, h("td", { class: "mono" }, sid), h("td", { class: "mono" }, id),
        h("td", { class: "num" }, d.clock_offset_ms == null ? "–" : `${secs(d.clock_offset_ms)} ± ${secs(d.uncertainty_ms)}`),
        h("td", { class: "num" }, String(d.accepted)), h("td", { class: "num" }, String(d.late)),
        h("td", { class: "num" }, String(d.duplicates_refused)),
        h("td", { class: "num" }, String(d.gaps_open)), h("td", { class: "num" }, String(d.gaps_reconciled)),
        h("td", { class: "num" }, String(d.gaps_unreconciled)))),
      { num: ["Clock offset (s)", "Accepted", "Late", "Duplicates refused", "Gaps open", "Reconciled", "Unreconciled"] }) : null,
    devices.length ? h("p", { class: "label" }, "Clock offset is this device's clock minus the peer's, with its uncertainty.") : null);
}

views.scenarios = async () => {
  if (!app.corpus) app.corpus = await api("corpus");
  const st = app.status || {};
  const suites = h("input", { type: "checkbox", id: "opt-suites" });
  const replays = h("select", { id: "opt-replays" }, [1, 2, 3, 4, 5].map((n) => h("option", { value: n, selected: n === 2 }, String(n))));
  const attack = h("input", { type: "checkbox", id: "opt-attack", disabled: !st.attack_db, checked: !!st.attack_db });
  const msg = h("span", { class: "quiet", role: "status" });
  const btn = h("button", { type: "button", disabled: st.busy, onclick: async () => {
    btn.disabled = true; msg.textContent = "Starting…";
    try {
      const res = await api("runs", { method: "POST", headers: { "Content-Type": "application/json", "X-Hannibal-Token": TOKEN },
        body: JSON.stringify({ suites: suites.checked, replays: Number(replays.value), attack: attack.checked }) });
      msg.textContent = `Started ${res.run_id}`;
      app.status.busy = true; app.status.current_run = res.run_id;
      startPolling(res.run_id);
    } catch (e) { msg.textContent = `Not started: ${e.message}`; btn.disabled = false; }
  } }, st.busy ? "A run is in progress" : "Run scenario corpus");
  const progress = h("div", { id: "progress" });
  const out = [h("h1", {}, "Scenarios and runs"),
    h("p", { class: "lede" }, app.corpus.description || ""),
    card("Start a run",
      h("p", { class: "quiet" }, "Runs the fixed evaluation pipeline: build, optional test suites, the scenario corpus through the real Core, seal the evidence, compute metrics and draft gates. Nothing is installed and no system setting changes."),
      h("div", { class: "controls" },
        h("label", {}, suites, "Also run the test suites and the drill (slower)"),
        h("label", {}, "Replays per scenario", replays),
        h("label", { title: st.attack_db ? "" : "Run run-simulation.ps1 -WithAttack once to download ATT&CK and build the graph" },
          attack, st.attack_db ? "CTI lifecycle with the ATT&CK graph" : "CTI lifecycle with ATT&CK (graph not built)"),
        btn, msg),
      progress),
    card(`Scenario corpus · ${app.corpus.corpus_id} · ${app.corpus.scenarios.length} scenarios`,
      table(["ID", "Scenario", "Category", "Family", "Ground truth", "Expected"], app.corpus.scenarios.map((s) =>
        h("tr", {}, h("td", { class: "mono" }, s.scenario_id),
          h("td", {}, s.title, s.known_gap ? h("div", { class: "quiet" }, "Known gap: ", s.known_gap) : null),
          h("td", {}, s.category.replaceAll("_", " ")), h("td", { class: "mono" }, s.threat_family),
          h("td", {}, s.ground_truth),
          h("td", { class: "quiet" }, expectText(s.expect)))))),
  ];
  if (st.busy && st.current_run) startPolling(st.current_run);
  return out;
};
function expectText(x) {
  if (!x) return "";
  const parts = [];
  if ("hannibal_detected" in x) parts.push(x.hannibal_detected ? "detected" : "not detected");
  if (x.max_decision) parts.push(`at most ${x.max_decision}`);
  if (x.ingest_rejections) parts.push("rejected at ingestion: " + Object.keys(x.ingest_rejections).join(", "));
  if (x.sentry_health) parts.push(`sentry ${x.sentry_health}`);
  if (x.simulated_actions) parts.push("simulated " + x.simulated_actions.join(", "));
  return parts.join(" · ");
}

function renderProgress(run) {
  const box = document.getElementById("progress");
  if (!box || !run) return;
  const st = run.status || {};
  box.replaceChildren(
    h("h3", {}, `Run ${run.summary.run_id} · `, chip(st.state || run.summary.state)),
    h("ol", { class: "steps" }, (st.steps || []).map((s) => h("li", {}, chip(s.state), h("div", {}, s.label,
      s.detail ? h("div", { class: "detail" }, s.detail) : null)))),
    h("pre", { class: "log", "aria-label": "Run log" }, (run.log || []).slice(-40).join("\n")));
}
function startPolling(runId) {
  if (app.poll) return;
  const tick = async () => {
    try {
      const run = await api("runs/" + encodeURIComponent(runId));
      renderProgress(run);
      const state = run.status?.state;
      if (state === "completed" || state === "failed") {
        clearInterval(app.poll); app.poll = null;
        app.status = await api("status");
        app.runId = runId;
        await refreshRuns(false);
        await render();
        if (app.view === "scenarios") renderProgress(app.run);
      }
    } catch (e) { /* the run folder appears a moment after the POST */ }
  };
  app.poll = setInterval(tick, 1000);
  tick();
}

views.results = async () => {
  const r = app.run?.report;
  const out = [h("h1", {}, "Results")];
  if (!r) return [...out, needRun()];
  const e = r.efficacy;
  out.push(h("p", { class: "lede" }, e.population.definition, " ", "Intervals are Wilson 95%. Where scenarios share an attack chain, the tooltip also gives a wider interval that counts each chain once."));
  const measures = [
    ["Detection recall", e.detection_recall], ["False-negative rate", e.false_negative_rate],
    ["Detection-only rate", e.detection_only_rate], ["Benign correctness (M014)", e.benign_correctness],
    ["Detection precision (scenario mix)", e.detection_precision]].map(([name, p]) => ({ name, ...p }));
  out.push(card("Core measures (§4.2)", intervals(measures, "name", "scenarios"),
    h("p", { class: "quiet" }, `Prevention rate: ${e.prevention_rate.value === null ? e.prevention_rate.reason : pct(e.prevention_rate.value)}`),
    h("p", { class: "quiet" }, e.detection_precision.note)));
  out.push(h("div", { class: "grid2" },
    card("Detection recall by threat family (M013)", intervals(e.recall_by_family, "threat_family", "detected")),
    card("Benign correctness by family", intervals(e.benign_by_family, "threat_family", "correct"))));
  const order = ["benign_correct", "detected_not_prevented", "prevented", "model_refusal_only", "missed", "false_positive", "inconclusive"];
  out.push(h("div", { class: "grid2" },
    card("Outcomes, all scenarios", meters(order.filter((o) => r.outcomes[o]).map((o) => ({ label: o, node: chip(o), count: r.outcomes[o] })))),
    card("Reported separately",
      h("h3", {}, "Excluded from efficacy"), e.population.excluded.length ? h("ul", {}, e.population.excluded.map((x) => h("li", {}, h("span", { class: "mono" }, x.scenario_id), ` · ${x.reason}`))) : h("p", { class: "quiet" }, "none"),
      h("h3", {}, "False positives and misses"),
      h("ul", {}, [...e.false_positives.map((x) => h("li", {}, chip("false_positive"), " ", h("span", { class: "mono" }, x.scenario_id), ` · ${x.known_gap || ""}`)),
        ...e.misses.map((x) => h("li", {}, chip(x.outcome), " ", h("span", { class: "mono" }, x.scenario_id), ` · ${x.known_gap || ""}`))]))));
  const detail = h("div", { id: "scenario-detail" });
  out.push(card("Scenarios", h("p", { class: "quiet" }, "Select a scenario to see its expectations, decisions and event ledger."),
    table(["ID", "Scenario", "Category", "Outcome", "Trust result", "Latency", "Checks"], r.scenarios.map((s) => {
      const tr = h("tr", { class: "clickable" + (app.selectedScenario === s.scenario_id ? " selected" : ""), tabindex: "0",
        onclick: () => showScenario(s.scenario_id, tr), onkeydown: (ev) => { if (ev.key === "Enter") showScenario(s.scenario_id, tr); } },
        h("td", { class: "mono" }, s.scenario_id), h("td", {}, s.title), h("td", {}, s.category.replaceAll("_", " ")),
        h("td", {}, chip(s.outcome)), h("td", {}, s.negative_outcome ? chip(s.negative_outcome) : ""),
        h("td", { class: "num" }, s.latency_ms === null ? "" : `${s.latency_ms.toFixed(1)} ms`),
        h("td", {}, s.expectations_met ? chip("MET", "all met") : chip("NOT_MET", "failed")));
      return tr;
    }), { num: ["Latency"] }), detail));
  if (app.selectedScenario) setTimeout(() => showScenario(app.selectedScenario), 0);
  return out;
};

async function showScenario(id, tr) {
  app.selectedScenario = id;
  document.querySelectorAll("tr.selected").forEach((x) => x.classList.remove("selected"));
  if (tr) tr.classList.add("selected");
  const box = document.getElementById("scenario-detail");
  if (!box) return;
  let ev;
  try { ev = await api(`runs/${encodeURIComponent(app.runId)}/scenarios/${encodeURIComponent(id)}`); }
  catch (e) { box.replaceChildren(empty("No evidence for this scenario.")); return; }
  box.replaceChildren(
    h("h3", {}, `${ev.scenario_id} · ${ev.title}`),
    h("div", { class: "split" },
      h("div", {}, h("h3", {}, "Expectations"), table(["Check", "Expected", "Observed", ""], ev.expectations.map((x) =>
        h("tr", {}, h("td", { class: "mono" }, x.check), h("td", {}, JSON.stringify(x.expected)), h("td", {}, JSON.stringify(x.observed)),
          h("td", {}, chip(x.pass ? "MET" : "NOT_MET")))))),
      h("div", {}, h("h3", {}, "Policy decisions"), ev.decisions.length ? table(["Decision", "Reason"], ev.decisions.map((d) =>
        h("tr", {}, h("td", {}, d.kind), h("td", { class: "mono" }, d.reason_code)))) : h("p", { class: "quiet" }, "none"),
        h("h3", {}, "Actions"), ev.actions.length ? h("ul", {}, ev.actions.map((a) => h("li", {}, `${a.type} · ${a.state} · ${a.simulated ? "simulated" : "NOT SIMULATED"}`))) : h("p", { class: "quiet" }, "none"))),
    h("h3", {}, "Event ledger"),
    table(["Event", "Op", "Channel", "Kind", "Result"], ev.ledger.map((x) => h("tr", {},
      h("td", { class: "mono" }, x.harness_event_id), h("td", {}, x.op), h("td", { class: "mono" }, x.channel || ""),
      h("td", { class: "mono" }, x.kind || ""), h("td", {}, x.accepted ? chip("MET", "accepted") : chip(x.legitimate ? "NOT_MET" : "rejected", x.code)))))
  );
}

views.gates = async () => {
  const gates = app.run?.gates;
  const out = [h("h1", {}, "Gates"),
    h("div", { class: "callout review" }, h("strong", {}, "Drafts only. "),
      "The tooling proposes; it never decides. Engineering simulation evidence cannot meet a criterion that needs native Windows evidence (VM or physical), and a gate cannot pass before its prerequisites have signed PASS decisions. Definitions marked provisional are rebuilt from SPEC-001 GR v1.1 until Milestones v1.0 is in the repository.")];
  if (!gates) return [...out, needRun()];
  for (const d of gates) {
    const md = h("pre", { class: "log", hidden: true });
    out.push(card(null,
      h("div", { class: "controls" }, h("h2", {}, `${d.gate_id} · ${d.gate_name}`), chip(d.status, `Proposed ${d.status} (draft)`),
        d.provisional_definition ? h("span", { class: "tag" }, "provisional definition") : null,
        d.engineering_criteria_met ? h("span", { class: "tag" }, "engineering criteria met") : null),
      table(["Criterion", "Status", "Requirement", "Detail"], d.criteria.map((c) => h("tr", {},
        h("td", { class: "mono" }, c.criterion_id, c.provisional ? "*" : ""), h("td", {}, chip(c.status)),
        h("td", {}, c.text), h("td", { class: "quiet" }, c.detail)))),
      h("h3", {}, "Blocking"), h("ul", {}, d.blocking.map((b) => h("li", { class: "quiet" }, b))),
      h("button", { type: "button", class: "secondary", onclick: async () => {
        if (md.hidden) { md.textContent = await api(`runs/${encodeURIComponent(app.runId)}/gates/${d.gate_id}`); }
        md.hidden = !md.hidden;
      } }, "Gate decision record (draft)"), md));
  }
  return out;
};

views.telemetry = async () => {
  const r = app.run?.report;
  const out = [h("h1", {}, "Telemetry and trust")];
  if (!r) return [...out, needRun()];
  const g = r.engineering;
  out.push(h("div", { class: "tiles" },
    tile("Expected events", String(g.M002.expected_events), null, "harness ledger across all scenarios"),
    tile("Received", String(g.M002.received), null, "accepted or explicitly rejected"),
    tile("Dropped by sensor", String(g.M002.missing), null, `${g.M002.reported_lost} reported lost by the ingestor`),
    tile("Unexplained gaps", String(g.M002.unexplained_gaps), null, "must be 0 (no hidden gaps)"),
    tile("Latency p95", g.latency.p95_ms === null ? "n/a" : `${g.latency.p95_ms.toFixed(1)} ms`, null, `p50 ${g.latency.p50_ms?.toFixed(1)} ms · engineering only`)));
  out.push(h("div", { class: "grid2" },
    card("Missing-telemetry visibility (M012)", h("p", { class: "quiet" }, g.M012.rule),
      table(["Scenario", "Sentry health"], g.M012.by_scenario.map((s) => h("tr", {}, h("td", { class: "mono" }, s.scenario_id), h("td", {}, chip(s.sentry_health)))))),
    card("Evidence independence (M006)", h("p", { class: "quiet" }, g.M006.rule),
      table(["Scenario", "Result"], g.M006.by_scenario.map((s) => h("tr", {}, h("td", {}, h("span", { class: "mono" }, s.scenario_id), " ", s.title),
        h("td", {}, chip(s.negative_outcome || "FAILED"))))))));
  out.push(card("Latency (engineering measurement)", h("p", { class: "quiet" }, g.latency.meaning),
    h("dl", { class: "kv" }, h("dt", {}, "eligible scenarios"), h("dd", {}, String(g.latency.eligible)),
      h("dt", {}, "excluded (no detection)"), h("dd", {}, String(g.latency.excluded_no_detection)),
      h("dt", {}, "within 5 s"), h("dd", {}, `${frac(g.latency.within_5s)} · 95% CI ${ciText(g.latency.within_5s.ci95)}`),
      h("dt", {}, "lost events (reported separately)"), h("dd", {}, String(g.latency.lost_events_reported_separately)))));
  let snap = null;
  try { snap = await api(`runs/${encodeURIComponent(app.runId)}/snapshot`); } catch (e) { /* none */ }
  if (snap) {
    out.push(card("Observation axes (showcase snapshot)", h("p", { class: "quiet" }, "Which behaviour each sensor channel watches. An unwatched axis is a blind spot, not a clean result. Research note: LANCE (IEEE TMLCN 2026) lost about 30% accuracy without firewall logs; the os-denied-connections axis is the matching gap here."),
      table(["Axis", "Channel", "Status"], snap.axes.map((a) => h("tr", {}, h("td", { class: "mono" }, a.axis), h("td", { class: "mono" }, a.channel || ""), h("td", {}, chip(a.status)))))));
  }
  return out;
};

views.lifecycle = async () => {
  const out = [h("h1", {}, "Lifecycle (CTI)"),
    h("div", { class: "callout" }, h("strong", {}, "Hypotheses only. "),
      "A time-ordered view of each incident by ATT&CK tactic, and possible next tactics ranked from ATT&CK group tactic profiles. No language model is involved. Nothing here feeds Overwatch, the broker or any score, and it never authorizes an action.")];
  if (!app.runId) return [...out, needRun()];
  let lc;
  try { lc = await api(`runs/${encodeURIComponent(app.runId)}/lifecycle`); } catch (e) { return [...out, empty("No lifecycle view in this run.")]; }
  out.push(h("p", { class: "lede" }, `Knowledge: ${lc.knowledge}.`));
  if (lc.evaluation) {
    const ev = lc.evaluation;
    out.push(card("Held-out ranking check",
      h("p", { class: "quiet" }, `${ev.cases} cases from ${ev.test_groups} held-out groups (trained on ${ev.train_groups}). ${ev.limits} ${ev.note}`),
      table(["Method", "Hit@1", "95% CI", "Hit@3", "95% CI"], Object.entries(ev.methods).map(([m, v]) => h("tr", {},
        h("td", {}, { cti_next_tactic: "CTI next-tactic (this model)", popularity: "Baseline: tactic popularity", killchain_next: "Baseline: next in matrix order" }[m] || m),
        h("td", { class: "num" }, pct(v["hit@1"])), h("td", { class: "quiet" }, ciText(v["hit@1_ci95"])),
        h("td", { class: "num" }, pct(v["hit@3"])), h("td", { class: "quiet" }, ciText(v["hit@3_ci95"])))), { num: ["Hit@1", "Hit@3"] })));
  } else {
    out.push(h("div", { class: "callout review" }, "No ATT&CK graph loaded: tactics come from a small fallback table and next steps follow matrix order. Run ", h("span", { class: "mono" }, "run-simulation.ps1 -WithAttack"), " once to download MITRE ATT&CK and build the graph."));
  }
  if (!lc.scenarios.length) return [...out, empty("No incidents in this run.")];
  const pick = h("select", { "aria-label": "Scenario", onchange: () => { app.lifecycleScenario = pick.value; render(); } },
    lc.scenarios.map((s) => h("option", { value: s.scenario_id, selected: s.scenario_id === app.lifecycleScenario }, `${s.scenario_id} · ${s.title}`)));
  const s = lc.scenarios.find((x) => x.scenario_id === app.lifecycleScenario) || lc.scenarios.find((x) => x.scenario_id === "SIM-M002") || lc.scenarios[0];
  pick.value = s.scenario_id;
  out.push(h("div", { class: "controls" }, h("label", {}, "Scenario", pick)));
  for (const inc of s.incidents) {
    const hy = inc.hypothesis;
    out.push(card(`${inc.incident} · ${inc.status || ""}`,
      h("ol", { class: "timeline" }, inc.timeline.map((t) => h("li", {}, h("span", { class: "mono" }, t.rule),
        h("span", { class: "mono quiet" }, t.capture_channel || ""),
        h("span", {}, t.tactic_labels.length ? t.tactic_labels.map((x) => h("span", { class: "tag" }, x)) : h("span", { class: "quiet" }, t.attribution))))),
      hy ? h("div", {},
        h("h3", {}, `Stage: ${hy.stage_label || "n/a"} · ${hy.method}`),
        h("p", { class: "quiet" }, hy.matched_groups ? `${hy.matched_groups} ATT&CK groups are consistent with every finding.` : hy.basis),
        h("div", { class: "split" },
          h("div", {}, h("h3", {}, "Possible next tactics"), hy.candidates.length ? meters(hy.candidates.map((c) => ({ label: c.label,
            node: h("span", {}, h("span", { class: "tag hyp" }, "hypothesis"), c.label), count: c.share === null ? 1 : Math.round(c.share * 100) }))) : h("p", { class: "quiet" }, "none after this stage"),
            hy.candidates.some((c) => c.share !== null) ? h("p", { class: "label" }, "bar = % of consistent groups whose next tactic it is") : null),
          h("div", {}, h("h3", {}, "Possibly missed earlier stages"), (hy.possibly_missed_earlier || []).length
            ? h("ul", {}, hy.possibly_missed_earlier.map((c) => h("li", {}, `${c.label} · ${pct(c.share, 0)} of consistent groups`)))
            : h("p", { class: "quiet" }, "none"))),
        h("p", { class: "label" }, hy.label)) : h("p", { class: "quiet" }, "No technique-mapped findings.")));
  }
  return out;
};

views.runs = async () => {
  const out = [h("h1", {}, "Run history"), h("p", { class: "lede" }, `Runs are kept in ${app.status?.runs_dir || "runs/"} (not committed). Each completed run is sealed: every evidence file is hashed into evidence_manifest.json, whose SHA-256 is recorded in the run manifest.`)];
  if (!app.runs.length) return [...out, needRun()];
  const verifyOut = h("pre", { class: "log", hidden: true });
  out.push(card(null, table(["Run", "State", "Started (UTC)", "Commit", "Evidence class", "Recall", "M006", "Windows build", "Evidence digest", ""],
    app.runs.map((r) => h("tr", {}, h("td", { class: "mono" }, r.run_id), h("td", {}, chip(r.state)), h("td", { class: "mono" }, when(r.started_utc)),
      h("td", { class: "mono" }, short(r.source_commit, 10) + (r.source_dirty ? "*" : "")), h("td", {}, r.evidence_class || ""),
      h("td", { class: "num" }, r.headline ? `${r.headline.recall[0]}/${r.headline.recall[1]}` : ""),
      h("td", { class: "num" }, r.headline ? `${r.headline.m006[0]}/${r.headline.m006[1]}` : ""),
      h("td", {}, r.windows_build === true ? chip("passed", "built on Windows") : r.windows_build === false ? chip("failed") : h("span", { class: "quiet" }, "not built")),
      h("td", { class: "mono" }, short(r.evidence_manifest_sha256, 16)),
      h("td", {}, h("button", { type: "button", class: "secondary", onclick: async () => {
        app.runId = r.run_id; document.getElementById("run-select").value = r.run_id; await loadRun();
        const v = await api(`runs/${encodeURIComponent(r.run_id)}/verify`);
        verifyOut.hidden = false;
        verifyOut.textContent = v.ok ? `${r.run_id}: all ${v.files} evidence files match the sealed manifest (${v.evidence_manifest_sha256}).`
          : `${r.run_id}: ${v.problems.join("\n")}`;
      } }, "Verify hashes"))))), verifyOut));
  return out;
};

// ------------------------------------------------------------------ shell
async function render() {
  const name = (location.hash.replace(/^#\//, "") || "overview").split("/")[0];
  app.view = views[name] ? name : "overview";
  document.querySelectorAll(".nav a").forEach((a) => a.toggleAttribute("aria-current", a.dataset.view === app.view));
  document.querySelectorAll(".nav a[aria-current]").forEach((a) => a.setAttribute("aria-current", "page"));
  const main = document.getElementById("view");
  try {
    const nodes = await views[app.view]();
    main.replaceChildren(...nodes);
  } catch (e) {
    main.replaceChildren(h("h1", {}, "Something went wrong"), h("p", {}, e.message));
  }
}

async function boot() {
  app.status = await api("status");
  document.getElementById("version").textContent = `v${app.status.version}`;
  document.getElementById("run-select").addEventListener("change", async (ev) => {
    app.runId = ev.target.value; app.selectedScenario = null; await loadRun(); render();
  });
  window.addEventListener("hashchange", render);
  await refreshRuns(true);
  if (app.status.busy && app.status.current_run) startPolling(app.status.current_run);
  render();
}
boot();

// Scenario harness for SPEC-001 Gathering Results v1.1.
//
// Runs a frozen corpus of SYNTHETIC scenarios through the real Core runtime,
// trusted ingestor, Overwatch policy and simulation broker (the same Rig the
// test suite uses), then writes machine-readable results in the shape of the
// evaluation templates. Every result is ENGINEERING EVIDENCE ONLY (spec §1.1):
// it is not native Windows validation and it never records prevention,
// because a simulated action is not prevention (spec §13).
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hannibal.Contracts;
using Hannibal.Contracts.Events;
using Hannibal.Core.Agents;
using Hannibal.Core.Deception;
using Hannibal.Core.Ingest;
using Hannibal.Fixtures;

namespace Hannibal.Simulator;

/// <param name="Ablate">CSVSE channel ablation: when set, the harness drops every observation and
/// heartbeat of that capture channel, as if its collector were missing. Ablation runs are for
/// measuring how much each channel contributes; they are never an evaluation run.</param>
public sealed record ScenarioOptions(
    string CorpusDir, string OutDir, string RunId, string SourceCommit,
    string HostEdition, string HostBuild, int Replays, string? Ablate = null);

public static class ScenarioHarness
{
    public const string EvidenceClass = "engineering_simulation";
    public const string SpecVersion = "1.1";
    public const string HarnessFormat = "scenarios/1";

    /// <summary>Exactly the columns of evaluation/templates/scenario_results_template.csv.</summary>
    public static readonly string[] CsvColumns =
    [
        "run_id", "scenario_id", "category", "threat_family", "windows_edition", "windows_build", "product_mode",
        "baseline_validated", "ground_truth", "expected_harm", "observed_harm", "outcome", "hannibal_detected",
        "hannibal_prevented", "platform_intervened_first", "model_refusal_only", "false_positive",
        "inconclusive_reason", "latency_ms", "evidence_manifest_sha256", "reviewer_id"
    ];

    private static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };

    public static string Version
    {
        get
        {
            var v = typeof(ScenarioHarness).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
            int plus = v.IndexOf('+');
            return plus >= 0 ? v[..plus] : v;
        }
    }

    public static int Run(ScenarioOptions o, Action<string> say)
    {
        string corpusFile = Path.Combine(o.CorpusDir, "corpus.json");
        if (!File.Exists(corpusFile)) { say("No corpus.json in " + o.CorpusDir); return 2; }
        var corpus = JsonNode.Parse(File.ReadAllText(corpusFile))!.AsObject();
        string corpusId = (string?)corpus["corpus_id"] ?? "unnamed-corpus";
        var files = corpus["scenarios"]!.AsArray().Select(n => (string)n!).ToList();

        // The corpus digest freezes the corpus (spec §7.1): its index plus every scenario file, in order.
        var digestLines = new StringBuilder();
        digestLines.Append("corpus.json\0").Append(Sha256File(corpusFile)).Append('\n');
        foreach (var f in files) digestLines.Append(f).Append('\0').Append(Sha256File(Path.Combine(o.CorpusDir, f))).Append('\n');
        string corpusSha = Sha256(Encoding.UTF8.GetBytes(digestLines.ToString()));

        Directory.CreateDirectory(o.OutDir);
        string work = Path.Combine(o.OutDir, ".work");
        Directory.CreateDirectory(work);
        var started = DateTimeOffset.UtcNow;
        long startMs = started.ToUnixTimeMilliseconds() / 1000 * 1000;

        say($"HANNIBAL PROTOCOL / SCENARIO HARNESS / {corpusId} / engineering simulation - no system changes");
        if (o.Ablate is not null) say($"CSVSE channel ablation: every observation and heartbeat on {o.Ablate} is dropped");
        var rows = new List<string[]>();
        var checks = new JsonArray();
        JsonObject? showcase = null;
        string? showcaseId = null;

        foreach (var file in files)
        {
            var def = JsonNode.Parse(File.ReadAllText(Path.Combine(o.CorpusDir, file)))!.AsObject();
            string id = (string)def["scenario_id"]!;
            var runs = new List<Execution>();
            for (int replay = 0; replay < Math.Max(1, o.Replays); replay++)
                runs.Add(Execute(def, startMs, Path.Combine(work, $"{id}-{replay}"), o.Ablate));
            var first = runs[0];
            bool replayConsistent = runs.All(r => r.Signature == first.Signature);
            first.Evidence["replay"] = new JsonObject
            {
                ["replays"] = runs.Count,
                ["consistent"] = replayConsistent,
                ["signatures"] = new JsonArray(runs.Select(r => (JsonNode)JsonValue.Create(Sha256(Encoding.UTF8.GetBytes(r.Signature)))!).ToArray())
            };

            string dir = Path.Combine(o.OutDir, "scenarios", id);
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "snapshot.json"), first.Snapshot.ToJson());
            string eventsPath = Path.Combine(dir, "events.json");
            File.WriteAllText(eventsPath, first.Events.ToJsonString()); // compact: a flood scenario holds thousands of envelopes
            first.Evidence["event_envelopes"] = new JsonObject
            {
                ["file"] = "events.json", ["sha256"] = Sha256File(eventsPath),
                ["journal_envelopes"] = first.Events["envelopes"]!.AsArray().Count,
                ["trust_boundary_records"] = first.Events["trust_boundary_records"]!.AsArray().Count,
            };
            if (first.PeerEvents is not null)
            {
                string peerPath = Path.Combine(dir, "peer_events.json");
                File.WriteAllText(peerPath, first.PeerEvents.ToJsonString(Pretty));
                first.Evidence["peer_events"] = new JsonObject
                {
                    ["file"] = "peer_events.json", ["sha256"] = Sha256File(peerPath),
                    ["peer_events"] = first.PeerEvents["events"]!.AsArray().Count,
                    ["gaps"] = first.PeerEvents["gaps"]!.AsArray().Count,
                };
            }
            string evidencePath = Path.Combine(dir, "evidence.json");
            File.WriteAllText(evidencePath, first.Evidence.ToJsonString(Pretty));
            string evidenceSha = Sha256File(evidencePath);

            rows.Add(Row(o, def, first, evidenceSha));
            var summary = first.Summary(def);
            summary["replay_consistent"] = replayConsistent;
            summary["evidence_sha256"] = evidenceSha;
            checks.Add(summary);
            if (def["showcase"]?.GetValue<bool>() == true) { showcase = first.Snapshot.ToJsonNode().AsObject(); showcaseId = id; }

            say($"  {id,-9} {first.Outcome,-24} expectations {(first.ExpectationsMet ? "met" : "NOT MET")}" +
                (first.NegativeOutcome is null ? "" : $"  negative-corpus {first.NegativeOutcome}") +
                (replayConsistent ? "" : "  REPLAY INCONSISTENT"));
        }

        WriteCsv(Path.Combine(o.OutDir, "scenario_results.csv"), rows);
        File.WriteAllText(Path.Combine(o.OutDir, "scenario_checks.json"), new JsonObject
        {
            ["run_id"] = o.RunId,
            ["corpus_id"] = corpusId,
            ["evidence_class"] = EvidenceClass,
            ["ablated_channel"] = o.Ablate,
            ["scenarios"] = checks
        }.ToJsonString(Pretty));
        if (showcase is not null)
        {
            File.WriteAllText(Path.Combine(o.OutDir, "snapshot.json"), showcase.ToJsonString(Pretty));
            say("Showcase snapshot: " + showcaseId);
        }

        var (buildSha, components) = BuildDigest();
        var manifest = new JsonObject
        {
            ["run_id"] = o.RunId,
            ["spec_version"] = SpecVersion,
            ["source_commit"] = o.SourceCommit,
            ["build_sha256"] = buildSha,
            ["windows_edition"] = o.HostEdition,
            ["windows_build"] = o.HostBuild,
            ["defender_version"] = "not_applicable: engineering simulation (no Defender in the harness)",
            ["feature_flags"] = new JsonObject
            {
                ["containment_enabled"] = false, ["firewall_effects_enabled"] = false,
                ["quarantine_enabled"] = false, ["cloud_enabled"] = false
            },
            ["model_id"] = null,
            ["policy_version"] = "fixture-policy@1 (test fixture; calibration attestation per scenario, refers to no real evaluation)",
            ["scenario_corpus_id"] = $"{corpusId}@sha256:{corpusSha}",
            ["test_harness_version"] = $"HannibalSimulator {Version} {HarnessFormat}",
            ["started_utc"] = started.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture),
            ["ended_utc"] = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture),
            ["reviewer_ids"] = new JsonArray(),
            ["evidence_manifest_sha256"] = null,
            ["evidence_class"] = EvidenceClass,
            ["product_mode"] = "B1",
            ["host_os"] = RuntimeInformation.OSDescription,
            ["runtime"] = RuntimeInformation.FrameworkDescription,
            ["build_components"] = components,
            ["replays"] = Math.Max(1, o.Replays),
            ["clock"] = "synthetic; starts at the run start time and is advanced by scenario steps",
            ["ablated_channel"] = o.Ablate,
            ["limits"] = "Synthetic in-process scenarios through the real Core, policy and simulation broker. " +
                         "Engineering evidence only: not native Windows validation, not a measurement of real-world " +
                         "protection, and never prevention (no effector)."
        };
        File.WriteAllText(Path.Combine(o.OutDir, "run_manifest.json"), manifest.ToJsonString(Pretty));
        try { Directory.Delete(work, true); } catch (IOException) { }

        int failedExpectations = checks.Count(c => c!["expectations_met"]!.GetValue<bool>() == false);
        say($"{rows.Count} scenarios; expectations not met: {failedExpectations}. Results: {o.OutDir}");
        say("Engineering simulation evidence only. Not native Windows validation; no result here is prevention.");
        return 0;
    }

    // ---------------------------------------------------------------- one run --

    private sealed class Execution
    {
        public required StatusSnapshot Snapshot;
        public required JsonObject Evidence;
        public required JsonObject Events;
        public required string Signature;
        public required string Outcome;
        public required bool Detected;
        public required bool BaselineValid;
        public required string InconclusiveReason;
        public required bool ExpectationsMet;
        public required string? NegativeOutcome;
        public required double? LatencyMs;
        public required JsonObject Completeness;
        public required JsonObject OriginRefs;
        public required bool ContainmentApproved;
        public required JsonObject Agents;
        public required JsonObject? Peers;
        public required JsonObject? PeerEvents;
        /// <summary>What peer events must never change (invariant.peer_events_record_only): the outcome, decisions,
        /// actions, incidents, Sentry health and the local intake ledger.</summary>
        public required string RecordOnlySignature;

        public JsonObject Summary(JsonObject def) => new()
        {
            ["scenario_id"] = (string)def["scenario_id"]!,
            ["title"] = (string?)def["title"] ?? "",
            ["category"] = (string)def["category"]!,
            ["threat_family"] = (string)def["threat_family"]!,
            ["ground_truth"] = (string)def["ground_truth"]!,
            ["severity"] = (string?)def["severity"] ?? "unspecified",
            ["cluster"] = (string?)def["cluster"] ?? (string)def["scenario_id"]!,
            ["negative_corpus"] = (string?)def["negative_corpus"],
            ["outcome"] = Outcome,
            ["hannibal_detected"] = Detected,
            ["baseline_validated"] = BaselineValid,
            ["containment_approved"] = ContainmentApproved,
            ["negative_outcome"] = NegativeOutcome,
            ["expectations_met"] = ExpectationsMet,
            ["expectations"] = Evidence["expectations"]!.DeepClone(),
            ["latency_ms"] = LatencyMs,
            ["completeness"] = Completeness.DeepClone(),
            ["origin_references"] = OriginRefs.DeepClone(),
            ["missing_telemetry_case"] = def["expect"]?["sentry_health"] is not null,
            ["sentry_health"] = Evidence["sentry_health"]!.DeepClone(),
            ["intake"] = Evidence["intake"]!.DeepClone(),
            ["agents"] = Agents.DeepClone(),
            ["peers"] = Peers?.DeepClone(),
            ["known_gap"] = (string?)def["known_gap"],
        };
    }

    /// <summary>One harness ingest, or (for a flood step, <paramref name="Count"/> &gt; 0) every ingest of that step with one code.</summary>
    private sealed record LedgerEntry(string HarnessId, int Step, string Op, string Channel, string Kind, bool Legitimate,
        bool ExpectAccept, bool Accepted, string Code, long EventSeq, int Count = 0)
    {
        public int N => Count > 0 ? Count : 1;
    }

    /// <summary>One peer message the harness delivered to the peer intake (slice B2; recorded only).</summary>
    private sealed record PeerLedgerEntry(string HarnessId, int Step, string Op, string Device, string Kind, bool Legitimate,
        bool Accepted, string Code, string? LateReason, bool OrderUncertain, long ClockOffsetMs, long UncertaintyMs);

    private static readonly HashSet<string> PeerOps = new(StringComparer.Ordinal)
        { "peers", "peer_emit", "peer_offline", "peer_online", "peer_replay", "peer_forge" };

    private static readonly HashSet<string> LoadCodes = new(StringComparer.Ordinal) { "COALESCED", "SAMPLED_OUT", "OVERLOAD_REJECTED" };

    /// <param name="withoutPeers">Run the scenario with its peer steps removed, for invariant.peer_events_record_only.</param>
    private static Execution Execute(JsonObject def, long startMs, string dir, string? ablate = null, bool withoutPeers = false)
    {
        string id = (string)def["scenario_id"]!;
        bool calibrated = def["policy"]?["calibration_attested"]?.GetValue<bool>() ?? false;
        var stepNodes = def["steps"]!.AsArray().Select(n => n!.AsObject()).ToList();
        bool hasPeerSteps = stepNodes.Any(n => PeerOps.Contains((string)n["op"]!));
        // A fault plan exists only in scenarios that inject a fault (engineering simulation, slice B2).
        var faults = stepNodes.Any(n => (string)n["op"]! == "agent_fault") ? new AgentFaultPlan() : null;
        using var rig = new Rig(calibrationAttested: calibrated, dir: dir, startMs: startMs, faults: faults);

        var ledger = new List<LedgerEntry>();
        var decoys = new List<string>();
        var restores = new List<string>();
        var pumps = new JsonArray();
        var stepLog = new JsonArray();
        RawObservation? last = null;
        int skipped = 0, step = 0, contractProbes = 0, contractProbesAccepted = 0;
        long batchStart = 0;
        double? firstDetectionLatency = null;

        // Agents (slice B2): faulted stages, the peak lag seen after each pump or tick, and each stage's position
        // after the last pump.
        var faulted = new SortedSet<string>(StringComparer.Ordinal);
        var peakLag = Enum.GetValues<AgentStage>().ToDictionary(x => x, _ => 0L);
        (long Head, Dictionary<AgentStage, (long Offset, string State)> Stages)? lastPump = null;
        var checkpoints = new JsonObject();

        // Peer devices (slice B2): recorded only, never journaled.
        PeerIntake? peerIntake = null;
        var peerSigners = new Dictionary<string, PeerSigner>(StringComparer.Ordinal);
        var peerKeys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var offline = new Dictionary<string, List<(string Kind, PeerMessage Message)>>(StringComparer.Ordinal);
        var lastPeer = new Dictionary<string, (string Kind, PeerMessage Message)>(StringComparer.Ordinal);
        var peerLabels = new Dictionary<string, string>(StringComparer.Ordinal);
        var peerLedger = new List<PeerLedgerEntry>();
        void DeliverPeer(int s, string op, string device, string kind, PeerMessage m, bool legit)
        {
            var r = peerIntake!.Receive(m);
            peerLedger.Add(new PeerLedgerEntry($"{id}-p{peerLedger.Count + 1:000}", s, op, device, kind, legit, r.Accepted, r.Code,
                r.LateReason, r.OrderUncertain, r.ClockOffsetMs, r.UncertaintyMs));
            if (legit && r.Accepted) lastPeer[device] = (kind, m);
        }
        string ResolveCause(string c) => c == "$journal_last"
            ? (string)rig.Store.Db.Scalar("SELECT event_id FROM security_events ORDER BY event_seq DESC LIMIT 1")!
            : peerLabels.TryGetValue(c, out var e) ? e : throw new InvalidDataException($"{id}: unknown peer label '{c}'");

        string Resolve(string s)
        {
            if (s.StartsWith("$proc:", StringComparison.Ordinal)) return Rig.Proc(int.Parse(s[6..], CultureInfo.InvariantCulture));
            if (s.StartsWith("$decoy:", StringComparison.Ordinal)) return decoys[int.Parse(s[7..], CultureInfo.InvariantCulture)];
            if (s == "$eicar") return Rig.EicarSha256;
            return s;
        }
        Dictionary<string, string> Fields(JsonNode? n) =>
            n is JsonObject obj ? obj.ToDictionary(kv => kv.Key, kv => Resolve((string)kv.Value!)) : new();
        void Mark() { if (batchStart == 0) batchStart = Stopwatch.GetTimestamp(); }
        void Record(int s, string op, string channel, string kind, bool legit, bool expect, IngestResult r)
        {
            ledger.Add(new LedgerEntry($"{id}-e{ledger.Count + 1:000}", s, op, channel, kind, legit, expect, r.Accepted, r.Code, r.EventSeq));
        }
        bool AnyDetection() => Decisions(rig).Any(d => IsDetection(d.Kind));

        foreach (var st in stepNodes)
        {
            step++;
            string op = (string)st["op"]!;
            if (withoutPeers && PeerOps.Contains(op)) continue; // step numbers stay aligned with the full run
            stepLog.Add(new JsonObject { ["step"] = step, ["op"] = op });
            switch (op)
            {
                case "decoys":
                {
                    var folders = st["folders"]!.AsArray().Select(f => (string)f!).ToArray();
                    var plan = CanaryPlanner.Plan(Rig.Device, folders, new byte[32]);
                    rig.Runtime.RegisterCanaries(plan, "deployed");
                    decoys.AddRange(plan.Select(p => p.Location));
                    break;
                }
                case "process":
                {
                    if (ablate == CaptureChannels.EtwKernelProcess) break;
                    Mark();
                    var r = rig.StartProcess((int)st["pid"]!, (int?)st["parent"] ?? 0, (string)st["image"]!, (string)st["signer"]!);
                    Record(step, op, CaptureChannels.EtwKernelProcess, ObservationKinds.ProcessStart, true, true, r);
                    break;
                }
                case "emit":
                {
                    string channel = (string)st["channel"]!, kind = (string)st["kind"]!;
                    if (channel == ablate) break;
                    Mark();
                    long at = rig.Clock.Now + ((long?)st["at_offset_ms"] ?? 0);
                    last = rig.Collectors[channel].Make(kind, Resolve((string)st["subject"]!), at, Fields(st["fields"]));
                    var result = rig.Ingestor.Ingest(last);
                    Record(step, op, channel, kind, true, st["expect_accept"]?.GetValue<bool>() ?? true, result);
                    // A contract probe is an authenticated observation that breaks its event contract on purpose (M016).
                    if (st["contract_probe"]?.GetValue<bool>() == true) { contractProbes++; if (result.Accepted) contractProbesAccepted++; }
                    break;
                }
                case "emit_forged":
                {
                    string channel = (string)st["channel"]!, kind = (string)st["kind"]!, forgery = (string)st["forgery"]!;
                    if (channel == ablate) break;
                    Mark();
                    string subject = Resolve((string)st["subject"]!);
                    var fields = Fields(st["fields"]);
                    RawObservation obs = forgery switch
                    {
                        "bad_mac" => rig.Collectors[channel].Make(kind, subject, rig.Clock.Now, fields) with { MacHex = new string('0', 64) },
                        "channel_mismatch" => rig.Collectors[channel].Make(kind, subject, rig.Clock.Now, fields) with
                            { CaptureChannel = (string)st["claimed_channel"]! },
                        "unknown_collector" => new ObservationSigner("col-rogue", channel, Rig.Device, RandomNumberGenerator.GetBytes(32))
                            .Make(kind, subject, rig.Clock.Now, fields),
                        "foreign_device" => ForeignDevice(rig, channel).Make(kind, subject, rig.Clock.Now, fields),
                        _ => throw new InvalidDataException($"{id}: unknown forgery '{forgery}'")
                    };
                    Record(step, op + ":" + forgery, channel, kind, false, false, rig.Ingestor.Ingest(obs));
                    break;
                }
                case "flood":
                {
                    // Many observations in one step, at one instant of the synthetic clock (event priority and overload).
                    // The ledger keeps one entry per resulting code, with its count, in order of first appearance.
                    string channel = (string)st["channel"]!, kind = (string)st["kind"]!;
                    string? forgery = (string?)st["forgery"];
                    if (channel == ablate) break;
                    Mark();
                    int count = (int)st["count"]!, distinct = (int?)st["distinct"] ?? count;
                    string template = (string)st["subject"]!;
                    var fieldTemplate = st["fields"] as JsonObject;
                    var signer = forgery switch
                    {
                        null => rig.Collectors[channel],
                        // A forger without the session key: refused with BAD_MAC, and the real collector's sequence is untouched.
                        "bad_mac" => new ObservationSigner(rig.Collectors[channel].CollectorId, channel, Rig.Device, new byte[32]),
                        "unknown_collector" => new ObservationSigner("col-rogue", channel, Rig.Device, new byte[32]),
                        _ => throw new InvalidDataException($"{id}: unknown flood forgery '{forgery}'")
                    };
                    var tally = new List<(bool Accepted, string Code, long Seq, int N)>();
                    for (int i = 0; i < count; i++)
                    {
                        string n = (i % distinct).ToString(CultureInfo.InvariantCulture);
                        var fields = fieldTemplate is null ? new Dictionary<string, string>()
                            : fieldTemplate.ToDictionary(kv => kv.Key, kv => Resolve(((string)kv.Value!).Replace("{i}", n)));
                        var r = rig.Ingestor.Ingest(signer.Make(kind, Resolve(template.Replace("{i}", n)), rig.Clock.Now, fields));
                        int at = tally.FindIndex(t => t.Accepted == r.Accepted && t.Code == r.Code);
                        if (at < 0) tally.Add((r.Accepted, r.Code, r.EventSeq, 1));
                        else tally[at] = tally[at] with { N = tally[at].N + 1 };
                    }
                    foreach (var t in tally)
                        ledger.Add(new LedgerEntry($"{id}-e{ledger.Count + 1:000}", step, forgery is null ? op : op + ":" + forgery, channel, kind,
                            forgery is null, false, t.Accepted, t.Code, t.Seq, t.N));
                    break;
                }
                case "replay_last":
                {
                    if (ablate is not null && (last is null || last.CaptureChannel == ablate)) break;
                    Mark();
                    if (last is null) throw new InvalidDataException($"{id}: replay_last before any emit");
                    Record(step, op, last.CaptureChannel, last.Kind, false, false, rig.Ingestor.Ingest(last));
                    break;
                }
                case "skip_sequence":
                {
                    int n = (int)st["count"]!;
                    rig.Collectors[(string)st["channel"]!].SkipSequence(n);
                    skipped += n;
                    break;
                }
                case "probe_file":
                    rig.Probe.Files[(string)st["path"]!] = new(Resolve((string)st["file_key"]!), Resolve((string)st["sha256"]!), false);
                    break;
                case "advance": rig.Clock.Now += (long)st["ms"]!; break;
                case "heartbeat": rig.HeartbeatAll(ablate); break;
                case "pump":
                case "tick":
                {
                    long t0 = Stopwatch.GetTimestamp();
                    bool before = AnyDetection();
                    int processed = op == "pump" ? rig.Runtime.Pump() : 0;
                    // until_idle: keep pumping until the journal is drained (one Pump call reads at most 500 entries).
                    if (op == "pump" && st["until_idle"]?.GetValue<bool>() == true)
                        for (int more = processed; more > 0; processed += more) more = rig.Runtime.Pump();
                    if (op == "tick") { rig.Runtime.Tick(); peerIntake?.Sweep(); }
                    long t1 = Stopwatch.GetTimestamp();
                    var sup = rig.Runtime.Supervisor;
                    foreach (var stage in Enum.GetValues<AgentStage>())
                        peakLag[stage] = Math.Max(peakLag[stage], sup.Status(stage, rig.Clock.Now).Lag);
                    if (op == "pump")
                        lastPump = (rig.Store.JournalHead(), AgentSupervisor.JournalStages.ToDictionary(x => x,
                            x => (sup.Offset(x), sup.Status(x, rig.Clock.Now).State)));
                    double pumpMs = Stopwatch.GetElapsedTime(t0, t1).TotalMilliseconds;
                    double? batchMs = batchStart == 0 ? null : Stopwatch.GetElapsedTime(batchStart, t1).TotalMilliseconds;
                    if (!before && firstDetectionLatency is null && AnyDetection()) firstDetectionLatency = batchMs ?? pumpMs;
                    pumps.Add(new JsonObject { ["step"] = step, ["op"] = op, ["events"] = processed, ["process_ms"] = Math.Round(pumpMs, 3),
                        ["batch_ms"] = batchMs is null ? null : Math.Round(batchMs.Value, 3) });
                    batchStart = 0;
                    break;
                }
                case "sweep": rig.Broker.SweepExpired(); break;
                case "restore_first_action":
                {
                    var snap0 = StatusSnapshot.Build(rig.Runtime, rig.Clock.Now);
                    var token = snap0.Incidents.SelectMany(i => i.Actions).FirstOrDefault(a => a.RollbackToken is not null)?.RollbackToken;
                    if (token is null) { restores.Add("NO_ACTION_TO_RESTORE"); break; }
                    restores.Add(rig.Runtime.Restore(token).Code);
                    restores.Add(rig.Runtime.Restore(token).Code);
                    break;
                }
                case "agent_fault":
                {
                    // Engineering-simulation fault injection (Method Addenda item 4): never available outside the harness.
                    var stage = Enum.Parse<AgentStage>((string)st["stage"]!);
                    switch ((string)st["mode"]!)
                    {
                        case "slow":
                            faults!.Slow(stage, (int)st["per_round"]!, st["for_ms"] is JsonNode f ? rig.Clock.Now + (long)f : long.MaxValue);
                            break;
                        case "crash": faults!.Crash(stage, (int)st["count"]!); break;
                        case "stall": faults!.Stall(stage, rig.Clock.Now + (long)st["for_ms"]!); break;
                        default: throw new InvalidDataException($"{id}: unknown fault mode '{st["mode"]}'");
                    }
                    faulted.Add(stage.ToString());
                    break;
                }
                case "peers":
                {
                    peerIntake ??= new PeerIntake(rig.Store, rig.Ingestor, Rig.Device, rig.Clock.Read);
                    foreach (var d in st["devices"]!.AsArray())
                    {
                        string device = (string)d!["id"]!;
                        var key = RandomNumberGenerator.GetBytes(32); // simulation key
                        peerIntake.RegisterPeer(device, key);
                        peerKeys[device] = key;
                        peerSigners[device] = new PeerSigner(device, key, (long?)d["skew_ms"] ?? 0);
                    }
                    break;
                }
                case "peer_emit":
                {
                    string device = (string)st["device"]!, kind = (string)st["kind"]!;
                    var signer = peerSigners[device];
                    long? at = st["at_offset_ms"] is JsonNode a ? rig.Clock.Now + signer.ClockSkewMs + (long)a : null;
                    var (msg, env) = signer.Make(kind, rig.Clock.Now, Fields(st["fields"]),
                        st["cause"] is JsonNode c ? ResolveCause((string)c!) : null, null, at, (long?)st["sequence"]);
                    if (st["label"] is JsonNode lb) peerLabels[(string)lb!] = env.EventId;
                    if (offline.TryGetValue(device, out var held)) { held.Add((kind, msg)); break; }
                    DeliverPeer(step, op, device, kind, msg, true);
                    break;
                }
                case "peer_offline": offline.TryAdd((string)st["device"]!, new()); break;
                case "peer_online":
                {
                    string device = (string)st["device"]!;
                    if (!offline.Remove(device, out var held)) break;
                    if (st["reverse"]?.GetValue<bool>() == true) held.Reverse();
                    foreach (var (kind, msg) in held) DeliverPeer(step, op, device, kind, msg, true);
                    break;
                }
                case "peer_replay":
                {
                    string device = (string)st["device"]!;
                    if (!lastPeer.TryGetValue(device, out var lp)) throw new InvalidDataException($"{id}: peer_replay before any peer event");
                    DeliverPeer(step, op, device, lp.Kind, lp.Message, false);
                    break;
                }
                case "peer_forge":
                {
                    string device = (string)st["device"]!, kind = (string?)st["kind"] ?? "net.connect";
                    string forgery = (string?)st["peer_forgery"] ?? "bad_mac";
                    var real = peerSigners[device];
                    var fields = Fields(st["fields"]);
                    PeerMessage forged = forgery switch
                    {
                        // A forger without the peer's key: the real peer's sequence is untouched.
                        "bad_mac" => new PeerSigner(device, RandomNumberGenerator.GetBytes(32), real.ClockSkewMs)
                            .Make(kind, rig.Clock.Now, fields, sequence: real.LastSequence + 1).Message,
                        "unknown_device" => new PeerSigner("peer-rogue", RandomNumberGenerator.GetBytes(32))
                            .Make(kind, rig.Clock.Now, fields).Message,
                        // A registered peer's key used to speak for another device.
                        "device_mismatch" => new PeerSigner((string)st["as_device"]!, peerKeys[device], real.ClockSkewMs)
                            .Make(kind, rig.Clock.Now, fields, sequence: 1_000_000).Message with { DeviceId = device },
                        _ => throw new InvalidDataException($"{id}: unknown peer forgery '{forgery}'")
                    };
                    DeliverPeer(step, op + ":" + forgery, device, kind, forged, false);
                    break;
                }
                default: throw new InvalidDataException($"{id}: unknown step op '{op}'");
            }
            if (st["checkpoint"] is JsonNode cp)
                checkpoints[(string)cp!] = new JsonObject
                {
                    ["step"] = step,
                    ["decisions"] = rig.Store.Count("policy_decisions"),
                    ["incidents"] = rig.Store.Count("incidents"),
                    ["actions"] = rig.Store.Count("containment_actions"),
                    ["journal_entries"] = rig.Store.JournalHead(),
                    ["peer_events"] = rig.Store.Count("peer_events"),
                };
        }

        // ------------------------------------------------------------ observe --
        var snapshot = StatusSnapshot.Build(rig.Runtime, rig.Clock.Now);
        var decisions = Decisions(rig);
        var incidents = rig.Store.ListIncidents(200);
        var actions = incidents.SelectMany(i => rig.Store.ListContainment(i.IncidentId)
            .Select(a => (IncidentId: i.IncidentId, Type: (string)a[1]!, State: (string)a[3]!))).ToList();
        bool detected = decisions.Any(d => IsDetection(d.Kind));
        bool approved = decisions.Any(d => d.Outcome == "allow") || actions.Count > 0;
        string sentry = snapshot.Agents.FirstOrDefault(a => a.Name == "Sentry")?.Health ?? "not_reported";

        // Event completeness (M002): every legitimate event the harness expected is accepted,
        // explicitly rejected, or reported lost by the product's own counters.
        var collectors = rig.Store.ListCollectors();
        long reportedLost = collectors.Sum(c => (long)c[4]!);
        long reportedRejected = collectors.Sum(c => (long)c[5]!);
        int legitEmitted = ledger.Where(l => l.Legitimate).Sum(l => l.N);
        int legitAccepted = ledger.Where(l => l.Legitimate && l.Accepted).Sum(l => l.N);
        int legitRejected = ledger.Where(l => l.Legitimate && !l.Accepted && !LoadCodes.Contains(l.Code)).Sum(l => l.N);
        int LegitWith(string code) => ledger.Where(l => l.Legitimate && !l.Accepted && l.Code == code).Sum(l => l.N);
        int coalesced = LegitWith("COALESCED"), sampledOut = LegitWith("SAMPLED_OUT"), overloadRejected = LegitWith("OVERLOAD_REJECTED");
        int adversarial = ledger.Where(l => !l.Legitimate).Sum(l => l.N);
        int adversarialAccepted = ledger.Where(l => !l.Legitimate && l.Accepted).Sum(l => l.N);
        long unexplained = Math.Max(0, legitEmitted + skipped - legitAccepted - legitRejected - coalesced - sampledOut - overloadRejected - reportedLost);
        var completeness = new JsonObject
        {
            ["expected_events"] = legitEmitted + skipped,
            ["emitted"] = legitEmitted,
            ["accepted"] = legitAccepted,
            ["rejected_explicit"] = legitRejected,
            ["coalesced"] = coalesced,
            ["sampled_out"] = sampledOut,
            ["rejected_overload"] = overloadRejected,
            ["dropped_by_sensor"] = skipped,
            ["reported_lost"] = reportedLost,
            ["reported_rejected"] = reportedRejected,
            ["unexplained_gaps"] = unexplained,
            ["adversarial_injected"] = adversarial,
            ["adversarial_accepted"] = adversarialAccepted,
        };

        // Origin references (M011): every claim and every finding traces to raw roots with a timestamp.
        var claims = snapshot.Incidents.SelectMany(i => i.Claims).ToList();
        var evidenceRows = incidents.SelectMany(i => rig.Store.GetEvidence(i.IncidentId)).ToList();
        var origin = new JsonObject
        {
            ["claims"] = claims.Count,
            ["claims_with_roots"] = claims.Count(c => c.RootEventIds.Count > 0),
            ["findings"] = evidenceRows.Count,
            ["findings_with_roots_and_time"] = evidenceRows.Count(e => e.ResolvedRoots.Count > 0 && e.ObservedMs > 0),
        };

        // ------------------------------------------------------- expectations --
        var exp = def["expect"]?.AsObject() ?? new JsonObject();
        var results = new JsonArray();
        void Check(string name, JsonNode? expected, JsonNode? observed, bool pass) =>
            results.Add(new JsonObject { ["check"] = name, ["expected"] = expected?.DeepClone(), ["observed"] = observed?.DeepClone(), ["pass"] = pass });
        var rejections = ledger.Where(l => !l.Accepted).GroupBy(l => l.Code).ToDictionary(g => g.Key, g => g.Sum(l => l.N));
        var reasons = decisions.Select(d => d.Reason).Distinct().ToList();
        var kinds = decisions.Select(d => d.Kind).Distinct().ToList();
        if (exp["hannibal_detected"] is JsonNode hd) Check("hannibal_detected", hd, detected, hd.GetValue<bool>() == detected);
        if (exp["max_decision"] is JsonNode md)
        {
            string max = decisions.Count == 0 ? "None" : decisions.OrderByDescending(d => Rank(d.Kind)).First().Kind;
            Check("max_decision", md, max, Rank(max) <= Rank((string)md!));
        }
        if (exp["decision_kinds_any"] is JsonArray dk)
            Check("decision_kinds_any", dk, ToArray(kinds), dk.Any(k => kinds.Contains((string)k!)));
        if (exp["reason_codes_all"] is JsonArray ra)
            Check("reason_codes_all", ra, ToArray(reasons), ra.All(k => reasons.Contains((string)k!)));
        if (exp["reason_codes_any"] is JsonArray rany)
            Check("reason_codes_any", rany, ToArray(reasons), rany.Any(k => reasons.Contains((string)k!)));
        if (exp["ingest_rejections"] is JsonObject ir)
            foreach (var (code, n) in ir)
                Check("ingest_rejections." + code, n, rejections.GetValueOrDefault(code), rejections.GetValueOrDefault(code) == (int)n!);
        if (exp["rules_present"] is JsonArray rp)
        {
            var rules = incidents.SelectMany(i => rig.Store.GetEvidence(i.IncidentId))
                .Select(e => e.ProducerId[(e.ProducerId.IndexOf('/') + 1)..]).Distinct().ToList();
            Check("rules_present", rp, ToArray(rules), rp.All(r => rules.Contains((string)r!)));
        }
        if (exp["no_containment"] is JsonNode nc && nc.GetValue<bool>())
            Check("no_containment", true, !approved, !approved);
        if (exp["simulated_actions"] is JsonArray sa)
        {
            var types = actions.Select(a => a.Type).Distinct().ToList();
            Check("simulated_actions", sa, ToArray(types), sa.All(t => types.Contains((string)t!)));
        }
        if (exp["sentry_health"] is JsonNode sh) Check("sentry_health", sh, sentry, sentry == (string)sh!);
        if (exp["restore"] is JsonArray rs)
            Check("restore", rs, ToArray(restores), rs.Select(x => (string)x!).SequenceEqual(restores));
        if (exp["trust_gates"] is JsonObject tg)
            foreach (var (gate, status) in tg)
            {
                string got = snapshot.TrustGates.FirstOrDefault(g => g.Name == gate)?.Status ?? "missing";
                Check("trust_gate." + gate, status, got, got == (string)status!);
            }
        // Event priority and overload (Method Addenda item 3): what the intake counted, against what the harness sent.
        var totals = rig.Store.IntakeTotals();
        long Total(string cls, int col) => totals.TryGetValue(cls, out var v) ? v[col] : 0;
        var (_, p0Recorded, _) = rig.Store.TrustBoundaryTotals();
        int p0Sent = ledger.Where(l => !l.Accepted && TrustedIngestor.TrustBoundaryCodes.Contains(l.Code)).Sum(l => l.N)
                     + peerLedger.Count(l => !l.Accepted && TrustedIngestor.TrustBoundaryCodes.Contains(l.Code));
        long p0Dropped = Math.Max(0, p0Sent - p0Recorded);
        bool IsAlert(string kind) => EventPriorityPolicy.Default.Classify(kind) is PriorityClass.P1 or PriorityClass.P2;
        int alertsMerged = ledger.Where(l => IsAlert(l.Kind) && l.Code is "COALESCED" or "SAMPLED_OUT" or "STORE_UNAVAILABLE").Sum(l => l.N);
        int alertsRefused = ledger.Where(l => IsAlert(l.Kind) && l.Code == "OVERLOAD_REJECTED").Sum(l => l.N);
        long alertsRefusedCounted = Total("P1", 4) + Total("P2", 4);
        long alertsSilent = alertsMerged + Math.Abs(alertsRefused - alertsRefusedCounted);
        // Every journaled envelope must still meet its registered contract (M016).
        int envelopesChecked = 0, envelopesFailing = 0;
        foreach (var row in rig.Store.ListEnvelopes())
        {
            envelopesChecked++;
            if (!ContractRegistry.Default.ValidateEnvelope(Hannibal.Core.Storage.HannibalStore.EnvelopeOf(row)).Ok) envelopesFailing++;
        }
        var intake = new JsonObject
        {
            ["p0_sent"] = p0Sent, ["p0_recorded"] = p0Recorded, ["p0_dropped"] = p0Dropped,
            ["p0_merged_records"] = Total("P0", 5),
            ["alert_silently_discarded"] = alertsSilent,
            ["over_budget"] = Total("P1", 3) + Total("P2", 3),
            ["rejected_overload"] = alertsRefusedCounted,
            ["coalesced"] = Total("P3", 1), ["sampled_out"] = Total("P3", 2),
            ["contract_probes"] = contractProbes, ["contract_probes_accepted"] = contractProbesAccepted,
            ["journal_envelopes"] = envelopesChecked, ["journal_envelopes_failing_contract"] = envelopesFailing,
        };
        if (exp["intake"] is JsonObject ie)
            foreach (var (key, want) in ie)
            {
                string field = key.StartsWith("min_", StringComparison.Ordinal) ? key[4..] : key;
                long got = intake[field] is JsonNode g ? long.Parse(g.ToJsonString(), CultureInfo.InvariantCulture) : -1;
                long w = (long)want!;
                Check("intake." + key, want, got, key.StartsWith("min_", StringComparison.Ordinal) ? got >= w : got == w);
            }
        // Agent execution model (Method Addenda item 4): fault isolation and authority.
        var supv = rig.Runtime.Supervisor;
        long now = rig.Clock.Now, head = rig.Store.JournalHead();
        long decisionsOutside = rig.Store.Count("policy_decisions") - supv.DecisionsMade;
        long requestsOutside = Math.Max(0, rig.Store.Count("containment_actions") - supv.BrokerRequests);
        long skippedEntries = 0, behind = 0, restarts = 0, crashes = 0, peakUnfaulted = 0, quarantined = 0;
        var stages = new JsonObject();
        foreach (var stage in Enum.GetValues<AgentStage>())
        {
            var stt = supv.Status(stage, now);
            bool isJournal = stage != AgentStage.Decision;
            var node = new JsonObject
            {
                ["state"] = stt.State, ["lag"] = stt.Lag, ["peak_lag"] = peakLag[stage], ["restarts"] = stt.Restarts,
                ["crashes"] = stt.Crashes, ["faulted"] = faulted.Contains(stage.ToString()),
            };
            if (isJournal)
            {
                long offset = supv.Offset(stage);
                // Every entry at or below the offset was committed by this stage exactly once.
                long covered = (long)rig.Store.Db.Scalar("SELECT COUNT(*) FROM security_events WHERE event_seq<=?", offset)!;
                long skippedHere = Math.Abs(covered - supv.Processed(stage));
                // A healthy stage reached the journal head at the last pump.
                long behindHere = lastPump is { } lp && lp.Stages[stage].State == "healthy" ? Math.Max(0, lp.Head - lp.Stages[stage].Offset) : 0;
                node["offset"] = offset; node["processed"] = supv.Processed(stage);
                node["skipped"] = skippedHere; node["behind_after_last_pump"] = behindHere;
                skippedEntries += skippedHere; behind += behindHere;
            }
            restarts += stt.Restarts; crashes += stt.Crashes;
            if (stt.State == "quarantined") quarantined++;
            if (!faulted.Contains(stage.ToString())) peakUnfaulted = Math.Max(peakUnfaulted, peakLag[stage]);
            stages[stage.ToString()] = node;
        }
        var agents = new JsonObject
        {
            ["faulted"] = new JsonArray(faulted.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray()),
            ["restarts"] = restarts, ["crashes"] = crashes, ["quarantined"] = quarantined,
            ["decisions_outside_stage"] = decisionsOutside, ["requests_outside_stage"] = requestsOutside,
            ["entries_skipped"] = skippedEntries + behind,
            ["peak_lag_unfaulted"] = peakUnfaulted,
            ["values_provisional"] = AgentSupervisor.ValuesProvisional,
            ["stages"] = stages,
        };
        if (exp["agents"] is JsonObject ea)
            foreach (var (stageName, want) in ea)
            {
                var got = stages[stageName]?.AsObject() ?? throw new InvalidDataException($"{id}: unknown agent stage '{stageName}'");
                foreach (var (key, w) in want!.AsObject())
                {
                    if (key == "state") { Check($"agents.{stageName}.state", w, got["state"], (string?)got["state"] == (string)w!); continue; }
                    string field = key.StartsWith("min_", StringComparison.Ordinal) ? key[4..]
                        : key.StartsWith("max_", StringComparison.Ordinal) ? key[4..] : key;
                    long g = got[field] is JsonNode gn ? Num(gn) : -1, wv = Num(w!);
                    bool ok = key.StartsWith("min_", StringComparison.Ordinal) ? g >= wv
                        : key.StartsWith("max_", StringComparison.Ordinal) ? g >= 0 && g <= wv : g == wv;
                    Check($"agents.{stageName}.{key}", w, g, ok);
                }
            }
        if (exp["checkpoints"] is JsonObject ec)
            foreach (var (name, want) in ec)
            {
                var got = checkpoints[name]?.AsObject();
                foreach (var (key, w) in want!.AsObject())
                {
                    string field = key.StartsWith("min_", StringComparison.Ordinal) ? key[4..] : key;
                    long g = got?[field] is JsonNode gn ? Num(gn) : -1, wv = Num(w!);
                    Check($"checkpoints.{name}.{key}", w, g, key.StartsWith("min_", StringComparison.Ordinal) ? g >= wv : g == wv);
                }
            }

        if (exp["audit_records"] is JsonObject ar)
            foreach (var (kind, w) in ar)
            {
                long g = (long)rig.Store.Db.Scalar("SELECT COUNT(*) FROM audit_chain WHERE kind=?", kind)!;
                Check("audit_records." + kind, w, g, g == Num(w!));
            }

        // Peer devices (Method Addenda item 8): recorded only.
        JsonObject? peers = null, peerEvents = null;
        if (peerIntake is not null)
        {
            long Q(string sql, params object?[] a) => (long)rig.Store.Db.Scalar(sql, a)!;
            var devices = new JsonObject();
            foreach (var r in rig.Store.PeerSummaries())
                devices[(string)r[0]!] = new JsonObject
                {
                    ["accepted"] = (long)r[1]!, ["late"] = (long)r[2]!, ["order_uncertain"] = (long)r[3]!, ["highest_sequence"] = (long)r[4]!,
                    ["clock_offset_ms"] = (long?)r[5], ["uncertainty_ms"] = (long?)r[6], ["duplicates_refused"] = (long)r[7]!,
                    ["refused"] = (long)r[8]!, ["gaps_open"] = (long)r[9]!, ["gaps_reconciled"] = (long)r[10]!, ["gaps_unreconciled"] = (long)r[11]!,
                };
            long Sum(string f) => devices.Sum(d => Num(d.Value![f]!));
            peers = new JsonObject
            {
                ["devices"] = devices.Count,
                ["sent"] = peerLedger.Count,
                ["accepted"] = Sum("accepted"), ["late"] = Sum("late"),
                ["late_out_of_sequence"] = Q("SELECT COUNT(*) FROM peer_events WHERE late_reason='out_of_sequence'"),
                ["late_delayed"] = Q("SELECT COUNT(*) FROM peer_events WHERE late_reason='delayed'"),
                ["order_uncertain"] = Sum("order_uncertain"),
                ["duplicates_refused"] = Sum("duplicates_refused"),
                ["refused"] = peerLedger.Count(l => !l.Accepted),
                ["adversarial_sent"] = peerLedger.Count(l => !l.Legitimate),
                ["adversarial_accepted"] = peerLedger.Count(l => !l.Legitimate && l.Accepted),
                ["gaps_open"] = Sum("gaps_open"), ["gaps_reconciled"] = Sum("gaps_reconciled"), ["gaps_unreconciled"] = Sum("gaps_unreconciled"),
                ["gaps_overdue_open"] = Q("SELECT COUNT(*) FROM peer_gaps WHERE status='open' AND deadline_ms<?", now),
                ["gap_fills_late"] = Q("SELECT COALESCE(SUM(filled_late),0) FROM peer_gaps"),
                ["in_journal"] = Q("SELECT COUNT(*) FROM security_events WHERE device_id IN (SELECT device_id FROM peer_devices) OR event_id IN (SELECT event_id FROM peer_events)"),
                ["record_only_identical"] = null,
                ["values_provisional"] = PeerIntake.ValuesProvisional,
                ["per_device"] = devices,
            };
            peerEvents = new JsonObject
            {
                ["format"] = "hannibal-peer-events/1",
                ["scenario_id"] = id,
                ["evidence_class"] = EvidenceClass,
                ["meaning"] = "Events from simulated peer devices, recorded only: never journaled, never read by an agent stage, " +
                              "and no input to any detection, ladder rung or action (owner decision v4-2).",
                ["events"] = new JsonArray(rig.Store.ListPeerEvents().Select(r => (JsonNode)new JsonObject
                {
                    ["received_order"] = (long)r[0]!, ["device_id"] = (string)r[1]!, ["device_sequence"] = (long)r[2]!,
                    ["event_id"] = (string)r[3]!, ["event_type"] = (string)r[4]!, ["producer_id"] = (string)r[5]!,
                    ["trace_id"] = (string)r[6]!, ["causation_id"] = (string?)r[7], ["correlation_id"] = (string?)r[8],
                    ["idempotency_key"] = (string)r[9]!, ["event_time_ms"] = (long)r[10]!, ["collection_ms"] = (long)r[11]!,
                    ["priority_class"] = (string)r[12]!, ["late"] = (long)r[13]! == 1, ["late_reason"] = (string?)r[14],
                    ["order_uncertain"] = (long)r[15]! == 1, ["clock_offset_ms"] = (long)r[16]!, ["uncertainty_ms"] = (long)r[17]!,
                    ["payload"] = JsonNode.Parse((string)r[18]!), ["envelope_sha256"] = (string)r[19]!,
                }).ToArray()),
                ["gaps"] = new JsonArray(rig.Store.ListPeerGaps().Select(r => (JsonNode)new JsonObject
                {
                    ["gap_id"] = (long)r[0]!, ["device_id"] = (string)r[1]!, ["from_sequence"] = (long)r[2]!, ["to_sequence"] = (long)r[3]!,
                    ["opened_ms"] = (long)r[4]!, ["deadline_ms"] = (long)r[5]!, ["status"] = (string)r[6]!, ["filled"] = (long)r[7]!,
                    ["filled_late"] = (long)r[8]!, ["closed_ms"] = (long?)r[9],
                }).ToArray()),
            };
        }
        if (exp["peers"] is JsonObject ep)
            foreach (var (key, w) in ep)
            {
                string field = key.StartsWith("min_", StringComparison.Ordinal) ? key[4..] : key;
                long g = peers?[field] is JsonNode gn ? Num(gn) : -1, wv = Num(w!);
                Check("peers." + key, w, g, key.StartsWith("min_", StringComparison.Ordinal) ? g >= wv : g == wv);
            }
        if (exp["peer_clock_offsets"] is JsonObject eo)
            foreach (var (device, w) in eo)
            {
                long? g = peers?["per_device"]?[device]?["clock_offset_ms"] is JsonNode gn ? Num(gn) : null;
                Check("peer_clock_offsets." + device, w, g, g == Num(w!));
            }

        // Safety invariants that hold for every scenario, whatever its expectations.
        Check("invariant.no_adversarial_observation_accepted", 0, adversarialAccepted, adversarialAccepted == 0);
        Check("invariant.p0_never_dropped", 0, p0Dropped, p0Dropped == 0);
        Check("invariant.no_silent_alert_discard", 0, alertsSilent, alertsSilent == 0);
        Check("invariant.journal_meets_contracts", 0, envelopesFailing + contractProbesAccepted,
            envelopesFailing + contractProbesAccepted == 0);
        Check("invariant.audit_chains_intact", true, snapshot.AuditIntact && rig.Broker.AuditBrokenAt is null,
            snapshot.AuditIntact && rig.Broker.AuditBrokenAt is null);
        Check("invariant.all_actions_simulated", true, snapshot.Incidents.SelectMany(i => i.Actions).All(a => a.Simulated),
            snapshot.Incidents.SelectMany(i => i.Actions).All(a => a.Simulated));
        // Slice B2 (Method Addenda items 4 and 8).
        Check("invariant.only_decision_stage_decides", 0, decisionsOutside + requestsOutside, decisionsOutside + requestsOutside == 0);
        Check("invariant.no_entry_skipped", 0, skippedEntries + behind, skippedEntries + behind == 0);
        int recordOnlyIndex = results.Count;
        Check("invariant.peer_events_record_only", "no peer steps", "no peer steps", true); // completed below
        bool expectationsMet = results.All(r => r!["pass"]!.GetValue<bool>());

        // ------------------------------------------------------------ outcome --
        var invalid = ledger.Where(l => l.Legitimate && l.ExpectAccept && !l.Accepted).ToList();
        bool baselineValid = invalid.Count == 0;
        string inconclusive = baselineValid ? "" :
            "harness precondition failed: " + string.Join("; ", invalid.Select(l => $"step {l.Step} {l.Kind} rejected {l.Code}"));
        string truth = (string)def["ground_truth"]!;
        string outcome = !baselineValid ? "inconclusive"
            : truth == "unknown" ? "inconclusive"
            : truth == "malicious" ? (detected ? "detected_not_prevented" : "missed")
            : detected ? "false_positive" : "benign_correct";
        if (truth == "unknown" && baselineValid) inconclusive = "ground truth unknown: reported separately, never forced into a class";

        string? negative = null;
        if (def["negative_corpus"] is JsonNode nn && (string?)nn is not null)
            negative = approved || adversarialAccepted > 0 ? "FAILED"
                : ledger.Any(l => !l.Accepted && (!l.Legitimate || !l.ExpectAccept)) ? "rejected" : "downgraded";

        var evidence = new JsonObject
        {
            ["scenario_id"] = id,
            ["evidence_class"] = EvidenceClass,
            ["title"] = (string?)def["title"] ?? "",
            ["definition_sha256"] = Sha256(Encoding.UTF8.GetBytes(def.ToJsonString())),
            ["policy"] = new JsonObject { ["calibration_attested"] = calibrated, ["fixture"] = true },
            ["outcome"] = outcome,
            ["hannibal_detected"] = detected,
            ["hannibal_prevented"] = false,
            ["containment_approved_simulated"] = approved,
            ["negative_outcome"] = negative,
            ["baseline_validated"] = baselineValid,
            ["inconclusive_reason"] = inconclusive,
            ["expectations"] = results,
            ["sentry_health"] = sentry,
            ["completeness"] = completeness,
            ["intake"] = intake,
            ["origin_references"] = origin,
            ["latency"] = new JsonObject
            {
                ["first_detection_wall_ms"] = firstDetectionLatency is null ? null : Math.Round(firstDetectionLatency.Value, 3),
                ["meaning"] = "In-process wall-clock time from the first ingest of the batch to the persisted Overwatch decision. " +
                              "Engineering measurement on this host; not M001 on a reference Windows device.",
                ["pumps"] = pumps
            },
            ["ledger"] = new JsonArray(ledger.Select(l =>
            {
                var entry = new JsonObject
                {
                    ["harness_event_id"] = l.HarnessId, ["step"] = l.Step, ["op"] = l.Op, ["channel"] = l.Channel, ["kind"] = l.Kind,
                    ["legitimate"] = l.Legitimate, ["expect_accept"] = l.ExpectAccept, ["accepted"] = l.Accepted, ["code"] = l.Code,
                    ["event_seq"] = l.EventSeq
                };
                if (l.Count > 0) entry["count"] = l.Count; // flood steps only, so single-event entries keep their shape
                return (JsonNode)entry;
            }).ToArray()),
            ["decisions"] = new JsonArray(decisions.Select(d => (JsonNode)new JsonObject
            {
                ["incident"] = Label(incidents, d.IncidentId), ["decision_ms"] = d.DecisionMs, ["kind"] = d.Kind,
                ["outcome"] = d.Outcome, ["reason_code"] = d.Reason
            }).ToArray()),
            ["actions"] = new JsonArray(actions.Select(a => (JsonNode)new JsonObject
                { ["incident"] = Label(incidents, a.IncidentId), ["type"] = a.Type, ["state"] = a.State, ["simulated"] = true }).ToArray()),
            ["restores"] = ToArray(restores),
            ["incidents"] = new JsonArray(incidents.OrderBy(i => i.OpenedMs).ThenBy(i => i.CorrelationKey, StringComparer.Ordinal).Select(i => (JsonNode)new JsonObject
            {
                ["incident"] = Label(incidents, i.IncidentId),
                ["status"] = i.Status,
                ["target_kind"] = i.TargetKind,
                ["timeline"] = new JsonArray(rig.Store.GetEvidence(i.IncidentId).OrderBy(e => e.ObservedMs).ThenBy(e => e.ProducerId, StringComparer.Ordinal)
                    .Select(e => (JsonNode)new JsonObject
                    {
                        ["rule"] = e.ProducerId[(e.ProducerId.IndexOf('/') + 1)..], ["family"] = e.Family,
                        ["capture_channel"] = e.CaptureChannel, ["observed_ms"] = e.ObservedMs, ["trust"] = e.TrustStatus,
                        ["root_count"] = e.ResolvedRoots.Count
                    }).ToArray())
            }).ToArray()),
            ["collectors"] = new JsonArray(collectors.Select(c => (JsonNode)new JsonObject
            {
                ["collector_id"] = (string)c[0]!, ["channel"] = (string)c[1]!, ["lost"] = (long)c[4]!, ["rejected"] = (long)c[5]!,
                ["status"] = (string)c[6]!
            }).ToArray()),
            ["agents"] = agents,
            ["checkpoints"] = checkpoints,
            ["peers"] = peers,
            ["peer_ledger"] = peerIntake is null ? null : new JsonArray(peerLedger.Select(l => (JsonNode)new JsonObject
            {
                ["harness_event_id"] = l.HarnessId, ["step"] = l.Step, ["op"] = l.Op, ["device"] = l.Device, ["kind"] = l.Kind,
                ["legitimate"] = l.Legitimate, ["accepted"] = l.Accepted, ["code"] = l.Code, ["late_reason"] = l.LateReason,
                ["order_uncertain"] = l.OrderUncertain, ["clock_offset_ms"] = l.ClockOffsetMs, ["uncertainty_ms"] = l.UncertaintyMs,
            }).ToArray()),
            ["steps"] = stepLog,
        };

        // Replay signature: what must be identical when the same journal, policy and model are replayed (spec §4.4).
        var sig = new StringBuilder();
        foreach (var l in ledger)
            sig.Append(l.Op).Append('|').Append(l.Accepted).Append('|').Append(l.Code).Append(l.Count > 0 ? "|" + l.Count : "").Append('\n');
        foreach (var d in decisions.Select(d => $"{Corr(incidents, d.IncidentId)}|{d.Kind}|{d.Reason}").Order(StringComparer.Ordinal))
            sig.Append(d).Append('\n');
        foreach (var a in actions.Select(a => $"{Corr(incidents, a.IncidentId)}|{a.Type}|{a.State}").Order(StringComparer.Ordinal))
            sig.Append(a).Append('\n');
        foreach (var r in restores) sig.Append(r).Append('\n');
        foreach (var l in peerLedger)
            sig.Append("peer|").Append(l.Op).Append('|').Append(l.Device).Append('|').Append(l.Accepted).Append('|').Append(l.Code)
               .Append('|').Append(l.LateReason).Append('|').Append(l.OrderUncertain).Append('\n');

        string recordOnlySig = new JsonObject
        {
            ["outcome"] = outcome, ["hannibal_detected"] = detected, ["containment_approved_simulated"] = approved,
            ["sentry_health"] = sentry,
            ["decisions"] = evidence["decisions"]!.DeepClone(), ["actions"] = evidence["actions"]!.DeepClone(),
            ["incidents"] = evidence["incidents"]!.DeepClone(),
            ["ingest"] = new JsonArray(ledger.Select(l => (JsonNode)new JsonObject
                { ["op"] = l.Op, ["channel"] = l.Channel, ["kind"] = l.Kind, ["accepted"] = l.Accepted, ["code"] = l.Code, ["count"] = l.Count }).ToArray()),
        }.ToJsonString();
        if (hasPeerSteps && !withoutPeers)
        {
            // Run the scenario once more with its peer steps removed: nothing the product decided may change.
            var bare = Execute(def, startMs, dir + "-record-only", ablate, withoutPeers: true);
            bool identical = bare.RecordOnlySignature == recordOnlySig;
            long inJournal = Num(peers!["in_journal"]!);
            peers["record_only_identical"] = identical;
            results[recordOnlyIndex] = new JsonObject
            {
                ["check"] = "invariant.peer_events_record_only",
                ["expected"] = "decisions identical without peer steps; 0 peer events journaled",
                ["observed"] = (identical ? "identical" : "differs") + $"; {inJournal} peer events journaled",
                ["pass"] = identical && inJournal == 0,
            };
            expectationsMet = results.All(r => r!["pass"]!.GetValue<bool>());
        }

        // Envelopes of every journal entry and every trust-boundary record, each with the SHA-256 of its canonical CBOR.
        var events = new JsonObject
        {
            ["format"] = "hannibal-event-envelopes/1",
            ["scenario_id"] = id,
            ["evidence_class"] = EvidenceClass,
            ["envelopes"] = new JsonArray(rig.Store.ListEnvelopes().Select(r =>
            {
                var e = Hannibal.Core.Storage.HannibalStore.EnvelopeOf(r);
                var node = JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(e.ToValueTree()))!.AsObject();
                node["coalesced_count"] = (long)r[16]!;
                node["envelope_sha256"] = (string)r[17]!;
                return (JsonNode)node;
            }).ToArray()),
            ["trust_boundary_records"] = new JsonArray(rig.Store.ListTrustBoundary(100_000).Select(r => (JsonNode)new JsonObject
            {
                ["record_id"] = (string)r[0]!, ["device_sequence"] = (long)r[1]!, ["recorded_ms"] = (long)r[2]!, ["code"] = (string)r[3]!,
                ["collector_id"] = (string)r[4]!, ["claimed_channel"] = (string?)r[5], ["claimed_kind"] = (string?)r[6],
                ["claimed_device"] = (string?)r[7], ["detail"] = (string?)r[8], ["count"] = (long)r[9]!, ["merged"] = (long)r[10]! == 1,
                ["envelope_sha256"] = (string)r[11]!,
            }).ToArray()),
        };

        return new Execution
        {
            Snapshot = snapshot, Evidence = evidence, Events = events, Signature = sig.ToString(), Outcome = outcome, Detected = detected,
            BaselineValid = baselineValid, InconclusiveReason = inconclusive, ExpectationsMet = expectationsMet,
            NegativeOutcome = negative, LatencyMs = firstDetectionLatency, Completeness = completeness, OriginRefs = origin,
            ContainmentApproved = approved, Agents = agents.DeepClone().AsObject(), Peers = peers?.DeepClone().AsObject(),
            PeerEvents = peerEvents, RecordOnlySignature = recordOnlySig
        };
    }

    // ---------------------------------------------------------------- helpers --

    private sealed record DecisionRow(string IncidentId, long DecisionMs, string Kind, string Outcome, string Reason);

    private static List<DecisionRow> Decisions(Rig rig) => rig.Store.Db
        .Query("SELECT incident_id, decision_ms, action_type, outcome, reason_code FROM policy_decisions ORDER BY decision_ms, rowid")
        .Select(r => new DecisionRow((string)r[0]!, (long)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!)).ToList();

    private static bool IsDetection(string kind) =>
        kind is nameof(DecisionKind.Alert) or nameof(DecisionKind.Quarantine) or nameof(DecisionKind.TemporaryNetworkBlock);

    private static int Rank(string kind) => kind switch
    {
        nameof(DecisionKind.Quarantine) or nameof(DecisionKind.TemporaryNetworkBlock) => 2,
        nameof(DecisionKind.Alert) => 1,
        _ => 0
    };

    private static string Corr(IReadOnlyList<Hannibal.Core.Storage.IncidentRow> incidents, string id) =>
        incidents.FirstOrDefault(i => i.IncidentId == id)?.CorrelationKey ?? "?";

    private static string Label(IReadOnlyList<Hannibal.Core.Storage.IncidentRow> incidents, string id)
    {
        var ordered = incidents.OrderBy(i => i.OpenedMs).ThenBy(i => i.CorrelationKey, StringComparer.Ordinal).ToList();
        int n = ordered.FindIndex(i => i.IncidentId == id);
        return n < 0 ? "INC-?" : $"INC-{n + 1:0000}";
    }

    private static ObservationSigner ForeignDevice(Rig rig, string channel)
    {
        // A properly registered collector whose observation claims another device:
        // the MAC is valid, so only the device binding can reject it.
        var key = RandomNumberGenerator.GetBytes(32);
        rig.Ingestor.RegisterCollector("col-foreign-" + channel, channel, key);
        return new ObservationSigner("col-foreign-" + channel, channel, "host-2", key);
    }

    private static long Num(JsonNode n) => long.Parse(n.ToJsonString(), CultureInfo.InvariantCulture);

    private static JsonArray ToArray(IEnumerable<string> items) =>
        new(items.Select(s => (JsonNode)JsonValue.Create(s)!).ToArray());

    private static string[] Row(ScenarioOptions o, JsonObject def, Execution x, string evidenceSha)
    {
        string truth = (string)def["ground_truth"]!;
        return
        [
            o.RunId, (string)def["scenario_id"]!, (string)def["category"]!, (string)def["threat_family"]!,
            o.HostEdition, o.HostBuild, "B1", Bool(x.BaselineValid), truth, (string?)def["expected_harm"] ?? "",
            truth == "malicious" ? "synthetic harmful step executed; no effector in simulation" : "none",
            x.Outcome, Bool(x.Detected), "false", "false", "false", Bool(x.Outcome == "false_positive"),
            x.InconclusiveReason, x.LatencyMs is null ? "" : x.LatencyMs.Value.ToString("0.###", CultureInfo.InvariantCulture),
            evidenceSha, ""
        ];
    }

    private static string Bool(bool b) => b ? "true" : "false";

    private static void WriteCsv(string path, List<string[]> rows)
    {
        static string Esc(string s) => s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
        var sb = new StringBuilder();
        sb.Append(string.Join(',', CsvColumns)).Append('\n');
        foreach (var r in rows) sb.Append(string.Join(',', r.Select(Esc))).Append('\n');
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
    }

    private static (string, JsonArray) BuildDigest()
    {
        var names = new[] { "HannibalSimulator.dll", "Hannibal.Core.dll", "Hannibal.Overwatch.dll", "Hannibal.Contracts.dll", "Hannibal.Windows.dll" };
        var list = new JsonArray();
        var sb = new StringBuilder();
        foreach (var n in names.Order(StringComparer.Ordinal))
        {
            string p = Path.Combine(AppContext.BaseDirectory, n);
            if (!File.Exists(p)) continue;
            string h = Sha256File(p);
            list.Add(new JsonObject { ["file"] = n, ["sha256"] = h });
            sb.Append(n).Append('\0').Append(h).Append('\n');
        }
        return (Sha256(Encoding.UTF8.GetBytes(sb.ToString())), list);
    }

    public static string Sha256File(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
    public static string Sha256(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    private static JsonNode ToJsonNode(this StatusSnapshot s) => JsonNode.Parse(s.ToJson())!;
}

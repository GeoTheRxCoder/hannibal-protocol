using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hannibal.Contracts;
using Hannibal.Contracts.Events;
using Hannibal.Core.Storage;

namespace Hannibal.Core.Ingest;

/// <summary>
/// Codes: ACCEPTED (journaled); the trust-boundary codes (refused and recorded as a P0 record);
/// COALESCED, SAMPLED_OUT, OVERLOAD_REJECTED (admission under load, all counted); SPOOLED (the store
/// refused the write, the event is in the critical-event spool); STORE_UNAVAILABLE (a routine event
/// the store refused, counted and noted in the spool).
/// </summary>
public sealed record IngestResult(bool Accepted, string Code, long EventSeq = 0, string RootEventId = "");

/// <summary>
/// The ONLY component allowed to turn a collector's claim into a journal
/// event with a raw root ID. A collector must be registered (after the host
/// authenticated it) and must MAC every observation with its session key.
/// Observations of one underlying event from several sensors canonicalize to
/// the same root, so "two channels" never passes for "two events".
///
/// Slice B1 (Method Addenda items 3 and 7): every accepted observation must meet its event contract
/// (contracts/events) and is journaled with its envelope; every refusal becomes a P0 trust-boundary
/// record; and a bounded intake (<see cref="AdmissionControl"/>) applies the priority policy under load.
/// Below the load threshold the behaviour is exactly as before.
/// </summary>
public sealed class TrustedIngestor
{
    public const long MaxFutureSkewMs = 5_000, MaxAgeMs = 600_000, HeartbeatWindowMs = 120_000;
    public const string ProducerId = "trusted-ingestor";
    public static readonly string[] EssentialChannels =
        [CaptureChannels.EtwKernelProcess, CaptureChannels.EtwKernelNetwork, CaptureChannels.EtwKernelFile];

    /// <summary>Refusal codes that become P0 trust-boundary records (contract trust.boundary_violation v1).</summary>
    public static readonly IReadOnlySet<string> TrustBoundaryCodes = new HashSet<string>(StringComparer.Ordinal)
    {
        "UNKNOWN_COLLECTOR", "CHANNEL_MISMATCH", "UNKNOWN_KIND", "INVALID_SUBJECT", "INVALID_FIELDS", "BAD_MAC",
        "FOREIGN_DEVICE", "OBSERVED_IN_FUTURE", "STALE_OBSERVATION", "DUPLICATE_OR_REORDERED", "CONTRACT_VIOLATION",
        "UNKNOWN_CRITICAL_FIELD",
        // Peer-device intake (Method Addenda item 8, slice B2): peer events are recorded only.
        "PEER_UNKNOWN_DEVICE", "PEER_BAD_MAC", "PEER_DEVICE_MISMATCH", "PEER_MALFORMED", "PEER_DUPLICATE",
    };

    private sealed class Collector(string channel, string sessionId, byte[] key)
    {
        public string Channel = channel, SessionId = sessionId;
        public byte[] Key = key;
        public long LastSeq, Lost, Rejected, LastSeenMs, LastLossMs = long.MinValue;
    }

    private readonly Dictionary<string, Collector> _collectors = new(StringComparer.Ordinal);
    private readonly object _gate = new();
    private readonly HannibalStore store;
    private readonly string localDeviceId;
    private readonly Func<long> clock;
    private readonly ContractRegistry _contracts = ContractRegistry.Default;
    private readonly EventPriorityPolicy _priority = EventPriorityPolicy.Default;

    public AdmissionControl Admission { get; }

    /// <summary>Routine events the store refused while degraded (counted here and noted in the spool).</summary>
    public long LostToStoreFailure { get; private set; }

    /// <param name="admission">Admission values; the policy's provisional values (R17) when null. Tests pass smaller ones.</param>
    public TrustedIngestor(HannibalStore store, string localDeviceId, Func<long> clock, AdmissionSettings? admission = null)
    {
        this.store = store; this.localDeviceId = localDeviceId; this.clock = clock;
        Admission = new AdmissionControl(admission ?? _priority.Admission);
    }

    /// <summary>Called by the host only after it has authenticated the collector process.</summary>
    public void RegisterCollector(string collectorId, string channel, byte[] sessionKey)
    {
        if (sessionKey.Length < 32) throw new ArgumentException("Session key must be at least 256 bits");
        lock (_gate)
        {
            _collectors[collectorId] = new Collector(channel, Guid.NewGuid().ToString("N"), (byte[])sessionKey.Clone())
                { LastSeenMs = clock() };
            Persist(collectorId);
        }
    }

    public static string ComputeMac(byte[] key, string collectorId, string channel, string kind, string deviceId,
        string subjectKey, long observedMs, long seq, IReadOnlyDictionary<string, string> fields)
    {
        var sb = new StringBuilder();
        sb.Append(collectorId).Append('\u001f').Append(channel).Append('\u001f').Append(kind).Append('\u001f')
          .Append(deviceId).Append('\u001f').Append(subjectKey).Append('\u001f').Append(observedMs).Append('\u001f').Append(seq);
        foreach (var kv in fields.OrderBy(k => k.Key, StringComparer.Ordinal))
            sb.Append('\u001e').Append(kv.Key).Append('=').Append(kv.Value);
        return Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(sb.ToString())));
    }

    public IngestResult Ingest(RawObservation o)
    {
        lock (_gate)
        {
            long now = clock();
            // After a store failure, replay the spool before anything new is written, so the journal keeps arrival order.
            if (store.Critical.Degraded) store.Critical.TryRecover(store, now);
            if (!_collectors.TryGetValue(o.CollectorId ?? "", out var c)) return Boundary(o, "UNKNOWN_COLLECTOR", null, now);
            IngestResult Reject(string code, string? detail = null)
            {
                c.Rejected++; Persist(o.CollectorId!);
                return Boundary(o, code, detail, now);
            }

            if (!StringComparer.Ordinal.Equals(c.Channel, o.CaptureChannel)) return Reject("CHANNEL_MISMATCH");
            if (!ObservationKinds.All.Contains(o.Kind)) return Reject("UNKNOWN_KIND");
            if (string.IsNullOrWhiteSpace(o.SubjectKey) || o.SubjectKey.Length > 512) return Reject("INVALID_SUBJECT");
            if (o.Fields is null || o.Fields.Count > 32 ||
                o.Fields.Any(f => f.Key.Length is 0 or > 64 || f.Value is null || f.Value.Length > 2048))
                return Reject("INVALID_FIELDS");
            var expect = ComputeMac(c.Key, o.CollectorId!, o.CaptureChannel, o.Kind, o.DeviceId, o.SubjectKey,
                o.ObservedMs, o.CollectorSeq, o.Fields);
            if (o.MacHex is null || !CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(expect), Encoding.ASCII.GetBytes(o.MacHex.ToLowerInvariant())))
                return Reject("BAD_MAC");
            if (!StringComparer.Ordinal.Equals(o.DeviceId, localDeviceId)) return Reject("FOREIGN_DEVICE");
            if (o.ObservedMs > now + MaxFutureSkewMs) return Reject("OBSERVED_IN_FUTURE");
            if (o.ObservedMs < now - MaxAgeMs) return Reject("STALE_OBSERVATION");
            if (o.CollectorSeq <= c.LastSeq) return Reject("DUPLICATE_OR_REORDERED");

            if (o.CollectorSeq > c.LastSeq + 1) { c.Lost += o.CollectorSeq - c.LastSeq - 1; c.LastLossMs = now; }
            c.LastSeq = o.CollectorSeq; c.LastSeenMs = now;

            // Contract check (Method Addenda item 7 §3): after authentication, before the journal - so before
            // any agent sees the event. The sequence number is consumed, so a refusal is not counted as a loss.
            int version = _contracts.CurrentVersion(o.Kind);
            var contract = _contracts.ValidatePayload(o.Kind, version, o.Fields);
            if (!contract.Ok) return Reject(contract.Code, contract.Detail);

            // Admission (Method Addenda item 3). Priority comes from the event-type policy, never from the producer.
            var priority = _priority.Classify(o.Kind);
            o.Fields.TryGetValue("process_key", out var processKey);
            o.Fields.TryGetValue("path", out var path);
            string coalesceKey = string.Join('\u001f', o.CollectorId, o.Kind, o.SubjectKey, processKey ?? "", path ?? "");
            var decision = Admission.Decide(priority, coalesceKey, now);
            Count(decision, priority, now);
            switch (decision.Outcome)
            {
                case AdmissionOutcome.Coalesce:
                    try { store.AddCoalesced(decision.CoalesceIntoSeq, 1); }
                    catch (SqliteException ex)
                    {
                        store.Critical.Fail(now, "coalesce", ex, "intake_note",
                            new JsonObject { ["note"] = "a merged routine repeat was counted but its event row was not updated", ["event_seq"] = decision.CoalesceIntoSeq });
                    }
                    Persist(o.CollectorId!);
                    return new(false, "COALESCED", decision.CoalesceIntoSeq);
                case AdmissionOutcome.SampleOut:
                    Persist(o.CollectorId!);
                    return new(false, "SAMPLED_OUT");
                case AdmissionOutcome.RejectOverload:
                    Persist(o.CollectorId!);
                    return new(false, "OVERLOAD_REJECTED");
            }

            o.Fields.TryGetValue("dedupe", out var dedupe);
            string root = HannibalStore.StableId("r", o.DeviceId, o.Kind, o.SubjectKey,
                (o.ObservedMs / 1000).ToString(), dedupe ?? "");
            string eventId = HannibalStore.StableId("evt", o.CollectorId!, c.SessionId, o.CollectorSeq.ToString());
            string fieldsJson = JsonSerializer.Serialize(o.Fields);
            // Causation: a process start is caused by its parent's start; anything a process does, by that process's start.
            string actor = o.Kind == ObservationKinds.ProcessStart
                ? o.Fields.GetValueOrDefault("parent_key") ?? "" : processKey ?? "";

            long seq = 0;
            string? causation = null, trace = null;
            int attempts = priority is PriorityClass.P0 or PriorityClass.P1 ? 1 + Admission.Settings.P1Retries : 1;
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    store.Transact(() =>
                    {
                        causation = null; trace = null;
                        if (actor.Length > 0 && store.FindProcessStart(o.DeviceId, actor) is { } cause)
                        {
                            causation = cause.EventId;
                            trace = cause.TraceId ?? "trace-" + cause.EventId;
                        }
                        trace ??= "trace-" + eventId;
                        seq = store.AppendObservation(eventId, o.DeviceId, o.Kind, o.ObservedMs, now, o.SubjectKey,
                            fieldsJson, root, o.CaptureChannel, o.CollectorId!);
                        long deviceSeq = store.NextDeviceSequence(o.DeviceId);
                        var envelope = new EventEnvelope(eventId, o.Kind, version, o.DeviceId, o.CollectorId!, deviceSeq, trace,
                            root, causation, eventId, o.ObservedMs, now, priority, null, o.Fields);
                        store.InsertEnvelope(seq, deviceSeq, o.CollectorId!, trace, causation, root, eventId, version,
                            priority.ToString(), now, CanonicalCbor.EnvelopeHash(envelope));
                    });
                    break;
                }
                catch (SqliteException ex) when (IsBusy(ex) && attempt < attempts) { }
                catch (SqliteException ex)
                {
                    Admission.Release(decision);
                    var body = new JsonObject
                    {
                        ["event_id"] = eventId, ["device_id"] = o.DeviceId, ["kind"] = o.Kind, ["observed_ms"] = o.ObservedMs,
                        ["ingested_ms"] = now, ["subject_key"] = o.SubjectKey, ["fields_json"] = fieldsJson,
                        ["root_event_id"] = root, ["capture_channel"] = o.CaptureChannel, ["collector_id"] = o.CollectorId,
                        ["trace_id"] = "trace-" + eventId, ["correlation_id"] = root, ["causation_id"] = null,
                        ["schema_version"] = version, ["priority_class"] = priority.ToString(),
                    };
                    if (priority == PriorityClass.P3)
                    {
                        LostToStoreFailure++;
                        body.Remove("fields_json");
                        store.Critical.Fail(now, "ingest", ex, "routine_lost", body);
                        Persist(o.CollectorId!);
                        return new(false, "STORE_UNAVAILABLE");
                    }
                    store.Critical.Fail(now, "ingest", ex, "observation", body);
                    Persist(o.CollectorId!);
                    return new(false, "SPOOLED", 0, root);
                }
            }
            if (priority == PriorityClass.P3) Admission.Remember(coalesceKey, seq);
            Persist(o.CollectorId!);
            return new(true, "ACCEPTED", seq, root);
        }
    }

    private static bool IsBusy(SqliteException ex) => (ex.Code & 0xff) is 5 or 6; // SQLITE_BUSY, SQLITE_LOCKED

    private void Count(AdmissionDecision d, PriorityClass p, long now)
    {
        try { store.BumpIntakeCounter(d.WindowStartMs, p.ToString(), d.Counter); }
        catch (SqliteException ex)
        {
            store.Critical.Fail(now, "intake_counter", ex, "intake_counter", new JsonObject
                { ["window_start_ms"] = d.WindowStartMs, ["priority_class"] = p.ToString(), ["column"] = d.Counter, ["by"] = 1 });
        }
    }

    /// <summary>
    /// Records a refusal made outside this ingestor (the peer-device intake) as a P0 trust-boundary record,
    /// through the same P0 admission, merging and spooling rules as the ingestor's own refusals.
    /// </summary>
    public IngestResult RecordBoundary(string producerId, string? channel, string? kind, string? claimedDevice, string code, string? detail)
    {
        if (!TrustBoundaryCodes.Contains(code)) throw new ArgumentException("Not a trust-boundary code: " + code, nameof(code));
        lock (_gate) return Boundary(producerId, channel, kind, claimedDevice, code, detail, clock());
    }

    private IngestResult Boundary(RawObservation o, string code, string? detail, long now) =>
        Boundary(o.CollectorId, o.CaptureChannel, o.Kind, o.DeviceId, code, detail, now);

    /// <summary>
    /// Records a refusal at the trust boundary as a P0 record (contract trust.boundary_violation). Claimed
    /// values are untrusted and truncated to their limits. Past the window capacity, refusals of one
    /// collector and code merge into one counted record; if the store refuses the write, the record is spooled.
    /// </summary>
    private IngestResult Boundary(string? collectorId, string? claimedChannel, string? claimedKind, string? claimedDevice,
        string code, string? detail, long now)
    {
        var d = Admission.Decide(PriorityClass.P0, "", now);
        Count(d, PriorityClass.P0, now);
        string collector = CriticalPersistence.Truncate(collectorId ?? "", 128);
        string? channel = claimedChannel is null ? null : CriticalPersistence.Truncate(claimedChannel, 64);
        string? kind = claimedKind is null ? null : CriticalPersistence.Truncate(claimedKind, 64);
        string? device = claimedDevice is null ? null : CriticalPersistence.Truncate(claimedDevice, 128);
        string? why = detail is null ? null : CriticalPersistence.Truncate(detail, 256);
        string recordId = "tbv-" + Guid.NewGuid().ToString("N");
        bool merged = d.Outcome == AdmissionOutcome.MergeP0;
        try
        {
            store.Transact(() =>
            {
                if (merged && store.FindMergedTrustBoundary(d.WindowStartMs, collector, code) is { } m)
                {
                    var env = CriticalPersistence.TrustBoundaryEnvelope(m.RecordId, localDeviceId, m.DeviceSeq, m.RecordedMs, code,
                        collector, null, null, null, "merged: refusals past the window capacity", m.Count + 1);
                    store.UpdateMergedTrustBoundary(m.RecordId, m.Count + 1, CanonicalCbor.EnvelopeHash(env));
                    return;
                }
                long deviceSeq = store.NextDeviceSequence(localDeviceId);
                var envelope = merged
                    ? CriticalPersistence.TrustBoundaryEnvelope(recordId, localDeviceId, deviceSeq, now, code, collector, null, null, null,
                        "merged: refusals past the window capacity", 1)
                    : CriticalPersistence.TrustBoundaryEnvelope(recordId, localDeviceId, deviceSeq, now, code, collector, channel, kind, device, why, 1);
                store.InsertTrustBoundary(recordId, localDeviceId, deviceSeq, d.WindowStartMs, now, code, collector,
                    merged ? null : channel, merged ? null : kind, merged ? null : device,
                    merged ? "merged: refusals past the window capacity" : why, 1, merged, CanonicalCbor.EnvelopeHash(envelope));
            });
        }
        catch (SqliteException ex)
        {
            store.Critical.Fail(now, "trust_boundary", ex, "trust_boundary", new JsonObject
            {
                ["record_id"] = recordId, ["device_id"] = localDeviceId, ["window_start_ms"] = d.WindowStartMs, ["recorded_ms"] = now,
                ["code"] = code, ["collector_id"] = collector, ["claimed_channel"] = channel, ["claimed_kind"] = kind,
                ["claimed_device"] = device, ["detail"] = why, ["count"] = 1, ["merged"] = false,
            });
        }
        return new(false, code);
    }

    /// <summary>Collector liveness plus its own lost-event counter (e.g. ETW EventsLost).</summary>
    public void Heartbeat(string collectorId, long lostEventsDelta)
    {
        lock (_gate)
        {
            if (!_collectors.TryGetValue(collectorId, out var c)) return;
            long now = clock();
            c.LastSeenMs = now;
            if (lostEventsDelta > 0) { c.Lost += lostEventsDelta; c.LastLossMs = now; }
            Persist(collectorId);
        }
    }

    public string ChannelStatus(string channel, long nowMs)
    {
        lock (_gate)
        {
            var cs = _collectors.Values.Where(c => c.Channel == channel).ToList();
            if (cs.Count == 0 || cs.All(c => nowMs - c.LastSeenMs > HeartbeatWindowMs)) return "offline";
            return cs.Any(c => c.LastLossMs != long.MinValue && nowMs - c.LastLossMs <= HeartbeatWindowMs)
                ? "degraded" : "healthy";
        }
    }

    public bool EssentialTelemetryHealthy(long nowMs) =>
        EssentialChannels.All(ch => ChannelStatus(ch, nowMs) == "healthy");

    /// <summary>Fraction of essential channels that are healthy; feeds ML window coverage.</summary>
    public double Coverage(long nowMs) =>
        EssentialChannels.Count(ch => ChannelStatus(ch, nowMs) == "healthy") / (double)EssentialChannels.Length;

    private void Persist(string id)
    {
        var c = _collectors[id];
        long now = clock();
        try { store.SetCollectorHealth(id, c.Channel, c.LastSeq, c.LastSeenMs, c.Lost, c.Rejected, ChannelStatus(c.Channel, now)); }
        catch (SqliteException) { store.Critical.Note(now, "collector_health"); } // routine health: counted in memory, not spooled
    }
}

/// <summary>Helper for in-process collectors and tests: stamps sequence numbers and MACs.</summary>
public sealed class ObservationSigner(string collectorId, string channel, string deviceId, byte[] key)
{
    private long _seq;
    public string CollectorId => collectorId;
    public string Channel => channel;

    public RawObservation Make(string kind, string subjectKey, long observedMs, Dictionary<string, string>? fields = null)
    {
        fields ??= new();
        long seq = Interlocked.Increment(ref _seq);
        return new RawObservation(collectorId, channel, kind, deviceId, subjectKey, observedMs, seq, fields,
            TrustedIngestor.ComputeMac(key, collectorId, channel, kind, deviceId, subjectKey, observedMs, seq, fields));
    }

    /// <summary>Simulates events the sensor dropped (advances the sequence without emitting).</summary>
    public void SkipSequence(int count) => Interlocked.Add(ref _seq, count);
}

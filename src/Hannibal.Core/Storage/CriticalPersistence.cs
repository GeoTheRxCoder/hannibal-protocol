using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hannibal.Contracts.Events;

namespace Hannibal.Core.Storage;

public sealed record SpoolRecord(long Seq, long RecordedMs, string Kind, string Body, string PrevHash, string Hash);

/// <summary>
/// The degraded-security state (Method Addenda, Event Priority and Overload Policy v1.1: "If Critical-event
/// persistence fails, enter a visible degraded-security state and preserve available evidence for
/// recovery").
///
/// When a store write fails, the record that could not be written goes to an append-only, hash-chained
/// spool file beside the database (P0, P1 and P2 events, trust-boundary records, intake counts and the
/// failure itself), and the state becomes degraded. It stays degraded, and visible in the status
/// snapshot, until <see cref="TryRecover"/> has verified the spool chain and replayed every record into
/// the store in one transaction. A spool whose chain does not verify is never replayed: it is set aside
/// beside the database as <c>*.unverified-&lt;ms&gt;</c>, the audit chain records that, and the snapshot shows
/// "review required" for as long as such a file is there, so a person has to look at it. An unrecovered
/// spool found at start means degraded from the start.
/// </summary>
public sealed class CriticalPersistence
{
    public static readonly string Genesis = new('0', 64);
    private readonly object _gate = new();
    private string? _head;
    private long _seq;

    public string SpoolPath { get; }
    public string? Reason { get; private set; }
    public long? SinceMs { get; private set; }
    public long SpoolWriteFailures { get; private set; }
    public long Recoveries { get; private set; }
    public string? LastRecovery { get; private set; }

    public CriticalPersistence(string spoolPath)
    {
        SpoolPath = spoolPath;
        if (File.Exists(spoolPath)) Reason = "An unrecovered critical-event spool was found at start";
    }

    public bool Degraded { get { lock (_gate) return Reason is not null; } }

    /// <summary>Spools that did not verify and were set aside for a person to review (file names).</summary>
    public IReadOnlyList<string> UnverifiedSpools
    {
        get
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(SpoolPath))!;
            if (!Directory.Exists(dir)) return [];
            return Directory.EnumerateFiles(dir, Path.GetFileName(SpoolPath) + ".unverified-*")
                .Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal).ToList();
        }
    }

    public int SpooledRecords { get { lock (_gate) return File.Exists(SpoolPath) ? File.ReadLines(SpoolPath).Count(l => l.Length > 0) : 0; } }

    /// <summary>Enters (or stays in) the degraded state and spools the record that could not be written.</summary>
    public void Fail(long nowMs, string where, Exception error, string kind, JsonObject body)
    {
        lock (_gate)
        {
            Reason ??= $"A store write failed ({where}); critical events go to the spool until the store recovers";
            SinceMs ??= nowMs;
            body["where"] = where;
            body["error"] = Truncate(error.Message, 300);
            Append(nowMs, kind, body.ToJsonString());
        }
    }

    /// <summary>
    /// Enters (or stays in) the degraded state without spooling anything: for writes whose content is
    /// routine (collector health) or is preserved elsewhere.
    /// </summary>
    public void Note(long nowMs, string where)
    {
        lock (_gate)
        {
            Reason ??= $"A store write failed ({where}); critical events go to the spool until the store recovers";
            SinceMs ??= nowMs;
        }
    }

    public static string Hash(string prev, long seq, long ms, string kind, string body) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{prev}\u001f{seq}\u001f{ms}\u001f{kind}\u001f{body}")));

    private void Append(long nowMs, string kind, string body)
    {
        try
        {
            if (_head is null)
            {
                List<SpoolRecord> existing;
                try { existing = Read(); }
                catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
                {
                    // An unreadable spool is never extended: set it aside for review and start a new chain.
                    if (!SetAside(nowMs)) { SpoolWriteFailures++; return; }
                    existing = [];
                }
                _head = existing.Count == 0 ? Genesis : existing[^1].Hash;
                _seq = existing.Count == 0 ? 0 : existing[^1].Seq;
            }
            long seq = _seq + 1;
            string hash = Hash(_head, seq, nowMs, kind, body);
            string line = JsonSerializer.Serialize(new { seq, recorded_ms = nowMs, kind, body, prev_hash = _head, hash });
            using var fs = new FileStream(SpoolPath, FileMode.Append, FileAccess.Write, FileShare.Read);
            var bytes = Encoding.UTF8.GetBytes(line + "\n");
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
            _head = hash; _seq = seq;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SpoolWriteFailures++; // still degraded and visible; the record could not be preserved
        }
    }

    private List<SpoolRecord> Read()
    {
        var list = new List<SpoolRecord>();
        if (!File.Exists(SpoolPath)) return list;
        foreach (var line in File.ReadLines(SpoolPath))
        {
            if (line.Length == 0) continue;
            using var d = JsonDocument.Parse(line);
            var r = d.RootElement;
            list.Add(new SpoolRecord(r.GetProperty("seq").GetInt64(), r.GetProperty("recorded_ms").GetInt64(),
                r.GetProperty("kind").GetString()!, r.GetProperty("body").GetString()!,
                r.GetProperty("prev_hash").GetString()!, r.GetProperty("hash").GetString()!));
        }
        return list;
    }

    /// <summary>Checks the spool's hash chain. Returns the records, or the first problem found.</summary>
    public (bool Ok, IReadOnlyList<SpoolRecord> Records, string? Problem) VerifySpool()
    {
        lock (_gate)
        {
            List<SpoolRecord> records;
            try { records = Read(); }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or IOException)
            {
                return (false, [], "the spool cannot be read: " + Truncate(ex.Message, 200));
            }
            string prev = Genesis;
            long expectSeq = 1;
            foreach (var r in records)
            {
                if (r.Seq != expectSeq || r.PrevHash != prev || Hash(prev, r.Seq, r.RecordedMs, r.Kind, r.Body) != r.Hash)
                    return (false, records, $"the spool chain breaks at record {r.Seq}");
                prev = r.Hash; expectSeq++;
            }
            return (true, records, null);
        }
    }

    /// <summary>
    /// Leaves the degraded state if the store accepts writes again: verifies the spool, replays it into the
    /// store in one transaction, records the recovery in the audit chain and archives the spool. Returns
    /// true if the state is normal afterwards.
    /// </summary>
    public bool TryRecover(HannibalStore store, long nowMs)
    {
        lock (_gate)
        {
            if (Reason is null) return true;
            var (ok, records, problem) = VerifySpool();
            if (!ok)
            {
                // Never replay what does not verify. Record that in the audit chain (which also shows the store
                // accepts writes again), set the file aside for review, and leave the degraded state.
                try
                {
                    store.Transact(() => store.Audit.Append(nowMs, "P0_SPOOL_UNVERIFIED", JsonSerializer.Serialize(new
                    {
                        problem, records_in_file = records.Count, degraded_since_ms = SinceMs, reason = Reason,
                        set_aside_as = Path.GetFileName(SpoolPath) + ".unverified-" + nowMs
                    })));
                }
                catch (SqliteException) { return false; }
                if (!SetAside(nowMs))
                {
                    Reason = "The critical-event spool does not verify (" + problem + ") and could not be set aside; it needs review";
                    return false;
                }
                LastRecovery = $"A spool that did not verify was set aside for review at {nowMs} ({problem})";
                Reason = null; SinceMs = null; _head = null; _seq = 0;
                return true;
            }
            string head = records.Count == 0 ? Genesis : records[^1].Hash;
            try
            {
                store.Transact(() =>
                {
                    foreach (var r in records) Replay(store, r);
                    store.Audit.Append(nowMs, "P0_SPOOL_RECOVERED", JsonSerializer.Serialize(new
                    {
                        records = records.Count, spool_head = head, degraded_since_ms = SinceMs, reason = Reason,
                        spool_write_failures = SpoolWriteFailures
                    }));
                });
            }
            catch (SqliteException) { return false; } // still unwritable: stay degraded
            if (File.Exists(SpoolPath))
            {
                string archive = $"{SpoolPath}.recovered-{nowMs}";
                try { File.Move(SpoolPath, archive); }
                catch (IOException) { File.Delete(SpoolPath); }
            }
            LastRecovery = $"Recovered {records.Count} spooled record(s) at {nowMs}";
            Reason = null; SinceMs = null; _head = null; _seq = 0; Recoveries++;
            return true;
        }
    }

    private bool SetAside(long nowMs)
    {
        if (!File.Exists(SpoolPath)) return true;
        string target = SpoolPath + ".unverified-" + nowMs;
        for (int i = 1; File.Exists(target); i++) target = $"{SpoolPath}.unverified-{nowMs}-{i}";
        try { File.Move(SpoolPath, target); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static void Replay(HannibalStore store, SpoolRecord r)
    {
        var b = JsonNode.Parse(r.Body)!.AsObject();
        string S(string n) => (string?)b[n] ?? "";
        string? N(string n) => (string?)b[n];
        long L(string n) => (long?)b[n] ?? 0;
        switch (r.Kind)
        {
            case "observation":
            {
                string device = S("device_id");
                long seq = store.AppendObservation(S("event_id"), device, S("kind"), L("observed_ms"), L("ingested_ms"),
                    S("subject_key"), S("fields_json"), S("root_event_id"), S("capture_channel"), S("collector_id"));
                long deviceSeq = store.NextDeviceSequence(device);
                var fields = JsonSerializer.Deserialize<Dictionary<string, string>>(S("fields_json")) ?? new();
                var env = new EventEnvelope(S("event_id"), S("kind"), (int)L("schema_version"), device, S("collector_id"), deviceSeq,
                    S("trace_id"), N("correlation_id"), N("causation_id"), S("event_id"), L("observed_ms"), L("ingested_ms"),
                    Enum.Parse<PriorityClass>(S("priority_class")), null, fields);
                store.InsertEnvelope(seq, deviceSeq, env.ProducerId, env.TraceId, env.CausationId, env.CorrelationId,
                    env.IdempotencyKey, env.SchemaVersion, S("priority_class"), env.CollectionTimeMs, CanonicalCbor.EnvelopeHash(env));
                break;
            }
            case "trust_boundary":
            {
                string device = S("device_id");
                long deviceSeq = store.NextDeviceSequence(device);
                string recordId = S("record_id");
                var env = TrustBoundaryEnvelope(recordId, device, deviceSeq, L("recorded_ms"), S("code"), S("collector_id"),
                    N("claimed_channel"), N("claimed_kind"), N("claimed_device"), N("detail"), L("count"));
                store.InsertTrustBoundary(recordId, device, deviceSeq, L("window_start_ms"), L("recorded_ms"), S("code"), S("collector_id"),
                    N("claimed_channel"), N("claimed_kind"), N("claimed_device"), N("detail"), L("count"), (bool?)b["merged"] ?? false,
                    CanonicalCbor.EnvelopeHash(env));
                break;
            }
            case "intake_counter":
                store.BumpIntakeCounter(L("window_start_ms"), S("priority_class"), S("column"), L("by"));
                break;
            default: // a failure note or a routine event that could not be kept: preserved in the audit chain
                store.Audit.Append(r.RecordedMs, "CORE_PERSISTENCE_FAILURE",
                    new JsonObject { ["spool_kind"] = r.Kind, ["record"] = JsonNode.Parse(r.Body) }.ToJsonString());
                break;
        }
    }

    /// <summary>The envelope of a trust-boundary record (contract trust.boundary_violation v1).</summary>
    public static EventEnvelope TrustBoundaryEnvelope(string recordId, string deviceId, long deviceSeq, long recordedMs, string code,
        string collectorId, string? channel, string? kind, string? claimedDevice, string? detail, long count)
    {
        var payload = new Dictionary<string, string>(StringComparer.Ordinal) { ["code"] = code, ["collector_id"] = collectorId, ["count"] = count.ToString() };
        if (channel is not null) payload["claimed_channel"] = channel;
        if (kind is not null) payload["claimed_kind"] = kind;
        if (claimedDevice is not null) payload["claimed_device"] = claimedDevice;
        if (detail is not null) payload["detail"] = detail;
        return new EventEnvelope(recordId, "trust.boundary_violation", 1, deviceId, "trusted-ingestor", deviceSeq,
            "trace-" + recordId, null, null, recordId, recordedMs, recordedMs, PriorityClass.P0, null, payload);
    }

    /// <summary>Truncates to at most <paramref name="max"/> Unicode code points without splitting a surrogate pair.</summary>
    public static string Truncate(string s, int max)
    {
        if (s.Length <= max) return s;
        var sb = new StringBuilder();
        int n = 0;
        foreach (var rune in s.EnumerateRunes()) { if (n++ == max) break; sb.Append(rune.ToString()); }
        return sb.ToString();
    }
}

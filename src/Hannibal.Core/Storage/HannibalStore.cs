using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Hannibal.Core.Storage;

public sealed record JournalEntry(
    long Seq, string EventId, string DeviceId, string Kind, long ObservedMs, string SubjectKey,
    IReadOnlyDictionary<string, string> Fields, string RootEventId, string CaptureChannel, string CollectorId)
{
    public string Field(string name) => Fields.TryGetValue(name, out var v) ? v : "";
}

public sealed record EvidenceRow(
    string EvidenceId, string IncidentId, string DeviceId, string SubjectKey, string Family,
    string CaptureChannel, string ProducerId, long ObservedMs, string TrustStatus, double Confidence,
    IReadOnlyList<string> ResolvedRoots);

public sealed record IncidentRow(
    string IncidentId, string DeviceId, string CorrelationKey, string Status, double Severity,
    double Confidence, long OpenedMs, long UpdatedMs, string ReasonJson,
    string? TargetKind, string? TargetKey, string? TargetSha256);

public sealed record CanaryRow(
    string CanaryId, string DeviceId, string DecoyKind, string Location, string? FileIdentityKey,
    string? Sha256, long SizeBytes, string Status);

public sealed record EdgeObservationRow(
    string Src, string SrcType, string Dst, string DstType, string Relation, string DeviceId,
    long ObservedMs, double Confidence, long EventSeq, string RootEventId);

/// <summary>
/// The durable journal and repository for the Core service. Single writer;
/// every consumer applies its mutations and advances its offset inside one
/// transaction (see <see cref="Transact"/>), so a crash replays cleanly.
/// </summary>
public sealed class HannibalStore : IDisposable
{
    public SqliteDb Db { get; }
    public AuditChain Audit { get; }
    public string Path { get; }

    /// <summary>The degraded-security state and its spool (Method Addenda item 3: P0 persistence failure).</summary>
    public CriticalPersistence Critical { get; }

    private HannibalStore(SqliteDb db, string path)
    {
        Db = db; Audit = new AuditChain(db); Path = path;
        Critical = new CriticalPersistence(path + ".p0-spool.jsonl");
    }

    public static readonly string[] Schemas =
        ["001_initial.sql", "002_evidence_provenance.sql", "003_beta_runtime.sql", "004_event_fabric.sql", "005_agents_peers.sql"];

    public static HannibalStore Open(string path)
    {
        var db = SqliteDb.Open(path);
        db.Exec("PRAGMA synchronous=FULL;");
        foreach (var name in Schemas) db.Exec(ReadSchema(name));
        return new HannibalStore(db, path);
    }

    public static string ReadSchema(string name)
    {
        var asm = typeof(HannibalStore).Assembly;
        var res = asm.GetManifestResourceNames().Single(n => n.EndsWith(name, StringComparison.Ordinal));
        using var r = new StreamReader(asm.GetManifestResourceStream(res)!);
        return r.ReadToEnd();
    }

    public void Transact(Action body) => Db.Transact(body);
    public void Dispose() => Db.Dispose();

    public static string StableId(string prefix, params string[] parts) =>
        prefix + "-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\u001f", parts))))[..32];

    // ---- Journal -----------------------------------------------------------

    /// <summary>Idempotent on event_id: a duplicate returns the existing sequence number.</summary>
    public long AppendObservation(string eventId, string deviceId, string kind, long observedMs, long ingestedMs,
        string subjectKey, string fieldsJson, string rootEventId, string captureChannel, string collectorId)
    {
        long seq = 0;
        Db.Transact(() =>
        {
            var existing = Db.Scalar(Sql.EventSeqById, eventId);
            if (existing is long s) { seq = s; return; }
            Db.Execute(Sql.InsertEvent, eventId, deviceId, kind, observedMs, ingestedMs, rootEventId, subjectKey, fieldsJson);
            seq = Db.LastInsertRowId;
            Db.Execute(Sql.InsertEventRoot, seq, rootEventId, captureChannel, collectorId);
        });
        return seq;
    }

    /// <summary>The highest journal sequence number, or 0 for an empty journal.</summary>
    public long JournalHead() => (long)Db.Scalar(Sql.JournalHead)!;

    public IReadOnlyList<JournalEntry> ReadAfter(long lastSeq, int max)
    {
        var list = new List<JournalEntry>();
        foreach (var r in Db.Query(Sql.ReadEventsAfter, lastSeq, max))
            list.Add(new JournalEntry((long)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (long)r[4]!,
                (string?)r[5] ?? "", ParseFields((string)r[6]!), (string)r[7]!, (string)r[8]!, (string)r[9]!));
        return list;
    }

    private static Dictionary<string, string> ParseFields(string json) =>
        JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new();


    // ---- Event fabric (slice B1: envelope, trust-boundary records, intake counters) ----------

    /// <summary>The next number of the device-wide sequence. Call inside the transaction that writes the event.</summary>
    public long NextDeviceSequence(string deviceId)
    {
        long next = 0;
        Db.Transact(() =>
        {
            Db.Execute(Sql.EnsureDeviceSequence, deviceId);
            Db.Execute(Sql.BumpDeviceSequence, deviceId);
            next = (long)Db.Scalar(Sql.GetDeviceSequence, deviceId)!;
        });
        return next;
    }

    /// <summary>The journal entry of a process's start (event id and trace), or null if it is not in the journal.</summary>
    public (string EventId, string? TraceId)? FindProcessStart(string deviceId, string processKey)
    {
        var rows = Db.Query(Sql.FindProcessStart, deviceId, processKey);
        return rows.Count == 0 ? null : ((string)rows[0][0]!, (string?)rows[0][1]);
    }

    public void InsertEnvelope(long eventSeq, long deviceSeq, string producerId, string traceId, string? causationId,
        string? correlationId, string idempotencyKey, int schemaVersion, string priorityClass, long collectionMs, string sha256) =>
        Db.Execute(Sql.InsertEnvelope, eventSeq, deviceSeq, producerId, traceId, causationId, correlationId, idempotencyKey,
            schemaVersion, priorityClass, collectionMs, sha256);

    public void AddCoalesced(long eventSeq, int count) => Db.Execute(Sql.AddCoalesced, count, eventSeq);

    public void InsertTrustBoundary(string recordId, string deviceId, long deviceSeq, long windowStartMs, long recordedMs,
        string code, string collectorId, string? channel, string? kind, string? claimedDevice, string? detail,
        long count, bool merged, string sha256) =>
        Db.Execute(Sql.InsertTrustBoundary, recordId, deviceId, deviceSeq, windowStartMs, recordedMs, code, collectorId,
            channel, kind, claimedDevice, detail, count, merged ? 1 : 0, sha256);

    /// <summary>The open merged record of one collector and code in a window, if there is one.</summary>
    public (string RecordId, long DeviceSeq, long Count, long RecordedMs)? FindMergedTrustBoundary(long windowStartMs, string collectorId, string code)
    {
        var rows = Db.Query(Sql.FindMergedTrustBoundary, windowStartMs, collectorId, code);
        return rows.Count == 0 ? null : ((string)rows[0][0]!, (long)rows[0][1]!, (long)rows[0][2]!, (long)rows[0][3]!);
    }

    public void UpdateMergedTrustBoundary(string recordId, long count, string sha256) =>
        Db.Execute(Sql.UpdateMergedTrustBoundary, count, sha256, recordId);

    public void BumpIntakeCounter(long windowStartMs, string priorityClass, string column, long by = 1)
    {
        string sql = column switch
        {
            "admitted" => Sql.BumpIntakeAdmitted, "coalesced" => Sql.BumpIntakeCoalesced,
            "sampled_out" => Sql.BumpIntakeSampled, "over_budget" => Sql.BumpIntakeOverBudget,
            "rejected_overload" => Sql.BumpIntakeRejected, "merged_records" => Sql.BumpIntakeMerged,
            _ => throw new ArgumentException("Unknown intake counter " + column)
        };
        Db.Execute(sql, windowStartMs, priorityClass, by);
    }

    /// <summary>Totals per priority class over every window: admitted, coalesced, sampled_out, over_budget, rejected_overload, merged_records.</summary>
    public IReadOnlyDictionary<string, long[]> IntakeTotals()
    {
        var totals = new Dictionary<string, long[]>(StringComparer.Ordinal);
        foreach (var r in Db.Query(Sql.IntakeTotals))
            totals[(string)r[0]!] = [(long)r[1]!, (long)r[2]!, (long)r[3]!, (long)r[4]!, (long)r[5]!, (long)r[6]!];
        return totals;
    }

    /// <summary>Trust-boundary records: rows, the refusals they stand for, and merged rows.</summary>
    public (long Records, long Refusals, long MergedRecords) TrustBoundaryTotals()
    {
        var r = Db.Query(Sql.TrustBoundaryTotals)[0];
        return ((long)r[0]!, (long?)r[1] ?? 0, (long?)r[2] ?? 0);
    }

    public IReadOnlyList<object?[]> ListTrustBoundary(int limit = 500) => Db.Query(Sql.ListTrustBoundary, limit);

    /// <summary>Journal entries with their envelope columns, for evidence export (oldest first).</summary>
    public IReadOnlyList<object?[]> ListEnvelopes(int limit = 20_000) => Db.Query(Sql.ListEnvelopes, limit);

    /// <summary>
    /// Rebuilds the envelope of a <see cref="ListEnvelopes"/> row from its stored columns, so a reader can
    /// recompute <c>envelope_sha256</c> (the last column) and see that the row was not changed.
    /// </summary>
    public static Hannibal.Contracts.Events.EventEnvelope EnvelopeOf(object?[] r) =>
        new((string)r[1]!, (string)r[2]!, (int)(long)r[13]!, (string)r[3]!, (string)r[8]!, (long)r[7]!, (string)r[9]!,
            (string?)r[11], (string?)r[10], (string)r[12]!, (long)r[4]!, (long)r[15]!,
            Enum.Parse<Hannibal.Contracts.Events.PriorityClass>((string)r[14]!), null,
            JsonSerializer.Deserialize<Dictionary<string, string>>((string)r[6]!) ?? new());

    // ---- Peer devices, record only (slice B2, Method Addenda item 8) -------------------------------
    // Written and read only by Hannibal.Core.Ingest.PeerIntake, the status snapshot and evidence export.
    // No agent stage reads these tables.

    public void InsertPeerDevice(string deviceId, long nowMs) => Db.Execute(Sql.InsertPeerDevice, deviceId, nowMs);
    public bool PeerSeqExists(string deviceId, long seq) => Db.Scalar(Sql.PeerSeqExists, deviceId, seq) is not null;

    public (string DeviceId, long Seq)? PeerKeyHolder(string idempotencyKey)
    {
        var r = Db.Query(Sql.PeerKeyHolder, idempotencyKey);
        return r.Count == 0 ? null : ((string)r[0][0]!, (long)r[0][1]!);
    }

    public long PeerHighestSeq(string deviceId) => (long)Db.Scalar(Sql.PeerHighestSeq, deviceId)!;
    public IReadOnlyList<long> PeerClockWindow(string deviceId, int size) =>
        Db.Query(Sql.PeerClockWindow, deviceId, size).Select(r => (long)r[0]!).ToList();
    public long PeerNextOrder() => (long)Db.Scalar(Sql.PeerNextOrder)!;

    /// <summary>A peer event's device, peer-clock time, and the clock offset and uncertainty stored with it.</summary>
    public (string DeviceId, long EventTimeMs, long OffsetMs, long UncertaintyMs)? PeerEventTime(string eventId)
    {
        var r = Db.Query(Sql.PeerEventTime, eventId);
        return r.Count == 0 ? null : ((string)r[0][0]!, (long)r[0][1]!, (long)r[0][2]!, (long)r[0][3]!);
    }

    /// <summary>A local journal event's device and observed time (this device's clock). Read only.</summary>
    public (string DeviceId, long ObservedMs)? LocalEventTime(string eventId)
    {
        var r = Db.Query(Sql.LocalEventTime, eventId);
        return r.Count == 0 ? null : ((string)r[0][0]!, (long)r[0][1]!);
    }

    public void InsertPeerEvent(string deviceId, long seq, string eventId, string eventType, string producerId, string traceId,
        string? causationId, string? correlationId, string idempotencyKey, long eventTimeMs, long collectionMs, long receivedOrder,
        string priorityClass, string? lateReason, bool orderUncertain, long offsetMs, long uncertaintyMs, string payloadJson,
        string envelopeSha256) =>
        Db.Execute(Sql.InsertPeerEvent, deviceId, seq, eventId, eventType, producerId, traceId, causationId, correlationId,
            idempotencyKey, eventTimeMs, collectionMs, receivedOrder, priorityClass, lateReason is null ? 0 : 1, lateReason,
            orderUncertain ? 1 : 0, offsetMs, uncertaintyMs, payloadJson, envelopeSha256);

    public void InsertPeerGap(string deviceId, long fromSeq, long toSeq, long openedMs, long deadlineMs) =>
        Db.Execute(Sql.InsertPeerGap, deviceId, fromSeq, toSeq, openedMs, deadlineMs);

    public (long GapId, string Status)? PeerGapFor(string deviceId, long seq)
    {
        var r = Db.Query(Sql.PeerGapFor, deviceId, seq, seq);
        return r.Count == 0 ? null : ((long)r[0][0]!, (string)r[0][1]!);
    }

    public void FillPeerGap(long gapId, long nowMs) => Db.Execute(Sql.FillPeerGap, nowMs, gapId);
    public void FillPeerGapLate(long gapId) => Db.Execute(Sql.FillPeerGapLate, gapId);
    public int ExpirePeerGaps(long nowMs) => Db.Execute(Sql.ExpirePeerGaps, nowMs, nowMs);
    public IReadOnlyList<object?[]> ListPeerEvents(int limit = 20_000) => Db.Query(Sql.ListPeerEvents, limit);
    public IReadOnlyList<object?[]> ListPeerGaps() => Db.Query(Sql.ListPeerGaps);

    /// <summary>Per peer device: accepted, late, order-uncertain, highest sequence, latest clock offset and
    /// uncertainty (null before the first event), duplicates refused, all refusals, and gaps open, reconciled
    /// and unreconciled.</summary>
    public IReadOnlyList<object?[]> PeerSummaries() => Db.Query(Sql.PeerSummaries);

    public long GetOffset(string consumer) => Db.Scalar(Sql.GetOffset, consumer) as long? ?? 0;

    public void SetOffset(string consumer, long seq, long nowMs) => Db.Execute(Sql.UpsertOffset, consumer, seq, nowMs);

    public bool RootSeenOnOtherChannel(string rootEventId, string channel) =>
        Db.Scalar(Sql.RootOnOtherChannel, rootEventId, channel) is not null;

    // ---- Graph -------------------------------------------------------------

    public string UpsertNode(string deviceId, string type, string identityKey, long ms)
    {
        var id = StableId("n", deviceId, type, identityKey);
        Db.Execute(Sql.UpsertNode, id, deviceId, type, identityKey, ms, ms);
        return id;
    }

    public string UpsertEdgeObservation(string srcNode, string dstNode, string relation, long ms,
        double confidence, long eventSeq, string rootEventId, string deviceId)
    {
        var id = StableId("e", srcNode, dstNode, relation);
        Db.Execute(Sql.UpsertEdge, id, srcNode, dstNode, relation, ms, ms, confidence);
        Db.Execute(Sql.InsertRawEdgeObs, id, eventSeq, rootEventId, ms, deviceId);
        return id;
    }

    public IReadOnlyList<EdgeObservationRow> LoadEdgeObservations(string deviceId, long startMs, long endMs, int limit = 5000)
    {
        var list = new List<EdgeObservationRow>();
        foreach (var r in Db.Query(Sql.LoadEdgeObs, deviceId, startMs, endMs, limit))
            list.Add(new EdgeObservationRow((string)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!,
                (string)r[5]!, (long)r[6]!, Convert.ToDouble(r[7]), (long)r[8]!, (string)r[9]!));
        return list;
    }

    public long Count(string table) => table switch
    {
        "graph_nodes" or "graph_edges" or "security_events" or "incidents" or "evidence_records"
            or "policy_decisions" or "containment_actions" or "canary_manifest"
            or "event_envelopes" or "trust_boundary_events" or "peer_devices" or "peer_events" or "peer_gaps" =>
            (long)Db.Scalar("SELECT COUNT(*) FROM " + table)!,
        _ => throw new ArgumentException("Unknown table")
    };

    // ---- Incidents and evidence -------------------------------------------

    public string OpenIncident(string deviceId, string correlationKey, long nowMs)
    {
        if (Db.Scalar(Sql.IncidentByKey, deviceId, correlationKey) is string existing) return existing;
        var id = Guid.NewGuid().ToString();
        Db.Transact(() =>
        {
            Db.Execute(Sql.InsertIncident, id, deviceId, nowMs, nowMs);
            Db.Execute(Sql.InsertIncidentKey, deviceId, correlationKey, id);
        });
        return id;
    }

    public void UpdateIncident(string incidentId, string status, double severity, double confidence,
        string reasonJson, long nowMs) =>
        Db.Execute(Sql.UpdateIncident, status, severity, confidence, nowMs, reasonJson, incidentId);

    public void SetIncidentTarget(string incidentId, string kind, string key, string? sha256) =>
        Db.Execute(Sql.SetIncidentTarget, kind, key, sha256, incidentId);

    public IncidentRow? GetIncident(string incidentId) =>
        Incidents(Sql.SelectIncidents + " WHERE i.incident_id=?", incidentId).FirstOrDefault();

    public IReadOnlyList<IncidentRow> ListIncidents(int limit = 50) =>
        Incidents(Sql.SelectIncidents + " ORDER BY i.updated_ms DESC LIMIT ?", limit);

    private List<IncidentRow> Incidents(string sql, params object?[] args)
    {
        var list = new List<IncidentRow>();
        foreach (var r in Db.Query(sql, args))
            list.Add(new IncidentRow((string)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, Convert.ToDouble(r[4]),
                Convert.ToDouble(r[5]), (long)r[6]!, (long)r[7]!, (string)r[8]!, (string?)r[9], (string?)r[10], (string?)r[11]));
        return list;
    }

    /// <summary>
    /// Adds a finding. Raw findings carry roots directly; derived findings
    /// (graph, ML) name their parents and inherit the parents' roots. A parent
    /// link that would create a cycle is rejected.
    /// </summary>
    public bool AddEvidence(string evidenceId, string incidentId, long? sourceEventSeq, string deviceId,
        string subjectKey, string family, string captureChannel, string producerId, long observedMs,
        string trustStatus, double confidence, IEnumerable<string> roots, IEnumerable<string>? parents = null)
    {
        bool added = false;
        Db.Transact(() =>
        {
            added = Db.Execute(Sql.InsertEvidence, evidenceId, incidentId, sourceEventSeq, deviceId, subjectKey,
                family, captureChannel, producerId, observedMs, trustStatus, confidence) > 0;
            if (!added) return;
            foreach (var root in roots.Distinct(StringComparer.Ordinal))
                Db.Execute(Sql.InsertEvidenceRoot, evidenceId, root);
            foreach (var p in parents ?? [])
            {
                if (p == evidenceId || Ancestors(p).Contains(evidenceId))
                    throw new InvalidOperationException("Evidence derivation cycle rejected");
                Db.Execute(Sql.InsertDerivation, evidenceId, p);
            }
        });
        return added;
    }

    private HashSet<string> Ancestors(string evidenceId)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var stack = new Stack<string>([evidenceId]);
        while (stack.Count > 0)
            foreach (var r in Db.Query(Sql.ParentsOf, stack.Pop()))
                if (seen.Add((string)r[0]!)) stack.Push((string)r[0]!);
        return seen;
    }

    /// <summary>Roots resolved recursively through the derivation graph.</summary>
    public IReadOnlyList<string> ResolveRoots(string evidenceId)
    {
        var roots = new SortedSet<string>(StringComparer.Ordinal);
        var all = Ancestors(evidenceId); all.Add(evidenceId);
        foreach (var id in all)
            foreach (var r in Db.Query(Sql.RootsOf, id)) roots.Add((string)r[0]!);
        return roots.ToList();
    }

    public IReadOnlyList<EvidenceRow> GetEvidence(string incidentId)
    {
        var list = new List<EvidenceRow>();
        foreach (var r in Db.Query(Sql.EvidenceByIncident, incidentId))
            list.Add(new EvidenceRow((string)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!,
                (string)r[5]!, (string)r[6]!, (long)r[7]!, (string)r[8]!, Convert.ToDouble(r[9]),
                ResolveRoots((string)r[0]!)));
        return list;
    }

    public void AddHypothesis(string id, string incidentId, long nowMs, string kind, string explanationJson, int rootCount) =>
        Db.Execute(Sql.InsertHypothesis, id, incidentId, nowMs, kind, explanationJson, rootCount);

    public string? LatestHypothesis(string incidentId) => (string?)Db.Scalar(Sql.LatestHypothesis, incidentId);

    // ---- Decisions and actions --------------------------------------------

    public void AddDecision(string decisionId, string incidentId, long nowMs, string actionType, string outcome,
        string reasonCode, string evidenceJson, IEnumerable<string> evidenceIds)
    {
        Db.Transact(() =>
        {
            Db.Execute(Sql.InsertDecision, decisionId, incidentId, nowMs, actionType, outcome, reasonCode, evidenceJson);
            foreach (var e in evidenceIds) Db.Execute(Sql.InsertDecisionEvidence, decisionId, e);
        });
    }

    public (string ReasonCode, string ActionType, long DecisionMs)? LatestDecision(string incidentId)
    {
        var r = Db.Query(Sql.LatestDecision, incidentId).FirstOrDefault();
        return r is null ? null : ((string)r[0]!, (string)r[1]!, (long)r[2]!);
    }

    public void RecordContainment(string actionId, string idempotencyKey, string decisionId, string deviceId,
        string actionType, string targetType, string targetKey, string state, long nowMs, long? expiresMs,
        string? rollbackToken, string receiptJson) =>
        Db.Execute(Sql.UpsertContainment, actionId, idempotencyKey, decisionId, deviceId, actionType, targetType,
            targetKey, state, nowMs, nowMs, expiresMs, rollbackToken, receiptJson);

    public IReadOnlyList<object?[]> ListContainment(string decisionIncidentId) =>
        Db.Query(Sql.ContainmentByIncident, decisionIncidentId);

    // ---- Deception, ladder, coverage, bundles, health ----------------------

    public void UpsertCanary(CanaryRow c, long nowMs) =>
        Db.Execute(Sql.UpsertCanary, c.CanaryId, c.DeviceId, c.DecoyKind, c.Location, c.FileIdentityKey,
            c.Sha256, c.SizeBytes, c.Status, nowMs);

    public IReadOnlyList<CanaryRow> ListCanaries(string deviceId)
    {
        var list = new List<CanaryRow>();
        foreach (var r in Db.Query(Sql.ListCanaries, deviceId))
            list.Add(new CanaryRow((string)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string?)r[4],
                (string?)r[5], (long)r[6]!, (string)r[7]!));
        return list;
    }

    public void MarkCanary(string canaryId, string status, long nowMs) => Db.Execute(Sql.MarkCanary, status, nowMs, canaryId);

    public (int Rung, long EnteredMs, long ExpiresMs)? GetLadder(string deviceId, string subjectKey)
    {
        var r = Db.Query(Sql.GetLadder, deviceId, subjectKey).FirstOrDefault();
        return r is null ? null : ((int)(long)r[0]!, (long)r[1]!, (long)r[2]!);
    }

    public void SetLadder(string deviceId, string subjectKey, int rung, long enteredMs, long expiresMs, string? decisionId) =>
        Db.Execute(Sql.UpsertLadder, deviceId, subjectKey, rung, enteredMs, expiresMs, decisionId);

    public IReadOnlyList<object?[]> ListLadder(string deviceId) => Db.Query(Sql.ListLadder, deviceId);

    public void SetAxis(string deviceId, string axis, string channel, string status, long nowMs) =>
        Db.Execute(Sql.UpsertAxis, deviceId, axis, channel, status, nowMs);

    public IReadOnlyList<object?[]> ListAxes(string deviceId) => Db.Query(Sql.ListAxes, deviceId);

    public long LastBundleVersion(string bundleType) => Db.Scalar(Sql.BundleVersion, bundleType) as long? ?? 0;

    public void AcceptBundle(string type, string id, long version, string sha256, long nowMs, long expiresMs) =>
        Db.Execute(Sql.UpsertBundle, type, id, version, sha256, nowMs, expiresMs);

    public IReadOnlyList<object?[]> ListBundles() => Db.Query(Sql.ListBundles);

    public void UpsertIndicator(string indicatorId, string sha256, string bundleId, string sigRef, long verifiedMs,
        long validUntilMs, string status) =>
        Db.Execute(Sql.UpsertIndicator, indicatorId, sha256, bundleId, sigRef, verifiedMs, validUntilMs, status);

    public IReadOnlyList<object?[]> IndicatorsBySha(string sha256) => Db.Query(Sql.IndicatorsBySha, sha256.ToLowerInvariant());

    public void SetCollectorHealth(string collectorId, string channel, long lastSeq, long nowMs, long lost,
        long rejected, string status) =>
        Db.Execute(Sql.UpsertCollector, collectorId, channel, lastSeq, nowMs, lost, rejected, status);

    public IReadOnlyList<object?[]> ListCollectors() => Db.Query(Sql.ListCollectors);

    public void Heartbeat(string agent, long nowMs, long lastSeq, string health, string detailsJson) =>
        Db.Execute(Sql.UpsertHeartbeat, agent, nowMs, lastSeq, health, detailsJson);

    public IReadOnlyList<object?[]> ListHeartbeats() => Db.Query(Sql.ListHeartbeats);

    /// <summary>Records first sight of an executable hash; returns the first-seen time.</summary>
    public long TouchHash(string deviceId, string sha256, long nowMs)
    {
        Db.Execute(Sql.InsertHashFirstSeen, deviceId, sha256.ToLowerInvariant(), nowMs);
        return (long)Db.Scalar(Sql.HashFirstSeen, deviceId, sha256.ToLowerInvariant())!;
    }

    public long BaselineStartedMs(string deviceId, long nowMs)
    {
        Db.Execute(Sql.InsertBaseline, deviceId, nowMs);
        return (long)Db.Scalar(Sql.GetBaseline, deviceId)!;
    }

    public void SaveFeatureWindow(string id, string deviceId, string processKey, long startMs, long endMs,
        string schema, string featureJson, double coverage, double? anomalyRatio) =>
        Db.Execute(Sql.InsertFeatureWindow, id, deviceId, processKey, startMs, endMs, schema, featureJson, coverage, anomalyRatio);
}

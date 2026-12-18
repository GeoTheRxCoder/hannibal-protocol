namespace Hannibal.Contracts.Events;

/// <summary>Event priority classes (Method Addenda, Event Priority and Overload Policy v1.1).</summary>
public enum PriorityClass { P0 = 0, P1 = 1, P2 = 2, P3 = 3 }

/// <summary>
/// The common event envelope (Method Addenda, Event Serialization and Contract Validation §2).
/// The journal and IPC stay JSON (owner decision R9); the envelope's canonical CBOR form is used
/// only for hashing and test vectors. <see cref="DataClassification"/> is always null: data
/// classes C0-C4 are undefined until the owner supplies them (owner decision R7).
/// </summary>
public sealed record EventEnvelope(
    string EventId,
    string EventType,
    int SchemaVersion,
    string DeviceId,
    string ProducerId,
    long DeviceSequence,
    string TraceId,
    string? CorrelationId,
    string? CausationId,
    string IdempotencyKey,
    long EventTimeMs,
    long CollectionTimeMs,
    PriorityClass PriorityClass,
    string? DataClassification,
    IReadOnlyDictionary<string, string> Payload)
{
    /// <summary>Field names of the envelope, as used in JSON and CBOR.</summary>
    public static readonly IReadOnlyList<string> FieldNames =
    [
        "event_id", "event_type", "schema_version", "device_id", "producer_id", "device_sequence",
        "trace_id", "correlation_id", "causation_id", "idempotency_key", "event_time_ms",
        "collection_time_ms", "priority_class", "data_classification", "payload"
    ];

    /// <summary>The envelope as a plain value tree (string, long, null, nested maps), in field order.</summary>
    public IReadOnlyDictionary<string, object?> ToValueTree()
    {
        var payload = new SortedDictionary<string, object?>(StringComparer.Ordinal);
        foreach (var kv in Payload) payload[kv.Key] = kv.Value;
        return new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["event_id"] = EventId,
            ["event_type"] = EventType,
            ["schema_version"] = (long)SchemaVersion,
            ["device_id"] = DeviceId,
            ["producer_id"] = ProducerId,
            ["device_sequence"] = DeviceSequence,
            ["trace_id"] = TraceId,
            ["correlation_id"] = CorrelationId,
            ["causation_id"] = CausationId,
            ["idempotency_key"] = IdempotencyKey,
            ["event_time_ms"] = EventTimeMs,
            ["collection_time_ms"] = CollectionTimeMs,
            ["priority_class"] = PriorityClass.ToString(),
            ["data_classification"] = DataClassification,
            ["payload"] = payload,
        };
    }
}

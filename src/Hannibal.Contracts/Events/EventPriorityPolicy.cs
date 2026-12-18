using System.Text.Json;

namespace Hannibal.Contracts.Events;

/// <summary>Admission values. Provisional under owner decision R17 until the owner sets them.</summary>
public sealed record AdmissionSettings(
    long WindowMs, int WindowCapacity, int P0Reserve, int CoalesceFrom, int AlertOverflow, int P1Retries,
    bool Provisional);

/// <summary>
/// The event-type priority policy (contracts/events/priority_policy.json; Method Addenda, Event Priority
/// and Overload Policy v1.1). Priority is assigned here by event type, never by the producer or an
/// agent, and it establishes no trust.
/// </summary>
public sealed class EventPriorityPolicy
{
    private static readonly Lazy<EventPriorityPolicy> Embedded =
        new(() => Parse(ContractRegistry.ReadResource("priority_policy.json")));

    public static EventPriorityPolicy Default => Embedded.Value;

    private readonly Dictionary<string, PriorityClass> _classes;
    public AdmissionSettings Admission { get; }
    public int Version { get; }

    private EventPriorityPolicy(Dictionary<string, PriorityClass> classes, AdmissionSettings admission, int version)
    {
        _classes = classes; Admission = admission; Version = version;
    }

    public static EventPriorityPolicy Parse(byte[] json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var classes = new Dictionary<string, PriorityClass>(StringComparer.Ordinal);
        foreach (var p in root.GetProperty("event_types").EnumerateObject())
        {
            string value = p.Value.GetString()!;
            if (!Enum.TryParse<PriorityClass>(value, ignoreCase: false, out var c) || c.ToString() != value)
                throw new InvalidDataException($"Bad priority class {value} for {p.Name}");
            classes[p.Name] = c;
        }
        var a = root.GetProperty("admission");
        var admission = new AdmissionSettings(
            a.GetProperty("window_ms").GetInt64(), a.GetProperty("window_capacity").GetInt32(),
            a.GetProperty("p0_reserve").GetInt32(), a.GetProperty("coalesce_from").GetInt32(),
            a.GetProperty("alert_overflow").GetInt32(), a.GetProperty("p1_retries").GetInt32(),
            a.GetProperty("provisional").GetBoolean());
        if (admission.WindowMs <= 0 || admission.P0Reserve < 0 || admission.P0Reserve >= admission.WindowCapacity ||
            admission.CoalesceFrom > admission.WindowCapacity - admission.P0Reserve || admission.AlertOverflow < 0 || admission.P1Retries < 0)
            throw new InvalidDataException("Inconsistent admission settings");
        return new EventPriorityPolicy(classes, admission, root.GetProperty("version").GetInt32());
    }

    /// <summary>
    /// The class of an event type. A type the policy does not name is treated as Alert (P2): it is never
    /// sampled or merged, so a policy gap cannot make an event silently disappear.
    /// </summary>
    public PriorityClass Classify(string eventType) =>
        _classes.TryGetValue(eventType, out var c) ? c : PriorityClass.P2;

    public bool Names(string eventType) => _classes.ContainsKey(eventType);
}

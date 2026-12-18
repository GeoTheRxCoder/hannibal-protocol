using System.Security.Cryptography;
using System.Text.Json;

namespace Hannibal.Contracts.Events;

/// <summary>
/// The event contract registry (contracts/events/registry.json), embedded in this assembly.
///
/// Every registered (event_type, schema_version) is immutable: loading checks that each schema file
/// still has the SHA-256 the registry records, and fails closed if one does not. A change to a
/// contract is a new schema_version with its own file. Versions are never downgraded: an event whose
/// schema_version is not registered is refused, whatever older version exists.
///
/// Not built yet: signed registry releases through the governed update pipeline, and keeping the
/// last valid registry for offline operation (docs/EVENT_FABRIC_V08.md).
/// </summary>
public sealed class ContractRegistry
{
    private const string ResourcePrefix = "Hannibal.Contracts.Events.";
    private static readonly Lazy<ContractRegistry> Embedded = new(() => Load(ReadResource));

    public static ContractRegistry Default => Embedded.Value;

    private readonly Dictionary<(string Type, int Version), ContractSchema> _contracts = new();
    private readonly Dictionary<string, int> _current = new(StringComparer.Ordinal);
    private readonly HashSet<(string, int)> _retired = [];

    public ContractSchema Envelope { get; }
    public int EnvelopeVersion { get; }
    public int RegistryVersion { get; }
    public IReadOnlyCollection<(string Type, int Version)> Contracts => _contracts.Keys;

    private ContractRegistry(ContractSchema envelope, int envelopeVersion, int registryVersion)
    {
        Envelope = envelope; EnvelopeVersion = envelopeVersion; RegistryVersion = registryVersion;
    }

    public static byte[] ReadResource(string fileName)
    {
        var asm = typeof(ContractRegistry).Assembly;
        using var s = asm.GetManifestResourceStream(ResourcePrefix + fileName)
            ?? throw new InvalidDataException($"Contract file {fileName} is not embedded");
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }

    /// <summary>Loads a registry through <paramref name="readFile"/> (file name to bytes), checking every pinned hash.</summary>
    public static ContractRegistry Load(Func<string, byte[]> readFile)
    {
        using var reg = JsonDocument.Parse(readFile("registry.json"));
        var root = reg.RootElement;
        ContractSchema Pinned(JsonElement entry)
        {
            string file = entry.GetProperty("schema").GetString()!;
            if (file.Contains('/') || file.Contains('\\') || file.Contains("..")) throw new InvalidDataException("Bad schema file name " + file);
            byte[] bytes = readFile(file);
            string sha = Convert.ToHexStringLower(SHA256.HashData(bytes));
            if (sha != entry.GetProperty("sha256").GetString())
                throw new InvalidDataException($"Contract {file} does not match its pinned SHA-256: a registered contract version is immutable");
            using var doc = JsonDocument.Parse(bytes);
            return new ContractSchema(doc.RootElement);
        }

        var env = root.GetProperty("envelope");
        var registry = new ContractRegistry(Pinned(env), env.GetProperty("schema_version").GetInt32(), root.GetProperty("version").GetInt32());
        foreach (var c in root.GetProperty("contracts").EnumerateArray())
        {
            string type = c.GetProperty("event_type").GetString()!;
            int version = c.GetProperty("schema_version").GetInt32();
            if (!registry._contracts.TryAdd((type, version), Pinned(c)))
                throw new InvalidDataException($"Contract {type} v{version} is registered twice");
            if (c.TryGetProperty("retired", out var retired) && retired.GetBoolean()) registry._retired.Add((type, version));
            else if (!registry._current.TryGetValue(type, out var cur) || version > cur) registry._current[type] = version;
        }
        return registry;
    }

    public bool IsRegistered(string eventType) => _current.ContainsKey(eventType);

    /// <summary>The version producers write today.</summary>
    public int CurrentVersion(string eventType) =>
        _current.TryGetValue(eventType, out var v) ? v : throw new KeyNotFoundException("Unregistered event type " + eventType);

    public ContractSchema Schema(string eventType, int version) =>
        _contracts.TryGetValue((eventType, version), out var s) ? s : throw new KeyNotFoundException($"{eventType} v{version}");

    /// <summary>Validates a payload against its contract. Unknown types and versions are refused, never downgraded.</summary>
    public ContractResult ValidatePayload(string eventType, int schemaVersion, IReadOnlyDictionary<string, string> payload)
    {
        if (!_contracts.TryGetValue((eventType, schemaVersion), out var schema))
            return ContractResult.Violation($"{eventType} v{schemaVersion} is not a registered contract");
        return schema.Validate(JsonSerializer.SerializeToElement(payload), "$.payload");
    }

    /// <summary>Validates the whole envelope: envelope schema first, then the payload's own contract.</summary>
    public ContractResult ValidateEnvelope(EventEnvelope e)
    {
        var tree = e.ToValueTree();
        var r = Envelope.Validate(JsonSerializer.SerializeToElement(tree));
        return r.Ok ? ValidatePayload(e.EventType, e.SchemaVersion, e.Payload) : r;
    }
}

/// <summary>
/// Compatibility of two versions of one contract (Method Addenda item 7 §4). Adding an optional field
/// is backward-compatible. Any change to required fields, a removed field, a changed type, a narrowed
/// limit or enum, a changed pattern, or a changed extension rule needs a new version and review.
/// </summary>
public static class ContractCompatibility
{
    public sealed record Verdict(bool Compatible, IReadOnlyList<string> Reasons);

    public static Verdict Compare(ContractSchema older, ContractSchema newer)
    {
        var reasons = new List<string>();
        if (!older.Required.ToHashSet().SetEquals(newer.Required)) reasons.Add("required fields changed");
        if (older.Closed != newer.Closed) reasons.Add("additionalProperties changed");
        if (!older.PatternPropertySources.SequenceEqual(newer.PatternPropertySources)) reasons.Add("extension rule changed");
        foreach (var (name, o) in older.Properties)
        {
            if (!newer.Properties.TryGetValue(name, out var n)) { reasons.Add($"{name}: removed"); continue; }
            if (!o.Types.ToHashSet().SetEquals(n.Types)) reasons.Add($"{name}: type changed");
            if (n.MaxLength < (o.MaxLength ?? int.MaxValue) || (o.MaxLength is null && n.MaxLength is not null)) reasons.Add($"{name}: maxLength narrowed");
            if ((n.MinLength ?? 0) > (o.MinLength ?? 0)) reasons.Add($"{name}: minLength raised");
            if (o.Pattern != n.Pattern) reasons.Add($"{name}: pattern changed");
            if (o.Enum is not null && (n.Enum is null ? false : !o.Enum.All(x => n.Enum.Any(y => y.ToString() == x.ToString()))))
                reasons.Add($"{name}: enum narrowed");
            if (o.Enum is null && n.Enum is not null) reasons.Add($"{name}: enum added");
        }
        return new Verdict(reasons.Count == 0, reasons);
    }
}

using System.Text.Json;
using System.Text.RegularExpressions;

namespace Hannibal.Contracts.Events;

/// <summary>A contract check result. <see cref="Code"/> is OK, CONTRACT_VIOLATION or UNKNOWN_CRITICAL_FIELD.</summary>
public sealed record ContractResult(bool Ok, string Code, string Detail)
{
    public static readonly ContractResult Valid = new(true, "OK", "");
    public static ContractResult Violation(string detail) => new(false, "CONTRACT_VIOLATION", detail);
    public static ContractResult UnknownField(string detail) => new(false, "UNKNOWN_CRITICAL_FIELD", detail);
}

/// <summary>
/// A JSON Schema (draft 2020-12) restricted to the keywords the event contracts use. Loading a schema
/// with any other keyword fails, so a contract can never rely on a rule this validator would skip.
/// Python's jsonschema validates the same files in tests/python/test_event_contracts.py.
///
/// Keywords: type (one or a list of object, string, integer, null), properties, patternProperties,
/// required, additionalProperties (false only), maxProperties, minLength, maxLength, pattern, enum,
/// minimum, maximum. Annotations: $schema, $id, title, description.
/// </summary>
public sealed class ContractSchema
{
    private static readonly HashSet<string> Supported = new(StringComparer.Ordinal)
    {
        "$schema", "$id", "title", "description", "type", "properties", "patternProperties", "required",
        "additionalProperties", "maxProperties", "minLength", "maxLength", "pattern", "enum", "minimum", "maximum"
    };

    private readonly string[]? _types;
    private readonly Dictionary<string, ContractSchema> _properties = new(StringComparer.Ordinal);
    private readonly List<(Regex Pattern, string Source, ContractSchema Schema)> _patternProperties = [];
    private readonly string[] _required = [];
    private readonly bool _closed;
    private readonly int? _maxProperties, _minLength, _maxLength;
    private readonly (Regex Regex, string Source)? _pattern;
    private readonly JsonElement[]? _enum;
    private readonly long? _minimum, _maximum;

    public JsonElement Source { get; }

    public ContractSchema(JsonElement s)
    {
        Source = s.Clone();
        if (s.ValueKind != JsonValueKind.Object) throw new InvalidDataException("A schema must be an object");
        foreach (var p in s.EnumerateObject())
            if (!Supported.Contains(p.Name)) throw new InvalidDataException($"Unsupported schema keyword '{p.Name}'");

        if (s.TryGetProperty("type", out var t))
            _types = t.ValueKind == JsonValueKind.Array ? t.EnumerateArray().Select(x => x.GetString()!).ToArray() : [t.GetString()!];
        if (_types?.Any(x => x is not ("object" or "string" or "integer" or "null")) == true)
            throw new InvalidDataException("Unsupported schema type");
        if (s.TryGetProperty("properties", out var props))
            foreach (var p in props.EnumerateObject()) _properties[p.Name] = new ContractSchema(p.Value);
        if (s.TryGetProperty("patternProperties", out var pp))
            foreach (var p in pp.EnumerateObject()) _patternProperties.Add((Compile(p.Name), p.Name, new ContractSchema(p.Value)));
        if (s.TryGetProperty("required", out var req)) _required = req.EnumerateArray().Select(x => x.GetString()!).ToArray();
        if (s.TryGetProperty("additionalProperties", out var ap))
        {
            if (ap.ValueKind != JsonValueKind.False) throw new InvalidDataException("additionalProperties must be false");
            _closed = true;
        }
        if (s.TryGetProperty("maxProperties", out var mp)) _maxProperties = mp.GetInt32();
        if (s.TryGetProperty("minLength", out var minL)) _minLength = minL.GetInt32();
        if (s.TryGetProperty("maxLength", out var maxL)) _maxLength = maxL.GetInt32();
        if (s.TryGetProperty("pattern", out var pat)) _pattern = (Compile(pat.GetString()!), pat.GetString()!);
        if (s.TryGetProperty("enum", out var en)) _enum = en.EnumerateArray().Select(x => x.Clone()).ToArray();
        if (s.TryGetProperty("minimum", out var min)) _minimum = min.GetInt64();
        if (s.TryGetProperty("maximum", out var max)) _maximum = max.GetInt64();
    }

    // JSON Schema patterns are unanchored searches. The contracts use only explicit character classes
    // ([0-9], not \d), anchors and counted repetition, which mean the same in .NET and Python.
    private static Regex Compile(string pattern) =>
        new(pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    /// <summary>
    /// A pattern written as ^...$ must match the whole string. .NET and Python both let '$' match before a
    /// final newline; this validator does not, so it is the stricter of the two.
    /// </summary>
    private static bool Matches(Regex regex, string source, string value)
    {
        try
        {
            var m = regex.Match(value);
            if (!m.Success) return false;
            bool anchored = source.StartsWith('^') && source.EndsWith('$') && !source.EndsWith("\\$");
            return !anchored || (m.Index == 0 && m.Length == value.Length);
        }
        catch (RegexMatchTimeoutException) { return false; }
    }

    public IReadOnlyCollection<string> Required => _required;
    public IReadOnlyDictionary<string, ContractSchema> Properties => _properties;
    public bool Closed => _closed;
    public IReadOnlyList<string> PatternPropertySources => _patternProperties.Select(p => p.Source).ToList();
    public IReadOnlyList<string> Types => _types ?? [];
    public int? MaxLength => _maxLength;
    public int? MinLength => _minLength;
    public string? Pattern => _pattern?.Source;
    public IReadOnlyList<JsonElement>? Enum => _enum;

    public ContractResult Validate(JsonElement v, string path = "$")
    {
        if (_types is not null && !_types.Any(t => Is(v, t)))
            return ContractResult.Violation($"{path}: expected {string.Join(" or ", _types)}");
        if (_enum is not null && !_enum.Any(e => JsonEquals(e, v)))
            return ContractResult.Violation($"{path}: not one of the allowed values");
        switch (v.ValueKind)
        {
            case JsonValueKind.String:
            {
                string s = v.GetString()!;
                int length = s.EnumerateRunes().Count(); // JSON Schema counts Unicode code points
                if (_minLength is int lo && length < lo) return ContractResult.Violation($"{path}: shorter than {lo}");
                if (_maxLength is int hi && length > hi) return ContractResult.Violation($"{path}: longer than {hi}");
                if (_pattern is { } p && !Matches(p.Regex, p.Source, s))
                    return ContractResult.Violation($"{path}: does not match {p.Source}");
                break;
            }
            case JsonValueKind.Number:
                if (!v.TryGetInt64(out long n)) return ContractResult.Violation($"{path}: not a 64-bit integer");
                if (_minimum is long min && n < min) return ContractResult.Violation($"{path}: below {min}");
                if (_maximum is long max && n > max) return ContractResult.Violation($"{path}: above {max}");
                break;
            case JsonValueKind.Object:
            {
                int count = 0;
                foreach (var prop in v.EnumerateObject())
                {
                    count++;
                    string child = $"{path}.{prop.Name}";
                    bool known = false;
                    if (_properties.TryGetValue(prop.Name, out var ps))
                    {
                        known = true;
                        var r = ps.Validate(prop.Value, child);
                        if (!r.Ok) return r;
                    }
                    foreach (var (regex, source, schema) in _patternProperties)
                    {
                        if (!Matches(regex, source, prop.Name)) continue;
                        known = true;
                        var r = schema.Validate(prop.Value, child);
                        if (!r.Ok) return r;
                    }
                    if (!known && _closed) return ContractResult.UnknownField($"{child}: not declared in the contract");
                }
                if (_maxProperties is int mp && count > mp) return ContractResult.Violation($"{path}: more than {mp} fields");
                foreach (var name in _required)
                    if (!v.TryGetProperty(name, out _)) return ContractResult.Violation($"{path}.{name}: required");
                break;
            }
        }
        return ContractResult.Valid;
    }

    private static bool Is(JsonElement v, string type) => type switch
    {
        "object" => v.ValueKind == JsonValueKind.Object,
        "string" => v.ValueKind == JsonValueKind.String,
        "integer" => v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out _),
        "null" => v.ValueKind == JsonValueKind.Null,
        _ => false
    };

    private static bool JsonEquals(JsonElement a, JsonElement b) => (a.ValueKind, b.ValueKind) switch
    {
        (JsonValueKind.String, JsonValueKind.String) => a.GetString() == b.GetString(),
        (JsonValueKind.Number, JsonValueKind.Number) => a.TryGetInt64(out var x) && b.TryGetInt64(out var y) && x == y,
        (JsonValueKind.Null, JsonValueKind.Null) => true,
        _ => false
    };
}

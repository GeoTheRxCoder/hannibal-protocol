using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;

namespace Hannibal.Contracts.Events;

/// <summary>A CBOR input or envelope that breaks the contract. <see cref="Code"/> is stable and testable.</summary>
public sealed class CborContractException(string code, string detail) : Exception($"{code}: {detail}")
{
    public string Code { get; } = code;
}

/// <summary>
/// Canonical CBOR for event envelopes (Method Addenda item 7; owner decision R9: hashing, signing and
/// test vectors only - the journal and IPC stay JSON).
///
/// Encoding follows RFC 8949 §4.2.3, the length-first map key ordering of RFC 7049 §3.9 ("canonical
/// CBOR"): definite lengths, shortest integer and length forms, and map keys sorted by the length of
/// their encoding, then bytewise. Python's cbor2 with canonical=True produces the same bytes; the
/// shared test vectors in contracts/events/test_vectors.json check both.
///
/// The value model is deliberately small: text strings, 64-bit integers, null and maps with text
/// keys. Anything else is refused. The decoder is strict: it refuses duplicate keys, tags,
/// indefinite lengths, nesting deeper than <see cref="MaxDepth"/>, oversized text and maps,
/// integers outside int64, invalid UTF-8, trailing bytes and any non-canonical encoding.
/// </summary>
public static class CanonicalCbor
{
    public const int MaxDepth = 8, MaxTextBytes = 4096, MaxMapEntries = 64, MaxInputBytes = 65_536;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // ------------------------------------------------------------------ encode --

    public static byte[] Encode(EventEnvelope envelope)
    {
        if (envelope.DataClassification is not null)
            throw new CborContractException("DATA_CLASSIFICATION_UNDEFINED",
                "data classes C0-C4 are undefined until the owner supplies them (owner decision R7)");
        return EncodeValue(envelope.ToValueTree());
    }

    /// <summary>SHA-256 (lower-case hex) of the envelope's canonical CBOR bytes.</summary>
    public static string EnvelopeHash(EventEnvelope envelope) => Convert.ToHexStringLower(SHA256.HashData(Encode(envelope)));

    public static byte[] EncodeValue(object? value)
    {
        var w = new CborWriter(CborConformanceMode.Canonical, convertIndefiniteLengthEncodings: false, allowMultipleRootLevelValues: false);
        Write(w, value, 1);
        return w.Encode();
    }

    private static void Write(CborWriter w, object? value, int depth)
    {
        if (depth > MaxDepth) throw new CborContractException("NESTING_TOO_DEEP", $"deeper than {MaxDepth}");
        switch (value)
        {
            case null: w.WriteNull(); break;
            case string s:
                if (StrictUtf8.GetByteCount(s) > MaxTextBytes) throw new CborContractException("TEXT_TOO_LONG", $"over {MaxTextBytes} bytes");
                w.WriteTextString(s);
                break;
            case long l: w.WriteInt64(l); break;
            case int i: w.WriteInt64(i); break;
            case IEnumerable<KeyValuePair<string, object?>> map:
            {
                var entries = map.Select(kv => (Key: kv.Key, Encoded: EncodeKey(kv.Key), kv.Value)).ToList();
                if (entries.Count > MaxMapEntries) throw new CborContractException("MAP_TOO_LARGE", $"over {MaxMapEntries} entries");
                entries.Sort((a, b) => CompareEncodedKeys(a.Encoded, b.Encoded));
                for (int k = 1; k < entries.Count; k++)
                    if (CompareEncodedKeys(entries[k - 1].Encoded, entries[k].Encoded) == 0)
                        throw new CborContractException("DUPLICATE_KEY", entries[k].Key);
                w.WriteStartMap(entries.Count);
                foreach (var e in entries) { w.WriteTextString(e.Key); Write(w, e.Value, depth + 1); }
                w.WriteEndMap();
                break;
            }
            case IEnumerable<KeyValuePair<string, string>> smap:
                Write(w, smap.Select(kv => new KeyValuePair<string, object?>(kv.Key, kv.Value)).ToList(), depth);
                break;
            default: throw new CborContractException("UNSUPPORTED_TYPE", value.GetType().Name);
        }
    }

    private static byte[] EncodeKey(string key)
    {
        if (StrictUtf8.GetByteCount(key) > MaxTextBytes) throw new CborContractException("TEXT_TOO_LONG", "map key");
        var w = new CborWriter(CborConformanceMode.Canonical);
        w.WriteTextString(key);
        return w.Encode();
    }

    /// <summary>RFC 7049 §3.9 / RFC 8949 §4.2.3: shorter encoding first, then bytewise.</summary>
    private static int CompareEncodedKeys(byte[] a, byte[] b) =>
        a.Length != b.Length ? a.Length.CompareTo(b.Length) : a.AsSpan().SequenceCompareTo(b);

    // ------------------------------------------------------------------ decode --

    /// <summary>Decodes one canonical CBOR value into the small value model, or throws <see cref="CborContractException"/>.</summary>
    public static object? DecodeValue(ReadOnlyMemory<byte> data)
    {
        if (data.Length > MaxInputBytes) throw new CborContractException("TOO_LARGE", $"over {MaxInputBytes} bytes");
        object? value;
        try
        {
            var r = new CborReader(data, CborConformanceMode.Lax, allowMultipleRootLevelValues: true);
            value = Read(r, 1);
            if (r.BytesRemaining != 0) throw new CborContractException("TRAILING_BYTES", $"{r.BytesRemaining} bytes after the value");
        }
        catch (CborContractException) { throw; }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException or FormatException)
        {
            throw new CborContractException("MALFORMED", ex.Message);
        }
        // Canonical form is checked by re-encoding: any other encoding of the same value is refused.
        if (!EncodeValue(value).AsSpan().SequenceEqual(data.Span))
            throw new CborContractException("NON_CANONICAL", "the bytes are not the canonical encoding of their value");
        return value;
    }

    private static object? Read(CborReader r, int depth)
    {
        switch (r.PeekState())
        {
            case CborReaderState.StartMap:
            {
                if (depth > MaxDepth) throw new CborContractException("NESTING_TOO_DEEP", $"deeper than {MaxDepth}");
                int? count = r.ReadStartMap();
                if (count is null) throw new CborContractException("INDEFINITE_LENGTH", "indefinite-length map");
                if (count > MaxMapEntries) throw new CborContractException("MAP_TOO_LARGE", $"{count} entries");
                var map = new Dictionary<string, object?>(StringComparer.Ordinal);
                for (int i = 0; i < count; i++)
                {
                    var keyState = r.PeekState();
                    if (keyState == CborReaderState.StartIndefiniteLengthTextString)
                        throw new CborContractException("INDEFINITE_LENGTH", "indefinite-length key");
                    if (keyState != CborReaderState.TextString) throw new CborContractException("NON_TEXT_KEY", keyState.ToString());
                    string key = ReadText(r);
                    if (!map.TryAdd(key, Read(r, depth + 1))) throw new CborContractException("DUPLICATE_KEY", key);
                }
                r.ReadEndMap();
                return map;
            }
            case CborReaderState.TextString: return ReadText(r);
            case CborReaderState.UnsignedInteger:
            case CborReaderState.NegativeInteger:
                try { return r.ReadInt64(); }
                catch (OverflowException) { throw new CborContractException("INTEGER_OUT_OF_RANGE", "outside int64"); }
            case CborReaderState.Null: r.ReadNull(); return null;
            case CborReaderState.Tag: throw new CborContractException("TAG_NOT_ALLOWED", "tags are not part of the envelope");
            case CborReaderState.StartIndefiniteLengthTextString:
            case CborReaderState.StartIndefiniteLengthByteString:
                throw new CborContractException("INDEFINITE_LENGTH", "indefinite-length string");
            case CborReaderState.Finished: throw new CborContractException("MALFORMED", "no value");
            default: throw new CborContractException("UNSUPPORTED_TYPE", r.PeekState().ToString());
        }
    }

    private static string ReadText(CborReader r)
    {
        var bytes = r.ReadDefiniteLengthTextStringBytes();
        if (bytes.Length > MaxTextBytes) throw new CborContractException("TEXT_TOO_LONG", $"{bytes.Length} bytes");
        try { return StrictUtf8.GetString(bytes.Span); }
        catch (DecoderFallbackException) { throw new CborContractException("INVALID_UTF8", "text is not valid UTF-8"); }
    }

    // ---------------------------------------------------------------- envelope --

    /// <summary>Decodes and structurally checks an envelope. Field semantics are checked by <see cref="ContractRegistry"/>.</summary>
    public static EventEnvelope DecodeEnvelope(ReadOnlyMemory<byte> data)
    {
        if (DecodeValue(data) is not Dictionary<string, object?> m)
            throw new CborContractException("INVALID_ENVELOPE_FIELD", "the envelope is not a map");
        foreach (var key in m.Keys)
            if (!EventEnvelope.FieldNames.Contains(key)) throw new CborContractException("UNKNOWN_ENVELOPE_FIELD", key);
        foreach (var name in EventEnvelope.FieldNames)
            if (!m.ContainsKey(name)) throw new CborContractException("MISSING_ENVELOPE_FIELD", name);

        string Text(string n) => m[n] as string ?? throw new CborContractException("INVALID_ENVELOPE_FIELD", n + " must be text");
        string? TextOrNull(string n) => m[n] switch
        {
            null => null, string s => s, _ => throw new CborContractException("INVALID_ENVELOPE_FIELD", n + " must be text or null")
        };
        long Int(string n) => m[n] is long l ? l : throw new CborContractException("INVALID_ENVELOPE_FIELD", n + " must be an integer");

        if (m["data_classification"] is not null)
            throw new CborContractException("DATA_CLASSIFICATION_UNDEFINED",
                "data classes C0-C4 are undefined until the owner supplies them (owner decision R7)");
        long version = Int("schema_version");
        if (version is < 1 or > int.MaxValue) throw new CborContractException("INVALID_ENVELOPE_FIELD", "schema_version");
        if (!Enum.TryParse<PriorityClass>(Text("priority_class"), ignoreCase: false, out var priority) ||
            !Enum.IsDefined(priority) || Text("priority_class") != priority.ToString())
            throw new CborContractException("INVALID_ENVELOPE_FIELD", "priority_class");
        if (m["payload"] is not Dictionary<string, object?> rawPayload)
            throw new CborContractException("INVALID_ENVELOPE_FIELD", "payload must be a map");
        var payload = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in rawPayload)
            payload[k] = v as string ?? throw new CborContractException("INVALID_ENVELOPE_FIELD", "payload values must be text");

        return new EventEnvelope(Text("event_id"), Text("event_type"), (int)version, Text("device_id"), Text("producer_id"),
            Int("device_sequence"), Text("trace_id"), TextOrNull("correlation_id"), TextOrNull("causation_id"),
            Text("idempotency_key"), Int("event_time_ms"), Int("collection_time_ms"), priority, null, payload);
    }
}

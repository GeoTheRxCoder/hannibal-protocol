using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hannibal.Contracts.Events;
using Hannibal.Core.Storage;

namespace Hannibal.Core.Ingest;

/// <summary>
/// The outcome of one peer message. Codes: ACCEPTED (kept in <c>peer_events</c>); PEER_UNKNOWN_DEVICE,
/// PEER_BAD_MAC, PEER_MALFORMED, PEER_DEVICE_MISMATCH, CONTRACT_VIOLATION, UNKNOWN_CRITICAL_FIELD and
/// PEER_DUPLICATE (refused and recorded as a P0 trust-boundary record); SPOOLED (the store refused the
/// write; the message is kept in the critical-event spool).
/// </summary>
public sealed record PeerResult(bool Accepted, string Code, string? LateReason = null, bool OrderUncertain = false,
    long ClockOffsetMs = 0, long UncertaintyMs = 0)
{
    public bool Late => LateReason is not null;
}

/// <summary>A message from a peer device: the claimed device ID, the envelope's canonical CBOR bytes and an HMAC-SHA256 over them.</summary>
public sealed record PeerMessage(string DeviceId, byte[] Cbor, string MacHex);

/// <summary>
/// Intake for events from other Hannibal devices (Method Addenda item 8, owner decisions R12 and v4-2;
/// slice B2). Peer events are RECORDED ONLY: they are authenticated, ordered per device, marked late or
/// gapped, and kept in <c>peer_events</c>. They never enter the journal (<c>security_events</c>), and no
/// agent stage reads them, so they feed no detection, ladder rung or action until device trust exists
/// (slice E). This class is kept apart from <see cref="TrustedIngestor"/>: a local collector that claims
/// another device's ID is still refused there with FOREIGN_DEVICE.
///
/// Checks, in order: the peer is registered (PEER_UNKNOWN_DEVICE); the message is within the CBOR input
/// limit and its MAC verifies (PEER_MALFORMED, PEER_BAD_MAC); strict canonical CBOR decoding
/// (PEER_MALFORMED, with the decoder's code in the detail); the envelope's device_id is the claimed device
/// (PEER_DEVICE_MISMATCH); the envelope and payload contracts (CONTRACT_VIOLATION, UNKNOWN_CRITICAL_FIELD);
/// priority_class is the policy's class for the type, since a producer never sets priority
/// (CONTRACT_VIOLATION); and the event is new by device sequence and by idempotency key (PEER_DUPLICATE,
/// which covers replay). Each refusal becomes a P0 trust-boundary record with producer <c>peer:&lt;device&gt;</c>.
///
/// Ordering, per device. A sequence below the highest received is kept and marked late (out_of_sequence);
/// history is never rewritten. A jump past the next expected sequence opens a gap with a reconciliation
/// deadline: the gap is reconciled if every missing event arrives by then, and unreconciled otherwise; a
/// missing event that arrives after the deadline is still kept, marked late, and counted in filled_late.
/// Sequences start at 1, so a first event above 1 opens a gap.
///
/// Clock. The offset of a peer's clock (this clock minus the peer's) is estimated as the smallest
/// (collection time - event time) over the device's last <see cref="ClockWindow"/> events that were not
/// late: transport and buffering delay only ever add to that difference, so the smallest is the best
/// estimate. The uncertainty is the spread of that window, at least <see cref="MinUncertaintyMs"/>. An event
/// received more than <see cref="LateAfterMs"/> after its corrected event time is marked late (delayed) and
/// left out of the window. An event whose causation event is on another device (a peer, or this device's
/// journal, which has uncertainty 0) is marked order_uncertain when the two corrected times are within
/// their combined uncertainty, so their order cannot be settled by clocks. Classifying a contradictory order
/// (an effect clearly before its cause) is left to TECE (slice C).
///
/// All values here are provisional (<see cref="ValuesProvisional"/>). There is no admission control for
/// peer events; the peers are a fixed simulated set. Both are documented limits (docs/AGENTS_DEVICES_V08.md).
/// </summary>
public sealed class PeerIntake
{
    public const long GapDeadlineMs = 300_000, MinUncertaintyMs = 1_000, LateAfterMs = 60_000;
    public const int ClockWindow = 32, MaxDeviceIdLength = 120;
    public const bool ValuesProvisional = true;
    public const string ProducerPrefix = "peer:";

    private readonly HannibalStore store;
    private readonly TrustedIngestor boundary;
    private readonly string localDeviceId;
    private readonly Func<long> clock;
    private readonly ContractRegistry _contracts = ContractRegistry.Default;
    private readonly EventPriorityPolicy _priority = EventPriorityPolicy.Default;
    private readonly object _gate = new();
    private readonly Dictionary<string, byte[]> _keys = new(StringComparer.Ordinal);

    /// <param name="boundary">The local ingestor, used only to record refusals as P0 trust-boundary records.</param>
    public PeerIntake(HannibalStore store, TrustedIngestor boundary, string localDeviceId, Func<long> clock)
    {
        this.store = store; this.boundary = boundary; this.localDeviceId = localDeviceId; this.clock = clock;
    }

    /// <summary>
    /// Registers a peer with a SIMULATION key of at least 256 bits. The key is held in memory only and
    /// never stored. This device's own ID cannot be registered as a peer.
    /// </summary>
    public void RegisterPeer(string deviceId, byte[] simulationKey)
    {
        if (string.IsNullOrEmpty(deviceId) || deviceId.Length > MaxDeviceIdLength)
            throw new ArgumentException($"A peer device ID must be 1 to {MaxDeviceIdLength} characters", nameof(deviceId));
        if (StringComparer.Ordinal.Equals(deviceId, localDeviceId))
            throw new ArgumentException("This device cannot be registered as its own peer", nameof(deviceId));
        if (simulationKey.Length < 32) throw new ArgumentException("A peer key must be at least 256 bits", nameof(simulationKey));
        lock (_gate)
        {
            store.InsertPeerDevice(deviceId, clock());
            _keys[deviceId] = (byte[])simulationKey.Clone();
        }
    }

    public IReadOnlyCollection<string> Peers { get { lock (_gate) return _keys.Keys.ToArray(); } }

    public static string ComputeMac(byte[] key, byte[] cbor) => Convert.ToHexStringLower(HMACSHA256.HashData(key, cbor));

    public PeerResult Receive(PeerMessage m) => Receive(m.DeviceId, m.Cbor, m.MacHex);

    public PeerResult Receive(string claimedDeviceId, byte[] cbor, string macHex)
    {
        lock (_gate)
        {
            long now = clock();
            claimedDeviceId ??= "";
            if (!_keys.TryGetValue(claimedDeviceId, out var key))
                return Refuse(claimedDeviceId, null, "PEER_UNKNOWN_DEVICE", "no registered peer has this device ID");
            if (cbor.Length > CanonicalCbor.MaxInputBytes)
                return Refuse(claimedDeviceId, null, "PEER_MALFORMED", $"INPUT_TOO_LARGE: {cbor.Length} bytes");
            if (!MacMatches(key, cbor, macHex))
                return Refuse(claimedDeviceId, null, "PEER_BAD_MAC", null);

            EventEnvelope env;
            try { env = CanonicalCbor.DecodeEnvelope(cbor); }
            catch (CborContractException ex) { return Refuse(claimedDeviceId, null, "PEER_MALFORMED", ex.Message); }
            if (!CanonicalCbor.Encode(env).AsSpan().SequenceEqual(cbor))
                return Refuse(claimedDeviceId, env.EventType, "PEER_MALFORMED", "NON_CANONICAL: the bytes are not the envelope's canonical encoding");
            if (!StringComparer.Ordinal.Equals(env.DeviceId, claimedDeviceId))
                return Refuse(claimedDeviceId, env.EventType, "PEER_DEVICE_MISMATCH", "envelope device_id differs from the claimed device");
            var contract = _contracts.ValidateEnvelope(env);
            if (!contract.Ok) return Refuse(claimedDeviceId, env.EventType, contract.Code, contract.Detail);
            var expected = _priority.Classify(env.EventType);
            if (env.PriorityClass != expected)
                return Refuse(claimedDeviceId, env.EventType, "CONTRACT_VIOLATION",
                    $"priority_class {env.PriorityClass} is not the policy's class {expected} for {env.EventType}; a producer never sets priority");

            try
            {
                if (store.PeerSeqExists(env.DeviceId, env.DeviceSequence))
                    return Refuse(claimedDeviceId, env.EventType, "PEER_DUPLICATE", $"device sequence {env.DeviceSequence} was already received");
                if (store.PeerKeyHolder(env.IdempotencyKey) is { } holder)
                    return Refuse(claimedDeviceId, env.EventType, "PEER_DUPLICATE",
                        $"idempotency key already used by {holder.DeviceId} sequence {holder.Seq}");

                PeerResult result = default!;
                store.Transact(() =>
                {
                    store.ExpirePeerGaps(now);
                    result = Accept(env, cbor, now);
                });
                return result;
            }
            catch (SqliteException ex)
            {
                store.Critical.Fail(now, "peer_intake", ex, "peer_event", new JsonObject
                {
                    ["device_id"] = env.DeviceId, ["device_sequence"] = env.DeviceSequence, ["event_id"] = env.EventId,
                    ["event_type"] = env.EventType, ["received_ms"] = now,
                    ["envelope_sha256"] = Convert.ToHexStringLower(SHA256.HashData(cbor)),
                    ["cbor_base64"] = Convert.ToBase64String(cbor),
                });
                return new PeerResult(false, "SPOOLED");
            }
        }
    }

    /// <summary>Marks every open gap past its deadline as unreconciled. Returns how many were closed.</summary>
    public int Sweep()
    {
        lock (_gate)
        {
            long now = clock();
            try { return store.ExpirePeerGaps(now); }
            catch (SqliteException) { store.Critical.Note(now, "peer_gap_sweep"); return 0; } // retried on the next sweep or receipt
        }
    }

    private PeerResult Accept(EventEnvelope env, byte[] cbor, long now)
    {
        string device = env.DeviceId;
        long seq = env.DeviceSequence;
        long highest = store.PeerHighestSeq(device);

        // Clock: estimate from the window as it stood before this event.
        long sample = now - env.EventTimeMs;
        var window = store.PeerClockWindow(device, ClockWindow);
        long offset = window.Count == 0 ? sample : window.Min();
        string? lateReason = seq < highest ? "out_of_sequence" : sample - offset > LateAfterMs ? "delayed" : null;
        long uncertainty;
        if (lateReason is null)
        {
            // A timely event joins the window (dropping the oldest when the window is full).
            var joined = window.Take(ClockWindow - 1).Append(sample).ToList();
            offset = joined.Min();
            uncertainty = Math.Max(MinUncertaintyMs, joined.Max() - joined.Min());
        }
        else uncertainty = Math.Max(MinUncertaintyMs, window.Count == 0 ? 0 : window.Max() - window.Min());

        // Gaps: a jump opens one; an out-of-sequence event fills the gap it belongs to.
        if (seq > highest + 1)
            store.InsertPeerGap(device, highest + 1, seq - 1, now, now + GapDeadlineMs);
        else if (seq < highest && store.PeerGapFor(device, seq) is { } gap)
        {
            if (gap.Status == "open") store.FillPeerGap(gap.GapId, now);
            else store.FillPeerGapLate(gap.GapId);
        }

        bool orderUncertain = OrderUncertain(env, offset, uncertainty);
        store.InsertPeerEvent(device, seq, env.EventId, env.EventType, env.ProducerId, env.TraceId, env.CausationId,
            env.CorrelationId, env.IdempotencyKey, env.EventTimeMs, now, store.PeerNextOrder(), env.PriorityClass.ToString(),
            lateReason, orderUncertain, offset, uncertainty, JsonSerializer.Serialize(env.Payload),
            Convert.ToHexStringLower(SHA256.HashData(cbor)));
        return new PeerResult(true, "ACCEPTED", lateReason, orderUncertain, offset, uncertainty);
    }

    /// <summary>
    /// True when this event's causation event is on another device and the two corrected times are within
    /// their combined uncertainty. A cause on the same device is ordered by sequence; an unknown cause is
    /// left to TECE (slice C) as a missing dependency.
    /// </summary>
    private bool OrderUncertain(EventEnvelope env, long offset, long uncertainty)
    {
        if (string.IsNullOrEmpty(env.CausationId)) return false;
        long corrected = env.EventTimeMs + offset;
        if (store.PeerEventTime(env.CausationId) is { } peerCause)
        {
            if (StringComparer.Ordinal.Equals(peerCause.DeviceId, env.DeviceId)) return false;
            long causeAt = peerCause.EventTimeMs + peerCause.OffsetMs;
            return Math.Abs(corrected - causeAt) <= uncertainty + peerCause.UncertaintyMs;
        }
        if (store.LocalEventTime(env.CausationId) is { } localCause)
            return Math.Abs(corrected - localCause.ObservedMs) <= uncertainty; // this device's clock: uncertainty 0
        return false;
    }

    private PeerResult Refuse(string claimedDevice, string? kind, string code, string? detail)
    {
        boundary.RecordBoundary(ProducerPrefix + claimedDevice, "peer", kind, claimedDevice, code, detail);
        return new PeerResult(false, code);
    }

    private static bool MacMatches(byte[] key, byte[] cbor, string? macHex)
    {
        if (string.IsNullOrEmpty(macHex) || macHex.Length != 64) return false;
        byte[] given;
        try { given = Convert.FromHexString(macHex); }
        catch (FormatException) { return false; }
        return CryptographicOperations.FixedTimeEquals(given, HMACSHA256.HashData(key, cbor));
    }
}

/// <summary>
/// A simulated peer device for the scenario harness and tests: stamps device sequences, applies a clock
/// skew, builds the envelope with the policy's priority class, encodes it as canonical CBOR and MACs it
/// with the peer's simulation key.
/// </summary>
public sealed class PeerSigner(string deviceId, byte[] simulationKey, long clockSkewMs = 0)
{
    public const string ProducerId = "sim-peer-sensor";
    private long _seq;
    public string DeviceId => deviceId;
    public long ClockSkewMs => clockSkewMs;
    public long LastSequence => Interlocked.Read(ref _seq);

    /// <param name="localNowMs">This device's clock; the peer's clock reads <c>localNowMs + clockSkewMs</c>.</param>
    /// <param name="peerEventTimeMs">The event time on the peer's clock; the peer's "now" when null.</param>
    /// <param name="sequence">An explicit device sequence (for replays and reorders); the next one when null.</param>
    public (PeerMessage Message, EventEnvelope Envelope) Make(string eventType, long localNowMs,
        IReadOnlyDictionary<string, string>? payload = null, string? causationId = null, string? correlationId = null,
        long? peerEventTimeMs = null, long? sequence = null)
    {
        long seq;
        if (sequence is { } s)
        {
            seq = s;
            long cur;
            while ((cur = Interlocked.Read(ref _seq)) < s && Interlocked.CompareExchange(ref _seq, s, cur) != cur) { }
        }
        else seq = Interlocked.Increment(ref _seq);
        long peerNow = localNowMs + clockSkewMs;
        string eventId = HannibalStore.StableId("pevt", deviceId, seq.ToString());
        var registry = ContractRegistry.Default;
        int version = registry.IsRegistered(eventType) ? registry.CurrentVersion(eventType) : 1;
        var env = new EventEnvelope(eventId, eventType, version, deviceId, ProducerId,
            seq, "trace-" + eventId, correlationId, causationId, eventId, peerEventTimeMs ?? peerNow, peerNow,
            EventPriorityPolicy.Default.Classify(eventType), null, payload ?? new Dictionary<string, string>());
        byte[] cbor = CanonicalCbor.Encode(env);
        return (new PeerMessage(deviceId, cbor, PeerIntake.ComputeMac(simulationKey, cbor)), env);
    }

    /// <summary>A message for the same envelope with a MAC made under a different key.</summary>
    public static PeerMessage Forge(PeerMessage genuine)
    {
        var wrongKey = RandomNumberGenerator.GetBytes(32);
        return genuine with { MacHex = PeerIntake.ComputeMac(wrongKey, genuine.Cbor) };
    }

    /// <summary>Simulates events this peer produced but never delivered (advances the sequence).</summary>
    public void SkipSequence(int count) => Interlocked.Add(ref _seq, count);
}

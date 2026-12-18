using System.Text.Json;
using Hannibal.Contracts;
using Hannibal.Core.Storage;

namespace Hannibal.Core.Agents;

/// <summary>The schedulable stages of the Core pipeline (Method Addenda item 4, owner decision R10).</summary>
public enum AgentStage
{
    /// <summary>Builds the process tree and the evidence graph from the journal.</summary>
    Reconnaissance,
    /// <summary>Rule findings from the journal. Needs Reconnaissance's process tree.</summary>
    ThreatDetection,
    /// <summary>Feature windows and triage-only scores from the journal. Needs Reconnaissance's process tree.</summary>
    TacticalML,
    /// <summary>ThreatAnalysis, then Overwatch (the only decider), then CounterOffensive (simulated local countermeasures).</summary>
    Decision,
}

public enum AgentFaultMode { Slow, Crash, Stall }

/// <summary>
/// Fault injection for the engineering simulation only (slice B2 scenarios and tests). Core accepts a plan
/// only through its constructor, and Core runs only in simulation mode. No configuration file, IPC message or
/// console route can create one: the Windows hosts, the desktop app and the console never reference this type
/// (tests/python/test_agent_faults.py checks that). A plan that is never given means no fault, ever.
/// </summary>
public sealed class AgentFaultPlan
{
    private readonly object _gate = new();
    private readonly Dictionary<AgentStage, (int PerRound, long UntilMs)> _slow = new();
    private readonly Dictionary<AgentStage, long> _stall = new();
    private readonly Dictionary<AgentStage, int> _crash = new();

    public static AgentStage StageOf(AgentId agent) => agent switch
    {
        AgentId.Reconnaissance => AgentStage.Reconnaissance,
        AgentId.ThreatDetection => AgentStage.ThreatDetection,
        AgentId.TacticalML => AgentStage.TacticalML,
        AgentId.ThreatAnalysis or AgentId.Overwatch or AgentId.CounterOffensive => AgentStage.Decision,
        _ => throw new ArgumentException("Sentry is the trusted ingestor; it is not a schedulable stage", nameof(agent)),
    };

    /// <summary>The stage handles at most <paramref name="perRound"/> items per pump until <paramref name="untilMs"/>.</summary>
    public void Slow(AgentStage stage, int perRound, long untilMs = long.MaxValue)
    {
        if (perRound < 1) throw new ArgumentOutOfRangeException(nameof(perRound));
        lock (_gate) _slow[stage] = (perRound, untilMs);
    }

    /// <summary>The stage does nothing until <paramref name="untilMs"/>.</summary>
    public void Stall(AgentStage stage, long untilMs) { lock (_gate) _stall[stage] = untilMs; }

    /// <summary>The stage throws on its next <paramref name="times"/> attempts, one attempt per restart.</summary>
    public void Crash(AgentStage stage, int times)
    {
        if (times < 1) throw new ArgumentOutOfRangeException(nameof(times));
        lock (_gate) _crash[stage] = _crash.GetValueOrDefault(stage) + times;
    }

    internal int? SlowPerRound(AgentStage s, long now)
    {
        lock (_gate) return _slow.TryGetValue(s, out var v) && now < v.UntilMs ? v.PerRound : null;
    }

    internal bool Stalled(AgentStage s, long now) { lock (_gate) return _stall.TryGetValue(s, out var t) && now < t; }

    internal long? StalledUntil(AgentStage s, long now) { lock (_gate) return _stall.TryGetValue(s, out var t) && now < t ? t : null; }

    internal bool TakeCrash(AgentStage s)
    {
        lock (_gate)
        {
            if (_crash.GetValueOrDefault(s) <= 0) return false;
            _crash[s]--;
            return true;
        }
    }

    internal bool Active(AgentStage s, long now) =>
        SlowPerRound(s, now) is not null || Stalled(s, now) || PendingCrashes(s) > 0;

    internal int PendingCrashes(AgentStage s) { lock (_gate) return _crash.GetValueOrDefault(s); }
}

/// <summary>Thrown by a stage that the fault plan told to crash. Never thrown without a plan.</summary>
public sealed class SimulatedAgentFault(AgentStage stage) : Exception($"Simulated fault in {stage} (engineering simulation)");

/// <summary>What the supervisor reports about one stage.</summary>
public sealed record StageStatus(AgentStage Stage, string State, long Lag, int Restarts, int Crashes, long? RestartAtMs, string Detail);

/// <summary>
/// Supervises the Core pipeline's stages (Method Addenda item 4, owner decision R10; docs/EVENT_FABRIC_V08.md):
/// <list type="bullet">
/// <item>Each journal stage has its own consumer offset (<c>agent:&lt;stage&gt;</c>) and its own transaction per entry.</item>
/// <item>A stage takes an entry only when the stage it depends on has passed it, so a slow or failed stage holds
/// back only the stages that need its output. With no fault the work order is exactly the pre-B2 order:
/// Reconnaissance, ThreatDetection, TacticalML for each entry, then the decision stage.</item>
/// <item>An unexpected exception crashes only that stage. It restarts after a backoff on the simulated clock and
/// rebuilds its in-memory state; after too many crashes it is quarantined until Core restarts. A store failure is
/// not a crash: it takes the degraded-security path (<see cref="CriticalPersistence"/>).</item>
/// </list>
/// The backoff, quarantine and queue values are provisional (owner decisions v5).
/// </summary>
public sealed class AgentSupervisor
{
    public const int BatchPerRound = 500;
    public const int IncidentQueueBound = 1000;
    public const long BackoffBaseMs = 1_000, BackoffCapMs = 60_000;
    public const int QuarantineCrashes = 5;
    public const long QuarantineWindowMs = 300_000;
    public const bool ValuesProvisional = true;

    public static readonly AgentStage[] JournalStages = [AgentStage.Reconnaissance, AgentStage.ThreatDetection, AgentStage.TacticalML];

    public static string OffsetName(AgentStage s) => "agent:" + s;

    private sealed class State
    {
        public readonly List<long> CrashTimes = new();
        public int Crashes, Restarts;
        public long? RestartAtMs;
        public bool Quarantined;
        public string? LastError;
    }

    private readonly HannibalStore _store;
    private readonly AgentFaultPlan? _faults;
    private readonly Dictionary<AgentStage, State> _state = Enum.GetValues<AgentStage>().ToDictionary(s => s, _ => new State());
    private readonly List<(long From, long? To)> _decisionOutages = new();

    /// <summary>Decisions and broker requests made by the decision stage (the only stage allowed to make them).</summary>
    public long DecisionsMade { get; internal set; }
    public long BrokerRequests { get; internal set; }
    public int DecisionQueueLength { get; internal set; }

    private readonly Dictionary<AgentStage, long> _processed = JournalStages.ToDictionary(s => s, _ => 0L);

    /// <summary>Journal entries a stage committed since this supervisor started (each once, in sequence order).
    /// With the offset this shows that no entry was skipped: a stage that started at offset 0 has processed
    /// exactly the entries at or below its offset.</summary>
    public long Processed(AgentStage s) => _processed.GetValueOrDefault(s);

    internal void NoteProcessed(AgentStage s) => _processed[s]++;

    public AgentSupervisor(HannibalStore store, AgentFaultPlan? faults, string legacyConsumer, long nowMs)
    {
        _store = store; _faults = faults;
        // Stores made before B2 had one pipeline offset: each stage starts from it.
        long legacy = store.GetOffset(legacyConsumer);
        foreach (var s in JournalStages)
            if (store.Db.Scalar(Storage.Sql.GetOffset, OffsetName(s)) is null)
                store.SetOffset(OffsetName(s), legacy, nowMs);
    }

    public bool FaultPlanPresent => _faults is not null;

    public long Offset(AgentStage s) => _store.GetOffset(OffsetName(s));

    /// <summary>The offset every journal stage has passed: the pre-B2 pipeline offset.</summary>
    public long CommonOffset() => JournalStages.Min(Offset);

    /// <summary>A stage may work now: not quarantined, not waiting for a restart, not stalled.</summary>
    public bool CanRun(AgentStage s, long now)
    {
        var st = _state[s];
        return !st.Quarantined && st.RestartAtMs is null && !(_faults?.Stalled(s, now) ?? false);
    }

    internal int Budget(AgentStage s, long now, int max) => Math.Min(max, _faults?.SlowPerRound(s, now) ?? max);

    internal bool FaultActive(AgentStage s, long now) => _faults?.Active(s, now) ?? false;

    /// <summary>Restarts crashed stages whose backoff has passed. <paramref name="rebuild"/> recreates a stage's state.</summary>
    internal void RestartDue(long now, Action<AgentStage> rebuild)
    {
        foreach (var (s, st) in _state)
        {
            if (st.Quarantined || st.RestartAtMs is not { } at || now < at) continue;
            rebuild(s);
            st.RestartAtMs = null;
            st.Restarts++;
            _store.Audit.Append(now, "AGENT_RESTART", JsonSerializer.Serialize(new { stage = s.ToString(), restarts = st.Restarts }));
            if (s == AgentStage.Decision) CloseOutage(now);
        }
    }

    /// <summary>Throws <see cref="SimulatedAgentFault"/> if the fault plan says this attempt crashes.</summary>
    internal void MaybeFault(AgentStage s)
    {
        if (_faults?.TakeCrash(s) == true) throw new SimulatedAgentFault(s);
    }

    /// <summary>Records a crash of one stage. Store failures are not crashes and are rethrown by the caller.</summary>
    internal void Crashed(AgentStage s, long now, Exception ex)
    {
        if (ex is SqliteException) throw new InvalidOperationException("A store failure is not an agent crash", ex);
        var st = _state[s];
        st.Crashes++;
        st.CrashTimes.Add(now);
        st.CrashTimes.RemoveAll(t => t < now - QuarantineWindowMs);
        st.LastError = ex is SimulatedAgentFault ? "simulated fault" : ex.GetType().Name;
        if (st.CrashTimes.Count >= QuarantineCrashes)
        {
            st.Quarantined = true;
            st.RestartAtMs = null;
        }
        else
        {
            long backoff = Math.Min(BackoffCapMs, BackoffBaseMs << Math.Min(20, st.CrashTimes.Count - 1));
            st.RestartAtMs = now + backoff;
        }
        if (s == AgentStage.Decision && (_decisionOutages.Count == 0 || _decisionOutages[^1].To is not null))
            _decisionOutages.Add((now, null));
        _store.Audit.Append(now, st.Quarantined ? "AGENT_QUARANTINED" : "AGENT_CRASH", JsonSerializer.Serialize(new
        {
            stage = s.ToString(), error = st.LastError, crashes = st.Crashes, restart_at_ms = st.RestartAtMs,
            quarantined = st.Quarantined, provisional_values = ValuesProvisional,
        }));
    }

    internal void NoteDecisionStall(long now)
    {
        if (_decisionOutages.Count == 0 || _decisionOutages[^1].To is not null) _decisionOutages.Add((now, null));
    }

    internal void CloseOutage(long now)
    {
        if (_decisionOutages.Count > 0 && _decisionOutages[^1].To is null) _decisionOutages[^1] = (_decisionOutages[^1].From, now);
    }

    /// <summary>Periods in which the decision stage could not run: crashed, quarantined or stalled.</summary>
    public IReadOnlyList<(long From, long? To)> DecisionOutages => _decisionOutages;

    public StageStatus Status(AgentStage s, long now)
    {
        var st = _state[s];
        long head = _store.JournalHead();
        long lag = s == AgentStage.Decision ? DecisionQueueLength : Math.Max(0, head - Offset(s));
        string state;
        string detail;
        if (st.Quarantined)
        {
            state = "quarantined";
            detail = $"Quarantined after {QuarantineCrashes} crashes within {QuarantineWindowMs / 60_000} minutes; restarts when Core restarts";
        }
        else if (st.RestartAtMs is { } at)
        {
            state = "crashed";
            detail = $"Crashed ({st.LastError}); restart in {Math.Max(0, at - now) / 1000.0:0.#} s";
        }
        else if (_faults?.StalledUntil(s, now) is { } until)
        {
            state = "stalled";
            detail = $"Stalled for {Math.Max(0, until - now) / 1000.0:0.#} s more";
        }
        else if (_faults?.SlowPerRound(s, now) is { } per)
        {
            state = "slow";
            detail = $"Slow: at most {per} per round";
        }
        else if (s == AgentStage.Decision && DecisionQueueLength > IncidentQueueBound)
        {
            state = "backlogged";
            detail = $"{DecisionQueueLength} incidents waiting (bound {IncidentQueueBound}; nothing is dropped)";
        }
        else
        {
            state = "healthy";
            detail = "";
        }
        return new StageStatus(s, state, lag, st.Restarts, st.Crashes, st.RestartAtMs, detail);
    }
}

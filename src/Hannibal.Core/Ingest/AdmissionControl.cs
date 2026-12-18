using Hannibal.Contracts.Events;

namespace Hannibal.Core.Ingest;

public enum AdmissionOutcome
{
    /// <summary>Journaled within the window's capacity.</summary>
    Admit,
    /// <summary>P1 or P2 journaled past the shared capacity, from the alert overflow allowance. Counted.</summary>
    AdmitOverBudget,
    /// <summary>P3 merged into an earlier identical event of the window; the count is kept on that event.</summary>
    Coalesce,
    /// <summary>P3 not journaled because the shared capacity is spent. Counted.</summary>
    SampleOut,
    /// <summary>P1 or P2 refused past the overflow allowance. Explicit, recorded and counted; never silent.</summary>
    RejectOverload,
    /// <summary>P0 record past the whole window capacity: merged into one counted record per collector and code.</summary>
    MergeP0,
}

public sealed record AdmissionDecision(AdmissionOutcome Outcome, long WindowStartMs, long CoalesceIntoSeq = 0)
{
    /// <summary>The intake counter this outcome increments.</summary>
    public string Counter => Outcome switch
    {
        AdmissionOutcome.Admit => "admitted",
        AdmissionOutcome.AdmitOverBudget => "over_budget",
        AdmissionOutcome.Coalesce => "coalesced",
        AdmissionOutcome.SampleOut => "sampled_out",
        AdmissionOutcome.RejectOverload => "rejected_overload",
        _ => "merged_records",
    };
}

/// <summary>
/// Bounded intake in front of the journal (Method Addenda, Event Priority and Overload Policy v1.1;
/// values provisional under owner decision R17, from contracts/events/priority_policy.json).
///
/// Capacity is counted per window of the device clock. Below <c>coalesce_from</c> every event is admitted
/// in arrival order, exactly as before slice B, so ordinary load changes nothing. Under load:
/// <list type="bullet">
/// <item>P0 may use the whole window capacity; P1-P3 together may use it minus the P0 reserve. Past
/// the capacity, P0 records are merged into counted records: a P0 record is never dropped.</item>
/// <item>P1 and P2 are never merged or sampled. Past the shared capacity they use the alert overflow
/// allowance (counted as over budget); past that they are refused explicitly with OVERLOAD_REJECTED.</item>
/// <item>P3 repeats (same collector, type, subject, process and path) are merged into the window's first
/// such event once the window holds <c>coalesce_from</c> events; past the shared capacity P3 is sampled
/// out. Both are counted.</item>
/// </list>
/// The decision is made before the write; the caller records every outcome in the intake counters.
/// </summary>
public sealed class AdmissionControl(AdmissionSettings settings)
{
    private readonly Dictionary<string, long> _firstOfKind = new(StringComparer.Ordinal);
    private long _windowStart = long.MinValue;
    private int _used, _overflow;

    public AdmissionSettings Settings => settings;
    public long WindowStartMs => _windowStart;
    public int UsedInWindow => _used;
    public int OverflowInWindow => _overflow;

    /// <summary>Whether the window that holds <paramref name="nowMs"/> has passed the point where load rules apply.</summary>
    public bool UnderLoad(long nowMs) => WindowOf(nowMs) == _windowStart && _used >= settings.CoalesceFrom;

    public long WindowOf(long nowMs) => nowMs - ((nowMs % settings.WindowMs) + settings.WindowMs) % settings.WindowMs;

    private void Roll(long nowMs)
    {
        long w = WindowOf(nowMs);
        if (w == _windowStart) return;
        _windowStart = w; _used = 0; _overflow = 0; _firstOfKind.Clear();
    }

    public AdmissionDecision Decide(PriorityClass priority, string coalesceKey, long nowMs)
    {
        Roll(nowMs);
        int shared = settings.WindowCapacity - settings.P0Reserve;
        switch (priority)
        {
            case PriorityClass.P0:
                if (_used < settings.WindowCapacity) { _used++; return new(AdmissionOutcome.Admit, _windowStart); }
                return new(AdmissionOutcome.MergeP0, _windowStart);
            case PriorityClass.P3:
                if (_used >= settings.CoalesceFrom && _firstOfKind.TryGetValue(coalesceKey, out var first))
                    return new(AdmissionOutcome.Coalesce, _windowStart, first);
                if (_used < shared) { _used++; return new(AdmissionOutcome.Admit, _windowStart); }
                return new(AdmissionOutcome.SampleOut, _windowStart);
            default: // P1, P2
                if (_used < shared) { _used++; return new(AdmissionOutcome.Admit, _windowStart); }
                if (_overflow < settings.AlertOverflow) { _overflow++; return new(AdmissionOutcome.AdmitOverBudget, _windowStart); }
                return new(AdmissionOutcome.RejectOverload, _windowStart);
        }
    }

    /// <summary>Remembers the journal entry of an admitted P3 event, so later repeats in the window can merge into it.</summary>
    public void Remember(string coalesceKey, long eventSeq) => _firstOfKind.TryAdd(coalesceKey, eventSeq);

    /// <summary>Undoes the capacity a decision took, when its write then failed.</summary>
    public void Release(AdmissionDecision d)
    {
        if (d.WindowStartMs != _windowStart) return;
        if (d.Outcome == AdmissionOutcome.Admit && _used > 0) _used--;
        if (d.Outcome == AdmissionOutcome.AdmitOverBudget && _overflow > 0) _overflow--;
    }
}

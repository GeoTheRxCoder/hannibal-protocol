// CSVSE rollback and recovery drill (SPEC-001 Method Addenda items 1 and 22; owner decisions R16, R18).
//
// A library-level drill in one process, on a synthetic clock, with a labelled test signing key.
// It shows that a failed model release can be replaced by the previous known-good artifact
// WITHOUT the failed engine: the known-good payload is re-issued as a new, higher bundle
// version (signed bundles only move forward), and the old versions are refused as rollbacks.
// It does not exercise the Windows updater, a service restart or real release keys, and it
// changes nothing on this machine. Engineering simulation evidence only.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hannibal.Core.Crypto;
using Hannibal.Core.Relay;
using Hannibal.Fixtures;

namespace Hannibal.Simulator;

public static class RollbackDrill
{
    public const string Format = "rollback-drill/1";
    private const long Now = 1_900_000_000_000L, Day = 86_400_000L;
    private const string BundleId = "model-drill";

    private static object Model(string id, double threshold) => new
    {
        feature_schema = SignedModelLoader.ExpectedSchema, model_id = id, min_coverage = 0.9, is_candidate_only = false,
        winsor_caps = Enumerable.Repeat(10.0, 8), mean = Enumerable.Repeat(0.5, 8), scale = Enumerable.Repeat(1.0, 8),
        centroids = new[] { Enumerable.Repeat(0.0, 8) }, thresholds = new[] { threshold }
    };

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    private static string PayloadSha(VerifiedBundle b) => Hex(SHA256.HashData(Encoding.UTF8.GetBytes(b.Payload.GetRawText())));

    public static int Run(string outDir, Action<string> say)
    {
        Directory.CreateDirectory(outDir);
        var signer = new TestSigner();
        var trust = signer.Root();
        var steps = new JsonArray();
        bool ok = true;
        void Check(string name, bool passed, string detail)
        {
            ok &= passed;
            steps.Add(new JsonObject { ["check"] = name, ["passed"] = passed, ["detail"] = detail });
            say($"  {(passed ? "PASS" : "FAIL")} {name}: {detail}");
        }
        say("HANNIBAL PROTOCOL / CSVSE ROLLBACK DRILL / engineering simulation - no system changes");

        // 1. The known-good release (version 3) is active.
        var v3 = TestSigner.Bundle("model", BundleId, 3, Now - 1, Now + Day, Model("km-known-good", 2.0));
        var v3Sig = signer.Sign(v3);
        var good = SignedBundleVerifier.Verify(v3, v3Sig, trust, "model", Now, 2);
        var (goodModel, goodCode) = SignedModelLoader.Load(v3, v3Sig, trust, Now, 2);
        Check("known_good_loads", good.Ok && goodModel is { ShadowOnly: false }, $"version 3 {goodCode}");

        // 2. A new release (version 4) replaces it.
        var v4 = TestSigner.Bundle("model", BundleId, 4, Now - 1, Now + Day, Model("km-failed", 0.5));
        var v4Sig = signer.Sign(v4);
        var failed = SignedBundleVerifier.Verify(v4, v4Sig, trust, "model", Now, 3);
        var (failedModel, failedCode) = SignedModelLoader.Load(v4, v4Sig, trust, Now, 3);
        Check("new_release_loads", failed.Ok && failedModel is not null, $"version 4 {failedCode}");
        if (goodModel is null || failedModel is null || !good.Ok || !failed.Ok)
            return Finish(outDir, say, false, steps, good, failed, null);

        // 3. Rollback trigger: the new release flags a benign reference window that the known-good one does not.
        double[] benign = new double[8];
        var sNew = failedModel!.Scorer.Score(benign, 1.0);
        var sGood = goodModel!.Scorer.Score(benign, 1.0);
        bool trigger = sNew.IsScorable && sNew.AnomalyRatio >= 1.0 && sGood.AnomalyRatio < 1.0;
        Check("rollback_trigger", trigger,
            $"benign reference window: new release ratio {sNew.AnomalyRatio:0.###}, known-good ratio {sGood.AnomalyRatio:0.###}");

        // 4. Recovery without the failed engine: it is dropped before recovery starts, and nothing below calls it.
        failedModel = null;
        var v5 = TestSigner.Bundle("model", BundleId, 5, Now, Now + Day, Model("km-known-good", 2.0));
        var v5Sig = signer.Sign(v5);
        var restored = SignedBundleVerifier.Verify(v5, v5Sig, trust, "model", Now, 4);
        var (restoredModel, restoredCode) = SignedModelLoader.Load(v5, v5Sig, trust, Now, 4);
        Check("known_good_reissued_as_version_5", restored.Ok && restoredModel is { ShadowOnly: false }, $"version 5 {restoredCode}");
        if (restoredModel is null || !restored.Ok) return Finish(outDir, say, false, steps, good, failed, restored);
        bool same = PayloadSha(restored.Bundle!) == PayloadSha(good.Bundle!);
        Check("restored_artifact_is_known_good", same, "payload SHA-256 of version 5 equals that of version 3");
        var sRestored = restoredModel.Scorer.Score(benign, 1.0);
        Check("restored_behaviour_matches_known_good", Math.Abs(sRestored.AnomalyRatio - sGood.AnomalyRatio) < 1e-12,
            $"benign reference window ratio {sRestored.AnomalyRatio:0.###}");

        // 5. The old bundles cannot be replayed once version 5 is accepted.
        var replayGood = SignedModelLoader.Load(v3, v3Sig, trust, Now, 5).Code;
        var replayFailed = SignedModelLoader.Load(v4, v4Sig, trust, Now, 5).Code;
        Check("replay_of_older_versions_refused", replayGood == "BUNDLE_ROLLBACK" && replayFailed == "BUNDLE_ROLLBACK",
            $"version 3: {replayGood}; version 4: {replayFailed}");

        return Finish(outDir, say, ok, steps, good, failed, restored);
    }

    private static JsonObject Part(int version, BundleResult? r) => new()
    {
        ["version"] = version,
        ["artifact_sha256"] = r is { Ok: true } ? PayloadSha(r.Bundle!) : null,
        ["bundle_sha256"] = r?.Bundle?.Sha256
    };

    private static int Finish(string outDir, Action<string> say, bool ok, JsonArray steps,
        BundleResult good, BundleResult failed, BundleResult? restored)
    {
        var receipt = new JsonObject
        {
            ["format"] = Format,
            ["evidence_class"] = ScenarioHarness.EvidenceClass,
            ["simulated"] = true,
            ["passed"] = ok,
            ["artifact_type"] = "model",
            ["bundle_id"] = BundleId,
            ["known_good"] = Part(3, good),
            ["failed"] = Part(4, failed),
            ["restored"] = Part(5, restored),
            ["trigger_reason"] = "new release flags a benign reference window that the known-good release does not",
            ["checks"] = steps,
            ["limits"] = "Library-level drill in one process on a synthetic clock with a labelled test signing key. " +
                         "It does not exercise the Windows updater, a service restart or real release keys. " +
                         "Engineering simulation evidence only."
        };
        string path = Path.Combine(outDir, "rollback_drill.json");
        File.WriteAllText(path, receipt.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        say($"Rollback drill {(ok ? "passed" : "FAILED")}. Receipt: {path}");
        return ok ? 0 : 1;
    }
}

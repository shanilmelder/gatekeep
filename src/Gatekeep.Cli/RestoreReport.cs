using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Gatekeep.Kernel.Records;

namespace Gatekeep.Cli;

/// <summary>One object a backup manifest lists: its key, size and SHA-256 in lower-case hex.</summary>
public sealed record BackupObject(string Key, long Size, string Sha256);

/// <summary>
/// A signed <c>backup_manifest</c> record (Story 12.1), as <c>gatekeep restore fetch</c> and
/// <c>gatekeep restore</c> read it (Story 12.2): parsed from its exact canonical bytes, its signature not
/// yet checked. Only a record whose every field is the shape <see cref="BackupShipper"/> writes is one.
/// </summary>
public sealed partial record BackupManifest(
    string Label,
    string Version,
    DateTimeOffset TakenAt,
    int MasterKeyGeneration,
    IReadOnlyList<BackupObject> Objects,
    DateTimeOffset WrittenAt)
{
    /// <summary>The prefix every manifest is listed under.</summary>
    public static readonly string RecordPrefix = $"records/{BackupShipper.ManifestKind}/";

    /// <summary>The manifest, or null when <paramref name="record"/> isn't a signed record of this shape.</summary>
    public static BackupManifest? TryParse(ReadOnlySpan<byte> record)
    {
        if (!OffServerRecords.TryRead(record, out var signed, out _)
            || Text(signed["kind"]) != BackupShipper.ManifestKind
            || !RestoreTimes.TryParseRecordTime(Text(signed["writtenAt"]), out var writtenAt)
            || signed["payload"] is not JsonObject payload
            || Text(payload["label"]) is not { } label
            || !BackupShipper.IsLabel(label)
            || Text(payload["version"]) is not { Length: > 0 } version
            || !RestoreTimes.TryParseSecond(Text(payload["takenAt"]), out var takenAt)
            || payload["masterKeyGeneration"] is not JsonValue generationValue
            || generationValue.GetValueKind() != JsonValueKind.Number
            || !generationValue.TryGetValue<int>(out var generation)
            || generation < 1
            || payload["objects"] is not JsonArray listed)
        {
            return null;
        }

        var prefix = BackupShipper.Prefix(label);
        var objects = new List<BackupObject>();
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in listed)
        {
            if (item is not JsonObject entry
                || Text(entry["key"]) is not { } key
                || !OffServerObjectKey.IsValid(key)
                || !key.StartsWith(prefix, StringComparison.Ordinal)
                || !keys.Add(key)
                || entry["size"] is not JsonValue sizeValue
                || sizeValue.GetValueKind() != JsonValueKind.Number
                || !sizeValue.TryGetValue<long>(out var size)
                || size < 0
                || Text(entry["sha256"]) is not { } sha256
                || !Sha256Pattern().IsMatch(sha256))
            {
                return null;
            }

            objects.Add(new BackupObject(key, size, sha256));
        }

        return keys.Contains(prefix + BackupShipper.SnapshotObject)
            ? new BackupManifest(label, version, takenAt, generation, objects, writtenAt)
            : null;
    }

    internal static string? Text(JsonNode? node) =>
        node is JsonValue value && value.GetValueKind() == JsonValueKind.String ? value.GetValue<string>() : null;

    [GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial Regex Sha256Pattern();
}

/// <summary>
/// One signed <c>audit_segment</c> record (Story 7.2), as the restore report reads it: the chain it
/// came from, the head it shipped up to and when it was written. Its signature not yet checked.
/// </summary>
public sealed record HeadRecord(string File, string Chain, long Epoch, long Seq, DateTimeOffset WrittenAt)
{
    /// <summary>The record kind every shipped segment is written as.</summary>
    public const string Kind = Gatekeep.Modules.Operations.Contracts.IAuditShipLoop.RecordKind;

    /// <summary>The head, or null when <paramref name="record"/> isn't a signed segment record of the shape the ship loop writes.</summary>
    public static HeadRecord? TryParse(string file, ReadOnlySpan<byte> record)
    {
        if (!OffServerRecords.TryRead(record, out var signed, out _)
            || BackupManifest.Text(signed["kind"]) != Kind
            || !RestoreTimes.TryParseRecordTime(BackupManifest.Text(signed["writtenAt"]), out var writtenAt)
            || signed["payload"] is not JsonObject payload
            || BackupManifest.Text(payload["chain"]) is not { } chain
            || !(chain == RestoreReport.DeploymentChain || Guid.TryParseExact(chain, "D", out _))
            || payload["head"] is not JsonObject head
            || !TryLong(head["epoch"], out var epoch)
            || !TryLong(head["seq"], out var seq)
            || epoch < 1
            || seq < 1)
        {
            return null;
        }

        return new HeadRecord(file, chain, epoch, seq, writtenAt);

        static bool TryLong(JsonNode? node, out long value)
        {
            value = 0;
            return node is JsonValue v && v.GetValueKind() == JsonValueKind.Number && v.TryGetValue(out value);
        }
    }
}

/// <summary>One chain's line in the restore report: its highest head shipped since the backup, or none.</summary>
public sealed record ChainHead(string Chain, long? Epoch, long? Seq, DateTimeOffset? WrittenAt);

/// <summary>
/// What a restore loses (Story 12.2), as <c>gatekeep restore fetch</c> prints it and saves it beside the
/// backup set as <c>report.json</c>, and as <c>gatekeep restore</c> prints it again with only the heads
/// whose signatures verified: the backup's time, the lost-change window from then to the fetch, the
/// highest head each chain shipped off the server since the backup, the Master Key generation the
/// OpenBao snapshot needs and the release. It holds no secret.
/// </summary>
public sealed record RestoreReport(
    string Label,
    string Version,
    DateTimeOffset TakenAt,
    DateTimeOffset FetchStartedAt,
    DateTimeOffset FetchedAt,
    int MasterKeyGeneration,
    int SkippedManifests,
    IReadOnlyList<ChainHead> Chains,
    int SkippedKeys = 0)
{
    public const string FileName = "report.json";

    public const string DeploymentChain = "deployment";

    public const string Signatures =
        "Signatures aren't checked yet: gatekeep restore verifies the manifest and every head record with dep-records, from the restored OpenBao, and leaves out any that fails.";

    /// <summary>The Master Key's ID for <paramref name="generation"/>: <c>gatekeep-master-&lt;N&gt;</c>.</summary>
    public static string MasterKeyName(int generation) =>
        Gatekeep.Cli.MasterKeyGeneration.Prefix + generation.ToString(CultureInfo.InvariantCulture);

    /// <summary>The lost-change window: from the backup to the fetch.</summary>
    public TimeSpan LostWindow => FetchedAt - TakenAt;

    /// <summary>
    /// Each chain any record names, the Deployment's always: the highest <c>(epoch, seq)</c> among
    /// <paramref name="heads"/> written at or after <paramref name="takenAt"/>, with that record's time,
    /// or none since the backup. The Deployment's first, then by name.
    /// </summary>
    public static IReadOnlyList<ChainHead> ChainsOf(IEnumerable<HeadRecord> heads, DateTimeOffset takenAt)
    {
        var all = heads.ToList();
        var names = all.Select(h => h.Chain).Append(DeploymentChain).Distinct(StringComparer.Ordinal)
            .OrderBy(c => c == DeploymentChain ? 0 : 1)
            .ThenBy(c => c, StringComparer.Ordinal);

        return [.. names.Select(chain =>
            all.Where(h => h.Chain == chain && h.WrittenAt >= takenAt)
                .OrderByDescending(h => h.Epoch)
                .ThenByDescending(h => h.Seq)
                .ThenByDescending(h => h.WrittenAt)
                .FirstOrDefault() is { } top
                ? new ChainHead(chain, top.Epoch, top.Seq, top.WrittenAt)
                : new ChainHead(chain, null, null, null))];
    }

    /// <summary>The report's lines, as both commands print them.</summary>
    public IEnumerable<string> Lines()
    {
        yield return $"Backup {Label}, release {Version}.";
        yield return $"Backup taken at {RestoreTimes.Second(TakenAt)}.";
        yield return $"Lost-change window: {RestoreTimes.Second(TakenAt)} to {RestoreTimes.Second(FetchedAt)} ({RestoreTimes.Duration(LostWindow)}). Every change in it is lost.";
        yield return $"The OpenBao snapshot needs the Master Key {MasterKeyName(MasterKeyGeneration)} from escrow.";
        if (SkippedManifests > 0)
        {
            yield return string.Create(CultureInfo.InvariantCulture, $"Skipped {SkippedManifests} backup manifest record(s) that don't parse.");
        }

        if (SkippedKeys > 0)
        {
            yield return string.Create(CultureInfo.InvariantCulture, $"Skipped {SkippedKeys} listed key(s) that aren't valid object keys.");
        }

        yield return "Last shipped audit head per chain, since the backup:";
        foreach (var chain in Chains)
        {
            yield return chain.Epoch is { } epoch
                ? string.Create(CultureInfo.InvariantCulture, $"  {chain.Chain}: epoch {epoch}, seq {chain.Seq}, written {RestoreTimes.Second(chain.WrittenAt!.Value)}")
                : $"  {chain.Chain}: none since the backup";
        }
    }

    public byte[] ToJson()
    {
        var chains = new JsonArray();
        foreach (var chain in Chains)
        {
            chains.Add(chain.Epoch is { } epoch
                ? new JsonObject
                {
                    ["chain"] = chain.Chain,
                    ["head"] = new JsonObject { ["epoch"] = epoch, ["seq"] = chain.Seq },
                    ["writtenAt"] = RestoreTimes.Record(chain.WrittenAt!.Value),
                }
                : new JsonObject { ["chain"] = chain.Chain, ["head"] = null, ["writtenAt"] = null });
        }

        var report = new JsonObject
        {
            ["label"] = Label,
            ["version"] = Version,
            ["takenAt"] = RestoreTimes.Second(TakenAt),
            ["fetchStartedAt"] = RestoreTimes.Record(FetchStartedAt),
            ["fetchedAt"] = RestoreTimes.Record(FetchedAt),
            ["lostChangeWindow"] = new JsonObject
            {
                ["from"] = RestoreTimes.Second(TakenAt),
                ["to"] = RestoreTimes.Record(FetchedAt),
                ["seconds"] = (long)Math.Floor(LostWindow.TotalSeconds),
            },
            ["masterKey"] = MasterKeyName(MasterKeyGeneration),
            ["skippedManifests"] = SkippedManifests,
            ["skippedKeys"] = SkippedKeys,
            ["chains"] = chains,
            ["signatures"] = Signatures,
        };

        return JsonSerializer.SerializeToUtf8Bytes(report, new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>A report as <see cref="ToJson"/> wrote it, or null.</summary>
    public static RestoreReport? TryRead(ReadOnlySpan<byte> json)
    {
        try
        {
            if (JsonNode.Parse(json) is not JsonObject report
                || BackupManifest.Text(report["label"]) is not { } label
                || BackupManifest.Text(report["version"]) is not { } version
                || !RestoreTimes.TryParseSecond(BackupManifest.Text(report["takenAt"]), out var takenAt)
                || !RestoreTimes.TryParseRecordTime(BackupManifest.Text(report["fetchStartedAt"]), out var started)
                || !RestoreTimes.TryParseRecordTime(BackupManifest.Text(report["fetchedAt"]), out var fetched)
                || Gatekeep.Cli.MasterKeyGeneration.Parse(BackupManifest.Text(report["masterKey"]) ?? string.Empty) is not { } generation
                || report["skippedManifests"] is not JsonValue skipped
                || !skipped.TryGetValue<int>(out var skippedCount))
            {
                return null;
            }

            return new RestoreReport(label, version, takenAt, started, fetched, generation, skippedCount, []);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }
}

/// <summary>The time formats the restore reads and writes.</summary>
internal static class RestoreTimes
{
    private const string SecondFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";
    private const string RecordFormat = "yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'";

    /// <summary>RFC 3339 UTC to the second, as <c>set.json</c> and a manifest's <c>takenAt</c> are.</summary>
    public static string Second(DateTimeOffset value) => value.UtcDateTime.ToString(SecondFormat, CultureInfo.InvariantCulture);

    /// <summary>RFC 3339 UTC to the microsecond, as a record's <c>writtenAt</c> is.</summary>
    public static string Record(DateTimeOffset value) => value.UtcDateTime.ToString(RecordFormat, CultureInfo.InvariantCulture);

    public static bool TryParseSecond(string? text, out DateTimeOffset value) =>
        DateTimeOffset.TryParseExact(text, SecondFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out value);

    public static bool TryParseRecordTime(string? text, out DateTimeOffset value) =>
        DateTimeOffset.TryParseExact(text, RecordFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out value);

    /// <summary>A duration as days, hours and minutes, such as <c>1 d 3 h 5 min</c>, or seconds below a minute.</summary>
    public static string Duration(TimeSpan span)
    {
        if (span < TimeSpan.Zero)
        {
            span = TimeSpan.Zero;
        }

        if (span < TimeSpan.FromMinutes(1))
        {
            return string.Create(CultureInfo.InvariantCulture, $"{(int)span.TotalSeconds} s");
        }

        var parts = new List<string>();
        if (span.Days > 0)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"{span.Days} d"));
        }

        if (span.Hours > 0 || span.Days > 0)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"{span.Hours} h"));
        }

        parts.Add(string.Create(CultureInfo.InvariantCulture, $"{span.Minutes} min"));
        return string.Join(' ', parts);
    }
}

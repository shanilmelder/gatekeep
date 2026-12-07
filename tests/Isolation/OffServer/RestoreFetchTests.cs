using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Gatekeep.Adapters.ObjectLock;
using Gatekeep.Cli;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Secrets;
using Xunit;

namespace Gatekeep.Tests.Isolation.OffServer;

/// <summary>
/// Story 12.2: <c>gatekeep restore fetch</c> against the MinIO bucket, with the Operator's read-only
/// restore credential. The reader lists past one page and streams objects; the server's own
/// upload-only credential is refused any read. The fetch picks the newest set, or the one named,
/// downloads and digest-checks every object, saves the manifest's exact bytes and the shipped audit
/// heads, and prints what the restore loses. Any refusal leaves no set directory behind. Each test
/// writes into a bucket of its own, so its listings hold only what it wrote.
/// </summary>
public sealed class RestoreFetchTests(ObjectLockFixture bucket) : IDisposable
{
    private const string Version = "0.1.0-test";

    private static readonly DateTimeOffset TakenAt = new(2026, 12, 1, 2, 30, 0, TimeSpan.Zero);

    private readonly string _directory = Directory.CreateTempSubdirectory("gatekeep-restore-fetch-").FullName;

    private readonly SigningCustody _custody = new();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Reader_pages_past_a_thousand_keys_and_streams_an_object()
    {
        var name = await bucket.NewBucketAsync();
        const int count = 1005;
        var keys = Enumerable.Range(0, count).Select(i => $"page/object-{i:D5}").ToList();
        await Parallel.ForEachAsync(
            keys,
            new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = Cancellation },
            async (key, _) => await bucket.PutAsync(name, key, Encoding.ASCII.GetBytes(key)));

        using var reader = bucket.Reader(name);
        var listed = await reader.ListAsync("page/", Cancellation);

        Assert.Equal(keys, listed.Select(o => o.Key).Order(StringComparer.Ordinal));
        Assert.All(listed, o => Assert.Equal(o.Key.Length, o.Size));

        using var destination = new MemoryStream();
        Assert.Equal(keys[1000].Length, await reader.GetAsync(keys[1000], destination, Cancellation));
        Assert.Equal(keys[1000], Encoding.ASCII.GetString(destination.ToArray()));

        // A prefix nothing is under lists nothing.
        Assert.Empty(await reader.ListAsync("nothing/", Cancellation));
    }

    [Fact]
    public async Task Server_credential_is_refused_every_read()
    {
        using var store = bucket.Store();
        var key = $"records/test/restore-{Guid.NewGuid():N}.json";
        await store.PutAsync(key, "{}"u8.ToArray(), OffServerRecords.ContentType, Cancellation);

        using var reader = new S3ObjectLockReader(ObjectLockFixture.Permitted(), bucket.Options(), TimeProvider.System);
        var list = await Assert.ThrowsAsync<OffServerStoreException>(() => reader.ListAsync("records/", Cancellation));
        Assert.Equal(OffServerOperation.List, list.Operation);
        Assert.Equal(OffServerStoreFailure.Rejected, list.Failure);

        using var destination = new MemoryStream();
        var get = await Assert.ThrowsAsync<OffServerStoreException>(() => reader.GetAsync(key, destination, Cancellation));
        Assert.Equal(OffServerOperation.Get, get.Operation);
        Assert.Equal(OffServerStoreFailure.Rejected, get.Failure);
        Assert.Equal(0, destination.Length);

        foreach (var error in new Exception[] { list, get })
        {
            Assert.DoesNotContain(bucket.SecretAccessKey, error.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(bucket.AccessKeyId, error.ToString(), StringComparison.Ordinal);
        }

        // The restore credential reads what the server wrote.
        using var restoreReader = bucket.Reader();
        Assert.Equal(2, await restoreReader.GetAsync(key, destination, Cancellation));
    }

    [Fact]
    public async Task Newest_set_is_fetched_checked_and_reported_without_a_label()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261130-023000F", TakenAt.AddDays(-1), generation: 2, writtenAt: TakenAt.AddDays(-1).AddMinutes(5));
        var files = await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt.AddMinutes(5));
        // The same label written again later: the newest writtenAt wins.
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 4, writtenAt: TakenAt.AddMinutes(9), upload: false);
        var now = TakenAt + new TimeSpan(1, 3, 5, 0);

        var run = await FetchAsync(name, label: null, now);

        Assert.True(run.Exit == 0, run.Error);
        Assert.Empty(run.Error);
        var set = Path.Combine(_directory, "20261201-023000F");
        Assert.Equal([set], Directory.EnumerateFileSystemEntries(_directory));
        foreach (var (relative, bytes) in files)
        {
            Assert.Equal(bytes, await File.ReadAllBytesAsync(Path.Combine(set, relative.Replace('/', Path.DirectorySeparatorChar)), Cancellation));
        }

        var manifest = await File.ReadAllBytesAsync(Path.Combine(set, RestoreFetcher.ManifestFile), Cancellation);
        Assert.True(await OffServerRecords.VerifyAsync(_custody, manifest, Cancellation));
        Assert.Equal(4, BackupManifest.TryParse(manifest)!.MasterKeyGeneration);

        Assert.Contains("Backup 20261201-023000F, release 0.1.0-test.", run.Output, StringComparison.Ordinal);
        Assert.Contains("Backup taken at 2026-12-01T02:30:00Z.", run.Output, StringComparison.Ordinal);
        Assert.Contains("Lost-change window: 2026-12-01T02:30:00Z to 2026-12-02T05:35:00Z (1 d 3 h 5 min).", run.Output, StringComparison.Ordinal);
        Assert.Contains("gatekeep-master-4", run.Output, StringComparison.Ordinal);
        Assert.Contains("  deployment: none since the backup", run.Output, StringComparison.Ordinal);
        Assert.Contains(RestoreReport.Signatures, run.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("Skipped", run.Output, StringComparison.Ordinal);

        var report = JsonNode.Parse(await File.ReadAllBytesAsync(Path.Combine(set, RestoreReport.FileName), Cancellation))!.AsObject();
        Assert.Equal("20261201-023000F", (string?)report["label"]);
        Assert.Equal(Version, (string?)report["version"]);
        Assert.Equal("2026-12-01T02:30:00Z", (string?)report["takenAt"]);
        Assert.Equal((long)new TimeSpan(1, 3, 5, 0).TotalSeconds, (long)report["lostChangeWindow"]!["seconds"]!);
        Assert.Equal("gatekeep-master-4", (string?)report["masterKey"]);

        // Nothing secret in what it said.
        Assert.DoesNotContain(bucket.ReaderSecretAccessKey, run.Output + run.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(bucket.Endpoint.Authority, run.Output + run.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Named_label_is_fetched_even_when_older()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261130-023000F", TakenAt.AddDays(-1), generation: 2, writtenAt: TakenAt.AddDays(-1));
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt);

        var run = await FetchAsync(name, "20261130-023000F", TakenAt.AddDays(1));

        Assert.True(run.Exit == 0, run.Error);
        Assert.Equal([Path.Combine(_directory, "20261130-023000F")], Directory.EnumerateFileSystemEntries(_directory));
        Assert.Contains("gatekeep-master-2", run.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_label_is_refused_by_name()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt);

        var run = await FetchAsync(name, "20261201-999999F", TakenAt.AddDays(1));

        Assert.Equal(1, run.Exit);
        Assert.Contains("no backup manifest for label 20261201-999999F", run.Error, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task Unparseable_manifest_record_is_skipped_and_counted()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt);
        // Valid JSON, but not in canonical form: no record.
        await bucket.PutAsync(name, "records/backup_manifest/2026/12/01/not-canonical.json", Encoding.UTF8.GetBytes("{ \"kind\": \"backup_manifest\" }"));

        var run = await FetchAsync(name, label: null, TakenAt.AddDays(1));

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains("Skipped 1 backup manifest record(s) that don't parse.", run.Output, StringComparison.Ordinal);
        var report = JsonNode.Parse(await File.ReadAllBytesAsync(Path.Combine(_directory, "20261201-023000F", RestoreReport.FileName), Cancellation))!;
        Assert.Equal(1, (int)report["skippedManifests"]!);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Tampered_or_missing_object_is_refused_by_key_and_leaves_no_set(bool tampered)
    {
        var name = await bucket.NewBucketAsync();
        var files = await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt, upload: false);
        var bad = BackupShipper.Prefix("20261201-023000F") + files[1].Relative;
        foreach (var (relative, bytes) in files)
        {
            var key = BackupShipper.Prefix("20261201-023000F") + relative;
            if (key != bad)
            {
                await bucket.PutAsync(name, key, bytes);
            }
            else if (tampered)
            {
                var changed = (byte[])bytes.Clone();
                changed[0] ^= 0xff;
                await bucket.PutAsync(name, key, changed);
            }
        }

        var run = await FetchAsync(name, label: null, TakenAt.AddDays(1));

        Assert.Equal(1, run.Exit);
        Assert.Contains(bad, run.Error, StringComparison.Ordinal);
        Assert.Contains(tampered ? "SHA-256" : "missing", run.Error, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task Other_release_is_refused_naming_both_versions()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt, version: "9.9.9-other");

        var run = await FetchAsync(name, label: null, TakenAt.AddDays(1));

        Assert.Equal(1, run.Exit);
        Assert.Contains("9.9.9-other", run.Error, StringComparison.Ordinal);
        Assert.Contains(Version, run.Error, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task Restore_directory_that_holds_anything_is_refused()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt);
        var stray = Path.Combine(_directory, "stray");
        await File.WriteAllTextAsync(stray, "x", Cancellation);

        var run = await FetchAsync(name, label: null, TakenAt.AddDays(1));

        Assert.Equal(1, run.Exit);
        Assert.Contains("already holds something", run.Error, StringComparison.Ordinal);
        Assert.Equal([stray], Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task Report_holds_the_highest_head_per_chain_shipped_since_the_backup()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt);
        var tenant = Guid.NewGuid().ToString("D");
        // Before the backup, on its day: not in the window.
        await ShipHeadAsync(name, "deployment", 1, 9, TakenAt.AddHours(-1));
        await ShipHeadAsync(name, "deployment", 1, 5, TakenAt.AddHours(1));
        await ShipHeadAsync(name, "deployment", 1, 7, TakenAt.AddDays(1).AddHours(1));
        await ShipHeadAsync(name, tenant, 2, 3, TakenAt.AddDays(2));
        // A record that isn't a head is saved, but reports nothing.
        await bucket.PutAsync(name, $"records/{HeadRecord.Kind}/2026/12/02/broken.json", "{}"u8.ToArray());

        var run = await FetchAsync(name, label: null, TakenAt.AddDays(2).AddHours(1));

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains("  deployment: epoch 1, seq 7, written 2026-12-02T03:30:00Z", run.Output, StringComparison.Ordinal);
        Assert.Contains($"  {tenant}: epoch 2, seq 3, written 2026-12-03T02:30:00Z", run.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("seq 9", run.Output, StringComparison.Ordinal);
        Assert.True(
            run.Output.IndexOf("  deployment:", StringComparison.Ordinal) < run.Output.IndexOf($"  {tenant}:", StringComparison.Ordinal),
            "The Deployment's chain comes first.");

        var heads = Path.Combine(_directory, "20261201-023000F", RestoreFetcher.HeadsDirectory);
        Assert.Equal(5, Directory.EnumerateFiles(heads).Count());

        var report = JsonNode.Parse(await File.ReadAllBytesAsync(Path.Combine(_directory, "20261201-023000F", RestoreReport.FileName), Cancellation))!;
        var chains = report["chains"]!.AsArray();
        Assert.Equal(["deployment", tenant], chains.Select(c => (string)c!["chain"]!));
        Assert.Equal(7, (long)chains[0]!["head"]!["seq"]!);
        Assert.Equal(2, (long)chains[1]!["head"]!["epoch"]!);
    }

    [Fact]
    public async Task Newer_tampered_version_of_an_object_is_skipped_for_the_original()
    {
        // Review pass 1: the server's upload-only credential can add a version, never remove the locked original.
        var name = await bucket.NewBucketAsync();
        var files = await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt);
        var (relative, original) = files[1];
        var key = BackupShipper.Prefix("20261201-023000F") + relative;
        var changed = (byte[])original.Clone();
        changed[0] ^= 0xff;
        await bucket.PutAsync(name, key, changed);
        // And a record the reader can't take as a key is skipped and counted, not fatal.
        await bucket.PutAsync(name, BackupManifest.RecordPrefix + "not a key.json", "{}"u8.ToArray());

        var run = await FetchAsync(name, label: null, TakenAt.AddDays(1));

        Assert.True(run.Exit == 0, run.Error);
        var set = Path.Combine(_directory, "20261201-023000F");
        Assert.Equal(original, await File.ReadAllBytesAsync(Path.Combine(set, relative.Replace('/', Path.DirectorySeparatorChar)), Cancellation));
        Assert.Contains("Skipped 1 listed key(s) that aren't valid object keys.", run.Output, StringComparison.Ordinal);
        var report = JsonNode.Parse(await File.ReadAllBytesAsync(Path.Combine(set, RestoreReport.FileName), Cancellation))!;
        Assert.Equal(1, (int)report["skippedKeys"]!);
    }

    [Fact]
    public async Task Manifest_option_picks_one_record_exactly_and_every_candidate_is_printed()
    {
        var name = await bucket.NewBucketAsync();
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 3, writtenAt: TakenAt.AddMinutes(5));
        var first = _lastManifestKey!;
        await ShipSetAsync(name, "20261201-023000F", TakenAt, generation: 4, writtenAt: TakenAt.AddMinutes(9), upload: false);
        var second = _lastManifestKey!;

        var run = await FetchAsync(name, label: null, TakenAt.AddDays(1), manifest: first);

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains("Backup manifest records for 20261201-023000F: 2.", run.Output, StringComparison.Ordinal);
        Assert.Contains($"  {first} (written ", run.Output, StringComparison.Ordinal);
        Assert.Contains($"  {second} (written ", run.Output, StringComparison.Ordinal);
        Assert.Contains(", chosen", run.Output, StringComparison.Ordinal);
        var manifest = await File.ReadAllBytesAsync(Path.Combine(_directory, "20261201-023000F", RestoreFetcher.ManifestFile), Cancellation);
        Assert.Equal(3, BackupManifest.TryParse(manifest)!.MasterKeyGeneration);

        Directory.Delete(Path.Combine(_directory, "20261201-023000F"), recursive: true);
        var unknown = await FetchAsync(name, label: null, TakenAt.AddDays(1), manifest: BackupManifest.RecordPrefix + "2026/12/01/missing.json");
        Assert.Equal(1, unknown.Exit);
        Assert.Contains("no backup manifest record", unknown.Error, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task As_a_process_label_and_manifest_options_reach_the_fetch()
    {
        // Review pass 1: the Cli's routing. Each option is checked before anything is read, so a malformed one
        // is named; a well-formed one gets as far as the bucket (objects.invalid, never reached).
        string Secret(string name)
        {
            var path = Path.Combine(_directory, name);
            File.WriteAllText(path, Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)) + "\n");
            return path;
        }

        var restore = Directory.CreateDirectory(Path.Combine(_directory, "restore-set")).FullName;
        var environment = new Dictionary<string, string>
        {
            [OffServerSettings.RecordsEndpointVariable] = "https://objects.invalid",
            [OffServerSettings.RecordsRegionVariable] = "us-east-1",
            [OffServerSettings.RecordsBucketVariable] = "gatekeep-records",
            [OffServerSettings.RestoreAccessKeyIdFileVariable] = Secret("access-key-id"),
            [OffServerSettings.RestoreSecretAccessKeyFileVariable] = Secret("secret-access-key"),
            [RestoreFetchCommand.RestoreDirectoryVariable] = restore,
        };

        var badLabel = await CliProcess.RunCapturedAsync(environment, "restore", "fetch", "--label", "latest");
        Assert.Equal(1, badLabel.ExitCode);
        Assert.Contains("latest isn't a backup label", badLabel.StandardError, StringComparison.Ordinal);

        var badManifest = await CliProcess.RunCapturedAsync(environment, "restore", "fetch", "--manifest", "backups/x.json");
        Assert.Equal(1, badManifest.ExitCode);
        Assert.Contains("backups/x.json isn't a backup manifest record key", badManifest.StandardError, StringComparison.Ordinal);

        foreach (var arguments in new[]
        {
            new[] { "restore", "fetch", "--label", "20261201-023000F" },
            new[] { "restore", "fetch", "--manifest", BackupManifest.RecordPrefix + "2026/12/01/0193a2b4-0000-7000-8000-000000000001.json" },
        })
        {
            var run = await CliProcess.RunCapturedAsync(environment, arguments);
            Assert.Equal(1, run.ExitCode);
            Assert.Contains("Off-server store", run.StandardError, StringComparison.Ordinal);
            Assert.DoesNotContain("isn't a backup", run.StandardError, StringComparison.Ordinal);
        }

        // An option without its value, or both at once, is a usage error.
        foreach (var arguments in new[]
        {
            new[] { "restore", "fetch", "--label" },
            new[] { "restore", "fetch", "--label", "20261201-023000F", "--manifest", "x" },
        })
        {
            Assert.Equal(2, (await CliProcess.RunCapturedAsync(environment, arguments)).ExitCode);
        }

        Assert.Empty(Directory.EnumerateFileSystemEntries(restore));
    }

    private string? _lastManifestKey;

    private sealed record Run(int Exit, string Output, string Error);

    private async Task<Run> FetchAsync(string name, string? label, DateTimeOffset now, string? manifest = null)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await RestoreFetchCommand.FetchAsync(
            bucket.ReaderOptions(name),
            ObjectLockFixture.Permitted(),
            _directory,
            label,
            Version,
            new SetTime(now),
            output,
            error,
            Cancellation,
            manifest);
        return new Run(exit, output.ToString(), error.ToString());
    }

    /// <summary>
    /// A set as the backup shipper writes it: its files and snapshot under its prefix, and a signed manifest
    /// listing them. Returns each file by its path below the prefix.
    /// </summary>
    private async Task<IReadOnlyList<(string Relative, byte[] Bytes)>> ShipSetAsync(
        string name,
        string label,
        DateTimeOffset takenAt,
        int generation,
        DateTimeOffset writtenAt,
        string version = Version,
        bool upload = true)
    {
        // Seeded by label, so a set written twice lists the same bytes.
        var seed = BitConverter.ToInt32(SHA256.HashData(Encoding.ASCII.GetBytes(label)));
        var random = new Random(seed);
        byte[] Bytes(int length)
        {
            var bytes = new byte[length];
            random.NextBytes(bytes);
            return bytes;
        }

        (string, byte[])[] files =
        [
            ("pgbackrest/backup/gatekeep/backup.info", Bytes(300)),
            ("pgbackrest/backup/gatekeep/" + label + "/pg_data/base/1/1259.gz", Bytes(70_000)),
            ("pgbackrest/archive/gatekeep/18-1/0000000100000000/000000010000000000000004-0123456789abcdef0123456789abcdef01234567.gz", Bytes(5000)),
            (BackupShipper.SnapshotObject, Bytes(20_000)),
        ];

        var prefix = BackupShipper.Prefix(label);
        if (upload)
        {
            foreach (var (relative, bytes) in files)
            {
                await bucket.PutAsync(name, prefix + relative, bytes);
            }
        }

        var objects = new JsonArray();
        foreach (var (relative, bytes) in files)
        {
            objects.Add(new JsonObject
            {
                ["key"] = prefix + relative,
                ["size"] = bytes.Length,
                ["sha256"] = Convert.ToHexStringLower(SHA256.HashData(bytes)),
            });
        }

        var taken = takenAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        var payload = new JsonObject
        {
            ["version"] = version,
            ["takenAt"] = taken,
            ["snapshotTakenAt"] = taken,
            ["masterKeyGeneration"] = generation,
            ["label"] = label,
            ["pgbackrest"] = new JsonObject
            {
                ["label"] = label,
                ["start"] = taken,
                ["stop"] = taken,
                ["walStart"] = "000000010000000000000004",
                ["walStop"] = "000000010000000000000004",
                ["version"] = "2.60.0",
            },
            ["objects"] = objects,
        };

        var record = await WriteRecordAsync(BackupShipper.ManifestKind, payload, writtenAt);
        await bucket.PutAsync(name, record.Key, record.Content);
        _lastManifestKey = record.Key;
        return files;
    }

    private async Task ShipHeadAsync(string name, string chain, long epoch, long seq, DateTimeOffset writtenAt)
    {
        var record = await WriteRecordAsync(
            HeadRecord.Kind,
            new JsonObject
            {
                ["chain"] = chain,
                ["epoch"] = epoch,
                ["first_seq"] = 1,
                ["last_seq"] = seq,
                ["head"] = new JsonObject { ["epoch"] = epoch, ["seq"] = seq, ["hash"] = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)) },
            },
            writtenAt);
        await bucket.PutAsync(name, record.Key, record.Content);
    }

    private Task<OffServerRecord> WriteRecordAsync(string kind, JsonObject payload, DateTimeOffset writtenAt) =>
        new OffServerRecordWriter(_custody, new MemoryStore(), new SetTime(writtenAt)).WriteAsync(kind, payload, Cancellation);
}

/// <summary>Signs off-server records as the backup shipper and the audit ship loop do, for the restore tests (Story 12.2).</summary>
internal static class RestoreRecords
{
    public static Task<OffServerRecord> WriteAsync(IKeyCustody custody, string kind, JsonObject payload, DateTimeOffset writtenAt, CancellationToken cancellationToken) =>
        new OffServerRecordWriter(custody, new MemoryStore(), new SetTime(writtenAt)).WriteAsync(kind, payload, cancellationToken);
}

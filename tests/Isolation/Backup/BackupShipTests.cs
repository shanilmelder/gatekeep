using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Gatekeep.Adapters.OpenBao;
using Gatekeep.Cli;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Tests.Isolation.Custody;
using Gatekeep.Tests.Isolation.OffServer;
using Xunit;

namespace Gatekeep.Tests.Isolation.Backup;

/// <summary>
/// Story 12.1: the backup shipper takes each complete set in the outbox off the server, as its own
/// prefix of the locked bucket: every file of the set, an OpenBao Raft snapshot taken by the
/// <c>backup</c> AppRole, and a <c>backup_manifest</c> record signed with <c>dep-records</c> that lists
/// every object with its SHA-256. Only then is the set removed. A bucket or OpenBao failure, or a
/// Master Key ID file naming no generation, ships nothing and keeps the set; a half-copied set is
/// never touched.
/// </summary>
[Collection(OpenBaoCollection.Name)]
public sealed class BackupShipTests(OpenBaoFixture bao, ObjectLockFixture bucket) : IDisposable
{
    private const string Version = "0.1.0-test";

    private readonly string _directory = Directory.CreateTempSubdirectory("gatekeep-backup-ship-").FullName;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Set_ships_every_file_and_a_snapshot_under_its_prefix_with_a_signed_manifest_then_leaves_the_outbox()
    {
        var plaintext = "cnry-backup-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));
        using (var cli = bao.Custody(OpenBaoFixture.Cli))
        {
            await cli.EncryptAsync(
                KeyName.ForTenant(TenantKeyClass.Social, bao.TenantA), bao.TenantA, new Secret<byte[]>(Encoding.UTF8.GetBytes(plaintext)), Cancellation);
        }

        var outbox = Outbox();
        var label = Label();
        var files = WriteSet(outbox, label);
        var before = DateTimeOffset.UtcNow;
        var output = new StringWriter();
        var error = new StringWriter();

        var exit = await ShipOnceAsync(outbox, MasterKeyIdFile("gatekeep-master-3\n"), OpenBaoFixture.Backup, output, error);

        Assert.Equal(0, exit);
        Assert.Empty(error.ToString());
        Assert.Empty(Directory.EnumerateFileSystemEntries(outbox));

        var prefix = BackupShipper.Prefix(label);
        var versions = await bucket.VersionsAsync(prefix);
        Assert.Equal(files.Count + 1, versions.Count);
        foreach (var (relative, bytes) in files)
        {
            var version = Assert.Single(versions, v => v.Key == $"{prefix}pgbackrest/{relative}");
            Assert.Equal(SHA256.HashData(bytes), SHA256.HashData(await bucket.ReadBytesAsync(version)));
        }

        var snapshotVersion = Assert.Single(versions, v => v.Key == prefix + BackupShipper.SnapshotObject);
        var snapshot = await bucket.ReadBytesAsync(snapshotVersion);
        Assert.NotEmpty(snapshot);
        foreach (var version in versions)
        {
            var locked = await bucket.LockAsync(version);
            Assert.Equal("COMPLIANCE", locked.Mode);
            Assert.True(locked.RetainUntil >= before.AddDays(90), $"{version.Key} retained until {locked.RetainUntil:O}.");
        }

        // The manifest: signed with dep-records, verifiable by the Cli, listing every object.
        var key = Regex.Match(output.ToString(), @"with the manifest (?<key>records/backup_manifest/\S+\.json)\.").Groups["key"].Value;
        var manifestVersion = Assert.Single(await bucket.VersionsAsync(key));
        var content = Encoding.UTF8.GetBytes(await bucket.ReadAsync(manifestVersion));
        using (var cli = bao.Custody(OpenBaoFixture.Cli))
        {
            Assert.True(await OffServerRecords.VerifyAsync(cli, content, Cancellation));
        }

        var record = JsonNode.Parse(content)!.AsObject();
        Assert.Equal(BackupShipper.ManifestKind, (string?)record["kind"]);
        Assert.Equal("dep-records", (string?)record["signature"]!["key"]);
        var payload = record["payload"]!.AsObject();
        Assert.Equal(Version, (string?)payload["version"]);
        Assert.Equal("2026-12-06T02:30:09Z", (string?)payload["takenAt"]);
        Assert.Equal(3, (int)payload["masterKeyGeneration"]!);
        Assert.Equal(label, (string?)payload["label"]);
        Assert.Equal("000000010000000000000004", (string?)payload["pgbackrest"]!["walStart"]);
        var listed = payload["objects"]!.AsArray().Select(o => o!.AsObject()).ToList();
        Assert.Equal(versions.Select(v => v.Key).Order(StringComparer.Ordinal), listed.Select(o => (string)o["key"]!).Order(StringComparer.Ordinal));
        foreach (var listedObject in listed)
        {
            var bytes = await bucket.ReadBytesAsync(Assert.Single(versions, v => v.Key == (string)listedObject["key"]!));
            Assert.Equal(bytes.Length, (long)listedObject["size"]!);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes)), (string?)listedObject["sha256"]);
        }

        // The snapshot is barrier-encrypted: no Master Key, no Transit plaintext, no AppRole secret.
        var masterKey = await bao.ReadKeyFileAsync();
        var secretId = (await File.ReadAllTextAsync(bao.Options(OpenBaoFixture.Backup).SecretIdFile, Cancellation)).Trim();
        byte[][] needles =
        [
            masterKey,
            Encoding.ASCII.GetBytes(Convert.ToHexStringLower(masterKey)),
            Encoding.ASCII.GetBytes(Convert.ToBase64String(masterKey)),
            Encoding.UTF8.GetBytes(plaintext),
            Encoding.ASCII.GetBytes(Convert.ToBase64String(Encoding.UTF8.GetBytes(plaintext))),
            Encoding.UTF8.GetBytes(secretId),
        ];
        Assert.All(needles, needle => Assert.Equal(-1, snapshot.AsSpan().IndexOf(needle)));

        // Nothing secret in what the shipper said.
        var said = output.ToString() + error.ToString();
        Assert.DoesNotContain(secretId, said, StringComparison.Ordinal);
        Assert.DoesNotContain(bucket.SecretAccessKey, said, StringComparison.Ordinal);
        Assert.DoesNotContain(bucket.Endpoint.Authority, said, StringComparison.Ordinal);

        // The server's credential can't remove what it shipped, and a second write only adds a version.
        var (status, _, response) = await bucket.SendAsync(HttpMethod.Delete, ObjectLockFixture.VersionPath(snapshotVersion), asRoot: false);
        response.Dispose();
        Assert.False(status is HttpStatusCode.OK or HttpStatusCode.NoContent, $"Delete answered {(int)status}.");
        using (var store = bucket.Store())
        {
            await store.PutAsync(snapshotVersion.Key, "over"u8.ToArray(), BackupShipper.ContentType, Cancellation);
        }

        Assert.Equal(2, (await bucket.VersionsAsync(snapshotVersion.Key)).Count);
        Assert.Equal(SHA256.HashData(snapshot), SHA256.HashData(await bucket.ReadBytesAsync(snapshotVersion)));
    }

    [Fact]
    public async Task Bucket_nobody_listens_on_ships_nothing_says_one_line_and_keeps_the_set()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        var closed = new Uri($"http://127.0.0.1:{Hosting.HostProcess.FreePort()}/");
        var output = new StringWriter();
        var error = new StringWriter();
        using var custody = bao.Custody(OpenBaoFixture.Backup);
        using var snapshot = new OpenBaoSnapshot(bao.Options(OpenBaoFixture.Backup));

        var exit = await BackupShipCommand.ShipAsync(
            bucket.Options(endpoint: closed), custody, snapshot, outbox, MasterKeyIdFile("gatekeep-master-1\n"), Version,
            ObjectLockFixture.Permitted(), TimeProvider.System, output, error, once: true, BackupShipCommand.Interval, Cancellation);

        Assert.Equal(1, exit);
        Assert.Equal(BackupShipCommand.Unavailable, error.ToString().Trim());
        AssertKept(outbox, label);
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(label)));
    }

    [Fact]
    public async Task Role_without_the_snapshot_grant_ships_nothing_and_keeps_the_set()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        var error = new StringWriter();

        // The cli AppRole signs records, but its policy has no sys/ path.
        var exit = await ShipOnceAsync(outbox, MasterKeyIdFile("gatekeep-master-1\n"), OpenBaoFixture.Cli, new StringWriter(), error);

        Assert.Equal(1, exit);
        Assert.Equal(BackupShipCommand.SnapshotFailed(OpenBaoSnapshotFailure.Refused), error.ToString().Trim());
        AssertKept(outbox, label);
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(label)));
    }

    [Fact]
    public async Task OpenBao_nobody_listens_on_ships_nothing_and_keeps_the_set()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        var options = bao.Options(OpenBaoFixture.Backup) with { Address = new Uri($"http://127.0.0.1:{Hosting.HostProcess.FreePort()}/") };
        var error = new StringWriter();
        using var custody = bao.Custody(OpenBaoFixture.Backup);
        using var snapshot = new OpenBaoSnapshot(options);

        var exit = await BackupShipCommand.ShipAsync(
            bucket.Options(), custody, snapshot, outbox, MasterKeyIdFile("gatekeep-master-1\n"), Version,
            ObjectLockFixture.Permitted(), TimeProvider.System, new StringWriter(), error, once: true, BackupShipCommand.Interval, Cancellation);

        Assert.Equal(1, exit);
        Assert.Equal(BackupShipCommand.SnapshotFailed(OpenBaoSnapshotFailure.Unavailable), error.ToString().Trim());
        AssertKept(outbox, label);
    }

    [Theory]
    [InlineData("gatekeep-master-01\n")]
    [InlineData("gatekeep-master-0\n")]
    [InlineData("gatekeep-master-\n")]
    [InlineData("gatekeep-master-1234567890\n")]
    [InlineData("gatekeep-master-1 \n")]
    [InlineData("master-1\n")]
    [InlineData("")]
    public async Task Master_Key_ID_file_naming_no_generation_ships_nothing_and_names_only_the_file(string id)
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        var idFile = MasterKeyIdFile(id);
        var error = new StringWriter();

        var exit = await ShipOnceAsync(outbox, idFile, OpenBaoFixture.Backup, new StringWriter(), error);

        Assert.Equal(1, exit);
        Assert.Equal(BackupShipCommand.BadGeneration(idFile), error.ToString().Trim());
        AssertKept(outbox, label);
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(label)));
    }

    [Theory]
    [InlineData("gatekeep-master-1", 1)]
    [InlineData("gatekeep-master-42", 42)]
    [InlineData("gatekeep-master-999999999", 999_999_999)]
    [InlineData("gatekeep-master-01", null)]
    [InlineData("gatekeep-master-1\r", null)]
    [InlineData("gatekeep-master-١", null)]
    [InlineData("gatekeep-master-+1", null)]
    public void Generation_follows_the_rotation_scripts_rule(string id, int? generation)
    {
        Assert.Equal(generation, MasterKeyGeneration.Parse(id));
    }

    [Fact]
    public async Task Half_copied_set_and_anything_not_named_as_a_label_are_never_touched()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        Directory.Move(Path.Combine(outbox, label), Path.Combine(outbox, label + ".partial"));
        Directory.CreateDirectory(Path.Combine(outbox, "notes"));
        var output = new StringWriter();

        var exit = await ShipOnceAsync(outbox, MasterKeyIdFile("gatekeep-master-1\n"), OpenBaoFixture.Backup, output, new StringWriter());

        Assert.Equal(0, exit);
        Assert.Contains("There is no complete backup set in the outbox", output.ToString(), StringComparison.Ordinal);
        Assert.True(Directory.Exists(Path.Combine(outbox, label + ".partial")));
        Assert.True(Directory.Exists(Path.Combine(outbox, "notes")));
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(label)));
    }

    [Fact]
    public async Task Set_whose_set_json_isnt_backup_shs_is_named_and_kept_and_ships_nothing()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        await File.WriteAllTextAsync(Path.Combine(outbox, label, BackupShipper.SetFile), "{\"label\":\"other\"}", Cancellation);
        var error = new StringWriter();

        var exit = await ShipOnceAsync(outbox, MasterKeyIdFile("gatekeep-master-1\n"), OpenBaoFixture.Backup, new StringWriter(), error);

        Assert.Equal(1, exit);
        Assert.StartsWith($"Backup set {label} has a set.json", error.ToString(), StringComparison.Ordinal);
        AssertKept(outbox, label);
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(label)));
    }

    [Fact]
    public async Task Backup_ship_with_no_settings_refuses_naming_each_and_ships_nothing()
    {
        var result = await CliProcess.RunCapturedAsync(new Dictionary<string, string>(), "backup-ship", "--once");

        Assert.Equal(1, result.ExitCode);
        Assert.All(
            [
                "GATEKEEP_RECORDS_ENDPOINT",
                "GATEKEEP_CUSTODY_ROLE_ID_FILE",
                BackupShipCommand.OutboxVariable,
                BackupShipCommand.MasterKeyIdFileVariable,
            ],
            v => Assert.Contains(v, result.StandardError, StringComparison.Ordinal));
        Assert.Contains("Nothing was shipped.", result.StandardError, StringComparison.Ordinal);
        Assert.Empty(result.StandardOutput);
    }

    private async Task<int> ShipOnceAsync(string outbox, string masterKeyIdFile, string role, TextWriter output, TextWriter error)
    {
        using var custody = bao.Custody(role);
        using var snapshot = new OpenBaoSnapshot(bao.Options(role));
        return await BackupShipCommand.ShipAsync(
            bucket.Options(), custody, snapshot, outbox, masterKeyIdFile, Version, ObjectLockFixture.Permitted(),
            TimeProvider.System, output, error, once: true, BackupShipCommand.Interval, Cancellation);
    }

    private static void AssertKept(string outbox, string label)
    {
        Assert.True(File.Exists(Path.Combine(outbox, label, BackupShipper.SetFile)));
        Assert.Empty(Directory.EnumerateFiles(outbox, ".snapshot-*"));
    }

    private string Outbox() => Directory.CreateDirectory(Path.Combine(_directory, "outbox-" + Guid.NewGuid().ToString("N"))).FullName;

    private string MasterKeyIdFile(string id)
    {
        var path = Path.Combine(_directory, "master-key-id-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(path, id);
        return path;
    }

    /// <summary>A label no other test uses: the bucket is shared, and each set has its own prefix.</summary>
    private static string Label() =>
        $"{DateTime.UtcNow:yyyyMMdd}-{RandomNumberGenerator.GetInt32(0, 1_000_000):D6}F";

    /// <summary>A set laid out as backup.sh leaves one, with random contents. Returns each file by its path in the set.</summary>
    private static List<(string Relative, byte[] Bytes)> WriteSet(string outbox, string label)
    {
        var directory = Path.Combine(outbox, label);
        List<(string Relative, byte[] Bytes)> files =
        [
            ("archive/gatekeep/archive.info", RandomNumberGenerator.GetBytes(400)),
            ("archive/gatekeep/18-1/0000000100000000/000000010000000000000004-7501ab25ab88bdcaf60c1ad5c9efa4ebefa5db12.gz", RandomNumberGenerator.GetBytes(70_000)),
            ($"backup/gatekeep/{label}/pg_data/PG_VERSION.gz", RandomNumberGenerator.GetBytes(60)),
            ("backup/gatekeep/backup.info", RandomNumberGenerator.GetBytes(900)),
        ];
        foreach (var (relative, bytes) in files)
        {
            var path = Path.Combine(directory, relative.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, bytes);
        }

        var set = Encoding.UTF8.GetBytes(
            $"{{\"label\":\"{label}\",\"start\":\"2026-12-06T02:30:01Z\",\"stop\":\"2026-12-06T02:30:09Z\"," +
            "\"walStart\":\"000000010000000000000004\",\"walStop\":\"000000010000000000000004\",\"version\":\"2.60.0\"}\n");
        File.WriteAllBytes(Path.Combine(directory, BackupShipper.SetFile), set);
        files.Add((BackupShipper.SetFile, set));
        return files;
    }
}

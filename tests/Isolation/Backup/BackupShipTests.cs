using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Gatekeep.Adapters.Egress;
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
        var snapshotTakenAt = DateTimeOffset.ParseExact(
            (string)payload["snapshotTakenAt"]!, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        Assert.InRange(snapshotTakenAt, before.AddSeconds(-1), DateTimeOffset.UtcNow);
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

        // The server's credential can't remove what it shipped, by version or by a plain delete that
        // would add a delete marker, and a second write only adds a version.
        foreach (var path in new[] { ObjectLockFixture.VersionPath(snapshotVersion), $"/{ObjectLockFixture.Bucket}/{SigV4.UriEncode(snapshotVersion.Key, path: true)}" })
        {
            var (status, _, response) = await bucket.SendAsync(HttpMethod.Delete, path, asRoot: false);
            response.Dispose();
            Assert.True(status == HttpStatusCode.Forbidden, $"Delete {path} answered {(int)status}.");
        }

        Assert.Equal([snapshotVersion], await bucket.VersionsAsync(snapshotVersion.Key));
        Assert.Equal(SHA256.HashData(snapshot), SHA256.HashData(await bucket.ReadBytesAsync(snapshotVersion)));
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
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(label) + BackupShipper.SnapshotObject));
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
    public async Task Malformed_older_set_is_named_and_kept_while_the_valid_newer_one_ships()
    {
        var outbox = Outbox();
        var (older, newer) = Labels();
        WriteSet(outbox, older);
        WriteSet(outbox, newer);
        File.Delete(Path.Combine(outbox, older, BackupShipper.SetFile));
        var output = new StringWriter();
        var error = new StringWriter();

        var exit = await ShipOnceAsync(outbox, MasterKeyIdFile("gatekeep-master-1\n"), OpenBaoFixture.Backup, output, error);

        Assert.Equal(1, exit);
        Assert.Equal($"Backup set {older} has no readable set.json. It wasn't shipped, and stays in the outbox.", error.ToString().Trim());
        Assert.Contains($"Shipped backup set {newer}:", output.ToString(), StringComparison.Ordinal);
        Assert.True(Directory.Exists(Path.Combine(outbox, older)));
        Assert.False(Directory.Exists(Path.Combine(outbox, newer)));
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(older)));
        Assert.NotEmpty(await bucket.VersionsAsync(BackupShipper.Prefix(newer)));
    }

    [Theory]
    [InlineData("file link")]
    [InlineData("directory link")]
    [InlineData("label link")]
    [InlineData("bad key")]
    public async Task Set_holding_a_link_or_a_path_that_makes_no_key_is_named_kept_and_ships_nothing(string flaw)
    {
        var outbox = Outbox();
        var label = Label();
        var elsewhere = Directory.CreateDirectory(Path.Combine(_directory, "elsewhere-" + Guid.NewGuid().ToString("N"))).FullName;
        File.WriteAllText(Path.Combine(elsewhere, "secret"), "not part of any set");
        if (flaw == "label link")
        {
            // The label directory itself is a link to a set somewhere else.
            WriteSet(elsewhere, label);
            Directory.CreateSymbolicLink(Path.Combine(outbox, label), Path.Combine(elsewhere, label));
        }
        else
        {
            WriteSet(outbox, label);
            var inside = Path.Combine(outbox, label, "backup", "gatekeep");
            if (flaw == "file link")
            {
                File.CreateSymbolicLink(Path.Combine(inside, "linked"), Path.Combine(elsewhere, "secret"));
            }
            else if (flaw == "directory link")
            {
                Directory.CreateSymbolicLink(Path.Combine(inside, "linked"), elsewhere);
            }
            else
            {
                File.WriteAllText(Path.Combine(inside, "bad name"), "x");
            }
        }

        var error = new StringWriter();

        var exit = await ShipOnceAsync(outbox, MasterKeyIdFile("gatekeep-master-1\n"), OpenBaoFixture.Backup, new StringWriter(), error);

        Assert.Equal(1, exit);
        Assert.StartsWith($"Backup set {label} ", error.ToString(), StringComparison.Ordinal);
        Assert.Contains("It wasn't shipped, and stays in the outbox.", error.ToString(), StringComparison.Ordinal);
        Assert.True(Directory.Exists(Path.Combine(outbox, label)));
        Assert.True(File.Exists(Path.Combine(elsewhere, "secret")));
        Assert.Empty(await bucket.VersionsAsync(BackupShipper.Prefix(label)));
    }

    [Fact]
    public async Task Custody_that_cant_sign_the_manifest_leaves_no_manifest_and_keeps_the_set()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        var output = new StringWriter();
        var error = new StringWriter();

        // The hosted AppRole can't sign with dep-records; the snapshot is the backup role's.
        using var custody = bao.Custody(OpenBaoFixture.Hosted);
        using var snapshot = new OpenBaoSnapshot(bao.Options(OpenBaoFixture.Backup));
        var exit = await BackupShipCommand.ShipAsync(
            bucket.Options(), custody, snapshot, outbox, MasterKeyIdFile("gatekeep-master-1\n"), Version, ObjectLockFixture.Permitted(),
            TimeProvider.System, output, error, once: true, BackupShipCommand.Interval, Cancellation);

        Assert.Equal(1, exit);
        Assert.Contains(error.ToString().Trim(), Enum.GetValues<KeyCustodyFailure>().Select(BackupShipCommand.ManifestUnsigned));
        Assert.DoesNotContain("manifest records/", output.ToString(), StringComparison.Ordinal);
        AssertKept(outbox, label);
    }

    [Fact]
    public async Task Store_failing_part_way_keeps_the_set_and_the_next_pass_ships_it_under_one_manifest()
    {
        var outbox = Outbox();
        var label = Label();
        var files = WriteSet(outbox, label);
        var idFile = MasterKeyIdFile("gatekeep-master-1\n");
        using var custody = bao.Custody(OpenBaoFixture.Backup);
        using var snapshot = new OpenBaoSnapshot(bao.Options(OpenBaoFixture.Backup));
        using var inner = bucket.Store();

        // The third object fails, as a bucket that stops answering would.
        var puts = 0;
        var failing = new FailingStore(inner, () => ++puts == 3);
        await Assert.ThrowsAsync<OffServerStoreException>(
            () => new BackupShipper(custody, snapshot, failing, outbox, idFile, Version, TimeProvider.System, new StringWriter()).ShipAsync(Cancellation));
        AssertKept(outbox, label);

        var output = new StringWriter();
        var pass = await new BackupShipper(custody, snapshot, inner, outbox, idFile, Version, TimeProvider.System, output).ShipAsync(Cancellation);

        Assert.Equal(1, pass.Shipped);
        Assert.Empty(Directory.EnumerateFileSystemEntries(outbox));
        var key = Regex.Match(output.ToString(), @"with the manifest (?<key>records/backup_manifest/\S+\.json)\.").Groups["key"].Value;
        var manifest = JsonNode.Parse(await bucket.ReadAsync(Assert.Single(await bucket.VersionsAsync(key))))!;
        var listed = manifest["payload"]!["objects"]!.AsArray().Select(o => o!.AsObject()).ToList();
        var versions = await bucket.VersionsAsync(BackupShipper.Prefix(label));
        Assert.Equal(files.Count + 1, listed.Count);
        Assert.Equal(versions.Select(v => v.Key).Distinct().Order(StringComparer.Ordinal), listed.Select(o => (string)o["key"]!).Order(StringComparer.Ordinal));
        foreach (var listedObject in listed)
        {
            // The newest version of each key is the one the manifest names.
            var newest = versions.Where(v => v.Key == (string)listedObject["key"]!).ToList();
            var hashes = new List<string>();
            foreach (var version in newest)
            {
                hashes.Add(Convert.ToHexStringLower(SHA256.HashData(await bucket.ReadBytesAsync(version))));
            }

            Assert.Contains((string)listedObject["sha256"]!, hashes);
        }
    }

    [Fact]
    public async Task Unreachable_bucket_over_many_passes_says_the_unavailable_line_once_and_exits_0_when_stopped()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        var closed = new Uri($"http://127.0.0.1:{Hosting.HostProcess.FreePort()}/");
        var output = new StringWriter();
        var error = new StringWriter();
        using var custody = bao.Custody(OpenBaoFixture.Backup);
        using var snapshot = new OpenBaoSnapshot(bao.Options(OpenBaoFixture.Backup));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        stop.CancelAfter(TimeSpan.FromSeconds(3));

        var exit = await BackupShipCommand.ShipAsync(
            bucket.Options(endpoint: closed), custody, snapshot, outbox, MasterKeyIdFile("gatekeep-master-1\n"), Version,
            ObjectLockFixture.Permitted(), TimeProvider.System, output, error, once: false, TimeSpan.FromMilliseconds(100), stop.Token);

        Assert.Equal(0, exit);
        Assert.Equal(BackupShipCommand.Unavailable, error.ToString().Trim());
        AssertKept(outbox, label);
    }

    [Fact]
    public async Task Shipped_set_is_removed_and_never_shipped_again()
    {
        var outbox = Outbox();
        var label = Label();
        WriteSet(outbox, label);
        Directory.Move(Path.Combine(outbox, label), Path.Combine(outbox, label + BackupShipper.ShippedSuffix));
        var output = new StringWriter();

        var exit = await ShipOnceAsync(outbox, MasterKeyIdFile("gatekeep-master-1\n"), OpenBaoFixture.Backup, output, new StringWriter());

        Assert.Equal(0, exit);
        Assert.Contains("There is no complete backup set in the outbox", output.ToString(), StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(outbox));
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

    /// <summary>Two labels no other test uses, the first older.</summary>
    private static (string Older, string Newer) Labels()
    {
        var n = RandomNumberGenerator.GetInt32(0, 999_999);
        return ($"{DateTime.UtcNow:yyyyMMdd}-{n:D6}F", $"{DateTime.UtcNow:yyyyMMdd}-{n + 1:D6}F");
    }

    /// <summary>A label no other test uses: the bucket is shared, and each set has its own prefix.</summary>
    private static string Label() =>
        $"{DateTime.UtcNow:yyyyMMdd}-{RandomNumberGenerator.GetInt32(0, 1_000_000):D6}F";

    /// <summary>A store whose streamed put fails, as an unreachable bucket does, whenever <paramref name="fail"/> says so.</summary>
    private sealed class FailingStore(IOffServerStore inner, Func<bool> fail) : IOffServerStore
    {
        public Task PutAsync(string key, ReadOnlyMemory<byte> content, string contentType, CancellationToken cancellationToken) =>
            inner.PutAsync(key, content, contentType, cancellationToken);

        public Task PutAsync(string key, Stream content, OffServerDigest digest, string contentType, CancellationToken cancellationToken) =>
            fail()
                ? throw new OffServerStoreException(OffServerOperation.Put, OffServerStoreFailure.Unavailable)
                : inner.PutAsync(key, content, digest, contentType, cancellationToken);
    }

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

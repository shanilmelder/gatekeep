using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Gatekeep.Adapters.Egress;
using Gatekeep.Adapters.ObjectLock;
using Gatekeep.Adapters.OpenBao;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Secrets;

namespace Gatekeep.Cli;

/// <summary>
/// The Master Key generation, read from its ID file, <c>gatekeep-master-&lt;N&gt;</c>, by the rule
/// <c>generation_of</c> in <c>deploy/openbao/rotate-master-key.sh</c> applies: the file's text with
/// its trailing newlines removed, then <c>N</c> from 1, digits only, no leading zero, at most nine
/// digits. Anything else is no generation (Story 12.1).
/// </summary>
public static class MasterKeyGeneration
{
    public const string Prefix = "gatekeep-master-";

    private const int MaxDigits = 9;

    /// <summary>The generation, or null when the file is missing, unreadable or malformed.</summary>
    public static int? Read(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return null;
        }

        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }

        return Parse(text.TrimEnd('\n'));
    }

    /// <summary>The generation an ID names, or null.</summary>
    public static int? Parse(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        if (!id.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        var number = id[Prefix.Length..];
        return number.Length is > 0 and <= MaxDigits && number[0] != '0' && number.All(char.IsAsciiDigit)
            ? int.Parse(number, NumberStyles.None, CultureInfo.InvariantCulture)
            : null;
    }
}

/// <summary>The Master Key ID file is missing or doesn't name a generation: nothing is shipped.</summary>
public sealed class MasterKeyGenerationException() : Exception("The Master Key ID file doesn't name a generation.");

/// <summary>A backup set in the outbox that can't be shipped as it is: named by its label, never by its contents.</summary>
public sealed class BackupSetException(string label, string reason) : Exception($"Backup set {label} {reason}")
{
    public string Label { get; } = label;
}

/// <summary>What one pass did: the sets shipped, and those it had to leave because they're malformed.</summary>
public sealed record BackupShipPass(int Shipped, IReadOnlyList<BackupSetException> Malformed);

/// <summary>
/// Ships each complete backup set in the outbox (Story 12.1), oldest first, as its own prefix
/// <c>backups/{label}/</c> of the Object Lock bucket: every file of the set at
/// <c>pgbackrest/{relative path}</c>, then an OpenBao Raft snapshot taken now at <c>openbao.snap</c>,
/// each streamed and locked in compliance mode, then one signed <c>backup_manifest</c> record listing
/// every object with its size and SHA-256, the release version, the set's stop time, the snapshot's
/// time and the Master Key generation. The files go first, so a bucket outage fails before a
/// snapshot is taken. Only then is the set renamed to <c>{label}.shipped</c>, which is never shipped,
/// and removed. Any failure before the rename leaves the set for the next pass. A
/// <c>{label}.partial</c> directory, or anything not named as a label, is never shipped.
/// </summary>
public sealed partial class BackupShipper(
    IKeyCustody custody,
    OpenBaoSnapshot snapshot,
    IOffServerStore store,
    string outbox,
    string masterKeyIdFile,
    string version,
    TimeProvider time,
    TextWriter output)
{
    /// <summary>The manifest's record kind: a record kind is one lower-case word with underscores.</summary>
    public const string ManifestKind = "backup_manifest";

    public const string SetFile = "set.json";

    public const string SnapshotObject = "openbao.snap";

    public const string ContentType = "application/octet-stream";

    /// <summary>The suffix a shipped set is renamed with before it is removed.</summary>
    public const string ShippedSuffix = ".shipped";

    /// <summary>The prefix every object of set <paramref name="label"/> is written under.</summary>
    public static string Prefix(string label) => $"backups/{label}/";

    /// <summary>A pgBackRest full backup label, such as <c>20261206-023000F</c>.</summary>
    public static bool IsLabel(string? name) => name is not null && LabelPattern().IsMatch(name);

    /// <summary>The complete sets waiting in <paramref name="directory"/>, oldest first.</summary>
    public static IReadOnlyList<string> PendingSets(string directory) =>
        [.. Directory.EnumerateDirectories(directory)
            .Select(Path.GetFileName)
            .Where(IsLabel)
            .Cast<string>()
            .Order(StringComparer.Ordinal)];

    /// <summary>
    /// One pass over the outbox. Throws <see cref="MasterKeyGenerationException"/> before anything is
    /// shipped when the Master Key ID file names no generation; a snapshot, custody or store failure
    /// throws as it is and leaves that set and every later one for the next pass. A malformed set is
    /// left where it is and named in the result, and the pass goes on to the next.
    /// </summary>
    public async Task<BackupShipPass> ShipAsync(CancellationToken cancellationToken)
    {
        var generation = MasterKeyGeneration.Read(masterKeyIdFile) ?? throw new MasterKeyGenerationException();

        // A shipped set whose removal failed last time: tried again, never shipped again.
        foreach (var leftover in Directory.EnumerateDirectories(outbox)
            .Where(d => Path.GetFileName(d) is { } name && name.EndsWith(ShippedSuffix, StringComparison.Ordinal) && IsLabel(name[..^ShippedSuffix.Length])))
        {
            await RemoveShippedAsync(leftover);
        }

        var shipped = 0;
        var malformed = new List<BackupSetException>();
        foreach (var label in PendingSets(outbox))
        {
            try
            {
                await ShipSetAsync(label, generation, cancellationToken);
                shipped++;
            }
            catch (BackupSetException e)
            {
                malformed.Add(e);
            }
        }

        return new BackupShipPass(shipped, malformed);
    }

    private async Task ShipSetAsync(string label, int generation, CancellationToken cancellationToken)
    {
        var directory = Path.Combine(outbox, label);
        if (new DirectoryInfo(directory).LinkTarget is not null)
        {
            throw new BackupSetException(label, "is a link, which is never shipped.");
        }

        var set = ReadSet(directory, label);
        var files = SetFiles(directory, label);

        var objects = new JsonArray();
        foreach (var (key, path) in files)
        {
            await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            objects.Add(await PutFileAsync(key, file, cancellationToken));
        }

        DateTimeOffset snapshotTakenAt;
        var scratch = Path.Combine(outbox, $".snapshot-{label}");
        try
        {
            await using var file = new FileStream(scratch, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
            await snapshot.SaveAsync(file, cancellationToken);
            snapshotTakenAt = time.GetUtcNow();
            await file.FlushAsync(cancellationToken);
            objects.Add(await PutFileAsync(Prefix(label) + SnapshotObject, file, cancellationToken));
        }
        finally
        {
            TryDelete(scratch);
        }

        var payload = new JsonObject
        {
            ["version"] = version,
            ["takenAt"] = set["stop"]!.GetValue<string>(),
            ["snapshotTakenAt"] = snapshotTakenAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["masterKeyGeneration"] = generation,
            ["label"] = label,
            ["pgbackrest"] = set,
            ["objects"] = objects,
        };
        var record = await new OffServerRecordWriter(custody, store, time).WriteAsync(ManifestKind, payload, cancellationToken);

        // One rename, so a set is either whole and pending or out of the pending list: a removal
        // that stops part way can't leave a smaller set to ship again under a new manifest.
        var shippedDirectory = directory + ShippedSuffix;
        Directory.Move(directory, shippedDirectory);
        await output.WriteLineAsync(string.Create(
            CultureInfo.InvariantCulture,
            $"Shipped backup set {label}: {files.Count} files and the OpenBao snapshot, with the manifest {record.Key}."));
        await RemoveShippedAsync(shippedDirectory);
    }

    /// <summary>Removes a shipped set. A failure is said, and the next pass tries again.</summary>
    private async Task RemoveShippedAsync(string directory)
    {
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            await output.WriteLineAsync($"Couldn't remove the shipped set {Path.GetFileName(directory)} from the outbox. It is never shipped again, and the next pass tries to remove it.");
        }
    }

    /// <summary>Hashes <paramref name="file"/> from its start, then streams it from its start to <paramref name="key"/>.</summary>
    private async Task<JsonObject> PutFileAsync(string key, FileStream file, CancellationToken cancellationToken)
    {
        file.Position = 0;
        var digest = await OffServerDigest.OfAsync(file, cancellationToken);
        file.Position = 0;
        await store.PutAsync(key, file, digest, ContentType, cancellationToken);
        return new JsonObject { ["key"] = key, ["size"] = digest.Length, ["sha256"] = digest.Sha256Hex };
    }

    /// <summary>
    /// <c>set.json</c>, as backup.sh writes it: the label, start and stop as RFC 3339 UTC to the
    /// second, the first and last WAL segment and the pgBackRest version, all strings and nothing else.
    /// </summary>
    private static JsonObject ReadSet(string directory, string label)
    {
        JsonObject? parsed;
        try
        {
            parsed = JsonNode.Parse(File.ReadAllBytes(Path.Combine(directory, SetFile))) as JsonObject;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new BackupSetException(label, $"has no readable {SetFile}.");
        }

        string[] fields = ["label", "start", "stop", "walStart", "walStop", "version"];
        if (parsed is null || parsed.Count != fields.Length)
        {
            throw new BackupSetException(label, $"has a {SetFile} that isn't the one backup.sh writes.");
        }

        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var field in fields)
        {
            if (parsed[field] is not JsonValue value || value.GetValueKind() != JsonValueKind.String)
            {
                throw new BackupSetException(label, $"has a {SetFile} that isn't the one backup.sh writes.");
            }

            values[field] = value.GetValue<string>();
        }

        if (values["label"] != label
            || !IsTime(values["start"])
            || !IsTime(values["stop"])
            || !WalPattern().IsMatch(values["walStart"])
            || !WalPattern().IsMatch(values["walStop"])
            || !VersionPattern().IsMatch(values["version"]))
        {
            throw new BackupSetException(label, $"has a {SetFile} that isn't the one backup.sh writes.");
        }

        var set = new JsonObject();
        foreach (var field in fields)
        {
            set[field] = values[field];
        }

        return set;

        static bool IsTime(string text) =>
            DateTimeOffset.TryParseExact(text, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _);
    }

    /// <summary>
    /// Every file of the set, by its object key, in key order. A link, or a path that makes no valid
    /// object key, refuses the whole set before anything is sent.
    /// </summary>
    private static List<(string Key, string Path)> SetFiles(string directory, string label)
    {
        var files = new List<(string Key, string Path)>();
        var pending = new Stack<string>([directory]);
        while (pending.Count > 0)
        {
            var current = pending.Pop();
            foreach (var entry in new DirectoryInfo(current).EnumerateFileSystemInfos())
            {
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint) || entry.LinkTarget is not null)
                {
                    throw new BackupSetException(label, "holds a link, which is never shipped.");
                }

                if (entry is DirectoryInfo)
                {
                    pending.Push(entry.FullName);
                    continue;
                }

                var relative = Path.GetRelativePath(directory, entry.FullName).Replace(Path.DirectorySeparatorChar, '/');
                var key = Prefix(label) + "pgbackrest/" + relative;
                if (!OffServerObjectKey.IsValid(key))
                {
                    throw new BackupSetException(label, "holds a path that makes no valid object key.");
                }

                files.Add((key, entry.FullName));
            }
        }

        files.Sort((a, b) => string.CompareOrdinal(a.Key, b.Key));
        return files;
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A snapshot left behind is barrier-encrypted, and the next pass writes over it.
        }
    }

    [GeneratedRegex(@"^[0-9]{8}-[0-9]{6}F$")]
    private static partial Regex LabelPattern();

    [GeneratedRegex(@"^[0-9A-F]{24}$")]
    private static partial Regex WalPattern();

    [GeneratedRegex(@"^[0-9]+\.[0-9]+(\.[0-9]+)?$")]
    private static partial Regex VersionPattern();
}

/// <summary>
/// <c>gatekeep backup-ship [--once]</c> (Story 12.1): the <c>backup-shipper</c> Compose service. It
/// ships every complete backup set in the outbox, then looks again every 30 seconds until stopped;
/// <c>--once</c> makes one pass and exits, non-zero if anything failed. It refuses before reading
/// anything when a setting is missing or unsafe. A failure is said once, until a pass succeeds
/// again. It prints only fixed lines, labels, counts and object keys: never a token, an AppRole
/// file's contents, the bucket's address or credential, or a byte of a backup.
/// </summary>
public static class BackupShipCommand
{
    public const string OutboxVariable = "GATEKEEP_BACKUP_OUTBOX";
    public const string MasterKeyIdFileVariable = "GATEKEEP_MASTER_KEY_ID_FILE";

    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

    /// <summary>How long one object may take to go up: a backup file is far bigger than a record.</summary>
    public static readonly TimeSpan UploadTimeout = TimeSpan.FromHours(1);

    public const string Unavailable = "Off-server store unavailable: the backup set wasn't shipped. It will be tried again.";
    public const string Rejected = "Off-server store rejected a backup object: the backup set wasn't shipped. It will be tried again.";
    public const string RefusedPrivate = "Off-server store refused: private address. The backup set wasn't shipped.";
    public const string RefusedCredential = "Off-server store refused: credential file unusable. The backup set wasn't shipped.";
    public const string Unreadable = "Can't read or write the backup outbox. Nothing more was shipped.";

    private const int Success = 0;
    private const int Failure = 1;

    /// <summary>The refusal when the Master Key ID file names no generation: it names the file, never its contents.</summary>
    public static string BadGeneration(string file) =>
        $"Refusing to ship: {file} doesn't hold a Master Key ID of the form gatekeep-master-<N>. Nothing was shipped.";

    public static string SnapshotFailed(OpenBaoSnapshotFailure failure) =>
        $"OpenBao snapshot failed ({failure}): the backup set wasn't shipped. It will be tried again.";

    public static string ManifestUnsigned(KeyCustodyFailure failure) =>
        $"Key custody failed ({failure}), so the backup manifest wasn't signed: the backup set wasn't shipped. It will be tried again.";

    public static async Task<int> RunAsync(bool once)
    {
        var refused = new List<string>();
        var records = OffServerSettings.Records(Environment.GetEnvironmentVariable, refused);
        var custody = InitCommand.CustodyOptions(Environment.GetEnvironmentVariable, refused);

        var outbox = Environment.GetEnvironmentVariable(OutboxVariable);
        // It must take a file: the snapshot is written there before it goes up, and a set is removed once shipped.
        if (!OffServerSettings.IsWritableDirectory(outbox))
        {
            refused.Add(OutboxVariable);
        }

        var masterKeyIdFile = Environment.GetEnvironmentVariable(MasterKeyIdFileVariable);
        if (string.IsNullOrWhiteSpace(masterKeyIdFile))
        {
            refused.Add(MasterKeyIdFileVariable);
        }

        if (records is null || custody is null || refused.Count > 0)
        {
            await Console.Error.WriteLineAsync(OffServerSettings.Refusal(refused, "Nothing was shipped."));
            return Failure;
        }

        using var cancellation = new CancellationTokenSource();
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Cancel);
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Cancel);

        void Cancel(PosixSignalContext context)
        {
            context.Cancel = true;
            cancellation.Cancel();
        }

        using var keys = new OpenBaoKeyCustody(custody, TimeProvider.System);
        using var snapshot = new OpenBaoSnapshot(custody);
        return await ShipAsync(
            records with { Timeout = UploadTimeout },
            keys,
            snapshot,
            outbox!,
            masterKeyIdFile!,
            ReleaseVersion(),
            EgressHttp.Create(),
            TimeProvider.System,
            Console.Out,
            Console.Error,
            once,
            Interval,
            cancellation.Token);
    }

    /// <summary>The release version a manifest names: the entry assembly's informational version.</summary>
    public static string ReleaseVersion() =>
        Assembly.GetEntryAssembly()?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? Assembly.GetEntryAssembly()?.GetName().Version?.ToString()
        ?? "unknown";

    /// <summary>The shipping itself, with custody, the snapshot and the handler given: <see cref="EgressHttp"/>'s, or the isolation tests' permit.</summary>
    public static async Task<int> ShipAsync(
        ObjectLockOptions options,
        IKeyCustody custody,
        OpenBaoSnapshot snapshot,
        string outbox,
        string masterKeyIdFile,
        string version,
        HttpMessageHandler handler,
        TimeProvider time,
        TextWriter output,
        TextWriter error,
        bool once,
        TimeSpan interval,
        CancellationToken cancellationToken)
    {
        using var store = new S3ObjectLockStore(handler, options, time);
        var shipper = new BackupShipper(custody, snapshot, store, outbox, masterKeyIdFile, version, time, output);

        if (!once)
        {
            await output.WriteLineAsync(string.Create(
                CultureInfo.InvariantCulture, $"Shipping backup sets from the outbox, looking every {interval.TotalSeconds:0} seconds."));
        }

        // A failure is said once, not on every pass, until a pass succeeds again.
        string? lastFailure = null;
        while (true)
        {
            string? failure;
            try
            {
                var pass = await shipper.ShipAsync(cancellationToken);
                failure = pass.Malformed.Count == 0
                    ? null
                    : string.Join(Environment.NewLine, pass.Malformed.Select(m => $"{m.Message} It wasn't shipped, and stays in the outbox."));
                if (once && pass.Shipped == 0 && failure is null)
                {
                    await output.WriteLineAsync("There is no complete backup set in the outbox. Nothing was shipped.");
                }
            }
            catch (MasterKeyGenerationException)
            {
                failure = BadGeneration(masterKeyIdFile);
            }
            catch (OpenBaoSnapshotException e)
            {
                failure = SnapshotFailed(e.Failure);
            }
            catch (KeyCustodyException e)
            {
                failure = ManifestUnsigned(e.Failure);
            }
            catch (OffServerStoreException e)
            {
                failure = e.Failure switch
                {
                    OffServerStoreFailure.Rejected => Rejected,
                    OffServerStoreFailure.Unavailable => Unavailable,
                    _ when e.Refusal == OffServerRefusal.CredentialFile => RefusedCredential,
                    _ => RefusedPrivate,
                };
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                failure = Unreadable;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return Success;
            }

            if (failure is not null && failure != lastFailure)
            {
                await error.WriteLineAsync(failure);
            }

            lastFailure = failure;
            if (once)
            {
                return failure is null ? Success : Failure;
            }

            try
            {
                await Task.Delay(interval, time, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                return Success;
            }
        }
    }
}

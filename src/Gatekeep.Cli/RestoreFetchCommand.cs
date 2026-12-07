using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gatekeep.Adapters.Egress;
using Gatekeep.Adapters.ObjectLock;
using Gatekeep.Kernel.Records;

namespace Gatekeep.Cli;

/// <summary>A fetch that stopped: its one line says why, and nothing of the set is left behind.</summary>
public sealed class RestoreFetchException(string message) : Exception(message);

/// <summary>
/// The first stage of a restore (Story 12.2): picks one backup set from the bucket, downloads and checks
/// it, and works out what the restore loses. It reads with the Operator's restore credential only.
/// <list type="number">
/// <item>Lists <c>records/backup_manifest/</c> and reads each record, skipping and counting any that
/// doesn't parse. It takes the one named by label, or else the newest <c>takenAt</c>; of several records
/// naming the same label, the newest <c>writtenAt</c>.</item>
/// <item>Refuses a manifest of another release, naming both.</item>
/// <item>Streams every object the manifest lists into <c>{label}.partial/</c> below the restore
/// directory, at its path below <c>backups/{label}/</c>, checking its size and SHA-256, and saves the
/// manifest record's exact bytes as <c>manifest.json</c>.</item>
/// <item>Lists <c>records/audit_segment/</c> for each UTC day from the backup's to today, saves each record
/// under <c>heads/</c>, and writes <see cref="RestoreReport"/> as <c>report.json</c>.</item>
/// <item>Only then renames the directory to <c>{label}/</c>: a fetch that fails at any point removes it.</item>
/// <item>Since review pass 1, every manifest record and every object is read by version: a record from its
/// oldest version, an object from its oldest version whose size and SHA-256 match the manifest. It prints
/// every manifest record naming the chosen set, and <c>--manifest &lt;record key&gt;</c> picks one exactly.
/// A listed key that isn't a valid object key is skipped and counted.</item>
/// </list>
/// Signatures aren't checked here: <c>dep-records</c> exists only inside the snapshot, so
/// <c>gatekeep restore</c> checks them once OpenBao is restored.
/// </summary>
public sealed class RestoreFetcher(IOffServerReader reader, string restoreDirectory, string version, TimeProvider time, TextWriter output)
{
    public const string ManifestFile = "manifest.json";

    public const string HeadsDirectory = "heads";

    public const string PartialSuffix = ".partial";

    /// <summary>The largest record read into memory: a manifest or an audit segment is far smaller.</summary>
    public const long MaxRecordBytes = 16 * 1024 * 1024;

    /// <summary>Fetches the set named <paramref name="label"/>, or the newest. Throws <see cref="RestoreFetchException"/> on a refusal.</summary>
    public Task<RestoreReport> FetchAsync(string? label, CancellationToken cancellationToken) =>
        FetchAsync(label, manifestKey: null, cancellationToken);

    /// <summary>
    /// Fetches the set the manifest record at <paramref name="manifestKey"/> lists, when given; otherwise the set
    /// named <paramref name="label"/>, or the newest. Every manifest record and every object is read from its
    /// oldest version that is valid (review pass 1): the server's upload-only credential can add versions and
    /// records, never remove the ones shipped first. Throws <see cref="RestoreFetchException"/> on a refusal.
    /// </summary>
    public async Task<RestoreReport> FetchAsync(string? label, string? manifestKey, CancellationToken cancellationToken)
    {
        if (Directory.EnumerateFileSystemEntries(restoreDirectory).Any())
        {
            throw new RestoreFetchException(
                "The restore directory already holds something. Restore onto an empty restore-set volume: remove it with docker volume rm, then fetch again.");
        }

        var startedAt = time.GetUtcNow();

        // 1. The manifest.
        var (manifest, record, skipped) = await ChooseAsync(label, manifestKey, cancellationToken);
        if (skipped > 0)
        {
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Skipped {skipped} backup manifest record(s) that don't parse."));
        }

        if (_skippedKeys > 0)
        {
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Skipped {_skippedKeys} listed key(s) that aren't valid object keys."));
        }

        // 2. The release.
        if (manifest.Version != version)
        {
            throw new RestoreFetchException(VersionRefusal(manifest.Version, version));
        }

        await output.WriteLineAsync(string.Create(
            CultureInfo.InvariantCulture,
            $"Fetching backup set {manifest.Label}, taken at {RestoreTimes.Second(manifest.TakenAt)}: {manifest.Objects.Count} objects."));

        var partial = Path.Combine(restoreDirectory, manifest.Label + PartialSuffix);
        var final = Path.Combine(restoreDirectory, manifest.Label);
        Directory.CreateDirectory(partial);
        try
        {
            // 3. Every object, checked.
            var prefix = BackupShipper.Prefix(manifest.Label);
            foreach (var item in manifest.Objects)
            {
                await DownloadAsync(item, prefix, partial, cancellationToken);
            }

            await File.WriteAllBytesAsync(Path.Combine(partial, ManifestFile), record, cancellationToken);

            // 4. What shipped since, and the report.
            var heads = await FetchHeadsAsync(manifest.TakenAt, Path.Combine(partial, HeadsDirectory), cancellationToken);
            var report = new RestoreReport(
                manifest.Label,
                manifest.Version,
                manifest.TakenAt,
                startedAt,
                time.GetUtcNow(),
                manifest.MasterKeyGeneration,
                skipped,
                RestoreReport.ChainsOf(heads, manifest.TakenAt),
                _skippedKeys);
            await File.WriteAllBytesAsync(Path.Combine(partial, RestoreReport.FileName), report.ToJson(), cancellationToken);

            // 5. Complete.
            Directory.Move(partial, final);
            return report;
        }
        catch
        {
            TryRemove(partial);
            throw;
        }
    }

    public static string VersionRefusal(string backup, string running) =>
        $"The backup is release {backup} and this is release {running}: a restore runs only on the release that took the backup. Run this release's restore with the {backup} images.";

    private async Task<(BackupManifest Manifest, byte[] Record, int Skipped)> ChooseAsync(
        string? label,
        string? manifestKey,
        CancellationToken cancellationToken)
    {
        var skipped = 0;
        var manifests = new List<(string Key, BackupManifest Manifest, byte[] Record)>();
        foreach (var listed in await ListValidAsync(BackupManifest.RecordPrefix, cancellationToken))
        {
            // A record's oldest version: a later one at the same key is never the one the shipper wrote.
            var versions = await reader.ListVersionsAsync(listed.Key, cancellationToken);
            var bytes = versions.Count == 0 ? null : await ReadRecordAsync(versions[0], cancellationToken);
            if (bytes is null || BackupManifest.TryParse(bytes) is not { } manifest)
            {
                skipped++;
                continue;
            }

            manifests.Add((listed.Key, manifest, bytes));
        }

        if (manifestKey is not null)
        {
            var named = manifests.Where(m => m.Key == manifestKey).ToList();
            if (named.Count == 0)
            {
                throw new RestoreFetchException($"no backup manifest record {manifestKey}. Nothing was fetched.");
            }

            label = named[0].Manifest.Label;
        }

        var candidates = label is null ? manifests : [.. manifests.Where(m => m.Manifest.Label == label)];
        if (candidates.Count == 0)
        {
            throw new RestoreFetchException(label is null
                ? "No backup manifest in the bucket. Nothing was fetched."
                : $"no backup manifest for label {label}. Nothing was fetched.");
        }

        var chosen = manifestKey is not null
            ? candidates.First(m => m.Key == manifestKey)
            : candidates
                .OrderByDescending(m => m.Manifest.TakenAt)
                .ThenByDescending(m => m.Manifest.WrittenAt)
                .First();

        // Every record naming the chosen set, so the Operator can pick another with --manifest if this one's
        // signature fails in gatekeep restore.
        var forLabel = manifests.Where(m => m.Manifest.Label == chosen.Manifest.Label).OrderBy(m => m.Key, StringComparer.Ordinal).ToList();
        await output.WriteLineAsync(string.Create(
            CultureInfo.InvariantCulture,
            $"Backup manifest records for {chosen.Manifest.Label}: {forLabel.Count}. Fetching {chosen.Key}."));
        foreach (var candidate in forLabel)
        {
            await output.WriteLineAsync(string.Create(
                CultureInfo.InvariantCulture,
                $"  {candidate.Key} (written {RestoreTimes.Record(candidate.Manifest.WrittenAt)}){(candidate.Key == chosen.Key ? ", chosen" : string.Empty)}"));
        }

        return (chosen.Manifest, chosen.Record, skipped);
    }

    /// <summary>Every listed object under <paramref name="prefix"/> whose key is a valid object key; the others are counted as skipped.</summary>
    private async Task<IReadOnlyList<OffServerObject>> ListValidAsync(string prefix, CancellationToken cancellationToken)
    {
        var valid = new List<OffServerObject>();
        foreach (var listed in await reader.ListAsync(prefix, cancellationToken))
        {
            if (OffServerObjectKey.IsValid(listed.Key))
            {
                valid.Add(listed);
            }
            else
            {
                _skippedKeys++;
            }
        }

        return valid;
    }

    private int _skippedKeys;

    /// <summary>One record's bytes, read from the given version, or null when it is too large to be a record.</summary>
    private Task<byte[]?> ReadRecordAsync(OffServerObjectVersion version, CancellationToken cancellationToken) =>
        ReadRecordAsync(version.Size, (buffer, token) => reader.GetVersionAsync(version.Key, version.VersionId, buffer, token), cancellationToken);

    /// <summary>One record's bytes, current version, or null when it is too large to be a record.</summary>
    private Task<byte[]?> ReadRecordAsync(OffServerObject listed, CancellationToken cancellationToken) =>
        ReadRecordAsync(listed.Size, (buffer, token) => reader.GetAsync(listed.Key, buffer, token), cancellationToken);

    private static async Task<byte[]?> ReadRecordAsync(long size, Func<Stream, CancellationToken, Task<long>> get, CancellationToken cancellationToken)
    {
        if (size > MaxRecordBytes)
        {
            return null;
        }

        await using var buffer = new BoundedBuffer(MaxRecordBytes);
        try
        {
            await get(buffer, cancellationToken);
        }
        catch (IOException)
        {
            // It grew past the bound while it was read.
            return null;
        }

        return buffer.ToArray();
    }

    private async Task DownloadAsync(BackupObject item, string prefix, string directory, CancellationToken cancellationToken)
    {
        // The manifest's parse already holds every key below the prefix, with no "." or ".." segment.
        var relative = item.Key[prefix.Length..];
        var path = Path.GetFullPath(Path.Combine(directory, relative.Replace('/', Path.DirectorySeparatorChar)));
        if (relative.Length == 0
            || !path.StartsWith(Path.GetFullPath(directory) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            throw new RestoreFetchException($"Backup object {item.Key} isn't below {prefix}. Nothing was kept.");
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);

        // The oldest version that matches the manifest (review pass 1): a newer one may be an intruder's,
        // added with the server's upload-only credential, which can't remove the original inside retention.
        IReadOnlyList<OffServerObjectVersion> versions;
        try
        {
            versions = await reader.ListVersionsAsync(item.Key, cancellationToken);
        }
        catch (OffServerStoreException e) when (e.Failure == OffServerStoreFailure.Rejected)
        {
            throw new RestoreFetchException($"Backup object {item.Key} can't be listed: the restore credential needs s3:ListBucketVersions and s3:GetObjectVersion. Nothing was kept.");
        }

        var tried = 0;
        foreach (var version in versions.Where(v => v.Size == item.Size))
        {
            tried++;
            long written;
            byte[] digest;
            await using (var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                await using var hashing = new HashingStream(file);
                try
                {
                    written = await reader.GetVersionAsync(item.Key, version.VersionId, hashing, cancellationToken);
                }
                catch (OffServerStoreException e) when (e.Failure == OffServerStoreFailure.Rejected)
                {
                    throw new RestoreFetchException($"Backup object {item.Key} can't be read: the restore credential needs s3:GetObjectVersion. Nothing was kept.");
                }

                digest = hashing.Digest();
            }

            if (written == item.Size && Convert.ToHexStringLower(digest) == item.Sha256)
            {
                return;
            }
        }

        File.Delete(path);
        throw new RestoreFetchException(versions.Count == 0
            ? $"Backup object {item.Key} is missing from the bucket. Nothing was kept."
            : string.Create(
                CultureInfo.InvariantCulture,
                $"Backup object {item.Key} doesn't match the manifest's size and SHA-256 in any of its {versions.Count} version(s) ({tried} of the right size). Nothing was kept: the set can't be trusted."));
    }

    /// <summary>Every <c>audit_segment</c> record written from the backup's UTC day to today, saved under <paramref name="directory"/>.</summary>
    private async Task<IReadOnlyList<HeadRecord>> FetchHeadsAsync(DateTimeOffset takenAt, string directory, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(directory);
        var heads = new List<HeadRecord>();
        var today = time.GetUtcNow().UtcDateTime.Date;
        for (var day = takenAt.UtcDateTime.Date; day <= today; day = day.AddDays(1))
        {
            var prefix = string.Create(CultureInfo.InvariantCulture, $"records/{HeadRecord.Kind}/{day:yyyy}/{day:MM}/{day:dd}/");
            foreach (var listed in await ListValidAsync(prefix, cancellationToken))
            {
                var bytes = await ReadRecordAsync(listed, cancellationToken);
                if (bytes is null)
                {
                    continue;
                }

                var name = listed.Key[(listed.Key.LastIndexOf('/') + 1)..];
                await File.WriteAllBytesAsync(Path.Combine(directory, name), bytes, cancellationToken);
                if (HeadRecord.TryParse(name, bytes) is { } head)
                {
                    heads.Add(head);
                }
            }
        }

        return heads;
    }

    private static void TryRemove(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Never renamed complete, so gatekeep restore never takes it.
        }
    }

    /// <summary>Writes through to a file, taking the SHA-256 of what passes.</summary>
    private sealed class HashingStream(Stream inner) : Stream
    {
        private readonly IncrementalHash _sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public byte[] Digest() => _sha256.GetHashAndReset();

        public override void Write(byte[] buffer, int offset, int count)
        {
            _sha256.AppendData(buffer, offset, count);
            inner.Write(buffer, offset, count);
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _sha256.AppendData(buffer.Span);
            await inner.WriteAsync(buffer, cancellationToken);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _sha256.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    /// <summary>Memory that refuses, with an <see cref="IOException"/>, to grow past its bound.</summary>
    private sealed class BoundedBuffer(long bound) : MemoryStream
    {
        public override void Write(byte[] buffer, int offset, int count)
        {
            Check(count);
            base.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Check(buffer.Length);
            base.Write(buffer);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Check(buffer.Length);
            return base.WriteAsync(buffer, cancellationToken);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Check(count);
            return base.WriteAsync(buffer, offset, count, cancellationToken);
        }

        private void Check(long count)
        {
            if (Length + count > bound)
            {
                throw new IOException("The record is larger than any record is.");
            }
        }
    }
}

/// <summary>
/// <c>gatekeep restore fetch [--label &lt;label&gt;]</c> (Story 12.2): the <c>restore-fetch</c> service of
/// <c>deploy/compose.restore.yaml</c>, the first stage of <c>docs/runbooks/restore.md</c>. It reads the bucket
/// named by the <c>GATEKEEP_RECORDS_*</c> settings with the Operator's read credential, from
/// <c>GATEKEEP_RESTORE_ACCESS_KEY_ID_FILE</c> and <c>GATEKEEP_RESTORE_SECRET_ACCESS_KEY_FILE</c>, into
/// <c>GATEKEEP_RESTORE_DIR</c>, and prints <see cref="RestoreReport"/>. It refuses by name before reading
/// anything when a setting is missing or unsafe, and prints only fixed lines, labels, keys, times and counts:
/// never the credential, the bucket's address or a byte of the backup.
/// </summary>
public static class RestoreFetchCommand
{
    public const string RestoreDirectoryVariable = "GATEKEEP_RESTORE_DIR";

    /// <summary>How long one object may take to come down: a backup file is far bigger than a record.</summary>
    public static readonly TimeSpan DownloadTimeout = TimeSpan.FromHours(1);

    /// <summary>A key under <see cref="BackupManifest.RecordPrefix"/> that is a valid object key: what <c>--manifest</c> takes.</summary>
    public static bool IsManifestKey(string key) =>
        key.StartsWith(BackupManifest.RecordPrefix, StringComparison.Ordinal)
        && key.EndsWith(".json", StringComparison.Ordinal)
        && OffServerObjectKey.IsValid(key);

    public const string Unavailable = "Off-server store unavailable: the fetch stopped and nothing was kept. Run it again.";
    public const string Rejected = "Off-server store refused the read: check that the restore credential may list and read the bucket. Nothing was kept.";
    public const string RefusedPrivate = "Off-server store refused: private address. Nothing was fetched.";
    public const string RefusedCredential = "Off-server store refused: restore credential file unusable. Nothing was fetched.";
    public const string Unwritable = "Can't write the restore directory. Nothing was kept.";

    private const int Success = 0;
    private const int Failure = 1;

    public static async Task<int> RunAsync(string? label, string? manifest = null)
    {
        var refused = new List<string>();
        var options = OffServerSettings.RestoreReader(Environment.GetEnvironmentVariable, refused);
        var directory = Environment.GetEnvironmentVariable(RestoreDirectoryVariable);
        if (!OffServerSettings.IsWritableDirectory(directory))
        {
            refused.Add(RestoreDirectoryVariable);
        }

        if (options is null || refused.Count > 0)
        {
            await Console.Error.WriteLineAsync(OffServerSettings.Refusal(refused, "Nothing was fetched."));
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

        return await FetchAsync(
            options with { Timeout = DownloadTimeout },
            EgressHttp.Create(),
            directory!,
            label,
            BackupShipCommand.ReleaseVersion(),
            TimeProvider.System,
            Console.Out,
            Console.Error,
            cancellation.Token,
            manifest);
    }

    /// <summary>The fetch itself, with the handler given: <see cref="EgressHttp"/>'s, or the isolation tests' permit.</summary>
    public static async Task<int> FetchAsync(
        ObjectLockOptions options,
        HttpMessageHandler handler,
        string restoreDirectory,
        string? label,
        string version,
        TimeProvider time,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        string? manifest = null)
    {
        // Checked before anything is read, so a mistyped option says so rather than failing later.
        if (label is not null && !BackupShipper.IsLabel(label))
        {
            await error.WriteLineAsync($"{label} isn't a backup label, such as 20261201-023000F. Nothing was fetched.");
            return Failure;
        }

        if (manifest is not null && !IsManifestKey(manifest))
        {
            await error.WriteLineAsync($"{manifest} isn't a backup manifest record key, such as {BackupManifest.RecordPrefix}2026/12/01/<id>.json. Nothing was fetched.");
            return Failure;
        }

        // Requests are signed with the real clock: S3 refuses a signature dated more than 15 minutes off its
        // own. `time` is only the report's "now", which the isolation tests set to a fixed day.
        using var reader = new S3ObjectLockReader(handler, options, TimeProvider.System);
        try
        {
            var report = await new RestoreFetcher(reader, restoreDirectory, version, time, output).FetchAsync(label, manifest, cancellationToken);
            foreach (var line in report.Lines())
            {
                await output.WriteLineAsync(line);
            }

            await output.WriteLineAsync(RestoreReport.Signatures);
            await output.WriteLineAsync($"Fetched backup set {report.Label} into the restore-set volume, with {RestoreReport.FileName}. Delete the restore credential's files now.");
            return Success;
        }
        catch (RestoreFetchException e)
        {
            await error.WriteLineAsync(e.Message);
        }
        catch (OffServerStoreException e)
        {
            await error.WriteLineAsync(e.Failure switch
            {
                OffServerStoreFailure.Rejected => Rejected,
                OffServerStoreFailure.Unavailable => Unavailable,
                _ when e.Refusal == OffServerRefusal.CredentialFile => RefusedCredential,
                _ => RefusedPrivate,
            });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            await error.WriteLineAsync(Unwritable);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await error.WriteLineAsync("The fetch was cancelled. Nothing was kept.");
        }

        return Failure;
    }
}

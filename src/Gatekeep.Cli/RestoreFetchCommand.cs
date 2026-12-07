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
    public async Task<RestoreReport> FetchAsync(string? label, CancellationToken cancellationToken)
    {
        if (Directory.EnumerateFileSystemEntries(restoreDirectory).Any())
        {
            throw new RestoreFetchException(
                "The restore directory already holds something. Restore onto an empty restore-set volume: remove it with docker volume rm, then fetch again.");
        }

        var startedAt = time.GetUtcNow();

        // 1. The manifest.
        var (manifest, record, skipped) = await ChooseAsync(label, cancellationToken);
        if (skipped > 0)
        {
            await output.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"Skipped {skipped} backup manifest record(s) that don't parse."));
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
                RestoreReport.ChainsOf(heads, manifest.TakenAt));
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

    private async Task<(BackupManifest Manifest, byte[] Record, int Skipped)> ChooseAsync(string? label, CancellationToken cancellationToken)
    {
        var skipped = 0;
        var manifests = new List<(BackupManifest Manifest, byte[] Record)>();
        foreach (var listed in await reader.ListAsync(BackupManifest.RecordPrefix, cancellationToken))
        {
            var bytes = await ReadRecordAsync(listed, cancellationToken);
            if (bytes is null || BackupManifest.TryParse(bytes) is not { } manifest)
            {
                skipped++;
                continue;
            }

            manifests.Add((manifest, bytes));
        }

        var candidates = label is null ? manifests : [.. manifests.Where(m => m.Manifest.Label == label)];
        if (candidates.Count == 0)
        {
            throw new RestoreFetchException(label is null
                ? "No backup manifest in the bucket. Nothing was fetched."
                : $"no backup manifest for label {label}. Nothing was fetched.");
        }

        var chosen = candidates
            .OrderByDescending(m => m.Manifest.TakenAt)
            .ThenByDescending(m => m.Manifest.WrittenAt)
            .First();
        return (chosen.Manifest, chosen.Record, skipped);
    }

    /// <summary>One record's bytes, or null when it is too large to be a record.</summary>
    private async Task<byte[]?> ReadRecordAsync(OffServerObject listed, CancellationToken cancellationToken)
    {
        if (listed.Size > MaxRecordBytes)
        {
            return null;
        }

        await using var buffer = new BoundedBuffer(MaxRecordBytes);
        try
        {
            await reader.GetAsync(listed.Key, buffer, cancellationToken);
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
        long written;
        byte[] digest;
        await using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            await using var hashing = new HashingStream(file);
            try
            {
                written = await reader.GetAsync(item.Key, hashing, cancellationToken);
            }
            catch (OffServerStoreException e) when (e.Failure == OffServerStoreFailure.Rejected)
            {
                throw new RestoreFetchException($"Backup object {item.Key} is missing from the bucket, or the restore credential can't read it. Nothing was kept.");
            }

            digest = hashing.Digest();
        }

        if (written != item.Size || Convert.ToHexStringLower(digest) != item.Sha256)
        {
            throw new RestoreFetchException(
                $"Backup object {item.Key} doesn't match the manifest's {(written != item.Size ? "size" : "SHA-256")}. Nothing was kept: the set can't be trusted.");
        }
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
            foreach (var listed in await reader.ListAsync(prefix, cancellationToken))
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

    public const string Unavailable = "Off-server store unavailable: the fetch stopped and nothing was kept. Run it again.";
    public const string Rejected = "Off-server store refused the read: check that the restore credential may list and read the bucket. Nothing was kept.";
    public const string RefusedPrivate = "Off-server store refused: private address. Nothing was fetched.";
    public const string RefusedCredential = "Off-server store refused: restore credential file unusable. Nothing was fetched.";
    public const string Unwritable = "Can't write the restore directory. Nothing was kept.";

    private const int Success = 0;
    private const int Failure = 1;

    public static async Task<int> RunAsync(string? label)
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
            cancellation.Token);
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
        CancellationToken cancellationToken)
    {
        using var reader = new S3ObjectLockReader(handler, options, time);
        try
        {
            var report = await new RestoreFetcher(reader, restoreDirectory, version, time, output).FetchAsync(label, cancellationToken);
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

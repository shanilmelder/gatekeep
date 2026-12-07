namespace Gatekeep.Kernel.Records;

/// <summary>One object a bucket listing names: its key and its size in bytes.</summary>
public sealed record OffServerObject(string Key, long Size);

/// <summary>
/// One version of one object (Story 12.2, review pass 1): its bucket-assigned version ID and size. A delete
/// marker is never one.
/// </summary>
public sealed record OffServerObjectVersion(string Key, string VersionId, long Size);

/// <summary>
/// Reads the off-server bucket (Story 12.2), for a restore only. It is used with a credential the
/// Operator hands to <c>gatekeep restore fetch</c> for the restore's length, never with the server's
/// own, which stays write-only: nothing in a running Deployment holds a reader. It lists and reads,
/// and can neither write nor delete. Every failure is an <see cref="OffServerStoreException"/> naming
/// <see cref="OffServerOperation.List"/> or <see cref="OffServerOperation.Get"/>, never the bucket's
/// address, its credential or its answer, and nothing is retried inside the reader.
/// </summary>
public interface IOffServerReader
{
    /// <summary>
    /// Every object whose key starts with <paramref name="prefix"/>, in the bucket's order (by key),
    /// paged to the end of the listing.
    /// </summary>
    /// <param name="prefix">Key segments, each ending in <c>/</c>, such as <c>records/backup_manifest/</c>.</param>
    Task<IReadOnlyList<OffServerObject>> ListAsync(string prefix, CancellationToken cancellationToken);

    /// <summary>
    /// Streams the object at <paramref name="key"/> into <paramref name="destination"/>, as it arrives,
    /// so an object of any size is never held whole in memory, and returns how many bytes were written.
    /// A missing object is <see cref="OffServerStoreFailure.Rejected"/>. The caller checks what it got
    /// against what it expected: the reader proves nothing about the bytes.
    /// </summary>
    Task<long> GetAsync(string key, Stream destination, CancellationToken cancellationToken);

    /// <summary>
    /// Every version of the object at exactly <paramref name="key"/>, oldest first, paged to the end, delete
    /// markers left out. The upload-only server credential can add versions but never remove one inside
    /// retention, so the oldest version that matches what a manifest says is the one shipped first.
    /// </summary>
    Task<IReadOnlyList<OffServerObjectVersion>> ListVersionsAsync(string key, CancellationToken cancellationToken);

    /// <summary>As <see cref="GetAsync"/>, but streams the version <paramref name="versionId"/> of the object at <paramref name="key"/>.</summary>
    Task<long> GetVersionAsync(string key, string versionId, Stream destination, CancellationToken cancellationToken);
}

/// <summary>Key prefixes the reader may list: <see cref="OffServerObjectKey"/> segments, each ending in <c>/</c>.</summary>
public static class OffServerKeyPrefix
{
    public static bool IsValid(string? prefix) =>
        !string.IsNullOrEmpty(prefix)
        && prefix.EndsWith('/')
        && OffServerObjectKey.IsValid(prefix[..^1]);
}

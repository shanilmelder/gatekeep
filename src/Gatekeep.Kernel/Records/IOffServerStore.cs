using System.Security.Cryptography;
using Gatekeep.Kernel.Retention;

namespace Gatekeep.Kernel.Records;

/// <summary>
/// The off-server record (AD-17): an S3-API bucket on a separate provider, with Object Lock in
/// compliance mode, chosen at install. The server's credential may only write.
/// </summary>
public interface IOffServerStore
{
    /// <summary>
    /// Writes one object at <paramref name="key"/>, in compliance mode, retained until at least
    /// <see cref="RetentionPeriods.LogDays"/> days after the write. A second write to the same key adds a
    /// version; the first stays, still locked. Either the bucket answers 2xx or this throws
    /// <see cref="OffServerStoreException"/>, and it is never retried inside the store.
    /// </summary>
    /// <param name="key">An <see cref="OffServerObjectKey"/>-shaped key, such as <c>records/test/2026/11/06/{id}.json</c>.</param>
    Task PutAsync(string key, ReadOnlyMemory<byte> content, string contentType, CancellationToken cancellationToken);

    /// <summary>
    /// The same write, streamed (Story 12.1): <paramref name="content"/> is read once, from where it is,
    /// to its end, and never held whole in memory, so a backup file of any size goes up as it is.
    /// <paramref name="digest"/> is its length, MD5 and SHA-256, taken beforehand
    /// (<see cref="OffServerDigest.OfAsync"/>): the bucket refuses the write if the bytes sent don't
    /// match them. The same lock, retention and failures as the in-memory write.
    /// </summary>
    Task PutAsync(string key, Stream content, OffServerDigest digest, string contentType, CancellationToken cancellationToken);
}

/// <summary>The length, MD5 and SHA-256 of content a streamed write sends (Story 12.1).</summary>
public sealed class OffServerDigest
{
    public OffServerDigest(long length, byte[] md5, byte[] sha256)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentNullException.ThrowIfNull(md5);
        ArgumentNullException.ThrowIfNull(sha256);
        if (md5.Length != MD5.HashSizeInBytes || sha256.Length != SHA256.HashSizeInBytes)
        {
            throw new ArgumentException("An MD5 is 16 bytes and a SHA-256 32.");
        }

        Length = length;
        Md5 = md5;
        Sha256 = sha256;
    }

    public long Length { get; }

    public byte[] Md5 { get; }

    public byte[] Sha256 { get; }

    /// <summary>The SHA-256 as lower-case hex, as a backup manifest lists it.</summary>
    public string Sha256Hex => Convert.ToHexStringLower(Sha256);

    /// <summary>Reads <paramref name="content"/> to its end, in pieces, and returns its digest.</summary>
    public static async Task<OffServerDigest> OfAsync(Stream content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);

        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920];
        long length = 0;
        int read;
        while ((read = await content.ReadAsync(buffer, cancellationToken)) > 0)
        {
            md5.AppendData(buffer, 0, read);
            sha256.AppendData(buffer, 0, read);
            length += read;
        }

        return new OffServerDigest(length, md5.GetHashAndReset(), sha256.GetHashAndReset());
    }

    /// <summary>The digest of content already in memory.</summary>
    public static OffServerDigest Of(ReadOnlySpan<byte> content) =>
        new(content.Length, MD5.HashData(content), SHA256.HashData(content));
}

/// <summary>The shape every object key has: segments of letters, digits, <c>.</c>, <c>_</c> and <c>-</c>, joined by <c>/</c>.</summary>
public static class OffServerObjectKey
{
    private const int MaxLength = 1024;

    public static bool IsValid(string? key) =>
        !string.IsNullOrEmpty(key)
        && key.Length <= MaxLength
        && key.Split('/').All(segment =>
            segment.Length > 0
            && segment != "."
            && segment != ".."
            && segment.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'));
}

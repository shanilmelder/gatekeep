using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using Gatekeep.Adapters.Egress;
using Gatekeep.Kernel.Records;

namespace Gatekeep.Adapters.ObjectLock;

/// <summary>
/// <see cref="IOffServerReader"/> as SigV4-signed S3 requests, path-style, over <see cref="EgressHttp"/>
/// (Story 12.2): <c>ListObjectsV2</c> (<c>list-type=2</c>, paged by <c>continuation-token</c> to the end),
/// <c>ListObjectVersions</c> of one key (<c>versions&amp;prefix</c>, paged by key and version-ID markers),
/// and <c>GET</c> of one object or one version of it, streamed. It is given the restore's read credential through
/// <see cref="ObjectLockOptions"/>, read again at each request, and never the server's. Failures map as
/// <see cref="S3ObjectLockStore"/>'s do: an egress refusal or an unusable credential file is
/// <see cref="OffServerStoreFailure.Refused"/>, any answer but 2xx (or a listing that isn't S3's XML) is
/// <see cref="OffServerStoreFailure.Rejected"/>, and no answer in <see cref="ObjectLockOptions.Timeout"/>,
/// the body included, is <see cref="OffServerStoreFailure.Unavailable"/>. No failure carries the address,
/// the bucket, the credential, a key or the answer.
/// </summary>
public sealed class S3ObjectLockReader : IOffServerReader, IDisposable
{
    /// <summary>The most one listing page may hold: S3 sends at most 1,000 keys a page, far below this.</summary>
    public const int MaxListingBytes = 8 * 1024 * 1024;

    private static readonly XNamespace S3 = "http://s3.amazonaws.com/doc/2006-03-01/";

    private readonly HttpClient _http;
    private readonly ObjectLockOptions _options;
    private readonly TimeProvider _time;

    /// <summary>Takes the handler from <see cref="EgressHttp.Create()"/>, and disposes it.</summary>
    public S3ObjectLockReader(HttpMessageHandler handler, ObjectLockOptions options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(options.Endpoint);
        if (!ObjectLockOptions.IsValidBucket(options.Bucket) || !ObjectLockOptions.IsValidRegion(options.Region))
        {
            throw new ArgumentException("The bucket or region breaks the S3 naming rules.", nameof(options));
        }

        _options = options;
        _time = time;
        // The timeout is applied per request below, body included, by a linked token.
        _http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public async Task<IReadOnlyList<OffServerObject>> ListAsync(string prefix, CancellationToken cancellationToken)
    {
        if (!OffServerKeyPrefix.IsValid(prefix))
        {
            throw new ArgumentException("A prefix is object key segments, each ending in '/'.", nameof(prefix));
        }

        var objects = new List<OffServerObject>();
        string? continuation = null;
        do
        {
            // Values encoded here, as SigV4's canonical query takes them as they are.
            var query = $"list-type=2&prefix={SigV4.UriEncode(prefix, path: false)}"
                + (continuation is null ? string.Empty : $"&continuation-token={SigV4.UriEncode(continuation, path: false)}");
            var page = await SendAsync(OffServerOperation.List, new Uri(_options.Endpoint, $"/{_options.Bucket}?{query}"), ReadPageAsync, cancellationToken);
            objects.AddRange(page.Objects);
            continuation = page.Next;
        }
        while (continuation is not null);

        return objects;

        async Task<ListingPage> ReadPageAsync(HttpContent content, CancellationToken token) =>
            ParsePage(await ReadListingAsync(content, token), prefix);
    }

    /// <summary>A listing's body, refused past <see cref="MaxListingBytes"/>.</summary>
    private static async Task<MemoryStream> ReadListingAsync(HttpContent content, CancellationToken token)
    {
        await using var body = await content.ReadAsStreamAsync(token);
        var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await body.ReadAsync(chunk, token)) > 0)
        {
            if (buffer.Length + read > MaxListingBytes)
            {
                throw new OffServerStoreException(OffServerOperation.List, OffServerStoreFailure.Rejected);
            }

            buffer.Write(chunk, 0, read);
        }

        buffer.Position = 0;
        return buffer;
    }

    public async Task<IReadOnlyList<OffServerObjectVersion>> ListVersionsAsync(string key, CancellationToken cancellationToken)
    {
        CheckKey(key);

        // S3 lists each key's versions newest first, so the page order reversed is oldest first.
        var versions = new List<OffServerObjectVersion>();
        (string Key, string Version)? marker = null;
        do
        {
            var query = $"versions&prefix={SigV4.UriEncode(key, path: false)}"
                + (marker is { } m
                    ? $"&key-marker={SigV4.UriEncode(m.Key, path: false)}&version-id-marker={SigV4.UriEncode(m.Version, path: false)}"
                    : string.Empty);
            var page = await SendAsync(
                OffServerOperation.List,
                new Uri(_options.Endpoint, $"/{_options.Bucket}?{query}"),
                async (content, token) => ParseVersionPage(await ReadListingAsync(content, token), key),
                cancellationToken);
            versions.AddRange(page.Versions);
            marker = page.Next;
        }
        while (marker is not null);

        versions.Reverse();
        return versions;
    }

    public Task<long> GetAsync(string key, Stream destination, CancellationToken cancellationToken) =>
        GetAsync(key, versionId: null, destination, cancellationToken);

    public Task<long> GetVersionAsync(string key, string versionId, Stream destination, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(versionId);
        return GetAsync(key, versionId, destination, cancellationToken);
    }

    private static void CheckKey(string key)
    {
        if (!OffServerObjectKey.IsValid(key))
        {
            throw new ArgumentException("An object key is segments of letters, digits, '.', '_' and '-', joined by '/'.", nameof(key));
        }
    }

    private async Task<long> GetAsync(string key, string? versionId, Stream destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        CheckKey(key);

        var query = versionId is null ? string.Empty : $"?versionId={SigV4.UriEncode(versionId, path: false)}";
        return await SendAsync(
            OffServerOperation.Get,
            new Uri(_options.Endpoint, $"/{_options.Bucket}/{SigV4.UriEncode(key, path: true)}{query}"),
            async (content, token) =>
            {
                await using var body = await content.ReadAsStreamAsync(token);
                var buffer = new byte[81920];
                long written = 0;
                int read;
                while ((read = await body.ReadAsync(buffer, token)) > 0)
                {
                    try
                    {
                        await destination.WriteAsync(buffer.AsMemory(0, read), token);
                    }
                    catch (IOException e)
                    {
                        // The caller's own disk, not the bucket: thrown as it is, below.
                        throw new DestinationFailedException(e);
                    }

                    written += read;
                }

                return written;
            },
            cancellationToken);
    }

    public void Dispose() => _http.Dispose();

    /// <summary>
    /// One signed <c>GET</c> of <paramref name="uri"/>, its 2xx body handed to <paramref name="read"/>,
    /// all within <see cref="ObjectLockOptions.Timeout"/>.
    /// </summary>
    private async Task<T> SendAsync<T>(
        OffServerOperation operation,
        Uri uri,
        Func<HttpContent, CancellationToken, Task<T>> read,
        CancellationToken cancellationToken)
    {
        var (accessKeyId, secretAccessKey) = ObjectLockCredential.Read(_options, operation);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.Timeout);

        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        SigV4.Sign(request, [], accessKeyId, secretAccessKey, _options.Region, _time.GetUtcNow(), SigV4.S3);

        try
        {
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                throw new OffServerStoreException(operation, OffServerStoreFailure.Rejected);
            }

            return await read(response.Content, timeout.Token);
        }
        catch (DestinationFailedException e)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(e.InnerException!);
            throw;
        }
        catch (Exception e) when (EgressRefusedException.Find(e) is not null)
        {
            throw new OffServerStoreException(operation, OffServerStoreFailure.Refused, OffServerRefusal.Address);
        }
        catch (HttpRequestException)
        {
            throw new OffServerStoreException(operation, OffServerStoreFailure.Unavailable);
        }
        catch (IOException) when (!cancellationToken.IsCancellationRequested)
        {
            // The connection dropped part way through the body.
            throw new OffServerStoreException(operation, OffServerStoreFailure.Unavailable);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // The timeout, not the caller's cancellation.
            throw new OffServerStoreException(operation, OffServerStoreFailure.Unavailable);
        }
    }

    /// <summary>The listing's root element, if it is <paramref name="name"/> in S3's namespace.</summary>
    private static XElement ParseRoot(Stream body, string name)
    {
        using (body)
        {
            XDocument document;
            try
            {
                using var reader = XmlReader.Create(body, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
                document = XDocument.Load(reader);
            }
            catch (XmlException)
            {
                throw new OffServerStoreException(OffServerOperation.List, OffServerStoreFailure.Rejected);
            }

            var root = document.Root;
            return root is not null && root.Name == S3 + name
                ? root
                : throw new OffServerStoreException(OffServerOperation.List, OffServerStoreFailure.Rejected);
        }
    }

    /// <summary>
    /// One <c>ListVersionsResult</c>: the versions of exactly <paramref name="key"/> (a prefix listing also names
    /// longer keys), delete markers left out, and the next page's markers when it is truncated.
    /// </summary>
    private static VersionPage ParseVersionPage(Stream body, string key)
    {
        var root = ParseRoot(body, "ListVersionsResult");
        var versions = new List<OffServerObjectVersion>();
        foreach (var version in root.Elements(S3 + "Version"))
        {
            var listed = version.Element(S3 + "Key")?.Value;
            var id = version.Element(S3 + "VersionId")?.Value;
            var sizeText = version.Element(S3 + "Size")?.Value;
            if (listed is null
                || string.IsNullOrEmpty(id)
                || !listed.StartsWith(key, StringComparison.Ordinal)
                || !long.TryParse(sizeText, NumberStyles.None, CultureInfo.InvariantCulture, out var size))
            {
                throw new OffServerStoreException(OffServerOperation.List, OffServerStoreFailure.Rejected);
            }

            if (listed == key)
            {
                versions.Add(new OffServerObjectVersion(listed, id, size));
            }
        }

        var truncated = string.Equals(root.Element(S3 + "IsTruncated")?.Value, "true", StringComparison.OrdinalIgnoreCase);
        var nextKey = root.Element(S3 + "NextKeyMarker")?.Value;
        var nextVersion = root.Element(S3 + "NextVersionIdMarker")?.Value;
        if (truncated && (string.IsNullOrEmpty(nextKey) || string.IsNullOrEmpty(nextVersion)))
        {
            throw new OffServerStoreException(OffServerOperation.List, OffServerStoreFailure.Rejected);
        }

        return new VersionPage(versions, truncated ? (nextKey!, nextVersion!) : null);
    }

    /// <summary>One <c>ListBucketResult</c>: its objects under <paramref name="prefix"/>, and the next page's token when it is truncated.</summary>
    private static ListingPage ParsePage(Stream body, string prefix)
    {
        var root = ParseRoot(body, "ListBucketResult");

        var objects = new List<OffServerObject>();
        foreach (var contents in root.Elements(S3 + "Contents"))
        {
            var key = contents.Element(S3 + "Key")?.Value;
            var sizeText = contents.Element(S3 + "Size")?.Value;
            if (key is null
                || !key.StartsWith(prefix, StringComparison.Ordinal)
                || !long.TryParse(sizeText, NumberStyles.None, CultureInfo.InvariantCulture, out var size))
            {
                throw new OffServerStoreException(OffServerOperation.List, OffServerStoreFailure.Rejected);
            }

            objects.Add(new OffServerObject(key, size));
        }

        var truncated = string.Equals(root.Element(S3 + "IsTruncated")?.Value, "true", StringComparison.OrdinalIgnoreCase);
        var next = root.Element(S3 + "NextContinuationToken")?.Value;
        if (truncated && string.IsNullOrEmpty(next))
        {
            // A truncated page with nowhere to go on would end the listing early, silently.
            throw new OffServerStoreException(OffServerOperation.List, OffServerStoreFailure.Rejected);
        }

        return new ListingPage(objects, truncated ? next : null);
    }

    private sealed record ListingPage(IReadOnlyList<OffServerObject> Objects, string? Next);

    private sealed record VersionPage(IReadOnlyList<OffServerObjectVersion> Versions, (string Key, string Version)? Next);

    /// <summary>Carries a write failure of the destination past the mapping of the bucket's own failures.</summary>
    private sealed class DestinationFailedException(IOException inner) : Exception(null, inner);
}

using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Gatekeep.Adapters.OpenBao;

/// <summary>Why an OpenBao Raft snapshot wasn't taken, so the Cli can say which, and nothing else.</summary>
public enum OpenBaoSnapshotFailure
{
    /// <summary>The AppRole credential was refused, or its files can't be read.</summary>
    LoginFailed,

    /// <summary>The AppRole's policy doesn't allow a snapshot.</summary>
    Refused,

    /// <summary>OpenBao couldn't be reached, is sealed, didn't answer in time, or answered with an error or nothing.</summary>
    Unavailable,
}

/// <summary>
/// A snapshot failure, shaped like <c>KeyCustodyException</c>: the kind of failure only. Never
/// OpenBao's response, a token, a role ID or a secret ID, and no inner exception.
/// </summary>
public sealed class OpenBaoSnapshotException(OpenBaoSnapshotFailure failure)
    : Exception($"The OpenBao snapshot failed: {failure}.")
{
    public OpenBaoSnapshotFailure Failure { get; } = failure;
}

/// <summary>
/// OpenBao's Raft snapshot (Story 12.1), over the same socket transport and AppRole login as
/// <see cref="OpenBaoKeyCustody"/>, but not a key custody operation: it is backup-shipper's alone,
/// whose <c>backup</c> policy reads <c>sys/storage/raft/snapshot</c> and nothing else under <c>sys/</c>.
/// The snapshot is OpenBao's barrier-encrypted storage: it opens only with the Master Key generation
/// it was taken under, so it holds no key or plaintext readable without it.
/// </summary>
public sealed class OpenBaoSnapshot : IDisposable
{
    private const string TokenHeader = "X-Vault-Token";
    private const string SocketBaseAddress = "http://openbao/";
    private const string SnapshotPath = "v1/sys/storage/raft/snapshot";
    private const string RevokeSelfPath = "v1/auth/token/revoke-self";

    /// <summary>How long one snapshot may take, logging in included: a Raft store is read whole.</summary>
    public static readonly TimeSpan SnapshotTimeout = TimeSpan.FromMinutes(10);

    private readonly HttpClient _http;
    private readonly OpenBaoOptions _options;

    public OpenBaoSnapshot(OpenBaoOptions options)
        : this(OpenBaoKeyCustody.CreateHandler(options), options)
    {
    }

    /// <summary>Takes the handler from <see cref="OpenBaoKeyCustody.CreateHandler"/>, which a test may wrap.</summary>
    public OpenBaoSnapshot(HttpMessageHandler handler, OpenBaoOptions options)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        _options = options;
        _http = new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = options.SocketPath is null
                ? new Uri(options.Address!.AbsoluteUri.EndsWith('/') ? options.Address.AbsoluteUri : options.Address.AbsoluteUri + "/")
                : new Uri(SocketBaseAddress),
            Timeout = SnapshotTimeout,
        };
    }

    /// <summary>
    /// Logs in with the AppRole and copies a snapshot into <paramref name="destination"/> as it
    /// arrives, never whole in memory. Returns its length. A failure to reach, log in to or read from
    /// OpenBao throws <see cref="OpenBaoSnapshotException"/>; a failure to write
    /// <paramref name="destination"/> throws as that stream does.
    /// </summary>
    public async Task<long> SaveAsync(Stream destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);

        var token = await LoginAsync(cancellationToken);
        try
        {
            // HttpClient's timeout ends at the headers, so this bounds the body too.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(SnapshotTimeout);
            try
            {
                return await ReadSnapshotAsync(token, destination, deadline.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.Unavailable);
            }
        }
        finally
        {
            await RevokeAsync(token);
        }
    }

    public void Dispose() => _http.Dispose();

    private async Task<long> ReadSnapshotAsync(string token, Stream destination, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, SnapshotPath);
        request.Headers.Add(TokenHeader, token);
        using var response = await SendAsync(request, cancellationToken);

        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new OpenBaoSnapshotException(response.StatusCode == HttpStatusCode.Forbidden
                ? OpenBaoSnapshotFailure.Refused
                : OpenBaoSnapshotFailure.Unavailable);
        }

        Stream source;
        try
        {
            source = await response.Content.ReadAsStreamAsync(cancellationToken);
        }
        catch (Exception e) when (e is HttpRequestException or IOException)
        {
            throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.Unavailable);
        }

        await using (source)
        {
            var buffer = new byte[81920];
            long length = 0;
            while (true)
            {
                int read;
                try
                {
                    read = await source.ReadAsync(buffer, cancellationToken);
                }
                catch (Exception e) when (e is HttpRequestException or IOException
                    || (e is TaskCanceledException && !cancellationToken.IsCancellationRequested))
                {
                    throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.Unavailable);
                }

                if (read == 0)
                {
                    break;
                }

                await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                length += read;
            }

            // An empty answer is no snapshot.
            return length > 0 ? length : throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.Unavailable);
        }
    }

    /// <summary>Revokes the login's token, so none outlives the snapshot. A failure is ignored: the token expires anyway.</summary>
    private async Task RevokeAsync(string token)
    {
        try
        {
            using var timeout = new CancellationTokenSource(_options.Timeout);
            using var request = new HttpRequestMessage(HttpMethod.Post, RevokeSelfPath) { Content = new ByteArrayContent([]) };
            request.Headers.Add(TokenHeader, token);
            using var response = await _http.SendAsync(request, timeout.Token);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException)
        {
            // Nothing to say: the token's TTL ends it.
        }
    }

    private async Task<string> LoginAsync(CancellationToken cancellationToken)
    {
        string roleId;
        string secretId;
        try
        {
            roleId = (await File.ReadAllTextAsync(_options.RoleIdFile, cancellationToken)).Trim();
            secretId = (await File.ReadAllTextAsync(_options.SecretIdFile, cancellationToken)).Trim();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.LoginFailed);
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, $"v1/auth/{_options.AuthMount}/login")
        {
            Content = new StringContent(
                new JsonObject { ["role_id"] = roleId, ["secret_id"] = secretId }.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        using var response = await SendAsync(request, cancellationToken);

        if (response.StatusCode != HttpStatusCode.OK)
        {
            // Only a refused credential is a login failure. A sealed or down OpenBao is unavailable.
            throw new OpenBaoSnapshotException(response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden
                ? OpenBaoSnapshotFailure.LoginFailed
                : OpenBaoSnapshotFailure.Unavailable);
        }

        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
            var token = document.RootElement.GetProperty("auth").GetProperty("client_token").GetString();
            return string.IsNullOrEmpty(token) ? throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.LoginFailed) : token;
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or IOException or HttpRequestException)
        {
            throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.LoginFailed);
        }
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        try
        {
            return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
        {
            // The inner exception isn't kept: its message could name the socket or the address.
            throw new OpenBaoSnapshotException(OpenBaoSnapshotFailure.Unavailable);
        }
    }
}

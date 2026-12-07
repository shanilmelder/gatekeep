namespace Gatekeep.Adapters.OpenBao;

/// <summary>
/// Whether OpenBao answers the unauthenticated generate-root endpoints on its socket (Story 12.2, review
/// pass 1): true only in restore or rotation mode, which <c>start-openbao.sh</c> enters from an overlay.
/// <c>gatekeep restore</c> refuses to clear the restore gate while it does, so a restored Deployment never
/// serves traffic with that window open.
/// </summary>
public static class OpenBaoGenerateRoot
{
    private const string AttemptPath = "v1/sys/generate-root/attempt";

    /// <summary>
    /// True when an unauthenticated read of the generate-root attempt answers 2xx. Any other answer, or none,
    /// is false: the endpoint is closed, or OpenBao can't be reached, which the custody calls before this
    /// would already have shown. It sends no token and reads no body.
    /// </summary>
    public static async Task<bool> IsOpenAsync(OpenBaoOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);

        using var http = new HttpClient(OpenBaoKeyCustody.CreateHandler(options), disposeHandler: true)
        {
            BaseAddress = options.SocketPath is null
                ? new Uri(options.Address!.ToString().TrimEnd('/') + "/")
                : new Uri("http://openbao/"),
            Timeout = options.Timeout,
        };

        try
        {
            using var response = await http.GetAsync(AttemptPath, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch (HttpRequestException)
        {
            return false;
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }
}

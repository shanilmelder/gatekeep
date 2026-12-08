using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Gatekeep.Adapters.Hosting;

/// <summary>
/// The restore gate (Story 12.2): whether the database says a restore is pending, read from the one
/// row of <c>deployment_restore</c> as the role of the connection it is given, at most once every
/// <see cref="RecheckInterval"/>. Only the superuser marks a restore pending, as the
/// <c>postgres-restore</c> tool does, and only <c>gatekeep restore</c> clears it, so a host started on a
/// restored database too early still refuses traffic. A read that fails keeps the last value read. With
/// none yet, a database that answered but couldn't be read (a missing row, table or grant) counts as
/// pending, so a gate that can't tell never lets traffic through; a database that can't be reached at all
/// counts as open, since nothing behind the gate works without it and its first answer is read within
/// <see cref="RecheckInterval"/>. Each change is logged once, by the name it was given, never with the
/// error's message.
/// </summary>
public sealed class RestoreGate : IAsyncDisposable
{
    /// <summary>The longest a value read is believed before the row is read again.</summary>
    public static readonly TimeSpan RecheckInterval = TimeSpan.FromSeconds(5);

    private const string Read = "SELECT pending FROM deployment_restore WHERE id = 1";

    private readonly Lazy<NpgsqlDataSource> _source;
    private readonly string _name;
    private readonly ILogger? _logger;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _refresh = new(1, 1);

    // 0 before the first read, then Open or Pending; with the time it was read, read without the lock.
    private const int Unknown = 0;
    private const int Open = 1;
    private const int Pending = 2;
    private int _state;
    private long _checkedAt;
    private bool _readFailed;

    /// <param name="connectionString">Read when the gate is first asked, so a host refused at startup never connects.</param>
    /// <param name="name">What the gate guards, such as <c>Host.Hosted</c> or <c>the audit seal loop</c>, for its log lines.</param>
    public RestoreGate(Func<string> connectionString, string name, ILogger? logger, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(connectionString);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);

        // PublicationOnly: a creation that throws (a connection string not yet readable) is tried again at the
        // next check, rather than cached, which would refuse traffic until the host restarts.
        _source = new Lazy<NpgsqlDataSource>(() => NpgsqlDataSource.Create(connectionString()), LazyThreadSafetyMode.PublicationOnly);
        _name = name;
        _logger = logger;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>
    /// Whether a restore is pending, from a read at most <see cref="RecheckInterval"/> old. Never
    /// throws but for <paramref name="cancellationToken"/>.
    /// </summary>
    public async ValueTask<bool> IsPendingAsync(CancellationToken cancellationToken)
    {
        var current = Volatile.Read(ref _state);
        if (current != Unknown && !IsStale())
        {
            return current == Pending;
        }

        await _refresh.WaitAsync(cancellationToken);
        try
        {
            // Another caller may have read it while this one waited.
            var previous = Volatile.Read(ref _state);
            if (previous != Unknown && !IsStale())
            {
                return previous == Pending;
            }

            bool? read = null;
            string failure = "a missing row";
            var unreachable = false;
            try
            {
                await using var command = _source.Value.CreateCommand(Read);
                read = await command.ExecuteScalarAsync(cancellationToken) as bool?;
            }
            catch (Exception e) when (!(e is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                // The type only: a message can quote a value.
                failure = e.GetType().Name;

                // Npgsql's own exception, not the server's: the database was never reached.
                unreachable = e is NpgsqlException and not PostgresException;
            }

            if (read is null)
            {
                if (!_readFailed)
                {
                    _readFailed = true;
                    _logger?.LogWarning(
                        "{Name} couldn't read the restore gate, on {Failure}: it keeps its last state, or holds as pending if it has none.",
                        _name,
                        failure);
                }

                read = previous == Pending || (previous == Unknown && !unreachable);
            }
            else if (_readFailed)
            {
                _readFailed = false;
                _logger?.LogInformation("{Name} reads the restore gate again.", _name);
            }

            var state = read.Value ? Pending : Open;
            Volatile.Write(ref _checkedAt, _time.GetTimestamp());
            Volatile.Write(ref _state, state);
            if (previous != state)
            {
                if (state == Pending)
                {
                    _logger?.LogWarning("A restore is pending: {Name} refuses traffic and pauses until gatekeep restore ends.", _name);
                }
                else if (previous != Unknown)
                {
                    _logger?.LogInformation("The restore finished: {Name} resumes.", _name);
                }
            }

            return read.Value;
        }
        finally
        {
            _refresh.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_source.IsValueCreated)
        {
            await _source.Value.DisposeAsync();
        }

        _refresh.Dispose();
    }

    private bool IsStale() => _time.GetElapsedTime(Volatile.Read(ref _checkedAt)) >= RecheckInterval;
}

/// <summary>The public pipeline's restore gate (Story 12.2).</summary>
public static class RestoreGateMiddleware
{
    /// <summary>The problem code every refused request gets.</summary>
    public const string ProblemCode = "restore_in_progress";

    /// <summary>The <c>Retry-After</c> a refused request gets, in seconds.</summary>
    public const int RetryAfterSeconds = 30;

    public const string ProblemContentType = "application/problem+json";

    /// <summary>
    /// Answers every request on the public port <c>503</c>, with <c>Retry-After: 30</c> and the problem
    /// <see cref="ProblemCode"/>, while the database says a restore is pending, as <paramref name="connectionString"/>'s
    /// role reads it. It goes first in the public pipeline, so no Tenant, session or API code runs. The
    /// health port's branch runs earlier and never reaches it.
    /// </summary>
    public static IApplicationBuilder UseRestoreGate(this IApplicationBuilder app, Func<string> connectionString, string name)
    {
        ArgumentNullException.ThrowIfNull(app);

        var gate = new RestoreGate(
            connectionString,
            name,
            app.ApplicationServices.GetService<ILoggerFactory>()?.CreateLogger("Gatekeep.RestoreGate"),
            app.ApplicationServices.GetService<TimeProvider>());

        return app.Use(async (context, next) =>
        {
            if (!await gate.IsPendingAsync(context.RequestAborted))
            {
                await next(context);
                return;
            }

            await RefuseAsync(context);
        });
    }

    /// <summary>The refusal: <c>503</c>, <c>Retry-After</c>, never cached, and a body of the fixed code and the trace ID only.</summary>
    public static Task RefuseAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        context.Response.ContentType = ProblemContentType;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.RetryAfter = RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        return JsonSerializer.SerializeAsync(
            context.Response.Body,
            new RestoreProblem(ProblemCode, RequestTrace.Id(context)),
            JsonSerializerOptions.Web,
            context.RequestAborted);
    }

    private sealed record RestoreProblem(string Code, string TraceId);
}

using System.Data.Common;
using System.Globalization;
using System.Runtime.InteropServices;
using Gatekeep.Adapters.AlertChannel;
using Gatekeep.Adapters.Egress;
using Gatekeep.Adapters.OpenBao;
using Gatekeep.Kernel.Alerts;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Npgsql;

namespace Gatekeep.Cli;

/// <summary>What one <c>gatekeep restore</c> run is given.</summary>
public sealed record RestoreOptions
{
    /// <summary>The <c>gk_cli</c> connection, to the restored database.</summary>
    public required string ConnectionString { get; init; }

    /// <summary>The restore-set volume, read only, holding the one set <c>gatekeep restore fetch</c> completed.</summary>
    public required string RestoreDirectory { get; init; }

    public required WebhookAlertOptions Alerts { get; init; }

    /// <summary><c>--allow-incomplete-bootstrap</c>: finish restoring a backup taken before bootstrap completed, and alert it.</summary>
    public bool AllowIncompleteBootstrap { get; init; }

    /// <summary>
    /// <c>--planned-rollback</c> (Story 12.3, UJ-4): skip ending stale access (AD-18 step 3), so Sessions, tokens and
    /// Admin Sessions from backup time stay valid and no Signing Key rotates.
    /// </summary>
    public bool PlannedRollback { get; init; }

    /// <summary>The release this Cli is: the manifest must name the same.</summary>
    public required string Version { get; init; }
}

/// <summary>
/// <c>gatekeep restore [--allow-incomplete-bootstrap] [--planned-rollback]</c> (Story 12.2, AD-18): the last stage of a restore,
/// run as <c>gk_cli</c> once OpenBao and PostgreSQL are restored and the database's restore gate is pending.
/// In order:
/// <list type="number">
/// <item>It refuses unless exactly one complete set is in the restore directory and the gate is pending for its label.</item>
/// <item>It refuses a manifest of another release.</item>
/// <item>It verifies <c>manifest.json</c> with <c>dep-records</c>, from the restored OpenBao, and refuses on failure.</item>
/// <item>It verifies each saved head record, reports and leaves out any that fails, and prints the report again.</item>
/// <item>The bootstrap guard: a backup whose bootstrap isn't complete is refused, unless
/// <c>--allow-incomplete-bootstrap</c> is given, which raises a Security Alert that must be answered 2xx.</item>
/// <item>It runs <see cref="RestoreSteps.Ordered"/>: from Story 12.3 the Signing Key reconcile, then the end of stale
/// access, which <c>--planned-rollback</c> skips.</item>
/// <item>It refuses while OpenBao's socket still answers unauthenticated generate-root (restore or rotation mode,
/// review pass 1), then raises the <c>deployment.restore.completed</c> Security Alert, which must be answered 2xx.</item>
/// <item>In one transaction it appends <c>deployment.restore.completed</c> to the Deployment Log and clears the gate.</item>
/// <item>It prints how long the restore took since the fetch began.</item>
/// </list>
/// Any failure exits 1 naming the phase, with the gate still set, so no traffic is served. It prints only
/// fixed lines, labels, times and counts: never a token, a key, a credential or a byte of the backup.
/// </summary>
public static class RestoreCommand
{
    public const string AllowIncompleteBootstrapFlag = "--allow-incomplete-bootstrap";

    public const string PlannedRollbackFlag = "--planned-rollback";

    public const string NotPending = "no restore is pending. Nothing was changed: gatekeep restore runs only on a database postgres-restore restored.";

    public const string IncompleteBootstrap =
        "This backup was taken before bootstrap completed, so whoever claims the bootstrap token first becomes Deployment Owner. "
        + "Run gatekeep restore " + AllowIncompleteBootstrapFlag + " to restore it anyway, which raises a Security Alert. The restore gate stays set.";

    public const string GenerateRootOpen =
        "OpenBao still answers unauthenticated generate-root on its socket: it is in restore or rotation mode. "
        + "Restart it without the overlay (docker compose -f deploy/compose.yaml up -d --wait openbao), then run gatekeep restore again. Nothing was changed, and the restore gate stays set.";

    public const string AlertRejected = "Alert channel rejected the Security Alert.";
    public const string AlertUnavailable = "Alert channel unavailable.";
    public const string AlertRefusedPrivate = "Alert channel refused: private address.";
    public const string AlertRefusedToken = "Alert channel refused: token file unusable.";

    /// <summary>Appended to every failure before the commit.</summary>
    public const string GateStays = "The restore gate stays set, so no traffic is served: fix the cause and run gatekeep restore again.";

    private const int Success = 0;
    private const int Failure = 1;
    private const string CliRole = "gk_cli";

    private const string ReadGate = "SELECT pending, label, pending_since FROM deployment_restore WHERE id = 1";

    private const string ClearGate =
        "UPDATE deployment_restore SET pending = false, finished_at = now() WHERE id = 1 AND pending AND label = @label";

    private enum Phase
    {
        Checking,
        Verifying,
        Bootstrap,
        Steps,

        /// <summary>The completed alert was delivered.</summary>
        Alerted,
        Committing,
        Committed,
    }

    /// <summary>The command as the <c>restore</c> service runs it, with its settings from the environment and SIGINT and SIGTERM cancelling it.</summary>
    public static async Task<int> RunAsync(string connectionString, bool allowIncompleteBootstrap, bool plannedRollback)
    {
        var refused = new List<string>();
        var alerts = OffServerSettings.Alerts(Environment.GetEnvironmentVariable, refused);
        var custody = InitCommand.CustodyOptions(Environment.GetEnvironmentVariable, refused);
        var directory = Environment.GetEnvironmentVariable(RestoreFetchCommand.RestoreDirectoryVariable);
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            refused.Add(RestoreFetchCommand.RestoreDirectoryVariable);
        }

        if (alerts is not { } resolved || custody is null || refused.Count > 0)
        {
            await Console.Error.WriteLineAsync(OffServerSettings.Refusal(refused, "Nothing was restored, and the restore gate stays set."));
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
        return await RunAsync(
            new RestoreOptions
            {
                ConnectionString = connectionString,
                RestoreDirectory = directory!,
                Alerts = resolved.Options,
                AllowIncompleteBootstrap = allowIncompleteBootstrap,
                PlannedRollback = plannedRollback,
                Version = BackupShipCommand.ReleaseVersion(),
            },
            resolved.Deployment,
            EgressHttp.Create(),
            keys,
            RestoreSteps.Ordered,
            TimeProvider.System,
            Console.Out,
            Console.Error,
            cancellation.Token,
            token => OpenBaoGenerateRoot.IsOpenAsync(custody, token));
    }

    /// <summary>
    /// The restore itself, with every dependency given: the alert handler (<see cref="EgressHttp"/>'s, or the
    /// isolation tests' permit), custody that verifies with <c>dep-records</c>, and the ordered steps.
    /// <paramref name="alertHandler"/> is disposed with the channel.
    /// </summary>
    public static async Task<int> RunAsync(
        RestoreOptions options,
        AlertDeployment deployment,
        HttpMessageHandler alertHandler,
        IKeyCustody custody,
        IReadOnlyList<IRestoreStep> steps,
        TimeProvider time,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken,
        Func<CancellationToken, Task<bool>>? generateRootOpen = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(deployment);
        ArgumentNullException.ThrowIfNull(alertHandler);
        ArgumentNullException.ThrowIfNull(custody);
        ArgumentNullException.ThrowIfNull(steps);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        using var channel = new WebhookAlertChannel(alertHandler, options.Alerts);

        NpgsqlDataSource source;
        try
        {
            source = NpgsqlDataSource.Create(options.ConnectionString);
        }
        catch (ArgumentException)
        {
            // Its message can quote the connection string, which holds the password.
            await error.WriteLineAsync($"The connection file isn't a valid connection string. {GateStays}");
            return Failure;
        }

        await using var ownedSource = source;
        var phase = Phase.Checking;
        string? step = null;
        var alertSent = false;

        try
        {
            // 1. Exactly one complete set, and the gate pending for it.
            if (!TryFindSet(options.RestoreDirectory, out var set, out var refusal))
            {
                await error.WriteLineAsync(refusal);
                return Failure;
            }

            var label = Path.GetFileName(set);
            bool bootstrapComplete;
            DateTimeOffset pendingSince;
            await using (var scope = await DeploymentScope.BeginAsync(source, cancellationToken))
            {
                var context = scope.CreateCommandContext();
                var role = await ScalarAsync(context, "SELECT current_user::text", cancellationToken) as string;
                if (role != CliRole)
                {
                    await error.WriteLineAsync($"gatekeep restore runs only as {CliRole}, not {role}. {GateStays}");
                    return Failure;
                }

                var (pending, pendingLabel, since) = await ReadGateAsync(context, cancellationToken);
                if (!pending || since is null)
                {
                    await error.WriteLineAsync(NotPending);
                    return Failure;
                }

                if (pendingLabel != label)
                {
                    await error.WriteLineAsync(
                        $"The database is pending the restore of backup {pendingLabel}, but the restore-set volume holds {label}. Nothing was changed. {GateStays}");
                    return Failure;
                }

                pendingSince = since.Value;
                bootstrapComplete = await AdminsContract.CreateBootstrapIssuer(AuditContract.CreateAppender())
                    .IsCompleteAsync(context, cancellationToken);
                await scope.CommitAsync(cancellationToken);
            }

            var record = await File.ReadAllBytesAsync(Path.Combine(set, RestoreFetcher.ManifestFile), cancellationToken);
            if (BackupManifest.TryParse(record) is not { } manifest || manifest.Label != label)
            {
                await error.WriteLineAsync($"{RestoreFetcher.ManifestFile} isn't the backup manifest of {label}. {GateStays}");
                return Failure;
            }

            if (RestoreReport.TryRead(await File.ReadAllBytesAsync(Path.Combine(set, RestoreReport.FileName), cancellationToken)) is not { } fetched
                || fetched.Label != label)
            {
                await error.WriteLineAsync($"{RestoreReport.FileName} isn't the report of {label}: fetch again. {GateStays}");
                return Failure;
            }

            // 2. The release.
            if (manifest.Version != options.Version)
            {
                await error.WriteLineAsync($"{RestoreFetcher.VersionRefusal(manifest.Version, options.Version)} {GateStays}");
                return Failure;
            }

            // 3. The manifest's signature, with the restored dep-records.
            phase = Phase.Verifying;
            if (!await OffServerRecords.VerifyAsync(custody, record, cancellationToken))
            {
                await error.WriteLineAsync(
                    $"The backup manifest of {label} fails verification with dep-records: the set can't be trusted. Nothing was changed. {GateStays}");
                return Failure;
            }

            // 4. Each head record, verified or left out.
            var verified = new List<HeadRecord>();
            var heads = Path.Combine(set, RestoreFetcher.HeadsDirectory);
            foreach (var file in Directory.Exists(heads)
                ? Directory.EnumerateFiles(heads).Order(StringComparer.Ordinal)
                : Enumerable.Empty<string>())
            {
                var name = Path.GetFileName(file);
                var bytes = await File.ReadAllBytesAsync(file, cancellationToken);
                if (HeadRecord.TryParse(name, bytes) is { } head && await OffServerRecords.VerifyAsync(custody, bytes, cancellationToken))
                {
                    verified.Add(head);
                }
                else
                {
                    await output.WriteLineAsync($"Head record {name} doesn't verify with dep-records: it is left out of the report.");
                }
            }

            var report = fetched with { Chains = RestoreReport.ChainsOf(verified, manifest.TakenAt) };
            foreach (var line in report.Lines())
            {
                await output.WriteLineAsync(line);
            }

            // 5. The bootstrap guard.
            phase = Phase.Bootstrap;
            if (!bootstrapComplete)
            {
                if (!options.AllowIncompleteBootstrap)
                {
                    await error.WriteLineAsync(IncompleteBootstrap);
                    return Failure;
                }

                if (!await SendAlertAsync(channel, SecurityAlert.Raise(SecurityAlertCode.RestoreIncompleteBootstrap, deployment, time), error, cancellationToken))
                {
                    await error.WriteLineAsync(GateStays);
                    return Failure;
                }

                alertSent = true;
                await output.WriteLineAsync("Restoring a backup whose bootstrap isn't complete: the Security Alert was delivered.");
            }

            // 6. The ordered steps.
            phase = Phase.Steps;
            var stepContext = new RestoreStepContext(source, custody, manifest, verified, time, output, options.PlannedRollback, pendingSince);
            foreach (var restoreStep in steps)
            {
                step = restoreStep.Name;
                await output.WriteLineAsync($"Restore step: {step}.");
                await restoreStep.RunAsync(stepContext, cancellationToken);
            }

            step = null;

            // Review pass 1: the gate never clears while OpenBao's socket still answers unauthenticated
            // generate-root, so nothing is alerted as complete either.
            if (generateRootOpen is not null && await generateRootOpen(cancellationToken))
            {
                await error.WriteLineAsync(GenerateRootOpen);
                return Failure;
            }

            // 7. The completed alert, confirmed.
            var completed = SecurityAlert.Raise(SecurityAlertCode.RestoreCompleted, deployment, time);
            if (!await SendAlertAsync(channel, completed, error, cancellationToken))
            {
                await error.WriteLineAsync(GateStays);
                return Failure;
            }

            alertSent = true;
            phase = Phase.Alerted;

            // 8. The Deployment Log event and the gate, together.
            await using (var scope = await DeploymentScope.BeginAsync(source, cancellationToken))
            {
                var context = scope.CreateCommandContext();
                await AuditContract.CreateAppender().AppendAsync(
                    context,
                    new AuditEvent(OperationsEvents.DeploymentRestoreCompleted.Code, Actor.System),
                    detail: null,
                    cancellationToken);

                await using (var command = context.CreateCommand())
                {
                    command.CommandText = ClearGate;
                    var parameter = command.CreateParameter();
                    parameter.ParameterName = "label";
                    parameter.Value = label;
                    command.Parameters.Add(parameter);
                    if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
                    {
                        await error.WriteLineAsync($"The restore gate changed while gatekeep restore ran. Nothing was committed. {GateStays}");
                        return Failure;
                    }
                }

                phase = Phase.Committing;
                await scope.CommitAsync(cancellationToken);
                phase = Phase.Committed;
            }

            // 9. Done.
            await output.WriteLineAsync($"Security Alert {completed.AlertId:D} delivered, and deployment.restore.completed logged.");
            await output.WriteLineAsync(string.Create(
                CultureInfo.InvariantCulture,
                $"Restored backup {label}, release {manifest.Version}, taken at {RestoreTimes.Second(manifest.TakenAt)}. The restore gate is cleared: Hosted and Admin serve again."));
            await output.WriteLineAsync($"The restore took {RestoreTimes.Duration(time.GetUtcNow() - fetched.FetchStartedAt)} since the fetch began.");
            return Success;
        }
        catch (Exception e)
        {
            await error.WriteLineAsync(FailureMessage(e, phase, step, alertSent, cancellationToken.IsCancellationRequested));
            return Failure;
        }
    }

    /// <summary>
    /// The one directory in <paramref name="directory"/> named as a backup label that holds a manifest and a
    /// report: a set the fetch completed. A <c>.partial</c> directory never counts.
    /// </summary>
    internal static bool TryFindSet(string directory, out string set, out string refusal)
    {
        set = string.Empty;
        refusal = string.Empty;
        var complete = Directory.EnumerateDirectories(directory)
            .Where(d => BackupShipper.IsLabel(Path.GetFileName(d))
                && File.Exists(Path.Combine(d, RestoreFetcher.ManifestFile))
                && File.Exists(Path.Combine(d, RestoreReport.FileName)))
            .ToList();

        switch (complete.Count)
        {
            case 1:
                set = complete[0];
                return true;
            case 0:
                refusal = $"The restore-set volume holds no complete backup set: run gatekeep restore fetch first. {GateStays}";
                return false;
            default:
                refusal = $"The restore-set volume holds {complete.Count.ToString(CultureInfo.InvariantCulture)} backup sets, and a restore takes exactly one. {GateStays}";
                return false;
        }
    }

    /// <summary>
    /// The flags after <c>restore</c>: <see cref="AllowIncompleteBootstrapFlag"/> and <see cref="PlannedRollbackFlag"/>,
    /// each at most once, in either order. False for anything else, which is a usage error.
    /// </summary>
    public static bool TryParseFlags(IReadOnlyList<string> flags, out bool allowIncompleteBootstrap, out bool plannedRollback)
    {
        ArgumentNullException.ThrowIfNull(flags);
        allowIncompleteBootstrap = flags.Contains(AllowIncompleteBootstrapFlag, StringComparer.Ordinal);
        plannedRollback = flags.Contains(PlannedRollbackFlag, StringComparer.Ordinal);
        return flags.Count == (allowIncompleteBootstrap ? 1 : 0) + (plannedRollback ? 1 : 0);
    }

    private static async Task<(bool Pending, string? Label, DateTimeOffset? PendingSince)> ReadGateAsync(CommandContext context, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = ReadGate;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return (false, null, null);
        }

        return (
            reader.GetBoolean(0),
            reader.IsDBNull(1) ? null : reader.GetString(1),
            reader.IsDBNull(2) ? null : reader.GetFieldValue<DateTimeOffset>(2));
    }

    private static async Task<object?> ScalarAsync(CommandContext context, string sql, CancellationToken cancellationToken)
    {
        await using var command = context.CreateCommand();
        command.CommandText = sql;
        return await command.ExecuteScalarAsync(cancellationToken);
    }

    private static async Task<bool> SendAlertAsync(WebhookAlertChannel channel, SecurityAlert alert, TextWriter error, CancellationToken cancellationToken)
    {
        try
        {
            await channel.SendAsync(alert, cancellationToken);
            return true;
        }
        catch (AlertChannelException e)
        {
            await error.WriteLineAsync(e.Failure switch
            {
                AlertChannelFailure.Rejected => AlertRejected,
                AlertChannelFailure.Unavailable => AlertUnavailable,
                _ when e.Refusal == AlertRefusal.TokenFile => AlertRefusedToken,
                _ => AlertRefusedPrivate,
            });
            return false;
        }
    }

    /// <summary>One fixed line naming the phase, the step if one ran, the exception's type and SQL state, and what was already done.</summary>
    private static string FailureMessage(Exception e, Phase phase, string? step, bool alertSent, bool cancelled)
    {
        if (phase == Phase.Committed)
        {
            return $"gatekeep restore cleared the restore gate, but failed after the commit ({e.GetType().Name}). The restore is done.";
        }

        var cause = cancelled
            ? "was cancelled"
            : e switch
            {
                DbException db => $"failed: {e.GetType().Name} {db.SqlState}".TrimEnd(),
                KeyCustodyException custody => $"failed: key custody {custody.Failure}",
                _ => $"failed: {e.GetType().Name}",
            };

        var where = phase switch
        {
            Phase.Checking => "while checking the restore set and the gate",
            Phase.Verifying => "while verifying signatures with dep-records",
            Phase.Bootstrap => "at the bootstrap guard",
            Phase.Steps => $"at restore step {step}",
            Phase.Alerted => "while logging the restore and clearing the gate",
            _ => "at the commit, whose outcome is unknown: run gatekeep restore again, and if it says no restore is pending, the restore is done",
        };

        var sent = alertSent ? " The Security Alert was already sent." : string.Empty;
        return $"gatekeep restore {cause} {where}.{sent} {GateStays}";
    }
}

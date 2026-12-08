using System.Globalization;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Audit.Contracts;
using Gatekeep.Modules.Keys.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Cli;

/// <summary>
/// AD-18 step 3 (Story 12.3): a restore brings back every Session, refresh token and Admin Session from backup
/// time, with any an intruder took before the loss, so by default it ends them all and rotates every Signing Key.
/// <list type="bullet">
/// <item>In every live Tenant, in one <see cref="TenantScope"/> each: both purposes rotate
/// (<see cref="KeysContract.RotateTenantKeysForRestoreAsync"/>: <c>current</c> to <c>previous</c>, which stays in JWKS
/// until normal retirement, <c>next</c> to <c>current</c> whatever its age, and a new <c>next</c>), and every Session,
/// Token Family and token ends through the one revocation path (<see cref="ISessions.RevokeAccessAsync"/>, Tenant
/// scope, <see cref="RevocationReason.Restore"/>).</item>
/// <item>Then every live Admin Session ends (<see cref="AdminsContract.RevokeAllSessionsAsync"/>).</item>
/// </list>
/// With <c>--planned-rollback</c> (UJ-4) it touches none of that: it says so and logs
/// <see cref="OperationsEvents.DeploymentRestoreAccessKept"/>. A rerun rotates nothing more, as a purpose rotated
/// since the gate was set pending isn't rotated again, and ends nothing more: a Tenant rotated by an earlier run had its
/// access ended in the same transaction, so it is skipped. A planned rollback after a default run already ended access
/// is refused with <see cref="AlreadyEnded"/>.
/// It prints counts only: never a <c>kid</c> or token material.
/// </summary>
public sealed class EndStaleAccessStep : IRestoreStep
{
    public const string AccessKept =
        "Planned rollback: every Session, refresh token and Admin Session from backup time stays valid, and no Signing Key was rotated.";

    public const string AlreadyEnded =
        "A default restore already ended access and rotated Signing Keys: run gatekeep restore again without --planned-rollback.";

    private const string SelectRotatedSince =
        "SELECT EXISTS (SELECT 1 FROM signing_key WHERE tenant_id = @tenant_id AND rotated_at >= @since)";

    public string Name => "end stale access";

    public async Task RunAsync(RestoreStepContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var appender = AuditContract.CreateAppender();
        if (context.PlannedRollback)
        {
            // A default run that failed after this step already ended access: a planned rollback can't keep it.
            foreach (var tenantId in await RestoreSteps.LiveTenantsAsync(context.Database, cancellationToken))
            {
                if (await RotatedSinceAsync(context, tenantId, cancellationToken))
                {
                    throw new InvalidOperationException(AlreadyEnded);
                }
            }

            await using (var scope = await DeploymentScope.BeginAsync(context.Database, cancellationToken))
            {
                await appender.AppendAsync(
                    scope.CreateCommandContext(),
                    new AuditEvent(OperationsEvents.DeploymentRestoreAccessKept.Code, Actor.System),
                    detail: null,
                    cancellationToken);
                await scope.CommitAsync(cancellationToken);
            }

            await context.Output.WriteLineAsync(AccessKept);
            return;
        }

        var sessions = SessionsContract.CreateSessions(appender, context.Time);
        var tenants = await RestoreSteps.LiveTenantsAsync(context.Database, cancellationToken);
        var rotated = 0;
        var ended = new RevocationOutcome(0, 0, 0);

        foreach (var tenantId in tenants)
        {
            await using var scope = await TenantScope.BeginAsync(context.Database, tenantId, cancellationToken);
            var tenantContext = scope.CreateCommandContext();
            var tenantRotated = await KeysContract.RotateTenantKeysForRestoreAsync(
                tenantContext, context.Custody, appender, tenantId, context.PendingSince, cancellationToken);

            // A rerun finds the Tenant rotated in an earlier run, in the transaction that also ended its access: skip it,
            // so no second Tenant-wide revocation event is written.
            var outcome = tenantRotated == 0
                ? new RevocationOutcome(0, 0, 0)
                : await sessions.RevokeAccessAsync(
                    tenantContext, new RevocationScope.Tenant(), exceptSessionId: null, RevocationReason.Restore, Actor.System, cancellationToken);
            await scope.CommitAsync(cancellationToken);
            rotated += tenantRotated;

            ended = new RevocationOutcome(
                ended.SessionsEnded + outcome.SessionsEnded,
                ended.FamiliesRevoked + outcome.FamiliesRevoked,
                ended.TokensRevoked + outcome.TokensRevoked);
        }

        int admins;
        await using (var scope = await DeploymentScope.BeginAsync(context.Database, cancellationToken))
        {
            admins = await AdminsContract.RevokeAllSessionsAsync(scope.CreateCommandContext(), appender, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }

        await context.Output.WriteLineAsync(string.Create(
            CultureInfo.InvariantCulture,
            $"Signing Key rotation: Tenants: {tenants.Count:N0}, keys rotated: {rotated:N0}. The keys they replaced stay published until they retire."));
        await context.Output.WriteLineAsync(string.Create(
            CultureInfo.InvariantCulture,
            $"Access ended: Sessions: {ended.SessionsEnded:N0}, Token Families: {ended.FamiliesRevoked:N0}, tokens: {ended.TokensRevoked:N0}, Admin Sessions: {admins:N0}. Users and Admins sign in again."));
    }

    private static async Task<bool> RotatedSinceAsync(RestoreStepContext context, Guid tenantId, CancellationToken cancellationToken)
    {
        await using var scope = await TenantScope.BeginAsync(context.Database, tenantId, cancellationToken);
        bool rotated;
        await using (var command = scope.CreateCommandContext().CreateCommand())
        {
            command.CommandText = SelectRotatedSince;
            foreach (var (name, value) in new (string, object)[] { ("tenant_id", tenantId), ("since", context.PendingSince) })
            {
                var parameter = command.CreateParameter();
                parameter.ParameterName = name;
                parameter.Value = value;
                command.Parameters.Add(parameter);
            }
            rotated = (bool)(await command.ExecuteScalarAsync(cancellationToken))!;
        }

        await scope.CommitAsync(cancellationToken);
        return rotated;
    }
}

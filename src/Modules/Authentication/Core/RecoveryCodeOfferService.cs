using System.Data.Common;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// "Save your recovery codes" (Story 6.2). The pending set is the transaction's ciphertext, decrypted only while it is shown;
/// the User is the one the transaction's live Session is for, so only the account that just enrolled confirms its codes.
/// </summary>
internal sealed class RecoveryCodeOfferService(TimeProvider time, ISessions sessions, IRecoveryCodes recoveryCodes, IKeyCustody? custody)
    : IRecoveryCodeOffer
{
    // Only a live transaction at the step: authenticated, codes issued and not yet confirmed.
    private const string Confirm =
        """
        UPDATE signin_transaction
        SET completed_steps = array_append(completed_steps, @confirmed),
            recovery_codes_ciphertext = NULL,
            step_version = step_version + 1, expires_at = @expires_at
        WHERE tenant_id = @tenant_id AND id = @id AND completed_at IS NULL
          AND @offered = ANY (completed_steps) AND NOT (@confirmed = ANY (completed_steps))
        RETURNING step_version
        """;

    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ISessions _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
    private readonly IRecoveryCodes _recoveryCodes = recoveryCodes ?? throw new ArgumentNullException(nameof(recoveryCodes));

    public async Task<Secret<string[]>?> RevealAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        var tenantId = RequirePending(context, transaction);
        return transaction.RecoveryCodesCiphertext is { } ciphertext
            ? await RecoveryCodeSets.DecryptAsync(custody, tenantId, ciphertext, cancellationToken)
            : null;
    }

    public async Task<MovedSignIn> ConfirmAsync(CommandContext context, SignInTransaction transaction, CancellationToken cancellationToken)
    {
        var tenantId = RequirePending(context, transaction);

        // A Session ended meanwhile: its codes stay unconfirmed, so they never count, and the sign-in still moves on.
        if (transaction.AuthenticatedSessionId is { } sessionId
            && await _sessions.FindLiveAsync(context, sessionId, cancellationToken) is { } session)
        {
            await _recoveryCodes.ConfirmAsync(context, session.UserId, cancellationToken);
        }

        var expiresAt = _time.GetUtcNow() + SecurityLimits.SignInTransactionLifetime;
        await using var command = context.CreateCommand();
        command.CommandText = Confirm;
        Add(command, "tenant_id", tenantId);
        Add(command, "id", transaction.Id);
        Add(command, "offered", SignInSteps.RecoveryCodesOffered);
        Add(command, "confirmed", SignInSteps.RecoveryCodes);
        Add(command, "expires_at", expiresAt);
        return await command.ExecuteScalarAsync(cancellationToken) is int stepVersion
            ? new MovedSignIn(stepVersion, expiresAt)
            : throw new InvalidOperationException("The sign-in transaction isn't at its Recovery Codes.");
    }

    private static Guid RequirePending(CommandContext context, SignInTransaction transaction)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(transaction);
        var tenantId = context.TenantId
            ?? throw new InvalidOperationException("Recovery Codes are shown only in a Tenant context.");
        if (!transaction.RecoveryCodesPending || transaction.CompletedAt is not null)
        {
            throw new InvalidOperationException("The sign-in transaction isn't at its Recovery Codes.");
        }

        return tenantId;
    }

    private static void Add(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }
}

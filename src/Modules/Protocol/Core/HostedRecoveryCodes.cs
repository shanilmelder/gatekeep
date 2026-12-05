using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Protocol.Contracts;
using Microsoft.AspNetCore.Http;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// "Save your recovery codes" after a first enrolment (Story 6.2, FR-27, AD-24). The step itself holds no code: the client asks
/// for them here, and they are decrypted only for that answer, a <see cref="RecoveryCodesReveal"/> sent <c>no-store</c>. A reload
/// before Continue shows the same set again; once the User confirms them, nothing returns them again. Each request passes the
/// exact-host <c>Origin</c> and the transaction's CSRF token first, and a request for another step, or a stale step version,
/// gets the current step with nothing written.
/// </summary>
internal static partial class LoginEndpoints
{
    /// <summary>The pending codes, decrypted now, or the current step when the transaction holds none.</summary>
    private static async Task RecoveryCodesRevealAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion)
        {
            await login.InvalidRequestAsync();
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || !transaction.RecoveryCodesPending)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        Secret<string[]>? codes;
        try
        {
            codes = await login.Services.RecoveryCodeOffer.RevealAsync(context, transaction, login.Cancellation);
        }
        catch (KeyCustodyException e)
        {
            await login.CustodyFailedAsync(e);
            return;
        }

        if (codes is null)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // Nothing was written: the read ends here. The one kind of response that ever holds the codes, never cached.
        await scope.CommitAsync(login.Cancellation);
        await login.Pages.WriteRevealAsync(
            http, new RecoveryCodesReveal { Codes = codes.Use(static set => new RevealOnce<string[]>(set)) }, login.Cancellation);
    }

    /// <summary>
    /// Continue: with <c>saved</c> true, the codes confirmed, the pending set cleared, and the redirect that resumes the
    /// authorization request; otherwise the step again with <see cref="RecoveryCodesErrors.Unsaved"/>, nothing written.
    /// </summary>
    private static async Task RecoveryCodesConfirmAsync(HttpContext http)
    {
        var login = Login.Of(http);
        if (await login.CheckAsync() is not { } binding)
        {
            return;
        }

        using var body = await ReadBodyAsync(http, login.Cancellation);
        if (StepVersion(body) is not { } stepVersion)
        {
            await login.InvalidRequestAsync();
            return;
        }

        await using var scope = await TenantScope.BeginAsync(login.Services.Database.Source, login.Tenant.TenantId, login.Cancellation);
        var context = scope.CreateCommandContext();
        if (await login.UsableAsync(scope, binding) is not { } transaction)
        {
            return;
        }

        if (stepVersion != transaction.StepVersion || !transaction.RecoveryCodesPending)
        {
            await login.AnswerCurrentAsync(context, transaction, binding);
            return;
        }

        // A missing or non-boolean saved is not a confirmation.
        if (!Flag(body, "saved"))
        {
            await login.AnswerCurrentAsync(context, transaction, binding, RecoveryCodesErrors.Unsaved);
            return;
        }

        var moved = await login.Services.RecoveryCodeOffer.ConfirmAsync(context, transaction, login.Cancellation);
        await scope.CommitAsync(login.Cancellation);
        await login.AnswerAsync(
            StatusCodes.Status200OK,
            StepResponse.Redirect(
                login.Tenant.Name,
                moved.StepVersion,
                SignInStepResponses.ExpiresIn(moved.ExpiresAt, login.Services.Time.GetUtcNow()),
                SignInStepResponses.ResumeLocation(transaction.Parameters)));
    }
}

using Gatekeep.Kernel.Persistence;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;

namespace Gatekeep.Modules.Authentication.Core;

/// <summary>
/// An Admin-created User's first password (Story 5.3), each call one command in the caller's Tenant context. It follows
/// <see cref="PasswordResetService.CompleteAsync"/>'s order, with no history to compare, and unlike a reset it revokes
/// nothing, since the User had no access, and sends no notice. It never starts a Session.
/// </summary>
internal sealed class AccountSetupService(TimeProvider time, IIdentity identity, IDirectory directory, IPasswordHashGate gate) : IAccountSetup
{
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly IIdentity _identity = identity ?? throw new ArgumentNullException(nameof(identity));
    private readonly IDirectory _directory = directory ?? throw new ArgumentNullException(nameof(directory));
    private readonly IPasswordHashGate _gate = gate ?? throw new ArgumentNullException(nameof(gate));

    public async Task<AccountSetupLinkState> OpenLinkAsync(CommandContext context, Secret<string> token, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        TenantOf(context);

        var link = await _identity.FindAccountSetupLinkAsync(context, token, lockRows: false, cancellationToken);
        var connection = await _directory.FindDatabaseConnectionAsync(context, cancellationToken);
        var policy = connection?.Policy ?? DirectoryContract.DefaultPasswordPolicy;
        var usable = link is not null && connection is { Enabled: true } && link.IsUsableAt(_time.GetUtcNow());
        return new AccountSetupLinkState(link is not null, usable, policy.MinLength, policy.Strength, usable ? link!.Email : null);
    }

    public async Task<AccountSetupResult> CompleteAsync(
        CommandContext context,
        Secret<string> token,
        Secret<string> password,
        Secret<string> confirm,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(confirm);
        var tenantId = TenantOf(context);

        // 1. A stale link, or the Tenant's database Connection missing or not enabled: read with no lock, so nothing waits on
        // the hashing.
        if (await _identity.FindAccountSetupLinkAsync(context, token, lockRows: false, cancellationToken) is not { } read
            || !read.IsUsableAt(_time.GetUtcNow())
            || await _directory.FindDatabaseConnectionAsync(context, cancellationToken) is not { Enabled: true } connection)
        {
            return new AccountSetupResult(AccountSetupStatus.Unusable, []);
        }

        // 2. The confirmation, as typed.
        if (!password.Use(typed => confirm.Use(confirmed => string.Equals(typed, confirmed, StringComparison.Ordinal))))
        {
            return new AccountSetupResult(AccountSetupStatus.Mismatch, []);
        }

        // 3 and 4. One slot of the budget sign-up, sign-in and reset share holds every Argon2id step: the Connection's rules,
        // with the User's email and no history (the User never had a password), then the new hash.
        string hash;
        using (var slot = await _gate.EnterAsync(tenantId, cancellationToken))
        {
            if (slot is null)
            {
                return new AccountSetupResult(AccountSetupStatus.Unavailable, []);
            }

            var failed = await AuthenticationContract.CheckPasswordAsync(password, connection.Policy, read.Email, history: []);
            if (failed.Count != 0)
            {
                return new AccountSetupResult(AccountSetupStatus.RuleFailed, failed);
            }

            hash = await PasswordHasher.HashAsync(password);
        }

        // 5. The link, locked with its User now and checked again, then one command: the password, its history, the email,
        // the link and the User's other links and pending credentials. No Session starts, nothing is revoked or sent.
        if (await _identity.FindAccountSetupLinkAsync(context, token, lockRows: true, cancellationToken) is not { } link
            || link.TokenId != read.TokenId
            || !await _identity.CompleteAccountSetupAsync(context, link, connection.Id, hash, cancellationToken))
        {
            return new AccountSetupResult(AccountSetupStatus.Unusable, []);
        }

        return new AccountSetupResult(AccountSetupStatus.Set, []);
    }

    private static Guid TenantOf(CommandContext context) =>
        context.TenantId ?? throw new InvalidOperationException("An account setup is reached only in a Tenant context.");
}

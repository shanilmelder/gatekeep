namespace Gatekeep.Tests.Architecture;

/// <summary>How a job type, rate-limit policy or in-process cache is scoped (FR-8, AD-14, AD-15).</summary>
public abstract record KeyScope
{
    /// <summary>Keyed by Tenant: one Tenant's entries, counts or work never reach another's.</summary>
    public static readonly KeyScope Tenant = new TenantKeyed();

    /// <summary>One for the whole Deployment, for the reason given, which must say why this isn't one Tenant's job, and how each Tenant it touches is scoped.</summary>
    public static KeyScope DeploymentWide(string reason) => new DeploymentWideScope(reason);

    public sealed record TenantKeyed : KeyScope
    {
        public override string ToString() => "Tenant";
    }

    public sealed record DeploymentWideScope(string Reason) : KeyScope
    {
        public override string ToString() => $"DeploymentWide({Reason})";
    }
}

/// <summary>
/// Story 1.31 (FR-8, AD-14, AD-15, SM-2): the code-owned registries of every job type, rate-limit
/// policy and in-process cache in <c>src</c>, each declared Tenant-keyed or Deployment-wide. The
/// types themselves are discovered by <see cref="TenantKeyedTypeTests"/>, never listed by hand
/// there: a new one that isn't here fails the build until it is classified.
/// </summary>
public static class TenantKeyedTypes
{
    /// <summary>
    /// Every job type in <c>OperationsContract.ProductionRegistry</c>. A <see cref="KeyScope.Tenant"/>
    /// type must be <c>JobScope.Tenant</c> there, so its row carries a <c>tenant_id</c> the guard checks.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, KeyScope> Jobs = new Dictionary<string, KeyScope>(StringComparer.Ordinal)
    {
        ["operations.job.purge"] = KeyScope.DeploymentWide("Deletes finished rows of the control table job only; reads no Tenant data."),
        ["operations.operation.run"] = KeyScope.DeploymentWide("Fans an Operation out into one operations.operation.step job per Tenant; touches control tables only."),
        ["operations.operation.step"] = KeyScope.Tenant,
        ["audit.retention.sweep"] = KeyScope.DeploymentWide("Fans out one audit.retention.apply job per Tenant; reads only the tenant list."),
        ["audit.retention.apply"] = KeyScope.Tenant,
        ["audit.retention.deployment"] = KeyScope.DeploymentWide("Applies retention to the Deployment chain, a control table."),
        ["audit.chain.purge"] = KeyScope.Tenant,
        ["keys.tenant_keys.backfill"] = KeyScope.DeploymentWide("Not one Tenant's job: it finds every active Tenant missing keys. Each Tenant it touches is backfilled in its own Tenant scope, one at a time (AD-4)."),
        ["keys.signing_keys.rotate"] = KeyScope.DeploymentWide("Not one Tenant's job: it checks every active Tenant's key ages daily. Each Tenant it touches is rotated in its own Tenant scope, one at a time (AD-4)."),
        ["keys.signing_key.destroy"] = KeyScope.Tenant,
        ["keys.transit_keys.sweep"] = KeyScope.DeploymentWide("Not one Tenant's job: it lists every key in custody. Each key's row is read in that key's own Tenant scope, and only orphaned sig- and mgmt- keys are deleted."),
        ["sessions.expired_state.sweep"] = KeyScope.DeploymentWide("Not one Tenant's job: it reads only active Tenant IDs and the job table, and enqueues one sessions.expired_state.purge job in each Tenant's own scope. It deletes nothing. Story 5.5: for a Tenant with a deleted User it starts or retries that Tenant's identity.user.purge Operation, a Deployment control row."),
        ["sessions.expired_state.purge"] = KeyScope.Tenant,
        ["notifications.email.send"] = KeyScope.Tenant,
        // Story 6.9b: an email recovery's delayed ready job, in its Tenant's own scope.
        ["notifications.email_recovery.ready"] = KeyScope.Tenant,
    };

    /// <summary>
    /// Every static <c>RateLimitPolicy</c> field in <c>src</c>, as <c>{declaring type}.{field}</c>.
    /// The Admins policies count Deployment-scoped Admin attempts in <c>admin_attempt</c>, and the
    /// Admins limiter throws on a Tenant context. Story 2.5's Authentication policies count in each Tenant's own
    /// <c>tenant_attempt</c> rows (AD-14), and Epic 10 builds sign-in backoff on them.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, KeyScope> RateLimitPolicies = new Dictionary<string, KeyScope>(StringComparer.Ordinal)
    {
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.BootstrapClaimPolicy"] = KeyScope.DeploymentWide("Bootstrap claims per client, before any Tenant exists (AD-31)."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.CredentialRegistrationPolicy"] = KeyScope.DeploymentWide("Admin credential registration per Admin Session; Admins are Deployment-scoped."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.SignInBeginPolicy"] = KeyScope.DeploymentWide("Admin sign-in per client on the Admin hostname; no Tenant names it."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.SignInCompletePolicy"] = KeyScope.DeploymentWide("Admin sign-in per client on the Admin hostname; no Tenant names it."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.AccessDeniedAuditPolicy"] = KeyScope.DeploymentWide("Caps denial events per Admin on the Deployment chain (Story 1.24)."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.FreshAssertionPolicy"] = KeyScope.DeploymentWide("Fresh assertions per Admin Session; Admins are Deployment-scoped."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.RecoveryCodePolicy"] = KeyScope.DeploymentWide("Admin Recovery Code use per client; Admins are Deployment-scoped."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.RecoveryCodeDeploymentPolicy"] = KeyScope.DeploymentWide("One Deployment-wide cap on Admin Recovery Code use."),
        ["Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.TokenRequestTenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.TokenRequestSourcePolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.CrossTenantMismatchPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Authentication.Contracts.AuthenticationContract.CrossTenantMismatchLogPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Notifications.Contracts.NotificationsContract.EmailRecipientPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.TokenRequestLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.TokenRequestLimits.Source"] = KeyScope.Tenant,
        // Story 4.8: sign-up and verification sends, counted in each Tenant's own tenant_attempt rows, never by address.
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SignUpTenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SignUpSource"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SendTenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SendSource"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SignUpTenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SignUpSourcePolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SendTenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignUpLimits.SendSourcePolicy"] = KeyScope.Tenant,
        // Story 4.9: password submits, counted in each Tenant's own tenant_attempt rows, never by account.
        ["Gatekeep.Modules.Protocol.Contracts.SignInLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignInLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignInLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.SignInLimits.SourcePolicy"] = KeyScope.Tenant,
        // Story 6.3: refused Passkey sign-ins, counted in each Tenant's own tenant_attempt rows, never by credential or account.
        ["Gatekeep.Modules.Protocol.Contracts.PasskeySignInLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasskeySignInLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasskeySignInLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasskeySignInLimits.SourcePolicy"] = KeyScope.Tenant,
        // Story 6.5a: wrong enrolment email codes and their resends, counted in each Tenant's own tenant_attempt rows, never by
        // account or code.
        ["Gatekeep.Modules.Protocol.Contracts.EmailCodeLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailCodeLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailCodeLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailCodeLimits.SourcePolicy"] = KeyScope.Tenant,
        // Story 6.5b: wrong authenticator app codes, counted in each Tenant's own tenant_attempt rows, never by account or code.
        ["Gatekeep.Modules.Protocol.Contracts.TotpLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.TotpLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.TotpLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.TotpLimits.SourcePolicy"] = KeyScope.Tenant,
        // Story 6.7b: refused security key and Passkey assertions at the MFA challenge, counted in each Tenant's own
        // tenant_attempt rows, never by account or credential.
        ["Gatekeep.Modules.Protocol.Contracts.MfaSecurityKeyLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.MfaSecurityKeyLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.MfaSecurityKeyLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.MfaSecurityKeyLimits.SourcePolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.MfaPasskeyLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.MfaPasskeyLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.MfaPasskeyLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.MfaPasskeyLimits.SourcePolicy"] = KeyScope.Tenant,
        // Story 6.8a: refused Recovery Codes at the MFA challenge, counted in each Tenant's own tenant_attempt rows, never by
        // account or code.
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryCodeLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryCodeLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryCodeLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryCodeLimits.SourcePolicy"] = KeyScope.Tenant,
        // Story 6.8b: refused Recovery Codes from Login, counted in each Tenant's own tenant_attempt rows, never by account,
        // address or code.
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryLoginLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryLoginLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryLoginLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.RecoveryLoginLimits.SourcePolicy"] = KeyScope.Tenant,
        // Story 6.9b: email recovery's link requests, counted in each Tenant's own tenant_attempt rows, never by account, address
        // or link.
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.StartSource"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.CancelSource"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.OptionsSource"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.PasskeySource"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.StartSourcePolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.CancelSourcePolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.OptionsSourcePolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.EmailRecoveryLimits.PasskeySourcePolicy"] = KeyScope.Tenant,
        // Story 4.11: password reset requests, counted in each Tenant's own tenant_attempt rows. The recipient key is an
        // address, counted for every address alike before any lookup, so it can't reveal an account.
        ["Gatekeep.Modules.Protocol.Contracts.PasswordResetLimits.Tenant"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasswordResetLimits.Source"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasswordResetLimits.Recipient"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasswordResetLimits.TenantPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasswordResetLimits.SourcePolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Protocol.Contracts.PasswordResetLimits.RecipientPolicy"] = KeyScope.Tenant,
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.EnrolmentPolicy"] = KeyScope.DeploymentWide("recover-admin enrolment use per client (Story 1.32); Admins are Deployment-scoped."),
        ["Gatekeep.Modules.Admins.Contracts.AdminsContract.EnrolmentDeploymentPolicy"] = KeyScope.DeploymentWide("One Deployment-wide cap on recover-admin enrolment use (Story 1.32)."),
    };

    /// <summary>
    /// Every field in <c>src</c> of type <c>ConcurrentDictionary&lt;,&gt;</c>, <c>IMemoryCache</c> or
    /// <c>MemoryCache</c>, as <c>{declaring type}.{field}</c>. A <see cref="KeyScope.Tenant"/> cache
    /// must be keyed by a Tenant ID: a <see cref="Guid"/>, or a key type with a <c>TenantId</c> member.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, KeyScope> Caches = new Dictionary<string, KeyScope>(StringComparer.Ordinal)
    {
        // AD-10 and AD-11's named exceptions: each Tenant's runtime, keyed by its Tenant ID.
        ["Gatekeep.Modules.Protocol.Core.TenantRuntimes._entries"] = KeyScope.Tenant,
        // Story 4.7 (AD-14): each Tenant's share of the hashing budget, a semaphore keyed by its Tenant ID.
        ["Gatekeep.Modules.Authentication.Core.PasswordHashGate._tenants"] = KeyScope.Tenant,
    };
}

using Gatekeep.Modules.Notifications.Contracts;

namespace Gatekeep.Modules.Notifications.Core;

/// <summary>What a template may substitute, and what its credential becomes.</summary>
internal enum EmailCredentialUse
{
    /// <summary>The template takes no credential, and a job carrying one is refused.</summary>
    None,

    /// <summary>The credential is a link token: <c>{{link}}</c> is the email link base, the template's path and <c>?token=</c>.</summary>
    Link,

    /// <summary>The credential is a one-time code: <c>{{code}}</c> is the code itself.</summary>
    Code,
}

/// <summary>One of the built-in templates: its fixed ID, its name, what its credential becomes, its link path and its default text.</summary>
internal sealed record EmailTemplateDefinition(
    Guid Id,
    string Name,
    EmailCredentialUse Credential,
    string? LinkPath,
    EmailTemplateText Default);

/// <summary>
/// The built-in templates and their default text (Story 4.5; Story 6.9b adds the three email recovery ones), every string in this one file. The copy is short and
/// plain, names the Tenant and never Gatekeep. A Tenant's override (Story 15.4) replaces a template's subject and body,
/// never what it may substitute.
/// </summary>
internal static class EmailTemplateDefaults
{
    public const string TenantNameVariable = "tenant_name";
    public const string LinkVariable = "link";
    public const string CodeVariable = "code";

    /// <summary>Where Hosted Login serves the verification page (Story 4.7), under the email link base.</summary>
    public const string VerifyEmailPath = "login/verify-email";

    /// <summary>Where Hosted Login serves the reset page (Story 4.11), under the email link base.</summary>
    public const string ResetPasswordPath = "login/reset-password";

    /// <summary>Where Hosted Login serves the email recovery offer page (Story 6.9b), under the email link base.</summary>
    public const string RecoverPath = "login/recover";

    /// <summary>Where Hosted Login serves the email recovery cancel page (Story 6.9b), under the email link base.</summary>
    public const string RecoverCancelPath = "login/recover/cancel";

    /// <summary>Where Hosted Login serves the email recovery enrol page (Story 6.9b), under the email link base.</summary>
    public const string RecoverEnrolPath = "login/recover/enrol";

    public static readonly Guid Verification = Guid.Parse("01930000-0000-7000-8000-0000000045e1");
    public static readonly Guid PasswordReset = Guid.Parse("01930000-0000-7000-8000-0000000045e2");
    public static readonly Guid OneTimeCode = Guid.Parse("01930000-0000-7000-8000-0000000045e3");
    public static readonly Guid AccountLocked = Guid.Parse("01930000-0000-7000-8000-0000000045e4");
    public static readonly Guid SecurityNotification = Guid.Parse("01930000-0000-7000-8000-0000000045e5");
    public static readonly Guid EmailRecoveryOffer = Guid.Parse("01930000-0000-7000-8000-0000000045e6");
    public static readonly Guid EmailRecoveryStarted = Guid.Parse("01930000-0000-7000-8000-0000000045e7");
    public static readonly Guid EmailRecoveryReady = Guid.Parse("01930000-0000-7000-8000-0000000045e8");

    public static readonly IReadOnlyList<EmailTemplateDefinition> All =
    [
        new(
            Verification,
            "verification",
            EmailCredentialUse.Link,
            VerifyEmailPath,
            new(
                "Verify your email for {{tenant_name}}",
                "Confirm this address to finish setting up your {{tenant_name}} account:\n\n{{link}}\n\n"
                + "If you didn't ask for this, ignore this email.")),
        new(
            PasswordReset,
            "password_reset",
            EmailCredentialUse.Link,
            ResetPasswordPath,
            new(
                "Reset your {{tenant_name}} password",
                "Use this link to choose a new password for your {{tenant_name}} account:\n\n{{link}}\n\n"
                + "The link works once and expires in 30 minutes. If you didn't ask for this, ignore this email. "
                + "Your password won't change.")),
        new(
            OneTimeCode,
            "one_time_code",
            EmailCredentialUse.Code,
            null,
            new(
                "Your {{tenant_name}} code",
                "Your code is {{code}}. It expires soon. Don't share it.")),
        new(
            AccountLocked,
            "account_locked",
            EmailCredentialUse.None,
            null,
            new(
                "Your {{tenant_name}} account is locked",
                "Sign-in to your {{tenant_name}} account is paused after too many failed attempts.\n\n"
                + "If this wasn't you, change your password as soon as you can sign in again.")),
        new(
            SecurityNotification,
            "security_notification",
            EmailCredentialUse.None,
            null,
            new(
                "Security notice for your {{tenant_name}} account",
                "There was a security change on your {{tenant_name}} account.\n\n"
                + "If you made it, there's nothing to do. If you didn't, contact {{tenant_name}} for help.")),
        // Story 6.9b: a Passkey-only User's email recovery: Forgot password's offer, the start's notice with its cancel link,
        // and, once the delay has passed, the single-use link to enrol a new Passkey.
        new(
            EmailRecoveryOffer,
            "email_recovery_offer",
            EmailCredentialUse.Link,
            RecoverPath,
            new(
                "Recover your {{tenant_name}} account",
                "Someone asked to recover your account. Open this link to start a 24-hour recovery: {{link}}. "
                + "If this wasn't you, ignore this email.")),
        new(
            EmailRecoveryStarted,
            "email_recovery_started",
            EmailCredentialUse.Link,
            RecoverCancelPath,
            new(
                "{{tenant_name}} account recovery started",
                "Recovery of your account starts in 24 hours. If this wasn't you, cancel it now: {{link}}")),
        new(
            EmailRecoveryReady,
            "email_recovery_ready",
            EmailCredentialUse.Link,
            RecoverEnrolPath,
            new(
                "Set up a new passkey for {{tenant_name}}",
                "Your recovery is ready. This link works once, for 24 hours: {{link}}")),
    ];

    public static EmailTemplateDefinition? Find(Guid id) => All.FirstOrDefault(t => t.Id == id);
}

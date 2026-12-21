using Gatekeep.Kernel.Audit;

namespace Gatekeep.Modules.Authentication.Contracts;

/// <summary>
/// The audit events Authentication writes. Codes are a public contract, published in
/// <c>docs/audit-events.md</c>: removing or renaming one is a contract break.
/// </summary>
public static class AuthenticationEvents
{
    /// <summary>Written when a sign-in transaction begins, with an anonymous Actor: nobody is signed in yet.</summary>
    public static readonly AuditEventDefinition SignInTransactionStarted = new(
        new AuditTypeCode("authentication.signin_transaction.started"),
        "A sign-in transaction began for an Application. The caller is anonymous, so no person is named.",
        AuditOutcome.Success);

    /// <summary>
    /// Written each time a sign-in transaction's sliding life is extended (Story 4.2): by opening the Login page, by
    /// "Keep going", and by recording Login's email. A stale step or an invalid email extends nothing. Anonymous.
    /// </summary>
    public static readonly AuditEventDefinition SignInTransactionExtended = new(
        new AuditTypeCode("authentication.signin_transaction.extended"),
        "A sign-in transaction's 30-minute sliding life was extended: its Login page was opened, Keep going was chosen or its email was recorded. Anonymous.",
        AuditOutcome.Success);

    /// <summary>Written when a sign-in transaction records the email entered at Login (Story 4.2). Anonymous, and it holds no email.</summary>
    public static readonly AuditEventDefinition SignInTransactionIdentified = new(
        new AuditTypeCode("authentication.signin_transaction.identified"),
        "A sign-in transaction recorded the email entered at Login. The caller is anonymous, and the email isn't in the event.",
        AuditOutcome.Success);

    /// <summary>Written when an authenticated sign-in transaction completes its authorization request (Story 4.2). Anonymous.</summary>
    public static readonly AuditEventDefinition SignInTransactionCompleted = new(
        new AuditTypeCode("authentication.signin_transaction.completed"),
        "An authenticated sign-in transaction completed its authorization request, and can't be used again. The caller is anonymous.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Hosted Login request is refused for its sign-in transaction or its request checks (Story 4.2):
    /// no, a completed or another Application's transaction, a step not yet passed, or a wrong Origin or CSRF token.
    /// Anonymous, with no target.
    /// </summary>
    public static readonly AuditEventDefinition SignInTransactionRefused = new(
        new AuditTypeCode("authentication.signin_transaction.refused"),
        "A Hosted Login request was refused: its sign-in transaction was missing, completed, another Application's or not at that step, or its Origin or CSRF token was wrong. Anonymous.",
        AuditOutcome.Failure);

    /// <summary>
    /// Written when a User signs in with their password at Hosted Login and a Session starts (Story 4.9, FR-40), in the same
    /// command. Actor and target are the User; it holds no email or password.
    /// </summary>
    public static readonly AuditEventDefinition SignInSucceeded = new(
        new AuditTypeCode("authentication.signin.succeeded"),
        "A User signed in with their password at Hosted Login, and a Session started. The User is Actor and target.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a password submit at Hosted Login fails (Story 4.9, FR-40): an unknown account, no active password or
    /// a wrong one, alike. Anonymous; the target is the User when the account exists, none otherwise. It holds no email or
    /// password, and is kept through its own committed scope.
    /// </summary>
    public static readonly AuditEventDefinition SignInFailed = new(
        new AuditTypeCode("authentication.signin.failed"),
        "A password sign-in at Hosted Login failed. Anonymous; the target is the User when the account exists.",
        AuditOutcome.Failure,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a User signs in with a Passkey at Hosted Login and a Session starts (Story 6.3, FR-21), in the same
    /// command. Actor and target are the User; it holds no credential ID, key or other credential byte.
    /// </summary>
    public static readonly AuditEventDefinition PasskeySignInSucceeded = new(
        new AuditTypeCode("authentication.passkey_signin.succeeded"),
        "A User signed in with a Passkey at Hosted Login, and a Session started. The User is Actor and target.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a Passkey sign-in at Hosted Login is refused after the credential's own signature verified (Story 6.3):
    /// a regressed counter, a lost counter compare-and-set, or another refusal the adapter marks as after the signature.
    /// Anonymous; the target is the credential's User. An unknown credential, a bad signature, a missing user verification and
    /// every other refusal before the signature write nothing.
    /// </summary>
    public static readonly AuditEventDefinition PasskeySignInFailed = new(
        new AuditTypeCode("authentication.passkey_signin.failed"),
        "A Passkey sign-in at Hosted Login was refused after the Passkey's signature verified. Anonymous; the target is the User.",
        AuditOutcome.Failure,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when the Tenant's MFA policy sends a User with no Passkey or Factor to enrol one, after their password or their
    /// verified sign-up (Story 6.5a, FR-25), in place of a Session. Actor and target are the User; it holds no detail.
    /// </summary>
    public static readonly AuditEventDefinition EnrolmentRequired = new(
        new AuditTypeCode("authentication.enrolment.required"),
        "The Tenant's MFA policy sent a User with no Passkey or Factor to enrol one before any Session. The User is Actor and target.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a one-time email code is issued and its email queued (Story 6.5a): anonymous, the target the User, with no
    /// detail. The code is only in the email job's Transit-encrypted credential.
    /// </summary>
    public static readonly AuditEventDefinition EmailCodeSent = new(
        new AuditTypeCode("authentication.email_code.sent"),
        "A one-time email code was issued and its email queued. Anonymous; the target is the User. The code isn't in the event.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a one-time email code is spent by its fifth wrong attempt (Story 6.5a), and only then: anonymous, the target
    /// the User, with no detail. A wrong code with attempts left writes nothing.
    /// </summary>
    public static readonly AuditEventDefinition EmailCodeFailed = new(
        new AuditTypeCode("authentication.email_code.failed"),
        "A one-time email code was spent by too many wrong attempts. Anonymous; the target is the User.",
        AuditOutcome.Failure,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a second factor at sign-in's MFA challenge is refused (Story 6.7a): a wrong six-digit authenticator app
    /// code, or one already used, alike; from Story 6.7b, a refused security key or Passkey assertion (another User's credential,
    /// the other kind, or a failed ceremony). Actor and target are the User the challenge holds; it holds no code, seed, credential
    /// or step. Input that isn't a code, and an assertion with no live challenge, writes nothing.
    /// </summary>
    public static readonly AuditEventDefinition MfaFailed = new(
        new AuditTypeCode("authentication.mfa.failed"),
        "A User's second factor at the MFA challenge failed: a wrong or reused code, or a refused key or passkey. The User is Actor and target.",
        AuditOutcome.Failure,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a Recovery Code from Login's "Use a recovery code" is refused (Story 6.8b, FR-27): a wrong or used code, an
    /// address that isn't a Passkey-only account's (unknown, with a password, with no Passkey, blocked or deleted), or input
    /// that isn't an address and a code, alike. Anonymous with no target, so it tells no account apart; it holds no email or
    /// code, and is kept through its own committed scope.
    /// </summary>
    public static readonly AuditEventDefinition RecoveryLoginFailed = new(
        new AuditTypeCode("authentication.recovery_login.failed"),
        "A Recovery Code entered at Login was refused. Anonymous, with no target, whatever the account; no email or code.",
        AuditOutcome.Failure,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a Passkey-only User who used a Recovery Code from Login (Story 6.8b, FR-27) creates their new Passkey and a
    /// Session starts, in the same command, in place of <see cref="SignInSucceeded"/>: no password was proved. The User is both
    /// Actor and target. It holds no detail: never the code or any credential byte.
    /// </summary>
    public static readonly AuditEventDefinition RecoveryLoginSucceeded = new(
        new AuditTypeCode("authentication.recovery_login.succeeded"),
        "A User signed in with a Recovery Code from Login and a new Passkey, and a Session started. The User is Actor and target.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when a Passkey-only User confirms Forgot password's email recovery offer (Story 6.9b, FR-27): a recovery starts,
    /// its 24-hour delay running, with its notice and cancel link sent. The Actor is anonymous, whoever holds the offer link; the User is the target. It holds no detail:
    /// never a link or the address.
    /// </summary>
    public static readonly AuditEventDefinition EmailRecoveryStarted = new(
        new AuditTypeCode("authentication.email_recovery.started"),
        "An email recovery of a User's account was started through its offer link; its enrol link follows after a 24-hour delay. The Actor is anonymous; the User is the target.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when an email recovery is cancelled through its start notice's link (Story 6.9b, FR-27), before its enrol link
    /// was used: no enrol link it sent works any more. The Actor is anonymous, whoever holds the cancel link; the User is the
    /// target. It holds no detail.
    /// </summary>
    public static readonly AuditEventDefinition EmailRecoveryCancelled = new(
        new AuditTypeCode("authentication.email_recovery.cancelled"),
        "An email recovery of a User's account was cancelled through its notice's link. The Actor is anonymous; the User is the target.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);

    /// <summary>
    /// Written when an email recovery ends in a new Passkey (Story 6.9b, FR-27): every other WebAuthn credential of the User
    /// removed, every Session and Token Family revoked, and fresh Recovery Codes issued, with no Session started. The User is
    /// both Actor and target. It holds no detail: never a link or any credential byte.
    /// </summary>
    public static readonly AuditEventDefinition EmailRecoverySucceeded = new(
        new AuditTypeCode("authentication.email_recovery.succeeded"),
        "A User recovered their account by email with a new Passkey; their other credentials and Sessions ended. The User is Actor and target.",
        AuditOutcome.Success,
        TenantLogClass.SignIn);
}

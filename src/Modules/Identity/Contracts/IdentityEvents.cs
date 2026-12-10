using Gatekeep.Kernel.Audit;

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// The audit events Identity writes. Codes are a public contract, published in
/// <c>docs/audit-events.md</c>: removing or renaming one is a contract break.
/// </summary>
public static class IdentityEvents
{
    /// <summary>
    /// Written when a sign-up gives a User a new password credential (Story 4.7): a new User, or an unverified one signing
    /// up again. Anonymous, and the target is the User; it holds no email or password. A sign-up with an address already
    /// verified writes nothing, this event included.
    /// </summary>
    public static readonly AuditEventDefinition UserSignedUp = new(
        new AuditTypeCode("identity.user.signed_up"),
        "A sign-up gave a User a new password, pending its email's verification unless a Dev Tenant turned that off. Names the User only, never the email or password.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a verification link verifies a User's email (Story 4.7): the link is used, its password activated and
    /// every other pending one deleted. Anonymous, and the target is the User; it holds no email or link.
    /// </summary>
    public static readonly AuditEventDefinition UserEmailVerified = new(
        new AuditTypeCode("identity.user.email_verified"),
        "A User's email was verified by a link, which activated the password it was sent for and removed any other pending one. Names the User only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a reset link replaces a User's password (Story 4.11, FR-19, FR-40), in the same command: the link is
    /// used, the email verified and every pending credential deleted, and every Session and Token Family of the User ends.
    /// The User is Actor and target; it holds no detail, link or password.
    /// </summary>
    public static readonly AuditEventDefinition PasswordReset = new(
        new AuditTypeCode("identity.password.reset"),
        "A User reset their password with a reset link; every Session and Token Family of theirs ended. The User is Actor and target.",
        AuditOutcome.Success,
        TenantLogClass.PasswordReset);

    /// <summary>
    /// Written when an Admin creates a User (Story 5.3, FR-31): unverified, with no password, marked as an Admin's so the
    /// expired-state purge never deletes it. The Admin (or machine client) is Actor and the User the target; it holds no email.
    /// </summary>
    public static readonly AuditEventDefinition UserCreated = new(
        new AuditTypeCode("identity.user.created"),
        "An Admin created a User, unverified and with no password. The Admin is Actor and the User the target; never the email.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Admin sends a User a link to set its password (Story 5.3), in the same command as the link and its
    /// email job: every unused earlier one is deleted. The Admin is Actor and the User the target; it holds no link.
    /// </summary>
    public static readonly AuditEventDefinition VerificationSent = new(
        new AuditTypeCode("identity.user.verification_sent"),
        "An Admin sent a User a link to set its password and verify its email; any earlier unused one stopped working. Never the link.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a User sets its first password with an Admin's link (Story 5.3): the password becomes active, the email
    /// verified and the link used. The User is Actor and target; it holds no password or link. No Session starts.
    /// </summary>
    public static readonly AuditEventDefinition PasswordSet = new(
        new AuditTypeCode("identity.user.password_set"),
        "A User set their first password with an Admin's link, which verified their email. The User is Actor and target.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Admin blocks a User (Story 5.4, FR-31, FR-48), in the same command that ends every Session and Token
    /// Family of the User (<c>sessions.access.revoked</c>). The Admin (or machine client) is Actor and the User the target.
    /// </summary>
    public static readonly AuditEventDefinition UserBlocked = new(
        new AuditTypeCode("identity.user.blocked"),
        "An Admin blocked a User, who can't sign in until unblocked; every Session and Token Family of theirs ended. The Admin is Actor and the User the target.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Admin unblocks a User (Story 5.4): the User can sign in again. Nothing is revoked. The Admin (or machine
    /// client) is Actor and the User the target.
    /// </summary>
    public static readonly AuditEventDefinition UserUnblocked = new(
        new AuditTypeCode("identity.user.unblocked"),
        "An Admin unblocked a User, who can sign in again. The Admin is Actor and the User the target.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Admin deletes a User (Story 5.5, FR-31, FR-48), in the same command that ends every Session and Token
    /// Family of the User (<c>sessions.access.revoked</c>). The User is hidden at once; the <c>identity.user.purge</c>
    /// Operation removes its rows. The Admin (or machine client) is Actor and the User the target; it holds no email, so the
    /// Log keeps the record by internal reference only.
    /// </summary>
    public static readonly AuditEventDefinition UserDeleted = new(
        new AuditTypeCode("identity.user.deleted"),
        "An Admin deleted a User: hidden at once, every Session and Token Family of theirs ended, and their rows purged by an Operation. The Admin is Actor and the User the target; never the email.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Tenant Owner exports a User's data (Story 5.8, FR-49), committed in its own command before any of the
    /// document is read or sent, so no disclosure goes unlogged. The Admin (or machine client) is Actor and the User the
    /// target; it holds no detail, and nothing of the document.
    /// </summary>
    public static readonly AuditEventDefinition UserExported = new(
        new AuditTypeCode("identity.user.exported"),
        "A Tenant Owner or machine client exported a User's data, logged before any of it was sent. The Admin or client is Actor and the User the target; nothing of the export.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Tenant Owner erases a User's data (Story 5.9, FR-49, NFR-14), in the same command that deletes the User
    /// and ends every Session and Token Family of it (<c>sessions.access.revoked</c>). The <c>identity.user.purge</c>
    /// Operation then removes its rows and the Log detail about it; the Log's events stay, by internal reference. The Admin
    /// (or machine client) is Actor and the User the target; it holds no detail.
    /// </summary>
    public static readonly AuditEventDefinition UserErased = new(
        new AuditTypeCode("identity.user.erased"),
        "A Tenant Owner or machine client erased a User: deleted, access ended, and their rows and Log detail queued for purge. The Admin or client is Actor and the User the target.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a User creates a Passkey from Hosted Login's offer after email verification (Story 6.1, FR-21, FR-48), in
    /// the same command that stores the credential, ends every other Session of the User (<c>sessions.access.revoked</c>)
    /// and enqueues the security notification. The User is both Actor and target. It holds no detail: never the credential
    /// ID, public key or any other credential byte.
    /// </summary>
    public static readonly AuditEventDefinition PasskeyCreated = new(
        new AuditTypeCode("identity.passkey.created"),
        "A User created a Passkey after email verification; their other Sessions ended and a security notice was sent. The User is Actor and target; no credential data.",
        AuditOutcome.Success,
        TenantLogClass.Factor);

    /// <summary>
    /// Written when a User confirms they saved the Recovery Codes their first Passkey brought (Story 6.2, FR-27), in the same
    /// command that confirms them and clears the pending set from the sign-in transaction. The User is both Actor and target.
    /// It holds no detail: never a code, an HMAC or a ciphertext.
    /// </summary>
    public static readonly AuditEventDefinition RecoveryCodesIssued = new(
        new AuditTypeCode("identity.recovery_codes.issued"),
        "A User confirmed they saved the Recovery Codes an enrolment issued; only from then do the codes count, and any used codes of an earlier set are gone. The User is Actor and target; no code.",
        AuditOutcome.Success,
        TenantLogClass.RecoveryCode);

    /// <summary>
    /// Written when a User's Recovery Code is used at the MFA challenge (Story 6.8a, FR-27), as it is marked used, before the
    /// Session starts, or (Story 6.8b) at Login by a Passkey-only User, before the required Passkey enrolment; the command's later
    /// writes (the Session, <c>sessions.access.revoked</c> for each other Session, the security notification) are their own records. The User is both Actor and target. It holds no detail: never the code,
    /// its HMAC or which code of the set it was.
    /// </summary>
    public static readonly AuditEventDefinition RecoveryCodeUsed = new(
        new AuditTypeCode("identity.recovery_code.used"),
        "A User's Recovery Code was used, at the MFA challenge or at Login for a Passkey-only account, and can't be used again. The User is Actor and target; no code.",
        AuditOutcome.Success,
        TenantLogClass.RecoveryCode);

    /// <summary>
    /// Written when a User enrols an authenticator app at a first-Factor enrolment (Story 6.5b, FR-26, FR-48), in the same
    /// command that stores the factor, starts the User's Session, ends every other Session of the User
    /// (<c>sessions.access.revoked</c>) and enqueues the security notification. The User is both Actor and target. It holds no
    /// detail: never the seed, its ciphertext or a code.
    /// </summary>
    public static readonly AuditEventDefinition TotpFactorAdded = new(
        new AuditTypeCode("identity.totp_factor.added"),
        "A User enrolled an authenticator app; their other Sessions ended and a security notice was sent. The User is Actor and target; no seed or code.",
        AuditOutcome.Success,
        TenantLogClass.Factor);

    /// <summary>
    /// Written when a User enrols a WebAuthn security key at a first-Factor enrolment (Story 6.6, FR-26, FR-48), in the same
    /// command that stores the credential as a security key, starts the User's Session, ends every other Session of the User
    /// (<c>sessions.access.revoked</c>) and enqueues the security notification. The User is both Actor and target. It holds no
    /// detail: never the credential ID, public key or any other credential byte.
    /// </summary>
    public static readonly AuditEventDefinition SecurityKeyAdded = new(
        new AuditTypeCode("identity.security_key.added"),
        "A User enrolled a security key; their other Sessions ended and a security notice was sent. The User is Actor and target; no credential data.",
        AuditOutcome.Success,
        TenantLogClass.Factor);

    /// <summary>
    /// Written for each Passkey of a User deleted when they recover their account with a Recovery Code from Login (Story 6.8b,
    /// FR-27, FR-48), in the same command that stores the new Passkey: the lost device no longer signs in. The User is both
    /// Actor and target. It holds no detail: never the credential ID, public key or any other credential byte.
    /// </summary>
    public static readonly AuditEventDefinition PasskeyRemoved = new(
        new AuditTypeCode("identity.passkey.removed"),
        "A User's Passkey was removed when they recovered their account with a Recovery Code and created a new one. The User is Actor and target; no credential data.",
        AuditOutcome.Success,
        TenantLogClass.Factor);

    /// <summary>
    /// Written for each security key of a User deleted when they recover their account with a Recovery Code from Login (Story
    /// 6.8b, FR-27, FR-48), in the same command that stores the new Passkey. The User is both Actor and target. It holds no
    /// detail: never the credential ID, public key or any other credential byte.
    /// </summary>
    public static readonly AuditEventDefinition SecurityKeyRemoved = new(
        new AuditTypeCode("identity.security_key.removed"),
        "A User's security key was removed when they recovered their account with a Recovery Code and created a new Passkey. The User is Actor and target; no credential data.",
        AuditOutcome.Success,
        TenantLogClass.Factor);
}

using Gatekeep.Kernel.Audit;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Identity.Contracts;
using Gatekeep.Modules.Keys.Contracts;
using Gatekeep.Modules.Sessions.Contracts;

namespace Gatekeep.Modules.Operations.Contracts;

/// <summary>One audit event type a restore must re-apply, with what the replay re-applies.</summary>
public sealed record ReplayableRevocation(AuditEventDefinition Definition, string Replay);

/// <summary>
/// The code-owned table of replayable revocations (AD-17). Each shipped <c>audit_segment</c> record lists
/// every event of these types again as an entry holding only internal IDs, its type code, its target kind
/// and its position, so a restore from an older backup (Epic 12) can re-apply what the backup predates.
/// No personal data, detail value or free text is in an entry. A type is added here only with its replay.
/// </summary>
public static class ReplayableRevocations
{
    public static readonly IReadOnlyList<ReplayableRevocation> All =
    [
        new(SessionsEvents.AccessRevoked, "End the target's Sessions in scope and revoke their Token Families and tokens."),
        new(KeysEvents.SigningKeyRevoked, "Take the revoked Signing Key out of the JWKS and destroy its private material."),
        new(IdentityEvents.UserBlocked, "Block the User again and end every Session and Token Family of theirs."),
        new(IdentityEvents.UserDeleted, "Delete the User again, end their access and queue their rows for purge."),
        new(IdentityEvents.UserErased, "Erase the User again: delete them, end their access and queue their rows and Log detail for purge."),
        new(IdentityEvents.PasswordReset, "Refuse the User's password from before the reset and end their Sessions and Token Families."),
        new(IdentityEvents.PasswordSet, "Use up the link the User set their first password with, so it can't be redeemed again."),
        new(AdminsEvents.SessionRevoked, "End the target Admin's Session again as revoked."),
        new(AdminsEvents.CredentialRemoved, "Remove the Admin's WebAuthn credential again."),
        new(AdminsEvents.RecoveryCodeUsed, "Use up the Admin's Recovery Code again and end their other Sessions."),
        new(AdminsEvents.EnrolmentUsed, "Use up the recover-admin enrolment again and end the Admin's other Sessions."),
        new(DirectoryEvents.ClientSecretRevoked, "Refuse the Application's revoked client secret again."),
        new(DirectoryEvents.ClientSecretRotated, "Keep the rotated-out client secret's overlap ending where it did."),
    ];

    private static readonly HashSet<string> Codes = new(All.Select(r => r.Definition.Code.Value), StringComparer.Ordinal);

    /// <summary>Whether an event of <paramref name="code"/> is listed again as a revocation entry.</summary>
    public static bool Contains(AuditTypeCode code)
    {
        ArgumentNullException.ThrowIfNull(code);
        return Codes.Contains(code.Value);
    }
}

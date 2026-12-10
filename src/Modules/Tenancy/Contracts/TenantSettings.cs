namespace Gatekeep.Modules.Tenancy.Contracts;

/// <summary>
/// The Tenant settings a sign-up reads (Story 4.6), as stored: the terms URL, or null; whether email verification is off,
/// which only a Dev Tenant may save and which counts only while the Tenant is Dev; and the default audience, an API
/// identifier, or null. Story 8.5 keeps them.
/// </summary>
public sealed record TenantSettings(string? TermsUrl, bool EmailVerificationOff, string? DefaultAudience)
{
    /// <summary>A Tenant's settings before any are saved: no terms URL, verification on, no default audience.</summary>
    public static TenantSettings Defaults { get; } = new(null, false, null);
}

/// <summary>
/// The Tenant settings as sign-up, sign-in and token issue read them (Stories 4.7 and 4.9): the terms URL, whether email
/// verification is off, already false unless the Tenant is Dev now, and the default audience. A default audience may
/// name an API since removed: the reader falls back as it would with none. From Story 6.1, whether the Tenant turned off
/// Hosted Login's Passkey offer after email verification.
/// </summary>
public sealed record TenantSignupSettings(string? TermsUrl, bool EmailVerificationOff, string? DefaultAudience, bool PasskeyPromptOff = false);

/// <summary>A Tenant settings save's input as the request gave it (Story 4.6): each part may be missing, and the save decides.</summary>
public sealed record TenantSettingsInput(string? TermsUrl, bool? EmailVerificationOff, string? DefaultAudience);

/// <summary>A Tenant's settings, its label and its status, as read with its row lock or without.</summary>
public sealed record TenantSettingsState(TenantSettings Settings, TenantLabel Label, TenantStatus Status);

/// <summary>The fields a Tenant settings save's errors name (Story 4.6): the request's own member names.</summary>
public static class TenantSettingsFields
{
    public const string TermsUrl = "termsUrl";
    public const string EmailVerificationOff = "emailVerificationOff";
    public const string DefaultAudience = "defaultAudience";

    public static IReadOnlyList<string> All { get; } = [TermsUrl, EmailVerificationOff, DefaultAudience];
}

/// <summary>The reasons a Tenant settings save's errors give (Story 4.6).</summary>
public static class TenantSettingsReasons
{
    /// <summary>Absent, or null, where it is needed.</summary>
    public const string Required = "required";

    /// <summary>Of the wrong form: a terms URL that isn't an absolute https URL with no userinfo, or a malformed identifier.</summary>
    public const string Invalid = "invalid";

    /// <summary>Longer than its limit.</summary>
    public const string TooLong = "too_long";

    /// <summary>Email verification turned off in a Tenant that isn't Dev.</summary>
    public const string DevOnly = "dev_only";

    /// <summary>A default audience that names none of the Tenant's APIs.</summary>
    public const string NotFound = "not_found";

    /// <summary>A default audience that names the built-in Management API.</summary>
    public const string BuiltIn = "built_in";

    public static IReadOnlyList<string> All { get; } = [Required, Invalid, TooLong, DevOnly, NotFound, BuiltIn];
}

/// <summary>One refused field of a Tenant settings save (Story 4.6): its name, why, and the rule's text. Never its value.</summary>
public sealed record TenantSettingsProblem(string Field, string Reason, string Detail);

/// <summary>A Tenant's MFA policy (Story 6.4, FR-25): whether sign-in needs a second factor.</summary>
public enum MfaPolicy
{
    /// <summary>No second factor is needed. The default.</summary>
    Never,

    /// <summary>Nothing completes sign-in until a second factor is verified (enforced from Stories 6.5, 6.7 and 6.12).</summary>
    Always,
}

/// <summary>
/// A Tenant's MFA settings (Story 6.4): the policy, and whether each Factor may be used, an authenticator app (TOTP) and a
/// roaming WebAuthn security key. Both off is valid: a user-verified Passkey satisfies Always on its own. From Story 6.9a,
/// whether the Tenant allows delayed email recovery for Passkey-only Users, as stored: it counts only under Never
/// (<see cref="EmailRecoveryEffective"/>).
/// </summary>
public sealed record TenantMfaSettings(MfaPolicy Policy, bool TotpAllowed, bool SecurityKeyAllowed, bool EmailRecoveryAllowed)
{
    /// <summary>
    /// Whether a Passkey-only User may recover by email (Story 6.9, FR-27): only under Never, and only when allowed. Under
    /// Always it is never offered, whatever is stored. Every reader decides on this, never on
    /// <see cref="EmailRecoveryAllowed"/>.
    /// </summary>
    public bool EmailRecoveryEffective => Policy == MfaPolicy.Never && EmailRecoveryAllowed;

    /// <summary>
    /// Whether going from <paramref name="stored"/> to <paramref name="requested"/> lowers the bar: the policy going from
    /// Always to Never, or email recovery becoming effective when it wasn't (Story 6.9a), which covers allowing it under
    /// Never and moving Always to Never with it allowed. Turning it off never lowers.
    /// </summary>
    public static bool Lowers(TenantMfaSettings stored, TenantMfaSettings requested)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(requested);
        return (stored.Policy == MfaPolicy.Always && requested.Policy == MfaPolicy.Never)
            || (!stored.EmailRecoveryEffective && requested.EmailRecoveryEffective);
    }
}

/// <summary>The stored spellings of <see cref="MfaPolicy"/>, which the Admin API uses too.</summary>
public static class MfaPolicyValues
{
    public const string Never = "never";
    public const string Always = "always";

    /// <summary>The stored spelling of <paramref name="policy"/>.</summary>
    public static string Stored(MfaPolicy policy) => policy switch
    {
        MfaPolicy.Never => Never,
        MfaPolicy.Always => Always,
        _ => throw new ArgumentOutOfRangeException(nameof(policy)),
    };

    /// <summary>Exactly one of the stored spellings, case-sensitive; anything else is false.</summary>
    public static bool TryParse(string? value, out MfaPolicy policy)
    {
        switch (value)
        {
            case Never:
                policy = MfaPolicy.Never;
                return true;
            case Always:
                policy = MfaPolicy.Always;
                return true;
            default:
                policy = MfaPolicy.Never;
                return false;
        }
    }
}

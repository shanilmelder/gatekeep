namespace Gatekeep.Tests.Isolation.CrossTenant;

/// <summary>How an FR-8 artifact type's cross-Tenant case stands.</summary>
public abstract record ArtifactCoverage
{
    /// <summary>Covered by the named test, which presents a Tenant A artifact at Tenant B and expects refusal.</summary>
    public static ArtifactCoverage Covered(string test) => new CoveredBy(test);

    /// <summary>Not built yet: the backlog story, by its sprint-status id (such as <c>2-10</c>), that builds it and adds its case.</summary>
    public static ArtifactCoverage Pending(string story) => new PendingOn(story);

    public sealed record CoveredBy(string Test) : ArtifactCoverage;

    public sealed record PendingOn(string Story) : ArtifactCoverage;
}

/// <summary>
/// Story 1.31 (FR-8, AD-9, AD-25): every artifact type FR-8 says one Tenant's can never be used at
/// another, each covered by a named test or pending on the story that builds it. Pending entries are
/// held to <c>sprint-status.yaml</c>: once that story is <c>done</c>, its entry must become
/// <see cref="ArtifactCoverage.Covered"/>, so the list can't go stale.
/// </summary>
public static class ArtifactRegistry
{
    /// <summary>FR-8's list, fixed: <see cref="ArtifactRegistryTests"/> fails when one is missing.</summary>
    public static readonly IReadOnlyList<string> Required =
    [
        "authorization code",
        "refresh token",
        "reset link",
        "email code",
        "verification link",
        "invite",
        "Passkey",
        "Recovery Code",
    ];

    public static readonly IReadOnlyDictionary<string, ArtifactCoverage> Types = new Dictionary<string, ArtifactCoverage>(StringComparer.Ordinal)
    {
        ["authorization code"] = ArtifactCoverage.Covered("AuthorizationCodeTests.Tenant_As_code_presented_at_Tenant_B_is_invalid_grant_and_refused_before_any_lookup"),
        ["refresh token"] = ArtifactCoverage.Covered("RefreshTokenTests.Tenant_As_refresh_token_presented_at_Tenant_B_is_invalid_grant_and_refused_before_any_lookup"),
        ["verification link"] = ArtifactCoverage.Covered("EmailVerificationTests.Tenant_As_verification_link_presented_at_Tenant_B_is_link_expired_and_refused_before_any_lookup"),
        ["reset link"] = ArtifactCoverage.Covered("PasswordResetTests.Tenant_As_reset_link_presented_at_Tenant_B_is_link_expired_and_refused_before_any_lookup"),
        ["Passkey"] = ArtifactCoverage.Covered("PasskeySignInTests.Tenant_As_passkey_presented_at_Tenant_B_is_refused"),
        // Story 6.8a: a Recovery Code at the MFA challenge; the Login entry (Story 6.8b) reuses the same keyed lookup.
        ["Recovery Code"] = ArtifactCoverage.Covered("MfaRecoveryCodeTests.Tenant_As_Recovery_Code_presented_at_Tenant_B_is_refused_and_stays_unused"),
        ["invite"] = ArtifactCoverage.Pending("8-3"),
        // Story 6.5a built the email code, for a first-Factor enrolment; Story 14.6 reuses it.
        ["email code"] = ArtifactCoverage.Covered("EmailCodeTests.Tenant_As_email_code_presented_at_Tenant_B_is_refused"),
    };

    /// <summary>
    /// A covered type's further kinds, each with its own cross-Tenant test, held to the same rule: the type must be covered,
    /// and each name a real test. Story 5.3's account setup link is a verification link in shape and page. Story 6.9b's email
    /// recovery links, offer, cancel and enrol, are sent from Forgot password as a reset link is, in its shape, and its
    /// <c>email_recovery</c> row is reached only through them.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, IReadOnlyList<string>> AlsoCovered = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
    {
        ["verification link"] = ["AccountSetupTests.Tenant_As_setup_link_presented_at_Tenant_B_is_link_expired_and_refused_before_any_lookup"],
        ["reset link"] = ["EmailRecoveryTests.Tenant_As_email_recovery_links_presented_at_Tenant_B_are_link_expired_and_change_nothing"],
    };
}

namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// A User's active password as a data export shows it (Story 5.8): the Connection it was made under and when it was made and
/// last changed, in UTC. Never its ID or its hash: the read selects neither.
/// </summary>
public sealed record UserExportPassword(Guid ConnectionId, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

/// <summary>
/// What Identity holds about one live User, for its data export (Story 5.8, FR-49): its ID, email, when its email was verified,
/// when it was created, when an Admin created it, when it was blocked, the terms URL it accepted and when, its active password's
/// metadata (null with none), and how many earlier passwords its history keeps. Times are in UTC; absent values are null.
/// Never a hash, link, code or other credential-equivalent value: the read selects none.
/// </summary>
public sealed record UserExportRecord(
    Guid Id,
    string? Email,
    DateTimeOffset? EmailVerifiedAt,
    DateTimeOffset CreatedAt,
    DateTimeOffset? CreatedByAdminAt,
    DateTimeOffset? BlockedAt,
    string? TermsAcceptedUrl,
    DateTimeOffset? TermsAcceptedAt,
    UserExportPassword? Password,
    long PasswordHistoryCount);

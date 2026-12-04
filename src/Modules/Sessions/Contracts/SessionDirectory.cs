namespace Gatekeep.Modules.Sessions.Contracts;

/// <summary>
/// One of a User's live Sessions as the User detail shows it (Story 5.2, FR-30): its row ID (Story 5.4: the public
/// <c>ses_</c> ID every Application already receives as <c>sid</c>, so an Admin can revoke that one), when it started, when
/// the User last authenticated in it, how (its <c>amr</c>, as stored), the Connection it was started through (null for none),
/// and when it expires, the earlier of its idle and absolute expiry. Times are in UTC. Never its identifier or the
/// identifier's hash: the read selects neither.
/// </summary>
public sealed record UserSessionEntry(
    Guid Id,
    DateTimeOffset StartedAt,
    DateTimeOffset AuthenticatedAt,
    IReadOnlyList<string> Methods,
    Guid? ConnectionId,
    DateTimeOffset ExpiresAt);

/// <summary>
/// A User's live Sessions, newest first, at most the limit asked for, whether more exist, and when the User last
/// authenticated: the latest <c>auth_time</c> of any of its Session rows, ended or expired ones included, or null when it
/// has none (Story 5.2).
/// </summary>
public sealed record UserSessionDirectory(IReadOnlyList<UserSessionEntry> Sessions, bool MoreSessions, DateTimeOffset? LastLoginAt);

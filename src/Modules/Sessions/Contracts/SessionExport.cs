namespace Gatekeep.Modules.Sessions.Contracts;

/// <summary>
/// One Token Family of a Session as a User's data export shows it (Story 5.8): the Application it was granted to (null with
/// none), its scopes as granted, its status as stored, and when it was created (null when unrecorded). Never its subject,
/// properties or any token: the read selects none.
/// </summary>
public sealed record SessionAuthorizationExport(Guid? ApplicationId, IReadOnlyList<string> Scopes, string Status, DateTimeOffset? CreatedAt);

/// <summary>
/// One of a User's Session rows, live or ended, as its data export shows it (Story 5.8, FR-49): its row ID (the public
/// <c>ses_</c> ID), when it started, when the User last authenticated in it, its methods as stored, its Connection (null for
/// none), its idle and absolute expiry, when and why it ended (null while it hasn't), and its Token Families, newest first.
/// Times are in UTC. Never its identifier or the identifier's hash.
/// </summary>
public sealed record UserSessionExport(
    Guid Id,
    DateTimeOffset StartedAt,
    DateTimeOffset AuthenticatedAt,
    IReadOnlyList<string> Methods,
    Guid? ConnectionId,
    DateTimeOffset IdleExpiresAt,
    DateTimeOffset AbsoluteExpiresAt,
    DateTimeOffset? EndedAt,
    string? EndReason,
    IReadOnlyList<SessionAuthorizationExport> Authorizations);

/// <summary>Where the next page of a User's exported Sessions starts: after this Session, newest first.</summary>
public sealed record UserSessionExportCursor(DateTimeOffset StartedAt, Guid Id);

/// <summary>A page of a User's exported Sessions, newest first, and where the next one starts, or null when this is the last.</summary>
public sealed record UserSessionExportPage(IReadOnlyList<UserSessionExport> Sessions, UserSessionExportCursor? Next);

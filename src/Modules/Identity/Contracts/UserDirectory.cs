namespace Gatekeep.Modules.Identity.Contracts;

/// <summary>
/// One field a Users search filters by (Story 5.1, FR-30): at most one of them is set, and none lists every User. An email
/// matches exactly, ignoring case; a User matches by ID; a Connection matches the Users holding a password credential made
/// under it; a verification state matches Users whose email is (true) or isn't (false) verified.
/// </summary>
public sealed record UserDirectoryFilter(
    string? Email = null,
    Guid? UserId = null,
    Guid? ConnectionId = null,
    bool? Verified = null)
{
    /// <summary>No filter: every User of the Tenant.</summary>
    public static UserDirectoryFilter None { get; } = new();
}

/// <summary>
/// A User as the Users list shows it (Story 5.1): its ID, its email (null when it has none), the Connection of a password
/// credential it holds (null with none), whether its email is verified, and when it was created, in UTC. Never a credential,
/// hash, Session or token: the read selects none.
/// </summary>
public sealed record UserDirectoryEntry(Guid Id, string? Email, Guid? ConnectionId, bool Verified, DateTimeOffset CreatedAt);

/// <summary>One page of Users, newest first, and the last one's ID when an older page follows, else null.</summary>
public sealed record UserDirectoryPage(IReadOnlyList<UserDirectoryEntry> Users, Guid? NextAfter);

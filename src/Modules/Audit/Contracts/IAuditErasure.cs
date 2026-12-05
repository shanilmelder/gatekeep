using Gatekeep.Kernel.Persistence;

namespace Gatekeep.Modules.Audit.Contracts;

/// <summary>
/// Erases the personal detail a Tenant's Log holds about one User (Story 5.9, FR-49, NFR-14, AD-30). Runs as
/// <c>gk_worker</c>, which may delete <c>audit_detail</c> rows, in the caller's Tenant scope and transaction. It deletes
/// detail rows only: never an <c>audit_event</c> row, so the envelope and the hash chain, which detail is outside of, stay
/// exactly as they were.
/// </summary>
public interface IAuditErasure
{
    /// <summary>
    /// Deletes the context Tenant's <c>audit_detail</c> rows about <paramref name="userId"/>: those of every event whose Actor
    /// is that User, or whose target is that User, and, when <paramref name="email"/> is given, those whose email equals it,
    /// compared case-insensitively, which also finds an anonymous attempt that named the person only by address. Idempotent:
    /// a rerun deletes only what is left.
    /// </summary>
    /// <exception cref="InvalidOperationException"><paramref name="context"/> isn't in a Tenant scope.</exception>
    /// <returns>How many detail rows were deleted.</returns>
    [StateChanging]
    Task<int> EraseUserDetailAsync(CommandContext context, Guid userId, string? email, CancellationToken cancellationToken);
}

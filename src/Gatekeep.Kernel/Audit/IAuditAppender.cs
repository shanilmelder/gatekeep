using Gatekeep.Kernel.Persistence;

namespace Gatekeep.Kernel.Audit;

/// <summary>
/// Writes an event in the command's own transaction, so the state change and its
/// event commit or roll back together (AD-16, AD-28).
/// </summary>
public interface IAuditAppender
{
    [StateChanging]
    Task AppendAsync(
        CommandContext context,
        AuditEvent auditEvent,
        AuditDetail? detail,
        CancellationToken cancellationToken);

    /// <summary>
    /// Writes each of <paramref name="auditEvents"/>, none with a detail, in one statement in the command's own transaction
    /// (Story 5.7), in their order: the same rows as one <see cref="AppendAsync"/> each, without a round-trip per event. An
    /// empty list writes nothing.
    /// </summary>
    [StateChanging]
    Task AppendManyAsync(
        CommandContext context,
        IReadOnlyList<AuditEvent> auditEvents,
        CancellationToken cancellationToken);
}

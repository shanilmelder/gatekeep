using System.Text.Json.Nodes;
using Gatekeep.Kernel.Audit;
using Gatekeep.Modules.Audit.Adapters;
using Gatekeep.Modules.Audit.Core;

namespace Gatekeep.Modules.Audit.Contracts;

/// <summary>What a composition root uses to wire the Kernel <see cref="IAuditAppender"/> port, and to seal chains.</summary>
public static class AuditContract
{
    public static IAuditAppender CreateAppender() => new AuditAppender();

    /// <summary>The chain sealer (AD-16). It must run as <c>gk_sealer</c>, the only role that may set seal columns.</summary>
    public static IAuditSealer CreateSealer() => new AuditSealer();

    /// <summary>Retention cuts and purges (AD-16). It must run as <c>gk_retention</c>, the only role that may delete events.</summary>
    public static IAuditRetention CreateRetention() => new AuditRetention();

    /// <summary>
    /// A User's Log detail erasure (Story 5.9). It deletes <c>audit_detail</c> rows only, never an event, in the caller's
    /// Tenant scope: <c>gk_worker</c> runs it.
    /// </summary>
    public static IAuditErasure CreateErasure() => new AuditErasure();

    /// <summary>
    /// What the off-server ship loop reads and records per chain (AD-17, Story 7.2). It must run as <c>gk_sealer</c>, the only
    /// role holding anything on <c>audit_shipment</c>.
    /// </summary>
    public static IAuditShipping CreateShipping() => new AuditShipping();

    /// <summary>
    /// One shipped event of an <c>audit_segment</c> record: exactly the canonical envelope's members, plus <c>prev_hash</c>
    /// (null at genesis) and <c>hash</c> as lower-case hex, so its hash recomputes from the record alone.
    /// </summary>
    public static JsonObject ShippedEvent(ShippedRow row) => AuditShipping.ShippedEvent(row);

    /// <summary>The chain verifier (AD-16, FR-40). It only reads: <c>gk_cli</c> runs it.</summary>
    public static IAuditVerifier CreateVerifier() => new AuditVerifier();

    /// <summary>A Tenant's Log search (Story 7.4). It only reads, in the caller's Tenant scope: <c>gk_admin</c> runs it.</summary>
    public static ITenantLogSearch CreateLogSearch() => new TenantLogSearch();

    /// <summary>One event of a Tenant's Log, opened (Story 7.5). It only reads, in the caller's Tenant scope: <c>gk_admin</c> runs it.</summary>
    public static ITenantLogEventReader CreateLogEventReader() => new TenantLogEventReader();

    /// <summary>The Deployment Log's search and open read (Story 7.7). It only reads, in a Deployment scope: <c>gk_admin</c> runs it.</summary>
    public static IDeploymentLogReader CreateDeploymentLogReader() => new DeploymentLogReader();

    /// <summary>
    /// RFC 8785 JSON for one flat object of string, integer and null values.
    /// </summary>
    /// <exception cref="ArgumentException">A name repeats, a value has another type, an integer
    /// is outside the I-JSON range, or a string holds a lone surrogate.</exception>
    public static string CanonicalJson(IEnumerable<KeyValuePair<string, object?>> members) =>
        Core.CanonicalJson.Write(members);

    /// <summary>The canonical envelope a row's hash is taken over.</summary>
    public static string CanonicalEnvelope(ChainEnvelope envelope) => ChainHash.CanonicalEnvelope(envelope);

    /// <summary>
    /// <c>SHA-256(prev_hash || canonical envelope)</c>. <paramref name="previousHash"/> is null
    /// for the genesis row only. Verification recomputes each row with this.
    /// </summary>
    public static byte[] ChainHashOf(byte[]? previousHash, ChainEnvelope envelope) =>
        ChainHash.Compute(previousHash, envelope);
}

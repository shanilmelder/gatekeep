using Gatekeep.Kernel.Audit;

namespace Gatekeep.Modules.Tenancy.Contracts;

/// <summary>
/// The audit events Tenancy's flows write. Codes are a public contract, published in
/// <c>docs/audit-events.md</c>: removing or renaming one is a contract break. None holds a
/// Tenant's name, subdomain or host.
/// </summary>
public static class TenancyEvents
{
    /// <summary>
    /// Written on the Deployment chain by Tenant creation (Story 1.27), in the transaction that
    /// inserts the Tenant, its host, its creator's Owner role and its creation Operation. The Actor
    /// is the Admin; the target the Tenant.
    /// </summary>
    public static readonly AuditEventDefinition TenantCreated = new(
        new AuditTypeCode("tenancy.tenant.created"),
        "A Deployment Owner created a Tenant and became its Tenant Owner, and its creation Operation started. Names the Tenant only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the new Tenant's own chain, with a <c>system</c> Actor, in the transaction that
    /// marks its creation Operation succeeded, inserts its settings and makes it active.
    /// </summary>
    public static readonly AuditEventDefinition TenantActivated = new(
        new AuditTypeCode("tenancy.tenant.activated"),
        "A Tenant's creation Operation succeeded: its settings exist and its Tenant Subdomain now resolves.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Tenant's own chain by a label change other than removing Prod (Story 1.28),
    /// in the transaction that writes the label. The Actor is the Admin; the target the Tenant.
    /// </summary>
    public static readonly AuditEventDefinition LabelChanged = new(
        new AuditTypeCode("tenancy.tenant.label_changed"),
        "A Tenant Owner changed a Tenant's environment label, other than removing Prod. Names the Tenant only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Tenant's own chain when a Tenant Owner removes its Prod label (Story 1.28),
    /// after a fresh WebAuthn assertion, in the transaction that writes the label. The Actor is the
    /// Admin; the target the Tenant.
    /// </summary>
    public static readonly AuditEventDefinition ProdLabelRemoved = new(
        new AuditTypeCode("tenancy.tenant.prod_label_removed"),
        "A Tenant Owner removed a Tenant's Prod label after a fresh WebAuthn assertion. No setting changed with it.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Deployment chain by a Tenant deletion's start (Story 1.29), in the transaction
    /// that sets the Tenant deleting, removes every Tenant Role in it and starts its deletion
    /// Operation. The Actor is the Admin; the target the Tenant.
    /// </summary>
    public static readonly AuditEventDefinition DeletionStarted = new(
        new AuditTypeCode("tenancy.tenant.deletion_started"),
        "A Deployment Owner deleted a Tenant after typing its Tenant Subdomain and a fresh WebAuthn assertion: its host stops resolving, its roles end, its deletion Operation starts. Names the Tenant only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the deleted Tenant's own chain, with a <c>system</c> Actor and the Tenant as target,
    /// in the transaction that marks its deletion Operation succeeded and the Tenant deleted (Story
    /// 1.29). It is the chain's last event: its purge is due once this is past retention.
    /// </summary>
    public static readonly AuditEventDefinition TenantDeleted = new(
        new AuditTypeCode("tenancy.tenant.deleted"),
        "A Tenant's deletion Operation succeeded: every module's Tenant data is purged and its keys are destroyed. Its Logs are kept until their retention ends.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Tenant's own chain when an Editor, Owner or machine client changes its terms URL, its default
    /// audience or, in a Dev Tenant, whether email verification is off (Story 4.6), in the transaction that writes them.
    /// A save that changes nothing writes none. The Actor is the Admin; the target the Tenant.
    /// </summary>
    public static readonly AuditEventDefinition SettingsUpdated = new(
        new AuditTypeCode("tenancy.tenant.settings_updated"),
        "A Tenant's terms URL, default audience, Dev-only email verification or Passkey offer setting was changed. Records no value.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Tenant's own chain when a Tenant Owner changes its MFA policy, allowed Factors (Story 6.4) or email
    /// recovery switch (Story 6.9a) other than by lowering, in the transaction that writes them. A save that changes nothing
    /// writes none. The Actor is the Admin; the target the Tenant.
    /// </summary>
    public static readonly AuditEventDefinition MfaPolicyUpdated = new(
        new AuditTypeCode("tenancy.tenant.mfa_policy_updated"),
        "A Tenant Owner raised a Tenant's MFA policy or changed its allowed Factors or email recovery, without lowering it. Records no value.",
        AuditOutcome.Success);

    /// <summary>
    /// Written on the Tenant's own chain when a Tenant Owner lowers its MFA policy from Always to Never (Story 6.4), or makes
    /// email recovery effective, allowing it under Never or moving to Never with it allowed (Story 6.9a), after a fresh
    /// WebAuthn assertion, in the transaction that writes it, whatever happens to the Factors with it. The Actor is the
    /// Admin; the target the Tenant. Story 11.1 raises its Security Alert from it.
    /// </summary>
    public static readonly AuditEventDefinition MfaPolicyLowered = new(
        new AuditTypeCode("tenancy.tenant.mfa_policy_lowered"),
        "A Tenant Owner lowered a Tenant's MFA policy to Never or allowed email recovery under Never, after a fresh WebAuthn assertion. Records no value.",
        AuditOutcome.Success);
}

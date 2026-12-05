using Gatekeep.Kernel.Audit;

namespace Gatekeep.Modules.Directory.Contracts;

/// <summary>
/// The audit events Directory writes. Codes are a public contract, published in
/// <c>docs/audit-events.md</c>: removing or renaming one is a contract break.
/// </summary>
public static class DirectoryEvents
{
    /// <summary>Written when an Application is created, by an Admin or the System. The target is the Application.</summary>
    public static readonly AuditEventDefinition ApplicationCreated = new(
        new AuditTypeCode("directory.application.created"),
        "An Application was created. Names the Application only: no client secret is created with it, and any secret is stored only as its hash.",
        AuditOutcome.Success);

    /// <summary>Written when an Admin changes an Application's URLs or grants (Story 3.2). The target is the Application.</summary>
    public static readonly AuditEventDefinition ApplicationUpdated = new(
        new AuditTypeCode("directory.application.updated"),
        "An Application's callback, logout or web origin URLs or its grant types were changed. Names the Application only, never a URL. A save that changes nothing writes no event.",
        AuditOutcome.Success);

    /// <summary>
    /// Written with <see cref="ApplicationUpdated"/> when a Prod Tenant's Application gains a callback URL
    /// (Story 3.2, FR-46). Story 11.1 raises the "Prod callback added" Security Alert from it. The target is the Application.
    /// </summary>
    public static readonly AuditEventDefinition ApplicationProdCallbackAdded = new(
        new AuditTypeCode("directory.application.prod_callback_added"),
        "A callback URL was added to an Application in a Prod Tenant, after a fresh assertion. Names the Application only, never the URL.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Editor, Owner or machine client deletes an Application (Story 3.5, FR-11), with the
    /// <c>sessions.access.revoked</c> of its refresh tokens and grants. The target is the Application.
    /// </summary>
    public static readonly AuditEventDefinition ApplicationDeleted = new(
        new AuditTypeCode("directory.application.deleted"),
        "An Application was deleted: hidden at once, its secrets, refresh tokens and grants revoked. Access tokens it holds stay valid until they expire. Names the Application only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Tenant Owner creates an Application's client secret while it holds no current one
    /// (Story 3.3, FR-12). The target is the Application.
    /// </summary>
    public static readonly AuditEventDefinition ClientSecretCreated = new(
        new AuditTypeCode("directory.client_secret.created"),
        "A client secret was created for an Application. Names the Application only: the secret is shown once to its creator and stored only as its hash.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Tenant Owner rotates an Application's client secret (Story 3.3, FR-12): a new secret is
    /// created and the current one keeps working for the fixed overlap. The target is the Application.
    /// </summary>
    public static readonly AuditEventDefinition ClientSecretRotated = new(
        new AuditTypeCode("directory.client_secret.rotated"),
        "An Application's client secret was rotated: a new secret was created, and the old one stays valid for 24 hours unless ended sooner. Names the Application only, never a secret.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Tenant Owner revokes one of an Application's live client secrets, or ends a rotated-out
    /// secret's overlap now (Story 3.3, FR-12). It stops working at once. The target is the Application.
    /// </summary>
    public static readonly AuditEventDefinition ClientSecretRevoked = new(
        new AuditTypeCode("directory.client_secret.revoked"),
        "One of an Application's client secrets was revoked, or a rotated-out secret was ended early: it is refused at once. Names the Application only, never a secret.",
        AuditOutcome.Success);

    /// <summary>Written when an Editor, Owner or machine client creates an API (Story 3.6, FR-16). The target is the API.</summary>
    public static readonly AuditEventDefinition ApiCreated = new(
        new AuditTypeCode("directory.api.created"),
        "An API was created with its identifier, which can't be changed. Names the API only.",
        AuditOutcome.Success);

    /// <summary>Written when an API's offline access, RBAC or token lifetimes change (Story 3.6). The target is the API.</summary>
    public static readonly AuditEventDefinition ApiUpdated = new(
        new AuditTypeCode("directory.api.updated"),
        "An API's offline access, RBAC or token lifetimes were changed. Names the API only. A save that changes nothing writes no event.",
        AuditOutcome.Success);

    /// <summary>Written when a Permission is added to an API (Story 3.6). The target is the API.</summary>
    public static readonly AuditEventDefinition ApiPermissionAdded = new(
        new AuditTypeCode("directory.api.permission_added"),
        "A Permission was added to an API. Names the API only.",
        AuditOutcome.Success);

    /// <summary>Written when a Permission is removed from an API (Story 3.6). The target is the API.</summary>
    public static readonly AuditEventDefinition ApiPermissionRemoved = new(
        new AuditTypeCode("directory.api.permission_removed"),
        "A Permission was removed from an API. Names the API only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Editor, Owner or machine client changes the Permissions of an API granted to a machine-to-machine
    /// Application (Story 3.7, FR-16). A save that changes nothing writes no event. The target is the API.
    /// </summary>
    public static readonly AuditEventDefinition ApiGrantUpdated = new(
        new AuditTypeCode("directory.api.grant_updated"),
        "The Permissions of an API granted to a machine-to-machine Application were changed. The next token it gets carries only those. Names the API only. A save that changes nothing writes no event.",
        AuditOutcome.Success);

    /// <summary>Written when a machine-to-machine Application's grant on an API is removed (Story 3.7). The target is the API.</summary>
    public static readonly AuditEventDefinition ApiGrantRemoved = new(
        new AuditTypeCode("directory.api.grant_removed"),
        "A machine-to-machine Application's authorization on an API was removed: its next token for the API carries no Permission. Names the API only. Removing a grant that doesn't exist writes no event.",
        AuditOutcome.Success);

    /// <summary>Written when an Editor, Owner or machine client creates a Role (Story 5.6, FR-32). The target is the Role.</summary>
    public static readonly AuditEventDefinition RoleCreated = new(
        new AuditTypeCode("directory.role.created"),
        "A Role was created. Names the Role only.",
        AuditOutcome.Success);

    /// <summary>Written when a Role's name or description changes (Story 5.6). A save that changes nothing writes no event. The target is the Role.</summary>
    public static readonly AuditEventDefinition RoleUpdated = new(
        new AuditTypeCode("directory.role.updated"),
        "A Role's name or description was changed. Names the Role only. A save that changes nothing writes no event.",
        AuditOutcome.Success);

    /// <summary>Written when a Role is deleted, with every Permission it held (Story 5.6). The target is the Role.</summary>
    public static readonly AuditEventDefinition RoleDeleted = new(
        new AuditTypeCode("directory.role.deleted"),
        "A Role was deleted, with every Permission it held. Names the Role only.",
        AuditOutcome.Success);

    /// <summary>Written when one of an API's Permissions is added to a Role (Story 5.6). The target is the Role.</summary>
    public static readonly AuditEventDefinition RolePermissionAdded = new(
        new AuditTypeCode("directory.role.permission_added"),
        "One of an API's Permissions was added to a Role. Names the Role only.",
        AuditOutcome.Success);

    /// <summary>Written when a Permission is removed from a Role (Story 5.6). The target is the Role.</summary>
    public static readonly AuditEventDefinition RolePermissionRemoved = new(
        new AuditTypeCode("directory.role.permission_removed"),
        "A Permission was removed from a Role, or from its API while the Role held it. Names the Role only.",
        AuditOutcome.Success);

    /// <summary>Written when an Editor, Owner or machine client assigns a Role to a User (Story 5.7, FR-32). The target is the User.</summary>
    public static readonly AuditEventDefinition UserRoleAssigned = new(
        new AuditTypeCode("directory.user.role_assigned"),
        "A Role was assigned to a User: their next token for an API with RBAC on carries its Permissions. Names the User only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Role is removed from a User (Story 5.7), by an Admin's removal or, once per User holding it, by the
    /// Role's deletion, with the same Actor. The target is the User.
    /// </summary>
    public static readonly AuditEventDefinition UserRoleRemoved = new(
        new AuditTypeCode("directory.user.role_removed"),
        "A Role was removed from a User, or deleted while the User held it: their next token or refresh no longer carries its Permissions. Names the User only.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Editor, Owner or machine client turns sign-up on or off for the Tenant's database Connection (Story
    /// 4.6, FR-17). A save that changes nothing writes no event. The target is the Tenant, which has exactly one.
    /// </summary>
    public static readonly AuditEventDefinition ConnectionUpdated = new(
        new AuditTypeCode("directory.connection.updated"),
        "Sign-up was turned on or off for the Tenant's database Connection. Records no value. A save that changes nothing writes no event.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when a Tenant Owner or machine client changes the database Connection's password policy (Story 4.6, FR-18).
    /// A save that changes nothing writes no event. The target is the Tenant.
    /// </summary>
    public static readonly AuditEventDefinition ConnectionPasswordPolicyUpdated = new(
        new AuditTypeCode("directory.connection.password_policy_updated"),
        "The password policy of the Tenant's database Connection was changed. Records no value. A save that changes nothing writes no event.",
        AuditOutcome.Success);

    /// <summary>
    /// Written when an Editor, Owner or machine client turns a Connection on or off for one Application (Story 4.12, FR-14).
    /// A toggle that changes nothing writes no event. The target is the Application.
    /// </summary>
    public static readonly AuditEventDefinition ApplicationConnectionUpdated = new(
        new AuditTypeCode("directory.application_connection.updated"),
        "A Connection was turned on or off for an Application. Names the Application only and records no value. A toggle that changes nothing writes no event.",
        AuditOutcome.Success);
}

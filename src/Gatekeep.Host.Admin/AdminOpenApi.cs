using System.Text.Json.Nodes;
using Gatekeep.Modules.Admins.Contracts;
using Gatekeep.Modules.Management.Contracts;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;

namespace Gatekeep.Host.Admin;

/// <summary>
/// The v1 OpenAPI document (Story 1.21), generated at build time from the mapped endpoints and
/// committed as <c>docs/api/openapi-v1.json</c>, which <c>packages/api-client</c> is generated
/// from. It names the Admin Session cookie and the CSRF header each operation needs, and the
/// problem responses. It is never served.
/// </summary>
internal static class AdminOpenApi
{
    private const string SessionScheme = "adminSession";

    private const string CsrfScheme = "csrf";

    public static IServiceCollection AddAdminOpenApi(this IServiceCollection services) =>
        services.AddOpenApi("v1", options =>
        {
            options.AddDocumentTransformer(static (document, _, _) =>
            {
                document.Info = new OpenApiInfo
                {
                    Title = "Gatekeep Admin API",
                    Version = "v1",
                    Description =
                        "The Admin Dashboard's API on Host.Admin: the Deployment surface under /api/v1/deployment and the Tenant " +
                        "surface under /api/v1/tenants/{tenantId}, whose Tenant comes from that path segment only. Every endpoint but " +
                        "the bootstrap claim and Admin sign-in needs the __Host-gk-admin Session cookie; every state-changing one also " +
                        "needs the exact Admin Origin and the Session's X-Gatekeep-CSRF token. The claim and sign-in need the exact " +
                        "Admin Origin only. Each operation's x-gatekeep-access names its one access declaration: a capability from the " +
                        "capability table, self-service, or sessionless. A refusal's body is only a fixed code and the trace ID.",
                };

                // The stand-in server's address isn't part of the contract.
                document.Servers = [];

                document.Components ??= new OpenApiComponents();
                document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
                document.Components.SecuritySchemes[SessionScheme] = new OpenApiSecurityScheme
                {
                    Type = SecuritySchemeType.ApiKey,
                    In = ParameterLocation.Cookie,
                    Name = AdminRequestChecks.SessionCookie,
                    Description = "The Admin Session: Secure, HttpOnly, SameSite=Strict, host-only. 30 minutes idle, 8 hours absolute.",
                };
                document.Components.SecuritySchemes[CsrfScheme] = new OpenApiSecurityScheme
                {
                    Type = SecuritySchemeType.ApiKey,
                    In = ParameterLocation.Header,
                    Name = AdminRequestChecks.CsrfHeader,
                    Description = "The Session's CSRF token, from the claim or GET /api/v1/deployment/session. Required on state-changing requests.",
                };

                return Task.CompletedTask;
            });

            // Closed sets: the Session kinds, and the codes a problem body can carry.
            options.AddSchemaTransformer(static (schema, context, _) =>
            {
                var type = context.JsonTypeInfo.Type;
                if (type == typeof(AdminSessionResponse))
                {
                    Enumerate(schema, "kind", ["setup", "full", "recovery"]);
                }
                else if (type == typeof(AdminCredentialResponse))
                {
                    Enumerate(schema, "kind", ["passkey", "securityKey"]);
                    if (schema.Properties?.TryGetValue("id", out var id) == true && id is OpenApiSchema idSchema)
                    {
                        idSchema.Pattern = "^acr_[a-z2-7]{25}[aeimquy4]$";
                    }
                }
                else if (type == typeof(Gatekeep.Kernel.Secrets.RevealOnce<string>)
                    && context.JsonPropertyInfo?.DeclaringType == typeof(ApplicationSecretCreatedResponse))
                {
                    // A client secret (Story 3.3): its own schema, not the Recovery Code's shared one.
                    schema.Type = JsonSchemaType.String;
                    schema.Pattern = ClientSecretPattern;
                    schema.Description = ClientSecretDescription;
                }
                else if (type == typeof(Gatekeep.Kernel.Secrets.RevealOnce<string>))
                {
                    // Its converter writes the value itself: an Admin Recovery Code here.
                    schema.Type = JsonSchemaType.String;
                    schema.Pattern = "^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$";
                    schema.Description = "Shown in this response only, never stored and never shown again.";
                }
                else if (type == typeof(CredentialCreationOptionsResponse))
                {
                    Enumerate(schema, "attestation", ["none"]);
                }
                else if (type == typeof(RegistrationAuthenticatorSelection))
                {
                    Enumerate(schema, "residentKey", ["required"]);
                    Enumerate(schema, "userVerification", ["required"]);
                }
                else if (type == typeof(AdminSignInOptionsResponse))
                {
                    Enumerate(schema, "userVerification", ["required"]);

                    // Always empty: no credential ID goes to a caller who hasn't signed in.
                    if (schema.Properties?.TryGetValue("allowCredentials", out var allowed) == true && allowed is OpenApiSchema list)
                    {
                        list.MaxItems = 0;
                    }
                }
                else if (type == typeof(RegistrationPublicKeyParameter) || type == typeof(RegistrationExcludedCredential)
                    || type == typeof(CredentialRegistrationRequest) || type == typeof(AdminSignInRequest))
                {
                    Enumerate(schema, "type", ["public-key"]);
                }
                else if (type == typeof(CreateTenantRequest))
                {
                    Enumerate(schema, "label", TenantsApi.Labels);
                    Bound(schema, "subdomain", pattern: "^[a-z0-9-]{3,63}$", maxLength: 63);
                    Bound(schema, "name", pattern: null, maxLength: 100);
                }
                else if (type == typeof(TenantResponse))
                {
                    Enumerate(schema, "label", TenantsApi.Labels);
                    Enumerate(schema, "status", TenantsApi.TenantStatuses);
                    Bound(schema, "id", TenantIdPattern, maxLength: null);
                }
                else if (type == typeof(TenantCreation))
                {
                    Enumerate(schema, "status", TenantsApi.CreationStatuses);
                    Bound(schema, "operationId", OperationIdPattern, maxLength: null);
                }
                else if (type == typeof(TenantListResponse))
                {
                    Bound(schema, "nextCursor", TenantIdPattern, maxLength: null);
                }
                else if (type == typeof(AdminTenantResponse))
                {
                    Enumerate(schema, "label", TenantsApi.Labels);
                    Bound(schema, "id", TenantIdPattern, maxLength: null);
                }
                else if (type == typeof(SetTenantMfaSettingsRequest) || type == typeof(TenantMfaSettingsResponse))
                {
                    Enumerate(schema, "policy", TenantSettingsApi.MfaPolicies);
                }
                else if (type == typeof(SetTenantLabelRequest))
                {
                    Enumerate(schema, "label", TenantsApi.Labels);
                }
                else if (type == typeof(TenantLabelResponse))
                {
                    Enumerate(schema, "label", TenantsApi.Labels);
                    Enumerate(schema, "status", TenantsApi.LabelStatuses);
                }
                else if (type == typeof(TenantDeletion))
                {
                    Enumerate(schema, "status", TenantsApi.CreationStatuses);
                    Bound(schema, "operationId", OperationIdPattern, maxLength: null);
                }
                else if (type == typeof(OperationResponse))
                {
                    Enumerate(schema, "status", TenantsApi.OperationStatuses);
                    Bound(schema, "id", OperationIdPattern, maxLength: null);
                    Bound(schema, "tenantId", TenantIdPattern, maxLength: null);
                }
                else if (type == typeof(OperationStepResponse))
                {
                    Enumerate(schema, "status", TenantsApi.StepStatuses);
                    Bound(schema, "tenantId", TenantIdPattern, maxLength: null);
                }
                else if (type == typeof(TenantLogEventResponse))
                {
                    Bound(schema, "id", EventIdPattern, maxLength: null);
                    Bound(schema, "type", TypeCodePattern, maxLength: 128);
                }
                else if (type == typeof(TenantLogEventDetailResponse) || type == typeof(TenantLogRawResponse))
                {
                    Bound(schema, "id", EventIdPattern, maxLength: null);
                    Bound(schema, "type", TypeCodePattern, maxLength: 128);
                }
                else if (type == typeof(TenantLogSealResponse))
                {
                    Bound(schema, "prevHash", HashPattern, maxLength: null);
                    Bound(schema, "hash", HashPattern, maxLength: null);
                }
                else if (type == typeof(TenantLogsResponse))
                {
                    Bound(schema, "nextCursor", EventIdPattern, maxLength: null);
                }
                else if (type == typeof(LogReference))
                {
                    Enumerate(schema, "kind", TenantLogsApi.ReferenceKinds);
                }
                else if (type == typeof(CreateApplicationRequest))
                {
                    Enumerate(schema, "type", ApplicationsApi.Types);
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxApplicationNameLength);
                }
                else if (type == typeof(ApplicationResponse))
                {
                    Enumerate(schema, "type", ApplicationsApi.Types);
                    Bound(schema, "id", ApplicationIdPattern, maxLength: null);
                    Bound(schema, "clientId", ApplicationIdPattern, maxLength: null);
                    EnumerateItems(schema, "grantTypes", ApplicationsApi.GrantTypes);
                    foreach (var urls in new[] { "callbackUrls", "logoutUrls", "webOrigins" })
                    {
                        BoundItems(schema, urls, ManagementContract.MaxApplicationUrls, ManagementContract.MaxApplicationUrlLength);
                    }
                }
                else if (type == typeof(ApplicationSettingsRequest))
                {
                    // Feedback for clients: the server decides each line and reports what it refuses.
                    EnumerateItems(schema, "grantTypes", ApplicationsApi.GrantTypes);
                }
                else if (type == typeof(ApiProblemError))
                {
                    Enumerate(
                        schema,
                        "field",
                        [.. ManagementContract.ApplicationSettingsFields.Concat(ManagementContract.ApplicationLifetimeFields).Concat(ManagementContract.ApiFields)
                            .Concat(ManagementContract.EmailProviderFields).Concat(ManagementContract.ConnectionFields)
                            .Concat(ManagementContract.UserFields).Concat(ManagementContract.RoleFields).Concat(ManagementContract.UserRoleFields)
                            .Distinct(StringComparer.Ordinal)]);
                    Enumerate(
                        schema,
                        "reason",
                        [.. ManagementContract.ApplicationSettingsReasons.Concat(ManagementContract.ApplicationLifetimeReasons).Concat(ManagementContract.ApiReasons)
                            .Concat(ManagementContract.EmailProviderReasons).Concat(ManagementContract.ConnectionReasons)
                            .Concat(ManagementContract.UserReasons).Concat(ManagementContract.RoleReasons).Distinct(StringComparer.Ordinal)]);
                }
                else if (type == typeof(SetPasswordPolicyRequest) || type == typeof(PasswordPolicyResponse))
                {
                    // Feedback for clients: the server decides each field and names each one it refuses (Story 4.6).
                    Enumerate(schema, "strength", ManagementContract.PasswordStrengths);
                    Range(schema, "minLength", ManagementContract.PasswordMinimumLengthFloor, ManagementContract.PasswordMinimumLengthCeiling);
                    Range(schema, "historyCount", 0, ManagementContract.PasswordHistoryMaximum);
                }
                else if (type == typeof(DatabaseConnectionResponse))
                {
                    Enumerate(schema, "kind", ["database"]);
                }
                else if (type == typeof(ApplicationConnectionResponse))
                {
                    // Story 4.12: in v1 a Connection's ID is its kind, and the one kind is database.
                    Enumerate(schema, "kind", ["database"]);
                    Enumerate(schema, "connectionId", ["database"]);
                }
                else if (type == typeof(ConnectionApplicationResponse))
                {
                    Enumerate(schema, "type", ApplicationsApi.Types);
                    Bound(schema, "id", ApplicationIdPattern, maxLength: null);
                }
                else if (type == typeof(SetTenantSettingsRequest) || type == typeof(TenantSettingsResponse))
                {
                    Bound(schema, "termsUrl", pattern: "^https://", maxLength: ManagementContract.MaxTermsUrlLength);
                    Bound(schema, "defaultAudience", pattern: null, maxLength: ManagementContract.MaxApiIdentifierLength);
                }
                else if (type == typeof(SetEmailProviderRequest))
                {
                    // Feedback for clients: the server decides each field and names each one it refuses (Story 4.4).
                    Enumerate(schema, "kind", ManagementContract.EmailProviderKinds);
                    Bound(schema, "fromAddress", pattern: null, maxLength: Gatekeep.Kernel.Limits.SecurityLimits.MaxEmailLength);
                    Bound(schema, "fromName", pattern: null, maxLength: Gatekeep.Kernel.Limits.SecurityLimits.MaxEmailFromNameLength);
                    Bound(schema, "secret", pattern: null, maxLength: Gatekeep.Kernel.Limits.SecurityLimits.MaxEmailProviderSecretLength);
                    schema.Properties ??= new Dictionary<string, IOpenApiSchema>();
                    schema.Properties["settings"] = EmailProviderSettingsSchema();
                }
                else if (type == typeof(EmailProviderResponse))
                {
                    Enumerate(schema, "kind", ManagementContract.EmailProviderKinds);
                }
                else if (type == typeof(EmailProviderSettings))
                {
                    Enumerate(schema, "tls", EmailProviderTls);
                }
                else if (type == typeof(CreateApiRequest))
                {
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxApiNameLength);
                    Bound(schema, "identifier", pattern: null, maxLength: ManagementContract.MaxApiIdentifierLength);
                }
                else if (type == typeof(AddApiPermissionRequest) || type == typeof(ApiPermissionResponse))
                {
                    Bound(schema, "value", PermissionPattern, maxLength: null);
                    Bound(schema, "description", pattern: null, maxLength: ManagementContract.MaxPermissionDescriptionLength);
                }
                else if (type == typeof(ApiResourceResponse))
                {
                    Bound(schema, "id", ApiIdPattern, maxLength: null);
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxApiNameLength);
                    Bound(schema, "identifier", pattern: null, maxLength: ManagementContract.MaxApiIdentifierLength);
                }
                else if (type == typeof(ApiResourceDetailResponse))
                {
                    if (schema.Properties?.TryGetValue("permissions", out var permissions) == true && permissions is OpenApiSchema array)
                    {
                        array.MaxItems = ManagementContract.MaxPermissionsPerApi;
                    }
                }
                else if (type == typeof(SetApiGrantRequest))
                {
                    // Feedback for clients: the server decides each value and names each one it refuses (Story 3.7).
                    if (schema.Properties?.TryGetValue("permissions", out var values) == true && values is OpenApiSchema list)
                    {
                        list.MinItems = 1;
                        list.MaxItems = ManagementContract.MaxPermissionsPerApi;
                    }
                }
                else if (type == typeof(ApiGrantResponse))
                {
                    Bound(schema, "applicationId", ApplicationIdPattern, maxLength: null);
                    if (schema.Properties?.TryGetValue("permissions", out var values) == true && values is OpenApiSchema list)
                    {
                        list.MinItems = 1;
                        list.MaxItems = ManagementContract.MaxPermissionsPerApi;
                        if (list.Items is OpenApiSchema items)
                        {
                            items.Pattern = PermissionPattern;
                        }
                    }
                }
                else if (type == typeof(ApiResourceListResponse))
                {
                    Bound(schema, "nextCursor", ApiIdPattern, maxLength: null);
                }
                else if (type == typeof(CreateRoleRequest) || type == typeof(UpdateRoleRequest))
                {
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxRoleNameLength);
                    Bound(schema, "description", pattern: null, maxLength: ManagementContract.MaxRoleDescriptionLength);
                }
                else if (type == typeof(AddRolePermissionRequest))
                {
                    // Feedback for clients: the server decides each field and names the one it refuses (Story 5.6).
                    Bound(schema, "api", ApiIdPattern, maxLength: null);
                    Bound(schema, "value", PermissionPattern, maxLength: null);
                }
                else if (type == typeof(RoleResponse))
                {
                    Bound(schema, "id", RoleIdPattern, maxLength: null);
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxRoleNameLength);
                    Bound(schema, "description", pattern: null, maxLength: ManagementContract.MaxRoleDescriptionLength);
                    Range(schema, "permissionCount", 0, ManagementContract.MaxPermissionsPerRole);
                }
                else if (type == typeof(RolePermissionApiResponse))
                {
                    Bound(schema, "id", ApiIdPattern, maxLength: null);
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxApiNameLength);
                    Bound(schema, "identifier", pattern: null, maxLength: ManagementContract.MaxApiIdentifierLength);
                }
                else if (type == typeof(RolePermissionResponse))
                {
                    Bound(schema, "value", PermissionPattern, maxLength: null);
                    Bound(schema, "description", pattern: null, maxLength: ManagementContract.MaxPermissionDescriptionLength);
                }
                else if (type == typeof(RoleDetailResponse))
                {
                    if (schema.Properties?.TryGetValue("permissions", out var held) == true && held is OpenApiSchema heldList)
                    {
                        heldList.MaxItems = ManagementContract.MaxPermissionsPerRole;
                    }
                }
                else if (type == typeof(RoleListResponse))
                {
                    Bound(
                        schema,
                        "nextCursor",
                        $"^[A-Za-z0-9_-]{{{ManagementContract.MinRoleCursorLength},{ManagementContract.MaxRoleCursorLength}}}$",
                        ManagementContract.MaxRoleCursorLength);
                }
                else if (type == typeof(AssignUserRoleRequest))
                {
                    Bound(schema, "role", RoleIdPattern, maxLength: null);
                }
                else if (type == typeof(UserRoleResponse))
                {
                    Bound(schema, "id", RoleIdPattern, maxLength: null);
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxRoleNameLength);
                    Bound(schema, "description", pattern: null, maxLength: ManagementContract.MaxRoleDescriptionLength);
                }
                else if (type == typeof(PermissionApiResponse))
                {
                    Bound(schema, "id", ApiIdPattern, maxLength: null);
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxApiNameLength);
                    Bound(schema, "identifier", pattern: null, maxLength: ManagementContract.MaxApiIdentifierLength);
                }
                else if (type == typeof(UserPermissionResponse) || type == typeof(ApiRolePermissionResponse))
                {
                    Bound(schema, "value", PermissionPattern, maxLength: null);
                    Bound(schema, "description", pattern: null, maxLength: ManagementContract.MaxPermissionDescriptionLength);
                }
                else if (type == typeof(UserRolesResponse))
                {
                    if (schema.Properties?.TryGetValue("roles", out var held) == true && held is OpenApiSchema heldList)
                    {
                        heldList.MaxItems = ManagementContract.MaxRolesPerUser;
                    }
                }
                else if (type == typeof(ApiRoleResponse))
                {
                    Bound(schema, "id", RoleIdPattern, maxLength: null);
                    Bound(schema, "name", pattern: null, maxLength: ManagementContract.MaxRoleNameLength);
                    if (schema.Properties?.TryGetValue("values", out var values) == true && values is OpenApiSchema valueList)
                    {
                        valueList.MaxItems = ManagementContract.MaxPermissionsPerRole;
                        if (valueList.Items is OpenApiSchema item)
                        {
                            item.Pattern = PermissionPattern;
                        }
                    }
                }
                else if (type == typeof(ApplicationSecretCreatedResponse))
                {
                    // Its own schema, inline, not the shared one the Recovery Code's pattern is on (Story 3.3).
                    // The property's own transform, the RevealOnce branch above, keeps it the client secret's.
                    schema.Properties ??= new Dictionary<string, IOpenApiSchema>();
                    schema.Properties["secret"] = new OpenApiSchema
                    {
                        Type = JsonSchemaType.String,
                        Pattern = ClientSecretPattern,
                        Description = ClientSecretDescription,
                    };
                }
                else if (type == typeof(ApplicationSecretResponse))
                {
                    Bound(schema, "id", ClientSecretIdPattern, maxLength: null);
                }
                else if (type == typeof(ApplicationListResponse))
                {
                    Bound(schema, "nextCursor", ApplicationIdPattern, maxLength: null);
                }
                else if (type == typeof(UserResponse))
                {
                    // Story 5.1: a User's public ID, its v1 Connection and its status; never a credential.
                    Bound(schema, "id", UserIdPattern, maxLength: null);
                    Enumerate(schema, "connection", ManagementContract.UserConnections);
                    Enumerate(schema, "status", ManagementContract.UserStatuses);
                }
                else if (type == typeof(UserListResponse))
                {
                    Bound(schema, "nextCursor", UserIdPattern, maxLength: null);
                }
                else if (type == typeof(UserDetailResponse))
                {
                    // Story 5.2: the list's bounds, and at most 50 live Sessions.
                    Bound(schema, "id", UserIdPattern, maxLength: null);
                    Enumerate(schema, "connection", ManagementContract.UserConnections);
                    Enumerate(schema, "status", ManagementContract.UserStatuses);
                    if (schema.Properties?.TryGetValue("sessions", out var sessions) == true && sessions is OpenApiSchema array)
                    {
                        array.MaxItems = UsersApi.SessionLimit;
                    }
                }
                else if (type == typeof(UserSessionResponse))
                {
                    // Story 5.4: the Session's public ID, the sid its tokens carry; never its identifier or a hash.
                    Bound(schema, "id", SessionIdPattern, maxLength: null);
                    Enumerate(schema, "connection", ManagementContract.UserConnections);
                }
                else if (type == typeof(UserExportResponse))
                {
                    // Story 5.8: one format, and the Session and Log lists unbounded but streamed page by page.
                    Enumerate(schema, "format", [ManagementContract.UserExportFormat]);
                }
                else if (type == typeof(UserExportTenantResponse))
                {
                    Bound(schema, "id", TenantIdPattern, maxLength: null);
                }
                else if (type == typeof(UserExportUserResponse))
                {
                    Bound(schema, "id", UserIdPattern, maxLength: null);
                    Enumerate(schema, "status", ManagementContract.UserStatuses);
                }
                else if (type == typeof(UserExportPasswordResponse))
                {
                    Enumerate(schema, "connection", ManagementContract.UserConnections);
                }
                else if (type == typeof(UserExportSessionResponse))
                {
                    Bound(schema, "id", SessionIdPattern, maxLength: null);
                    Enumerate(schema, "connection", ManagementContract.UserConnections);
                }
                else if (type == typeof(UserExportApplicationResponse))
                {
                    Bound(schema, "id", ApplicationIdPattern, maxLength: null);
                }
                else if (type == typeof(UserExportLogEventResponse))
                {
                    Bound(schema, "id", EventIdPattern, maxLength: null);
                    Bound(schema, "type", TypeCodePattern, maxLength: 128);
                }
                else if (type == typeof(UserExportReferenceResponse))
                {
                    Enumerate(schema, "kind", TenantLogsApi.ReferenceKinds);
                }
                else if (type == typeof(ApiProblem))
                {
                    Enumerate(schema, "code", AdminResponses.ProblemCodes);
                }
                else if (type == typeof(CapabilitiesResponse))
                {
                    // Every name the capability table holds, read from it, never restated.
                    if (schema.Properties?.TryGetValue("capabilities", out var list) == true
                        && list is OpenApiSchema array && array.Items is OpenApiSchema items)
                    {
                        items.Enum = [.. AdminCapabilities.All.Select(c => (JsonNode)JsonValue.Create(c.Name))];
                    }
                }

                return Task.CompletedTask;
            });

            options.AddOperationTransformer(static async (operation, context, cancellationToken) =>
            {
                var metadata = context.Description.ActionDescriptor.EndpointMetadata;

                // Exactly one access declaration, or the build that generates the document fails.
                var declaration = AccessDeclaration.Of(metadata, "/" + context.Description.RelativePath)
                    ?? throw new InvalidOperationException(
                        $"{context.Description.HttpMethod} {context.Description.RelativePath} needs exactly one API marker and one valid access declaration.");

                // Machine-readable: whether a setup Session may call it, and its access.
                operation.Extensions ??= new Dictionary<string, IOpenApiExtension>();
                operation.Extensions[SetupAllowedExtension] =
                    new JsonNodeExtension(JsonValue.Create(metadata.OfType<SetupAllowed>().Any()));
                operation.Extensions[AccessExtension] = new JsonNodeExtension(Access(declaration));
                operation.Extensions[RecoveryAllowedExtension] =
                    new JsonNodeExtension(JsonValue.Create(metadata.OfType<RecoveryAllowed>().Any()));

                if (declaration.FreshAssertion is { } fresh)
                {
                    operation.Extensions[FreshAssertionExtension] = new JsonNodeExtension(new JsonObject
                    {
                        ["action"] = fresh.Action,
                        ["target"] = fresh.TargetRouteValue,
                        ["enforcedBy"] = fresh.EnforcedBy == FreshAssertionEnforcement.Checks ? "checks" : "handler",
                    });

                    // Its refusal is the problem body: the build fails on a route that doesn't declare it.
                    if (operation.Responses?.TryGetValue("403", out var refused) != true || refused is not OpenApiResponse refusedResponse
                        || refusedResponse.Content?.ContainsKey(AdminResponses.ProblemContentType) != true)
                    {
                        throw new InvalidOperationException(
                            $"{context.Description.HttpMethod} {context.Description.RelativePath} needs a fresh assertion, so it declares the 403 problem.");
                    }

                    refusedResponse.Description =
                        "fresh_assertion_required, with the problem body, when no fresh assertion for this action and target is bound to " +
                        "the Session" + (declaration.Kind == AccessKind.Capability ? "; access_denied when the capability is refused" : string.Empty) +
                        ". No body when an earlier check refuses first: a restricted Session, or a wrong Origin or CSRF token.";
                }

                foreach (var segment in metadata.OfType<PathParameter>())
                {
                    // A sub-resource's own segment, described: it replaces the bare parameter the route implies.
                    operation.Parameters ??= [];
                    if (operation.Parameters.FirstOrDefault(p => p.Name == segment.Name) is { } implied)
                    {
                        operation.Parameters.Remove(implied);
                    }

                    operation.Parameters.Add(new OpenApiParameter
                    {
                        Name = segment.Name,
                        In = ParameterLocation.Path,
                        Required = true,
                        Description = segment.Description,
                        Schema = new OpenApiSchema { Type = JsonSchemaType.String },
                    });
                }

                foreach (var query in metadata.OfType<QueryParameter>())
                {
                    operation.Parameters ??= [];
                    operation.Parameters.Add(new OpenApiParameter
                    {
                        Name = query.Name,
                        In = ParameterLocation.Query,
                        Required = false,
                        Description = query.Description,
                        Schema = new OpenApiSchema { Type = JsonSchemaType.String },
                    });
                }

                if (operation.Parameters?.FirstOrDefault(p => p.Name == TenantsApi.TargetTenantRouteValue) is OpenApiParameter target)
                {
                    // The Tenant a Deployment route acts on (Story 1.29): never a path Tenant.
                    target.Description =
                        "The public ID of the Tenant this Deployment route acts on: ten_ and 26 base32 characters, in its canonical " +
                        "spelling. It isn't a path Tenant: no Tenant scope opens on it, and the page Tenant header doesn't apply. Anything " +
                        "else, and an unknown Tenant, is the unknown-path 404.";
                    target.Schema = new OpenApiSchema { Type = JsonSchemaType.String, Pattern = TenantIdPattern };
                }

                if (declaration.Tenant)
                {
                    // The Tenant comes from this segment only: its canonical public ID.
                    operation.Parameters ??= [];
                    var existing = operation.Parameters.FirstOrDefault(p => p.Name == AdminRequestChecks.TenantRouteValue);
                    if (existing is not null)
                    {
                        operation.Parameters.Remove(existing);
                    }

                    operation.Parameters.Insert(0, new OpenApiParameter
                    {
                        Name = AdminRequestChecks.TenantRouteValue,
                        In = ParameterLocation.Path,
                        Required = true,
                        Description =
                            "The Tenant's public ID: ten_ and the UUID's 16 bytes in lowercase RFC 4648 base32 with no padding, whose " +
                            "last character carries two zero bits. Only this canonical spelling, after URL decoding, names a Tenant, and " +
                            "the empty UUID's never does; anything else is refused like a Tenant the Admin holds no role in.",
                        Schema = new OpenApiSchema { Type = JsonSchemaType.String, Pattern = TenantIdPattern },
                    });

                    var tenantMethod = context.Description.HttpMethod ?? string.Empty;
                    if (!(HttpMethods.IsGet(tenantMethod) || HttpMethods.IsHead(tenantMethod)))
                    {
                        // The page's Tenant, compared with the path and nothing else (Story 1.28, FR-9).
                        operation.Parameters.Insert(1, new OpenApiParameter
                        {
                            Name = AdminRequestChecks.TenantHeader,
                            In = ParameterLocation.Header,
                            Required = true,
                            Description =
                                "The Tenant the page shows, its ten_ ID: it must equal {tenantId}, or 409 tenant_mismatch. It never " +
                                "selects a Tenant.",
                            Schema = new OpenApiSchema { Type = JsonSchemaType.String, Pattern = TenantIdPattern },
                        });

                        // Its refusal is the problem body: the build fails on a route that doesn't declare it.
                        if (operation.Responses?.TryGetValue("409", out var conflict) != true || conflict is not OpenApiResponse conflictResponse
                            || conflictResponse.Content?.ContainsKey(AdminResponses.ProblemContentType) != true)
                        {
                            throw new InvalidOperationException(
                                $"{context.Description.HttpMethod} {context.Description.RelativePath} changes state on the Tenant surface, so it declares the 409 problem.");
                        }

                        conflictResponse.Description =
                            $"tenant_mismatch, with the problem body, when {AdminRequestChecks.TenantHeader} is missing, sent twice or " +
                            "isn't {tenantId}, and nothing ran; or another conflict the operation's description names.";
                    }
                }

                if (declaration.Kind == AccessKind.Capability && declaration.FreshAssertion is null
                    && operation.Responses?.TryGetValue("403", out var forbidden) == true && forbidden is OpenApiResponse forbiddenResponse)
                {
                    // Two shapes: the capability refusal's problem, or no body from an earlier gate.
                    forbiddenResponse.Description =
                        "access_denied, with the problem body, when the capability is refused. No body when an earlier check " +
                        "refuses first: a Session restricted to setup, or on a state-changing call a wrong Origin or CSRF token.";
                }

                if (metadata.OfType<BootstrapClaimEndpoint>().Any())
                {
                    // No session yet: the claim needs only the exact Origin, and sets the cookie.
                    operation.Security = [];

                    // Declared here, not with Accepts, which routing would enforce: a claim sent
                    // as another type must reach the endpoint, to be refused and counted.
                    var request = await context.GetOrCreateSchemaAsync(typeof(BootstrapClaimRequest), null, cancellationToken);
                    context.Document?.AddComponent(nameof(BootstrapClaimRequest), request);
                    operation.RequestBody = new OpenApiRequestBody
                    {
                        Required = true,
                        Content = new Dictionary<string, OpenApiMediaType>
                        {
                            ["application/json"] = new OpenApiMediaType
                            {
                                Schema = new OpenApiSchemaReference(nameof(BootstrapClaimRequest), context.Document),
                            },
                        },
                    };
                    if (operation.Responses?.TryGetValue("201", out var created) == true && created is OpenApiResponse response)
                    {
                        response.Headers ??= new Dictionary<string, IOpenApiHeader>();
                        response.Headers["Set-Cookie"] = new OpenApiHeader
                        {
                            Description =
                                "The Admin Session: __Host-gk-admin={43 base64url characters}; Path=/; Secure; HttpOnly; SameSite=Strict. " +
                                "A browser session cookie, with no Domain, Expires or Max-Age.",
                            Schema = new OpenApiSchema { Type = JsonSchemaType.String },
                        };
                    }

                    if (operation.Responses?.TryGetValue("429", out var limited) == true && limited is OpenApiResponse limitedResponse)
                    {
                        limitedResponse.Headers ??= new Dictionary<string, IOpenApiHeader>();
                        limitedResponse.Headers["Retry-After"] = new OpenApiHeader
                        {
                            Description = "Whole seconds until this client's claim window ends and it may claim again.",
                            Required = true,
                            Schema = new OpenApiSchema { Type = JsonSchemaType.Integer, Minimum = "1" },
                        };
                    }

                    return;
                }

                if (metadata.OfType<JsonRequestBody>().FirstOrDefault() is { } body)
                {
                    // Read by the endpoint itself, like the claim's: another type is refused there.
                    var name = body.Type.Name;
                    var schema = await context.GetOrCreateSchemaAsync(body.Type, null, cancellationToken);
                    context.Document?.AddComponent(name, schema);
                    operation.RequestBody = new OpenApiRequestBody
                    {
                        Required = true,
                        Content = new Dictionary<string, OpenApiMediaType>
                        {
                            ["application/json"] = new OpenApiMediaType { Schema = new OpenApiSchemaReference(name, context.Document) },
                        },
                    };
                }

                foreach (var header in metadata.OfType<ResponseHeader>())
                {
                    // A response's own header, such as a download's Content-Disposition (Story 5.8).
                    if (operation.Responses?.TryGetValue(header.Status.ToString(System.Globalization.CultureInfo.InvariantCulture), out var described) == true
                        && described is OpenApiResponse describedResponse)
                    {
                        describedResponse.Headers ??= new Dictionary<string, IOpenApiHeader>();
                        describedResponse.Headers[header.Name] = new OpenApiHeader
                        {
                            Description = header.Description,
                            Required = true,
                            Schema = new OpenApiSchema { Type = JsonSchemaType.String },
                        };
                    }
                }

                if (operation.Responses?.TryGetValue("429", out var tooMany) == true && tooMany is OpenApiResponse tooManyResponse)
                {
                    tooManyResponse.Headers ??= new Dictionary<string, IOpenApiHeader>();
                    tooManyResponse.Headers["Retry-After"] = new OpenApiHeader
                    {
                        Description = "Whole seconds until the rate-limit window allows another request.",
                        Required = true,
                        Schema = new OpenApiSchema { Type = JsonSchemaType.Integer, Minimum = "1" },
                    };
                }

                if (metadata.OfType<SignInEndpoint>().Any())
                {
                    // No session yet: sign-in needs only the exact Origin, and its cookies.
                    operation.Security = [];
                    if (operation.Responses?.TryGetValue("200", out var ok) == true && ok is OpenApiResponse okResponse)
                    {
                        okResponse.Headers ??= new Dictionary<string, IOpenApiHeader>();
                        okResponse.Headers["Set-Cookie"] = new OpenApiHeader
                        {
                            Description = context.Description.RelativePath?.EndsWith("recovery-code", StringComparison.Ordinal) == true
                                ? "The recovery Admin Session: __Host-gk-admin={43 base64url characters}; Path=/; Secure; HttpOnly; " +
                                  "SameSite=Strict, a browser session cookie with no Domain, Expires or Max-Age."
                                : context.Description.RelativePath?.EndsWith("enrolment", StringComparison.Ordinal) == true
                                ? "The setup or recovery Admin Session: __Host-gk-admin={43 base64url characters}; Path=/; Secure; HttpOnly; " +
                                  "SameSite=Strict, a browser session cookie with no Domain, Expires or Max-Age."
                                : metadata.OfType<JsonRequestBody>().Any()
                                ? "The Admin Session: __Host-gk-admin={43 base64url characters}; Path=/; Secure; HttpOnly; SameSite=Strict, a " +
                                  "browser session cookie with no Domain, Expires or Max-Age. And __Host-gk-admin-signin cleared with Max-Age=0, " +
                                  "as on every complete."
                                : "The sign-in binding: __Host-gk-admin-signin={43 base64url characters}; Path=/; Secure; HttpOnly; " +
                                  "SameSite=Strict; Max-Age=300. The complete call must carry it.",
                            Schema = new OpenApiSchema { Type = JsonSchemaType.String },
                        };
                    }

                    return;
                }

                var requirement = new OpenApiSecurityRequirement
                {
                    [new OpenApiSecuritySchemeReference(SessionScheme, context.Document)] = [],
                };

                var method = context.Description.HttpMethod ?? string.Empty;
                if (!(HttpMethods.IsGet(method) || HttpMethods.IsHead(method)))
                {
                    requirement[new OpenApiSecuritySchemeReference(CsrfScheme, context.Document)] = [];
                }

                operation.Security = [requirement];
                return;
            });
        });

    private const string SetupAllowedExtension = "x-gatekeep-setup-allowed";

    private const string AccessExtension = "x-gatekeep-access";

    private const string RecoveryAllowedExtension = "x-gatekeep-recovery-allowed";

    private const string FreshAssertionExtension = "x-gatekeep-fresh-assertion";

    /// <summary>The canonical spelling: 25 base32 characters, then one whose two unused low bits are zero.</summary>
    private const string TenantIdPattern = "^ten_[a-z2-7]{25}[aeimquy4]$";

    private const string OperationIdPattern = "^opr_[a-z2-7]{25}[aeimquy4]$";

    private const string EventIdPattern = "^evt_[a-z2-7]{25}[aeimquy4]$";

    /// <summary>A SHA-256 hash in lowercase hex.</summary>
    private const string HashPattern = "^[0-9a-f]{64}$";

    private const string ApplicationIdPattern = "^app_[a-z2-7]{25}[aeimquy4]$";

    private const string ClientSecretIdPattern = "^sec_[a-z2-7]{25}[aeimquy4]$";

    private const string UserIdPattern = "^usr_[a-z2-7]{25}[aeimquy4]$";

    private const string SessionIdPattern = "^ses_[a-z2-7]{25}[aeimquy4]$";

    private const string ApiIdPattern = "^api_[a-z2-7]{25}[aeimquy4]$";

    private const string RoleIdPattern = "^rol_[a-z2-7]{25}[aeimquy4]$";

    /// <summary>A Permission's value (Story 3.6): <c>resource:action</c>, as Directory and the table check it.</summary>
    private const string PermissionPattern = "^[a-z0-9][a-z0-9_.-]{0,63}:[a-z0-9][a-z0-9_.-]{0,63}$";

    /// <summary>A client secret's value (Story 3.3): the Tenant's public ID, a dot, then 32 bytes in base64url, unpadded.</summary>
    private const string ClientSecretPattern = "^ten_[a-z2-7]{25}[aeimquy4]\\.[A-Za-z0-9_-]{43}$";

    private const string ClientSecretDescription =
        "The client secret: {tenantPublicId}.{base64url of 32 random bytes}. Shown in this response only, stored only as its " +
        "SHA-256 and never shown again.";

    private const string TypeCodePattern = "^[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*$";

    /// <summary>The <c>x-gatekeep-access</c> value: the declaration, and a capability's flags as the table holds them.</summary>
    private static JsonObject Access(AccessDeclaration declaration) => declaration.Kind switch
    {
        AccessKind.Capability => new JsonObject
        {
            ["kind"] = "capability",
            ["capability"] = declaration.Capability!.Name,
            ["scope"] = declaration.Capability.Scope == CapabilityScope.Tenant ? "tenant" : "deployment",
            ["machineAllowed"] = declaration.Capability.MachineAllowed,
            ["freshAssertion"] = declaration.Capability.FreshAssertion switch
            {
                FreshAssertion.Never => "never",
                FreshAssertion.Always => "always",
                FreshAssertion.WhenProdTenant => "whenProdTenant",
                FreshAssertion.WhenLoweringPolicy => "whenLoweringPolicy",
                _ => throw new InvalidOperationException("A capability has an unknown fresh assertion."),
            },
        },
        AccessKind.Self => new JsonObject { ["kind"] = "self" },
        AccessKind.Sessionless => new JsonObject { ["kind"] = "sessionless" },
        _ => throw new InvalidOperationException("An access declaration has an unknown kind."),
    };

    private static void Bound(OpenApiSchema schema, string property, string? pattern, int? maxLength)
    {
        if (schema.Properties?.TryGetValue(property, out var found) == true && found is OpenApiSchema target)
        {
            if (pattern is not null)
            {
                target.Pattern = pattern;
            }

            if (maxLength is { } max)
            {
                target.MaxLength = max;
            }
        }
    }

    /// <summary>An integer property's bounds (Story 4.6), inclusive.</summary>
    private static void Range(OpenApiSchema schema, string property, int minimum, int maximum)
    {
        if (schema.Properties?.TryGetValue(property, out var found) == true && found is OpenApiSchema target)
        {
            target.Minimum = minimum.ToString(System.Globalization.CultureInfo.InvariantCulture);
            target.Maximum = maximum.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    /// <summary>An SMTP provider's TLS modes (Story 4.4): never plaintext.</summary>
    private static readonly string[] EmailProviderTls = ["starttls", "implicit"];

    /// <summary>
    /// A save's settings (Story 4.4): read as raw JSON, so a member its kind doesn't have is refused rather than skipped,
    /// and described here as the object it must be, with every kind's members and no other.
    /// </summary>
    private static OpenApiSchema EmailProviderSettingsSchema()
    {
        static OpenApiSchema Text(string description, int maxLength, IEnumerable<string>? values = null) => new()
        {
            Type = JsonSchemaType.String,
            Description = description,
            MaxLength = maxLength,
            Enum = values is null ? null : [.. values.Select(v => (JsonNode)JsonValue.Create(v))],
        };

        return new OpenApiSchema
        {
            Type = JsonSchemaType.Object,
            Description = "The kind's non-secret settings: exactly its members, as EmailProviderSettings describes them. Any other member is refused.",
            AdditionalPropertiesAllowed = false,
            Properties = new Dictionary<string, IOpenApiSchema>
            {
                ["host"] = Text("smtp: a DNS name or a public IP address.", 253),
                ["port"] = new OpenApiSchema { Type = JsonSchemaType.Integer, Format = "int32", Minimum = "1", Maximum = "65535", Description = "smtp." },
                ["tls"] = Text("smtp.", 16, EmailProviderTls),
                ["username"] = Text("smtp, optional. With one, the secret is its password.", 256),
                ["region"] = Text("sendgrid: global or eu. mailgun: us or eu. ses: an AWS region.", 64),
                ["messageStream"] = Text("postmark, optional.", 64),
                ["domain"] = Text("mailgun: the sending domain.", 253),
                ["accessKeyId"] = Text("ses.", 128),
                ["endpoint"] = Text("custom_http: an absolute https URL.", 2048),
                ["authHeaderName"] = Text("custom_http: the header the secret is sent in; Authorization by default.", 64),
            },
        };
    }

    private static void Enumerate(OpenApiSchema schema, string property, IEnumerable<string> values)
    {
        if (schema.Properties?.TryGetValue(property, out var found) == true && found is OpenApiSchema target)
        {
            target.Enum = [.. values.Select(v => (JsonNode)JsonValue.Create(v))];
        }
    }

    /// <summary>An array property's limits (Story 3.2): at most <paramref name="maxItems"/>, each at most <paramref name="maxLength"/> characters.</summary>
    private static void BoundItems(OpenApiSchema schema, string property, int maxItems, int maxLength)
    {
        if (schema.Properties?.TryGetValue(property, out var found) == true && found is OpenApiSchema array)
        {
            array.MaxItems = maxItems;
            if (array.Items is OpenApiSchema items)
            {
                items.MaxLength = maxLength;
            }
        }
    }

    /// <summary>An array property's closed set of item values (Story 3.2).</summary>
    private static void EnumerateItems(OpenApiSchema schema, string property, IEnumerable<string> values)
    {
        if (schema.Properties?.TryGetValue(property, out var found) == true && found is OpenApiSchema array && array.Items is OpenApiSchema items)
        {
            items.Enum = [.. values.Select(v => (JsonNode)JsonValue.Create(v))];
        }
    }
}

/// <summary>An optional query parameter an endpoint reads itself, for the OpenAPI document only (Story 1.27).</summary>
internal sealed class QueryParameter(string name, string description)
{
    public string Name { get; } = name;

    public string Description { get; } = description;
}

/// <summary>A header an endpoint's response carries, described for the OpenAPI document only (Story 5.8).</summary>
internal sealed class ResponseHeader(int status, string name, string description)
{
    public int Status { get; } = status;

    public string Name { get; } = name;

    public string Description { get; } = description;
}

/// <summary>A path segment an endpoint parses itself, described for the OpenAPI document only (Story 7.5).</summary>
internal sealed class PathParameter(string name, string description)
{
    public string Name { get; } = name;

    public string Description { get; } = description;
}

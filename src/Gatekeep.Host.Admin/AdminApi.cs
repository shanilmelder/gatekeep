using System.Buffers;
using System.Data.Common;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Admins.Contracts;

namespace Gatekeep.Host.Admin;

/// <summary>The claim's body: the one-time token, with any surrounding whitespace.</summary>
public sealed class BootstrapClaimRequest
{
    public required string Token { get; init; }
}

/// <summary>A successful claim: the new Admin and their Session's CSRF token.</summary>
public sealed class BootstrapClaimResponse
{
    public required string CsrfToken { get; init; }

    public required Guid AdminId { get; init; }
}

/// <summary>The current Admin Session, with its CSRF token.</summary>
public sealed class AdminSessionResponse
{
    public required Guid AdminId { get; init; }

    /// <summary>
    /// <c>setup</c> until the Admin's credentials are registered, then <c>full</c>; <c>recovery</c> after a
    /// Recovery Code, which reaches only credential registration until one is registered.
    /// </summary>
    public required string Kind { get; init; }

    public required bool DeploymentOwner { get; init; }

    /// <summary>Whether the Admin has registered their two WebAuthn credentials. Until then only setup is reachable.</summary>
    public required bool SetupComplete { get; init; }

    /// <summary>The WebAuthn credentials the Admin has registered: credential setup's step is this plus one.</summary>
    public required int Credentials { get; init; }

    /// <summary>
    /// Whether credential setup may offer an offline Recovery Code instead of a second credential: only
    /// in a setup Session of an Admin who isn't the Deployment Owner, with one credential and no code.
    /// </summary>
    public required bool RecoveryCodeAllowed { get; init; }

    public required string CsrfToken { get; init; }
}

/// <summary>The capabilities the current Admin holds, Deployment-wide or in the path Tenant, in the table's order (Story 1.24).</summary>
public sealed class CapabilitiesResponse
{
    public required IReadOnlyList<string> Capabilities { get; init; }
}

/// <summary>
/// The Admin API's <c>/api/v1/deployment</c> (Story 1.21) and <c>/api/v1/tenants/{tenantId}</c>
/// (Story 1.24) endpoints: every API route is mapped here, and nowhere else. Each is behind the
/// <see cref="AdminRequestChecks"/>, declares exactly one access kind, and returns only fixed
/// problem codes.
/// </summary>
internal static class AdminApi
{
    /// <summary>A claim body bigger than this is a malformed claim, unread past it.</summary>
    private const int MaxClaimBody = 4096;

    /// <summary>The longest token value read: anything longer is malformed, and isn't copied.</summary>
    private const int MaxTokenBytes = 256;

    private const string LockNotAvailable = "55P03";

    private const string Tag = "Deployment";

    private const string TenantTag = "Tenants";

    /// <summary>The <c>{userId}</c> segment's description (Stories 5.2 to 5.4).</summary>
    private const string UserIdDescription = "The User's public ID, as the Users list shows it: usr_ and 26 base32 characters.";

    /// <summary>How long a claim's body may take to arrive. It is read before a slot is taken.</summary>
    private static readonly TimeSpan ClaimBodyDeadline = TimeSpan.FromSeconds(10);

    public static IServiceCollection AddAdminApi(this IServiceCollection services)
    {
        services.AddSingleton<AdminApiServices>();

        // The document's numbers are numbers: the endpoints write their own JSON, and never as strings.
        services.ConfigureHttpJsonOptions(static options => options.SerializerOptions.NumberHandling = JsonNumberHandling.Strict);
        services.AddAdminOpenApi();
        return services;
    }

    public static IEndpointRouteBuilder MapAdminApi(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/v1/deployment/bootstrap", static (HttpContext context, AdminApiServices services) => ClaimAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, BootstrapClaimEndpoint.Instance)
            .WithName("ClaimBootstrap")
            .WithTags(Tag)
            .WithSummary("Claim bootstrap with the one-time token and create the first Admin.")
            .WithDescription(
                "Consumes the token from gatekeep init, creates the first Admin as Deployment Owner, completes bootstrap and starts a " +
                "setup-restricted Admin Session in one transaction. Needs the exact Admin Origin, and has no session or CSRF check. " +
                "Each claim is counted per client before the token is compared: the sixth in 15 minutes is 429. Once bootstrap is " +
                "complete, or before init, it is the unknown-path 404.")
            .Produces<BootstrapClaimResponse>(StatusCodes.Status201Created)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/signin", static (HttpContext context, AdminApiServices services) => SignInApi.BeginAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SignInEndpoint.Instance)
            .WithName("BeginSignIn")
            .WithTags(Tag)
            .WithSummary("Begin an Admin sign-in with WebAuthn: the options for navigator.credentials.get.")
            .WithDescription(
                "Sessionless: needs the exact Admin Origin, and has no session or CSRF check. Returns request options for the Admin " +
                "RP ID with user verification required and no allowed credentials listed: the credential is discoverable, so no " +
                "username is asked for and no credential ID is sent. Sets the __Host-gk-admin-signin cookie that binds the challenge " +
                "to this browser; it can be answered once, within 5 minutes, and a new begin replaces it. Each begin is counted per " +
                "client: the 21st in 15 minutes is 429. Before bootstrap completes it is the unknown-path 404.")
            .Produces<AdminSignInOptionsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/signin/complete", static (HttpContext context, AdminApiServices services) => SignInApi.CompleteAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SignInEndpoint.Instance, new JsonRequestBody(typeof(AdminSignInRequest)))
            .WithName("CompleteSignIn")
            .WithTags(Tag)
            .WithSummary("Complete an Admin sign-in with the browser's WebAuthn assertion, and start a full Admin Session.")
            .WithDescription(
                "Sessionless: needs the exact Admin Origin and the __Host-gk-admin-signin cookie from the begin. Once the call is " +
                "counted, the challenge that cookie names is taken before the body is read, so it is used up whatever follows, and " +
                "every response clears the cookie. A 429, or a 503 for a missing client address, comes before that and leaves the " +
                "challenge live. Verifies the assertion against the Admin RP ID, the exact " +
                "Admin origin and the registered credential it names, with user verification, the credential owner's user handle " +
                "and a signature counter that advances. Every refusal is the same 400 signin_refused, with no Session. A sign-in " +
                "starts a full Session; an Admin without two credentials still reaches only setup. A live Session this browser " +
                "held is ended as superseded. Each complete is counted per client, a success too: the 11th in 15 minutes is 429. " +
                "Before bootstrap completes it is the unknown-path 404.")
            .Produces<AdminSignInResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/session", static (HttpContext context, AdminApiServices services) => GetSessionAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance, SetupAllowed.Instance, RecoveryAllowed.Instance)
            .WithName("GetSession")
            .WithTags(Tag)
            .WithSummary("The current Admin Session and its CSRF token.")
            .WithDescription(
                "Setup-allowed and recovery-allowed, and read-only: the CSRF token is the Session's, the same each time and in " +
                "every tab. recoveryCodeAllowed says whether credential setup may offer an offline Recovery Code.")
            .Produces<AdminSessionResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/credentials/registration", static (HttpContext context, AdminApiServices services) => CredentialRegistrationApi.BeginAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                SelfService.Instance,
                SetupAllowed.Instance,
                RecoveryAllowed.Instance,
                new RequiresFreshAssertion(AdminFreshAssertions.SelfCredentialsAdd, inHandler: true))
            .WithName("BeginCredentialRegistration")
            .WithTags(Tag)
            .WithSummary("Begin registering a WebAuthn credential: the options for navigator.credentials.create.")
            .WithDescription(
                "Setup-allowed. Returns creation options for the Admin RP ID and origin, with no attestation, user verification " +
                "required, a resident key required, ES256 and RS256, and the Admin's credentials excluded. Its challenge can be " +
                "answered for 5 minutes, by the next complete call only; a new begin replaces it. In a setup or recovery Session it " +
                "needs nothing more: a setup Session registers while its Admin is below the floor of two credentials, or one and a " +
                "Recovery Code, and is refused with a bodiless 403 after; a recovery Session registers once. In a full Session it " +
                "adds a credential: it is 409 credentials_maximum at 10, before anything else, then needs a fresh assertion for " +
                "self.credentials.add, which it uses up, or is 403 fresh_assertion_required. Each begin and complete counts " +
                "towards 10 per Session in 15 minutes, then 429.")
            .Produces<CredentialCreationOptionsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/credentials/registration/complete", static (HttpContext context, AdminApiServices services) => CredentialRegistrationApi.CompleteAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance, SetupAllowed.Instance, RecoveryAllowed.Instance, new JsonRequestBody(typeof(CredentialRegistrationRequest)))
            .WithName("CompleteCredentialRegistration")
            .WithTags(Tag)
            .WithSummary("Complete a WebAuthn credential registration with the browser's attestation response.")
            .WithDescription(
                "Setup-allowed. Verifies the response against the pending challenge, the Admin RP ID and the exact Admin origin, " +
                "and stores the credential. The challenge is used up whatever the outcome. A response for another RP ID or origin, " +
                "a cross-origin one, one without user verification, one with no live challenge and one returning an existing " +
                "credential are 400 credential_refused, with nothing stored. The challenge is taken before the body is read. A " +
                "credential that brings the Admin to the floor completes setup, and one registered in a recovery Session ends it: " +
                "the Session becomes full. Refused with a bodiless 403 when a restricted Session's Admin already meets the floor, " +
                "and 409 credentials_maximum at 10.")
            .Produces<CredentialRegistrationResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/deployment/session", static (HttpContext context, AdminApiServices services) => EndSessionAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance, SetupAllowed.Instance, RecoveryAllowed.Instance)
            .WithName("EndSession")
            .WithTags(Tag)
            .WithSummary("Sign out: end the current Admin Session.")
            .WithDescription(
                "Ends the Session as signed_out, writes admin.session.signed_out, and clears the cookie. Setup-allowed and " +
                "recovery-allowed: any Session can always sign out. A Deployment Owner who signs out of setup before registering a " +
                "credential can't sign in again without gatekeep recover-admin.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/capabilities", static (HttpContext context, AdminApiServices services) => GetCapabilitiesAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance)
            .WithName("GetCapabilities")
            .WithTags(Tag)
            .WithSummary("The Deployment capabilities the current Admin holds.")
            .WithDescription(
                "Self-service: any Admin may read their own list. Every Deployment capability for the Deployment Owner, in the " +
                "table's order, and none for any other Admin: a Tenant Role grants no Deployment capability. Not setup-allowed: a " +
                "setup Session gets 403.")
            .Produces<CapabilitiesResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/capabilities",static (HttpContext context, AdminApiServices services) => GetTenantCapabilitiesAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetTenantCapabilities")
            .WithTags(TenantTag)
            .WithSummary("The Tenant capabilities the current Admin holds in the path Tenant.")
            .WithDescription(
                "The Tenant is the tenantId path segment, its public ID, and nothing else: no Session, cookie or header names one. " +
                "Returns the capabilities the Admin's Tenant Role there holds, in the table's order. Being Deployment Owner adds " +
                "nothing in a Tenant. A malformed, unknown or role-less Tenant is the same 403 access_denied, and writes " +
                "admin.access.denied while the Admin is within 30 audited refusals in 15 minutes, and is only logged past that. " +
                "A setup-restricted Session, a wrong Origin or a wrong CSRF token gets a bodiless 403 first. The role is read " +
                "once per request, by the check that allows it, and the list is answered from that same read.")
            .Produces<CapabilitiesResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/assertions", static (HttpContext context, AdminApiServices services) => FreshAssertionApi.BeginAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance, new JsonRequestBody(typeof(FreshAssertionBeginRequest)))
            .WithName("BeginFreshAssertion")
            .WithTags(Tag)
            .WithSummary("Begin confirming a sensitive action with a fresh WebAuthn assertion: the options for navigator.credentials.get.")
            .WithDescription(
                "Self-service, full Sessions only. The body names the action, a Deployment capability whose fresh assertion isn't " +
                "never or self.credentials.add or self.credentials.remove, and its target exactly as the action's request will name " +
                "it, or null. An unknown action, a Tenant capability or a body that isn't JSON is 400 assertion_refused; a Deployment " +
                "capability the Admin doesn't hold is 403 access_denied, counted and audited as the request checks do. Returns " +
                "request options for the Admin RP ID with user verification required and no credential listed. The challenge can be " +
                "answered once, within 5 minutes, and a new begin replaces it and any unused grant for the same action and target. " +
                "Each begin and complete counts towards 10 per Session in 15 minutes, then 429.")
            .Produces<AdminSignInOptionsResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/assertions/complete", static (HttpContext context, AdminApiServices services) => FreshAssertionApi.CompleteAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance, new JsonRequestBody(typeof(AdminSignInRequest)))
            .WithName("CompleteFreshAssertion")
            .WithTags(Tag)
            .WithSummary("Complete a fresh WebAuthn assertion, leaving a grant on the Session for the begin's action and target.")
            .WithDescription(
                "Self-service, full Sessions only. Once counted, the Session's pending challenge is taken before the body is read, " +
                "so it is used up whatever follows. Verifies the assertion as sign-in does, against one of the Session's own " +
                "Admin's credentials, with user verification, their user handle and a signature counter that advances. A pass " +
                "stores a grant bound to this Session and the begin's action and target for 5 minutes, writes " +
                "admin.fresh_assertion.verified and is 204. The grant is used up by the first request it matches, whatever that " +
                "request then does. Every refusal is the same 400 assertion_refused, with no grant.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/credentials", static (HttpContext context, AdminApiServices services) => CredentialsApi.ListAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance)
            .WithName("ListCredentials")
            .WithTags(Tag)
            .WithSummary("Your credentials: the current Admin's own WebAuthn credentials, oldest first.")
            .WithDescription(
                "Self-service, full Sessions only. Each credential's acr_ public ID, kind, backup state, when it was added and last " +
                "used, and whether removing it would keep the floor of two; and whether the Admin holds a confirmed, unused " +
                "Recovery Code. Never a WebAuthn credential ID, public key, AAGUID, counter or user handle.")
            .Produces<AdminCredentialsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/deployment/credentials/{credentialId}", static (HttpContext context, AdminApiServices services) => CredentialsApi.RemoveAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                SelfService.Instance,
                new RequiresFreshAssertion(AdminFreshAssertions.SelfCredentialsRemove, CredentialsApi.CredentialRouteValue))
            .WithName("RemoveCredential")
            .WithTags(Tag)
            .WithSummary("Remove one of the current Admin's own WebAuthn credentials.")
            .WithDescription(
                "Self-service, full Sessions only, after a fresh assertion for self.credentials.remove with this credentialId as " +
                "its target, which the request checks use up before anything else, or 403 fresh_assertion_required. A malformed, " +
                "unknown or another Admin's credential is 404. A removal that would leave fewer than two credentials is 409 " +
                "credentials_minimum. Otherwise it deletes the credential, ends every other live Session of the Admin as revoked, " +
                "writes admin.credential.removed and is 204; this Session stays. When the credential removed is the one whose " +
                "fresh assertion confirmed it, this Session ends too: 200 with sessionEnded true, and the cookie cleared.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<AdminCredentialRemovalResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/credentials/recovery-code", static (HttpContext context, AdminApiServices services) => RecoveryCodeApi.IssueAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance, SetupAllowed.Instance)
            .WithName("IssueRecoveryCode")
            .WithTags(Tag)
            .WithSummary("Issue an offline Recovery Code in place of a second credential, shown this once.")
            .WithDescription(
                "Setup-allowed, and only in a setup Session of an Admin who isn't the Deployment Owner, with exactly one credential " +
                "and no confirmed code; otherwise a bodiless 403. Returns the code once, never cached; only its HMAC under the " +
                "Deployment hmac key is stored, unconfirmed, replacing any unconfirmed one. It can't be redeemed until confirmed. " +
                "A key custody failure is 503 with nothing stored.")
            .Produces<AdminRecoveryCodeResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/credentials/recovery-code/confirm", static (HttpContext context, AdminApiServices services) => RecoveryCodeApi.ConfirmAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance, SetupAllowed.Instance, new JsonRequestBody(typeof(RecoveryCodeConfirmRequest)))
            .WithName("ConfirmRecoveryCode")
            .WithTags(Tag)
            .WithSummary("Confirm the offline Recovery Code was saved, which completes credential setup.")
            .WithDescription(
                "Setup-allowed, under the same rule as the issue; otherwise a bodiless 403. The body names the issueId the issue " +
                "returned: when it isn't the Admin's current unconfirmed code, as after a later issue, it is 409 " +
                "recovery_code_superseded and nothing changes. Confirms the code, writes admin.recovery_code.issued, makes the " +
                "Admin's setup Sessions full, writes admin.setup.completed and is 204.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/signin/recovery-code", static (HttpContext context, AdminApiServices services) => RecoveryCodeApi.RedeemAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SignInEndpoint.Instance, new JsonRequestBody(typeof(RecoveryCodeRedeemRequest)))
            .WithName("RedeemRecoveryCode")
            .WithTags(Tag)
            .WithSummary("Sign in with an offline Recovery Code, to a Session that reaches only credential registration.")
            .WithDescription(
                "Sessionless: needs the exact Admin Origin only. Each call is counted Deployment-wide, then per client, before the " +
                "code is read: the 51st across the Deployment, or a client's 6th, in 15 minutes is 429. A confirmed, unused code is used up, every live Session of its Admin ends as revoked, " +
                "a live Session this browser held is superseded, and a recovery Session starts, which reaches only the Session " +
                "read, sign-out and credential registration until one credential is registered, which ends every other Session " +
                "of the Admin; admin.recovery_code.used is written. A " +
                "wrong, unconfirmed, used or malformed code is the same 400 recovery_code_refused. A key custody failure is 503 " +
                "with nothing used. Before bootstrap completes it is the unknown-path 404.")
            .Produces<AdminSignInResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/signin/enrolment", static (HttpContext context, AdminApiServices services) => EnrolmentApi.RedeemAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SignInEndpoint.Instance, new JsonRequestBody(typeof(EnrolmentRedeemRequest)))
            .WithName("RedeemEnrolment")
            .WithTags(Tag)
            .WithSummary("Sign in with a gatekeep recover-admin enrolment, to a Session that reaches only credential registration.")
            .WithDescription(
                "Sessionless: needs the exact Admin Origin only. No route issues an enrolment: only gatekeep recover-admin on the " +
                "Docker host does, after its Security Alert and off-server record are confirmed. Each call is counted " +
                "per client, then, while the client is within its limit, Deployment-wide, before the value is looked up: a " +
                "client's 6th, or the 51st counted across the Deployment, in 15 minutes is 429. An unused enrolment within its " +
                "15 minutes is used up, with every other unused one of its Admin, every live Session of its Admin " +
                "ends as revoked, a live Session this browser held is superseded, and a Session starts that reaches only the " +
                "Session read, sign-out and credential registration: setup, needing two credentials, for an Admin below the " +
                "credential floor, and recovery, needing one, otherwise; admin.enrolment.used is written. An unknown, used, " +
                "expired or malformed value is the same 400 enrolment_refused. Before bootstrap completes it is the unknown-path 404.")
            .Produces<AdminSignInResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/tenants", static (HttpContext context, AdminApiServices services) => TenantsApi.ListAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.DeploymentTenantsRead),
                new QueryParameter(TenantsApi.CursorQuery, "The previous page's nextCursor: a ten_ public ID. Anything else is 400 tenant_invalid."))
            .WithName("ListTenants")
            .WithTags(Tag)
            .WithSummary("The Deployment's Tenants, oldest first, 50 a page, and the Tenant zone their hosts sit under.")
            .WithDescription(
                "Deployment Owner only. Each Tenant's ten_ public ID, name, host as stored at creation, label, status and creation " +
                "time; while it is creating, its creation Operation's opr_ ID and whether it is running or failed; while it is " +
                "deleting, its deletion Operation's, alike. A deleted Tenant is never listed. No subdomain is split out of a host. " +
                "nextCursor is the last Tenant's ID when another page follows, else null; pass it back as cursor, which works even " +
                "when it names a Tenant deleted since. A malformed cursor is 400 tenant_invalid.")
            .Produces<TenantListResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/tenants", static (HttpContext context, AdminApiServices services) => TenantsApi.CreateAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.DeploymentTenantsCreate),
                new JsonRequestBody(typeof(CreateTenantRequest)))
            .WithName("CreateTenant")
            .WithTags(Tag)
            .WithSummary("Create a Tenant with its permanent Tenant Subdomain, and start the Operation that finishes it.")
            .WithDescription(
                "Deployment Owner only. The only request that takes a Tenant Subdomain: it can never be changed, and a host once " +
                "issued is never reused. In one transaction it stores the Tenant as creating, with its host and the issuer, WebAuthn " +
                "RP ID and email link base derived from it once; makes the caller its Tenant Owner; starts its tenancy.tenant.create " +
                "Operation; and writes tenancy.tenant.created. The Operation creates the Tenant's keys, then its settings, and makes " +
                "it active; until then its host isn't served. A body that isn't JSON, is over 4096 bytes, misses a field or has the " +
                "wrong type, and an invalid name or label, is 400 tenant_invalid. A malformed, reserved or taken subdomain is the " +
                "same 400 subdomain_refused, which never says which. While GATEKEEP_CONFORMANCE_TENANT is set, label prod is 409 " +
                "conformance_tenant_set with a fixed detail, and nothing is written. Location names the Operation on the Tenant's " +
                "own path.")
            .Produces<TenantCreatedResponse>(StatusCodes.Status202Accepted)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/operations/{operationId}/retry", static (HttpContext context, AdminApiServices services) => TenantsApi.RetryAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.DeploymentTenantsCreate))
            .WithName("RetryOperation")
            .WithTags(Tag)
            .WithSummary("Retry a failed Tenant creation's failed steps.")
            .WithDescription(
                "Deployment Owner only. Reopens only the failed steps of a failed tenancy.tenant.create Operation, which runs again, " +
                "and writes operations.operation.retried. One that is running or succeeded is 409 operation_not_failed, and one whose " +
                "Tenant is being deleted, or deleted, is 409 tenant_deleted, and never runs again. An Operation of any other type, a " +
                "deletion included, and an unknown or malformed operationId, is the unknown-path 404.")
            .Produces<OperationResponse>(StatusCodes.Status202Accepted)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/tenants/{targetTenantId}/deletion", static (HttpContext context, AdminApiServices services) => TenantsApi.StartDeletionAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.DeploymentTenantsDelete),
                new FreshAssertionTarget(TenantsApi.TargetTenantRouteValue),
                new JsonRequestBody(typeof(DeleteTenantRequest)))
            .WithName("DeleteTenant")
            .WithTags(Tag)
            .WithSummary("Delete a Tenant: its host stops resolving, every Tenant Role in it ends, and its deletion Operation starts.")
            .WithDescription(
                "Deployment Owner only, after a fresh assertion for deployment.tenants.delete with this targetTenantId as its target, " +
                "begun on POST /api/v1/deployment/assertions, which the request checks use up before anything else, whatever follows, " +
                "or 403 fresh_assertion_required: a refusal after it needs a new confirmation. The body's confirmation must be the " +
                "Tenant's host exactly as the Tenants list shows it, with no trimming or case folding, or 400 confirmation_mismatch. " +
                "In one transaction it sets the Tenant deleting, so its host gets the same 404 as an unknown host at once; removes " +
                "every Tenant Role in it, so every Tenant route refuses its former members; starts its tenancy.tenant.delete Operation; " +
                "and writes tenancy.tenant.deletion_started. The Operation purges every module's data of the Tenant but its Logs, " +
                "destroys its keys and marks it deleted; its Logs are kept for at least 90 days after, whatever its label. The Tenant " +
                "and its host are never reused. A body that isn't JSON, is over 4096 bytes, or misses confirmation or has the wrong " +
                "type is 400 tenant_invalid. A Tenant already being deleted, or deleted, is 409 tenant_deleted, and one whose creation " +
                "is still running 409 tenant_busy. An unknown or malformed targetTenantId is the unknown-path 404. Location names the " +
                "deletion.")
            .Produces<OperationResponse>(StatusCodes.Status202Accepted)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/tenants/{targetTenantId}/deletion", static (HttpContext context, AdminApiServices services) => TenantsApi.GetDeletionAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.DeploymentTenantsRead))
            .WithName("GetTenantDeletion")
            .WithTags(Tag)
            .WithSummary("A Tenant's newest deletion Operation, with every step.")
            .WithDescription(
                "Deployment Owner only. The newest tenancy.tenant.delete Operation of the Tenant, whatever its status, with every " +
                "step's codes and IDs, never a step's row ID. A Tenant never deleted, and an unknown or malformed targetTenantId, " +
                "is the unknown-path 404.")
            .Produces<OperationResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status404NotFound)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/deployment/tenants/{targetTenantId}/deletion/retry", static (HttpContext context, AdminApiServices services) => TenantsApi.RetryDeletionAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.DeploymentTenantsDelete),
                new FreshAssertionTarget(TenantsApi.TargetTenantRouteValue))
            .WithName("RetryTenantDeletion")
            .WithTags(Tag)
            .WithSummary("Retry a Tenant's failed deletion's failed steps.")
            .WithDescription(
                "Deployment Owner only, after a new fresh assertion for deployment.tenants.delete with this targetTenantId as its " +
                "target, which the request checks use up, or 403 fresh_assertion_required. No body and no typed confirmation. " +
                "Reopens only the failed steps of the Tenant's failed tenancy.tenant.delete Operation, which runs again, and writes " +
                "operations.operation.retried. A deletion that is running or succeeded, and a Tenant that isn't being deleted, is " +
                "409 operation_not_failed. An unknown or malformed targetTenantId is the unknown-path 404.")
            .Produces<OperationResponse>(StatusCodes.Status202Accepted)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status404NotFound)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/operations/{operationId}", static (HttpContext context, AdminApiServices services) => TenantsApi.GetTenantOperationAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetTenantOperation")
            .WithTags(TenantTag)
            .WithSummary("One Operation as the path Tenant sees it: only its own steps.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Codes and IDs only, never a step's row ID. Another Tenant's Operation, an unknown " +
                "one and a malformed operationId are the same unknown-path 404. A malformed, unknown or role-less Tenant is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces<OperationResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status404NotFound)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/my-tenants", static (HttpContext context, AdminApiServices services) => TenantsApi.ListMineAsync(context, services))
            .WithMetadata(DeploymentApiEndpoint.Instance, SelfService.Instance)
            .WithName("ListMyTenants")
            .WithTags(Tag)
            .WithSummary("The active Tenants the current Admin holds a Tenant Role in, for the Tenant switcher.")
            .WithDescription(
                "Self-service, full Sessions only: any Admin may read their own list. Each active Tenant the Admin holds a Tenant " +
                "Role in, oldest first, with its ten_ public ID, name, host as stored at creation and label; never the role, and no " +
                "Tenant still being created. A Deployment Owner holding no Tenant Role gets an empty list, as any other Admin does. " +
                "No paging. A setup or recovery Session gets 403.")
            .Produces<AdminTenantListResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/label", static (HttpContext context, AdminApiServices services) => TenantLabelApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetTenantLabel")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's environment label: dev, staging or prod.")
            .WithDescription(
                "Any Tenant Role in the path Tenant, whatever the Tenant's status, which it returns too: only an active Tenant's label changes. It takes no lock, so it never waits behind a change. A malformed, unknown or role-less Tenant is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces<TenantLabelResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/logs", static (HttpContext context, AdminApiServices services) => TenantLogsApi.SearchAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantLogsRead),
                new QueryParameter(TenantLogsApi.TypeQuery, "One event type code, {domain}.{object}.{action}, as docs/audit-events.md publishes it."),
                new QueryParameter(
                    TenantLogsApi.UserQuery,
                    "A User: their UUID, their usr_ public ID, or an email, which resolves first to the User references on this Tenant's events whose detail holds exactly it. Events whose Actor or target is that User."),
                new QueryParameter(TenantLogsApi.ApplicationQuery, "An Application's UUID: events whose Actor or target is that client."),
                new QueryParameter(TenantLogsApi.OutcomeQuery, "success or failure: the events whose type the catalogue gives that outcome."),
                new QueryParameter(TenantLogsApi.FromQuery, "An ISO 8601 instant with Z or an offset: events at or after it."),
                new QueryParameter(TenantLogsApi.ToQuery, "An ISO 8601 instant with Z or an offset: events before it. It must come after from."),
                new QueryParameter(TenantLogsApi.CursorQuery, "The previous page's nextCursor: an evt_ public ID."))
            .WithName("SearchTenantLogs")
            .WithTags(TenantTag)
            .WithSummary("Search the path Tenant's Log: newest first, 50 a page.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope: no other Tenant's event is ever listed, and the " +
                "read isn't audited. Each event's evt_ ID, time, type code, the catalogue's outcome and summary, and its Actor and " +
                "target as internal references; never its detail, so no IP address, User-Agent or email. Every parameter is optional, " +
                "at most once, and they combine; each filters an indexed envelope column. nextCursor is the last event's ID when an " +
                "older page follows, else null; pass it back as cursor with the same filters. A parameter sent twice or empty, an " +
                "unknown outcome, a code that isn't three lower-case parts, a User that is not a UUID, a usr_ ID or an email, an Application " +
                "that isn't a UUID, a time that isn't an instant, from not before to, or a malformed cursor is 400 invalid_request. An " +
                "email no event names, like any search that matches nothing, is an empty list. A malformed, unknown or role-less " +
                "Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<TenantLogsResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/logs/{eventId}", static (HttpContext context, AdminApiServices services) => TenantLogsApi.GetAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantLogsRead),
                new PathParameter(TenantLogsApi.EventRouteValue, "The event's public ID, as the search lists it: evt_ and 26 base32 characters."))
            .WithName("GetTenantLogEvent")
            .WithTags(TenantTag)
            .WithSummary("One event of the path Tenant's Log, with its raw detail for an Editor or Owner.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope, and the read isn't audited. The same " +
                "fields as a search row. raw is set only when the caller holds tenant.log_detail.read in this Tenant (Editor and " +
                "Owner): the envelope, the seal (seq, and prevHash and hash in lowercase hex; null while unsealed, prevHash null " +
                "for a chain's first event) and the detail (IP address, User-Agent and email, each nullable; null when the event " +
                "has none). For anyone else raw is null and no detail is read. An eventId that isn't an evt_ ID is 400 " +
                "invalid_request. An event this Tenant doesn't have, including another Tenant's, is 404 not_found. A malformed, " +
                "unknown or role-less Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<TenantLogEventDetailResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/logs", static (HttpContext context, AdminApiServices services) => DeploymentLogsApi.SearchAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.DeploymentLogRead),
                new QueryParameter(TenantLogsApi.TypeQuery, "One event type code, {domain}.{object}.{action}, as docs/audit-events.md publishes it."),
                new QueryParameter(DeploymentLogsApi.AdminQuery, "An Admin's UUID: events whose Actor or target is that Admin."),
                new QueryParameter(DeploymentLogsApi.TenantQuery, "A Tenant's ten_ public ID: events whose target is that Tenant."),
                new QueryParameter(TenantLogsApi.OutcomeQuery, "success or failure: the events whose type the catalogue gives that outcome."),
                new QueryParameter(TenantLogsApi.FromQuery, "An ISO 8601 instant with Z or an offset: events at or after it."),
                new QueryParameter(TenantLogsApi.ToQuery, "An ISO 8601 instant with Z or an offset: events before it. It must come after from."),
                new QueryParameter(TenantLogsApi.CursorQuery, "The previous page's nextCursor: an evt_ public ID."))
            .WithName("SearchDeploymentLogs")
            .WithTags(Tag)
            .WithSummary("Search the Deployment Log: newest first, 50 a page.")
            .WithDescription(
                "Deployment Owner only. Read only, in one Deployment transaction, and the read isn't audited. The Deployment Log holds " +
                "bootstrap, Admin sign-in, recovery, Tenant and other Deployment events, never a Tenant's own. Each event's evt_ ID, " +
                "time, type code, the catalogue's outcome and summary (both null for a code no catalogue declares), and its Actor and " +
                "target as internal references; never its detail. Every parameter is optional, at most once, and they combine; each " +
                "filters an indexed envelope column. nextCursor is the last event's ID when an older page follows, else null; pass it " +
                "back as cursor with the same filters. A parameter sent twice or empty, an unknown outcome, a code that isn't three " +
                "lower-case parts, an Admin that isn't a UUID, a Tenant that isn't a ten_ ID, a time that isn't an instant, from not " +
                "before to, or a malformed cursor is 400 invalid_request. Any other Admin is 403 access_denied, audited as every " +
                "capability refusal is.")
            .Produces<TenantLogsResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/deployment/logs/{eventId}", static (HttpContext context, AdminApiServices services) => DeploymentLogsApi.GetAsync(context, services))
            .WithMetadata(
                DeploymentApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.DeploymentLogRead),
                new PathParameter(TenantLogsApi.EventRouteValue, "The event's public ID, as the search lists it: evt_ and 26 base32 characters."))
            .WithName("GetDeploymentLogEvent")
            .WithTags(Tag)
            .WithSummary("One event of the Deployment Log, with its raw detail.")
            .WithDescription(
                "Deployment Owner only. Read only, in one Deployment transaction, and the read isn't audited. The same fields as a " +
                "search row, and raw always: the envelope, the seal (seq, and prevHash and hash in lowercase hex; null while unsealed, " +
                "prevHash null for the chain's first event) and the detail (IP address, User-Agent and email, each nullable; null when " +
                "the event has none). An eventId that isn't an evt_ ID is 400 invalid_request. An event the Deployment Log doesn't " +
                "have, including a Tenant Log event, is 404 not_found. Any other Admin is 403 access_denied, audited as every " +
                "capability refusal is.")
            .Produces<TenantLogEventDetailResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/signing-keys", static (HttpContext context, AdminApiServices services) => SigningKeysApi.ListAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("ListSigningKeys")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's Signing Keys in every state: next, current, previous, retired and revoked.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Its signing keys only, never a Management key: next, then current, then " +
                "previous, then retired and revoked keys together, newest first; a retired key is listed whether or not its " +
                "Transit key is destroyed yet. Each key has its key ID (the kid tokens and JWKS carry), its algorithm, its " +
                "state and when it was created, and nothing of its key material. It reads the database only, so it answers " +
                "while key custody is down. It writes nothing. A malformed, unknown or role-less Tenant is 403 access_denied, " +
                "audited as every Tenant capability refusal is.")
            .Produces<SigningKeysResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/signing-keys/jwks", static (HttpContext context, AdminApiServices services) => SigningKeysApi.GetJwksAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetSigningKeysJwks")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's public JWKS sample, as its Tenant host serves it, and the JWKS URI.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. One public RSA key per published Signing Key (current, then next, then " +
                "previous), with exactly the members the Tenant's own JWKS serves: kty, use, alg, kid, n and e, never a private " +
                "member and never a Management key. The public halves come from key custody, and the URI is the Tenant's stored " +
                "issuer with /.well-known/jwks. Key custody down, or without a published key's version, is 503 for the whole " +
                "sample. It writes nothing. A malformed, unknown or role-less Tenant is 403 access_denied, audited as every " +
                "Tenant capability refusal is.")
            .Produces<SigningKeysJwksResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/signing-keys/rotate", static (HttpContext context, AdminApiServices services) => SigningKeysApi.RotateAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantSigningKeysRotate))
            .WithName("RotateSigningKeys")
            .WithTags(TenantTag)
            .WithSummary("Rotate the path Tenant's Signing Key now: next becomes current, and a new next is created.")
            .WithDescription(
                "Tenant Owners only; never a machine principal. It takes no body and needs no fresh assertion. Once the " +
                "Tenant's next signing key has been published for at least 15 minutes, the JWKS cache limit, it becomes " +
                "current, the current key becomes previous and stays published, and a new next key is created in key custody " +
                "first and then published, in one transaction that writes keys.signing_key.rotated, keys.signing_key.promoted " +
                "and keys.signing_key.created on the Tenant's own Log with the Admin as Actor. Management keys are never " +
                "rotated here, and nothing is retired. The answer is the Tenant's Signing Keys after the rotation, as the list " +
                "gives them. A next key published less than 15 minutes ago is 409 signing_key_not_ready, with retryAfterSeconds " +
                "and a Retry-After header saying how many seconds remain, and nothing is written. Key custody down is 503 and " +
                "nothing is written. A malformed, unknown or role-less Tenant, and a Viewer or Editor, is 403 access_denied, " +
                "audited as every Tenant capability refusal is.")
            .Produces<SigningKeysResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            // signing_key_not_ready, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/signing-keys/{keyId}/revoke", static (HttpContext context, AdminApiServices services) => SigningKeysApi.RevokeAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantSigningKeysRevoke),
                new FreshAssertionTarget(SigningKeysApi.KeyRouteValue),
                new JsonRequestBody(typeof(RevokeSigningKeyRequest)))
            .WithName("RevokeSigningKey")
            .WithTags(TenantTag)
            .WithSummary("Revoke one of the path Tenant's published Signing Keys: it leaves the JWKS at once and its private material is destroyed.")
            .WithDescription(
                "Tenant Owners only; never a machine principal. Needs a fresh assertion for tenant.signing_keys.revoke with this " +
                "keyId as its target, or 403 fresh_assertion_required. keyId is the key's kid as the list gives it, and must name " +
                "a next, current or previous signing key of the path Tenant. In one transaction the key becomes revoked, so the " +
                "Tenant's JWKS stops serving it at once (relying parties that cached the JWKS may accept its tokens for up to 15 " +
                "minutes), and a job to destroy its private material in key custody is queued, which retries on failure. A revoked " +
                "current key has the next key promoted at once, even if it was published less than 15 minutes ago, and a revoked " +
                "current or next key gets a new next key, created in key custody first. It writes keys.signing_key.revoked, then " +
                "keys.signing_key.promoted (or keys.signing_key.promoted_unaged when the next key was younger than 15 minutes) and " +
                "keys.signing_key.created as they apply, on the Tenant's own Log with the Admin as Actor. With revokeAccess true, " +
                "every Session, Token Family and refresh token of the Tenant is revoked too, in the same transaction, writing " +
                "sessions.access.revoked. The answer is the Tenant's Signing Keys after the revocation, as the list gives them. A " +
                "body that isn't JSON, misses revokeAccess or gives it another type is 400 invalid_request. A keyId that is " +
                "malformed, unknown, another Tenant's, a Management key's, or names a retired or already revoked key is 404 " +
                "not_found, and nothing is written. Key custody down is 503 and nothing is written. A malformed, unknown or " +
                "role-less Tenant, and a Viewer or Editor, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<SigningKeysResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/email-provider", static (HttpContext context, AdminApiServices services) => EmailProviderApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetEmailProvider")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's email provider, without its secret.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. With no provider, only configured: " +
                "false. Otherwise its kind, its non-secret settings as stored, the From address and name, when it was last " +
                "changed, and whether a secret is stored; never the secret or its ciphertext, which Host.Admin can't read. It " +
                "writes nothing. A malformed, unknown or role-less Tenant is 403 access_denied, audited as every Tenant " +
                "capability refusal is.")
            .Produces<EmailProviderResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/email-provider", static (HttpContext context, AdminApiServices services) => EmailProviderApi.SetAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantEmailProviderManage),
                new JsonRequestBody(typeof(SetEmailProviderRequest)))
            .WithName("SetEmailProvider")
            .WithTags(TenantTag)
            .WithSummary("Save the path Tenant's email provider: its kind, settings, From address and secret.")
            .WithDescription(
                "Tenant Owner only; never a machine principal. Needs a fresh assertion for tenant.email_provider.manage in " +
                "this Tenant, begun on POST /api/v1/tenants/{tenantId}/assertions, or 403 fresh_assertion_required. The save " +
                "replaces the provider: kind is smtp, sendgrid, postmark, mailgun, ses or custom_http, and settings holds " +
                "exactly that kind's members. The secret (an SMTP password, API key, server token, secret access key or auth " +
                "header value) is required on a first save, on a change of kind, for an SMTP username with none stored, and on any " +
                "change of settings but Postmark's messageStream, so a stored secret is never sent anywhere new; left out " +
                "otherwise, the stored one stays (the From address and name may change freely). An SMTP provider with no username takes no secret. The secret is " +
                "encrypted under the Tenant's email key before anything is written, stored only as that ciphertext, which " +
                "Host.Admin can't decrypt, and never returned or logged. A save that changes anything writes " +
                "notifications.email_provider.updated on the Tenant's own Log with the Admin as Actor, recording no setting " +
                "and no secret; an identical save with no secret writes nothing. The answer is the provider as GET gives it. " +
                "A body that isn't JSON, is over 65536 bytes or has a top-level member of the wrong type is 400 " +
                "email_provider_invalid with no errors; a field that breaks a rule is 400 email_provider_invalid naming each " +
                "field and reason (required, invalid or too_long), never its value. Nothing is sent and no connection is made: " +
                "sending is Story 4.5's. Key custody down is 503 and nothing is written. A malformed, unknown or role-less " +
                "Tenant, and a Viewer or Editor, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<EmailProviderResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/tenants/{tenantId}/email-provider", static (HttpContext context, AdminApiServices services) => EmailProviderApi.RemoveAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantEmailProviderManage))
            .WithName("RemoveEmailProvider")
            .WithTags(TenantTag)
            .WithSummary("Remove the path Tenant's email provider and its stored secret.")
            .WithDescription(
                "Tenant Owner only; never a machine principal. Needs a fresh assertion for tenant.email_provider.manage in " +
                "this Tenant, or 403 fresh_assertion_required. It takes no body. The provider and its ciphertext are deleted, " +
                "writing notifications.email_provider.removed on the Tenant's own Log with the Admin as Actor. A Tenant with " +
                "no provider is the same 204 and writes nothing. A malformed, unknown or role-less Tenant, and a Viewer or " +
                "Editor, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/connections/database", static (HttpContext context, AdminApiServices services) => DatabaseConnectionApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetDatabaseConnection")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's database Connection: its sign-up switch and password policy.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. The Tenant's one database Connection, " +
                "Username-Password: whether it is enabled, whether Users may sign up, and its password policy (minimum length, " +
                "strength, history count, dictionary and personal-data rules), and when it was last changed. A Tenant with no " +
                "Connection yet, such as one still being created, is 404 not_found. It writes nothing. A malformed, unknown or " +
                "role-less Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<DatabaseConnectionResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/connections/database/settings", static (HttpContext context, AdminApiServices services) => DatabaseConnectionApi.SetSettingsAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantConnectionsToggle),
                new JsonRequestBody(typeof(SetDatabaseConnectionSettingsRequest)))
            .WithName("SetDatabaseConnectionSettings")
            .WithTags(TenantTag)
            .WithSummary("Turn sign-up on or off for the path Tenant's database Connection.")
            .WithDescription(
                "Editors and Owners, and machine principals allowed tenant.connections.toggle, in an active Tenant. When " +
                "signupEnabled is false the Sign up link is hidden and no one can create an account. A change writes " +
                "directory.connection.updated on the Tenant's own Log, targeting the Tenant and recording no value; an unchanged " +
                "save writes nothing and is 200. The answer is the Connection as GET gives it. A body that isn't JSON, is over 4096 " +
                "bytes or has the wrong type is 400 connection_invalid with no errors; a missing signupEnabled is 400 " +
                "connection_invalid naming it. A Tenant that isn't active is 409 tenant_not_active. A malformed, unknown or " +
                "role-less Tenant, and a Viewer, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<DatabaseConnectionResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // tenant_not_active, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/connections/database/password-policy", static (HttpContext context, AdminApiServices services) => DatabaseConnectionApi.SetPasswordPolicyAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantPasswordPolicyManage),
                new JsonRequestBody(typeof(SetPasswordPolicyRequest)))
            .WithName("SetPasswordPolicy")
            .WithTags(TenantTag)
            .WithSummary("Replace the password policy of the path Tenant's database Connection.")
            .WithDescription(
                "Tenant Owners only, and machine principals allowed tenant.password_policy.manage, in an active Tenant. Every " +
                "member is required: minLength 12 to 64, strength good (the minimum and 3 of lower case, upper case, number and " +
                "special) or excellent (the same, and no more than 2 identical characters in a row), historyCount 0 to 24 (0 " +
                "turns it off), and the dictionary and personalData switches. A minimum below 12 is refused with the detail " +
                "\"Minimum is 12 characters.\". A change writes directory.connection.password_policy_updated on the Tenant's own " +
                "Log, targeting the Tenant and recording no value; an unchanged save writes nothing and is 200. Enforcing the " +
                "policy on a password is sign-up's and reset's. The answer is the Connection as GET gives it. A body that isn't " +
                "JSON, is over 4096 bytes or has a member of the wrong type is 400 connection_invalid with no errors; a field " +
                "that breaks a rule is 400 connection_invalid naming each field, its reason (required, invalid, below_minimum or " +
                "above_maximum) and the rule's text as detail. A Tenant that isn't active is 409 tenant_not_active. A malformed, " +
                "unknown or role-less Tenant, and a Viewer or Editor, is 403 access_denied, audited as every Tenant capability " +
                "refusal is.")
            .Produces<DatabaseConnectionResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // tenant_not_active, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/connections/database/applications", static (HttpContext context, AdminApiServices services) => ApplicationConnectionsApi.ListApplicationsAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("ListDatabaseConnectionApplications")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's Applications its database Connection is enabled for, ordered by name.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. Each Application the database " +
                "Connection is enabled for, while the Tenant enables the Connection: its ID, name and type. Neither a deleted " +
                "Application nor the Tenant's hidden system Application, which follows every Connection its Tenant enables, is " +
                "ever listed. A Tenant with no Connection yet is 404 not_found. It writes nothing. A malformed, unknown or " +
                "role-less Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<ConnectionApplicationsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/settings", static (HttpContext context, AdminApiServices services) => TenantSettingsApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetTenantSettings")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's settings a sign-up reads: its terms URL, default audience and Dev-only email verification switch.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. termsUrl and defaultAudience are null " +
                "when unset. emailVerificationOff is never true unless the Tenant is Dev now, and emailVerificationOffAvailable " +
                "says whether it is. It writes nothing. A malformed, unknown or role-less Tenant is 403 access_denied, audited as " +
                "every Tenant capability refusal is.")
            .Produces<TenantSettingsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/settings", static (HttpContext context, AdminApiServices services) => TenantSettingsApi.SetAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantSettingsManage),
                new JsonRequestBody(typeof(SetTenantSettingsRequest)))
            .WithName("SetTenantSettings")
            .WithTags(TenantTag)
            .WithSummary("Replace the path Tenant's terms URL, default audience and Dev-only email verification switch.")
            .WithDescription(
                "Editors and Owners, and machine principals allowed tenant.settings.manage, in an active Tenant. termsUrl is null " +
                "or an absolute https URL with no userinfo, at most 2048 characters. defaultAudience is null or the identifier of " +
                "one of the Tenant's APIs, never the built-in Management API; it is kept as text, so an API removed later leaves " +
                "token issue to fall back. emailVerificationOff is required, and true only in a Dev Tenant, judged under the " +
                "label's lock. A change writes tenancy.tenant.settings_updated on the Tenant's own Log, targeting the Tenant and " +
                "recording no value; an unchanged save writes nothing and is 200. The answer is the settings as GET gives them. A " +
                "body that isn't JSON, is over 16384 bytes or has a member of the wrong type is 400 tenant_settings_invalid with " +
                "no errors; a field that breaks a rule is 400 tenant_settings_invalid naming each field, its reason (required, " +
                "invalid, too_long, dev_only, not_found or built_in) and the rule's text as detail. A Tenant that isn't active is " +
                "409 tenant_not_active. A malformed, unknown or role-less Tenant, and a Viewer, is 403 access_denied, audited as " +
                "every Tenant capability refusal is.")
            .Produces<TenantSettingsResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            // tenant_not_active, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        // Story 6.1: the Passkeys page's one switch, apart from the settings card, whose contract is unchanged.
        app.MapGet("/api/v1/tenants/{tenantId}/settings/passkeys", static (HttpContext context, AdminApiServices services) => TenantSettingsApi.GetPasskeysAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetTenantPasskeySettings")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's Passkey settings: whether Hosted Login's Passkey offer after email verification is off.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. promptOff is false, so the offer shows, " +
                "until a Tenant turns it off. It writes nothing and holds no credential data. A malformed, unknown or role-less " +
                "Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<TenantPasskeySettingsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/settings/passkeys", static (HttpContext context, AdminApiServices services) => TenantSettingsApi.SetPasskeysAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantSettingsManage),
                new JsonRequestBody(typeof(SetTenantPasskeySettingsRequest)))
            .WithName("SetTenantPasskeySettings")
            .WithTags(TenantTag)
            .WithSummary("Turn Hosted Login's Passkey offer after email verification on or off for the path Tenant.")
            .WithDescription(
                "Editors and Owners, and machine principals allowed tenant.settings.manage, in an active Tenant. promptOff is " +
                "required: true stops Hosted Login offering a Passkey after a sign-up's email is verified, false offers it. A " +
                "change writes tenancy.tenant.settings_updated on the Tenant's own Log, targeting the Tenant and recording no " +
                "value; an unchanged save writes nothing and is 200. No other setting changes. The answer is the settings as GET " +
                "gives them. A body that isn't JSON, is over 1024 bytes, lacks promptOff or has it of the wrong type is 400 " +
                "tenant_settings_invalid. A Tenant that isn't active is 409 tenant_not_active. A malformed, unknown or role-less " +
                "Tenant, and a Viewer, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<TenantPasskeySettingsResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            // tenant_not_active, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        // Story 6.4: the Multi-factor auth page's policy and allowed Factors. Enforced at sign-in from Stories 6.5, 6.7 and 6.12.
        app.MapGet("/api/v1/tenants/{tenantId}/settings/mfa", static (HttpContext context, AdminApiServices services) => TenantSettingsApi.GetMfaAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetTenantMfaSettings")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's MFA policy, never or always, and which Factors Users may use.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. policy is never until a Tenant Owner " +
                "sets always; factors.totp (an authenticator app) and factors.securityKey (a roaming WebAuthn security key) are " +
                "true until a Tenant Owner disallows one; emailRecovery, whether Passkey-only Users may recover by email after a " +
                "24-hour delay, is false until a Tenant Owner allows it, and is the stored value, which counts only under " +
                "never. It writes nothing. A malformed, unknown or role-less Tenant is 403 access_denied, audited as every " +
                "Tenant capability refusal is.")
            .Produces<TenantMfaSettingsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/settings/mfa", static (HttpContext context, AdminApiServices services) => TenantSettingsApi.SetMfaAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantMfaPolicyManage),
                EvaluatesFreshAssertion.Instance,
                new JsonRequestBody(typeof(SetTenantMfaSettingsRequest)))
            .WithName("SetTenantMfaSettings")
            .WithTags(TenantTag)
            .WithSummary("Set the path Tenant's MFA policy, allowed Factors and email recovery.")
            .WithDescription(
                "Tenant Owner only, in an active Tenant; never a machine principal. policy (never or always), factors.totp and " +
                "factors.securityKey are all required; emailRecovery may be left out, which keeps the stored value; nothing " +
                "else is accepted. emailRecovery is stored under always too, but counts only under never. A lowering, decided " +
                "on the values the Tenant's locked row holds, is the policy going from always to never, or email recovery " +
                "coming to count when it didn't (allowing it under never, or moving to never with it allowed); it needs a fresh " +
                "assertion for tenant.mfa_policy.manage in this Tenant, begun on POST /api/v1/tenants/{tenantId}/assertions, " +
                "which is then used up whatever follows; raising the policy, changing only the Factors, turning email recovery " +
                "off and an unchanged save need none, and use up an unused grant this Session holds for it. A change writes " +
                "tenancy.tenant.mfa_policy_lowered for a lowering, whatever the Factors do, or " +
                "tenancy.tenant.mfa_policy_updated for any other change, on the Tenant's own Log, targeting the Tenant and " +
                "recording no value; an unchanged save writes nothing and is 200. No other setting changes. The answer is the " +
                "settings as GET gives them. A body that isn't JSON, is over 1024 bytes, misses a member, has an unknown one or " +
                "one of the wrong type, or names another policy, is 400 tenant_settings_invalid. A Tenant that isn't active is " +
                "409 tenant_not_active. A malformed, unknown or role-less Tenant, an Editor, a Viewer and a machine principal is " +
                "403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<TenantMfaSettingsResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            // tenant_not_active, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/applications", static (HttpContext context, AdminApiServices services) => ApplicationsApi.ListAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantConfigurationRead),
                new QueryParameter(ApplicationsApi.CursorQuery, "The previous page's nextCursor: an app_ public ID."))
            .WithName("ListApplications")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's Applications: newest first, 50 a page.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope: no other Tenant's Application is ever " +
                "listed, and neither is the Tenant's hidden system Application. Each Application's ID, which is also its client ID, " +
                "its name, its type, whether that type needs a client secret, and when it was created; never a secret. nextCursor " +
                "is the last Application's ID when an older page follows, else null; pass it back as cursor. A cursor sent twice, " +
                "empty or that isn't an app_ ID is 400 invalid_request. A malformed, unknown or role-less Tenant is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces<ApplicationListResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/users", static (HttpContext context, AdminApiServices services) => UsersApi.ListAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersRead),
                new QueryParameter(UsersApi.FieldQuery, "The one field to search by: email, user, connection or status. Sent with value, or neither is sent."),
                new QueryParameter(
                    UsersApi.ValueQuery,
                    "What the field must be: for email an address, matched exactly ignoring case; for user a usr_ ID; for connection database; for status unverified or active."),
                new QueryParameter(UsersApi.CursorQuery, "The previous page's nextCursor: a usr_ public ID."))
            .WithName("ListUsers")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's Users, optionally searched by one field: newest first, 50 a page.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope: no other Tenant's User is ever listed, and " +
                "the read isn't audited. Each User's usr_ ID, email, its Connection (database when it holds a password on the " +
                "Tenant's database Connection, else null), its status (unverified until its email is verified, then active) and when " +
                "it was created; never a credential, hash, Session, token or internal reference. field and value are sent together " +
                "or not at all; with neither, every User is listed. An email matches exactly, ignoring case, with no pattern or query " +
                "syntax. nextCursor is the last User's ID when an older page follows, else null; pass it back as cursor with the same " +
                "search. A parameter sent twice or empty, field without value or value without field, an unknown field, a user that " +
                "isn't a usr_ ID, a connection other than database, a status other than unverified or active, or a cursor that isn't a " +
                "usr_ ID is 400 invalid_request. A search that matches nothing, another Tenant's User ID included, is an empty list. " +
                "A malformed, unknown or role-less Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<UserListResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/users/{userId}", static (HttpContext context, AdminApiServices services) => UsersApi.GetAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersRead),
                new PathParameter(UsersApi.UserRouteValue, "The User's public ID, as the Users list shows it: usr_ and 26 base32 characters."))
            .WithName("GetUser")
            .WithTags(TenantTag)
            .WithSummary("One of the path Tenant's Users, with its last login and live Sessions.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope, and the read isn't audited. The list's " +
                "fields, whether its email is verified, its last login (the latest authentication time of any Session row still " +
                "kept, ended ones included, else null) and up to 50 of its live Sessions, newest first, with moreSessions true when " +
                "it has more. Each Session's start, authentication time, authentication methods as stored, Connection and expiry " +
                "(the earlier of its idle and absolute expiry); never a Session identifier, credential, hash, token or internal " +
                "reference. A userId that isn't a usr_ ID, names no User of this Tenant or names another Tenant's is the same 404 " +
                "not_found. A malformed, unknown or role-less Tenant is 403 access_denied, audited as every Tenant capability " +
                "refusal is.")
            .Produces<UserDetailResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/users", static (HttpContext context, AdminApiServices services) => UsersApi.CreateAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new JsonRequestBody(typeof(CreateUserRequest)))
            .WithName("CreateUser")
            .WithTags(TenantTag)
            .WithSummary("Create a User in the path Tenant with an email: unverified and with no password.")
            .WithDescription(
                "Tenant Editors and Owners. The email is trimmed, then must be an address of at most 254 characters with no space " +
                "or control character; it is kept as entered. The User starts unverified, with no password and no Connection, and " +
                "is never removed by the hourly purge of abandoned sign-ups; Send verification emails it a link to set its " +
                "password. In one transaction it writes the User and identity.user.created by the caller. A body that isn't JSON, " +
                "is over 4096 bytes, misses email or gives it another type, and an email that is empty, too long or not an " +
                "address, is 400 user_invalid with errors naming the email field (required, too_long or invalid), and nothing is " +
                "written. An address a User of this Tenant has already, compared ignoring case, is 409 user_email_taken, and " +
                "nothing is written; the same address in another Tenant is another User. The answer is the User as the list shows " +
                "it, and Location names it. A malformed, unknown or role-less Tenant, and a Viewer, is 403 access_denied, audited " +
                "as every Tenant capability refusal is.")
            .Produces<UserResponse>(StatusCodes.Status201Created)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            // user_email_taken, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost(
                "/api/v1/tenants/{tenantId}/users/{userId}/verification",
                static (HttpContext context, AdminApiServices services) => UsersApi.SendVerificationAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, "The User's public ID, as the Users list shows it: usr_ and 26 base32 characters."))
            .WithName("SendUserVerification")
            .WithTags(TenantTag)
            .WithSummary("Email one of the path Tenant's unverified Users a link to set its password and verify its email.")
            .WithDescription(
                "Tenant Editors and Owners. It takes no body. In one transaction every unused earlier link of the User stops " +
                "working, a new single-use link valid for 24 hours is stored (only its SHA-256), the verification email is queued " +
                "with the link encrypted under the Tenant's payload key, and identity.user.verification_sent is written by the " +
                "caller. The link opens Set your password on Hosted Login, which sets the User's password under the Tenant's " +
                "database Connection policy and verifies its email; it never signs the User in. The link is never in this answer, " +
                "the Log or any log: the answer is 202 with an empty object. The email worker's limit of 5 emails per recipient " +
                "every 15 minutes still applies, and an email past it is dropped without an error. A userId that isn't a usr_ ID, " +
                "names no User of this Tenant or names another Tenant's is the same 404 not_found. A User whose email is verified " +
                "already is 409 user_already_verified, and one that already holds a password (a Dev Tenant with verification off) " +
                "409 user_has_password; nothing is written. Key custody down is 503 and nothing is written. A malformed, unknown " +
                "or role-less Tenant, and a Viewer, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<UserVerificationSentResponse>(StatusCodes.Status202Accepted)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // user_already_verified, user_has_password and the request checks' tenant_mismatch.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost(
                "/api/v1/tenants/{tenantId}/users/{userId}/block",
                static (HttpContext context, AdminApiServices services) => UsersApi.BlockAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription))
            .WithName("BlockUser")
            .WithTags(TenantTag)
            .WithSummary("Block one of the path Tenant's Users: it can't sign in, and every Session and refresh token of it ends.")
            .WithDescription(
                "Tenant Editors and Owners. It takes no body. In one transaction the User is marked blocked, " +
                "identity.user.blocked is written by the caller, and every Session of the User ends and every Token Family " +
                "anchored to its Sessions is revoked with its tokens, with the reason user_blocked and sessions.access.revoked " +
                "by the caller. Access tokens already issued stay valid until they expire. A blocked User who signs in with the " +
                "correct password sees Blocked account; a wrong one is the same failure as for any User. There is no " +
                "self-service unlock: only Unblock ends it. 204 with no body. A userId that isn't a usr_ ID, names no User of " +
                "this Tenant or names another Tenant's is the same 404 not_found. A User blocked already is 409 " +
                "user_already_blocked, and nothing is written. A malformed, unknown or role-less Tenant, and a Viewer, is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // user_already_blocked and the request checks' tenant_mismatch.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost(
                "/api/v1/tenants/{tenantId}/users/{userId}/unblock",
                static (HttpContext context, AdminApiServices services) => UsersApi.UnblockAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription))
            .WithName("UnblockUser")
            .WithTags(TenantTag)
            .WithSummary("Unblock one of the path Tenant's blocked Users, so it can sign in again.")
            .WithDescription(
                "Tenant Editors and Owners. It takes no body. In one transaction the User's block is cleared and " +
                "identity.user.unblocked is written by the caller; nothing is revoked or restored, so the User signs in again. " +
                "204 with no body. A userId that isn't a usr_ ID, names no User of this Tenant or names another Tenant's is the " +
                "same 404 not_found. A User that isn't blocked is 409 user_not_blocked, and nothing is written. A malformed, " +
                "unknown or role-less Tenant, and a Viewer, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // user_not_blocked and the request checks' tenant_mismatch.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete(
                "/api/v1/tenants/{tenantId}/users/{userId}/sessions/{sessionId}",
                static (HttpContext context, AdminApiServices services) => UsersApi.RevokeSessionAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription),
                new PathParameter(
                    UsersApi.SessionRouteValue,
                    "The Session's public ID, as the User detail lists it: ses_ and 26 base32 characters, the sid its ID tokens carry."))
            .WithName("RevokeUserSession")
            .WithTags(TenantTag)
            .WithSummary("Sign one of a User's Sessions out: the Session ends and its refresh tokens stop working.")
            .WithDescription(
                "Tenant Editors and Owners. It takes no body. In one transaction the Session ends and every Token Family " +
                "anchored to it is revoked with its tokens, with the reason admin_revoke and sessions.access.revoked by the " +
                "caller. The User's other Sessions are untouched, and access tokens already issued stay valid until they " +
                "expire. 204 with no body. A userId or sessionId that is malformed, a User that isn't this Tenant's, and a " +
                "Session that isn't that User's, has ended or is another Tenant's, are the same 404 not_found. A malformed, " +
                "unknown or role-less Tenant, and a Viewer, is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete(
                "/api/v1/tenants/{tenantId}/users/{userId}/sessions",
                static (HttpContext context, AdminApiServices services) => UsersApi.RevokeSessionsAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription))
            .WithName("RevokeUserSessions")
            .WithTags(TenantTag)
            .WithSummary("Sign a User out everywhere: every Session ends and every refresh token stops working.")
            .WithDescription(
                "Tenant Editors and Owners. It takes no body. In one transaction every Session of the User ends and every Token " +
                "Family anchored to its Sessions is revoked with its tokens, with the reason admin_revoke and " +
                "sessions.access.revoked by the caller, even when the User has no live Session. Access tokens already issued " +
                "stay valid until they expire. The User isn't blocked: it can sign in again. 204 with no body. A userId that " +
                "isn't a usr_ ID, names no User of this Tenant or names another Tenant's is the same 404 not_found. A " +
                "malformed, unknown or role-less Tenant, and a Viewer, is 403 access_denied, audited as every Tenant " +
                "capability refusal is.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete(
                "/api/v1/tenants/{tenantId}/users/{userId}",
                static (HttpContext context, AdminApiServices services) => UsersApi.DeleteAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription))
            .WithName("DeleteUser")
            .WithTags(TenantTag)
            .WithSummary("Delete one of the path Tenant's Users: hide it and end its access now, and purge its rows by an Operation.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.users.manage; no fresh assertion and no " +
                "body. In one transaction, in the Tenant's own scope, it marks the User deleted, so the Users list, search, " +
                "detail, every User route and Hosted Login treat it as unknown at once; ends every Session of the User and " +
                "revokes every Token Family anchored to them, with the reason user_deleted and sessions.access.revoked by the " +
                "caller; and writes identity.user.deleted by the caller, with no email. Access tokens already issued stay valid " +
                "until they expire. There is no undelete. Then it starts the Tenant's identity.user.purge Operation, which " +
                "removes the rows of every deleted User of the Tenant, module by module, and never the Log's records: 202 with " +
                "that Operation, and Location naming it under /api/v1/tenants/{tenantId}/operations. When one is already " +
                "running for the Tenant, it is that one; when one has failed, it is retried, rerunning only its failed steps. " +
                "The deletion commits first and the purge's start after it; a failure before the deletion commits is 503 " +
                "unavailable with nothing written, and a 503 after it, or a purge that couldn't start, keeps the deletion, " +
                "which an hourly sweep's Operation purges; the sweep also retries a failed one. Until the purge removes it, " +
                "a deleted User's address stays taken for Create user and sign-up. A userId that isn't a usr_ ID, names no User of this Tenant, another Tenant's or one already deleted " +
                "is the same 404 not_found, with nothing written. A malformed, unknown or role-less Tenant, and a Viewer, is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces<OperationResponse>(StatusCodes.Status202Accepted)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/applications/{applicationId}", static (HttpContext context, AdminApiServices services) => ApplicationsApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetApplication")
            .WithTags(TenantTag)
            .WithSummary("One of the path Tenant's Applications.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. The same fields as the list, and never a " +
                "secret. An applicationId that isn't an app_ ID, names no Application of this Tenant, names another Tenant's or " +
                "names the hidden system Application is the same 404 not_found. A malformed, unknown or role-less Tenant is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces<ApplicationResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/applications", static (HttpContext context, AdminApiServices services) => ApplicationsApi.CreateAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantApplicationsManage),
                new JsonRequestBody(typeof(CreateApplicationRequest)))
            .WithName("CreateApplication")
            .WithTags(TenantTag)
            .WithSummary("Create an Application in the path Tenant, with a name and a type and no secret.")
            .WithDescription(
                "Tenant Editors and Owners. The type is spa (single-page), web (regular web), native or machine " +
                "(machine-to-machine); web and machine need a client secret, which isn't created here, so until one is the " +
                "Application can't authenticate. It starts with no redirect URI and no audience; machine is allowed " +
                "client_credentials and web authorization_code, and spa and native nothing yet. The name is trimmed, then 1 to 200 " +
                "characters with no control character, and two Applications may share one. In one transaction it writes the " +
                "Application and directory.application.created by the caller. A body that isn't JSON, is over 4096 bytes, misses " +
                "a field or has the wrong type, and an invalid name or type, is 400 application_invalid, with nothing written. " +
                "Location names the new Application.")
            .Produces<ApplicationResponse>(StatusCodes.Status201Created)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/applications/{applicationId}/settings", static (HttpContext context, AdminApiServices services) => ApplicationsApi.UpdateSettingsAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantApplicationCallbacksManage),
                EvaluatesFreshAssertion.Instance,
                new FreshAssertionTarget(ApplicationsApi.ApplicationRouteValue),
                new JsonRequestBody(typeof(ApplicationSettingsRequest)))
            .WithName("UpdateApplicationSettings")
            .WithTags(TenantTag)
            .WithSummary("Save an Application's callback, logout and web origin URLs and its grant types.")
            .WithDescription(
                "Tenant Editors and Owners; never a machine principal. The body is the full settings, and every list is required " +
                "and replaces what is stored. Every URL is absolute, at most 2000 characters, with no fragment, user info or " +
                "wildcard, and https, or http on 127.0.0.1 or [::1] only; each list holds at most 10 distinct lines. A native " +
                "Application may also register custom-scheme callback and logout URLs, such as com.example.app:/callback, and has " +
                "no web origin; a machine Application has no URL at all. A web origin is scheme://host[:port] alone. Grants are [] " +
                "or [client_credentials] for machine, and [], [authorization_code] or [authorization_code, refresh_token] " +
                "otherwise, in any order, stored sorted. URLs are matched exactly; only a native Application's loopback " +
                "redirect URI may differ in port. Any rule broken is 400 application_invalid with errors naming each field, line " +
                "and reason; a body that isn't JSON, is over 131072 bytes, misses a list or holds a null is 400 " +
                "application_invalid with no errors. In a Prod Tenant a new custom-scheme URL needs acknowledgeCustomScheme: " +
                "true, or it is 400 custom_scheme_acknowledgement_required, and a changed set of callback URLs needs a fresh " +
                "assertion for tenant.application_callbacks.manage on this applicationId, begun on POST " +
                "/api/v1/tenants/{tenantId}/assertions and used up once the locked label is found to be Prod. A save that " +
                "changes something writes directory.application.updated, and in a Prod Tenant that gains a callback " +
                "directory.application.prod_callback_added; a save that changes nothing writes nothing and is 200. An " +
                "applicationId that isn't an app_ ID, names no Application of this Tenant, another Tenant's or the hidden " +
                "system Application is the same 404 not_found.")
            .Produces<ApplicationResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/applications/{applicationId}/tokens", static (HttpContext context, AdminApiServices services) => ApplicationsApi.UpdateTokensAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantApplicationsManage),
                new JsonRequestBody(typeof(ApplicationTokensRequest)))
            .WithName("UpdateApplicationTokens")
            .WithTags(TenantTag)
            .WithSummary("Save an Application's access, ID and refresh token lifetimes.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.applications.manage; no fresh assertion. " +
                "The body is all four lifetimes, in whole seconds, and replaces what is stored: accessTokenLifetime and " +
                "idTokenLifetime 1 to 3600 (1 hour), refreshTokenAbsoluteLifetime 1 to 7776000 (90 days) from the refresh " +
                "token family's authorization, and refreshTokenInactivityLifetime 1 to 2592000 (30 days) from each refresh " +
                "token's issue. The defaults are 900, 900, 2592000 and 604800. A value over its limit is 400 " +
                "application_invalid with errors naming each field, reason above_maximum and the limit as maximum; under 1 is " +
                "below_minimum. A body that isn't JSON, is over 4096 bytes, misses a lifetime, or holds one that isn't a JSON " +
                "whole number or is a whole number outside the 32-bit signed integer range (such as 99999999999) is 400 " +
                "application_invalid with no errors. Tokens issued after the save use the new lifetimes; a " +
                "shortened absolute lifetime also ends older refresh token families at their next refresh. A save that changes " +
                "something writes directory.application.updated; a save that changes nothing writes nothing and is 200. An " +
                "applicationId that isn't an app_ ID, names no Application of this Tenant, another Tenant's or the hidden " +
                "system Application is the same 404 not_found.")
            .Produces<ApplicationResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/tenants/{tenantId}/applications/{applicationId}", static (HttpContext context, AdminApiServices services) => ApplicationsApi.DeleteAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantApplicationsManage))
            .WithName("DeleteApplication")
            .WithTags(TenantTag)
            .WithSummary("Delete an Application: revoke its refresh tokens and grants now, and purge its rows by an Operation.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.applications.manage; no fresh assertion and " +
                "no body. In one transaction, in the Tenant's own scope, it marks the Application deleted, so every read and the " +
                "token, authorize and revocation endpoints treat it as unknown at once; revokes its live client secrets; revokes " +
                "every refresh token and grant of it through the one revocation path, writing sessions.access.revoked; and writes " +
                "directory.application.deleted by the caller. Access tokens it already holds stay valid until they expire. Users " +
                "aren't affected. There is no undelete. Then it starts the Tenant's directory.application.purge Operation, which " +
                "removes the rows of every deleted Application of the Tenant, module by module: 202 with that Operation, and " +
                "Location naming it under /api/v1/tenants/{tenantId}/operations. When one is already running or failed for the " +
                "Tenant, it is that one. The deletion commits first and the purge's start after it; a failure before the deletion " +
                "commits is 503 unavailable with nothing written, and one after it keeps the deletion, which the next deletion's " +
                "Operation purges. An applicationId that isn't an app_ ID, names no Application of this Tenant, " +
                "another Tenant's, one already deleted or the hidden system Application is the same 404 not_found, with nothing " +
                "written.")
            .Produces<OperationResponse>(StatusCodes.Status202Accepted)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/applications/{applicationId}/connections", static (HttpContext context, AdminApiServices services) => ApplicationConnectionsApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("ListApplicationConnections")
            .WithTags(TenantTag)
            .WithSummary("The Connections Users can sign in to an Application through.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. Each of the Tenant's Connections, in v1 " +
                "the one database Connection, whose connectionId is database: its name, its kind, whether it is enabled for " +
                "this Application, and whether the Tenant enables it at all (tenantEnabled). Users sign in to the Application " +
                "through a Connection only when both are true; a new Application starts with every Connection its Tenant " +
                "enables on. An applicationId that isn't an app_ ID, names no Application of this Tenant, another Tenant's, a " +
                "deleted one or the hidden system Application is the same 404 not_found. It writes nothing. A malformed, " +
                "unknown or role-less Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<ApplicationConnectionsResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/applications/{applicationId}/connections/{connectionId}", static (HttpContext context, AdminApiServices services) => ApplicationConnectionsApi.SetAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantConnectionsToggle),
                new JsonRequestBody(typeof(SetApplicationConnectionRequest)))
            .WithName("SetApplicationConnection")
            .WithTags(TenantTag)
            .WithSummary("Turn a Connection on or off for one Application.")
            .WithDescription(
                "Editors and Owners, and machine principals allowed tenant.connections.toggle, in an active Tenant. When enabled " +
                "is false, Hosted Login no longer offers the Connection to this Application and refuses its requests through it, " +
                "and a Session started through it no longer skips Login for this Application; nothing is revoked, and tokens " +
                "already issued run to expiry. A change writes directory.application_connection.updated on the Tenant's own Log, " +
                "targeting the Application and recording no value; an unchanged toggle writes nothing and is 200. The answer is " +
                "the Connection as the list gives it. A body that isn't JSON, is over 4096 bytes or has no boolean enabled is 400 " +
                "connection_invalid with no errors. An applicationId that isn't an app_ ID, names no Application of this " +
                "Tenant, another Tenant's, a deleted one or the hidden system Application, and a connectionId other than " +
                "database, is the same 404 not_found, with nothing written. A Tenant that isn't active is 409 tenant_not_active. " +
                "A malformed, unknown or role-less Tenant, and a Viewer, is 403 access_denied, audited as every Tenant " +
                "capability refusal is.")
            .Produces<ApplicationConnectionResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // tenant_not_active, and the request checks' tenant_mismatch, which every state-changing Tenant route declares.
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets", static (HttpContext context, AdminApiServices services) => ApplicationSecretsApi.ListAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("ListApplicationSecrets")
            .WithTags(TenantTag)
            .WithSummary("An Application's live client secrets: never a value or hash.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. The live secrets, newest first: not " +
                "revoked and not past their expiry. Each has its sec_ ID, when it was created and, for a rotated-out secret still " +
                "in its 24-hour overlap, when it stops working; expiresAt is null for the current secret. No value, hash or part " +
                "of either is ever shown, and ended secrets are seen only in the Log. A spa or native Application always lists " +
                "none. An applicationId that isn't an app_ ID, names no Application of this Tenant, another Tenant's or the " +
                "hidden system Application is the same 404 not_found. A malformed, unknown or role-less Tenant is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces<ApplicationSecretListResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets", static (HttpContext context, AdminApiServices services) => ApplicationSecretsApi.CreateAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantClientSecretsManage),
                new FreshAssertionTarget(ApplicationsApi.ApplicationRouteValue))
            .WithName("CreateApplicationSecret")
            .WithTags(TenantTag)
            .WithSummary("Create or rotate a web or machine Application's client secret, shown in this response only.")
            .WithDescription(
                "Tenant Owners only; never a machine principal. Needs a fresh assertion for tenant.client_secrets.manage with " +
                "this applicationId as its target, begun on POST /api/v1/tenants/{tenantId}/assertions, which the request " +
                "checks use up before anything else, whatever follows, or 403 fresh_assertion_required. It takes no body. With " +
                "no current secret it creates one and writes directory.client_secret.created. With one it rotates: the current " +
                "secret keeps working for 24 hours, then stops, and directory.client_secret.rotated is written. The new secret " +
                "is {tenantPublicId}.{43 base64url characters}, 256 random bits, stored only as its SHA-256 and shown in this " +
                "201 alone, with Cache-Control: no-store, beside the live secrets after the write. An Application holds at most " +
                "two live secrets, so while a rotated-out one still overlaps it is 409 client_secret_limit_reached, and a spa or " +
                "native Application, which needs no secret, is 409 client_secret_not_applicable; neither writes anything. An " +
                "applicationId that isn't an app_ ID, names no Application of this Tenant, another Tenant's or the hidden " +
                "system Application is the same 404 not_found.")
            .Produces<ApplicationSecretCreatedResponse>(StatusCodes.Status201Created)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/applications/{applicationId}/secrets/{secretId}/revoke", static (HttpContext context, AdminApiServices services) => ApplicationSecretsApi.RevokeAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantClientSecretsManage),
                new FreshAssertionTarget(ApplicationsApi.ApplicationRouteValue))
            .WithName("RevokeApplicationSecret")
            .WithTags(TenantTag)
            .WithSummary("Revoke one of an Application's live client secrets, or end a rotated-out secret's overlap now.")
            .WithDescription(
                "Tenant Owners only; never a machine principal. Needs a fresh assertion for tenant.client_secrets.manage with " +
                "this applicationId as its target, as a create does, or 403 fresh_assertion_required. It takes no body. The " +
                "secret is refused at the token endpoint at once, and directory.client_secret.revoked is written. Revoking the " +
                "current secret is allowed even when it leaves none, and then the Application can't get tokens until a new one " +
                "is created. The answer is the live secrets after the write. A secretId that isn't a sec_ ID, names no secret " +
                "of this Application, or names one already revoked or expired, and an applicationId that isn't an app_ ID, names " +
                "no Application of this Tenant, another Tenant's or the hidden system Application, are the same 404 not_found.")
            .Produces<ApplicationSecretListResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/apis", static (HttpContext context, AdminApiServices services) => ApisApi.ListAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantConfigurationRead),
                new QueryParameter(ApisApi.CursorQuery, "The previous page's nextCursor: an api_ public ID."))
            .WithName("ListApis")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's APIs: the built-in Management API first, then newest first, 50 a page.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope: no other Tenant's API is ever listed. " +
                "Every Tenant has its built-in Gatekeep Management API (urn:gatekeep:management), so the list is never empty. " +
                "Each API's ID, name, identifier, whether it is built in, offline access, RBAC, its four token lifetimes and when " +
                "it was created. nextCursor is the last API's ID when another page follows, else null; pass it back as cursor. A " +
                "cursor sent twice, empty or that isn't an api_ ID is 400 invalid_request. A malformed, unknown or role-less " +
                "Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<ApiResourceListResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/apis", static (HttpContext context, AdminApiServices services) => ApisApi.CreateAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantApisManage),
                new JsonRequestBody(typeof(CreateApiRequest)))
            .WithName("CreateApi")
            .WithTags(TenantTag)
            .WithSummary("Create an API in the path Tenant, with a name and an identifier that never changes.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.apis.manage; no fresh assertion. The name " +
                "is trimmed, then 1 to 200 characters with no control character, and two APIs may share one. The identifier is " +
                "the audience its tokens will name: 1 to 255 characters, an absolute URI with a scheme and no fragment or white " +
                "space, such as https://api.example.com, matched exactly, case included. Use a different identifier in each " +
                "environment. It can't be changed later. An identifier under urn:gatekeep: is reserved for the built-in " +
                "Management API. The API starts with offline access and RBAC off, the default token lifetimes and no Permission. " +
                "In one transaction it writes the API and directory.api.created by the caller. A body that isn't JSON, is over " +
                "4096 bytes, misses a field or has the wrong type is 400 api_invalid with no errors; an invalid name or " +
                "identifier is 400 api_invalid with errors naming each field and reason (invalid or reserved); an identifier " +
                "another API of this Tenant has is 409 api_identifier_taken. Nothing is written on any of them. The answer is " +
                "the API with its Permissions, and Location names it.")
            .Produces<ApiResourceDetailResponse>(StatusCodes.Status201Created)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/apis/{apiId}", static (HttpContext context, AdminApiServices services) => ApisApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetApi")
            .WithTags(TenantTag)
            .WithSummary("One of the path Tenant's APIs, with its Permissions.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. The same fields as the list, its " +
                "Permissions by value, each with its description, and its grants: each machine-to-machine Application " +
                "authorized on it, ordered by name, with its applicationId, name and the Permissions it holds. An apiId that isn't an api_ ID, names no API of this Tenant " +
                "or names another Tenant's is the same 404 not_found. A malformed, unknown or role-less Tenant is 403 " +
                "access_denied, audited as every Tenant capability refusal is.")
            .Produces<ApiResourceDetailResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/apis/{apiId}/settings", static (HttpContext context, AdminApiServices services) => ApisApi.UpdateSettingsAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantApisManage),
                new JsonRequestBody(typeof(ApiSettingsRequest)))
            .WithName("UpdateApiSettings")
            .WithTags(TenantTag)
            .WithSummary("Save an API's offline access, RBAC and token lifetimes.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.apis.manage; no fresh assertion. The body is " +
                "every setting and replaces what is stored: offlineAccess and rbac, and the four lifetimes in whole seconds with " +
                "an Application's limits: accessTokenLifetime and idTokenLifetime 1 to 3600, refreshTokenAbsoluteLifetime 1 to " +
                "7776000 and refreshTokenInactivityLifetime 1 to 2592000. The defaults are 900, 900, 2592000 and 604800. A token " +
                "for this API lives the shorter of its lifetime and its Application's. A value over its limit is 400 api_invalid " +
                "with errors naming each field, reason above_maximum and the limit as maximum; under 1 is below_minimum. A body " +
                "that isn't JSON, is over 4096 bytes, misses a field, or holds a lifetime that isn't a JSON whole number in the " +
                "32-bit range is 400 api_invalid with no errors. The built-in Management API's settings may be saved too; its " +
                "identifier and Permissions can't. A save that changes something writes directory.api.updated; one that changes " +
                "nothing writes nothing and is 200. The answer is the API with its Permissions. An apiId that isn't an api_ ID, " +
                "names no API of this Tenant or names another Tenant's is the same 404 not_found.")
            .Produces<ApiResourceDetailResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/apis/{apiId}/permissions", static (HttpContext context, AdminApiServices services) => ApisApi.AddPermissionAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantApisManage),
                new JsonRequestBody(typeof(AddApiPermissionRequest)))
            .WithName("AddApiPermission")
            .WithTags(TenantTag)
            .WithSummary("Add a resource:action Permission to an API.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.apis.manage; no fresh assertion. The value " +
                "is resource:action, lowercase, each part a letter or digit followed by up to 63 letters, digits, _, . or -, " +
                "such as invoices:read, and unique in the API; the description is trimmed, then 0 to 200 characters with no " +
                "control character, and may be left out. An API holds at most 200 Permissions. It writes the Permission and " +
                "directory.api.permission_added by the caller. A body that isn't JSON, is over 4096 bytes or misses the value is " +
                "400 api_invalid with no errors; an invalid value or description is 400 api_invalid with errors naming each " +
                "field; a value the API has is 409 permission_taken; an API at its limit is 409 permission_limit_reached; the " +
                "built-in Management API, whose Permissions are fixed, is 409 api_built_in. Nothing is written on any of them. " +
                "The answer is the API with its Permissions, and Location names the API. An apiId that isn't an api_ ID, names " +
                "no API of this Tenant or names another Tenant's is the same 404 not_found.")
            .Produces<ApiResourceDetailResponse>(StatusCodes.Status201Created)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/tenants/{tenantId}/apis/{apiId}/permissions/{value}", static (HttpContext context, AdminApiServices services) => ApisApi.RemovePermissionAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantApisManage))
            .WithName("RemoveApiPermission")
            .WithTags(TenantTag)
            .WithSummary("Remove one of an API's Permissions.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.apis.manage; no fresh assertion and no body. " +
                "The value is the Permission's, such as invoices:read. It deletes every machine-to-machine grant of it and " +
                "every Role's hold of it, then the Permission, and writes directory.api.permission_removed by the caller: 204. " +
                "The built-in Management API's Permissions are fixed: 409 " +
                "api_built_in. An apiId that isn't an api_ ID, names no API of this Tenant or another Tenant's, and a value the " +
                "API has no Permission by, are the same 404 not_found. Nothing is written on any refusal.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/apis/{apiId}/grants/{applicationId}", static (HttpContext context, AdminApiServices services) => ApisApi.SetGrantAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantApisManage),
                new JsonRequestBody(typeof(SetApiGrantRequest)))
            .WithName("SetApiGrant")
            .WithTags(TenantTag)
            .WithSummary("Authorize a machine-to-machine Application on an API, with the Permissions it may be issued.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.apis.manage; no fresh assertion. The body's " +
                "permissions replace what the Application holds on this API: 1 to 200 distinct values, each one of this API's " +
                "Permissions. Its next Client Credentials token for this API carries only granted Permissions, narrowed to the " +
                "scope it asks for. A set that changes writes the grant and directory.api.grant_updated by the caller, naming the " +
                "API; an unchanged set writes nothing and is 200. A body that isn't JSON, is over 32768 bytes or misses " +
                "permissions is 400 api_invalid with no errors. An empty list is 400 api_invalid with one error on the field " +
                "permissions, no index and reason invalid, and a list of more than 200 the same with reason too_many; otherwise " +
                "each value that is malformed, repeated or not a Permission of this API is an error on permissions naming the " +
                "value's index and the reason (invalid, duplicate or unknown). An Application that isn't " +
                "machine-to-machine is 409 application_not_machine; the built-in Management API, which only a Tenant Owner grants " +
                "in a later release, is 409 api_built_in. An apiId or applicationId that is malformed, unknown, another " +
                "Tenant's, a deleted Application or the hidden system Application is the same 404 not_found. Nothing is written " +
                "on any refusal. The answer is the API with its Permissions and grants.")
            .Produces<ApiResourceDetailResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/tenants/{tenantId}/apis/{apiId}/grants/{applicationId}", static (HttpContext context, AdminApiServices services) => ApisApi.RemoveGrantAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantApisManage))
            .WithName("RemoveApiGrant")
            .WithTags(TenantTag)
            .WithSummary("Remove a machine-to-machine Application's authorization on an API.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.apis.manage; no fresh assertion and no body. " +
                "It deletes every Permission of this API granted to the Application and writes directory.api.grant_removed by " +
                "the caller, naming the API: 204. Its next token for this API carries no Permission. An Application with no grant " +
                "here is 204 too, with nothing written. The built-in Management API is 409 api_built_in. An apiId or " +
                "applicationId that is malformed, unknown, another Tenant's, a deleted Application or the hidden system " +
                "Application is the same 404 not_found.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/roles", static (HttpContext context, AdminApiServices services) => RolesApi.ListAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantConfigurationRead),
                new QueryParameter(RolesApi.CursorQuery, "The previous page's nextCursor: a rol_ public ID."))
            .WithName("ListRoles")
            .WithTags(TenantTag)
            .WithSummary("The path Tenant's Roles, by name, 50 a page.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope: no other Tenant's Role is ever listed. " +
                "Each Role's ID, name, description, how many Permissions it holds and when it was created, ordered by name " +
                "compared case-insensitively. nextCursor is an opaque place after the page's last Role when another page follows, " +
                "else null; pass it back unchanged as cursor, which still works when that Role was renamed or deleted since. A " +
                "cursor sent twice, empty or not one this list gave is 400 invalid_request. A malformed, " +
                "unknown or role-less Tenant is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<RoleListResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/roles", static (HttpContext context, AdminApiServices services) => RolesApi.CreateAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantRolesManage),
                new JsonRequestBody(typeof(CreateRoleRequest)))
            .WithName("CreateRole")
            .WithTags(TenantTag)
            .WithSummary("Create a Role in the path Tenant, with a name and an optional description.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.roles.manage; no fresh assertion. The name " +
                "is trimmed, then 1 to 100 characters with no control character, and unique in the Tenant compared " +
                "case-insensitively. The description is trimmed, then 0 to 200 characters with no control character, and may " +
                "be left out. The Role starts with no Permission. In one transaction it writes the Role and " +
                "directory.role.created by the caller. A body that isn't JSON, is over 4096 bytes, misses the name or has the " +
                "wrong type is 400 role_invalid with no errors; an invalid name or description is 400 role_invalid with errors " +
                "naming each field and reason invalid; a name another Role of this Tenant has is 409 role_name_taken. Nothing " +
                "is written on any of them. The answer is the Role with its Permissions, and Location names it.")
            .Produces<RoleDetailResponse>(StatusCodes.Status201Created)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/roles/{roleId}", static (HttpContext context, AdminApiServices services) => RolesApi.GetAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantConfigurationRead))
            .WithName("GetRole")
            .WithTags(TenantTag)
            .WithSummary("One of the path Tenant's Roles, with the Permissions it holds.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. The same fields as the list, and the " +
                "Permissions it holds, ordered by API name then value, each with its API's ID, name and identifier and its " +
                "value and description. A roleId that isn't a rol_ ID, names no Role of this Tenant or names another Tenant's " +
                "is the same 404 not_found. A malformed, unknown or role-less Tenant is 403 access_denied, audited as every " +
                "Tenant capability refusal is.")
            .Produces<RoleDetailResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPatch("/api/v1/tenants/{tenantId}/roles/{roleId}", static (HttpContext context, AdminApiServices services) => RolesApi.UpdateAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantRolesManage),
                new JsonRequestBody(typeof(UpdateRoleRequest)))
            .WithName("UpdateRole")
            .WithTags(TenantTag)
            .WithSummary("Rename a Role or change its description.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.roles.manage; no fresh assertion. A field " +
                "left out or null keeps its value; each one sent has the create's rules. A save that changes something writes " +
                "the Role and directory.role.updated by the caller; one that changes nothing writes nothing and is 200. A body " +
                "that isn't JSON, is over 4096 bytes or has the wrong type is 400 role_invalid with no errors; an invalid name " +
                "or description is 400 role_invalid with errors naming each field; a name another Role of this Tenant has, " +
                "compared case-insensitively, is 409 role_name_taken. The answer is the Role with its Permissions. A roleId " +
                "that isn't a rol_ ID, names no Role of this Tenant or names another Tenant's is the same 404 not_found.")
            .Produces<RoleDetailResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/tenants/{tenantId}/roles/{roleId}", static (HttpContext context, AdminApiServices services) => RolesApi.DeleteAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantRolesManage))
            .WithName("DeleteRole")
            .WithTags(TenantTag)
            .WithSummary("Delete a Role, every Permission it holds and every assignment of it.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.roles.manage; no fresh assertion and no " +
                "body. In one transaction it removes the Role from every User holding it, writing directory.user.role_removed " +
                "by the caller for each, the User as target (Story 5.7); deletes the Permissions the Role holds, then the Role; " +
                "and writes directory.role.deleted by the caller: 204. Those Users' next tokens no longer carry the Role's " +
                "Permissions. A roleId that isn't a rol_ ID, names no Role of this Tenant or " +
                "names another Tenant's is the same 404 not_found.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/roles/{roleId}/permissions", static (HttpContext context, AdminApiServices services) => RolesApi.AddPermissionAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantRolesManage),
                new JsonRequestBody(typeof(AddRolePermissionRequest)))
            .WithName("AddRolePermission")
            .WithTags(TenantTag)
            .WithSummary("Add one of an API's Permissions to a Role.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.roles.manage; no fresh assertion. The body " +
                "names one of this Tenant's APIs by its api_ ID and one of its Permissions by value. It writes the Permission " +
                "to the Role and directory.role.permission_added by the caller: 204. The built-in Management API's Permissions " +
                "are never held by a Role: 409 api_built_in, before anything else about the value is checked. An API ID that " +
                "isn't an api_ ID is 400 role_invalid with an error on api, reason invalid; an API this Tenant has none of, " +
                "another Tenant's included, is 400 role_invalid with an error on api, reason permission_unknown; a value that " +
                "isn't one of the API's Permissions is the same on value. A Permission the Role holds already is 409 " +
                "role_permission_taken; a Role holding 100 Permissions is 400 role_invalid with an error on permissions, reason " +
                "too_many. A body that isn't JSON, is over 4096 bytes or misses a field is 400 role_invalid with no errors. " +
                "Nothing is written on any refusal. A roleId that isn't a rol_ ID, names no Role of this Tenant or names " +
                "another Tenant's is the same 404 not_found.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/tenants/{tenantId}/roles/{roleId}/permissions/{apiId}/{value}", static (HttpContext context, AdminApiServices services) => RolesApi.RemovePermissionAsync(context, services))
            .WithMetadata(TenantApiEndpoint.Instance, new RequiresCapability(AdminCapabilities.TenantRolesManage))
            .WithName("RemoveRolePermission")
            .WithTags(TenantTag)
            .WithSummary("Remove a Permission from a Role.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.roles.manage; no fresh assertion and no " +
                "body. The apiId is the Permission's API and the value its value, such as orders:read. It deletes the Role's " +
                "hold of the Permission, never the Permission itself, and writes directory.role.permission_removed by the " +
                "caller: 204. A roleId or apiId that isn't its kind of ID, names nothing of this Tenant or another Tenant's, " +
                "and a Permission the Role doesn't hold, are the same 404 not_found. Nothing is written on any refusal.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        // Story 5.7 (FR-32, FR-16): a User's Roles, from the User page, and an API's read-only RBAC matrix.
        app.MapGet("/api/v1/tenants/{tenantId}/users/{userId}/roles", static (HttpContext context, AdminApiServices services) => UserRolesApi.ListAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersRead),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription))
            .WithName("ListUserRoles")
            .WithTags(TenantTag)
            .WithSummary("The Roles one of the path Tenant's Users holds, and its effective Permissions.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. roles lists each Role the User holds, " +
                "with its ID, name and description, ordered by name. permissions lists the User's effective Permissions across " +
                "every API: each Permission any of its Roles holds, once, with its API's ID, name, identifier and RBAC setting, " +
                "and its value and description, ordered by API name then value. A token for an API carries them only while the " +
                "API's RBAC is on. A userId that isn't a usr_ ID, names no User of this Tenant, another Tenant's or a deleted one " +
                "is the same 404 not_found. A malformed, unknown or role-less Tenant is 403 access_denied, audited as every " +
                "Tenant capability refusal is.")
            .Produces<UserRolesResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/users/{userId}/roles", static (HttpContext context, AdminApiServices services) => UserRolesApi.AssignAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription),
                new JsonRequestBody(typeof(AssignUserRoleRequest)))
            .WithName("AssignUserRole")
            .WithTags(TenantTag)
            .WithSummary("Assign one of the path Tenant's Roles to one of its Users.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.users.manage; no fresh assertion. The body " +
                "names one of this Tenant's Roles by its rol_ ID. In one transaction, under the User's then the Role's row lock, " +
                "it writes the assignment and directory.user.role_assigned by the caller, the User as target: 204. The User's " +
                "next token for an API with RBAC on carries the Role's Permissions of that API. A Role the User holds already is " +
                "409 user_role_taken; a User holding 50 Roles is 400 user_role_invalid with an error on roles, reason too_many. A " +
                "body that isn't JSON, is over 4096 bytes or misses role is 400 user_role_invalid with no errors. A userId or " +
                "role that is malformed, names nothing of this Tenant, another Tenant's or a deleted one is the same 404 " +
                "not_found. Nothing is written on any refusal.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapDelete("/api/v1/tenants/{tenantId}/users/{userId}/roles/{roleId}", static (HttpContext context, AdminApiServices services) => UserRolesApi.RemoveAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUsersManage),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription),
                new PathParameter(UserRolesApi.RoleRouteValue, "The Role's public ID, as the User's Roles list it: rol_ and 26 base32 characters."))
            .WithName("RemoveUserRole")
            .WithTags(TenantTag)
            .WithSummary("Remove a Role from one of the path Tenant's Users.")
            .WithDescription(
                "Tenant Editors and Owners, and machine principals that hold tenant.users.manage; no fresh assertion and no " +
                "body. It deletes the User's hold of the Role, never the Role, and writes directory.user.role_removed by the " +
                "caller, the User as target: 204. The User's next token or refresh no longer carries the Role's Permissions; " +
                "access tokens already issued keep them until they expire. A userId or roleId that is malformed, names nothing of " +
                "this Tenant or another Tenant's, and a Role the User doesn't hold, are the same 404 not_found. Nothing is " +
                "written on any refusal.")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        // Story 5.8 (FR-49, NFR-14): a User's data export, logged first, then streamed from current state and never stored.
        app.MapPost("/api/v1/tenants/{tenantId}/users/{userId}/export", static (HttpContext context, AdminApiServices services) => UserExportApi.ExportAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUserDataExport),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription),
                new ResponseHeader(
                    StatusCodes.Status200OK,
                    "Content-Disposition",
                    "attachment; filename=\"gatekeep-user-{usr_ ID}-{yyyyMMddTHHmmssZ}.json\": the User's public ID and the export's UTC time."))
            .WithName("ExportUserData")
            .WithTags(TenantTag)
            .WithSummary("Export what the path Tenant holds about one of its Users, as a JSON download.")
            .WithDescription(
                "Tenant Owners, and machine principals that hold tenant.user_data.export; no fresh assertion and no body. First, " +
                "in its own transaction, it locks the live User and writes identity.user.exported by the caller, the User as " +
                "target, with no detail; only once that has committed is any of the document read, so no disclosure goes " +
                "unlogged. Then it reads the User's current state and streams the document, format gatekeep.user-export.v1, as " +
                "it reads it: the User's profile and status, its active password's Connection and times and how many earlier " +
                "passwords are kept, its Passkeys (kind, creation and last use times, whether backed up; never a credential ID or " +
                "public key), its Roles and effective Permissions as GET /users/{userId}/roles gives them, every Session " +
                "row it has, live and ended, newest first, each with its Token Families (Application, scopes, status, creation " +
                "time), and every retained Log event whose Actor or target it is, newest first, this export's own included. A Log " +
                "event's detail (IP address, User-Agent, email) is given only for an event the User itself caused, and only when " +
                "the caller also holds tenant.log_detail.read, as in the Log; other Actors are named by public ID only, never " +
                "their detail. Public IDs carry their prefixes, times are RFC 3339 UTC " +
                "and absent values are null. It holds no password or hash, Session identifier or hash, token, reference ID, " +
                "payload, link, code or secret. The answer is 200 application/json with Cache-Control: no-store and " +
                "Content-Disposition naming the file; no copy is kept in any table, file or cache, and nothing of it is logged. A " +
                "userId that isn't a usr_ ID, names no User of this Tenant, another Tenant's or a deleted one is the same 404 " +
                "not_found, and nothing is written; a User deleted between the event and the read is 404 before any of the body " +
                "is sent. A failure to write the event is 503 with no body. An Editor or Viewer is 403 access_denied, audited " +
                "as every Tenant capability refusal is.")
            .Produces<UserExportResponse>(StatusCodes.Status200OK, "application/json")
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        // Story 5.9 (FR-49, FR-48, NFR-14): a User's erasure, a deletion whose purge also removes the Log detail about it.
        app.MapPost("/api/v1/tenants/{tenantId}/users/{userId}/erase", static (HttpContext context, AdminApiServices services) => UsersApi.EraseAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantUserDataErase),
                new PathParameter(UsersApi.UserRouteValue, UserIdDescription))
            .WithName("EraseUserData")
            .WithTags(TenantTag)
            .WithSummary("Erase one of the path Tenant's Users: delete it and end its access now, and purge its rows and its Log detail by an Operation.")
            .WithDescription(
                "Tenant Owners, and machine principals that hold tenant.user_data.erase; no fresh assertion and no body. In one " +
                "transaction, in the Tenant's own scope, it locks the live User and marks it deleted and for erasure at the same " +
                "instant, so the Users list, search, detail, every User route and Hosted Login treat it as unknown at once; ends " +
                "every Session of the User and revokes every Token Family anchored to them, with the reason user_deleted and " +
                "sessions.access.revoked by the caller; and writes identity.user.erased by the caller, the User as target, with " +
                "no detail. Access tokens already issued stay valid until they expire. There is no undo. Then it starts the " +
                "Tenant's identity.user.purge Operation, exactly as DELETE /users/{userId} does: it removes the User's rows and, " +
                "for an erased User, every Log detail row (IP address, User-Agent, email) of an event whose Actor or target is " +
                "the User, and every detail row holding its email, compared case-insensitively. The Log's events themselves stay, " +
                "by internal reference, and the hash chain is unchanged. 202 with that Operation, and Location naming it under " +
                "/api/v1/tenants/{tenantId}/operations. When one is already running for the Tenant, it is that one; when one has " +
                "failed, it is retried, rerunning only its failed steps. The erasure commits first and the purge's start after " +
                "it; a failure before the erasure commits is 503 unavailable with nothing written, and a 503 after it, or a purge " +
                "that couldn't start, keeps the erasure, which an hourly sweep's Operation finishes. A userId that isn't a usr_ " +
                "ID, names no User of this Tenant, another Tenant's or one already deleted is the same 404 not_found, with " +
                "nothing written. An Editor or Viewer is 403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<OperationResponse>(StatusCodes.Status202Accepted)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            // The request checks' tenant_mismatch: every state-changing Tenant route declares it (AdminOpenApi).
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/api/v1/tenants/{tenantId}/apis/{apiId}/roles", static (HttpContext context, AdminApiServices services) => UserRolesApi.MatrixAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantConfigurationRead),
                new PathParameter(UserRolesApi.ApiRouteValue, "The API's public ID, as the APIs list shows it: api_ and 26 base32 characters."))
            .WithName("GetApiRoles")
            .WithTags(TenantTag)
            .WithSummary("One of the path Tenant's APIs' RBAC matrix: its Permissions and the Roles that hold them.")
            .WithDescription(
                "Any Tenant Role in the path Tenant. Read only, in the Tenant's own scope. api is the API's ID, name, identifier " +
                "and RBAC setting; permissions are its Permissions by value, each with its description; roles are only the Roles " +
                "that hold at least one of them, ordered by name, each with its ID, name and the values it holds in ordinal " +
                "order. An apiId that isn't an api_ ID, names no API of this Tenant, another Tenant's or the built-in Management " +
                "API, whose Permissions no Role holds, is the same 404 not_found. A malformed, unknown or role-less Tenant is " +
                "403 access_denied, audited as every Tenant capability refusal is.")
            .Produces<ApiRolesResponse>(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status404NotFound, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPut("/api/v1/tenants/{tenantId}/label", static (HttpContext context, AdminApiServices services) => TenantLabelApi.SetAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantLabelManage),
                EvaluatesFreshAssertion.Instance,
                new JsonRequestBody(typeof(SetTenantLabelRequest)))
            .WithName("SetTenantLabel")
            .WithTags(TenantTag)
            .WithSummary("Change the path Tenant's environment label.")
            .WithDescription(
                "Tenant Owner only, in an active Tenant. The only request that changes a Tenant's label after creation, and it " +
                "changes nothing else: no setting or policy changes with it. Removing the Prod label needs a fresh " +
                "assertion for tenant.label.manage in this Tenant, begun on POST /api/v1/tenants/{tenantId}/assertions, which is " +
                "used up once the locked label is found to be Prod, whatever follows; raising a label, moving between dev and " +
                "staging, and an unchanged label need none, and any change uses up an unused grant this Session holds for it. A change writes tenancy.tenant.label_changed, or " +
                "tenancy.tenant.prod_label_removed, on the Tenant's own Log. An unchanged label writes nothing and is 200. A body " +
                "that isn't JSON, is over 4096 bytes, misses label or has the wrong type, and an unknown label, is 400 " +
                "tenant_invalid. A Tenant still being created is 409 tenant_not_active. While GATEKEEP_CONFORMANCE_TENANT is set, " +
                "a change to prod is 409 conformance_tenant_set with a fixed detail, and nothing is written; a Tenant already Prod is unchanged.")
            .Produces<TenantLabelResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        app.MapPost("/api/v1/tenants/{tenantId}/assertions", static (HttpContext context, AdminApiServices services) => FreshAssertionApi.BeginForTenantAsync(context, services))
            .WithMetadata(
                TenantApiEndpoint.Instance,
                new RequiresCapability(AdminCapabilities.TenantConfigurationRead),
                new JsonRequestBody(typeof(FreshAssertionBeginRequest)))
            .WithName("BeginTenantFreshAssertion")
            .WithTags(TenantTag)
            .WithSummary("Begin confirming a sensitive action in the path Tenant with a fresh WebAuthn assertion.")
            .WithDescription(
                "Any Tenant Role in the path Tenant reaches it; the body names the action, a Tenant capability whose fresh " +
                "assertion isn't never, and its target exactly as the action's request will name it, or null. The action's own " +
                "capability is then decided from the same role: refused, it is 403 access_denied, counted and audited against the " +
                "path Tenant. A self-service action, a Deployment capability, a never capability, an unknown action, a target for an action whose route names none, or a body that " +
                "isn't JSON is 400 assertion_refused, with no challenge stored. Otherwise as the Deployment begin: request options " +
                "for the Admin RP ID with user verification required and no credential listed, bound to this Session, the action, " +
                "this Tenant and the target, answered once within 5 minutes on POST /api/v1/deployment/assertions/complete. A grant " +
                "for one Tenant never serves another. Each begin and complete counts towards 10 per Session in 15 minutes, then 429.")
            .Produces<AdminSignInOptionsResponse>(StatusCodes.Status200OK)
            .Produces<ApiProblem>(StatusCodes.Status400BadRequest, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ApiProblem>(StatusCodes.Status403Forbidden, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status409Conflict, AdminResponses.ProblemContentType)
            .Produces<ApiProblem>(StatusCodes.Status429TooManyRequests, AdminResponses.ProblemContentType)
            .Produces(StatusCodes.Status503ServiceUnavailable);

        return app;
    }

    /// <summary>
    /// The claim, in two transactions: the body is read under <see cref="ClaimBodyDeadline"/>, and
    /// the attempt is counted and committed, before anything is held, so a refused claim's count is
    /// never undone, a 429 compares nothing, and a slow sender holds no slot; then, in one of
    /// <see cref="AdminApiServices.MaxConcurrentClaims"/> slots and holding the row lock, the claim
    /// itself. A client with no address can't be counted on its own, so it is refused with 503.
    /// </summary>
    private static async Task ClaimAsync(HttpContext context, AdminApiServices services)
    {
        if (AdminRequestChecks.Client(context) is not { } client)
        {
            await AdminResponses.UnavailableAsync(context);
            return;
        }

        var cancellationToken = context.RequestAborted;
        var logger = context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Host.Admin");

        // A body that isn't JSON is a malformed claim, refused and counted like a wrong token.
        var token = IsJson(context.Request) ? await ReadTokenAsync(context.Request, cancellationToken) : [];
        try
        {
            Kernel.RateLimiting.RateLimitDecision decision;
            await using (var count = await services.BeginAsync(cancellationToken))
            {
                decision = await services.Limiter.AttemptAsync(count.CreateCommandContext(), AdminsContract.BootstrapClaimPolicy, client, cancellationToken);
                await count.CommitAsync(cancellationToken);
            }

            if (!decision.Allowed)
            {
                logger.LogInformation("A bootstrap claim was refused with {Problem}, trace {TraceId}.", AdminResponses.RateLimited, AdminResponses.TraceId(context));
                context.Response.Headers.RetryAfter = Math.Max(1, (long)Math.Ceiling(decision.RetryAfter.TotalSeconds))
                    .ToString(System.Globalization.CultureInfo.InvariantCulture);
                await AdminResponses.ProblemAsync(context, StatusCodes.Status429TooManyRequests, AdminResponses.RateLimited);
                return;
            }

            if (!services.ClaimSlots.Wait(0))
            {
                await AdminResponses.UnavailableAsync(context);
                return;
            }

            try
            {
                await ClaimInSlotAsync(context, services, token, logger);
            }
            finally
            {
                services.ClaimSlots.Release();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(token);
        }
    }

    private static async Task ClaimInSlotAsync(HttpContext context, AdminApiServices services, byte[] token, ILogger logger)
    {
        var cancellationToken = context.RequestAborted;

        BootstrapClaimResult result;
        DbException? commitFailure = null;
        await using (var scope = await services.BeginAsync(cancellationToken))
        {
            try
            {
                result = await services.Claimer.ClaimAsync(scope.CreateCommandContext(), new Secret<byte[]>(token), cancellationToken);
            }
            catch (DbException e) when (e.SqlState == LockNotAvailable)
            {
                AdminRequestChecks.Log(context, e);
                await AdminResponses.UnavailableAsync(context);
                return;
            }

            if (result.Status == BootstrapClaimStatus.Claimed)
            {
                // The lock is held and every write made: a client gone now mustn't undo it.
                try
                {
                    await scope.CommitAsync(CancellationToken.None);
                }
                catch (DbException e)
                {
                    commitFailure = e;
                }
            }
        }

        BootstrapClaimStatus? status = result.Status;
        if (commitFailure is not null)
        {
            // The server may have applied the commit before the failure reached this process.
            AdminRequestChecks.Log(context, commitFailure);
            status = await CommitOutcomeAsync(services, result.Session!);
            if (status is null)
            {
                await AdminResponses.UnavailableAsync(context);
                return;
            }
        }

        switch (status)
        {
            case BootstrapClaimStatus.Claimed:
                services.BootstrapCompleted();
                var session = result.Session!;

                // Committed: the only Session cookie goes out even if the client has gone.
                context.Response.StatusCode = StatusCodes.Status201Created;
                context.Response.Headers.SetCookie = session.SessionToken.Use(SessionCookie);
                await AdminResponses.JsonAsync(
                    context,
                    new BootstrapClaimResponse
                    {
                        CsrfToken = session.CsrfToken.Use(static t => t),
                        AdminId = session.AdminId,
                    },
                    cancellationToken: CancellationToken.None);
                return;

            case BootstrapClaimStatus.NotFound:
                // Completed by another claim since the checks looked: the same 404.
                await AdminResponses.NotFoundAsync(context);
                return;

            default:
                logger.LogInformation("A bootstrap claim was refused with {Problem}, trace {TraceId}.", AdminResponses.BootstrapRefused, AdminResponses.TraceId(context));
                await AdminResponses.ProblemAsync(context, StatusCodes.Status400BadRequest, AdminResponses.BootstrapRefused);
                return;
        }
    }

    /// <summary>
    /// After a commit that failed, what the database says happened: <c>Claimed</c> when this
    /// claim's Session is there, <c>NotFound</c> when bootstrap is complete without it, and null
    /// (a 503) when bootstrap is still open or the database can't say. Reading the state updates
    /// the cached completion flag.
    /// </summary>
    private static async Task<BootstrapClaimStatus?> CommitOutcomeAsync(AdminApiServices services, AdminSessionGrant session)
    {
        try
        {
            if (await services.IsBootstrapOpenAsync(CancellationToken.None))
            {
                return null;
            }

            AdminSession? mine;
            await using (var scope = await services.BeginAsync(CancellationToken.None))
            {
                mine = await services.Sessions.AuthenticateAsync(scope.CreateCommandContext(), session.SessionToken, CancellationToken.None);
                await scope.CommitAsync(CancellationToken.None);
            }

            return mine is null ? BootstrapClaimStatus.NotFound : BootstrapClaimStatus.Claimed;
        }
        catch (DbException)
        {
            return null;
        }
    }

    /// <summary>How long a small JSON body may take to arrive (Story 1.26's begin and redeem bodies).</summary>
    private static readonly TimeSpan BodyDeadline = TimeSpan.FromSeconds(10);

    private static readonly JsonSerializerOptions BodyJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 4,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
    };

    /// <summary>
    /// A small JSON body as <typeparamref name="T"/>, or null for anything malformed: not
    /// <c>application/json</c>, over <paramref name="maxBytes"/>, still arriving after 10 seconds,
    /// cut off or malformed on the wire (an <see cref="IOException"/>), or JSON that isn't one.
    /// Never throws but for the client's own cancellation.
    /// </summary>
    internal static async Task<T?> ReadJsonAsync<T>(HttpRequest request, int maxBytes, CancellationToken cancellationToken)
        where T : class
    {
        if (!IsJson(request))
        {
            return null;
        }

        var buffer = ArrayPool<byte>.Shared.Rent(maxBytes + 1);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(BodyDeadline);
        try
        {
            var length = 0;
            int read;
            while (length <= maxBytes && (read = await request.Body.ReadAsync(buffer.AsMemory(length, maxBytes + 1 - length), deadline.Token)) > 0)
            {
                length += read;
            }

            if (length > maxBytes)
            {
                return null;
            }

            try
            {
                return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), BodyJson);
            }
            catch (JsonException)
            {
                return null;
            }
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested && e is OperationCanceledException or IOException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Whether a request's <c>Content-Type</c> is <c>application/json</c>, with any parameters.</summary>
    internal static bool IsJson(HttpRequest request) =>
        Microsoft.Net.Http.Headers.MediaTypeHeaderValue.TryParse(request.ContentType, out var type)
        && type.MediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase);

    private static Task GetSessionAsync(HttpContext context, AdminApiServices services)
    {
        _ = services;
        var session = AdminRequestChecks.Session(context);
        return AdminResponses.JsonAsync(context, new AdminSessionResponse
        {
            AdminId = session.AdminId,
            Kind = session.Kind switch
            {
                AdminSessionKind.Setup => "setup",
                AdminSessionKind.Recovery => "recovery",
                _ => "full",
            },
            DeploymentOwner = session.DeploymentOwner,
            SetupComplete = session.SetupComplete,
            Credentials = session.Credentials,
            RecoveryCodeAllowed = session.RecoveryCodeAllowed,
            CsrfToken = session.CsrfToken.Use(static t => t),
        });
    }

    private static async Task EndSessionAsync(HttpContext context, AdminApiServices services)
    {
        var session = AdminRequestChecks.Session(context);
        var cancellationToken = context.RequestAborted;

        // The ending and its admin.session.signed_out event: one transaction.
        await using (var scope = await services.BeginAsync(cancellationToken))
        {
            await services.Sessions.EndAsync(scope.CreateCommandContext(), session, cancellationToken);
            await scope.CommitAsync(cancellationToken);
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.SetCookie = AdminResponses.ClearedSessionCookie;
    }

    private static Task GetCapabilitiesAsync(HttpContext context, AdminApiServices services) =>
        HeldAsync(context, services, CapabilityScope.Deployment, tenantId: null);

    /// <summary>
    /// Answered from the Tenant Role grant the request checks read to allow the request, in their
    /// transaction: no second read, so a role changed in between can't turn an allowed request
    /// into a 200 with a list that disagrees with the check.
    /// </summary>
    private static Task GetTenantCapabilitiesAsync(HttpContext context, AdminApiServices services)
    {
        _ = services;
        var path = AdminRequestChecks.PathTenantGrant(context);
        var held = AdminCapabilities.Held(AdminRequestChecks.Principal(context), CapabilityScope.Tenant, path.Grant, path.TenantId);
        return AdminResponses.JsonAsync(context, new CapabilitiesResponse { Capabilities = [.. held.Select(c => c.Name)] });
    }

    /// <summary>The capabilities of <paramref name="scope"/> the Admin holds, read now in a Deployment scope.</summary>
    private static async Task HeldAsync(HttpContext context, AdminApiServices services, CapabilityScope scope, Guid? tenantId)
    {
        var principal = AdminRequestChecks.Principal(context);
        var cancellationToken = context.RequestAborted;

        IReadOnlyList<Capability> held;
        await using (var read = await services.BeginAsync(cancellationToken))
        {
            held = await services.Authorization.HeldAsync(read.CreateCommandContext(), principal, scope, tenantId, cancellationToken);
            await read.CommitAsync(cancellationToken);
        }

        await AdminResponses.JsonAsync(context, new CapabilitiesResponse { Capabilities = [.. held.Select(c => c.Name)] });
    }

    private static string SessionCookie(string token) => AdminResponses.SessionCookie(token);

    /// <summary>
    /// The claim's <c>token</c> as UTF-8 bytes, copied straight out of the JSON with no string
    /// made of it; the caller zeroes them. Never throws: a body that isn't JSON, is too big, has no
    /// string <c>token</c> or one that can't be read (invalid UTF-8, a lone surrogate), has anything
    /// after its closing brace, or is still arriving after <see cref="ClaimBodyDeadline"/> is no
    /// bytes, which is refused like a wrong token.
    /// </summary>
    private static async Task<byte[]> ReadTokenAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(MaxClaimBody + 1);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(ClaimBodyDeadline);
        try
        {
            var length = 0;
            int read;
            while (length <= MaxClaimBody && (read = await request.Body.ReadAsync(buffer.AsMemory(length, MaxClaimBody + 1 - length), deadline.Token)) > 0)
            {
                length += read;
            }

            return length > MaxClaimBody ? [] : TokenIn(buffer.AsSpan(0, length));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Too slow a sender: a malformed claim, refused like a wrong token.
            return [];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static byte[] TokenIn(ReadOnlySpan<byte> json)
    {
        byte[]? token = null;
        try
        {
            var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 4 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return [];
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                var isToken = reader.ValueTextEquals("token"u8);
                if (!reader.Read())
                {
                    return [];
                }

                if (isToken)
                {
                    if (reader.TokenType != JsonTokenType.String || token is not null)
                    {
                        // A second token is ambiguous: neither is used.
                        if (token is not null)
                        {
                            CryptographicOperations.ZeroMemory(token);
                        }

                        return [];
                    }

                    var bytes = new byte[MaxTokenBytes];
                    int written;
                    try
                    {
                        // Unescaped into a bounded buffer: no string, and anything longer is refused.
                        if (reader.HasValueSequence || reader.ValueSpan.Length > MaxTokenBytes * 6)
                        {
                            return [];
                        }

                        written = reader.CopyString(bytes);
                    }
                    catch (Exception e) when (e is ArgumentException or InvalidOperationException)
                    {
                        CryptographicOperations.ZeroMemory(bytes);
                        return [];
                    }

                    token = bytes[..written];
                    CryptographicOperations.ZeroMemory(bytes);
                }
                else
                {
                    reader.Skip();
                }
            }

            // The object closes, and nothing but whitespace follows it.
            if (token is null || reader.TokenType != JsonTokenType.EndObject || reader.Read())
            {
                if (token is not null)
                {
                    CryptographicOperations.ZeroMemory(token);
                }

                return [];
            }

            return token;
        }
        catch (JsonException)
        {
            if (token is not null)
            {
                CryptographicOperations.ZeroMemory(token);
            }

            return [];
        }
    }
}

using System.Globalization;
using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Jobs;
using Gatekeep.Kernel.Limits;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Kernel.WebAuthn;
using Gatekeep.Modules.Authentication.Contracts;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Protocol.Adapters;
using Gatekeep.Modules.Protocol.Contracts;
using Gatekeep.Modules.Sessions.Contracts;
using Gatekeep.Modules.Tenancy.Contracts;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// The OpenIddict server registration (Stories 2.3, 2.5, 2.9, 2.10 and 2.11, AD-8). Degraded mode is off. The
/// stores live in their owners (Directory's application store, Sessions' token and authorization
/// stores), and every store call runs in the request's one transaction; entity caching is off, no scope
/// store is registered, and nothing prunes. The token endpoint serves Client Credentials, the
/// authorization code grant and the refresh grant, its clients authenticated by Gatekeep's handler against Directory, with
/// <c>client_secret_basic</c> and <c>client_secret_post</c>. The authorization endpoint serves the code
/// flow only, with S256 PKCE, <c>iss</c> in every response, and its sign-in through the passthrough. Userinfo
/// (Story 2.11) reads its bearer access token alone and answers <c>sub</c> only; revocation authenticates its
/// client the token endpoint's way and revokes only a refresh token's family, through the one revocation path. The
/// end-session endpoint (Story 4.13) runs through its passthrough with OpenIddict's own checks removed: Gatekeep decides
/// the redirect and ends only the browser's own Session.
/// </summary>
internal static class ProtocolServer
{
    public static void Add(IServiceCollection services, Func<IServiceProvider, string> hostedConnectionString)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<TenantRuntimes>();
        services.AddSingleton<ITenantServerOptions>(provider => provider.GetRequiredService<TenantRuntimes>());

        services.AddSingleton(provider => new HostedDataSource(() => hostedConnectionString(provider)));
        services.TryAddSingleton(new TokenRequestLimits(
            AuthenticationContract.TokenRequestTenantPolicy, AuthenticationContract.TokenRequestSourcePolicy));
        services.TryAddSingleton(PasswordHashLimits.Default);
        services.TryAddSingleton(SignUpLimits.Default);
        services.TryAddSingleton(SignInLimits.Default);
        services.TryAddSingleton(PasswordResetLimits.Default);
        services.TryAddSingleton(PasskeySignInLimits.Default);
        services.TryAddSingleton(EmailCodeLimits.Default);
        services.TryAddSingleton(TotpLimits.Default);
        services.TryAddSingleton(MfaSecurityKeyLimits.Default);
        services.TryAddSingleton(MfaPasskeyLimits.Default);
        services.TryAddSingleton(RecoveryCodeLimits.Default);
        services.TryAddSingleton(RecoveryLoginLimits.Default);
        services.TryAddSingleton(EmailRecoveryLimits.Default);

        // Story 4.9: the one hashing gate this instance holds, shared by sign-up and sign-in.
        services.TryAddSingleton(provider => AuthenticationContract.CreatePasswordHashGate(
            provider.GetRequiredService<PasswordHashLimits>(), provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton(provider => new TokenEndpointServices(
            provider.GetRequiredService<HostedDataSource>(),
            AuthenticationContract.CreateAttemptLimiter(),
            DirectoryContract.CreateDirectory(provider.GetRequiredService<IAuditAppender>(), provider.GetRequiredService<TimeProvider>()),
            provider.GetRequiredService<IAuditAppender>(),
            provider.GetRequiredService<TokenRequestLimits>(),
            // Story 4.2: the host's credential step when it registered one (only tests do), the release default otherwise.
            AuthenticationContract.CreateAuthentication(
                provider.GetRequiredService<IAuditAppender>(), provider.GetRequiredService<TimeProvider>(), provider.GetService<ICredentialStep>()),
            SessionsContract.CreateSessions(provider.GetRequiredService<IAuditAppender>(), provider.GetRequiredService<TimeProvider>()),
            provider.GetRequiredService<TimeProvider>(),
            // Story 4.7: sign-up enqueues its verification email through the host's enqueuer, whose custody encrypts the
            // link, and hashes through the one gate this instance holds.
            AuthenticationContract.CreateSignUp(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetRequiredService<IPasswordHashGate>(),
                provider.GetService<IKeyCustody>()),
            // Story 6.7a: sign-in's authenticator app challenge, decrypting the stored seed through the host's custody. Story
            // 6.7b: and its security key and Passkey challenges, verified by the host's stateless WebAuthn adapter.
            AuthenticationContract.CreateMfaChallenge(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetService<IKeyCustody>(),
                provider.GetRequiredService<IWebAuthnVerifier>()),
            provider.GetService<ILoggerFactory>(),
            provider.GetRequiredService<SignUpLimits>(),
            // Story 4.9: password sign-in, through the same gate, and its limits. Story 6.5a: an enrolment's email code through
            // the host's custody.
            AuthenticationContract.CreateSignIn(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetRequiredService<IPasswordHashGate>(),
                provider.GetService<IKeyCustody>()),
            provider.GetRequiredService<SignInLimits>(),
            TenancyContract.CreateTenants(provider.GetRequiredService<IAuditAppender>()),
            // Story 4.11: password reset, through the same gate, and its limits.
            AuthenticationContract.CreatePasswordReset(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetRequiredService<IPasswordHashGate>()),
            provider.GetRequiredService<PasswordResetLimits>(),
            // Story 4.12: a host's own credential step signs Users in at Login with no Connection, so Login stays.
            provider.GetService<ICredentialStep>() is not null,
            // Story 5.3: an Admin-created User's first password, through the same gate.
            AuthenticationContract.CreateAccountSetup(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IPasswordHashGate>()),
            // Story 6.1: the Passkey offer, verified by the host's stateless WebAuthn adapter, its notice through the enqueuer.
            // Story 6.2: a first Passkey's Recovery Codes through the host's custody, when it has one.
            AuthenticationContract.CreatePasskeyOffer(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetRequiredService<IWebAuthnVerifier>(),
                provider.GetService<IKeyCustody>()),
            // Story 6.2: "Save your recovery codes", decrypting the pending set through the same custody.
            AuthenticationContract.CreateRecoveryCodeOffer(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetService<IKeyCustody>()),
            // Story 6.3: Passkey sign-in at Login, verified by the same adapter, and the limits its failures count under.
            AuthenticationContract.CreatePasskeySignIn(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IWebAuthnVerifier>()),
            provider.GetRequiredService<PasskeySignInLimits>(),
            // Story 6.5a: a first-Factor enrolment's email code and method choice, and the limits wrong codes count under.
            AuthenticationContract.CreateEnrolment(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetService<IKeyCustody>()),
            provider.GetRequiredService<EmailCodeLimits>(),
            // Story 6.5b: the limits wrong authenticator app codes count under.
            provider.GetRequiredService<TotpLimits>(),
            // Story 6.6: a security key's enrolment, verified by the same WebAuthn adapter, completing as the other methods do.
            AuthenticationContract.CreateSecurityKeyEnrolment(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetRequiredService<IWebAuthnVerifier>(),
                provider.GetService<IKeyCustody>()),
            // Story 6.7b: the limits refused security key and Passkey assertions at the MFA challenge count under.
            provider.GetRequiredService<MfaSecurityKeyLimits>(),
            provider.GetRequiredService<MfaPasskeyLimits>(),
            // Story 6.8a: the limits refused Recovery Codes at the MFA challenge count under.
            provider.GetRequiredService<RecoveryCodeLimits>(),
            // Story 6.8b: Login's "Use a recovery code" for a Passkey-only account, the code found through the host's custody and
            // its notice enqueued through the host's enqueuer, and the limits refused codes count under.
            AuthenticationContract.CreateRecoveryLogin(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetService<IKeyCustody>()),
            provider.GetRequiredService<RecoveryLoginLimits>(),
            // Story 6.9b: a Passkey-only User's recovery by email, its links' emails and ready job enqueued through the host's
            // enqueuer, the new Passkey verified by the same WebAuthn adapter and its fresh Recovery Codes through the host's
            // custody, and the limits its requests count under.
            AuthenticationContract.CreateEmailRecovery(
                provider.GetRequiredService<IAuditAppender>(),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<IJobEnqueuer>(),
                provider.GetRequiredService<IWebAuthnVerifier>(),
                provider.GetService<IKeyCustody>()),
            provider.GetRequiredService<EmailRecoveryLimits>()));
        services.AddScoped<TokenRequestTransaction>();

        var inert = new InertCredentials();

        var openIddict = services.AddOpenIddict();

        // AD-8: each store in its owner's adapters, on the request's own transaction. No scope store: Gatekeep's
        // own handlers decide every scope, an API's Permissions included (Story 3.7), and take them out of the request.
        openIddict.AddCore(core =>
        {
            core.SetDefaultApplicationEntity<DirectoryApplication>()
                .SetDefaultAuthorizationEntity<SessionsAuthorization>()
                .SetDefaultTokenEntity<SessionsToken>()
                .DisableEntityCaching();

            core.Services.Replace(ServiceDescriptor.Scoped(provider =>
                DirectoryContract.CreateApplicationStore(() => provider.GetRequiredService<TokenRequestTransaction>().Context)));
            core.Services.Replace(ServiceDescriptor.Scoped(provider =>
                SessionsContract.CreateTokenStore(
                    provider.GetRequiredService<TokenRequestTransaction>().Store,
                    provider.GetRequiredService<TokenEndpointServices>().Sessions)));
            core.Services.Replace(ServiceDescriptor.Scoped(provider =>
                SessionsContract.CreateAuthorizationStore(provider.GetRequiredService<TokenRequestTransaction>().Store)));
        });

        openIddict.AddServer(options =>
        {
            options.SetConfigurationEndpointUris(ProtocolContract.ConfigurationPath[1..])
                .SetJsonWebKeySetEndpointUris(ProtocolContract.JsonWebKeySetPath[1..])
                .SetTokenEndpointUris(ProtocolContract.TokenPath[1..])
                .SetAuthorizationEndpointUris(ProtocolContract.AuthorizePath[1..])
                .SetUserInfoEndpointUris(ProtocolContract.UserinfoPath[1..])
                .SetRevocationEndpointUris(ProtocolContract.RevocationPath[1..])
                .SetEndSessionEndpointUris(ProtocolContract.EndSessionPath[1..]);

            // Client Credentials (Story 2.5), the code flow with PKCE (Story 2.9) and its refresh tokens
            // (Story 2.10): any other grant is unsupported_grant_type, and implicit, hybrid and the password
            // grant are never enabled. The refresh grant also lists offline_access among the scopes.
            options.AllowClientCredentialsFlow();
            options.AllowAuthorizationCodeFlow();
            options.AllowRefreshTokenFlow();

            // PKCE (FR-13) is Gatekeep's own check on both endpoints, in place of OpenIddict's global requirement and its
            // per-Application one, with the global check's exact answers: it relaxes nothing unless GATEKEEP_CONFORMANCE_TENANT
            // names the request's Tenant and that Tenant is labelled Dev on this request (Story 4.14, AD-25). The method
            // checks (S256 only) and a code's own challenge check stay OpenIddict's.
            options.RemoveEventHandler(OpenIddictServerHandlers.Authentication.ValidateProofKeyForCodeExchangeRequirement.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Exchange.ValidateProofKeyForCodeExchangeRequirement.Descriptor);
            options.AddEventHandler(RequireCodeChallenge.Descriptor);
            options.AddEventHandler(RequireCodeVerifier.Descriptor);

            // Refresh tokens are {tenantPublicId}.{random} reference tokens, like codes, rotated on every use
            // (rolling, OpenIddict's default, kept) with no leeway: a rotated one presented again is reuse
            // (AD-13). The global lifetime is the Deployment default (7 days); ApplyApplicationLifetimes sets
            // each one's from its Application (Story 3.4), and CapRefreshTokenLifetime keeps it within its
            // family's absolute end.
            options.UseReferenceRefreshTokens();
            options.SetRefreshTokenLifetime(SecurityLimits.RefreshTokenInactivityLifetime);
            options.SetRefreshTokenReuseLeeway(TimeSpan.Zero);

            // S256 only, with responses by query or form_post, never in a fragment (RFC 9700).
            options.Configure(server =>
            {
                server.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain);
                server.ResponseModes.Remove(ResponseModes.Fragment);
            });

            // Access and ID tokens are JWS, unencrypted (AD-8). The global lifetimes are the §5.2 defaults;
            // ApplyApplicationLifetimes issues each token for its Application's own (Story 3.4). A code lives
            // 60 seconds.
            options.DisableAccessTokenEncryption();
            options.SetAccessTokenLifetime(SecurityLimits.DefaultAccessTokenLifetime);
            options.SetIdentityTokenLifetime(SecurityLimits.DefaultIdentityTokenLifetime);
            options.SetAuthorizationCodeLifetime(SecurityLimits.AuthorizationCodeLifetime);

            // No scope store, so OpenIddict's own scope check, which needs one, is off.
            options.DisableScopeValidation();

            // client_secret_basic (which the ASP.NET Core host adds) and client_secret_post only, so
            // discovery advertises exactly those; no client assertion is accepted.
            options.Configure(server =>
            {
                server.ClientAuthenticationMethods.Remove(ClientAuthenticationMethods.PrivateKeyJwt);
                server.ClientAuthenticationMethods.Remove(ClientAuthenticationMethods.ClientSecretJwt);
                server.ClientAssertionTypes.Clear();
            });

            options.AddSigningCredentials(inert.Signing);
            options.AddEncryptionCredentials(inert.Encrypting);

            // The built-in handler would set BaseUri from the Host header after Gatekeep's (Story 2.1).
            options.RemoveEventHandler(OpenIddictServerAspNetCoreHandlers.ResolveRequestUri.Descriptor);
            options.AddEventHandler(SelectTenantOptions.Descriptor);
            options.AddEventHandler(RequireTenantOptions.Descriptor);
            options.AddEventHandler(CacheJsonWebKeySet.Descriptor);

            // The token endpoint (Story 2.5): counted, then one transaction, ended before the response.
            options.AddEventHandler(LimitTokenRequests<ExtractTokenRequestContext>.Descriptor);
            options.AddEventHandler(BeginTokenTransaction<ExtractTokenRequestContext>.Descriptor);
            // Story 3.7: the API a request names, resolved and taken out of the request; Client Credentials' audience and
            // Permissions; and a code exchange's API read again, with its offline access rule.
            options.AddEventHandler(ResolveTokenTarget.Descriptor);
            options.AddEventHandler(SignInClient.Descriptor);
            options.AddEventHandler(SignInCode.Descriptor);

            // The refresh grant (Story 2.10): its scope rule, its sign-in from the family's Session within
            // the absolute limit, its late refusals, and the absolute limit on every new refresh token.
            options.AddEventHandler(RefuseUngrantedRefreshScopes.Descriptor);
            options.AddEventHandler(SignInRefresh.Descriptor);
            options.AddEventHandler(RefuseLateRefreshes.Descriptor);

            // Every token of every grant for its Application's lifetimes (Story 3.4), then the refresh cap.
            options.AddEventHandler(ApplyApplicationLifetimes.Descriptor);
            options.AddEventHandler(CapRefreshTokenLifetime.Descriptor);
            options.AddEventHandler(ReportAccessTokenLifetime.Descriptor);
            options.AddEventHandler(EndTokenTransaction<ApplyTokenResponseContext>.Descriptor);
            options.AddEventHandler(AnswerRateLimited<ApplyTokenResponseContext>.Descriptor);

            // Client authentication is Gatekeep's, against Directory (AD-8); OpenIddict's check, which
            // reads a secret column Gatekeep keeps empty, is gone.
            options.RemoveEventHandler(OpenIddictServerHandlers.ValidateClientSecret.Descriptor);
            options.AddEventHandler(AuthenticateGatekeepClient.Descriptor);

            // The revocation endpoint (Story 2.11, RFC 7009): counted under the token endpoint's limits, one
            // transaction, the token endpoint's client authentication before anything else, and Gatekeep's
            // revocation in place of OpenIddict's: OpenIddict validates no revoked token itself, so a rotated
            // refresh token or a used code presented here is never taken for reuse, and only a refresh
            // token's family is revoked, through ISessions.RevokeAccessAsync.
            options.AddEventHandler(LimitTokenRequests<ExtractRevocationRequestContext>.Descriptor);
            options.AddEventHandler(BeginTokenTransaction<ExtractRevocationRequestContext>.Descriptor);
            options.AddEventHandler(AuthenticateGatekeepRevocationClient.Descriptor);
            options.AddEventHandler(LeaveRevokedTokenToGatekeep.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Revocation.ValidateTokenType.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Revocation.ValidateAuthorizedParty.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Revocation.RevokeToken.Descriptor);
            options.AddEventHandler(RevokeRefreshTokenFamily.Descriptor);
            options.AddEventHandler(EndTokenTransaction<ApplyRevocationResponseContext>.Descriptor);
            options.AddEventHandler(AnswerRateLimited<ApplyRevocationResponseContext>.Descriptor);
            options.AddEventHandler(AnswerRevocationWithNoBody.Descriptor);

            // The userinfo endpoint (Story 2.11): counted under the token endpoint's limits (each call costs a
            // signature check and needs no client), the bearer from the header only, read from the token alone
            // with no request transaction, for a User with openid, answering sub and nothing else, no-store.
            options.AddEventHandler(LimitTokenRequests<ExtractUserInfoRequestContext>.Descriptor);
            options.AddEventHandler(AnswerRateLimited<ApplyUserInfoResponseContext>.Descriptor);
            options.AddEventHandler(AnswerUserinfoNoStore.Descriptor);
            options.AddEventHandler(TakeUserinfoBearerFromHeaderOnly.Descriptor);
            options.AddEventHandler(RefuseUserinfoReferenceTokens.Descriptor);
            options.AddEventHandler(ReadUserinfoTokensStatelessly.Descriptor);
            options.AddEventHandler(RequireUserinfoUserAndOpenId.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.UserInfo.AttachAudiences.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.UserInfo.AttachClaims.Descriptor);
            options.AddEventHandler(AttachUserinfoSubject.Descriptor);

            // The authorization endpoint (Story 2.9): one transaction, a redirect target trusted only
            // once the client and its exact redirect URI are known, Gatekeep's scope and prompt rules,
            // the sign-in through the passthrough, and the static page for a request with no trusted
            // redirect target.
            options.AddEventHandler(BeginAuthorizeTransaction.Descriptor);
            options.AddEventHandler(TakeAuthorizationTarget.Descriptor);
            options.AddEventHandler(TrustRedirectTarget.Descriptor);

            // TrustRedirectTarget is the one redirect URI check (Story 3.2): exact, but for a native client's
            // loopback port as RFC 8252 §7.3 and Directory define it, never OpenIddict's own native rule.
            options.RemoveEventHandler(OpenIddictServerHandlers.Authentication.ValidateClientRedirectUri.Descriptor);

            // Request objects (Story 4.14, OIDC Core §6): OpenIddict refuses request and request_uri before the client is
            // known, so only the static page could answer. Both are taken out of the request instead, and refused once the
            // redirect target is trusted, with request_not_supported or request_uri_not_supported sent back to the client.
            // No pushed authorization request or request caching is enabled, so no request_uri is ever Gatekeep's own.
            options.RemoveEventHandler(OpenIddictServerHandlers.Authentication.ValidateRequestParameter.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Authentication.ValidateRequestUriParameter.Descriptor);
            options.AddEventHandler(TakeRequestObjects.Descriptor);
            options.AddEventHandler(RefuseRequestObjects.Descriptor);
            options.AddEventHandler(ValidateGatekeepAuthorizationRequest.Descriptor);
            options.AddEventHandler(EndAuthorizeTransaction.Descriptor);
            options.AddEventHandler(RedirectTrustedErrors.Descriptor);
            options.AddEventHandler(KeepResponseModes.Descriptor);
            options.AddEventHandler(AnswerInvalidRequestPage.Descriptor);

            // The end-session endpoint (Story 4.13, RP-Initiated Logout): Gatekeep decides every outcome. OpenIddict's checks
            // of the hint, the client, the post-logout redirect URI and a pushed request are gone, so none of them can answer
            // an error; EndSessionPassthrough decides the redirect and ends only the browser's own Session, and any error
            // OpenIddict still raises, such as an unreadable request, gets the same logout page with no redirect.
            options.RemoveEventHandler(OpenIddictServerHandlers.Session.ValidateRequestUriParameter.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Session.ValidatePostLogoutRedirectUriParameter.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Session.ValidateAuthentication.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Session.ValidateClientPostLogoutRedirectUri.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Session.ValidateEndpointPermissions.Descriptor);
            options.RemoveEventHandler(OpenIddictServerHandlers.Session.ValidateAuthorizedParty.Descriptor);
            options.AddEventHandler(AnswerEndSessionWithLogoutPage.Descriptor);

            // Codes and refresh tokens are {tenantPublicId}.{random} reference tokens, protected with the Tenant's key, and a
            // presented one with another prefix is refused before any lookup (AD-9).
            options.RemoveEventHandler(OpenIddictServerHandlers.Protection.AttachTokenPayload.Descriptor);
            options.AddEventHandler(AttachTenantReferenceId.Descriptor);
            options.AddEventHandler(RejectForeignReferenceIds.Descriptor);

            // TLS ends at Caddy, so every request reaches Host.Hosted over plain HTTP, and no
            // forwarded scheme is believed (AD-6): the stored https issuer is what clients see.
            options.UseAspNetCore()
                .DisableTransportSecurityRequirement()
                .EnableAuthorizationEndpointPassthrough()
                .EnableEndSessionEndpointPassthrough();
        });
    }

    /// <summary>
    /// Whether <paramref name="path"/> may be one of the server's endpoints, matched the way
    /// OpenIddict matches them: ignoring case and a trailing slash. A miss isn't an OpenIddict
    /// request, so no Tenant runtime is built for it; <see cref="RequireTenantOptions"/> refuses
    /// anything this lets past wrongly.
    /// </summary>
    public static bool IsEndpointPath(OpenIddictServerOptions options, PathString path)
    {
        var requested = (path.Value ?? string.Empty).Trim('/');

        return EndpointUris(options).Any(uri =>
            string.Equals(
                (uri.IsAbsoluteUri ? uri.AbsolutePath : uri.OriginalString).Trim('/'),
                requested,
                StringComparison.OrdinalIgnoreCase));
    }

    private static IEnumerable<Uri> EndpointUris(OpenIddictServerOptions options) =>
    [
        .. options.AuthorizationEndpointUris,
        .. options.ConfigurationEndpointUris,
        .. options.DeviceAuthorizationEndpointUris,
        .. options.EndSessionEndpointUris,
        .. options.EndUserVerificationEndpointUris,
        .. options.IntrospectionEndpointUris,
        .. options.JsonWebKeySetEndpointUris,
        .. options.PushedAuthorizationEndpointUris,
        .. options.RevocationEndpointUris,
        .. options.TokenEndpointUris,
        .. options.UserInfoEndpointUris,
    ];
}

/// <summary>
/// The first Gatekeep handler on every OpenIddict request (AD-8): <see cref="ProcessRequestContext"/>
/// at order <see cref="int.MinValue"/>. It takes the <see cref="ResolvedTenant"/> Tenancy's middleware
/// set, the only Tenant source on Host.Hosted (AD-4), sets <c>BaseUri</c> and the request URI from
/// that Tenant's stored issuer (OpenIddict's <c>ResolveRequestUri</c> is removed, so no
/// <c>Host</c>, forwarded header, scheme or port changes them), and swaps in the Tenant's options.
/// It opens no transaction: discovery and JWKS only read, in the runtime's own short scope, and only
/// the token endpoint opens one, once it has counted the request (Story 2.5). A
/// runtime that can't be built answers the one fixed 503, logging only the error's type.
/// </summary>
internal sealed class SelectTenantOptions(TenantRuntimes runtimes, ILoggerFactory? loggers = null)
    : IOpenIddictServerHandler<ProcessRequestContext>
{
    private readonly ILogger? _logger = loggers?.CreateLogger("Gatekeep.Protocol");

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
            .UseSingletonHandler<SelectTenantOptions>()
            .SetOrder(int.MinValue)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(ProcessRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var request = context.Transaction.GetHttpRequest()
            ?? throw new InvalidOperationException("No HTTP request.");

        // Tenancy answers an unknown host before OpenIddict runs, so this is only a backstop.
        if (request.HttpContext.Features.Get<ResolvedTenant>() is not { } tenant)
        {
            request.HttpContext.Response.StatusCode = StatusCodes.Status404NotFound;
            context.HandleRequest();
            return;
        }

        Uri issuer;
        try
        {
            issuer = ProtocolIssuer.Parse(tenant.Issuer);
        }
        catch (InvalidOperationException e)
        {
            Unavailable(context, request, e);
            return;
        }

        context.BaseUri = issuer;
        context.RequestUri = new Uri(UriHelper.BuildAbsolute(
            issuer.Scheme, new HostString(issuer.Authority), request.PathBase, request.Path, request.QueryString));

        // Not an endpoint: OpenIddict passes it through, so no keys are needed for it.
        if (!ProtocolServer.IsEndpointPath(context.Options, request.Path))
        {
            return;
        }

        TenantRuntime runtime;
        try
        {
            runtime = await runtimes.GetRuntimeAsync(tenant, context.CancellationToken);
        }
        catch (Exception e) when (!context.CancellationToken.IsCancellationRequested)
        {
            // Whatever failed, custody, the database, a malformed key or issuer: the one fixed 503.
            Unavailable(context, request, e);
            return;
        }

        context.Transaction.Options = runtime.Options;
        context.Transaction.SetProperty(TenantRuntime.Property, runtime);
    }

    private void Unavailable(ProcessRequestContext context, HttpRequest request, Exception e)
    {
        // The type only: a message can name a key, and the host is never logged.
        _logger?.LogWarning("Tenant protocol runtime failed on {ErrorType}.", e.GetType().Name);
        request.HttpContext.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        request.HttpContext.Response.Headers.CacheControl = "no-store";
        context.HandleRequest();
    }
}

/// <summary>
/// The backstop for <see cref="SelectTenantOptions"/>: once OpenIddict has matched an endpoint, the
/// request must carry a Tenant's options. If it still holds the global ones, it gets the fixed 404,
/// so the inert credentials never reach a response.
/// </summary>
internal sealed class RequireTenantOptions : IOpenIddictServerHandler<ProcessRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessRequestContext>()
            .UseSingletonHandler<RequireTenantOptions>()
            .SetOrder(OpenIddictServerHandlers.InferEndpointType.Descriptor.Order + 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(ProcessRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.EndpointType != OpenIddictServerEndpointType.Unknown
            && (context.Options.SigningCredentials.Any(c => InertCredentials.IsInert(c.Key))
                || context.Options.EncryptionCredentials.Any(c => InertCredentials.IsInert(c.Key))))
        {
            if (context.Transaction.GetHttpRequest() is { } request)
            {
                request.HttpContext.Response.StatusCode = StatusCodes.Status404NotFound;
            }

            context.HandleRequest();
        }

        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Lets relying parties cache a Tenant's JWKS for 15 minutes (AD-11): <c>Cache-Control: public,
/// max-age=900</c> on a successful response that holds a key. An empty one, from a Tenant not yet
/// given its keys, is <c>no-store</c>, so no one keeps it once keys appear. Set after the status
/// code and before the body is written.
/// </summary>
internal sealed class CacheJsonWebKeySet : IOpenIddictServerHandler<ApplyJsonWebKeySetResponseContext>
{
    private static readonly string CacheControl = string.Create(
        CultureInfo.InvariantCulture, $"public, max-age={(int)SecurityLimits.JwksMaxAge.TotalSeconds}");

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyJsonWebKeySetResponseContext>()
            .UseSingletonHandler<CacheJsonWebKeySet>()
            .SetOrder(OpenIddictServerAspNetCoreHandlers.AttachHttpResponseCode<ApplyJsonWebKeySetResponseContext>.Descriptor.Order + 500)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(ApplyJsonWebKeySetResponseContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (string.IsNullOrEmpty(context.Error) && context.Transaction.GetHttpRequest() is { } request)
        {
            // JWKS publishes exactly the Tenant's signing credentials, so none means an empty set.
            request.HttpContext.Response.Headers.CacheControl = context.Options.SigningCredentials.Count == 0 ? "no-store" : CacheControl;
            request.HttpContext.Response.Headers.Remove("Pragma");
        }

        return ValueTask.CompletedTask;
    }
}

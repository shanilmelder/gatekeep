using Gatekeep.Kernel.Audit;
using Gatekeep.Modules.Directory.Contracts;
using Gatekeep.Modules.Protocol.Contracts;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using SR = OpenIddict.Abstractions.OpenIddictResources;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// The Tenant Subdomain <c>GATEKEEP_CONFORMANCE_TENANT</c> names (Story 4.14, AD-25), or null when it is unset: the one Tenant
/// whose code flows may leave out PKCE, and only while it is labelled Dev.
/// </summary>
internal sealed record ConformanceTenant(string? Subdomain)
{
    /// <summary>
    /// Whether the request's Tenant, in <paramref name="transaction"/>'s own context, is the named one and labelled Dev now:
    /// read on this request, in its own transaction, never cached. False at once when nothing is named.
    /// </summary>
    public async Task<bool> RelaxesAsync(TokenRequestTransaction transaction, TokenEndpointServices services, CancellationToken cancellationToken) =>
        Subdomain is { } subdomain
        && transaction.Context.TenantId is { } tenantId
        && await services.Tenants.IsDevTenantWithSubdomainAsync(transaction.Context, tenantId, subdomain, cancellationToken);
}

/// <summary>
/// FR-13 on the authorization endpoint: a code request names a <c>code_challenge</c>. OpenIddict's global PKCE requirement and
/// its per-Application one are replaced by this one check, at the global check's place and with its exact answer
/// (<c>invalid_request</c>, its description and URI), so every Tenant gets the response it got before Story 4.14; the
/// method checks that follow (S256 only, never <c>plain</c>) are still OpenIddict's. The one exception (AD-25): a request
/// naming neither <c>code_challenge</c> nor its method, to the conformance Tenant while its label, read now, is Dev. It goes
/// on, and writes <see cref="ProtocolEvents.ConformancePkceRelaxed"/> to the Tenant's Log in the request's own transaction,
/// so a request refused later keeps no event.
/// </summary>
internal sealed class RequireCodeChallenge(
    IOpenIddictApplicationManager applications, TokenRequestTransaction transaction, TokenEndpointServices services, ConformanceTenant conformance)
    : IOpenIddictServerHandler<ValidateAuthorizationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateAuthorizationRequestContext>()
            .UseScopedHandler<RequireCodeChallenge>()
            .SetOrder(OpenIddictServerHandlers.Authentication.ValidateProofKeyForCodeExchangeParameters.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(ValidateAuthorizationRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!context.Request.HasResponseType(ResponseTypes.Code) || !string.IsNullOrEmpty(context.Request.CodeChallenge))
        {
            return;
        }

        if (string.IsNullOrEmpty(context.Request.CodeChallengeMethod)
            && await conformance.RelaxesAsync(transaction, services, context.CancellationToken)
            && !string.IsNullOrEmpty(context.ClientId)
            && await applications.FindByClientIdAsync(context.ClientId, context.CancellationToken) is DirectoryApplication application)
        {
            await services.Audit.AppendAsync(
                transaction.Context,
                new AuditEvent(ProtocolEvents.ConformancePkceRelaxed.Code, Actor.Anonymous, AuditTargetKind.Client, application.Id),
                detail: null,
                context.CancellationToken);
            return;
        }

        context.Reject(
            error: Errors.InvalidRequest,
            description: SR.FormatID2029(Parameters.CodeChallenge),
            uri: SR.FormatID8000(SR.ID2029));
    }
}

/// <summary>
/// FR-13 on the token endpoint: a code exchange names a <c>code_verifier</c>, in place of OpenIddict's global early check and
/// its per-Application one, with the global check's exact answer. For the conformance Tenant while it is labelled Dev
/// (Story 4.14, AD-25) the early check is skipped, and OpenIddict's own check of the code still needs the verifier of a code
/// issued with a challenge, and refuses one for a code issued without.
/// </summary>
internal sealed class RequireCodeVerifier(TokenRequestTransaction transaction, TokenEndpointServices services, ConformanceTenant conformance)
    : IOpenIddictServerHandler<ValidateTokenRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
            .UseScopedHandler<RequireCodeVerifier>()
            .SetOrder(OpenIddictServerHandlers.Exchange.ValidateProofKeyForCodeExchangeParameters.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(ValidateTokenRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!context.Request.IsAuthorizationCodeGrantType()
            || !string.IsNullOrEmpty(context.Request.CodeVerifier)
            || await conformance.RelaxesAsync(transaction, services, context.CancellationToken))
        {
            return;
        }

        context.Reject(
            error: Errors.InvalidRequest,
            description: SR.FormatID2029(Parameters.CodeVerifier),
            uri: SR.FormatID8000(SR.ID2029));
    }
}

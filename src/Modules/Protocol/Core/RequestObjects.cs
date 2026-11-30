using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// Request objects on the authorization endpoint (Story 4.14, OIDC Core §6): neither <c>request</c> nor <c>request_uri</c>
/// is supported, and discovery says so. OpenIddict refuses both before the client is known, so its answer could only be
/// the static page and the client never heard back; its two checks are removed, and these two handlers answer in their
/// place. Gatekeep enables no pushed authorization requests and no request caching, so no <c>request_uri</c> is ever one
/// of its own.
/// </summary>
internal static class RequestObjects
{
    /// <summary>Where <see cref="TakeRequestObjects"/> leaves which of the two parameters the request named.</summary>
    public const string NamedProperty = ".gatekeep_request_objects";

    /// <summary>Which of <c>request</c> and <c>request_uri</c> the request named.</summary>
    public sealed record Named(bool Request, bool RequestUri);
}

/// <summary>
/// Takes <c>request</c> and <c>request_uri</c> out of the authorization request, where OpenIddict's own check of the first
/// ran, before any of its later checks reads them (its authentication would take a <c>request_uri</c> for a pushed
/// request's token), and keeps which were named for <see cref="RefuseRequestObjects"/>.
/// </summary>
internal sealed class TakeRequestObjects : IOpenIddictServerHandler<ValidateAuthorizationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateAuthorizationRequestContext>()
            .UseSingletonHandler<TakeRequestObjects>()
            .SetOrder(OpenIddictServerHandlers.Authentication.ValidateRequestParameter.Descriptor.Order)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(ValidateAuthorizationRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var named = new RequestObjects.Named(
            !string.IsNullOrEmpty(context.Request.Request),
            !string.IsNullOrEmpty(context.Request.RequestUri));
        context.Request.Request = null;
        context.Request.RequestUri = null;
        context.Transaction.SetProperty(RequestObjects.NamedProperty, named);
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Refuses a request naming <c>request</c> with <c>request_not_supported</c>, or <c>request_uri</c> with
/// <c>request_uri_not_supported</c> (OIDC Core §3.1.2.6, §6.1, §6.2), right after <see cref="TrustRedirectTarget"/>, so
/// the error goes back to the client's registered redirect URI with <c>state</c> and <c>iss</c>. An unknown client or a
/// redirect URI not registered is refused before this, with the static page, as without either parameter.
/// </summary>
internal sealed class RefuseRequestObjects : IOpenIddictServerHandler<ValidateAuthorizationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateAuthorizationRequestContext>()
            .UseSingletonHandler<RefuseRequestObjects>()
            .SetOrder(TrustRedirectTarget.Descriptor.Order + 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(ValidateAuthorizationRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var named = context.Transaction.GetProperty<RequestObjects.Named>(RequestObjects.NamedProperty);
        if (named is { Request: true })
        {
            context.Reject(Errors.RequestNotSupported, "The request parameter isn't supported.");
        }
        else if (named is { RequestUri: true })
        {
            context.Reject(Errors.RequestUriNotSupported, "The request_uri parameter isn't supported.");
        }

        return ValueTask.CompletedTask;
    }
}

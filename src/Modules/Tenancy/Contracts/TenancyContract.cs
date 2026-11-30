using Gatekeep.Kernel.Audit;
using Gatekeep.Kernel.Persistence;
using Gatekeep.Modules.Tenancy.Adapters;
using Gatekeep.Modules.Tenancy.Core;
using Gatekeep.Modules.Tenancy.Core.Theme;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Gatekeep.Modules.Tenancy.Contracts;

/// <summary>What composition roots and other modules use to reach Tenancy.</summary>
public static class TenancyContract
{
    /// <summary>
    /// The Tenants and their hosts (Story 1.27). Activation writes <see cref="TenancyEvents.TenantActivated"/>,
    /// and a deletion's completion <see cref="TenancyEvents.TenantDeleted"/> (Story 1.29), through <paramref name="appender"/>.
    /// </summary>
    public static ITenants CreateTenants(IAuditAppender appender)
    {
        ArgumentNullException.ThrowIfNull(appender);
        return new Tenants(appender);
    }

    /// <summary>
    /// Tenancy's Tenant purge (Story 1.29, AD-30): deletes the context Tenant's <c>tenant_settings</c>
    /// row, which only a <c>deleting</c> Tenant's may. Its <c>tenant</c> and <c>tenant_host</c> rows stay
    /// for good, as its tombstone.
    /// </summary>
    public static ITenantPurge TenantPurge { get; } = new TenancyPurge();

    /// <summary>
    /// Every problem with a Tenant settings save (Story 4.6) in a Tenant labelled <paramref name="label"/>, each naming its
    /// field (one of <see cref="TenantSettingsFields"/>), its reason (one of <see cref="TenantSettingsReasons"/>) and the
    /// rule's text: a terms URL that isn't null or an absolute https URL with no userinfo of at most 2048 characters, email
    /// verification off outside a Dev Tenant, and a default audience that isn't null or a well-formed identifier. Whether the
    /// audience names one of the Tenant's APIs is the caller's to check, through Directory. When empty,
    /// <paramref name="settings"/> is what to save; otherwise it is null.
    /// </summary>
    public static IReadOnlyList<TenantSettingsProblem> CheckSettings(TenantSettingsInput input, TenantLabel label, out TenantSettings? settings) =>
        TenantSettingsRules.Check(input, label, out settings);

    /// <summary>
    /// Host.Hosted's first middleware on its public port (AD-6), before routing: resolves the
    /// request's host to an active Tenant as <c>gk_hosted</c> through <paramref name="connectionString"/>,
    /// read on first use, and sets <see cref="ResolvedTenant"/> as a request feature. Any other host,
    /// a Tenant still being created, or being or already deleted (Story 1.29), included, gets the one fixed 404, and a lookup failure the one
    /// fixed 503, before anything else runs.
    /// </summary>
    public static IApplicationBuilder UseTenantResolution(this IApplicationBuilder app, Func<string> connectionString) =>
        TenancyAdapters.UseTenantResolution(app, connectionString);

    /// <summary>
    /// Whether any Tenant that isn't deleted is labelled Prod (Story 4.14, AD-25): Host.Hosted and Host.Admin read it once
    /// at startup while <c>GATEKEEP_CONFORMANCE_TENANT</c> is set, and refuse to start when it is. A read that fails throws,
    /// so it is never taken for "no Prod".
    /// </summary>
    public static Task<bool> ProdTenantExistsAsync(string connectionString, CancellationToken cancellationToken) =>
        TenancyAdapters.ProdTenantExistsAsync(connectionString, cancellationToken);

    /// <summary>
    /// The Hosted Login theme stylesheet of <paramref name="tenant"/> (AD-21, Story 4.1), generated from
    /// the default design tokens and named by its content's hash. Per-Tenant overrides are Epic 15's.
    /// </summary>
    public static TenantTheme Theme(ResolvedTenant tenant) => ThemeStylesheet.For(tenant);

    /// <summary>The route Host.Hosted serves the request's Tenant's theme stylesheet on (Story 4.1).</summary>
    public const string ThemeRoute = "/login/theme/{hash}.css";

    /// <summary>
    /// <c>GET /login/theme/{hash}.css</c> on Host.Hosted (AD-21, Story 4.1): the resolved Tenant's theme
    /// stylesheet, <c>text/css</c>, when <c>hash</c> is its content's. Any other hash, or no resolved
    /// Tenant, is the one fixed 404. The URL changes with the content, so it may be cached for good.
    /// </summary>
    public static IEndpointRouteBuilder MapThemeStylesheet(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        endpoints.MapGet(ThemeRoute, static (HttpContext context, string hash) =>
        {
            var tenant = context.Features.Get<ResolvedTenant>();
            var theme = tenant is null ? null : Theme(tenant);
            if (theme is null || !string.Equals(hash, theme.Hash, StringComparison.Ordinal))
            {
                return NotFoundAsync(context);
            }

            context.Response.Headers.CacheControl = "public, max-age=31536000, immutable";
            context.Response.ContentType = "text/css; charset=utf-8";
            return context.Response.WriteAsync(theme.Css, context.RequestAborted);
        });
        return endpoints;
    }

    /// <summary>The one fixed 404 an unknown host gets, for a resolved request no endpoint answers too.</summary>
    public static Task NotFoundAsync(HttpContext context) => TenancyAdapters.NotFoundAsync(context);
}

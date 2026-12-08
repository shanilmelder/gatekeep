using System.Reflection;
using Gatekeep.Adapters.Hosting;
using Gatekeep.Adapters.Logging;
using Gatekeep.Host.Admin;

if (HealthProbe.IsRequested(args))
{
    Environment.ExitCode = await HealthProbe.RunAsync(args);
    return;
}

var builder = WebApplication.CreateBuilder(args);
builder.Logging.AddGatekeepLogging();
builder.AddGatekeepHost(new HostProfile(
    "Host.Admin",
    ["Admin"],
    HasPublicEndpoint: true,
    HasPublicOrigin: true,
    HasForwardingProxy: true,
    RefusedHostSettings: AdminApiServices.RefusedSettings,
    // Story 4.14 (AD-25): with GATEKEEP_CONFORMANCE_TENANT set, no start while any Prod Tenant exists.
    ProdTenantExists: (services, cancellationToken) =>
        Gatekeep.Modules.Management.Contracts.ManagementContract.ProdTenantExistsAsync(
            services.GetRequiredService<HostDatabases>()["Admin"], cancellationToken)));
builder.Services.AddAdminApi();
var app = builder.Build();

// Story 12.2: first of all, while the database says a restore is pending, every public request gets 503
// restore_in_progress, so no Admin, session or API code runs on a half-restored Deployment. The health port is unchanged.
app.UseRestoreGate(() => app.Services.GetRequiredService<HostDatabases>()["Admin"], "Host.Admin");

// Every public-port response carries the AD-21 headers, 404s and API paths included.
app.UseGatekeepSecurityHeaders();

// The client Caddy forwarded, which bootstrap claims are counted by.
app.UseGatekeepForwardedClient();

// Once bootstrap is complete the Bootstrap page is gone: the same 404 as an unknown path.
app.UseBootstrapPage();

// The Admin Dashboard bundle (apps/admin-dashboard), copied into the web root by the image. It
// runs before routing and the request checks, so it never serves a path under /api, in any case:
// those reach only the checked endpoints or the unknown-path 404.
app.UseWhen(
    static context => !AdminRequestChecks.IsApiPath(context.Request.Path),
    static branch => branch.UseStaticFiles());

// The session, CSRF, Origin, setup and capability checks run on every /api/ endpoint, and deny
// any undeclared one (NFR-5). Every API route is mapped in AdminApi.cs; only the fallbacks are here.
app.UseRouting();
app.UseAdminRequestChecks();
app.MapAdminApi();

// An unknown API path is a 404, never the bundle. API endpoints mapped above still win: a
// fallback matches only when nothing else does.
app.MapFallback("/api/{**path}", AdminResponses.NotFoundAsync);

// Any other path without a file extension is a deep link into the bundle.
app.MapFallbackToFile("index.html");

// The build generates docs/api/openapi-v1.json by running this entry point under GetDocument
// with a stand-in server and no settings: it reads the endpoints, so nothing is refused.
Environment.ExitCode = Assembly.GetEntryAssembly()?.GetName().Name == "GetDocument.Insider"
    ? await RunForDocumentAsync(app)
    : await app.RunGatekeepAsync();

static async Task<int> RunForDocumentAsync(WebApplication app)
{
    await app.RunAsync();
    return 0;
}

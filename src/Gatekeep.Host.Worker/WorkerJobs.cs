using Gatekeep.Adapters.Hosting;
using Gatekeep.Kernel.Email;
using Gatekeep.Kernel.Records;
using Gatekeep.Kernel.Secrets;
using Gatekeep.Modules.Operations.Contracts;

namespace Gatekeep.Host.Worker;

/// <summary>
/// The connections <c>Host.Worker</c> needs, one per role. The shared startup check refuses
/// a missing, empty or default one, naming only the setting.
/// </summary>
internal static class WorkerSettings
{
    public const string Dispatch = "Dispatch";
    public const string Worker = "Worker";
    public const string Sealer = "Sealer";
    public const string Retention = "Retention";

    public static readonly HostProfile Profile = new(
        "Host.Worker",
        [Dispatch, Worker, Sealer, Retention],
        HasPublicEndpoint: false,
        // The alert channel and the off-server bucket are required, so no Deployment runs without them
        // (Story 1.30). The audit ship loop writes to the bucket (Story 7.2); nothing calls the alert
        // channel until Story 11.1.
        UsesOffServer: true,
        // Story 4.5: the send job hands each email to IEmailSender, over the egress path only.
        SendsEmail: true);

    public static JobDatabases Databases(HostDatabases databases) =>
        new(databases[Dispatch], databases[Worker], databases[Sealer], databases[Retention]);
}

internal static class WorkerJobs
{
    /// <summary>
    /// Registers the runner, the schedule, the audit seal loop and the audit ship loop. Each is built only when the host starts, so a
    /// host refused at startup never builds them. With key custody configured, the runner
    /// decrypts credential payloads through it. Without it, such a job fails with a fixed
    /// reason code. From Story 12.2 each skips its passes while the database says a restore is pending,
    /// read through a restore gate of its own as the role it already connects as: the runner as
    /// <c>gk_dispatch</c>, the schedule as <c>gk_worker</c>, and the seal and ship loops as <c>gk_sealer</c>.
    /// </summary>
    public static IServiceCollection AddGatekeepJobs(this IServiceCollection services)
    {
        services.AddSingleton(provider => OperationsContract.CreateRunner(
            OperationsContract.ProductionRegistry,
            WorkerSettings.Databases(provider.GetRequiredService<HostDatabases>()),
            options: null,
            custody: provider.GetService<IKeyCustody>(),
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Jobs"),
            email: provider.GetService<IEmailSender>(),
            restorePending: Gate(provider, WorkerSettings.Dispatch, "the job runner")));

        services.AddSingleton(provider => OperationsContract.CreateScheduleRunner(
            OperationsContract.ProductionRegistry,
            JobSchedule.Entries,
            provider.GetRequiredService<HostDatabases>()[WorkerSettings.Worker],
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Jobs.Schedule"),
            Gate(provider, WorkerSettings.Worker, "the job schedule")));

        services.AddSingleton(provider => OperationsContract.CreateSealLoop(
            provider.GetRequiredService<HostDatabases>()[WorkerSettings.Sealer],
            AuditSealService.Interval,
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Audit.Sealer"),
            Gate(provider, WorkerSettings.Sealer, "the audit seal loop")));

        services.AddSingleton(provider => OperationsContract.CreateShipLoop(
            provider.GetRequiredService<HostDatabases>()[WorkerSettings.Sealer],
            provider.GetRequiredService<OffServerRecordWriter>(),
            AuditShipService.Interval,
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Audit.Shipper"),
            Gate(provider, WorkerSettings.Sealer, "the audit ship loop")));

        services.AddHostedService<JobRunnerService>();
        services.AddHostedService<JobScheduleService>();
        services.AddHostedService<AuditSealService>();
        services.AddHostedService<AuditShipService>();
        return services;
    }

    /// <summary>
    /// A restore gate of the loop's own (Story 12.2), over <paramref name="database"/>'s connection, which logs each
    /// change once by <paramref name="name"/>. It lives as long as the host.
    /// </summary>
    private static RestorePending Gate(IServiceProvider provider, string database, string name)
    {
        var databases = provider.GetRequiredService<HostDatabases>();
        var gate = new RestoreGate(
            () => databases[database],
            name,
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.RestoreGate"),
            provider.GetService<TimeProvider>());
        return gate.IsPendingAsync;
    }
}

internal sealed class JobRunnerService(IJobRunner runner) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => runner.RunAsync(stoppingToken);
}

internal sealed class JobScheduleService(IJobScheduleRunner schedule) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        schedule.RunAsync(JobSchedule.TickInterval, stoppingToken);
}

/// <summary>Seals every audit chain about once a second, as <c>gk_sealer</c> (AD-16).</summary>
internal sealed class AuditSealService(IAuditSealLoop loop) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(1);

    protected override Task ExecuteAsync(CancellationToken stoppingToken) => loop.RunAsync(stoppingToken);
}

/// <summary>Copies every audit chain's sealed events off the server every 5 seconds, as <c>gk_sealer</c> (AD-17).</summary>
internal sealed class AuditShipService(IAuditShipLoop loop) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    protected override Task ExecuteAsync(CancellationToken stoppingToken) => loop.RunAsync(stoppingToken);
}

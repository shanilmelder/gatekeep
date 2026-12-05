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
    /// reason code.
    /// </summary>
    public static IServiceCollection AddGatekeepJobs(this IServiceCollection services)
    {
        services.AddSingleton(provider => OperationsContract.CreateRunner(
            OperationsContract.ProductionRegistry,
            WorkerSettings.Databases(provider.GetRequiredService<HostDatabases>()),
            options: null,
            custody: provider.GetService<IKeyCustody>(),
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Jobs"),
            email: provider.GetService<IEmailSender>()));

        services.AddSingleton(provider => OperationsContract.CreateScheduleRunner(
            OperationsContract.ProductionRegistry,
            JobSchedule.Entries,
            provider.GetRequiredService<HostDatabases>()[WorkerSettings.Worker],
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Jobs.Schedule")));

        services.AddSingleton(provider => OperationsContract.CreateSealLoop(
            provider.GetRequiredService<HostDatabases>()[WorkerSettings.Sealer],
            AuditSealService.Interval,
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Audit.Sealer")));

        services.AddSingleton(provider => OperationsContract.CreateShipLoop(
            provider.GetRequiredService<HostDatabases>()[WorkerSettings.Sealer],
            provider.GetRequiredService<OffServerRecordWriter>(),
            AuditShipService.Interval,
            provider.GetRequiredService<ILoggerFactory>().CreateLogger("Gatekeep.Audit.Shipper")));

        services.AddHostedService<JobRunnerService>();
        services.AddHostedService<JobScheduleService>();
        services.AddHostedService<AuditSealService>();
        services.AddHostedService<AuditShipService>();
        return services;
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

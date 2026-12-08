<!-- Generated from tests/Architecture/module-edges.txt. Do not edit. Regenerate: dotnet run --project tests/Architecture/Generator -->

# Module dependencies

Every solid arrow is one allowed direct dependency. Every dashed arrow is a composition root wiring a module's adapter registration. Transitive reach grants nothing. Every module and host may also reference Kernel, not drawn.

```mermaid
flowchart TD
  HostHosted[Host.Hosted]
  Protocol[Protocol]
  Authentication[Authentication]
  Audit[Audit]
  Identity[Identity]
  Sessions[Sessions]
  Tenancy[Tenancy]
  Operations[Operations]
  AdaptersLogging[Adapters.Logging]
  AdaptersHosting[Adapters.Hosting]
  AdaptersFido2[Adapters.Fido2]
  HostAdmin[Host.Admin]
  Management[Management]
  Admins[Admins]
  HostWorker[Host.Worker]
  Cli[Cli]
  Keys[Keys]
  AdaptersOpenBao[Adapters.OpenBao]
  AdaptersPostgres[Adapters.Postgres]
  AdaptersEgress[Adapters.Egress]
  AdaptersAlertChannel[Adapters.AlertChannel]
  AdaptersObjectLock[Adapters.ObjectLock]
  Directory[Directory]
  Notifications[Notifications]
  AdaptersEmail[Adapters.Email]
  TestsIsolation[Tests.Isolation]
  HostHosted --> Protocol
  HostHosted --> Authentication
  HostHosted --> Audit
  HostHosted --> Identity
  HostHosted --> Sessions
  HostHosted --> Tenancy
  HostHosted --> Operations
  HostHosted --> AdaptersLogging
  HostHosted --> AdaptersHosting
  HostHosted -.-> AdaptersFido2
  HostAdmin --> Management
  HostAdmin --> Admins
  HostAdmin --> Audit
  HostAdmin --> AdaptersLogging
  HostAdmin --> AdaptersHosting
  HostAdmin -.-> AdaptersFido2
  HostWorker --> Operations
  HostWorker --> AdaptersLogging
  HostWorker --> AdaptersHosting
  Cli --> Operations
  Cli --> Admins
  Cli --> Audit
  Cli --> Keys
  Cli --> Sessions
  Cli --> AdaptersOpenBao
  Cli --> AdaptersPostgres
  Cli --> AdaptersEgress
  Cli --> AdaptersAlertChannel
  Cli --> AdaptersObjectLock
  Protocol --> Authentication
  Protocol --> Directory
  Protocol --> Identity
  Protocol --> Sessions
  Protocol --> Keys
  Protocol --> Tenancy
  Authentication --> Directory
  Authentication --> Identity
  Authentication --> Sessions
  Authentication --> Notifications
  Authentication --> Tenancy
  Management --> Operations
  Management --> Directory
  Management --> Identity
  Management --> Sessions
  Management --> Keys
  Management --> Notifications
  Management --> Admins
  Management --> Audit
  Management --> Tenancy
  Operations --> Authentication
  Operations --> Directory
  Operations --> Identity
  Operations --> Sessions
  Operations --> Keys
  Operations --> Notifications
  Operations --> Audit
  Operations --> Admins
  Operations --> Tenancy
  Identity --> Sessions
  Identity --> Notifications
  Identity --> Tenancy
  Directory --> Sessions
  Directory --> Tenancy
  Keys --> Tenancy
  Sessions --> Tenancy
  Notifications --> Tenancy
  Admins --> Notifications
  AdaptersHosting --> AdaptersOpenBao
  AdaptersHosting --> AdaptersEgress
  AdaptersHosting --> AdaptersAlertChannel
  AdaptersHosting --> AdaptersObjectLock
  AdaptersHosting --> AdaptersEmail
  AdaptersAlertChannel --> AdaptersEgress
  AdaptersObjectLock --> AdaptersEgress
  AdaptersEmail --> AdaptersEgress
  TestsIsolation --> AdaptersAlertChannel
  TestsIsolation --> AdaptersEgress
  TestsIsolation --> AdaptersEmail
  TestsIsolation --> AdaptersFido2
  TestsIsolation --> AdaptersHosting
  TestsIsolation --> AdaptersLogging
  TestsIsolation --> AdaptersObjectLock
  TestsIsolation --> AdaptersOpenBao
  TestsIsolation --> AdaptersPostgres
  TestsIsolation --> Admins
  TestsIsolation --> Audit
  TestsIsolation --> Authentication
  TestsIsolation --> Directory
  TestsIsolation --> Cli
  TestsIsolation --> Keys
  TestsIsolation --> Management
  TestsIsolation --> Notifications
  TestsIsolation --> Operations
  TestsIsolation --> Protocol
  TestsIsolation --> Sessions
  TestsIsolation --> Tenancy
```

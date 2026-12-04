using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Modules.Operations.Contracts;
using Xunit;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.5 (AD-1, AD-30): the purge of deleted Users decides what it removes by <see cref="OperationsContract.UserPurgeTables"/>,
/// never by a database cascade. So every <c>tenant</c> table of the migrated catalogue that references <c>"user"</c>, directly or
/// through a chain of foreign keys (a token through its Token Family and Session, a link through its password), must be one the
/// purge names; otherwise its rows would block the purge, or outlive the User. A table a later story adds with such a reference
/// fails here, by name, until the purge removes its rows.
/// </summary>
public sealed class UserReferenceRegistryTests(PostgresFixture postgres)
{
    /// <summary>Every table whose foreign keys reach <c>"user"</c>, <c>"user"</c> itself included, from the catalogue.</summary>
    private const string Referencing =
        """
        WITH RECURSIVE reaching (table_id) AS (
          SELECT 'public."user"'::regclass::oid
          UNION
          SELECT c.conrelid FROM pg_constraint c JOIN reaching r ON c.confrelid = r.table_id WHERE c.contype = 'f'
        )
        SELECT string_agg(t.relname, ',' ORDER BY t.relname)
        FROM reaching r JOIN pg_class t ON t.oid = r.table_id JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public'
        """;

    [Fact]
    public async Task Every_tenant_table_referencing_a_User_is_one_the_User_purge_removes()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        var referencing = await ReferencingAsync(postgres.SuperuserConnection(database));

        // The chains the purge walks today, so a broken query can't pass by finding nothing.
        Assert.Contains("token", referencing);
        Assert.Contains("one_time_token", referencing);
        Assert.Contains("user", referencing);
        Assert.Empty(Unpurged(referencing));
    }

    [Fact]
    public async Task A_table_referencing_a_User_the_purge_doesnt_name_is_reported()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var superuser = postgres.SuperuserConnection(database);
        await PostgresFixture.ExecuteAsync(
            superuser,
            """
            CREATE TABLE widget (tenant_id uuid NOT NULL, id uuid NOT NULL, user_id uuid NOT NULL, PRIMARY KEY (tenant_id, id),
              FOREIGN KEY (tenant_id, user_id) REFERENCES "user" (tenant_id, id) ON DELETE RESTRICT);
            CREATE TABLE widget_part (tenant_id uuid NOT NULL, widget_id uuid NOT NULL,
              FOREIGN KEY (tenant_id, widget_id) REFERENCES widget (tenant_id, id) ON DELETE RESTRICT);
            """);

        var widget = new TableEntry("widget", TableClass.Tenant, "Widgets", TableUse.Runtime, new Dictionary<string, IReadOnlyList<string>>());
        var part = new TableEntry("widget_part", TableClass.Tenant, "Widgets", TableUse.Runtime, new Dictionary<string, IReadOnlyList<string>>());

        Assert.Equal(["widget", "widget_part"], Unpurged(await ReferencingAsync(superuser), [.. TableRegistry.Tables, widget, part]));
    }

    /// <summary>The referencing tables the registry classes <c>tenant</c> that the User purge doesn't name, in name order.</summary>
    private static List<string> Unpurged(IReadOnlyCollection<string> referencing, IEnumerable<TableEntry>? registry = null)
    {
        var tenantTables = (registry ?? TableRegistry.Tables)
            .Where(entry => entry.Class == TableClass.Tenant)
            .Select(entry => entry.Name)
            .ToHashSet(StringComparer.Ordinal);
        Assert.Contains("user", tenantTables);

        return [.. referencing
            .Where(tenantTables.Contains)
            .Where(table => !OperationsContract.UserPurgeTables.Contains(table, StringComparer.Ordinal))
            .Order(StringComparer.Ordinal)];
    }

    private static async Task<IReadOnlyCollection<string>> ReferencingAsync(string connection) =>
        (await PostgresFixture.ScalarAsync<string>(connection, Referencing)).Split(',');
}

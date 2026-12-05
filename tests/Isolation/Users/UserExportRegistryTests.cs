using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Modules.Management.Contracts;
using Xunit;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.8 (FR-49, NFR-14): a User's data export decides what it reads by <see cref="ManagementContract.UserExportTables"/>,
/// and what it leaves out by <see cref="ManagementContract.UserExportExcludedTables"/>, each with a reason. So every
/// <c>tenant</c> table of the migrated catalogue that reaches <c>"user"</c> through foreign keys must be in one of them; a
/// table a later story adds with such a reference fails here, by name, until it is exported or excluded with a reason. Every
/// entry names a table of the catalogue, and none is in both lists.
/// </summary>
public sealed class UserExportRegistryTests(PostgresFixture postgres)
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

    private const string Catalogue =
        """
        SELECT string_agg(t.relname, ',' ORDER BY t.relname)
        FROM pg_class t JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = 'public' AND t.relkind IN ('r', 'p')
        """;

    [Fact]
    public async Task Every_tenant_table_reaching_a_User_is_exported_or_excluded_with_a_reason()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        var referencing = await ListAsync(postgres.SuperuserConnection(database), Referencing);

        // The chains the export walks today, so a broken query can't pass by finding nothing.
        Assert.Contains("user", referencing);
        Assert.Contains("authorization", referencing);
        Assert.Contains("token", referencing);
        Assert.Empty(Unlisted(referencing, TableRegistry.Tables, ManagementContract.UserExportTables, ManagementContract.UserExportExcludedTables));
    }

    [Fact]
    public async Task Every_entry_names_a_tenant_table_of_the_catalogue()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        var catalogue = await ListAsync(postgres.SuperuserConnection(database), Catalogue);

        Assert.Empty(Unknown(catalogue, TableRegistry.Tables, ManagementContract.UserExportTables, ManagementContract.UserExportExcludedTables));
    }

    [Fact]
    public void No_table_is_both_exported_and_excluded()
    {
        Assert.Empty(Overlap(ManagementContract.UserExportTables, ManagementContract.UserExportExcludedTables));
        Assert.All(ManagementContract.UserExportExcludedTables, e => Assert.False(string.IsNullOrWhiteSpace(e.Value), $"{e.Key} has no reason."));
    }

    [Fact]
    public async Task A_table_reaching_a_User_in_neither_list_is_reported_by_name()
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

        TableEntry[] registry = [.. TableRegistry.Tables, Widget("widget"), Widget("widget_part")];
        var referencing = await ListAsync(superuser, Referencing);

        Assert.Equal(
            ["widget", "widget_part"],
            Unlisted(referencing, registry, ManagementContract.UserExportTables, ManagementContract.UserExportExcludedTables));
        // Excluded with a reason, or exported, it is no longer reported.
        Assert.Equal(
            ["widget_part"],
            Unlisted(referencing, registry, [.. ManagementContract.UserExportTables, "widget"], ManagementContract.UserExportExcludedTables));
        Assert.Empty(Unlisted(
            referencing,
            registry,
            [.. ManagementContract.UserExportTables, "widget"],
            new Dictionary<string, string>(ManagementContract.UserExportExcludedTables) { ["widget_part"] = "A test's reason." }));
    }

    [Fact]
    public async Task An_entry_naming_no_catalogue_table_is_reported_by_name()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        var catalogue = await ListAsync(postgres.SuperuserConnection(database), Catalogue);

        Assert.Equal(
            ["gadget", "sprocket"],
            Unknown(
                catalogue,
                TableRegistry.Tables,
                [.. ManagementContract.UserExportTables, "sprocket"],
                new Dictionary<string, string>(ManagementContract.UserExportExcludedTables) { ["gadget"] = "A test's reason." }));
    }

    [Fact]
    public void A_table_in_both_lists_is_reported_by_name()
    {
        Assert.Equal(
            ["token"],
            Overlap([.. ManagementContract.UserExportTables, "token"], ManagementContract.UserExportExcludedTables));
    }

    /// <summary>The reaching tables the registry classes <c>tenant</c> that neither list names, in name order.</summary>
    private static List<string> Unlisted(
        IReadOnlyCollection<string> referencing,
        IEnumerable<TableEntry> registry,
        IReadOnlyList<string> exported,
        IReadOnlyDictionary<string, string> excluded)
    {
        var tenantTables = registry.Where(e => e.Class == TableClass.Tenant).Select(e => e.Name).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("user", tenantTables);

        return [.. referencing
            .Where(tenantTables.Contains)
            .Where(t => !exported.Contains(t, StringComparer.Ordinal) && !excluded.ContainsKey(t))
            .Order(StringComparer.Ordinal)];
    }

    /// <summary>The entries naming no <c>tenant</c> table that both the registry and the catalogue hold, in name order.</summary>
    private static List<string> Unknown(
        IReadOnlyCollection<string> catalogue,
        IEnumerable<TableEntry> registry,
        IReadOnlyList<string> exported,
        IReadOnlyDictionary<string, string> excluded)
    {
        var tenantTables = registry.Where(e => e.Class == TableClass.Tenant).Select(e => e.Name).ToHashSet(StringComparer.Ordinal);

        return [.. exported.Concat(excluded.Keys)
            .Where(t => !tenantTables.Contains(t) || !catalogue.Contains(t, StringComparer.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)];
    }

    private static List<string> Overlap(IReadOnlyList<string> exported, IReadOnlyDictionary<string, string> excluded) =>
        [.. exported.Where(excluded.ContainsKey).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    private static TableEntry Widget(string name) =>
        new(name, TableClass.Tenant, "Widgets", TableUse.Runtime, new Dictionary<string, IReadOnlyList<string>>());

    private static async Task<IReadOnlyCollection<string>> ListAsync(string connection, string sql) =>
        (await PostgresFixture.ScalarAsync<string>(connection, sql)).Split(',');
}

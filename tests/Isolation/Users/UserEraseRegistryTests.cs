using Gatekeep.Adapters.Postgres.Schema;
using Gatekeep.Modules.Management.Contracts;
using Gatekeep.Modules.Operations.Contracts;
using Xunit;

namespace Gatekeep.Tests.Isolation.Users;

/// <summary>
/// Story 5.9 (FR-49, NFR-14, AD-30): a User's erasure decides what it deletes by <see cref="OperationsContract.UserEraseTables"/>,
/// and what it leaves by <see cref="OperationsContract.UserEraseExcludedTables"/>, each with a reason. So every <c>tenant</c>
/// table holding a User's data must be in one of them: every one that reaches <c>"user"</c> through foreign keys (the
/// <see cref="UserReferenceRegistryTests"/> query), and every one the export treats as a User's data
/// (<see cref="ManagementContract.UserExportTables"/>, which names the Log's tables, reaching the User by reference). A table
/// a later story adds to either fails here, by name, until it is erased or excluded with a reason. Every entry names a table
/// of the catalogue, and none is in both lists.
/// </summary>
public sealed class UserEraseRegistryTests(PostgresFixture postgres)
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
    public async Task Every_tenant_table_holding_a_Users_data_is_erased_or_excluded_with_a_reason()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        var referencing = await ListAsync(postgres.SuperuserConnection(database), Referencing);

        // The chains and the Log's tables erasure covers today, so a broken query can't pass by finding nothing.
        Assert.Contains("user", referencing);
        Assert.Contains("token", referencing);
        Assert.Contains("audit_detail", OperationsContract.UserEraseTables);
        Assert.Contains("audit_event", OperationsContract.UserEraseExcludedTables.Keys);
        Assert.Empty(Unlisted(
            referencing,
            ManagementContract.UserExportTables,
            TableRegistry.Tables,
            OperationsContract.UserEraseTables,
            OperationsContract.UserEraseExcludedTables));
    }

    [Fact]
    public void Erasure_deletes_every_table_the_purge_does_and_the_Logs_detail()
    {
        Assert.Equal(["audit_detail", .. OperationsContract.UserPurgeTables], OperationsContract.UserEraseTables);
    }

    [Fact]
    public async Task Every_entry_names_a_tenant_table_of_the_catalogue()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        var catalogue = await ListAsync(postgres.SuperuserConnection(database), Catalogue);

        Assert.Empty(Unknown(catalogue, TableRegistry.Tables, OperationsContract.UserEraseTables, OperationsContract.UserEraseExcludedTables));
    }

    [Fact]
    public void No_table_is_both_erased_and_excluded()
    {
        Assert.Empty(Overlap(OperationsContract.UserEraseTables, OperationsContract.UserEraseExcludedTables));
        Assert.All(OperationsContract.UserEraseExcludedTables, e => Assert.False(string.IsNullOrWhiteSpace(e.Value), $"{e.Key} has no reason."));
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
            Unlisted(referencing, ManagementContract.UserExportTables, registry, OperationsContract.UserEraseTables, OperationsContract.UserEraseExcludedTables));
        // Excluded with a reason, or erased, it is no longer reported.
        Assert.Equal(
            ["widget_part"],
            Unlisted(
                referencing,
                ManagementContract.UserExportTables,
                registry,
                [.. OperationsContract.UserEraseTables, "widget"],
                OperationsContract.UserEraseExcludedTables));
        Assert.Empty(Unlisted(
            referencing,
            ManagementContract.UserExportTables,
            registry,
            [.. OperationsContract.UserEraseTables, "widget"],
            new Dictionary<string, string>(OperationsContract.UserEraseExcludedTables) { ["widget_part"] = "A test's reason." }));
    }

    [Fact]
    public async Task A_table_the_export_holds_as_a_Users_data_in_neither_list_is_reported_by_name()
    {
        var database = await postgres.NewMigratedDatabaseAsync();
        var superuser = postgres.SuperuserConnection(database);
        // A table holding a User's data by value only, with no foreign key, that the export reads.
        await PostgresFixture.ExecuteAsync(superuser, "CREATE TABLE gadget (tenant_id uuid NOT NULL, user_ref text NOT NULL)");

        TableEntry[] registry = [.. TableRegistry.Tables, Widget("gadget")];
        var referencing = await ListAsync(superuser, Referencing);
        Assert.DoesNotContain("gadget", referencing);

        Assert.Equal(
            ["gadget"],
            Unlisted(
                referencing,
                [.. ManagementContract.UserExportTables, "gadget"],
                registry,
                OperationsContract.UserEraseTables,
                OperationsContract.UserEraseExcludedTables));
        Assert.Empty(Unlisted(
            referencing,
            [.. ManagementContract.UserExportTables, "gadget"],
            registry,
            [.. OperationsContract.UserEraseTables, "gadget"],
            OperationsContract.UserEraseExcludedTables));
    }

    [Fact]
    public async Task An_entry_naming_no_catalogue_table_is_reported_by_name()
    {
        var database = await postgres.NewMigratedDatabaseAsync();

        var catalogue = await ListAsync(postgres.SuperuserConnection(database), Catalogue);

        Assert.Equal(
            ["gizmo", "sprocket"],
            Unknown(
                catalogue,
                TableRegistry.Tables,
                [.. OperationsContract.UserEraseTables, "sprocket"],
                new Dictionary<string, string>(OperationsContract.UserEraseExcludedTables) { ["gizmo"] = "A test's reason." }));
    }

    [Fact]
    public void A_table_in_both_lists_is_reported_by_name()
    {
        Assert.Equal(
            ["audit_event"],
            Overlap([.. OperationsContract.UserEraseTables, "audit_event"], OperationsContract.UserEraseExcludedTables));
    }

    /// <summary>
    /// The <c>tenant</c> tables holding a User's data, those reaching <c>"user"</c> by foreign key and those the export
    /// reads, that neither list names, in name order.
    /// </summary>
    private static List<string> Unlisted(
        IReadOnlyCollection<string> referencing,
        IReadOnlyList<string> exported,
        IEnumerable<TableEntry> registry,
        IReadOnlyList<string> erased,
        IReadOnlyDictionary<string, string> excluded)
    {
        var tenantTables = registry.Where(e => e.Class == TableClass.Tenant).Select(e => e.Name).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("user", tenantTables);

        return [.. referencing.Concat(exported)
            .Where(tenantTables.Contains)
            .Where(t => !erased.Contains(t, StringComparer.Ordinal) && !excluded.ContainsKey(t))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)];
    }

    /// <summary>The entries naming no <c>tenant</c> table that both the registry and the catalogue hold, in name order.</summary>
    private static List<string> Unknown(
        IReadOnlyCollection<string> catalogue,
        IEnumerable<TableEntry> registry,
        IReadOnlyList<string> erased,
        IReadOnlyDictionary<string, string> excluded)
    {
        var tenantTables = registry.Where(e => e.Class == TableClass.Tenant).Select(e => e.Name).ToHashSet(StringComparer.Ordinal);

        return [.. erased.Concat(excluded.Keys)
            .Where(t => !tenantTables.Contains(t) || !catalogue.Contains(t, StringComparer.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)];
    }

    private static List<string> Overlap(IReadOnlyList<string> erased, IReadOnlyDictionary<string, string> excluded) =>
        [.. erased.Where(excluded.ContainsKey).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    private static TableEntry Widget(string name) =>
        new(name, TableClass.Tenant, "Widgets", TableUse.Runtime, new Dictionary<string, IReadOnlyList<string>>());

    private static async Task<IReadOnlyCollection<string>> ListAsync(string connection, string sql) =>
        (await PostgresFixture.ScalarAsync<string>(connection, sql)).Split(',');
}

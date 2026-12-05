using System.Collections;
using System.Reflection;
using Xunit;

namespace Gatekeep.Tests.Architecture;

/// <summary>
/// Story 1.23, FR-46: a Tenant User's credential can't authenticate an Admin, because no table or
/// flow is shared. <c>gk_admin</c>, the role Admin sign-in runs as, holds no grant on any table
/// Identity, Authentication or Sessions owns, but Story 3.5's revocation columns on <c>token</c> and
/// <c>"authorization"</c> and Story 9.3's on <c>user_session</c>, Story 5.1's credential-free read of <c>"user"</c> and
/// <c>password_credential</c>, Story 5.2's read of <c>user_session</c>'s metadata (never its <c>id_hash</c>; Story 5.8's
/// exemption adds <c>end_reason</c>), Story 5.3's Create user and Send verification (a User with no credential, a password's status, and
/// an account setup link's hash inserted, never read, with the one table-level grant, DELETE of unused links), and Story 5.4's
/// block mark and Session revocation (a Session's public ID and a family's Session), Story 5.5's deletion mark, and Story 5.8's
/// data export exemption (a User's Admin mark and accepted terms, a password's times, a password history count by
/// <c>tenant_id</c> and <c>user_id</c>, a Session's <c>end_reason</c>, and a family's scopes and creation time; never a hash,
/// subject or token), Story 5.9's erase mark, and Story 6.1's export read of a Passkey's kind, times and backup state, which
/// hold no credential; and neither Admins nor the Fido2 adapter reaches
/// those modules, directly or through another module, in the edge list the build enforces.
/// </summary>
public class AdminCredentialIsolationTests
{
    private static readonly string Root = EdgeList.FindRepositoryRoot(AppContext.BaseDirectory);

    private static readonly string[] UserModules = ["Identity", "Authentication", "Sessions"];

    [Fact]
    public void Admin_role_holds_no_grant_on_any_User_module_table()
    {
        var tables = Tables().Where(t => UserModules.Contains((string)Get(t, "Owner")!)).ToList();

        // Today's: user, user_session, authorization, token and signin_transaction, and any added later.
        Assert.Superset(
            new HashSet<string>(["user", "user_session", "authorization", "token", "signin_transaction"]),
            tables.Select(t => (string)Get(t, "Name")!).ToHashSet());

        foreach (var table in tables)
        {
            var name = (string)Get(table, "Name")!;

            // Story 5.3: the one table-level grant, DELETE of a User's unused account setup links. Every other table has none.
            Assert.Equal(
                UserCreateTableGrants.TryGetValue(name, out var tableGrants) ? tableGrants : [],
                TableGrants(Get(table, "Grants"), "gk_admin"));

            // Story 3.5: an Application's deletion revokes its Token Families and tokens through the one revocation
            // path, in Host.Admin's transaction; Story 9.3: a Signing Key revocation may end every Session of its
            // Tenant the same way. Those are the only column grants gk_admin holds here: it reads the references the
            // revocation's WHERE names and sets a row's status or end, never a credential, subject or payload.
            // Story 5.1: the Users list reads a User's ID, email, verification and creation time, and which Connection its
            // password was made under; never a hash, a credential's status or a terms field. Story 5.2: the User detail reads
            // a User's Sessions' user, methods, authentication time, Connection, expiries, start and end; never
            // the identifier's hash or the end reason. Story 5.3: Create user inserts a User's ID, email, creation time and Admin
            // mark; Send verification reads whether a User holds an active password, and inserts a setup link's hash, never
            // reading one. Story 5.4: Block and Unblock read and set when a User was blocked; Revoke reads a Session's public ID
            // and a family's Session, which the revocation path's Session and User scopes name. Story 5.5: Delete reads and sets
            // when a User was deleted. Story 5.8: a User's data export reads the Admin mark and accepted terms, a password's
            // creation and update times, the count of earlier passwords by User, a Session's end reason and a family's scopes
            // and creation time; never a hash, subject, token or properties. Story 5.9: Erase reads and sets when a User's
            // erasure was asked for. Story 6.1: the export lists a User's Passkeys by kind, times and backup state, never a
            // credential byte. Each table's exemptions are merged, so one named
            // twice must match them all.
            var exemptions = new[] { RevocationGrants, UserSearchGrants, UserCreateGrants, UserBlockGrants, UserDeleteGrants, UserExportGrants, UserEraseGrants, PasskeyExportGrants }
                .Where(e => e.ContainsKey(name))
                .ToList();
            if (exemptions.Count != 0)
            {
                Assert.Equal(Merged(exemptions, name), ColumnGrants(Get(table, "ColumnGrants"), "gk_admin"));
            }
            else
            {
                Assert.DoesNotContain("gk_admin", Roles(Get(table, "ColumnGrants")));
            }
        }
    }

    [Fact]
    public void Merged_exemptions_union_each_privilege_s_columns()
    {
        Assert.Equal(
            ["INSERT created_at,created_by_admin_at,email,id,tenant_id", "SELECT created_at,email,email_verified_at,id,tenant_id"],
            Merged([UserSearchGrants, UserCreateGrants], "user"));
        Assert.Equal(
            ["SELECT connection_id,status,tenant_id,user_id"],
            Merged([UserSearchGrants, UserCreateGrants], "password_credential"));
        Assert.Equal(
            [
                "INSERT created_at,created_by_admin_at,email,id,tenant_id",
                "SELECT blocked_at,created_at,email,email_verified_at,id,tenant_id",
                "UPDATE blocked_at",
            ],
            Merged([UserSearchGrants, UserCreateGrants, UserBlockGrants], "user"));
        Assert.Equal(
            [
                "INSERT created_at,created_by_admin_at,email,id,tenant_id",
                "SELECT blocked_at,created_at,deleted_at,email,email_verified_at,id,tenant_id",
                "UPDATE blocked_at,deleted_at",
            ],
            Merged([UserSearchGrants, UserCreateGrants, UserBlockGrants, UserDeleteGrants], "user"));
    }

    /// <summary>
    /// Story 5.3's named exemption: gk_admin's column grants for Create user and Send verification, sorted. It inserts a User
    /// with no credential and an account setup link's hash, which it never reads, and reads a password's status, never its hash.
    /// Merged with Story 5.1's for <c>"user"</c> and <c>password_credential</c>.
    /// </summary>
    private static readonly Dictionary<string, string[]> UserCreateGrants = new(StringComparer.Ordinal)
    {
        ["user"] = ["INSERT created_at,created_by_admin_at,email,id,tenant_id"],
        ["password_credential"] = ["SELECT status"],
        ["one_time_token"] = [
            "INSERT created_at,expires_at,id,purpose,tenant_id,token_hash,user_id",
            "SELECT purpose,tenant_id,used_at,user_id",
        ],
    };

    /// <summary>
    /// Story 5.4's named exemption: gk_admin reads and sets only when a User was blocked. Merged with Stories 5.1's and 5.3's
    /// for <c>"user"</c>.
    /// </summary>
    private static readonly Dictionary<string, string[]> UserBlockGrants = new(StringComparer.Ordinal)
    {
        ["user"] = ["SELECT blocked_at", "UPDATE blocked_at"],
    };

    /// <summary>
    /// Story 5.5's named exemption: gk_admin reads and sets only when a User was deleted. Merged with Stories 5.1's, 5.3's and
    /// 5.4's for <c>"user"</c>.
    /// </summary>
    private static readonly Dictionary<string, string[]> UserDeleteGrants = new(StringComparer.Ordinal)
    {
        ["user"] = ["SELECT deleted_at", "UPDATE deleted_at"],
    };

    /// <summary>
    /// Story 5.8's named exemption: what a User's data export reads as gk_admin, sorted. Personal data and credential metadata
    /// only: never <c>password_hash</c>, <c>id_hash</c>, a family's <c>subject</c> or <c>properties</c>, or anything of a
    /// token or link. Merged with the earlier stories' for each table.
    /// </summary>
    private static readonly Dictionary<string, string[]> UserExportGrants = new(StringComparer.Ordinal)
    {
        ["user"] = ["SELECT created_by_admin_at,terms_accepted_at,terms_accepted_url"],
        ["password_credential"] = ["SELECT created_at,updated_at"],
        ["password_history"] = ["SELECT tenant_id,user_id"],
        ["user_session"] = ["SELECT end_reason"],
        ["authorization"] = ["SELECT creation_date,scopes"],
    };

    /// <summary>
    /// Story 5.9's named exemption: gk_admin reads and sets only when a User's erasure was asked for, with its deletion.
    /// Merged with the earlier stories' for <c>"user"</c>.
    /// </summary>
    private static readonly Dictionary<string, string[]> UserEraseGrants = new(StringComparer.Ordinal)
    {
        ["user"] = ["SELECT erase_requested_at", "UPDATE erase_requested_at"],
    };

    /// <summary>
    /// Story 6.1's named exemption: a User's data export lists its Passkeys by kind, times and backup state, by
    /// <c>tenant_id</c> and <c>user_id</c>. Never a credential ID, public key, AAGUID, signature counter or transport, and no write.
    /// </summary>
    private static readonly Dictionary<string, string[]> PasskeyExportGrants = new(StringComparer.Ordinal)
    {
        ["webauthn_credential"] = ["SELECT backed_up,created_at,kind,last_used_at,tenant_id,user_id"],
    };

    /// <summary>Story 5.3: gk_admin's only table-level grant on a User module table, sorted.</summary>
    private static readonly Dictionary<string, string[]> UserCreateTableGrants = new(StringComparer.Ordinal)
    {
        ["one_time_token"] = ["DELETE"],
    };

    /// <summary>The exemptions' grants for <paramref name="table"/>, each privilege's columns unioned, sorted as <see cref="ColumnGrants"/> gives them.</summary>
    private static List<string> Merged(IEnumerable<Dictionary<string, string[]>> exemptions, string table) =>
        [.. exemptions
            .SelectMany(e => e.TryGetValue(table, out var grants) ? grants : [])
            .Select(g => g.Split(' ', 2))
            .GroupBy(g => g[0], StringComparer.Ordinal)
            .Select(g => $"{g.Key} {string.Join(",", g.SelectMany(p => p[1].Split(',')).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))}")
            .Order(StringComparer.Ordinal)];

    private static List<string> TableGrants(object? grants, string role) =>
        grants is IEnumerable entries
            ? [.. entries.Cast<object>()
                .Where(g => (string)Get(g, "Key")! == role)
                .SelectMany(g => ((IEnumerable)Get(g, "Value")!).Cast<string>())
                .Order(StringComparer.Ordinal)]
            : [];

    /// <summary>
    /// gk_admin's column grants on each table the one revocation path writes as it (Stories 3.5 and 9.3), sorted:
    /// the columns its statements read, and the ones they set. Story 5.2 widens <c>user_session</c>'s SELECT to the User
    /// detail's Session metadata: still never <c>id_hash</c>, nor here <c>end_reason</c>, which only Story 5.8's export exemption
    /// reads. Story 5.4 adds a Session's row <c>id</c> (its
    /// public <c>ses_</c> ID, the <c>sid</c> every Application receives) and a family's <c>user_session_id</c>, which the
    /// Session and User scopes read.
    /// </summary>
    private static readonly Dictionary<string, string[]> RevocationGrants = new(StringComparer.Ordinal)
    {
        ["authorization"] = ["SELECT application_id,id,status,tenant_id,user_session_id", "UPDATE concurrency_token,status"],
        ["token"] = ["SELECT application_id,authorization_id,status,tenant_id", "UPDATE concurrency_token,status"],
        ["user_session"] = [
            "SELECT absolute_expires_at,amr,auth_time,connection_id,created_at,ended_at,id,idle_expires_at,tenant_id,user_id",
            "UPDATE end_reason,ended_at",
        ],
    };

    /// <summary>
    /// Story 5.1's named exemption: gk_admin's only column grants for the Users list, sorted. Nothing else of an Identity
    /// table, and no write.
    /// </summary>
    private static readonly Dictionary<string, string[]> UserSearchGrants = new(StringComparer.Ordinal)
    {
        ["user"] = ["SELECT created_at,email,email_verified_at,id,tenant_id"],
        ["password_credential"] = ["SELECT connection_id,tenant_id,user_id"],
    };

    private static List<string> ColumnGrants(object? grants, string role) =>
        grants is IEnumerable entries
            ? [.. entries.Cast<object>()
                .Where(g => (string)Get(g, "Key")! == role)
                .SelectMany(g => ((IEnumerable)Get(g, "Value")!).Cast<object>())
                .Select(c => $"{Get(c, "Privilege")} {string.Join(",", ((IEnumerable<string>)Get(c, "Columns")!).Order(StringComparer.Ordinal))}")
                .Order(StringComparer.Ordinal)]
            : [];

    [Theory]
    [InlineData("Admins")]
    [InlineData("Adapters.Fido2")]
    public void Admins_and_the_WebAuthn_adapter_reach_no_User_module(string project)
    {
        Assert.Empty(Reached(project).Intersect(UserModules));
    }

    [Fact]
    public void Walk_finds_a_User_module_reached_through_another_module()
    {
        // Host.Hosted has no edge to Directory: it reaches it only through Protocol.
        Assert.DoesNotContain(EdgeList.Load(Root), e => e.From == "Host.Hosted" && e.To == "Directory");
        Assert.Contains("Directory", Reached("Host.Hosted"));
        Assert.Contains("Identity", Reached("Protocol"));
    }

    /// <summary>Every project <paramref name="project"/> reaches by its edges, directly or through others.</summary>
    private static HashSet<string> Reached(string project)
    {
        var edges = EdgeList.Load(Root);
        var reached = new HashSet<string>();
        var pending = new Queue<string>([project]);
        while (pending.TryDequeue(out var from))
        {
            foreach (var edge in edges.Where(e => e.From == from))
            {
                if (reached.Add(edge.To))
                {
                    pending.Enqueue(edge.To);
                }
            }
        }

        return reached;
    }

    private static IEnumerable<string> Roles(object? grants) =>
        grants is IEnumerable entries ? entries.Cast<object>().Select(g => (string)Get(g, "Key")!) : [];

    private static IEnumerable<object> Tables()
    {
        var output = Path.GetRelativePath(
            Path.Combine(Root, "tests/Architecture"),
            AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        var assembly = Assembly.LoadFrom(Path.Combine(Root, "src/Adapters/Postgres", output, "Gatekeep.Adapters.Postgres.dll"));
        var registry = assembly.GetType("Gatekeep.Adapters.Postgres.Schema.TableRegistry", throwOnError: true)!;
        return ((IEnumerable)registry.GetField("Tables")!.GetValue(null)!).Cast<object>();
    }

    private static object? Get(object target, string name) => target.GetType().GetProperty(name)!.GetValue(target);
}

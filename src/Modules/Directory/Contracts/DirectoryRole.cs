using Gatekeep.Kernel.Identifiers;

namespace Gatekeep.Modules.Directory.Contracts;

/// <summary>
/// One <c>role</c> row (Story 5.6, FR-32): a bundle of the Tenant's API Permissions that Story 5.7 assigns to Users. Its
/// <paramref name="Name"/> is unique in the Tenant, compared case-insensitively; <paramref name="PermissionCount"/> is how
/// many Permissions it holds.
/// </summary>
public sealed record DirectoryRole(Guid Id, string Name, string Description, int PermissionCount, DateTimeOffset CreatedAt)
{
    /// <summary>Its public ID: <c>rol_</c> and 26 base32 characters.</summary>
    public string PublicId => Gatekeep.Kernel.Identifiers.PublicId.Format(PublicIdType.Role, Id);
}

/// <summary>
/// One Permission a Role holds (Story 5.6): the API it is of, by ID, name and identifier, and the Permission's value and
/// description.
/// </summary>
public sealed record DirectoryRolePermission(Guid ApiId, string ApiName, string ApiIdentifier, string Value, string Description);

/// <summary>One page of a Tenant's Roles (Story 5.6), by name then ID, and the place to pass as the next page's <c>after</c> when another page follows, else null.</summary>
public sealed record DirectoryRolePage(IReadOnlyList<DirectoryRole> Roles, RoleCursor? NextAfter);

/// <summary>
/// A place in the Roles list (Story 5.6): the sort key of the last Role a page held, its lowercased name and its ID. A
/// later page starts after this key itself, not after that Role, so the Role being deleted or renamed in between moves no
/// other Role across it. <see cref="Format"/> gives it as one opaque base64url string, which <see cref="TryParse"/> reads.
/// </summary>
public sealed record RoleCursor(string SortName, Guid Id)
{
    /// <summary>The most UTF-8 bytes a cursor's name may carry: a lowercased name can be longer than the name.</summary>
    public const int MaxSortNameBytes = 1600;

    private const int IdBytes = 16;

    /// <summary>The longest cursor string: the base64url of an ID and the longest name, unpadded.</summary>
    public const int MaxLength = ((IdBytes + MaxSortNameBytes) * 4 + 2) / 3;

    /// <summary>The shortest cursor string: an ID alone.</summary>
    public const int MinLength = (IdBytes * 4 + 2) / 3;

    private static readonly System.Text.UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The ID's 16 bytes, big-endian, then the name's UTF-8, as unpadded base64url.</summary>
    public string Format()
    {
        var bytes = new byte[IdBytes + StrictUtf8.GetByteCount(SortName)];
        Id.TryWriteBytes(bytes, bigEndian: true, out _);
        StrictUtf8.GetBytes(SortName, 0, SortName.Length, bytes, IdBytes);
        return System.Buffers.Text.Base64Url.EncodeToString(bytes);
    }

    /// <summary>
    /// Reads a cursor <see cref="Format"/> gave: false for anything else, including any string that is not the one
    /// canonical spelling of its bytes, a name that is not valid UTF-8, too long, or holds a control character.
    /// </summary>
    public static bool TryParse(string? value, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out RoleCursor? cursor)
    {
        cursor = null;
        if (value is null || value.Length < MinLength || value.Length > MaxLength)
        {
            return false;
        }

        byte[] bytes;
        try
        {
            bytes = System.Buffers.Text.Base64Url.DecodeFromChars(value);
        }
        catch (FormatException)
        {
            return false;
        }

        if (bytes.Length < IdBytes || bytes.Length - IdBytes > MaxSortNameBytes)
        {
            return false;
        }

        string name;
        try
        {
            name = StrictUtf8.GetString(bytes, IdBytes, bytes.Length - IdBytes);
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (name.Any(char.IsControl))
        {
            return false;
        }

        var parsed = new RoleCursor(name, new Guid(bytes.AsSpan(0, IdBytes), bigEndian: true));
        if (!string.Equals(parsed.Format(), value, StringComparison.Ordinal))
        {
            return false;
        }

        cursor = parsed;
        return true;
    }
}

/// <summary>
/// One problem with a Role write (Story 5.6): the <paramref name="Field"/> it is in (one of <see cref="RoleFields"/>) and
/// the <paramref name="Reason"/> (one of <see cref="RoleReasons"/>).
/// </summary>
public sealed record RoleFieldProblem(string Field, string Reason);

/// <summary>The fields a Role problem names, as the Admin API spells them (Story 5.6).</summary>
public static class RoleFields
{
    public const string Name = "name";

    public const string Description = "description";

    /// <summary>A Permission add's API: its <c>api_</c> ID.</summary>
    public const string Api = "api";

    /// <summary>A Permission add's value: one of the API's Permissions.</summary>
    public const string Value = "value";

    /// <summary>The Role's Permissions as a whole: refused when the Role already holds the most.</summary>
    public const string Permissions = "permissions";

    public static readonly IReadOnlyList<string> All = [Name, Description, Api, Value, Permissions];
}

/// <summary>Why a Role field is refused (Story 5.6), as the Admin API spells it.</summary>
public static class RoleReasons
{
    /// <summary>Malformed: empty, too long, a control character, or not the field's shape.</summary>
    public const string Invalid = "invalid";

    /// <summary>The Tenant has no API by that ID, or the API has no Permission by that value.</summary>
    public const string PermissionUnknown = "permission_unknown";

    /// <summary>The Role already holds <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxPermissionsPerRole"/> Permissions.</summary>
    public const string TooMany = "too_many";

    public static readonly IReadOnlyList<string> All = [Invalid, PermissionUnknown, TooMany];
}

/// <summary>How a Role create or update ended (Story 5.6).</summary>
public enum RoleWriteStatus
{
    /// <summary>Written, with its event.</summary>
    Done,

    /// <summary>Nothing to change: no write and no event.</summary>
    Unchanged,

    /// <summary>The Tenant has no Role by that ID. Nothing was written.</summary>
    NotFound,

    /// <summary>Another of the Tenant's Roles has that name, compared case-insensitively. Nothing was written.</summary>
    NameTaken,
}

/// <summary>A Role create or update's result: the Role as it now stands when <see cref="Status"/> is done or unchanged.</summary>
public sealed record RoleWrite(RoleWriteStatus Status, DirectoryRole? Role = null);

/// <summary>How a Role's Permission add or removal ended (Story 5.6).</summary>
public enum RolePermissionWriteStatus
{
    /// <summary>Written, with its event.</summary>
    Done,

    /// <summary>The Tenant has no Role by that ID, or for a removal the Role doesn't hold that Permission. Nothing was written.</summary>
    NotFound,

    /// <summary>The API is the built-in Management API, whose Permissions no Role holds. Nothing was written.</summary>
    BuiltIn,

    /// <summary>The Tenant has no API by that ID, or the API has no Permission by that value. Nothing was written.</summary>
    PermissionUnknown,

    /// <summary>The Role already holds that Permission. Nothing was written.</summary>
    Taken,

    /// <summary>The Role already holds <see cref="Gatekeep.Kernel.Limits.SecurityLimits.MaxPermissionsPerRole"/> Permissions. Nothing was written.</summary>
    LimitReached,
}

/// <summary>A Role Permission write's result (Story 5.6): for <see cref="RolePermissionWriteStatus.PermissionUnknown"/>, the field that names nothing.</summary>
public sealed record RolePermissionWrite(RolePermissionWriteStatus Status, string? Field = null);

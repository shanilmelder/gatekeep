using Gatekeep.Kernel.Limits;
using Gatekeep.Modules.Directory.Contracts;

namespace Gatekeep.Modules.Directory.Core;

/// <summary>
/// The rules of a Role (Story 5.6, FR-32). The table's CHECKs hold the same lengths, and its unique index the
/// case-insensitive name; the trimming, the control and format characters and well-formed text are held here only.
/// </summary>
internal static class RoleRules
{
    /// <summary>Every problem with a save's <paramref name="name"/> and <paramref name="description"/>, each already trimmed; a null one isn't saved, so isn't checked.</summary>
    public static IReadOnlyList<RoleFieldProblem> Check(string? name, string? description)
    {
        var problems = new List<RoleFieldProblem>();
        if (name is not null && !Valid(name, 1, SecurityLimits.MaxRoleNameLength))
        {
            problems.Add(new RoleFieldProblem(RoleFields.Name, RoleReasons.Invalid));
        }

        if (description is not null && !Valid(description, 0, SecurityLimits.MaxRoleDescriptionLength))
        {
            problems.Add(new RoleFieldProblem(RoleFields.Description, RoleReasons.Invalid));
        }

        return problems;
    }

    /// <summary>
    /// Between the bounds in code points, as Postgres's <c>char_length</c> counts them, well-formed UTF-16 (no lone
    /// surrogate), no control or format character (zero-width space, bidirectional overrides, …), and trimmed.
    /// </summary>
    private static bool Valid(string text, int minimum, int maximum)
    {
        if (text.Trim().Length != text.Length)
        {
            return false;
        }

        var count = 0;
        var rest = text.AsSpan();
        while (!rest.IsEmpty)
        {
            if (System.Text.Rune.DecodeFromUtf16(rest, out var rune, out var used) != System.Buffers.OperationStatus.Done)
            {
                return false;
            }

            var category = System.Text.Rune.GetUnicodeCategory(rune);
            if (category is System.Globalization.UnicodeCategory.Control or System.Globalization.UnicodeCategory.Format)
            {
                return false;
            }

            count++;
            rest = rest[used..];
        }

        return count >= minimum && count <= maximum;
    }
}

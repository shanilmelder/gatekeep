using Gatekeep.Kernel.Limits;
using Gatekeep.Modules.Directory.Contracts;

namespace Gatekeep.Modules.Directory.Core;

/// <summary>
/// The rules of a Role (Story 5.6, FR-32). The table's CHECKs hold the same lengths, and its unique index the
/// case-insensitive name; the trimming and the control characters are held here only.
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

    private static bool Valid(string text, int minimum, int maximum) =>
        text.Length >= minimum
        && text.Length <= maximum
        && !text.Any(char.IsControl)
        && text.Trim().Length == text.Length;
}

using System.Reflection;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.2 (FR-27): a User's Recovery Code's value, as <c>UserRecoveryCode</c> generates, normalizes and shows it. Story 6.8
/// reads typed codes through the same normalization. Identity's contract is reached by reflection: this project references
/// Identity only through other modules. No database or custody is needed.
/// </summary>
public sealed class UserRecoveryCodeTests
{
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    private static readonly Type Code =
        Type.GetType("Gatekeep.Modules.Identity.Contracts.UserRecoveryCode, Gatekeep.Modules.Identity", throwOnError: true)!;

    [Theory]
    [InlineData("abcd-efgh", "ABCDEFGH")]
    [InlineData("ABCD EFGH", "ABCDEFGH")]
    [InlineData(" ab cd-ef gh ", "ABCDEFGH")]
    [InlineData("ABCDEFGH", "ABCDEFGH")]
    [InlineData("o0o0-0000", "00000000")]
    [InlineData("IiLl-1111", "11111111")]
    [InlineData("0a1b-2c3d", "0A1B2C3D")]
    public void Lowercase_spaces_and_hyphens_normalize_and_O_I_and_L_read_as_digits(string input, string expected) =>
        Assert.Equal(expected, Normalize(input));

    [Theory]
    [InlineData("ABCD-EFGU")]
    [InlineData("ABCD-EFG!")]
    [InlineData("ABCD-EFG")]
    [InlineData("ABCD-EFGHJ")]
    [InlineData("")]
    [InlineData("--------")]
    [InlineData("ABCD-EFGH-ABCD-EFGH-ABCD-EFGH-ABCD")]
    public void Anything_else_is_refused(string input) => Assert.Null(Normalize(input));

    [Fact]
    public void Null_is_refused() => Assert.Null(Normalize(null));

    [Fact]
    public void A_code_is_shown_as_two_groups_of_four()
    {
        Assert.Equal("0A1B-2C3D", Display("0A1B2C3D"));
        var refused = Assert.Throws<TargetInvocationException>(() => Display("0A1B2C3"));
        Assert.IsType<ArgumentException>(refused.InnerException);
    }

    [Fact]
    public void A_set_is_8_distinct_codes_of_the_Crockford_alphabet_shown_as_XXXX_XXXX()
    {
        var set = (string[])Code.GetMethod("GenerateSet")!.Invoke(null, null)!;

        Assert.Equal(8, set.Length);
        Assert.Equal(8, set.Distinct(StringComparer.Ordinal).Count());
        Assert.All(set, code =>
        {
            Assert.Equal(8, code.Length);
            Assert.All(code, c => Assert.True(Alphabet.Contains(c, StringComparison.Ordinal), "A character outside the alphabet."));
            Assert.Matches("^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$", Display(code));
            Assert.Equal(code, Normalize(Display(code)));
        });
    }

    [Fact]
    public void The_alphabet_is_Crockfords_without_I_L_O_U() =>
        Assert.Equal(Alphabet, (string)Code.GetField("Alphabet")!.GetValue(null)!);

    private static string? Normalize(string? input) => (string?)Code.GetMethod("Normalize")!.Invoke(null, [input]);

    private static string Display(string normalized) => (string)Code.GetMethod("Display")!.Invoke(null, [normalized])!;
}

using System.Text;
using Gatekeep.Kernel.Limits;
using Xunit;

namespace Gatekeep.Tests.Isolation.Identity;

/// <summary>
/// Story 6.5b (FR-26, RFC 6238): the in-house TOTP check. RFC 6238 Appendix B's SHA-1 vectors, the 6-digit truncation, the
/// window of one step either side, the last-used step a code must be past, the input shapes it refuses, and the Base32 form a
/// setup key takes (RFC 4648). Pure functions: no database, no custody. This project reaches Identity only through other modules,
/// so <c>TotpCodes</c> is bound by reflection (<see cref="Totp"/>).
/// </summary>
public sealed class TotpTests
{
    /// <summary>RFC 6238 Appendix B's SHA-1 seed: the ASCII of "12345678901234567890".</summary>
    private static readonly byte[] RfcSeed = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void The_RFC_6238_SHA1_vectors_hold(long unixSeconds, string expected)
    {
        var step = Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixSeconds));

        Assert.Equal(expected, Totp.Compute(RfcSeed, step, 8));
        // Six digits are the same value's last six, leading zeros kept.
        Assert.Equal(expected[2..], Totp.Compute(RfcSeed, step));
    }

    [Fact]
    public void A_step_is_30_seconds_from_the_Unix_epoch()
    {
        Assert.Equal(TimeSpan.FromSeconds(30), SecurityLimits.TotpStep);
        Assert.Equal(1L, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal(2L, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(60)));
        Assert.Equal(0L, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(29)));
    }

    [Fact]
    public void The_current_step_and_one_either_side_match_and_no_further()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var current = Totp.StepAt(now);

        Assert.Equal(current, Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current), now, null));
        Assert.Equal(current - 1, Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current - 1), now, null));
        Assert.Equal(current + 1, Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current + 1), now, null));
        Assert.Null(Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current - 2), now, null));
        Assert.Null(Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current + 2), now, null));
    }

    [Fact]
    public void A_code_at_or_before_the_last_used_step_is_refused()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var current = Totp.StepAt(now);

        Assert.Null(Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current), now, current));
        Assert.Null(Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current - 1), now, current - 1));
        Assert.Null(Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current - 1), now, current));
        // A later step than the last used still matches.
        Assert.Equal(current + 1, Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current + 1), now, current));
        Assert.Equal(current, Totp.Match(RfcSeed, Totp.Compute(RfcSeed, current), now, current - 1));
    }

    [Fact]
    public void Another_seeds_code_is_refused()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var other = Encoding.ASCII.GetBytes("09876543210987654321");
        var code = Totp.Compute(other, Totp.StepAt(now));

        // Unless it happens to collide, which these two seeds don't at this step.
        Assert.NotEqual(code, Totp.Compute(RfcSeed, Totp.StepAt(now)));
        Assert.Null(Totp.Match(RfcSeed, code, now, null));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12345a")]
    [InlineData("12 345")]
    [InlineData("１２３４５６")]
    public void Input_that_isnt_six_ASCII_digits_is_no_code(string? code)
    {
        Assert.False(Totp.IsShaped(code));
        Assert.Null(Totp.Match(RfcSeed, code, DateTimeOffset.FromUnixTimeSeconds(1234567890), null));
    }

    [Fact]
    public void Normalize_strips_every_space_and_nothing_else()
    {
        Assert.Equal("123456", Totp.Normalize(" 123 456\t"));
        Assert.Equal("12a456", Totp.Normalize("12a 456"));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("f", "MY")]
    [InlineData("fo", "MZXQ")]
    [InlineData("foo", "MZXW6")]
    [InlineData("foob", "MZXW6YQ")]
    [InlineData("fooba", "MZXW6YTB")]
    [InlineData("foobar", "MZXW6YTBOI")]
    public void Base32_is_RFC_4648_uppercase_and_unpadded(string data, string expected)
    {
        Assert.Equal(expected, Totp.Base32(Encoding.ASCII.GetBytes(data)));
    }

    [Fact]
    public void A_20_byte_seed_is_a_32_character_setup_key()
    {
        Assert.Equal(20, SecurityLimits.TotpSeedBytes);
        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Totp.Base32(RfcSeed));
    }
}

/// <summary>
/// Identity's <c>TotpCodes</c> (Story 6.5b), bound by reflection: this project reaches Identity only through other modules. Each
/// member is the production function itself, as a delegate, so a test checks the code the server runs.
/// </summary>
internal static class Totp
{
    private static readonly Type Codes =
        Type.GetType("Gatekeep.Modules.Identity.Contracts.TotpCodes, Gatekeep.Modules.Identity", throwOnError: true)!;

    private static readonly ComputeFunction ComputeCore = Bind<ComputeFunction>("Compute");
    private static readonly MatchFunction MatchCore = Bind<MatchFunction>("Match");
    private static readonly Base32Function Base32Core = Bind<Base32Function>("Base32");
    private static readonly Func<DateTimeOffset, long> StepAtCore = Bind<Func<DateTimeOffset, long>>("StepAt");
    private static readonly Func<string?, bool> IsShapedCore = Bind<Func<string?, bool>>("IsShaped");
    private static readonly Func<string, string> NormalizeCore = Bind<Func<string, string>>("Normalize");

    private delegate string ComputeFunction(ReadOnlySpan<byte> seed, long step, int digits);

    private delegate long? MatchFunction(ReadOnlySpan<byte> seed, string? code, DateTimeOffset now, long? lastUsedStep);

    private delegate string Base32Function(ReadOnlySpan<byte> data);

    public static long StepAt(DateTimeOffset at) => StepAtCore(at);

    public static string Compute(ReadOnlySpan<byte> seed, long step, int digits = 6) => ComputeCore(seed, step, digits);

    public static long? Match(ReadOnlySpan<byte> seed, string? code, DateTimeOffset now, long? lastUsedStep) => MatchCore(seed, code, now, lastUsedStep);

    public static bool IsShaped(string? code) => IsShapedCore(code);

    public static string Normalize(string value) => NormalizeCore(value);

    public static string Base32(ReadOnlySpan<byte> data) => Base32Core(data);

    private static T Bind<T>(string name)
        where T : Delegate =>
        (T)Delegate.CreateDelegate(typeof(T), Codes.GetMethod(name, System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)!);
}

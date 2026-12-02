using Suf2.Cli;
using Xunit;

namespace Suf2.Tests.Cli;

public sealed class KeygenOptionsTests
{
    [Fact]
    public void Keygen_options_reject_missing_duplicate_and_conflicting_arguments()
    {
        Assert.Equal(new KeygenOptions("out", true, false),
            KeygenOptions.Parse(["--output", "out", "--signing-only"]));
        Assert.Throws<ArgumentException>(() => KeygenOptions.Parse([]));
        Assert.Throws<ArgumentException>(() => KeygenOptions.Parse(["--output", "a", "--output", "b"]));
        Assert.Throws<ArgumentException>(() => KeygenOptions.Parse(["--output", "--master-only"]));
        Assert.Throws<ArgumentException>(() =>
            KeygenOptions.Parse(["--output", "a", "--signing-only", "--master-only"]));
    }
}

using Suf2.Cli;

namespace Suf2.Tests.Output;

internal static class PackageTestOptions
{
    public static Options Parse(params string[] extra) => Options.Parse(
        ["pack", "--input", "image.bin", "--output", "image.suf2", "--key", "key.pem",
         "--product", "", "--key-id", "4294967295", "--family", "0", "--base", "0", .. extra]);
}

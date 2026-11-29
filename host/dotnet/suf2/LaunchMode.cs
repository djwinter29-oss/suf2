namespace Suf2;

internal enum AppMode
{
    Dashboard,
    Cli
}

internal sealed record LaunchPlan(AppMode Mode, string[] Arguments);

internal static class LaunchMode
{
    internal static LaunchPlan Resolve(string[] args)
    {
        if (args.Length == 0)
            return new LaunchPlan(AppMode.Dashboard, []);

        if (args[0] == "--cli")
            return new LaunchPlan(AppMode.Cli, args[1..]);

        return new LaunchPlan(AppMode.Cli, args);
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.Desktop.Hosting;

internal sealed class DashboardAssetResolver
{
    private readonly string _root;

    internal DashboardAssetResolver(string root)
    {
        _root = Path.GetFullPath(root);
    }

    internal string Root => _root;

    internal bool HasIndex => File.Exists(Path.Combine(_root, "index.html"));

    // Returns null when the path escapes the web root or names no file.
    internal string? Resolve(string requestPath)
    {
        var filePath = Path.GetFullPath(Path.Combine(
            _root, requestPath.Replace('/', Path.DirectorySeparatorChar)));
        var rootPrefix = _root.EndsWith(Path.DirectorySeparatorChar)
            ? _root
            : _root + Path.DirectorySeparatorChar;
        return filePath.StartsWith(rootPrefix, PathComparison) && File.Exists(filePath) ? filePath : null;
    }

    internal static string ContentType(string filePath) => Path.GetExtension(filePath).ToLowerInvariant() switch
    {
        ".html" => "text/html; charset=utf-8",
        ".js" => "text/javascript; charset=utf-8",
        ".css" => "text/css; charset=utf-8",
        ".svg" => "image/svg+xml",
        _ => "application/octet-stream"
    };

    private static StringComparison PathComparison =>
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
}

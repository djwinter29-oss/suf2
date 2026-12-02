// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Suf2.App.Platform;

[SupportedOSPlatform("windows")]
internal static class WindowsConsole
{
    private const int StandardOutput = -11;
    private const int StandardError = -12;

    internal static void AttachParent()
    {
        var output = GetStdHandle(StandardOutput);
        var error = GetStdHandle(StandardError);
        if (!AttachConsole(uint.MaxValue))
        {
            var code = Marshal.GetLastWin32Error();
            // A console may already be attached (5), or the parent may have none (6).
            if (code is 5 or 6)
                return;
            throw new Win32Exception(code, "Could not attach to the calling terminal.");
        }

        // Attaching must not replace stdout/stderr inherited from pipes or redirection.
        RestoreHandle(StandardOutput, output);
        RestoreHandle(StandardError, error);
    }

    private static void RestoreHandle(int kind, nint handle)
    {
        if (handle != 0 && handle != -1 && !SetStdHandle(kind, handle))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not restore a redirected console stream.");
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetStdHandle(int kind);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetStdHandle(int kind, nint handle);
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;

namespace Suf2.App.Diagnostics;

internal static class OperationErrors
{
    internal static bool IsExpected(Exception error) =>
        error is ArgumentException or FormatException or OverflowException
            or IOException or UnauthorizedAccessException or CryptographicException;

    internal static bool IsPickerError(Exception error) =>
        error is IOException or UnauthorizedAccessException or InvalidOperationException
            or NotSupportedException or System.Runtime.InteropServices.COMException;

    // Crypto provider exceptions may include details of imported key material.
    internal static string Message(Exception error) => error is CryptographicException
        ? "Invalid key or cryptographic operation failed."
        : error.Message;
}

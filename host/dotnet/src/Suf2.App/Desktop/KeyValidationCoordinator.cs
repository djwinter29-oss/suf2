// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.App.Diagnostics;

namespace Suf2.App.Desktop;

internal readonly record struct KeyValidationResult(bool IsCurrent, string? Error);

internal sealed class KeyValidationCoordinator
{
    private readonly Func<string, KeyPurpose, Task<string?>> _validate;
    private long _signingRevision;
    private long _masterRevision;

    internal KeyValidationCoordinator(Func<string, KeyPurpose, Task<string?>>? validate = null) =>
        _validate = validate ?? ((path, purpose) => Task.Run(() => ValidateKey(path, purpose)));

    internal void Invalidate(KeyPurpose purpose)
    {
        Advance(purpose);
    }

    internal void InvalidateAll()
    {
        _signingRevision++;
        _masterRevision++;
    }

    internal async Task<KeyValidationResult> ValidateAsync(string path, KeyPurpose purpose)
    {
        var revision = Advance(purpose);
        var error = await _validate(path, purpose);
        var current = revision == Revision(purpose);
        return new KeyValidationResult(current, error);
    }

    private long Advance(KeyPurpose purpose) => purpose switch
    {
        KeyPurpose.Signing => ++_signingRevision,
        KeyPurpose.Master => ++_masterRevision,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose))
    };

    private long Revision(KeyPurpose purpose) => purpose switch
    {
        KeyPurpose.Signing => _signingRevision,
        KeyPurpose.Master => _masterRevision,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose))
    };

    private static string? ValidateKey(string path, KeyPurpose purpose)
    {
        try
        {
            using IDisposable key = purpose switch
            {
                KeyPurpose.Signing => Suf2KeyReader.LoadSigningKey(path),
                KeyPurpose.Master => Suf2KeyReader.LoadMasterKey(path),
                _ => throw new ArgumentOutOfRangeException(nameof(purpose))
            };
            return null;
        }
        catch (Exception error) when (OperationErrors.IsExpected(error))
        {
            return OperationErrors.Message(error);
        }
    }
}

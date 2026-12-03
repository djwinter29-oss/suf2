// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.App.Diagnostics;
using Suf2.App.Workflows.Packaging;

namespace Suf2.App.Desktop;

internal sealed class FirmwareBuilderPresenter
{
    private const string ReadyStatus = "Ready to build. Review and save your package in the next window.";
    private const string KeyErrorsStatus = "Correct the rejected key files highlighted above, then choose Recheck keys.";

    private enum StatusKind
    {
        Information,
        Failure
    }

    private readonly Func<PackageBuildRequest, PackagePreview> _build;
    private readonly KeyValidationCoordinator _keyValidation;
    private (string Message, StatusKind Kind) _status = (ReadyStatus, StatusKind.Information);
    private string? _signingKeyError;
    private string? _masterKeyError;
    private bool _masterKeyEnabled;

    internal FirmwareBuilderPresenter(Func<PackageBuildRequest, PackagePreview> build,
        Func<string, KeyPurpose, Task<string?>>? validateKey = null)
    {
        ArgumentNullException.ThrowIfNull(build);
        _build = build;
        _keyValidation = new KeyValidationCoordinator(validateKey);
    }

    internal event Action? StateChanged;
    internal bool IsBusy { get; private set; }
    internal bool IsClosed { get; private set; }
    internal bool CanBuild => !IsBusy && !HasKeyErrors;
    internal bool CanRecheck => !IsBusy;

    internal string Status => _status.Kind != StatusKind.Failure && !IsBusy && HasKeyErrors
        ? KeyErrorsStatus : _status.Message;

    private bool HasKeyErrors =>
        _signingKeyError is not null || _masterKeyEnabled && _masterKeyError is not null;

    internal string? KeyError(KeyPurpose purpose) => purpose switch
    {
        KeyPurpose.Signing => _signingKeyError,
        KeyPurpose.Master => _masterKeyError,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose))
    };

    internal void SetMasterKeyEnabled(bool enabled)
    {
        _masterKeyEnabled = enabled;
        if (!enabled)
        {
            _keyValidation.Invalidate(KeyPurpose.Master);
            ResetKeyValidationState(KeyPurpose.Master);
            if (!IsBusy)
                _status = (ReadyStatus, StatusKind.Information);
        }
        StateChanged?.Invoke();
    }

    internal void ResetKeyValidation(KeyPurpose purpose)
    {
        _keyValidation.Invalidate(purpose);
        ResetKeyValidationState(purpose);
        if (!IsBusy)
            _status = (ReadyStatus, StatusKind.Information);
        StateChanged?.Invoke();
    }

    internal Task<bool> ValidateKeyAsync(string path, KeyPurpose purpose) =>
        ValidateKeyAsync(path, purpose, skipDisabledMaster: true);

    private async Task<bool> ValidateKeyAsync(string path, KeyPurpose purpose, bool skipDisabledMaster)
    {
        if (IsClosed)
            return false;
        if (skipDisabledMaster && purpose == KeyPurpose.Master && !_masterKeyEnabled)
            return true;

        var result = await _keyValidation.ValidateAsync(path, purpose);
        if (IsClosed || !result.IsCurrent ||
            skipDisabledMaster && purpose == KeyPurpose.Master && !_masterKeyEnabled)
            return false;

        SetKeyError(purpose, result.Error is null ? null : KeyErrorMessage(purpose, result.Error));
        StateChanged?.Invoke();
        return result.Error is null;
    }

    internal async Task<PackagePreview?> BuildPackageAsync(Func<PackageBuildRequest> createRequest)
    {
        ArgumentNullException.ThrowIfNull(createRequest);
        BeginOperation("Building package...");
        try
        {
            var request = createRequest();
            if (!await ValidateKeyAsync(request.SigningKeyPath, KeyPurpose.Signing,
                    skipDisabledMaster: false))
            {
                SetStatus("Package was not created. Correct the rejected key before building.");
                return null;
            }
            if (request.Encryption != Suf2EncryptionMode.None)
            {
                var masterKeyPath = request.MasterKeyPath
                    ?? throw new ArgumentException("Missing --master-key.");
                if (!await ValidateKeyAsync(masterKeyPath, KeyPurpose.Master,
                        skipDisabledMaster: false))
                {
                    SetStatus("Package was not created. Correct the rejected key before building.");
                    return null;
                }
            }

            var preview = await Task.Run(() => _build(request));
            SetStatus("Signed package is ready. Review its information and choose Save as.");
            return preview;
        }
        catch (Exception error) when (OperationErrors.IsExpected(error))
        {
            SetStatus($"Package was not created: {OperationErrors.Message(error)}", failure: true);
            return null;
        }
        finally
        {
            EndOperation();
        }
    }

    internal async Task RecheckKeysAsync(string signingKeyPath, string masterKeyPath)
    {
        BeginOperation("Rechecking keys...");
        try
        {
            await ValidateKeyAsync(signingKeyPath, KeyPurpose.Signing);
            await ValidateKeyAsync(masterKeyPath, KeyPurpose.Master);
            SetStatus(ReadyStatus);
        }
        finally
        {
            EndOperation();
        }
    }

    internal void SetStatus(string message, bool failure = false)
    {
        _status = (message, failure ? StatusKind.Failure : StatusKind.Information);
        StateChanged?.Invoke();
    }

    internal void MarkClosed() => IsClosed = true;

    private void BeginOperation(string status)
    {
        if (IsBusy || IsClosed)
            throw new InvalidOperationException("The builder is busy or closed.");
        IsBusy = true;
        _keyValidation.InvalidateAll();
        SetStatus(status);
    }

    private void EndOperation()
    {
        IsBusy = false;
        StateChanged?.Invoke();
    }

    private void ResetKeyValidationState(KeyPurpose purpose) => SetKeyError(purpose, null);

    private void SetKeyError(KeyPurpose purpose, string? error)
    {
        switch (purpose)
        {
            case KeyPurpose.Signing:
                _signingKeyError = error;
                break;
            case KeyPurpose.Master:
                _masterKeyError = error;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(purpose));
        }
    }

    private static string KeyErrorMessage(KeyPurpose purpose, string error)
    {
        var name = purpose == KeyPurpose.Signing ? "Signing key" : "Encryption master key";
        return $"{name} rejected: {error}";
    }
}

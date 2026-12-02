// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Globalization;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Suf2.App.Building;
using Suf2.App.Diagnostics;

namespace Suf2.App.Desktop;

internal sealed partial class FirmwareBuilderWindow : Window
{
    private enum StatusKind
    {
        Information,
        Failure
    }

    private const string ReadyStatus = "Ready to build. Review and save your package in the next window.";
    private const string KeyErrorsStatus = "Correct the rejected key files highlighted above, then choose Recheck keys.";
    private readonly Func<PackageBuildRequest, PackagePreview> _build;
    private readonly Func<string, bool, Task<string?>> _validateKey;
    private (string Message, StatusKind Kind) _status = (ReadyStatus, StatusKind.Information);
    private bool _isBusy;
    private bool _isClosed;
    private int _signingKeyRevision;
    private int _masterKeyRevision;

    public FirmwareBuilderWindow() : this(PackageBuildService.Build)
    {
    }

    internal FirmwareBuilderWindow(Func<PackageBuildRequest, PackagePreview> build,
        Func<string, bool, Task<string?>>? validateKey = null)
    {
        ArgumentNullException.ThrowIfNull(build);
        _build = build;
        _validateKey = validateKey ?? ((path, signing) => Task.Run(() => KeyError(path, signing)));
        InitializeComponent();
        var keyIds = Enumerable.Range(1, 10).ToArray();
        SigningKeyId.ItemsSource = keyIds;
        MasterKeyId.ItemsSource = keyIds;
        SigningKeyId.SelectedIndex = 0;
        MasterKeyId.SelectedIndex = 0;
        Title = $"SUF2 Firmware Builder {AppVersion.Display}";
        WatchKeyInput(SigningKeyPath, signing: true);
        WatchKeyInput(MasterKeyPath, signing: false);
        InputPath.TextChanged += (_, _) => UpdateImageFields();
        EncryptionMode.SelectionChanged += EncryptionMode_SelectionChanged;
        UpdateImageFields();
        UpdateEncryptionFields();
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        base.OnClosing(e);
        if (_isBusy)
        {
            e.Cancel = true;
            SetStatus("An operation is running. Wait for it to finish before closing.");
        }
    }

    protected override void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        if (Environment.GetEnvironmentVariable("SUF2_DESKTOP_STARTUP_SMOKE") == "1")
        {
            Console.WriteLine("SUF2_DESKTOP_STARTUP_SMOKE_READY");
            Console.Out.Flush();
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _isClosed = true;
        base.OnClosed(e);
    }

    private void EncryptionMode_SelectionChanged(object? sender, SelectionChangedEventArgs e) =>
        UpdateEncryptionFields();

    private void UpdateEncryptionFields()
    {
        MasterKeyFields.IsVisible = EncryptionMode.SelectedIndex is 1 or 2;
        if (!MasterKeyFields.IsVisible)
            ResetKeyValidation(signing: false);
        UpdateActions();
    }

    private void WatchKeyInput(TextBox field, bool signing)
    {
        field.PropertyChanged += (_, change) =>
        {
            if (change.Property == TextBox.TextProperty)
                ResetKeyValidation(signing);
        };
        field.LostFocus += async (_, _) =>
        {
            if (!_isBusy)
                await ValidateKeyAsync(signing);
        };
    }

    private void ResetKeyValidation(bool signing)
    {
        if (signing)
            _signingKeyRevision++;
        else
            _masterKeyRevision++;
        var field = signing ? SigningKeyPath : MasterKeyPath;
        var feedback = signing ? SigningKeyError : MasterKeyError;
        DataValidationErrors.SetErrors(field, null);
        feedback.Text = null;
        feedback.IsVisible = false;
        if (!_isBusy)
            _status = (ReadyStatus, StatusKind.Information);
        UpdateActions();
    }

    internal async Task<bool> ValidateKeyAsync(bool signing)
    {
        if (_isClosed)
            return false;
        if (!signing && !MasterKeyFields.IsVisible)
            return true;
        var field = signing ? SigningKeyPath : MasterKeyPath;
        var feedback = signing ? SigningKeyError : MasterKeyError;
        var path = Text(field);
        var revision = signing ? ++_signingKeyRevision : ++_masterKeyRevision;
        var error = await _validateKey(path, signing);
        if (_isClosed || revision != (signing ? _signingKeyRevision : _masterKeyRevision) ||
            !signing && !MasterKeyFields.IsVisible)
            return false;
        var name = signing ? "Signing key" : "Encryption master key";
        var message = error is null ? null : $"{name} rejected: {error}";
        DataValidationErrors.SetErrors(field, message is null ? null : [message]);
        feedback.Text = message;
        feedback.IsVisible = message is not null;
        UpdateActions();
        return error is null;
    }

    private static string? KeyError(string path, bool signing)
    {
        try
        {
            using IDisposable key = signing
                ? Suf2KeyReader.LoadSigningKey(path)
                : Suf2KeyReader.LoadMasterKey(path);
            return null;
        }
        catch (Exception error) when (OperationErrors.IsExpected(error))
        {
            return OperationErrors.Message(error);
        }
    }

    private bool HasKeyErrors() =>
        DataValidationErrors.GetHasErrors(SigningKeyPath) ||
        MasterKeyFields.IsVisible && DataValidationErrors.GetHasErrors(MasterKeyPath);

    private void UpdateActions()
    {
        BuildButton.IsEnabled = !_isBusy && !HasKeyErrors();
        RecheckKeysButton.IsEnabled = !_isBusy;
        UpdateStatus();
    }

    private void BeginOperation(string status)
    {
        if (_isBusy || _isClosed)
            throw new InvalidOperationException("The builder is busy or closed.");
        _isBusy = true;
        _signingKeyRevision++;
        _masterKeyRevision++;
        BuildForm.IsEnabled = false;
        SetStatus(status);
        UpdateActions();
    }

    private void EndOperation()
    {
        _isBusy = false;
        BuildForm.IsEnabled = true;
        UpdateActions();
    }

    private async void RecheckKeys_Click(object? sender, RoutedEventArgs e) =>
        await RecheckKeysAsync();

    internal async Task RecheckKeysAsync()
    {
        BeginOperation("Rechecking keys...");
        try
        {
            await ValidateKeyAsync(signing: true);
            await ValidateKeyAsync(signing: false);
            SetStatus(ReadyStatus);
        }
        finally
        {
            EndOperation();
        }
    }

    private void UpdateImageFields() =>
        BaseAddressFields.IsVisible = IsBinaryInput();

    private bool IsBinaryInput() =>
        string.Equals(Path.GetExtension(Text(InputPath)), ".bin", StringComparison.OrdinalIgnoreCase);

    private async void BrowseInput_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync(InputPath, "Firmware images",
            ["*.bin", "*.hex", "*.elf", "*.uf2"]);

    private async void BrowseSigningKey_Click(object? sender, RoutedEventArgs e)
    {
        if (await BrowseOpenFileAsync(SigningKeyPath, "PEM signing keys", ["*.pem"]))
            await ValidateKeyAsync(signing: true);
    }

    private async void BrowseMasterKey_Click(object? sender, RoutedEventArgs e)
    {
        if (await BrowseOpenFileAsync(MasterKeyPath, "Master key files",
            ["*.pem", "*.key", "*.hex", "*.txt"]))
            await ValidateKeyAsync(signing: false);
    }

    private async Task<bool> BrowseOpenFileAsync(TextBox target, string fileType, string[] patterns)
    {
        try
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = $"Choose {fileType.ToLowerInvariant()}",
                AllowMultiple = false,
                FileTypeFilter = [new FilePickerFileType(fileType) { Patterns = patterns }]
            });
            if (files.Count == 0)
                return false;

            using var file = files[0];
            target.Text = GetLocalPath(file);
            return true;
        }
        catch (Exception ex) when (OperationErrors.IsPickerError(ex))
        {
            SetStatus($"Could not choose a file: {OperationErrors.Message(ex)}", StatusKind.Failure);
            return false;
        }
    }

    private async void BuildPackage_Click(object? sender, RoutedEventArgs e)
    {
        var preview = await BuildPackageAsync();
        if (preview is not null)
        {
            await new PackageDetailsWindow(preview).ShowDialog(this);
            SetStatus("Package details closed. Build again to prepare another package.");
        }
    }

    internal async Task<PackagePreview?> BuildPackageAsync()
    {
        BeginOperation("Building package...");
        try
        {
            var request = CreateBuildRequest();
            if (!await ValidateKeyAsync(signing: true) ||
                request.Encryption != Suf2EncryptionMode.None && !await ValidateKeyAsync(signing: false))
            {
                SetStatus("Package was not created. Correct the rejected key before building.");
                return null;
            }
            var result = await Task.Run(() => _build(request));
            SetStatus("Signed package is ready. Review its information and choose Save as.");
            return result;
        }
        catch (Exception ex) when (OperationErrors.IsExpected(ex))
        {
            SetStatus($"Package was not created: {OperationErrors.Message(ex)}", StatusKind.Failure);
            return null;
        }
        finally
        {
            EndOperation();
        }
    }

    internal PackageBuildRequest CreateBuildRequest()
    {
        var encryption = EncryptionMode.SelectedIndex switch
        {
            0 => Suf2EncryptionMode.None,
            1 => Suf2EncryptionMode.Firmware,
            2 => Suf2EncryptionMode.All,
            _ => throw new ArgumentException("Choose a valid encryption mode.")
        };
        var includeMasterKey = encryption != Suf2EncryptionMode.None;
        return PackageBuildRequest.Parse(new PackageBuildFields
        {
            InputPath = Text(InputPath),
            SigningKeyPath = Text(SigningKeyPath),
            ProductName = Text(ProductName),
            SigningKeyId = SelectedKeyId(SigningKeyId, "signing-key ID"),
            FamilyId = Text(FamilyId),
            BaseAddress = IsBinaryInput() ? Text(BaseAddress) : null,
            SecurityVersion = Text(SecurityVersion),
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            Creator = Text(Creator),
            Encryption = encryption,
            MasterKeyPath = includeMasterKey ? OptionalText(MasterKeyPath) : null,
            MasterKeyId = includeMasterKey ? SelectedKeyId(MasterKeyId, "master-key ID") : null
        });
    }

    private static string Text(TextBox field) => field.Text ?? "";

    private static string SelectedKeyId(ComboBox field, string name) =>
        field.SelectedItem is int id && id is >= 1 and <= 10
            ? id.ToString(CultureInfo.InvariantCulture)
            : throw new ArgumentException($"Choose a {name} between 1 and 10.");

    private static string? OptionalText(TextBox field)
    {
        var value = Text(field);
        return value.Length == 0 ? null : value;
    }

    private static string GetLocalPath(IStorageItem item) =>
        item.TryGetLocalPath()
        ?? throw new InvalidOperationException("The selected item has no local file-system path.");

    private void SetStatus(string message, StatusKind kind = StatusKind.Information)
    {
        _status = (message, kind);
        UpdateStatus();
    }

    private void UpdateStatus() =>
        Status.Text = _status.Kind != StatusKind.Failure && !_isBusy && HasKeyErrors()
            ? KeyErrorsStatus : _status.Message;
}

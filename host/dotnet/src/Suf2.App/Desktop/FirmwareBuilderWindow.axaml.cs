// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Suf2.App.Diagnostics;
using Suf2.App.Workflows.Packaging;

namespace Suf2.App.Desktop;

internal sealed partial class FirmwareBuilderWindow : Window
{
    private readonly FirmwareBuilderPresenter _presenter;

    public FirmwareBuilderWindow() : this(PackageBuildWorkflow.Build)
    {
    }

    internal FirmwareBuilderWindow(Func<PackageBuildRequest, PackagePreview> build,
        Func<string, KeyPurpose, Task<string?>>? validateKey = null)
    {
        _presenter = new FirmwareBuilderPresenter(build, validateKey);
        _presenter.StateChanged += UpdateFromPresenter;
        InitializeComponent();
        var keyIds = Enumerable.Range(1, 10).ToArray();
        SigningKeyId.ItemsSource = keyIds;
        MasterKeyId.ItemsSource = keyIds;
        SigningKeyId.SelectedIndex = 0;
        MasterKeyId.SelectedIndex = 0;
        Title = $"SUF2 Firmware Builder {AppVersion.Display}";
        WatchKeyInput(SigningKeyPath, KeyPurpose.Signing);
        WatchKeyInput(MasterKeyPath, KeyPurpose.Master);
        InputPath.TextChanged += (_, _) => UpdateImageFields();
        EncryptionMode.SelectionChanged += EncryptionMode_SelectionChanged;
        UpdateImageFields();
        UpdateEncryptionFields();
        UpdateFromPresenter();
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        base.OnClosing(e);
        if (_presenter.IsBusy)
        {
            e.Cancel = true;
            _presenter.SetStatus("An operation is running. Wait for it to finish before closing.");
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
        _presenter.MarkClosed();
        base.OnClosed(e);
    }

    private void UpdateImageFields() =>
        BaseAddressFields.IsVisible = IsBinaryInput();

    private bool IsBinaryInput() =>
        FirmwareBuilderInputMapper.IsBinaryInput(Text(InputPath));

    private async void BrowseInput_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync(InputPath, "Firmware images",
            ["*.bin", "*.hex", "*.elf", "*.uf2"]);

    private async void BrowseSigningKey_Click(object? sender, RoutedEventArgs e)
    {
        if (await BrowseOpenFileAsync(SigningKeyPath, "PEM signing keys", ["*.pem"]))
            await ValidateKeyAsync(KeyPurpose.Signing);
    }

    private async void BrowseMasterKey_Click(object? sender, RoutedEventArgs e)
    {
        if (await BrowseOpenFileAsync(MasterKeyPath, "Master key files",
            ["*.pem", "*.key", "*.hex", "*.txt"]))
            await ValidateKeyAsync(KeyPurpose.Master);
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
            _presenter.SetStatus($"Could not choose a file: {OperationErrors.Message(ex)}", failure: true);
            return false;
        }
    }

    private static string GetLocalPath(IStorageItem item) =>
        item.TryGetLocalPath()
        ?? throw new InvalidOperationException("The selected item has no local file-system path.");

    private void UpdateFromPresenter()
    {
        SetKeyFeedback(KeyPurpose.Signing, SigningKeyPath, SigningKeyError);
        SetKeyFeedback(KeyPurpose.Master, MasterKeyPath, MasterKeyError);
        BuildForm.IsEnabled = !_presenter.IsBusy;
        BuildButton.IsEnabled = _presenter.CanBuild;
        RecheckKeysButton.IsEnabled = _presenter.CanRecheck;
        Status.Text = _presenter.Status;
    }

    private void SetKeyFeedback(KeyPurpose purpose, TextBox field, TextBlock feedback)
    {
        var message = _presenter.KeyError(purpose);
        DataValidationErrors.SetErrors(field, message is null ? null : [message]);
        feedback.Text = message;
        feedback.IsVisible = message is not null;
    }
}

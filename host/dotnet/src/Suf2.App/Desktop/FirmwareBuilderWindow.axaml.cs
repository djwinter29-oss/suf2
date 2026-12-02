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
    private readonly Func<PackageBuildRequest, PackagePreview> _build;
    private bool _isBuilding;

    public FirmwareBuilderWindow() : this(PackageBuildService.Build)
    {
    }

    internal FirmwareBuilderWindow(Func<PackageBuildRequest, PackagePreview> build)
    {
        ArgumentNullException.ThrowIfNull(build);
        _build = build;
        InitializeComponent();
        var keyIds = Enumerable.Range(1, 10).ToArray();
        SigningKeyId.ItemsSource = keyIds;
        MasterKeyId.ItemsSource = keyIds;
        SigningKeyId.SelectedIndex = 0;
        MasterKeyId.SelectedIndex = 0;
        Title = $"SUF2 Firmware Builder {AppVersion.Display}";
        InputPath.TextChanged += (_, _) => UpdateImageFields();
        EncryptionMode.SelectionChanged += EncryptionMode_SelectionChanged;
        UpdateImageFields();
        UpdateEncryptionFields();
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        base.OnClosing(e);
        if (_isBuilding)
        {
            e.Cancel = true;
            SetStatus("A package is being built. Wait for it to finish before closing.");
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

    private void EncryptionMode_SelectionChanged(object? sender, SelectionChangedEventArgs e) =>
        UpdateEncryptionFields();

    private void UpdateEncryptionFields() =>
        MasterKeyFields.IsVisible = EncryptionMode.SelectedIndex is 1 or 2;

    private void UpdateImageFields() =>
        BaseAddressFields.IsVisible = IsBinaryInput();

    private bool IsBinaryInput() =>
        string.Equals(Path.GetExtension(Text(InputPath)), ".bin", StringComparison.OrdinalIgnoreCase);

    private async void BrowseInput_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync(InputPath, "Firmware images",
            ["*.bin", "*.hex", "*.elf", "*.uf2"]);

    private async void BrowseSigningKey_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync(SigningKeyPath, "PEM signing keys", ["*.pem"]);

    private async void BrowseMasterKey_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync(MasterKeyPath, "Master key files",
            ["*.pem", "*.key", "*.hex", "*.txt"]);

    private async Task BrowseOpenFileAsync(TextBox target, string fileType, string[] patterns)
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
                return;

            using var file = files[0];
            target.Text = GetLocalPath(file);
        }
        catch (Exception ex) when (OperationErrors.IsPickerError(ex))
        {
            SetStatus($"Could not choose a file: {ex.Message}");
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
        if (_isBuilding)
            throw new InvalidOperationException("A package build is already running.");
        _isBuilding = true;
        BuildButton.IsEnabled = false;
        SetStatus("Building package...");
        try
        {
            var request = CreateBuildRequest();
            var result = await Task.Run(() => _build(request));
            SetStatus("Signed package is ready. Review its information and choose Save as.");
            return result;
        }
        catch (Exception ex) when (OperationErrors.IsExpected(ex))
        {
            SetStatus($"Package was not created: {OperationErrors.Message(ex)}");
            return null;
        }
        finally
        {
            _isBuilding = false;
            BuildButton.IsEnabled = true;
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

    private void SetStatus(string message) => Status.Text = message;
}

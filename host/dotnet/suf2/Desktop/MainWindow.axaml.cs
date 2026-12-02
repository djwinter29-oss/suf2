// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using System.Globalization;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Avalonia.Platform.Storage;
using Suf2.Packaging;

namespace Suf2.Desktop;

internal sealed partial class MainWindow : Window
{
    private readonly ComboBox _encryptionMode;
    private readonly Border _masterKeyFields;
    private readonly Button _buildButton;
    private readonly TextBlock _status;
    private readonly StackPanel _baseAddressFields;

    public MainWindow()
    {
        InitializeComponent();
        Title = $"SUF2 Firmware Builder {AppVersion.Display}";
        _encryptionMode = this.FindControl<ComboBox>("EncryptionMode")
            ?? throw new InvalidOperationException("The encryption selector is missing.");
        _masterKeyFields = this.FindControl<Border>("MasterKeyFields")
            ?? throw new InvalidOperationException("The master-key fields are missing.");
        _buildButton = this.FindControl<Button>("BuildButton")
            ?? throw new InvalidOperationException("The package button is missing.");
        _status = this.FindControl<TextBlock>("Status")
            ?? throw new InvalidOperationException("The status label is missing.");
        _baseAddressFields = this.FindControl<StackPanel>("BaseAddressFields")
            ?? throw new InvalidOperationException("The binary address fields are missing.");
        FindTextBox("InputPath").TextChanged += (_, _) => UpdateImageFields();
        _encryptionMode.SelectionChanged += EncryptionMode_SelectionChanged;
        UpdateImageFields();
        UpdateEncryptionFields();
    }

    private void InitializeComponent() => AvaloniaXamlLoader.Load(this);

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
        _masterKeyFields.IsVisible = _encryptionMode.SelectedIndex is 1 or 2;

    private void UpdateImageFields() =>
        _baseAddressFields.IsVisible = IsBinaryInput();

    private bool IsBinaryInput() =>
        string.Equals(Path.GetExtension(Text("InputPath")), ".bin", StringComparison.OrdinalIgnoreCase);

    private async void BrowseInput_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync("InputPath", "Firmware images",
            ["*.bin", "*.hex", "*.elf", "*.uf2"]);

    private async void BrowseSigningKey_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync("SigningKeyPath", "PEM signing keys", ["*.pem"]);

    private async void BrowseMasterKey_Click(object? sender, RoutedEventArgs e) =>
        await BrowseOpenFileAsync("MasterKeyPath", "Master key files",
            ["*.pem", "*.key", "*.hex", "*.txt"]);

    private async void BrowseOutput_Click(object? sender, RoutedEventArgs e)
    {
        try
        {
            using var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Choose SUF2 package output",
                SuggestedFileName = "firmware.suf2",
                DefaultExtension = "suf2",
                FileTypeChoices = [new FilePickerFileType("SUF2 packages") { Patterns = ["*.suf2"] }],
                ShowOverwritePrompt = false
            });
            if (file is not null)
                FindTextBox("OutputPath").Text = GetLocalPath(file);
        }
        catch (Exception ex) when (IsPickerError(ex))
        {
            SetStatus($"Could not choose an output file: {ex.Message}");
        }
    }

    private async Task BrowseOpenFileAsync(string controlName, string fileType, string[] patterns)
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
            FindTextBox(controlName).Text = GetLocalPath(file);
        }
        catch (Exception ex) when (IsPickerError(ex))
        {
            SetStatus($"Could not choose a file: {ex.Message}");
        }
    }

    private async void BuildPackage_Click(object? sender, RoutedEventArgs e)
    {
        _buildButton.IsEnabled = false;
        SetStatus("Building package...");
        try
        {
            var request = CreateBuildRequest();
            var result = await Task.Run(() => PackageBuildService.Build(request));
            SetStatus($"Created signed package: {result.ImageBytes} image bytes in " +
                $"{result.RegionCount} region(s); encryption: " +
                $"{result.Encryption.ToString().ToLowerInvariant()}.{Environment.NewLine}" +
                $"Output: {result.OutputPath}");
        }
        catch (Exception ex) when (IsPackError(ex))
        {
            var message = ex is CryptographicException
                ? "Invalid key or cryptographic operation failed."
                : ex.Message;
            SetStatus($"Package was not created: {message}");
        }
        finally
        {
            _buildButton.IsEnabled = true;
        }
    }

    internal PackageBuildRequest CreateBuildRequest()
    {
        var encryption = _encryptionMode.SelectedIndex switch
        {
            0 => Suf2EncryptionMode.None,
            1 => Suf2EncryptionMode.Firmware,
            2 => Suf2EncryptionMode.All,
            _ => throw new ArgumentException("Choose a valid encryption mode.")
        };
        var includeMasterKey = encryption != Suf2EncryptionMode.None;
        return PackageBuildRequest.Parse(new PackageBuildInput(
            Text("InputPath"),
            Text("OutputPath"),
            Text("SigningKeyPath"),
            Text("ProductName"),
            Text("SigningKeyId"),
            Text("FamilyId"),
            IsBinaryInput() ? Text("BaseAddress") : null,
            null,
            null,
            Text("SecurityVersion"),
            DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            Text("Creator"),
            encryption,
            includeMasterKey ? OptionalText("MasterKeyPath") : null,
            includeMasterKey ? OptionalText("MasterKeyId") : null));
    }

    private string Text(string name) =>
        FindTextBox(name).Text ?? "";

    private string? OptionalText(string name)
    {
        var value = Text(name);
        return value.Length == 0 ? null : value;
    }

    private TextBox FindTextBox(string name) =>
        this.FindControl<TextBox>(name)
        ?? throw new InvalidOperationException($"The {name} field is missing.");

    private static string GetLocalPath(IStorageItem item) =>
        item.TryGetLocalPath()
        ?? throw new InvalidOperationException("The selected item has no local file-system path.");

    private static bool IsPickerError(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or InvalidOperationException
            or NotSupportedException or System.Runtime.InteropServices.COMException;

    private static bool IsPackError(Exception exception) =>
        exception is ArgumentException or IOException or UnauthorizedAccessException
            or CryptographicException or FormatException or OverflowException
            or InvalidOperationException;

    private void SetStatus(string message) => _status.Text = message;
}

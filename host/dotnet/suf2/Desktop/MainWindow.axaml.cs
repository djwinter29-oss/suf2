// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Avalonia.Platform.Storage;
using Suf2.Cli.Pack;

namespace Suf2.Desktop;

internal sealed partial class MainWindow : Window
{
    private readonly ComboBox _encryptionMode;
    private readonly Border _masterKeyFields;
    private readonly Button _buildButton;
    private readonly TextBlock _status;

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
        _encryptionMode.SelectionChanged += EncryptionMode_SelectionChanged;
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
            var arguments = CreatePackArguments();
            var success = await Task.Run(() =>
                PackCommand.Run(PackOptions.Parse(arguments)));
            SetStatus($"{success}{Environment.NewLine}Output: {Text("OutputPath")}");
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

    private string[] CreatePackArguments()
    {
        var encryption = _encryptionMode.SelectedIndex switch
        {
            0 => "none",
            1 => "firmware",
            2 => "all",
            _ => throw new ArgumentException("Choose a valid encryption mode.")
        };
        var arguments = new List<string>
        {
            "pack",
            "--input", Text("InputPath"),
            "--output", Text("OutputPath"),
            "--key", Text("SigningKeyPath"),
            "--product", Text("ProductName"),
            "--key-id", Text("SigningKeyId"),
            "--family", Text("FamilyId"),
            "--base", Text("BaseAddress"),
            "--security-version", Text("SecurityVersion"),
            "--timestamp", Text("Timestamp"),
            "--creator", Text("Creator"),
            "--encrypt", encryption
        };

        AddOptional(arguments, "--end", "EndAddress");
        AddOptional(arguments, "--fill", "FillByte");
        if (encryption != "none")
        {
            arguments.Add("--master-key");
            arguments.Add(Text("MasterKeyPath"));
            arguments.Add("--master-key-id");
            arguments.Add(Text("MasterKeyId"));
        }
        return [.. arguments];
    }

    private void AddOptional(List<string> arguments, string option, string controlName)
    {
        var value = Text(controlName);
        if (value.Length > 0)
        {
            arguments.Add(option);
            arguments.Add(value);
        }
    }

    private string Text(string name) =>
        FindTextBox(name).Text ?? "";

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

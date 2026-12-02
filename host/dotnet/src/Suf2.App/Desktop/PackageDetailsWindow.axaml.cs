// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Globalization;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Suf2.App.Building;
using Suf2.App.Diagnostics;

namespace Suf2.App.Desktop;

internal sealed partial class PackageDetailsWindow : Window
{
    private readonly PackagePreview _preview;
    private bool _isSaving;

    public PackageDetailsWindow(PackagePreview preview)
    {
        ArgumentNullException.ThrowIfNull(preview);
        _preview = preview;
        InitializeComponent();
        var metadata = preview.Metadata;
        SuggestedNameValue.Text = preview.SuggestedFileName;
        SizeValue.Text = $"{preview.Package.Data.Length:N0} package bytes | {preview.ImageBytes:N0} image bytes | " +
            $"{preview.Regions.Count:N0} region(s)";
        ProductValue.Text = metadata.ProductName.Length == 0 ? "(empty)" : metadata.ProductName;
        CreatorValue.Text = metadata.Creator.Length == 0 ? "(not specified)" : metadata.Creator;
        SigningKeyValue.Text = metadata.SigningKeyId.ToString(CultureInfo.InvariantCulture);
        FamilyValue.Text = $"0x{metadata.FamilyId:X8}";
        SecurityVersionValue.Text = metadata.SecurityVersion.ToString(CultureInfo.InvariantCulture);
        TimestampValue.Text = FormatTimestamp(metadata.Timestamp);
        EncryptionValue.Text = preview.Encryption switch
        {
            Suf2EncryptionMode.None => "No encryption; the package is signed.",
            Suf2EncryptionMode.Firmware => "Firmware encrypted; the manifest is readable.",
            Suf2EncryptionMode.All => "Firmware and manifest encrypted.",
            _ => throw new ArgumentException("Unsupported encryption mode.", nameof(preview))
        };
        MasterKeyValue.IsVisible = preview.MasterKeyId.HasValue;
        MasterKeyValue.Text = preview.MasterKeyId is { } id ? $"Master-key ID: {id}" : "";
        RegionsValue.Text = string.Join(Environment.NewLine, preview.Regions.Select(region =>
            $"0x{region.Address:X8} - 0x{(ulong)region.Address + (uint)region.Length - 1:X8}  ({region.Length:N0} bytes)"));
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        base.OnClosing(e);
        if (_isSaving)
        {
            e.Cancel = true;
            Status.Text = "Wait for the package to finish saving before closing.";
        }
    }

    private void Close_Click(object? sender, RoutedEventArgs e) => Close();

    private async void SaveAs_Click(object? sender, RoutedEventArgs e)
    {
        SaveButton.IsEnabled = false;
        try
        {
            using var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Save signed SUF2 package",
                SuggestedFileName = _preview.SuggestedFileName,
                DefaultExtension = "suf2",
                FileTypeChoices = [new FilePickerFileType("SUF2 packages") { Patterns = ["*.suf2"] }],
                ShowOverwritePrompt = false
            });
            if (file is not null)
                await SavePackageAsync(file.TryGetLocalPath()
                    ?? throw new IOException("The selected item has no local file-system path."));
        }
        catch (Exception error) when (OperationErrors.IsPickerError(error))
        {
            Status.Text = $"Could not choose an output file: {error.Message}";
        }
        finally
        {
            SaveButton.IsEnabled = true;
        }
    }

    internal async Task SavePackageAsync(string path)
    {
        if (_isSaving)
            throw new InvalidOperationException("The package is already being saved.");
        _isSaving = true;
        SaveButton.IsEnabled = false;
        Status.Text = "Saving package...";
        try
        {
            await Task.Run(() => _preview.Package.WriteExclusive(path));
            Status.Text = $"Saved to {path}";
        }
        catch (Exception error) when (OperationErrors.IsExpected(error))
        {
            Status.Text = $"Package was not saved: {OperationErrors.Message(error)}";
        }
        finally
        {
            _isSaving = false;
            SaveButton.IsEnabled = true;
        }
    }

    private static string FormatTimestamp(ulong timestamp) => timestamp switch
    {
        0 => "Not specified",
        <= 253402300799UL => DateTimeOffset.FromUnixTimeSeconds((long)timestamp)
            .UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture),
        _ => $"{timestamp} Unix seconds"
    };
}

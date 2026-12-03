// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Controls;
using Avalonia.Interactivity;
using Suf2.App.Workflows.Packaging;

namespace Suf2.App.Desktop;

internal sealed partial class FirmwareBuilderWindow
{
    private async void BuildPackage_Click(object? sender, RoutedEventArgs e)
    {
        var preview = await BuildPackageAsync();
        if (preview is not null)
        {
            await new PackageDetailsWindow(preview).ShowDialog(this);
            _presenter.SetStatus("Package details closed. Build again to prepare another package.");
        }
    }

    internal Task<PackagePreview?> BuildPackageAsync() =>
        _presenter.BuildPackageAsync(CreateBuildRequest);

    internal PackageBuildRequest CreateBuildRequest()
    {
        return FirmwareBuilderInputMapper.CreateRequest(new FirmwareBuilderFormValues(
            InputPath: Text(InputPath),
            SigningKeyPath: Text(SigningKeyPath),
            ProductName: Text(ProductName),
            SigningKeyId: SigningKeyId.SelectedItem is int signingKeyId ? signingKeyId : null,
            FamilyId: Text(FamilyId),
            BaseAddress: Text(BaseAddress),
            SecurityVersion: Text(SecurityVersion),
            Creator: Text(Creator),
            MasterKeyPath: Text(MasterKeyPath),
            MasterKeyId: MasterKeyId.SelectedItem is int masterKeyId ? masterKeyId : null,
            EncryptionModeIndex: EncryptionMode.SelectedIndex));
    }

    private static string Text(TextBox field) => field.Text ?? "";
}

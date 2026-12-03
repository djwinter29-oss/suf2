// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace Suf2.App.Desktop;

internal sealed partial class FirmwareBuilderWindow
{
    private void EncryptionMode_SelectionChanged(object? sender, SelectionChangedEventArgs e) =>
        UpdateEncryptionFields();

    private void UpdateEncryptionFields()
    {
        MasterKeyFields.IsVisible =
            SelectedEncryptionMode is Suf2EncryptionMode.Firmware or Suf2EncryptionMode.All;
        _presenter.SetMasterKeyEnabled(MasterKeyFields.IsVisible);
    }

    private Suf2EncryptionMode? SelectedEncryptionMode =>
        EncryptionMode.SelectedItem is ComboBoxItem { Tag: Suf2EncryptionMode mode }
            ? mode : null;

    private void WatchKeyInput(TextBox field, KeyPurpose purpose)
    {
        field.PropertyChanged += (_, change) =>
        {
            if (change.Property == TextBox.TextProperty)
                ResetKeyValidation(purpose);
        };
        field.LostFocus += async (_, _) =>
        {
            if (!_presenter.IsBusy)
                await ValidateKeyAsync(purpose);
        };
    }

    private void ResetKeyValidation(KeyPurpose purpose)
    {
        _presenter.ResetKeyValidation(purpose);
    }

    internal async Task<bool> ValidateKeyAsync(KeyPurpose purpose)
    {
        var field = purpose == KeyPurpose.Signing ? SigningKeyPath : MasterKeyPath;
        return await _presenter.ValidateKeyAsync(Text(field), purpose);
    }

    private async void RecheckKeys_Click(object? sender, RoutedEventArgs e) =>
        await RecheckKeysAsync();

    internal Task RecheckKeysAsync() =>
        _presenter.RecheckKeysAsync(Text(SigningKeyPath), Text(MasterKeyPath));
}

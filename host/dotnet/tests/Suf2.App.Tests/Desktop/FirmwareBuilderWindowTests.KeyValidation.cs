// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using System.Security.Cryptography;
using Suf2.App.Desktop;
using Xunit;
using static Suf2.App.Tests.Desktop.PackagePreviewFixture;

namespace Suf2.App.Tests.Desktop;

public sealed partial class FirmwareBuilderWindowTests
{
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public Task Browse_key_validates_the_selected_path_and_releases_the_item(bool signing, bool valid) =>
        _session.Dispatch(() =>
        {
            (string Path, KeyPurpose Purpose)? validated = null;
            var window = FilledWindow(new FirmwareBuilderWindow(_ => Preview(), (path, selectedSigning) =>
            {
                validated = (path, selectedSigning);
                return Task.FromResult(valid ? null : "Test rejected selection.");
            }));
            window.EncryptionMode.SelectedIndex = 1;
            var path = signing ? SigningKeyFile : MasterKeyFile;
            var file = new TestStorageFile(new Uri(path));
            window.Show();
            try
            {
                Assert.IsType<TestStorageProvider>(window.StorageProvider).Open =
                    _ => Task.FromResult<IReadOnlyList<IStorageFile>>([file]);
                var button = signing ? window.BrowseSigningKeyButton : window.BrowseMasterKeyButton;

                button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

                Assert.Equal((path, signing ? KeyPurpose.Signing : KeyPurpose.Master), validated);
                Assert.Equal(path, (signing ? window.SigningKeyPath : window.MasterKeyPath).Text);
                Assert.Equal(!valid, DataValidationErrors.GetHasErrors(
                    signing ? window.SigningKeyPath : window.MasterKeyPath));
                Assert.Equal(!valid, (signing ? window.SigningKeyError : window.MasterKeyError).IsVisible);
                Assert.Equal(valid, window.BuildButton.IsEnabled);
                Assert.True(file.IsDisposed);
            }
            finally
            {
                window.Close();
            }
        }, CancellationToken.None);

    [Theory]
    [InlineData("malformed")]
    [InlineData("public")]
    [InlineData("wrong-curve")]
    [InlineData("encrypted")]
    [InlineData("sec1")]
    [InlineData("missing")]
    public Task Invalid_signing_key_is_rejected_and_a_valid_replacement_recovers(string kind) =>
        _session.Dispatch(async () =>
        {
            var path = Path.Combine(_keys.FullName, "invalid.pem");
            using var key = ECDsa.Create(kind == "wrong-curve"
                ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
            if (kind != "missing")
                File.WriteAllText(path, kind switch
                {
                    "public" => key.ExportSubjectPublicKeyInfoPem(),
                    "wrong-curve" => key.ExportPkcs8PrivateKeyPem(),
                    "encrypted" => key.ExportEncryptedPkcs8PrivateKeyPem("test",
                        new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)),
                    "sec1" => key.ExportECPrivateKeyPem(),
                    _ => "-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----"
                });
            var window = FilledWindow();
            window.SigningKeyPath.Text = path;

            Assert.False(await window.ValidateKeyAsync(KeyPurpose.Signing));
            Assert.True(DataValidationErrors.GetHasErrors(window.SigningKeyPath));
            Assert.True(window.SigningKeyError.IsVisible);
            Assert.Contains("Signing key rejected", window.SigningKeyError.Text);
            Assert.DoesNotContain("AQ==", window.SigningKeyError.Text);
            Assert.DoesNotContain("-----BEGIN", window.SigningKeyError.Text);
            Assert.False(window.BuildButton.IsEnabled);

            window.SigningKeyPath.Text = SigningKeyFile;
            Assert.False(window.SigningKeyError.IsVisible);
            Assert.True(await window.ValidateKeyAsync(KeyPurpose.Signing));
            Assert.False(DataValidationErrors.GetHasErrors(window.SigningKeyPath));
            Assert.True(window.BuildButton.IsEnabled);
            return true;
        }, CancellationToken.None);

    [Theory]
    [InlineData("raw")]
    [InlineData("signing-key")]
    [InlineData("zero")]
    [InlineData("legacy")]
    public Task Invalid_master_key_is_rejected_and_the_current_bundle_is_accepted(string kind) =>
        _session.Dispatch(async () =>
        {
            var path = Path.Combine(_keys.FullName, "invalid-master.pem");
            var payload = new byte[41];
            "SUF2KMR1"u8.CopyTo(payload);
            payload[8] = 1;
            if (kind == "legacy")
                "SUF2AES1"u8.CopyTo(payload);
            File.WriteAllText(path, kind switch
            {
                "raw" => new string('1', 64),
                "signing-key" => File.ReadAllText(SigningKeyFile),
                _ => PemEncoding.WriteString("SUF2 AES-256 MASTER KEY", payload)
            });
            var window = FilledWindow();
            window.EncryptionMode.SelectedIndex = 1;
            window.MasterKeyPath.Text = path;

            Assert.False(await window.ValidateKeyAsync(KeyPurpose.Master));
            Assert.True(DataValidationErrors.GetHasErrors(window.MasterKeyPath));
            Assert.Contains("Encryption master key rejected", window.MasterKeyError.Text);
            Assert.False(window.BuildButton.IsEnabled);

            window.MasterKeyPath.Text = MasterKeyFile;
            Assert.True(await window.ValidateKeyAsync(KeyPurpose.Master));
            Assert.False(DataValidationErrors.GetHasErrors(window.MasterKeyPath));
            Assert.False(window.MasterKeyError.IsVisible);
            Assert.True(window.BuildButton.IsEnabled);
            return true;
        }, CancellationToken.None);

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public Task Build_rejects_invalid_keys_before_invoking_the_packer(bool signing, bool previouslyValid) => _session.Dispatch(async () =>
    {
        var built = false;
        var window = FilledWindow(new FirmwareBuilderWindow(_ =>
        {
            built = true;
            return Preview();
        }));
        var path = Path.Combine(_keys.FullName, "selected.pem");
        File.Copy(signing ? SigningKeyFile : MasterKeyFile, path);
        window.SigningKeyPath.Text = signing ? path : SigningKeyFile;
        if (!signing)
        {
            window.EncryptionMode.SelectedIndex = 2;
            window.MasterKeyPath.Text = path;
        }
        if (previouslyValid)
            Assert.True(await window.ValidateKeyAsync(Purpose(signing)));
        File.WriteAllText(path, File.ReadAllText(signing ? MasterKeyFile : SigningKeyFile));

        Assert.Null(await window.BuildPackageAsync());
        Assert.False(built);
        Assert.True((signing ? window.SigningKeyError : window.MasterKeyError).IsVisible);
        Assert.Contains("Correct the rejected key", window.Status.Text);
        Assert.False(window.BuildButton.IsEnabled);
        Assert.True(window.BuildForm.IsEnabled);
        return true;
    }, CancellationToken.None);

    [Fact]
    public Task Disabling_encryption_removes_master_key_errors_and_allows_building() => _session.Dispatch(async () =>
    {
        var window = FilledWindow(new FirmwareBuilderWindow(_ => Preview()));
        window.SigningKeyPath.Text = SigningKeyFile;
        window.EncryptionMode.SelectedIndex = 1;
        window.MasterKeyPath.Text = SigningKeyFile;
        Assert.False(await window.ValidateKeyAsync(KeyPurpose.Master));

        window.EncryptionMode.SelectedIndex = 0;

        Assert.False(DataValidationErrors.GetHasErrors(window.MasterKeyPath));
        Assert.False(window.MasterKeyError.IsVisible);
        Assert.DoesNotContain("rejected", window.Status.Text);
        Assert.True(window.BuildButton.IsEnabled);
        Assert.NotNull(await window.BuildPackageAsync());
        return true;
    }, CancellationToken.None);

    [Fact]
    public Task Leaving_a_manually_entered_key_path_shows_its_validation_error() => _session.Dispatch(async () =>
    {
        var window = FilledWindow();
        window.SigningKeyPath.Text = MasterKeyFile;
        var rejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        window.SigningKeyError.PropertyChanged += (_, _) =>
        {
            if (window.SigningKeyError.IsVisible)
                rejected.TrySetResult();
        };

        window.SigningKeyPath.RaiseEvent(new FocusChangedEventArgs(InputElement.LostFocusEvent));
        await rejected.Task.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.True(DataValidationErrors.GetHasErrors(window.SigningKeyPath));
        Assert.False(window.BuildButton.IsEnabled);
        return true;
    }, CancellationToken.None);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task Accepting_one_key_keeps_the_other_keys_blocking_error_in_the_footer(bool validSigningKey) =>
        _session.Dispatch(async () =>
        {
            var window = FilledWindow();
            window.EncryptionMode.SelectedIndex = 1;
            window.SigningKeyPath.Text = validSigningKey ? SigningKeyFile : MasterKeyFile;
            window.MasterKeyPath.Text = validSigningKey ? SigningKeyFile : MasterKeyFile;
            Assert.False(await window.ValidateKeyAsync(Purpose(!validSigningKey)));
            var blockedStatus = window.Status.Text;

            Assert.True(await window.ValidateKeyAsync(Purpose(validSigningKey)));

            Assert.Equal(blockedStatus, window.Status.Text);
            Assert.Contains("Correct the rejected key", window.Status.Text);
            Assert.False(window.BuildButton.IsEnabled);
            Assert.True((validSigningKey ? window.MasterKeyError : window.SigningKeyError).IsVisible);
            return true;
        }, CancellationToken.None);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Rechecking_recovers_keys_repaired_at_the_same_paths_without_building(bool encrypted) =>
        _session.Dispatch(async () =>
        {
            var built = false;
            var window = FilledWindow(new FirmwareBuilderWindow(_ =>
            {
                built = true;
                return Preview();
            }));
            var signingPath = Path.Combine(_keys.FullName, "selected-signing.pem");
            var masterPath = Path.Combine(_keys.FullName, "selected-master.pem");
            File.WriteAllText(signingPath, "invalid signing key");
            File.WriteAllText(masterPath, "invalid master key");
            window.SigningKeyPath.Text = signingPath;
            window.MasterKeyPath.Text = masterPath;
            window.EncryptionMode.SelectedIndex = encrypted ? 1 : 0;
            await window.RecheckKeysAsync();
            Assert.True(window.SigningKeyError.IsVisible);
            Assert.Equal(encrypted, window.MasterKeyError.IsVisible);
            Assert.False(window.BuildButton.IsEnabled);

            File.WriteAllText(signingPath, File.ReadAllText(SigningKeyFile));
            if (encrypted)
            {
                await window.RecheckKeysAsync();
                Assert.False(window.SigningKeyError.IsVisible);
                Assert.True(window.MasterKeyError.IsVisible);
                Assert.Contains("Correct the rejected key", window.Status.Text);
                Assert.False(window.BuildButton.IsEnabled);
                File.WriteAllText(masterPath, File.ReadAllText(MasterKeyFile));
            }
            await window.RecheckKeysAsync();

            Assert.Equal(signingPath, window.SigningKeyPath.Text);
            Assert.Equal(masterPath, window.MasterKeyPath.Text);
            Assert.False(window.SigningKeyError.IsVisible);
            Assert.False(window.MasterKeyError.IsVisible);
            Assert.True(window.BuildButton.IsEnabled);
            Assert.True(window.RecheckKeysButton.IsEnabled);
            Assert.StartsWith("Ready to build", window.Status.Text);
            Assert.False(built);
            Assert.NotNull(await window.BuildPackageAsync());
            Assert.True(built);
            return true;
        }, CancellationToken.None);

    [Fact]
    public Task Passive_key_validation_does_not_replace_an_operation_failure() => _session.Dispatch(async () =>
    {
        var window = FilledWindow();
        window.SigningKeyPath.Text = SigningKeyFile;
        window.FamilyId.Text = "";
        Assert.Null(await window.BuildPackageAsync());
        var failure = window.Status.Text;
        Assert.Contains("Package was not created", failure);

        Assert.True(await window.ValidateKeyAsync(KeyPurpose.Signing));

        Assert.Equal(failure, window.Status.Text);
        return true;
    }, CancellationToken.None);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task Picker_failures_remain_visible_with_a_rejected_key_until_the_input_is_corrected(bool signing) =>
        _session.Dispatch(async () =>
        {
            var window = FilledWindow();
            window.EncryptionMode.SelectedIndex = 1;
            window.SigningKeyPath.Text = signing ? MasterKeyFile : SigningKeyFile;
            window.MasterKeyPath.Text = signing ? MasterKeyFile : SigningKeyFile;
            window.Show();
            try
            {
                Assert.False(await window.ValidateKeyAsync(Purpose(signing)));
                var browse = signing ? window.BrowseSigningKeyButton : window.BrowseMasterKeyButton;

                browse.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

                var failure = window.Status.Text;
                Assert.Contains("Could not choose a file: Test file picker failure.", failure);
                Assert.True(await window.ValidateKeyAsync(Purpose(!signing)));
                Assert.Equal(failure, window.Status.Text);
                Assert.True((signing ? window.SigningKeyError : window.MasterKeyError).IsVisible);
                Assert.False(window.BuildButton.IsEnabled);

                (signing ? window.SigningKeyPath : window.MasterKeyPath).Text =
                    signing ? SigningKeyFile : MasterKeyFile;
                Assert.True(await window.ValidateKeyAsync(Purpose(signing)));
                Assert.StartsWith("Ready to build", window.Status.Text);
                Assert.True(window.BuildButton.IsEnabled);
            }
            finally
            {
                window.Close();
            }
            return true;
        }, CancellationToken.None);

    [Fact]
    public Task Rechecking_owns_the_busy_scope_until_validation_finishes() => _session.Dispatch(async () =>
    {
        var delayed = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var window = FilledWindow(new FirmwareBuilderWindow(_ => Preview(), (_, _) => delayed.Task));
        var closed = false;
        window.Closed += (_, _) => closed = true;
        window.Show();
        var pending = window.RecheckKeysAsync();
        try
        {
            Assert.False(window.BuildForm.IsEnabled);
            Assert.False(window.BuildButton.IsEnabled);
            Assert.False(window.RecheckKeysButton.IsEnabled);
            await Assert.ThrowsAsync<InvalidOperationException>(() => window.BuildPackageAsync());
            await Assert.ThrowsAsync<InvalidOperationException>(() => window.RecheckKeysAsync());
            window.Close();
            Assert.False(closed);
        }
        finally
        {
            delayed.TrySetResult(null);
            await pending;
            window.Close();
        }
        Assert.True(window.BuildForm.IsEnabled);
        Assert.True(window.BuildButton.IsEnabled);
        Assert.True(window.RecheckKeysButton.IsEnabled);
        Assert.True(closed);
        return true;
    }, CancellationToken.None);

    [Theory]
    [InlineData("path", true)]
    [InlineData("path", false)]
    [InlineData("closed", true)]
    [InlineData("mode", true)]
    public Task Superseded_validation_results_do_not_change_fields_or_status(string change, bool oldError) =>
        _session.Dispatch(async () =>
        {
            var delayed = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var window = FilledWindow(new FirmwareBuilderWindow(_ => Preview(),
                (path, _) => path == "old.pem"
                    ? delayed.Task : Task.FromResult<string?>(oldError ? null : "Current rejection")));
            var signing = change != "mode";
            window.EncryptionMode.SelectedIndex = 1;
            var field = signing ? window.SigningKeyPath : window.MasterKeyPath;
            var feedback = signing ? window.SigningKeyError : window.MasterKeyError;
            field.Text = "old.pem";
            var pending = window.ValidateKeyAsync(Purpose(signing));
            try
            {
                if (change == "path")
                {
                    field.Text = "current.pem";
                    Assert.Equal(oldError, await window.ValidateKeyAsync(Purpose(signing)));
                }
                else if (change == "closed")
                {
                    window.Show();
                    window.Close();
                }
                else
                {
                    window.EncryptionMode.SelectedIndex = 0;
                }
            }
            finally
            {
                delayed.TrySetResult(oldError ? "Outdated rejection" : null);
            }
            var status = window.Status.Text;
            var hasErrors = DataValidationErrors.GetHasErrors(field);

            Assert.False(await pending);

            Assert.Equal(status, window.Status.Text);
            Assert.Equal(hasErrors, DataValidationErrors.GetHasErrors(field));
            Assert.Equal(change == "path" && !oldError, feedback.IsVisible);
            return true;
        }, CancellationToken.None);

    private static KeyPurpose Purpose(bool signing) =>
        signing ? KeyPurpose.Signing : KeyPurpose.Master;
}

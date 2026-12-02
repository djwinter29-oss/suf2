// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.Threading;
using System.Security.Cryptography;
using Suf2.App.Building;
using Suf2.App.Desktop;
using Xunit;

namespace Suf2.App.Tests.Desktop;

public static class DesktopTestApplication
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<Suf2Application>().UseHeadless(new AvaloniaHeadlessPlatformOptions());
}

public sealed class FirmwareBuilderWindowTests : IDisposable
{
    private readonly HeadlessUnitTestSession _session =
        HeadlessUnitTestSession.StartNew(typeof(DesktopTestApplication));

    public void Dispose() => _session.Dispose();

    private static FirmwareBuilderWindow FilledWindow(FirmwareBuilderWindow? window = null)
    {
        window ??= new FirmwareBuilderWindow();
        window.InputPath.Text = "firmware.bin";
        window.BaseAddress.Text = "0x1000";
        window.SigningKeyPath.Text = "signing.pem";
        window.FamilyId.Text = "2";
        return window;
    }

    [Fact]
    public Task Base_address_is_hidden_initially_and_only_shown_for_binary_input() => _session.Dispatch(() =>
    {
        var window = new FirmwareBuilderWindow();
        var fields = window.BaseAddressFields;
        Assert.False(fields.IsVisible);

        foreach (var path in new[] { "firmware.bin", "firmware.BIN", "firmware.hex", "firmware.elf", "firmware.uf2", "" })
        {
            window.InputPath.Text = path;
            Dispatcher.UIThread.RunJobs();
            Assert.Equal(path.EndsWith(".bin", StringComparison.OrdinalIgnoreCase), fields.IsVisible);
        }
    }, CancellationToken.None);

    [Fact]
    public Task Build_uses_current_timestamp_and_preserves_binary_address_without_gap_filling() => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        var before = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var request = window.CreateBuildRequest();

        Assert.InRange(request.Metadata.Timestamp, before, (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Assert.Equal(0x1000U, request.BaseAddress);
        Assert.Equal(1U, request.Metadata.SigningKeyId);
        Assert.Null(request.EndAddress);
        Assert.Null(request.FillByte);
        window.BaseAddress.Text = "";
        Assert.Throws<ArgumentException>(() => window.CreateBuildRequest());
    }, CancellationToken.None);

    [Theory]
    [InlineData("firmware.hex")]
    [InlineData("firmware.elf")]
    [InlineData("firmware.uf2")]
    public Task Addressed_input_ignores_stale_binary_address(string path) => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        window.InputPath.Text = path;
        window.BaseAddress.Text = "not an address";
        Assert.Null(window.CreateBuildRequest().BaseAddress);
    }, CancellationToken.None);

    [Fact]
    public Task Encryption_fields_follow_mode_and_disabled_encryption_ignores_stale_keys() => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        var mode = window.EncryptionMode;
        var fields = window.MasterKeyFields;
        Assert.False(fields.IsVisible);

        foreach (var index in new[] { 1, 2 })
        {
            mode.SelectedIndex = index;
            Assert.True(fields.IsVisible);
            Assert.Throws<ArgumentException>(() => window.CreateBuildRequest());
        }

        window.MasterKeyPath.Text = "master.pem";
        window.MasterKeyId.SelectedItem = 3;
        var encrypted = window.CreateBuildRequest();
        Assert.Equal(Suf2EncryptionMode.All, encrypted.Encryption);
        Assert.Equal("master.pem", encrypted.MasterKeyPath);
        Assert.Equal(3U, encrypted.MasterKeyId);

        mode.SelectedIndex = 0;
        window.MasterKeyId.SelectedIndex = -1;
        Assert.False(fields.IsVisible);
        var signedOnly = window.CreateBuildRequest();
        Assert.Equal(Suf2EncryptionMode.None, signedOnly.Encryption);
        Assert.Null(signedOnly.MasterKeyPath);
        Assert.Null(signedOnly.MasterKeyId);
    }, CancellationToken.None);

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(10)]
    public Task Key_dropdown_selections_are_paired_with_the_chosen_key_files(int id) => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        window.SigningKeyId.SelectedItem = id;
        window.EncryptionMode.SelectedIndex = 1;
        window.MasterKeyId.SelectedItem = id;
        window.MasterKeyPath.Text = "master.pem";

        var request = window.CreateBuildRequest();

        Assert.Equal((uint)id, request.Metadata.SigningKeyId);
        Assert.Equal("signing.pem", request.SigningKeyPath);
        Assert.Equal((uint)id, request.MasterKeyId);
        Assert.Equal("master.pem", request.MasterKeyPath);
    }, CancellationToken.None);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Missing_active_key_selection_is_rejected(bool masterKey) => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        window.EncryptionMode.SelectedIndex = 1;
        window.MasterKeyPath.Text = "master.pem";
        (masterKey ? window.MasterKeyId : window.SigningKeyId).SelectedIndex = -1;

        var error = Assert.Throws<ArgumentException>(() => window.CreateBuildRequest());

        Assert.Contains(masterKey ? "master-key ID" : "signing-key ID", error.Message);
    }, CancellationToken.None);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Closing_is_blocked_until_build_success_or_failure(bool fail) => _session.Dispatch(async () =>
    {
        using var release = new ManualResetEventSlim();
        var window = FilledWindow(new FirmwareBuilderWindow(request =>
        {
            if (!release.Wait(TimeSpan.FromSeconds(10)))
                throw new TimeoutException("Test build was not released.");
            if (fail)
                throw new IOException("Test output failure.");
            return Preview();
        }));
        window.Show();
        var pending = window.BuildPackageAsync();
        try
        {
            Assert.False(window.BuildButton.IsEnabled);
            window.Close();
            Assert.True(window.IsVisible);
            Assert.Contains("Wait for it to finish", window.Status.Text);
        }
        finally
        {
            release.Set();
            await pending;
        }

        Assert.True(window.BuildButton.IsEnabled);
        Assert.Contains(fail ? "Package was not created" : "Signed package is ready", window.Status.Text);
        window.Close();
        Assert.False(window.IsVisible);
        return true;
    }, CancellationToken.None);

    [Fact]
    public Task Build_button_opens_package_details_without_an_output_path() => _session.Dispatch(async () =>
    {
        var opened = new TaskCompletionSource<PackageDetailsWindow>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var subscription = Window.WindowOpenedEvent.AddClassHandler<PackageDetailsWindow>(
            (details, _) => opened.TrySetResult(details));
        var window = FilledWindow(new FirmwareBuilderWindow(_ => Preview()));
        window.Show();
        try
        {
            Assert.Null(window.FindControl<TextBox>("OutputPath"));
            window.BuildButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var details = await opened.Task.WaitAsync(TimeSpan.FromSeconds(10));
            try
            {
                Assert.Same(window, details.Owner);
                Assert.Equal("product", details.ProductValue.Text);
                Assert.Contains("Not saved yet", details.Status.Text);
            }
            finally
            {
                details.Close();
            }
        }
        finally
        {
            window.Close();
        }
        return true;
    }, CancellationToken.None);

    [Theory]
    [InlineData(Suf2EncryptionMode.None)]
    [InlineData(Suf2EncryptionMode.All)]
    public Task Details_show_signed_metadata_sizes_and_sparse_addresses(Suf2EncryptionMode encryption) =>
        _session.Dispatch(() =>
        {
            var preview = Preview(encryption);
            var window = new PackageDetailsWindow(preview);
            window.Show();
            try
            {
                Assert.Equal("firmware.suf2", window.SuggestedNameValue.Text);
                Assert.Equal("product", window.ProductValue.Text);
                Assert.Equal("creator", window.CreatorValue.Text);
                Assert.Equal("7", window.SigningKeyValue.Text);
                Assert.Equal("0x00001234", window.FamilyValue.Text);
                Assert.Equal("3", window.SecurityVersionValue.Text);
                Assert.Equal("1970-01-01 00:00:42 UTC", window.TimestampValue.Text);
                Assert.Contains("5 image bytes", window.SizeValue.Text);
                Assert.Contains("2 region(s)", window.SizeValue.Text);
                Assert.Contains("0x00001000 - 0x00001001", window.RegionsValue.Text);
                Assert.Contains("0x00002000 - 0x00002002", window.RegionsValue.Text);
                Assert.Equal(encryption != Suf2EncryptionMode.None, window.MasterKeyValue.IsVisible);
                Assert.True(window.SaveButton.IsEnabled);
            }
            finally
            {
                window.Close();
            }
        }, CancellationToken.None);

    [Fact]
    public Task Save_writes_the_preview_bytes_and_allows_retry_after_overwrite_rejection() =>
        _session.Dispatch(async () =>
        {
            var directory = Directory.CreateTempSubdirectory();
            try
            {
                var preview = Preview(Suf2EncryptionMode.All);
                var window = new PackageDetailsWindow(preview);
                var first = Path.Combine(directory.FullName, "first.suf2");
                var second = Path.Combine(directory.FullName, "second.suf2");
                Assert.Empty(directory.GetFiles());

                await window.SavePackageAsync(first);
                Assert.Equal(preview.Package.Data.ToArray(), File.ReadAllBytes(first));
                Assert.Contains("Saved to", window.Status.Text);

                await window.SavePackageAsync(first);
                Assert.Contains("Package was not saved", window.Status.Text);
                Assert.Equal(preview.Package.Data.ToArray(), File.ReadAllBytes(first));
                Assert.True(window.SaveButton.IsEnabled);

                await window.SavePackageAsync(second);
                Assert.Equal(File.ReadAllBytes(first), File.ReadAllBytes(second));
                Assert.Contains("Saved to", window.Status.Text);
            }
            finally
            {
                directory.Delete(recursive: true);
            }
            return true;
        }, CancellationToken.None);

    private static PackagePreview Preview(Suf2EncryptionMode encryption = Suf2EncryptionMode.None)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var master = new Suf2MasterKey(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray());
        var metadata = new Suf2PackageMetadata("product", "creator", 7, 42, 3, 0x1234);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2 }), new FirmwareRegion(0x2000, new byte[] { 3, 4, 5 })],
            metadata, key)
        {
            Encryption = encryption,
            MasterKey = encryption == Suf2EncryptionMode.None ? null : master,
            MasterKeyId = encryption == Suf2EncryptionMode.None ? null : 8U
        };
        return new PackagePreview(Suf2Packer.Build(options), "firmware.suf2", metadata,
            [new PackageRegion(0x1000, 2), new PackageRegion(0x2000, 3)], encryption, options.MasterKeyId);
    }
}

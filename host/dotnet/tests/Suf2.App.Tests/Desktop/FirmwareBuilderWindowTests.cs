// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia;
using Avalonia.Headless;
using Avalonia.Threading;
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
        window.OutputPath.Text = "firmware.suf2";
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
        window.MasterKeyId.Text = "3";
        var encrypted = window.CreateBuildRequest();
        Assert.Equal(Suf2EncryptionMode.All, encrypted.Encryption);
        Assert.Equal("master.pem", encrypted.MasterKeyPath);
        Assert.Equal(3U, encrypted.MasterKeyId);

        mode.SelectedIndex = 0;
        Assert.False(fields.IsVisible);
        var signedOnly = window.CreateBuildRequest();
        Assert.Equal(Suf2EncryptionMode.None, signedOnly.Encryption);
        Assert.Null(signedOnly.MasterKeyPath);
        Assert.Null(signedOnly.MasterKeyId);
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
            return new PackageBuildResult(request.OutputPath, 1, 1, request.Encryption);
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
        Assert.Contains(fail ? "Package was not created" : "Created signed package", window.Status.Text);
        window.Close();
        Assert.False(window.IsVisible);
        return true;
    }, CancellationToken.None);
}

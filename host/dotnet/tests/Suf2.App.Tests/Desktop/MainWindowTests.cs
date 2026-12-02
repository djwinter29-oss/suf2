// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Threading;
using Suf2.App.Desktop;
using Xunit;

namespace Suf2.App.Tests.Desktop;

public static class DesktopTestApplication
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<DesktopApplication>().UseHeadless(new AvaloniaHeadlessPlatformOptions());
}

public sealed class MainWindowTests : IDisposable
{
    private readonly HeadlessUnitTestSession _session =
        HeadlessUnitTestSession.StartNew(typeof(DesktopTestApplication));

    public void Dispose() => _session.Dispose();

    private static T Control<T>(MainWindow window, string name) where T : Control =>
        window.FindControl<T>(name) ?? throw new InvalidOperationException($"Missing {name}.");

    private static MainWindow FilledWindow()
    {
        var window = new MainWindow();
        Control<TextBox>(window, "InputPath").Text = "firmware.bin";
        Control<TextBox>(window, "BaseAddress").Text = "0x1000";
        Control<TextBox>(window, "SigningKeyPath").Text = "signing.pem";
        Control<TextBox>(window, "OutputPath").Text = "firmware.suf2";
        Control<TextBox>(window, "FamilyId").Text = "2";
        return window;
    }

    [Fact]
    public Task Base_address_is_hidden_initially_and_only_shown_for_binary_input() => _session.Dispatch(() =>
    {
        var window = new MainWindow();
        var fields = Control<StackPanel>(window, "BaseAddressFields");
        Assert.False(fields.IsVisible);

        foreach (var path in new[] { "firmware.bin", "firmware.BIN", "firmware.hex", "firmware.elf", "firmware.uf2", "" })
        {
            Control<TextBox>(window, "InputPath").Text = path;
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
        Control<TextBox>(window, "BaseAddress").Text = "";
        Assert.Throws<ArgumentException>(() => window.CreateBuildRequest());
    }, CancellationToken.None);

    [Theory]
    [InlineData("firmware.hex")]
    [InlineData("firmware.elf")]
    [InlineData("firmware.uf2")]
    public Task Addressed_input_ignores_stale_binary_address(string path) => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        Control<TextBox>(window, "InputPath").Text = path;
        Control<TextBox>(window, "BaseAddress").Text = "not an address";
        Assert.Null(window.CreateBuildRequest().BaseAddress);
    }, CancellationToken.None);

    [Fact]
    public Task Encryption_fields_follow_mode_and_disabled_encryption_ignores_stale_keys() => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        var mode = Control<ComboBox>(window, "EncryptionMode");
        var fields = Control<Border>(window, "MasterKeyFields");
        Assert.False(fields.IsVisible);

        foreach (var index in new[] { 1, 2 })
        {
            mode.SelectedIndex = index;
            Assert.True(fields.IsVisible);
            Assert.Throws<ArgumentException>(() => window.CreateBuildRequest());
        }

        Control<TextBox>(window, "MasterKeyPath").Text = "master.pem";
        Control<TextBox>(window, "MasterKeyId").Text = "3";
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
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Suf2.App.Cli.Keygen;
using Suf2.App.Desktop;
using Xunit;
using static Suf2.App.Tests.Desktop.PackagePreviewFixture;

namespace Suf2.App.Tests.Desktop;

[Collection(nameof(DesktopTestApplication))]
public sealed partial class FirmwareBuilderWindowTests : IDisposable
{
    private readonly HeadlessUnitTestSession _session =
        HeadlessUnitTestSession.StartNew(typeof(DesktopTestApplication));
    private readonly DirectoryInfo _tempRoot = Directory.CreateTempSubdirectory();
    private readonly DirectoryInfo _keys;

    public FirmwareBuilderWindowTests()
    {
        _keys = new DirectoryInfo(Path.Combine(_tempRoot.FullName, "keys"));
        KeyGenerator.Run(_keys.FullName, KeyGenerationMode.All);
    }

    private string SigningKeyFile => Path.Combine(_keys.FullName, "signing-private.pem");
    private string MasterKeyFile => Path.Combine(_keys.FullName, "master-key.pem");

    public void Dispose()
    {
        try { _session.Dispose(); }
        finally { _tempRoot.Delete(recursive: true); }
    }

    private static FirmwareBuilderWindow FilledWindow(FirmwareBuilderWindow? window = null)
    {
        window ??= new FirmwareBuilderWindow();
        window.InputPath.Text = "firmware.bin";
        window.BaseAddress.Text = "0x1000";
        window.SigningKeyPath.Text = "signing.pem";
        window.FamilyId.Text = "2";
        return window;
    }

    [Theory]
    [InlineData("firmware.bin", 0)]
    [InlineData("firmware.hex", 1)]
    [InlineData("firmware.bin", 2)]
    public Task Visible_inputs_and_browse_buttons_have_contextual_automation_names(
        string inputPath, int encryptionMode) => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        window.InputPath.Text = inputPath;
        window.EncryptionMode.SelectedIndex = encryptionMode;
        window.Show();
        try
        {
            List<(Control Control, string Name)> controls =
            [
                (window.InputPath, "Firmware image"),
                (window.FamilyId, "UF2 family ID"),
                (window.ProductName, "Product name (up to 12 ASCII characters)"),
                (window.SecurityVersion, "Security version"),
                (window.Creator, "Creator (optional)"),
                (window.SigningKeyId, "Signing-key ID"),
                (window.SigningKeyPath, "Signing private key"),
                (window.EncryptionMode, "Encryption"),
                (window.BrowseInputButton, "Browse for firmware image"),
                (window.BrowseSigningKeyButton, "Browse for signing private key")
            ];
            if (window.BaseAddressFields.IsVisible)
                controls.Add((window.BaseAddress, "Binary base address"));
            if (window.MasterKeyFields.IsVisible)
            {
                controls.AddRange([
                    (window.MasterKeyId, "Encryption master-key ID"),
                    (window.MasterKeyPath, "Encryption master key"),
                    (window.BrowseMasterKeyButton, "Browse for encryption master key")
                ]);
            }
            foreach (var (control, name) in controls)
            {
                var peer = ControlAutomationPeer.CreatePeerForElement(control);
                Assert.NotNull(peer);
                Assert.Equal(name, peer.GetName());
            }
        }
        finally
        {
            window.Close();
        }
    }, CancellationToken.None);

    [Fact]
    public Task Browse_firmware_updates_the_path_and_address_fields_before_disposing_the_item() =>
        _session.Dispatch(() =>
        {
            var window = FilledWindow();
            var path = Path.Combine(_keys.FullName, "selected.hex");
            var copiedBeforeDisposal = false;
            var file = new TestStorageFile(new Uri(path))
            {
                OnDispose = () => copiedBeforeDisposal = window.InputPath.Text == path
            };
            window.Show();
            try
            {
                Assert.IsType<TestStorageProvider>(window.StorageProvider).Open =
                    _ => Task.FromResult<IReadOnlyList<IStorageFile>>([file]);

                window.BrowseInputButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Dispatcher.UIThread.RunJobs();

                Assert.Equal(path, window.InputPath.Text);
                Assert.False(window.BaseAddressFields.IsVisible);
                Assert.True(file.IsDisposed);
                Assert.True(copiedBeforeDisposal);
            }
            finally
            {
                window.Close();
            }
        }, CancellationToken.None);

    [Theory]
    [InlineData("input")]
    [InlineData("signing")]
    [InlineData("master")]
    public Task Cancelled_browse_keeps_paths_and_does_not_validate_keys(string target) => _session.Dispatch(() =>
    {
        var validations = 0;
        var window = FilledWindow(new FirmwareBuilderWindow(_ => Preview(), (_, _) =>
        {
            validations++;
            return Task.FromResult<string?>(null);
        }));
        window.EncryptionMode.SelectedIndex = 1;
        window.MasterKeyPath.Text = MasterKeyFile;
        var originalPaths = (window.InputPath.Text, window.SigningKeyPath.Text, window.MasterKeyPath.Text);
        window.Show();
        try
        {
            var originalStatus = window.Status.Text;
            Assert.IsType<TestStorageProvider>(window.StorageProvider).Open =
                _ => Task.FromResult<IReadOnlyList<IStorageFile>>([]);
            var button = target switch
            {
                "input" => window.BrowseInputButton,
                "signing" => window.BrowseSigningKeyButton,
                _ => window.BrowseMasterKeyButton
            };

            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

            Assert.Equal(originalPaths,
                (window.InputPath.Text, window.SigningKeyPath.Text, window.MasterKeyPath.Text));
            Assert.Equal(originalStatus, window.Status.Text);
            Assert.Equal(0, validations);
            Assert.True(window.BuildButton.IsEnabled);
        }
        finally
        {
            window.Close();
        }
    }, CancellationToken.None);

    [Fact]
    public Task Browse_rejects_non_local_items_without_changing_the_path() => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        var file = new TestStorageFile(new Uri("content://test/firmware.bin"));
        window.Show();
        try
        {
            var originalPath = window.InputPath.Text;
            Assert.IsType<TestStorageProvider>(window.StorageProvider).Open =
                _ => Task.FromResult<IReadOnlyList<IStorageFile>>([file]);

            window.BrowseInputButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

            Assert.Equal(originalPath, window.InputPath.Text);
            Assert.Contains("Could not choose a file:", window.Status.Text);
            Assert.Contains("local file-system path", window.Status.Text);
            Assert.True(file.IsDisposed);
            Assert.True(window.BuildButton.IsEnabled);
        }
        finally
        {
            window.Close();
        }
    }, CancellationToken.None);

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
        window.MasterKeyId.Text = "3";
        var encrypted = window.CreateBuildRequest();
        Assert.Equal(Suf2EncryptionMode.All, encrypted.Encryption);
        Assert.Equal("master.pem", encrypted.MasterKeyPath);
        Assert.Equal(3U, encrypted.MasterKeyId);

        mode.SelectedIndex = 0;
        window.MasterKeyId.Text = "not-an-id";
        Assert.False(fields.IsVisible);
        var signedOnly = window.CreateBuildRequest();
        Assert.Equal(Suf2EncryptionMode.None, signedOnly.Encryption);
        Assert.Null(signedOnly.MasterKeyPath);
        Assert.Null(signedOnly.MasterKeyId);
    }, CancellationToken.None);

    [Theory]
    [InlineData("1", 1U)]
    [InlineData("5", 5U)]
    [InlineData("0xFFFFFFFF", uint.MaxValue)]
    public Task Key_ids_are_paired_with_the_chosen_key_files(string id, uint expected) => _session.Dispatch(() =>
    {
        var window = FilledWindow();
        window.SigningKeyId.Text = id;
        window.EncryptionMode.SelectedIndex = 1;
        window.MasterKeyId.Text = id;
        window.MasterKeyPath.Text = "master.pem";

        var request = window.CreateBuildRequest();

        Assert.Equal(expected, request.Metadata.SigningKeyId);
        Assert.Equal("signing.pem", request.SigningKeyPath);
        Assert.Equal(expected, request.MasterKeyId);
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
        (masterKey ? window.MasterKeyId : window.SigningKeyId).Text = "";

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
        window.SigningKeyPath.Text = SigningKeyFile;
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
        window.SigningKeyPath.Text = SigningKeyFile;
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
}

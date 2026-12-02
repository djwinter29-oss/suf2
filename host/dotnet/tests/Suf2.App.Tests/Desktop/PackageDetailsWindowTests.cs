// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Suf2.App.Desktop;
using Xunit;
using static Suf2.App.Tests.Desktop.PackagePreviewFixture;

namespace Suf2.App.Tests.Desktop;

[Collection(nameof(DesktopTestApplication))]
public sealed class PackageDetailsWindowTests : IDisposable
{
    private readonly HeadlessUnitTestSession _session =
        HeadlessUnitTestSession.StartNew(typeof(DesktopTestApplication));

    public void Dispose() => _session.Dispose();

    [Fact]
    public Task Save_button_keeps_the_storage_item_alive_until_the_exact_package_is_written() =>
        _session.Dispatch(async () =>
        {
            var directory = Directory.CreateTempSubdirectory();
            var preview = Preview(Suf2EncryptionMode.All);
            var window = new PackageDetailsWindow(preview);
            var path = Path.Combine(directory.FullName, "selected.suf2");
            var disposed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var savedBeforeDisposal = false;
            var protectedDuringDisposal = false;
            var file = new TestStorageFile(new Uri(path))
            {
                OnDispose = () =>
                {
                    protectedDuringDisposal = !window.SaveButton.IsEnabled && !window.CloseButton.IsEnabled;
                    savedBeforeDisposal = File.Exists(path) &&
                        File.ReadAllBytes(path).AsSpan().SequenceEqual(preview.Package.Data.Span);
                    disposed.TrySetResult();
                }
            };
            window.Show();
            try
            {
                Assert.IsType<TestStorageProvider>(window.StorageProvider).Save =
                    _ => Task.FromResult<IStorageFile?>(file);

                window.SaveButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await disposed.Task.WaitAsync(TimeSpan.FromSeconds(10));

                Assert.True(file.IsDisposed);
                Assert.True(savedBeforeDisposal);
                Assert.True(protectedDuringDisposal);
                Assert.Contains("Saved to", window.Status.Text);
                Assert.True(window.SaveButton.IsEnabled);
                Assert.True(window.CloseButton.IsEnabled);
            }
            finally
            {
                window.Close();
                directory.Delete(recursive: true);
            }
            return true;
        }, CancellationToken.None);

    [Fact]
    public Task Cancelled_save_button_preserves_the_package_and_status() => _session.Dispatch(() =>
    {
        var window = new PackageDetailsWindow(Preview());
        window.Show();
        try
        {
            var originalStatus = window.Status.Text;
            Assert.IsType<TestStorageProvider>(window.StorageProvider).Save =
                _ => Task.FromResult<IStorageFile?>(null);

            window.SaveButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

            Assert.Equal(originalStatus, window.Status.Text);
            Assert.True(window.SaveButton.IsEnabled);
            Assert.True(window.CloseButton.IsEnabled);
        }
        finally
        {
            window.Close();
        }
    }, CancellationToken.None);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Save_button_reports_unsupported_pickers_and_non_local_items(bool nonLocal) => _session.Dispatch(() =>
    {
        var window = new PackageDetailsWindow(Preview());
        var file = new TestStorageFile(new Uri("content://test/package.suf2"));
        window.Show();
        try
        {
            if (nonLocal)
                Assert.IsType<TestStorageProvider>(window.StorageProvider).Save =
                    _ => Task.FromResult<IStorageFile?>(file);

            window.SaveButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

            Assert.Contains("Could not choose an output file:", window.Status.Text);
            Assert.Contains(nonLocal ? "local file-system path" : "Test file picker failure.", window.Status.Text);
            Assert.Equal(nonLocal, file.IsDisposed);
            Assert.True(window.SaveButton.IsEnabled);
            Assert.True(window.CloseButton.IsEnabled);
        }
        finally
        {
            window.Close();
        }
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task Pending_picker_blocks_closing_and_concurrent_saves_until_selection_or_cancellation(bool cancel) =>
        _session.Dispatch(async () =>
        {
            var directory = Directory.CreateTempSubdirectory();
            var selected = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var preview = Preview();
            var window = new PackageDetailsWindow(preview);
            window.Show();
            var originalStatus = window.Status.Text;
            var path = Path.Combine(directory.FullName, "selected.suf2");
            try
            {
                var released = false;
                var pending = window.RunSaveOperationAsync(async write =>
                {
                    try
                    {
                        var selection = await selected.Task;
                        if (selection is not null)
                            await write(selection);
                    }
                    finally
                    {
                        Assert.False(window.SaveButton.IsEnabled);
                        Assert.False(window.CloseButton.IsEnabled);
                        released = true;
                    }
                });
                try
                {
                    Assert.False(window.SaveButton.IsEnabled);
                    Assert.False(window.CloseButton.IsEnabled);
                    window.Close();
                    Assert.False(released);
                    Assert.True(window.IsVisible);
                    Assert.Contains("Finish or cancel", window.Status.Text);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => window.SavePackageAsync(path));
                    Assert.Empty(directory.GetFiles());
                }
                finally
                {
                    selected.TrySetResult(cancel ? null : path);
                    await pending;
                }
                window.Close();
                Assert.True(released);
                Assert.False(window.IsVisible);
                Assert.True(window.SaveButton.IsEnabled);
                Assert.True(window.CloseButton.IsEnabled);
                if (cancel)
                {
                    Assert.Empty(directory.GetFiles());
                    Assert.Equal(originalStatus, window.Status.Text);
                }
                else
                {
                    Assert.Equal(preview.Package.Data.ToArray(), File.ReadAllBytes(path));
                    Assert.Contains("Saved to", window.Status.Text);
                }
            }
            finally
            {
                window.Close();
                directory.Delete(recursive: true);
            }
            return true;
        }, CancellationToken.None);

    [Fact]
    public Task Picker_failure_restores_controls_and_allows_retry() => _session.Dispatch(async () =>
    {
        var directory = Directory.CreateTempSubdirectory();
        var window = new PackageDetailsWindow(Preview());
        window.Show();
        try
        {
            await window.RunSaveOperationAsync(_ => Task.FromException(
                new NotSupportedException("Test picker failure.")));

            Assert.Contains("Could not choose an output file: Test picker failure.", window.Status.Text);
            Assert.True(window.SaveButton.IsEnabled);
            Assert.True(window.CloseButton.IsEnabled);
            var path = Path.Combine(directory.FullName, "retry.suf2");
            await window.SavePackageAsync(path);
            Assert.True(File.Exists(path));
            Assert.Contains("Saved to", window.Status.Text);
        }
        finally
        {
            window.Close();
            directory.Delete(recursive: true);
        }
        return true;
    }, CancellationToken.None);
}

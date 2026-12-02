// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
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

    [Theory]
    [InlineData(9)]
    [InlineData(1024)]
    public Task Large_region_map_only_realizes_visible_rows_and_can_scroll_to_the_last_region(int count) =>
        _session.Dispatch(() =>
        {
            var regions = Enumerable.Range(0, count)
                .Select(index => new FirmwareRegion((uint)(0x1000 + index * 16), new byte[] { 42 })).ToArray();
            var window = new PackageDetailsWindow(Preview(regions));
            window.Show();
            try
            {
                var list = window.RegionsList;
                Assert.True(list.IsVisible);
                Assert.False(window.RegionsValue.IsVisible);
                list.BringIntoView();
                window.UpdateLayout();
                Dispatcher.UIThread.RunJobs();

                Assert.Equal(regions.Length, list.Items.Count);
                Assert.Equal("0x00001000 - 0x00001000  (1 bytes)", list.Items[0]);
                Assert.InRange(list.GetRealizedContainers().Count(), 1, 40);

                list.ScrollIntoView(regions.Length - 1);
                window.UpdateLayout();
                Dispatcher.UIThread.RunJobs();

                var last = Assert.IsType<ListBoxItem>(list.ContainerFromIndex(regions.Length - 1));
                var text = Assert.Single(last.GetVisualDescendants().OfType<SelectableTextBlock>());
                Assert.Equal($"0x{regions[^1].Address:X8} - 0x{regions[^1].Address:X8}  (1 bytes)", text.Text);
                Assert.InRange(list.GetRealizedContainers().Count(), 1, 40);
                Assert.True(window.SaveButton.IsEnabled);
            }
            finally
            {
                window.Close();
            }
        }, CancellationToken.None);

    private static Task SaveCompletion(PackageDetailsWindow window)
    {
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        window.SaveButton.PropertyChanged += OnEnabled;
        return completed.Task;

        void OnEnabled(object? sender, AvaloniaPropertyChangedEventArgs change)
        {
            if (change.Property != Control.IsEnabledProperty || !window.SaveButton.IsEnabled)
                return;
            window.SaveButton.PropertyChanged -= OnEnabled;
            completed.TrySetResult();
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public Task Save_button_preserves_the_write_outcome_when_storage_cleanup_fails(
        bool nativeError, bool writeFails) => _session.Dispatch(async () =>
    {
        var directory = Directory.CreateTempSubdirectory();
        var preview = Preview();
        var window = new PackageDetailsWindow(preview);
        var path = Path.Combine(directory.FullName, "selected.suf2");
        var protectedDuringDisposal = false;
        var file = new TestStorageFile(new Uri(path))
        {
            OnDispose = () =>
            {
                protectedDuringDisposal = !window.SaveButton.IsEnabled && !window.CloseButton.IsEnabled;
                if (nativeError)
                    throw new COMException("Test storage cleanup failure.");
                throw new IOException("Test storage cleanup failure.");
            }
        };
        window.Show();
        try
        {
            if (writeFails)
                File.WriteAllBytes(path, [99]);
            Assert.IsType<TestStorageProvider>(window.StorageProvider).Save =
                _ => Task.FromResult<IStorageFile?>(file);
            var completed = SaveCompletion(window);

            window.SaveButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await completed.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.Equal(writeFails ? [99] : preview.Package.Data.ToArray(), File.ReadAllBytes(path));
            Assert.True(file.IsDisposed);
            Assert.True(protectedDuringDisposal);
            Assert.StartsWith(writeFails ? "Package was not saved:" : $"Saved to {path}", window.Status.Text);
            Assert.Contains("File-picker cleanup failed: Test storage cleanup failure.", window.Status.Text);
            Assert.DoesNotContain("Test storage cleanup failure.", window.Status.Text!.Split('\n')[0]);
            if (!writeFails)
                Assert.DoesNotContain("Package was not saved", window.Status.Text);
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
                Assert.True(window.RegionsValue.IsVisible);
                Assert.False(window.RegionsList.IsVisible);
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
    public Task Pending_save_button_picker_blocks_closing_until_selection_or_cancellation(bool cancel) =>
        _session.Dispatch(async () =>
        {
            var directory = Directory.CreateTempSubdirectory();
            var selected = new TaskCompletionSource<IStorageFile?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var preview = Preview();
            var window = new PackageDetailsWindow(preview);
            window.Show();
            var originalStatus = window.Status.Text;
            var path = Path.Combine(directory.FullName, "selected.suf2");
            var file = new TestStorageFile(new Uri(path));
            var pickerCalls = 0;
            try
            {
                Assert.IsType<TestStorageProvider>(window.StorageProvider).Save = _ =>
                {
                    pickerCalls++;
                    return selected.Task;
                };
                var completed = SaveCompletion(window);
                window.SaveButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                try
                {
                    Assert.Equal(1, pickerCalls);
                    Assert.False(completed.IsCompleted);
                    Assert.False(window.SaveButton.IsEnabled);
                    Assert.False(window.CloseButton.IsEnabled);
                    window.Close();
                    Assert.False(file.IsDisposed);
                    Assert.True(window.IsVisible);
                    Assert.Contains("Finish or cancel", window.Status.Text);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => window.SavePackageAsync(path));
                    Assert.Empty(directory.GetFiles());
                }
                finally
                {
                    selected.TrySetResult(cancel ? null : file);
                    await completed.WaitAsync(TimeSpan.FromSeconds(10));
                }
                window.Close();
                Assert.Equal(!cancel, file.IsDisposed);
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

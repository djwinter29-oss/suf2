// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Platform.Storage;

namespace Suf2.App.Tests.Desktop;

internal sealed class TestStorageProvider : IStorageProvider
{
    internal Func<FilePickerOpenOptions, Task<IReadOnlyList<IStorageFile>>> Open { get; set; } =
        _ => throw new NotSupportedException("Test file picker failure.");
    internal Func<FilePickerSaveOptions, Task<IStorageFile?>> Save { get; set; } =
        _ => throw new NotSupportedException("Test file picker failure.");

    public bool CanOpen => true;
    public bool CanSave => true;
    public bool CanPickFolder => false;

    public Task<IReadOnlyList<IStorageFile>> OpenFilePickerAsync(FilePickerOpenOptions options) => Open(options);
    public Task<OpenFilePickerResult> OpenFilePickerWithResultAsync(FilePickerOpenOptions options) =>
        throw new NotSupportedException();
    public Task<IStorageFile?> SaveFilePickerAsync(FilePickerSaveOptions options) => Save(options);
    public Task<SaveFilePickerResult> SaveFilePickerWithResultAsync(FilePickerSaveOptions options) =>
        throw new NotSupportedException();
    public Task<IReadOnlyList<IStorageFolder>> OpenFolderPickerAsync(FolderPickerOpenOptions options) =>
        throw new NotSupportedException();
    public Task<IStorageBookmarkFile?> OpenFileBookmarkAsync(string bookmark) => throw new NotSupportedException();
    public Task<IStorageBookmarkFolder?> OpenFolderBookmarkAsync(string bookmark) => throw new NotSupportedException();
    public Task<IStorageFile?> TryGetFileFromPathAsync(Uri filePath) => throw new NotSupportedException();
    public Task<IStorageFolder?> TryGetFolderFromPathAsync(Uri folderPath) => throw new NotSupportedException();
    public Task<IStorageFolder?> TryGetWellKnownFolderAsync(WellKnownFolder wellKnownFolder) =>
        throw new NotSupportedException();
}

internal sealed class TestStorageFile(Uri path) : IStorageFile
{
    internal bool IsDisposed { get; private set; }
    internal Action? OnDispose { get; init; }

    public string Name => Path.Segments[^1];
    public Uri Path { get; } = path;
    public bool CanBookmark => false;

    public Task<Stream> OpenReadAsync() => throw new NotSupportedException();
    public Task<Stream> OpenWriteAsync() => throw new NotSupportedException();
    public Task<StorageItemProperties> GetBasicPropertiesAsync() => throw new NotSupportedException();
    public Task<string?> SaveBookmarkAsync() => throw new NotSupportedException();
    public Task<IStorageFolder?> GetParentAsync() => throw new NotSupportedException();
    public Task DeleteAsync() => throw new NotSupportedException();
    public Task<IStorageItem?> MoveAsync(IStorageFolder destination) => throw new NotSupportedException();

    public void Dispose()
    {
        IsDisposed = true;
        OnDispose?.Invoke();
    }
}

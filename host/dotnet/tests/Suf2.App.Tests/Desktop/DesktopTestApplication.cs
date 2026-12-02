// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Platform;
using Avalonia.Headless;
using Avalonia.Platform.Storage;
using Suf2.App.Desktop;

namespace Suf2.App.Tests.Desktop;

public static class DesktopTestApplication
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<Suf2Application>().UseHeadless(new AvaloniaHeadlessPlatformOptions())
            .With<IStorageProviderFactory>(new TestStorageProviderFactory());

    private sealed class TestStorageProviderFactory : IStorageProviderFactory
    {
        public IStorageProvider CreateProvider(TopLevel topLevel) => new TestStorageProvider();
    }
}

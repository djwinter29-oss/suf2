// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia.Controls;
using Avalonia.Markup.Xaml;
using Suf2.Desktop.Hosting;

namespace Suf2.Desktop;

internal sealed partial class MainWindow : Window
{
    private readonly LocalDashboardServer _dashboardServer;

    public MainWindow()
    {
        InitializeComponent();
        Title = $"SUF2 {AppVersion.Display}";
        _dashboardServer = new LocalDashboardServer(Path.Combine(AppContext.BaseDirectory, "web"));
        var webView = this.FindControl<NativeWebView>("DashboardWebView")
            ?? throw new InvalidOperationException("The dashboard WebView is missing from the main window.");
        webView.Source = _dashboardServer.Start();
        webView.NavigationCompleted += (_, args) =>
        {
            if (!args.IsSuccess)
                Console.Error.WriteLine("The SUF2 dashboard page could not be loaded.");
        };
    }

    private void InitializeComponent() => AvaloniaXamlLoader.Load(this);

    protected override void OnClosed(EventArgs e)
    {
        _dashboardServer.Dispose();
        base.OnClosed(e);
    }
}

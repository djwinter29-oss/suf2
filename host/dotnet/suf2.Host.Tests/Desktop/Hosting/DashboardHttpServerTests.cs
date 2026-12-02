// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Net;
using Suf2.Desktop.Hosting;
using Xunit;

namespace Suf2.Host.Tests.Desktop.Hosting;

public sealed class DashboardHttpServerTests
{
    [Fact]
    public async Task Serves_files_only_from_the_dashboard_root()
    {
        var webRoot = Path.Combine(Path.GetTempPath(), $"suf2-web-{Guid.NewGuid():N}");
        Directory.CreateDirectory(webRoot);
        await File.WriteAllTextAsync(Path.Combine(webRoot, "index.html"), "<h1>local</h1>");

        try
        {
            using var server = new DashboardHttpServer(webRoot);
            using var client = new HttpClient();
            var address = server.Start();

            using var page = await client.GetAsync(address);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.Equal("<h1>local</h1>", await page.Content.ReadAsStringAsync());

            using var missing = await client.GetAsync(new Uri(address, "../outside.txt"));
            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);

            using var post = await client.PostAsync(address, new StringContent("ignored"));
            Assert.Equal(HttpStatusCode.MethodNotAllowed, post.StatusCode);
        }
        finally
        {
            Directory.Delete(webRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Rejects_paths_with_nul_and_keeps_serving()
    {
        var webRoot = Path.Combine(Path.GetTempPath(), $"suf2-web-{Guid.NewGuid():N}");
        Directory.CreateDirectory(webRoot);
        await File.WriteAllTextAsync(Path.Combine(webRoot, "index.html"), "ok");

        try
        {
            using var server = new DashboardHttpServer(webRoot);
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            var address = server.Start();

            using var bad = await client.GetAsync(new Uri(address, "a%00b"));
            Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
            using var page = await client.GetAsync(address);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        }
        finally
        {
            Directory.Delete(webRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Async_disposal_waits_for_server_and_is_idempotent()
    {
        var webRoot = Path.Combine(Path.GetTempPath(), $"suf2-web-{Guid.NewGuid():N}");
        Directory.CreateDirectory(webRoot);
        await File.WriteAllTextAsync(Path.Combine(webRoot, "index.html"), "ok");
        var server = new DashboardHttpServer(webRoot);
        var address = server.Start();

        try
        {
            await server.DisposeAsync();
            await server.DisposeAsync();
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
            await Assert.ThrowsAnyAsync<HttpRequestException>(() => client.GetAsync(address));
        }
        finally
        {
            server.Dispose();
            Directory.Delete(webRoot, recursive: true);
        }
    }
}

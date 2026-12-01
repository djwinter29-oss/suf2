using System.Net;
using Suf2;
using Xunit;

namespace Suf2.Tests;

public sealed class DashboardServerTests
{
    [Fact]
    public async Task Serves_files_only_from_the_dashboard_root()
    {
        var webRoot = Path.Combine(Path.GetTempPath(), $"suf2-web-{Guid.NewGuid():N}");
        Directory.CreateDirectory(webRoot);
        await File.WriteAllTextAsync(Path.Combine(webRoot, "index.html"), "<h1>local</h1>");

        try
        {
            using var server = new DashboardServer(webRoot);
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
}

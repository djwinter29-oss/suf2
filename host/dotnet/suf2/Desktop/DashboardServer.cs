using System.Net;
using System.Net.Sockets;

namespace Suf2.Desktop;

internal sealed class DashboardServer : IDisposable
{
    private readonly string _webRoot;
    private HttpListener? _listener;
    private CancellationTokenSource? _stop;
    private Task? _serverTask;

    internal DashboardServer(string webRoot)
    {
        _webRoot = Path.GetFullPath(webRoot);
    }

    internal Uri Start()
    {
        if (!File.Exists(Path.Combine(_webRoot, "index.html")))
            throw new FileNotFoundException("The bundled SUF2 dashboard is missing.", _webRoot);

        var listener = StartListener(out var port);
        _listener = listener;
        _stop = new CancellationTokenSource();
        _serverTask = ServeAsync(listener, _stop.Token);
        _ = _serverTask.ContinueWith(
            task => Console.Error.WriteLine($"SUF2 dashboard server failed: {task.Exception?.GetBaseException().Message}"),
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        return new Uri($"http://127.0.0.1:{port}/");
    }

    public void Dispose()
    {
        _stop?.Cancel();
        _listener?.Close();
        _stop?.Dispose();
    }

    private async Task ServeAsync(HttpListener listener, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            HttpListenerContext context;
            try
            {
                context = await listener.GetContextAsync().ConfigureAwait(false);
            }
            catch (HttpListenerException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (HttpListenerException) when (listener.IsListening)
            {
                continue;
            }

            try
            {
                await RespondAsync(context, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // A single bad request or dropped client must not stop the dashboard.
                Console.Error.WriteLine($"SUF2 dashboard request failed: {ex.Message}");
                try { context.Response.Abort(); }
                catch (ObjectDisposedException) { }
            }
        }
    }

    private async Task RespondAsync(HttpListenerContext context, CancellationToken cancellationToken)
    {
        var response = context.Response;
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers[HttpResponseHeader.CacheControl] = "no-store";
        if (context.Request.HttpMethod is not ("GET" or "HEAD"))
        {
            response.StatusCode = (int)HttpStatusCode.MethodNotAllowed;
            response.Close();
            return;
        }

        try
        {
            var requestPath = Uri.UnescapeDataString(context.Request.Url?.AbsolutePath.TrimStart('/') ?? "");
            if (requestPath.Length == 0)
                requestPath = "index.html";
            if (requestPath.Contains('\0'))
            {
                response.StatusCode = (int)HttpStatusCode.BadRequest;
                response.Close();
                return;
            }

            var filePath = Path.GetFullPath(Path.Combine(
                _webRoot, requestPath.Replace('/', Path.DirectorySeparatorChar)));
            var rootPrefix = _webRoot.EndsWith(Path.DirectorySeparatorChar)
                ? _webRoot
                : _webRoot + Path.DirectorySeparatorChar;
            if (!filePath.StartsWith(rootPrefix, PathComparison) || !File.Exists(filePath))
            {
                response.StatusCode = (int)HttpStatusCode.NotFound;
                response.Close();
                return;
            }

            response.ContentType = ContentType(filePath);
            await using var file = File.OpenRead(filePath);
            response.ContentLength64 = file.Length;
            if (context.Request.HttpMethod != "HEAD")
                await file.CopyToAsync(response.OutputStream, cancellationToken).ConfigureAwait(false);
            response.Close();
        }
        catch (UriFormatException)
        {
            response.StatusCode = (int)HttpStatusCode.BadRequest;
            response.Close();
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine($"SUF2 dashboard asset could not be served: {ex.Message}");
            response.StatusCode = (int)HttpStatusCode.InternalServerError;
            response.Close();
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.Error.WriteLine($"SUF2 dashboard asset could not be served: {ex.Message}");
            response.StatusCode = (int)HttpStatusCode.InternalServerError;
            response.Close();
        }
    }

    private static HttpListener StartListener(out int port)
    {
        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var reservation = new TcpListener(IPAddress.Loopback, 0);
            reservation.Start();
            port = ((IPEndPoint)reservation.LocalEndpoint).Port;
            reservation.Stop();

            var listener = new HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            try
            {
                listener.Start();
                return listener;
            }
            catch (HttpListenerException)
            {
                listener.Close();
            }
        }

        throw new IOException("Could not start the local SUF2 dashboard server.");
    }

    private static string ContentType(string filePath) => Path.GetExtension(filePath).ToLowerInvariant() switch
    {
        ".html" => "text/html; charset=utf-8",
        ".js" => "text/javascript; charset=utf-8",
        ".css" => "text/css; charset=utf-8",
        ".svg" => "image/svg+xml",
        _ => "application/octet-stream"
    };

    private static StringComparison PathComparison =>
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
}

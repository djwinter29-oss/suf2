// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Net;
using System.Net.Sockets;

namespace Suf2.Desktop.Hosting;

internal sealed class LocalDashboardServer : IDisposable, IAsyncDisposable
{
    private readonly DashboardAssetResolver _files;
    private HttpListener? _listener;
    private CancellationTokenSource? _stop;
    private Task? _serverTask;

    internal LocalDashboardServer(string webRoot)
    {
        _files = new DashboardAssetResolver(webRoot);
    }

    internal Uri Start()
    {
        if (_listener is not null)
            throw new InvalidOperationException("The dashboard server has already been started.");
        if (!_files.HasIndex)
            throw new FileNotFoundException("The bundled SUF2 dashboard is missing.", _files.Root);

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

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        var stop = Interlocked.Exchange(ref _stop, null);
        if (stop is null)
            return;
        var listener = Interlocked.Exchange(ref _listener, null);
        var serverTask = Interlocked.Exchange(ref _serverTask, null);
        stop.Cancel();
        listener?.Close();
        try
        {
            if (serverTask is not null)
            {
                try
                {
                    await serverTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                }
            }
        }
        finally
        {
            stop.Dispose();
        }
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

            var filePath = _files.Resolve(requestPath);
            if (filePath is null)
            {
                response.StatusCode = (int)HttpStatusCode.NotFound;
                response.Close();
                return;
            }

            response.ContentType = DashboardAssetResolver.ContentType(filePath);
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

}

using System.Net;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.HttpOverrides;

var privatePort = Port("FLUXHEIM_APP_PORT", 5080);
var publicHost = new HostString("localhost", Port("FLUXHEIM_HTTPS_PORT", 8443));

// No launch profile, ambient URL bindings or automatically trusted proxies.
var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
builder.WebHost.UseKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 64 * 1024;
    options.Listen(IPAddress.Loopback, privatePort);
});
builder.Services.AddRouting();

var forwarding = new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedFor |
                       ForwardedHeaders.XForwardedHost |
                       ForwardedHeaders.XForwardedProto,
    ForwardLimit = 1,
    RequireHeaderSymmetry = true
};
forwarding.KnownIPNetworks.Clear();
forwarding.KnownProxies.Clear();
forwarding.KnownProxies.Add(IPAddress.Loopback);
forwarding.AllowedHosts.Add(publicHost.Host);

var app = builder.Build();
app.UseForwardedHeaders(forwarding);
app.Use(async (context, next) =>
{
    // Require the exact public authority, including its non-standard port.
    if (!context.Request.IsHttps || context.Request.Host != publicHost)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }
    await next(context);
});

app.MapGet("/", () => Results.Content(
    "<!doctype html><title>Kestrel</title><h1>ASP.NET Core behind Fluxheim</h1>",
    "text/html"));
app.MapPost("/echo", (Message message) => Results.Ok(message));
app.MapGet("/go", (HttpRequest request) =>
    Results.Redirect(UriHelper.BuildAbsolute(request.Scheme, request.Host, "/")));
// Diagnostic endpoint for this local example, not application authentication.
app.MapGet("/client", (HttpContext context) => new
{
    client = context.Connection.RemoteIpAddress?.ToString(),
    scheme = context.Request.Scheme,
    host = context.Request.Host.Value
});

app.Lifetime.ApplicationStarted.Register(() => Console.WriteLine("Kestrel ready"));
app.Run();

static int Port(string name, int fallback) =>
    Environment.GetEnvironmentVariable(name) is not string value ? fallback :
    int.TryParse(value, out var port) && port is > 0 and <= 65535 ? port :
    throw new ArgumentException($"Expected a TCP port in {name}");

record Message(string Text, int Number);

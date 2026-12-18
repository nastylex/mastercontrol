using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;

if (!OperatingSystem.IsWindows()) { Console.WriteLine("Windows required."); return; }
static bool Private(IPAddress ip) {
    var b = ip.GetAddressBytes();
    return b.Length == 4 && (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168));
}
var addresses = NetworkInterface.GetAllNetworkInterfaces()
    .Where(n => n.OperationalStatus == OperationalStatus.Up)
    .SelectMany(n => n.GetIPProperties().UnicastAddresses)
    .Select(a => a.Address).Where(Private).Distinct().ToArray();
Console.ForegroundColor = ConsoleColor.Red;
Console.WriteLine("AERION | MASTER CONTROL | LEVEL ONE");
Console.ResetColor();
Console.WriteLine("Available private LAN addresses: " + string.Join(", ", addresses.Select(a => a.ToString())));
Console.WriteLine("Enter LAN address to enable Level Two (or leave blank for local only):");
var input = Console.ReadLine();
IPAddress? lan = null;
if (!string.IsNullOrWhiteSpace(input) && (!IPAddress.TryParse(input, out lan) || !addresses.Contains(lan))) {
    Console.WriteLine("Invalid local address."); return;
}
static object Execute(string? command) {
    switch (command) {
        case "status":
            return new { ok = true, message = "Core online", os = Environment.OSVersion.VersionString,
                processors = Environment.ProcessorCount, uptimeSeconds = Environment.TickCount64 / 1000 };
        case "notepad":
        case "calculator":
            var exe = Path.Combine(Environment.SystemDirectory, command == "notepad" ? "notepad.exe" : "calc.exe");
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false });
            return new { ok = true, message = command + " launched" };
        default: return new { ok = false, message = "Unknown command; use status, notepad, calculator." };
    }
}
if (lan is null) {
    while (true) {
        Console.Write("LEVEL ONE > ");
        var line = Console.ReadLine();
        if (line is null || line == "exit") break;
        try { Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(Execute(line))); }
        catch (Exception) { Console.WriteLine("Command failed."); }
    }
    return;
}
using var rsa = RSA.Create(2048);
var req = new CertificateRequest("CN=MasterControl", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var san = new SubjectAlternativeNameBuilder();
san.AddIpAddress(lan);
req.CertificateExtensions.Add(san.Build());
req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(24));
var pin = Convert.ToHexString(SHA256.HashData(cert.RawData));
var pairing = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
var expiry = DateTimeOffset.UtcNow.AddMinutes(5);
var gate = new object();
bool paired = false;
static bool Match(string? a, string b) => a is not null && CryptographicOperations.FixedTimeEquals(
    System.Text.Encoding.UTF8.GetBytes(a), System.Text.Encoding.UTF8.GetBytes(b));
var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(k => {
    k.Limits.MaxRequestBodySize = 4096;
    k.Limits.MaxConcurrentConnections = 8;
    k.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
    k.Listen(lan, 7443, l => { l.Protocols = HttpProtocols.Http1; l.UseHttps(cert); });
});
var app = builder.Build();
app.Use(async (ctx, next) => {
    if (ctx.Connection.RemoteIpAddress is not IPAddress remote || !Private(remote)) { ctx.Response.StatusCode = 403; return; }
    await next(ctx);
});
app.MapPost("/pair", (PairRequest data) => {
    lock (gate) {
        if (paired || DateTimeOffset.UtcNow > expiry || !Match(data.Code, pairing)) return Results.Unauthorized();
        paired = true;
        Console.ForegroundColor = ConsoleColor.Magenta;
        Console.WriteLine("LEVEL TWO | Android peer paired. Stop Core to revoke.");
        Console.ResetColor();
        return Results.Ok(new { token });
    }
});
app.MapPost("/command", (HttpContext ctx, CommandRequest data) => {
    lock (gate) {
        if (!paired || !Match(ctx.Request.Headers.Authorization.ToString(), "Bearer " + token))
            return Results.Unauthorized();
        try { var result = Execute(data.Action); Console.WriteLine("LEVEL TWO | Approved action requested."); return Results.Ok(result); }
        catch (Exception) { return Results.Problem("Command failed."); }
    }
});
Console.WriteLine($"LAN endpoint: https://{lan}:7443");
Console.WriteLine($"Certificate SHA-256: {pin}");
Console.WriteLine($"One-time pairing code (5 minutes): {pairing}");
Console.WriteLine("Share these only with your own phone. Ctrl+C stops Core and revokes access.");
await app.RunAsync();
record PairRequest(string? Code);
record CommandRequest(string? Action);

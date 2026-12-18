using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VeyonMobileAgent;

internal sealed record EnrollmentResult(string DeviceId, string Name, string Token);
internal sealed record AccountIdentityResult(long AccountId, string PublicKey);

internal static class CloudClient
{
    private static readonly HttpClient Http = new(new HttpClientHandler
    {
        AllowAutoRedirect = false
    })
    {
        Timeout = TimeSpan.FromSeconds(20)
    };

    public static async Task<EnrollmentResult> EnrollAsync(Uri server, string code, string name)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(server, "/v1/agents/enroll"))
        {
            Content = JsonContent.Create(new { code, name })
        };
        using var response = await Http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        if (response.StatusCode != HttpStatusCode.Created)
            throw new InvalidOperationException($"Association refusée ({(int)response.StatusCode}).");

        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;
        var device = root.GetProperty("device");
        return new EnrollmentResult(
            device.GetProperty("id").GetString() ?? throw new InvalidDataException("ID PC absent."),
            device.GetProperty("name").GetString() ?? name,
            root.GetProperty("token").GetString() ?? throw new InvalidDataException("Jeton absent."));
    }

    public static async Task<AccountIdentityResult?> GetAccountIdentityKeyAsync(
        Uri server,
        string token,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(server, "/v1/agents/account-identity-key"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await Http.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;
        if (response.StatusCode == HttpStatusCode.Unauthorized)
            throw new InvalidOperationException("L'association de ce PC a été révoquée.");
        response.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var root = document.RootElement;
        if (root.GetProperty("algorithm").GetString() != "ECDSA-P256-SHA256")
            throw new CryptographicException("Algorithme de clé du compte non pris en charge.");
        var accountId = root.GetProperty("accountId").GetInt64();
        var publicKey = root.GetProperty("publicKey").GetString()
            ?? throw new InvalidDataException("Clé publique du compte absente.");
        if (accountId < 1)
            throw new InvalidDataException("Identifiant du compte propriétaire invalide.");
        return new AccountIdentityResult(accountId, publicKey);
    }

    public static async Task RegisterDeviceIdentityKeyAsync(
        Uri server,
        string token,
        string publicKey,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, new Uri(server, "/v1/agents/identity-key"))
        {
            Content = JsonContent.Create(new { publicKey })
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await Http.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
            throw new InvalidOperationException("L'association de ce PC a été révoquée.");
        if (response.StatusCode == HttpStatusCode.Conflict)
            throw new CryptographicException("Une autre identité est déjà enregistrée pour ce PC.");
        response.EnsureSuccessStatusCode();
    }

    public static async Task HeartbeatAsync(Uri server, string token, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(server, "/v1/agents/heartbeat"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await Http.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
            throw new InvalidOperationException("L'association de ce PC a été révoquée.");
        response.EnsureSuccessStatusCode();
    }

    public static async Task ConnectRelayAsync(
        Uri server,
        string deviceId,
        string token,
        CancellationToken cancellationToken)
    {
        var relayUri = new Uri(server, $"/v1/devices/{Uri.EscapeDataString(deviceId)}/relay");
        var builder = new UriBuilder(relayUri)
        {
            Scheme = "wss",
            Port = relayUri.IsDefaultPort ? -1 : relayUri.Port
        };
        using var socket = new ClientWebSocket();
        socket.Options.SetRequestHeader("Authorization", "Bearer " + token);
        await socket.ConnectAsync(builder.Uri, cancellationToken);

        var buffer = new byte[4096];
        while (socket.State == WebSocketState.Open && !cancellationToken.IsCancellationRequested)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(), cancellationToken);
            if (result.MessageType == WebSocketMessageType.Close)
                break;

            await socket.CloseAsync(
                WebSocketCloseStatus.PolicyViolation,
                "Control protocol is not enabled yet",
                CancellationToken.None);
            break;
        }
    }
}

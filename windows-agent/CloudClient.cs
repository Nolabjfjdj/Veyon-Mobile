using System.Buffers.Binary;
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
    private sealed class CaptureStream : IAsyncDisposable
    {
        private readonly CancellationTokenSource cancellation;
        public Task Completion { get; }

        public CaptureStream(Func<CancellationToken, Task> run, CancellationToken parent)
        {
            cancellation = CancellationTokenSource.CreateLinkedTokenSource(parent);
            Completion = run(cancellation.Token);
        }

        public async ValueTask DisposeAsync()
        {
            cancellation.Cancel();
            try { await Completion; }
            catch (OperationCanceledException) { }
            catch { }
            cancellation.Dispose();
        }
    }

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
        AgentConfig config,
        string token,
        CancellationToken cancellationToken)
    {
        if (config.OwnerAccountId < 1 || string.IsNullOrWhiteSpace(config.AccountIdentityPublicKey))
            throw new InvalidOperationException("La clé d'identité du compte propriétaire n'est pas encore disponible.");

        var relayUri = new Uri(server, $"/v1/devices/{Uri.EscapeDataString(config.DeviceId)}/relay");
        var builder = new UriBuilder(relayUri)
        {
            Scheme = "wss",
            Port = relayUri.IsDefaultPort ? -1 : relayUri.Port
        };

        using var accountIdentity = AgentIdentityStore.ImportPublicKey(config.AccountIdentityPublicKey);
        using var agentIdentity = AgentIdentityStore.OpenPrivateKey(config);
        using var socket = new ClientWebSocket();
        socket.Options.SetRequestHeader("Authorization", "Bearer " + token);
        await socket.ConnectAsync(builder.Uri, cancellationToken);

        var sessions = new Dictionary<string, AgentHandshakeState>(StringComparer.Ordinal);
        var sessionLastActivity = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        var confirmedSessions = new HashSet<string>(StringComparer.Ordinal);
        var captureTasks = new Dictionary<string, CaptureStream>(StringComparer.Ordinal);
        using var sendLock = new SemaphoreSlim(1, 1);
        try
        {
            while (socket.State == WebSocketState.Open && !cancellationToken.IsCancellationRequested)
            {
                var incoming = await ReceiveRelayMessageAsync(socket, cancellationToken);
                if (incoming is null)
                    break;

                var (messageType, data) = incoming.Value;
                try
                {
                    if (messageType != WebSocketMessageType.Binary)
                        throw new InvalidDataException("Le relais n'accepte que des messages binaires.");

                    if (data.Length >= 2 && data[0] == 0x01 && data[1] == 0x01)
                    {
                        var expiry = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(30);
                        foreach (var staleKey in sessionLastActivity.Where(pair => pair.Value < expiry && (!captureTasks.TryGetValue(pair.Key, out var capture) || capture.Completion.IsCompleted)).Select(pair => pair.Key).ToArray())
                        {
                            if (captureTasks.Remove(staleKey, out var staleCapture))
                                await staleCapture.DisposeAsync();
                            sessions[staleKey].Dispose();
                            sessions.Remove(staleKey);
                            sessionLastActivity.Remove(staleKey);
                            confirmedSessions.Remove(staleKey);
                        }

                        if (sessions.Count >= 4)
                            throw new InvalidOperationException("La limite de quatre sessions mobiles est atteinte.");
                        if (data.Length < 62)
                            throw new InvalidDataException("Hello mobile incomplet.");

                        var sessionKey = Convert.ToHexString(data[46..62]);
                        if (sessions.ContainsKey(sessionKey))
                            throw new CryptographicException("Une session utilise déjà cet identifiant.");

                        var handshake = RelayHandshake.AcceptMobileHello(
                            data,
                            config.OwnerAccountId,
                            config.DeviceId,
                            accountIdentity,
                            agentIdentity);
                        sessions.Add(sessionKey, handshake);
                        sessionLastActivity[sessionKey] = DateTimeOffset.UtcNow;
                        try
                        {
                            await socket.SendAsync(
                                handshake.Response.AsMemory(),
                                WebSocketMessageType.Binary,
                                true,
                                cancellationToken);
                        }
                        catch
                        {
                            sessions.Remove(sessionKey);
                            sessionLastActivity.Remove(sessionKey);
                            handshake.Dispose();
                            throw;
                        }
                        continue;
                    }

                    if (data.Length < SecureFrameCodec.HeaderBytes + SecureFrameCodec.TagBytes ||
                        data[0] != 0x01)
                        throw new InvalidDataException("Frame de relais invalide.");

                    var key = Convert.ToHexString(data[2..18]);
                    if (!sessions.TryGetValue(key, out var state))
                        throw new CryptographicException("Frame reçu pour une session inconnue.");

                    if (!confirmedSessions.Contains(key))
                    {
                        RelayHandshake.VerifyKeyConfirmation(
                            state.Codec, data, 0x01, state.TranscriptHash);
                        sessionLastActivity[key] = DateTimeOffset.UtcNow;

                        var confirmation = RelayHandshake.CreateKeyConfirmation(
                            state.Codec, 0x02, state.TranscriptHash);
                        try
                        {
                            await SendRelayFrameAsync(socket, confirmation, sendLock, cancellationToken);
                            confirmedSessions.Add(key);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(confirmation);
                        }
                        continue;
                    }

                    var command = state.Codec.Decrypt(data);
                    try
                    {
                        if (command.Type != 0x10 || command.Payload.Length != 1)
                            throw new InvalidDataException("Commande de relais inconnue.");
                        if (command.Payload[0] == 0x01)
                        {
                            if (captureTasks.TryGetValue(key, out var existing) && existing.Completion.IsCompleted)
                            {
                                captureTasks.Remove(key);
                                await existing.DisposeAsync();
                            }
                            if (!captureTasks.ContainsKey(key))
                                captureTasks.Add(key, new CaptureStream(
                                    token => RunScreenStreamAsync(socket, state, sendLock, token),
                                    cancellationToken));
                        }
                        else if (command.Payload[0] == 0x00)
                        {
                            if (captureTasks.Remove(key, out var capture))
                                await capture.DisposeAsync();
                        }
                        else
                        {
                            throw new InvalidDataException("Commande de capture invalide.");
                        }
                        sessionLastActivity[key] = DateTimeOffset.UtcNow;
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(command.Payload);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(data);
                }
            }
        }
        finally
        {
            foreach (var capture in captureTasks.Values)
                await capture.DisposeAsync();
            captureTasks.Clear();
            foreach (var session in sessions.Values)
                session.Dispose();
            sessions.Clear();
            sessionLastActivity.Clear();
            confirmedSessions.Clear();
        }
    }

    private static async Task RunScreenStreamAsync(
        ClientWebSocket socket,
        AgentHandshakeState state,
        SemaphoreSlim sendLock,
        CancellationToken cancellationToken)
    {
        try
        {
            using var process = InteractiveDesktopProcess.Start();
            var stream = process.Output;
            var lengthBytes = new byte[4];
            while (!cancellationToken.IsCancellationRequested)
            {
                await stream.ReadExactlyAsync(lengthBytes, cancellationToken);
                var length = BinaryPrimitives.ReadUInt32BigEndian(lengthBytes);
                if (length is < ScreenFramePayload.HeaderBytes + 4 or > SecureFrameCodec.MaximumPlaintextBytes)
                    throw new InvalidDataException("Taille de capture invalide.");

                var payload = new byte[checked((int)length)];
                try
                {
                    await stream.ReadExactlyAsync(payload, cancellationToken);
                    _ = ScreenFramePayload.Parse(payload);
                    var encrypted = state.Codec.Encrypt(0x12, payload);
                    try
                    {
                        await SendRelayFrameAsync(socket, encrypted, sendLock, cancellationToken);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(encrypted);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(payload);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private static async Task SendRelayFrameAsync(
        ClientWebSocket socket,
        byte[] frame,
        SemaphoreSlim sendLock,
        CancellationToken cancellationToken)
    {
        await sendLock.WaitAsync(cancellationToken);
        try
        {
            if (socket.State != WebSocketState.Open)
                throw new WebSocketException("Le relais n'est plus connecté.");
            await socket.SendAsync(frame.AsMemory(), WebSocketMessageType.Binary, true, cancellationToken);
        }
        finally
        {
            sendLock.Release();
        }
    }

    private static async Task<(WebSocketMessageType Type, byte[] Data)?> ReceiveRelayMessageAsync(
        ClientWebSocket socket,
        CancellationToken cancellationToken)
    {
        using var message = new MemoryStream();
        var buffer = new byte[8192];
        WebSocketMessageType? messageType = null;

        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(), cancellationToken);
            if (result.MessageType == WebSocketMessageType.Close)
                return null;

            if (messageType is not null && messageType != result.MessageType)
                throw new InvalidDataException("Type de message WebSocket incohérent.");

            messageType = result.MessageType;
            if (message.Length + result.Count > SecureFrameCodec.MaximumRelayFrameBytes)
                throw new InvalidDataException("Message du relais trop volumineux.");

            message.Write(buffer, 0, result.Count);
            if (result.EndOfMessage)
                break;
        }

        return (messageType ?? WebSocketMessageType.Binary, message.ToArray());
    }
}

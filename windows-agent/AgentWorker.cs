using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace VeyonMobileAgent;

internal sealed class AgentWorker(
    ILogger<AgentWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var config = AgentConfigStore.Load();
        AgentIdentityStore.Ensure(config);
        AgentConfigStore.Save(config);

        var server = new Uri(config.Server, UriKind.Absolute);
        var token = AgentConfigStore.UnprotectToken(config.ProtectedToken);

        var identityTask = RunIdentityRegistrationLoopAsync(server, token, config.IdentityPublicKey, stoppingToken);
        var heartbeatTask = RunHeartbeatLoopAsync(server, token, stoppingToken);
        var relayTask = RunRelayLoopAsync(server, config.DeviceId, token, stoppingToken);

        await Task.WhenAll(identityTask, heartbeatTask, relayTask);
    }

    private async Task RunIdentityRegistrationLoopAsync(
        Uri server,
        string token,
        string publicKey,
        CancellationToken cancellationToken)
    {
        var delay = TimeSpan.FromSeconds(5);
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await CloudClient.RegisterDeviceIdentityKeyAsync(server, token, publicKey, cancellationToken);
                logger.LogInformation("Clé publique d'identité enregistrée auprès du cloud.");
                return;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogWarning("Enregistrement de la clé d'identité impossible : {Message}", exception.Message);
            }

            try
            {
                await Task.Delay(delay, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 300));
        }
    }

    private async Task RunHeartbeatLoopAsync(Uri server, string token, CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(15));
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await CloudClient.HeartbeatAsync(server, token, cancellationToken);
                logger.LogInformation("Heartbeat envoyé.");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogWarning("Heartbeat impossible : {Message}", exception.Message);
            }

            try
            {
                if (!await timer.WaitForNextTickAsync(cancellationToken)) break;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private async Task RunRelayLoopAsync(Uri server, string deviceId, string token, CancellationToken cancellationToken)
    {
        var delay = TimeSpan.FromSeconds(5);
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await CloudClient.ConnectRelayAsync(server, deviceId, token, cancellationToken);
                delay = TimeSpan.FromSeconds(5);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogWarning("Connexion au relais impossible : {Message}", exception.Message);
            }

            try
            {
                await Task.Delay(delay, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 60));
        }
    }
}

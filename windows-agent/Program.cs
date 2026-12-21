using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using VeyonMobileAgent;

internal static class Program
{
    private const string ServiceName = "VeyonMobileAgent";

    private static async Task<int> Main(string[] args)
    {
        try
        {
            if (args.Length == 0 || args[0].Equals("help", StringComparison.OrdinalIgnoreCase))
            {
                PrintHelp();
                return 0;
            }

            switch (args[0].ToLowerInvariant())
            {
                case "enroll":
                    return await EnrollAsync(args[1..]);
                case "protocol-self-test":
                    return ProtocolSelfTest.Run();
                case "desktop-host":
                    return await RunDesktopHostAsync();
                case "install":
                    AgentConfigStore.Load();
                    var executable = Environment.ProcessPath
                        ?? throw new InvalidOperationException("Chemin de l'exécutable introuvable.");
                    return RunSc("create", ServiceName, "binPath=", $"\"{executable}\" run", "start=", "auto")
                        && RunSc("description", ServiceName, "Veyon-Mobile outbound Windows agent")
                        ? 0 : 1;
                case "uninstall":
                    RunSc("stop", ServiceName);
                    return RunSc("delete", ServiceName) ? 0 : 1;
                case "run":
                    using (var host = Host.CreateDefaultBuilder(args[1..])
                        .UseWindowsService(options => options.ServiceName = ServiceName)
                        .ConfigureServices(services => services.AddHostedService<AgentWorker>())
                        .Build())
                    {
                        await host.RunAsync();
                    }
                    return 0;
                default:
                    PrintHelp();
                    return 2;
            }
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception.Message);
            return 1;
        }
    }

    private static async Task<int> RunDesktopHostAsync()
    {
        using var cancellation = new CancellationTokenSource();
        Console.CancelKeyPress += (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cancellation.Cancel();
        };

        try
        {
            return await DesktopCaptureHost.RunAsync(cancellation.Token);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            return 0;
        }
    }

    private static async Task<int> EnrollAsync(string[] args)
    {
        var options = ParseOptions(args);
        if (!options.TryGetValue("server", out var server) ||
            !options.TryGetValue("code", out var code) ||
            !options.TryGetValue("name", out var name))
        {
            PrintHelp();
            return 2;
        }

        if (!Uri.TryCreate(server, UriKind.Absolute, out var serverUri) ||
            serverUri.Scheme != Uri.UriSchemeHttps ||
            !string.IsNullOrEmpty(serverUri.UserInfo) ||
            !string.IsNullOrEmpty(serverUri.Query) ||
            !string.IsNullOrEmpty(serverUri.Fragment) ||
            serverUri.AbsolutePath != "/" ||
            !System.Text.RegularExpressions.Regex.IsMatch(code, "^[0-9]{8}$") ||
            string.IsNullOrWhiteSpace(name) || name.Length > 80)
        {
            throw new ArgumentException("Server HTTPS, code à 8 chiffres ou nom invalide.");
        }

        var enrolled = await CloudClient.EnrollAsync(serverUri, code, name);
        AgentConfigStore.Save(new AgentConfig
        {
            Server = serverUri.ToString().TrimEnd('/'),
            DeviceId = enrolled.DeviceId,
            DeviceName = enrolled.Name,
            ProtectedToken = AgentConfigStore.ProtectToken(enrolled.Token)
        });

        Console.WriteLine($"PC associé : {enrolled.Name} ({enrolled.DeviceId})");
        Console.WriteLine("Jeton protégé avec DPAPI (portée machine).");
        Console.WriteLine("Installe ensuite le service depuis un terminal administrateur : VeyonMobileAgent.exe install");
        return 0;
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < args.Length; index += 2)
        {
            if (index + 1 >= args.Length || !args[index].StartsWith("--", StringComparison.Ordinal))
                throw new ArgumentException("Options invalides.");
            values[args[index][2..]] = args[index + 1];
        }
        return values;
    }

    private static bool RunSc(params string[] arguments)
    {
        var startInfo = new ProcessStartInfo("sc.exe")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var argument in arguments) startInfo.ArgumentList.Add(argument);
        using var command = Process.Start(startInfo);
        if (command is null) return false;
        var output = command.StandardOutput.ReadToEnd();
        var error = command.StandardError.ReadToEnd();
        command.WaitForExit();
        if (command.ExitCode != 0) Console.Error.WriteLine(string.IsNullOrWhiteSpace(error) ? output : error);
        return command.ExitCode == 0;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("Veyon-Mobile Windows Agent");
        Console.WriteLine("  enroll --server https://worker.example.workers.dev --code 12345678 --name \"Salle 01\"");
        Console.WriteLine("  protocol-self-test");
        Console.WriteLine("  desktop-host (à lancer dans la session Windows interactive)");
        Console.WriteLine("  install");
        Console.WriteLine("  uninstall");
        Console.WriteLine("  run");
    }
}

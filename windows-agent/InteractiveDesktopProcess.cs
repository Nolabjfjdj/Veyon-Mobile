using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace VeyonMobileAgent;

internal sealed class InteractiveDesktopProcess : IDisposable
{
    private const uint TokenAllAccess = 0x000F01FF;
    private const uint HandleFlagInherit = 0x00000001;
    private const uint StartfUseStdHandles = 0x00000100;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint CreateNoWindow = 0x08000000;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;

    private readonly SafeFileHandle _readHandle;
    private readonly IntPtr _processHandle;
    private readonly IntPtr _threadHandle;
    private bool _disposed;

    public Stream Output { get; }

    private InteractiveDesktopProcess(SafeFileHandle readHandle, IntPtr processHandle, IntPtr threadHandle)
    {
        _readHandle = readHandle;
        _processHandle = processHandle;
        _threadHandle = threadHandle;
        Output = new FileStream(readHandle, FileAccess.Read, 8192, true);
    }

    public static InteractiveDesktopProcess Start()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows uniquement.");

        var sessionId = WTSGetActiveConsoleSessionId();
        if (sessionId == 0xFFFFFFFF || !WTSQueryUserToken(sessionId, out var userToken))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Aucune session Windows interactive active.");

        using (userToken)
        {
            if (!DuplicateTokenEx(userToken, TokenAllAccess, IntPtr.Zero,
                    SecurityImpersonation, TokenPrimary, out var primaryToken))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Impossible de préparer le jeton de session.");
            using (primaryToken)
            {
                if (!CreateEnvironmentBlock(out var environment, primaryToken, false))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Impossible de créer l'environnement utilisateur.");
                try
                {
                    return StartProcess(primaryToken, environment);
                }
                finally
                {
                    DestroyEnvironmentBlock(environment);
                }
            }
        }
    }

    private static InteractiveDesktopProcess StartProcess(SafeAccessTokenHandle token, IntPtr environment)
    {
        var security = new SecurityAttributes
        {
            Length = Marshal.SizeOf<SecurityAttributes>(),
            InheritHandle = true
        };
        if (!CreatePipe(out var read, out var write, ref security, 0))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Impossible de créer le canal de capture.");

        var readHandle = new SafeFileHandle(read, true);
        try
        {
            if (!SetHandleInformation(read, HandleFlagInherit, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Impossible de sécuriser le canal de capture.");

            var executable = Environment.ProcessPath
                ?? throw new InvalidOperationException("Chemin de l'agent introuvable.");
            var commandLine = new StringBuilder($"\\\"{executable}\\\" desktop-host");
            var startup = new StartupInfo
            {
                Size = Marshal.SizeOf<StartupInfo>(),
                Flags = StartfUseStdHandles,
                Desktop = "winsta0\\default",
                StandardInput = GetStdHandle(-10),
                StandardOutput = write,
                StandardError = write
            };

            if (!CreateProcessAsUser(token, executable, commandLine, IntPtr.Zero, IntPtr.Zero,
                    true, CreateUnicodeEnvironment | CreateNoWindow, environment,
                    Path.GetDirectoryName(executable), ref startup, out var process))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Impossible de lancer la capture dans la session utilisateur.");

            CloseHandle(write);
            return new InteractiveDesktopProcess(readHandle, process.Process, process.Thread);
        }
        catch
        {
            CloseHandle(write);
            readHandle.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Output.Dispose();
        if (_processHandle != IntPtr.Zero)
        {
            TerminateProcess(_processHandle, 0);
            WaitForSingleObject(_processHandle, 3000);
            CloseHandle(_processHandle);
        }
        if (_threadHandle != IntPtr.Zero) CloseHandle(_threadHandle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string? Reserved;
        public string? Desktop;
        public string? Title;
        public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute;
        public uint Flags;
        public short ShowWindow;
        public short Reserved2;
        public IntPtr Reserved2Pointer;
        public IntPtr StandardInput;
        public IntPtr StandardOutput;
        public IntPtr StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process;
        public IntPtr Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CreatePipe(out IntPtr readPipe, out IntPtr writePipe,
        ref SecurityAttributes attributes, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int standardHandle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUser(SafeAccessTokenHandle token, string applicationName,
        StringBuilder commandLine, IntPtr processAttributes, IntPtr threadAttributes,
        bool inheritHandles, uint creationFlags, IntPtr environment, string? currentDirectory,
        ref StartupInfo startupInfo, out ProcessInformation processInformation);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out SafeAccessTokenHandle token);

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle existingToken, uint desiredAccess,
        IntPtr tokenAttributes, int impersonationLevel, int tokenType, out SafeAccessTokenHandle newToken);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, SafeAccessTokenHandle token, bool inherit);

    [DllImport("userenv.dll")]
    private static extern bool DestroyEnvironmentBlock(IntPtr environment);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}

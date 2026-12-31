#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Takes the agent's package through its whole life on this machine: refusals, install, repair, upgrade, interruption and
    removal (P4.4b1, PK-3 to PK-23).

.DESCRIPTION
    Needs no server: the agent is given a host name that does not exist, and never enrolls. It installs services as
    LocalSystem and makes a local account for a moment. Run it only on a machine that is thrown away or restored
    afterwards. It refuses to start unless OWNRMM_PROOF_MACHINE is 1, or if there is anything of OwnRMM on the machine.

.PARAMETER Package
    A package of build.ps1.

.PARAMETER Newer
    One with a higher version.

.PARAMETER Only
    Runs only the cases whose names match one of these patterns. Each case starts from nothing.
#>
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [Parameter(Mandatory = $true)][string]$Newer,
    [string]$Work = 'C:\OwnRMMLifecycle',
    [string[]]$Only = '*'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:OWNRMM_PROOF_MACHINE -ne '1') { throw 'This changes the machine. Set OWNRMM_PROOF_MACHINE=1 on a disposable machine to go on.' }
$program = "$env:ProgramFiles\OwnRMM"
$exe = "$program\ownrmm-agent.exe"
$state = "$env:ProgramData\OwnRMM"
$fixed = "$state\enroll.input"
$source = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\OwnRMM'
$upgrade = '{870CF0AA-9599-4626-90F3-B62EA66927A6}'
$serverHost = 'agent.lifecycle.invalid'
# The unsigned scripts that installed the agent before there was a package. PCs that have such an agent are taken over.
$oldScripts = $(if (Test-Path "$PSScriptRoot\old-scripts") { "$PSScriptRoot\old-scripts" } else { $PSScriptRoot })
foreach ($path in $program, $state, $Work) { if (Test-Path -LiteralPath $path) { throw "$path is there already. Start from a clean machine." } }
if (Get-Service OwnRMMAgent -ErrorAction SilentlyContinue) { throw 'The service is there already.' }

Add-Type -Path "$PSScriptRoot\Msi.cs"
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading;
public sealed class Setup
{
    delegate int Handler(IntPtr context, uint type, IntPtr message);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiInstallProductW(string package, string line);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiConfigureProductExW(string product, int level, int state, string line);
    [DllImport("msi.dll")] static extern int MsiSetInternalUI(int level, IntPtr window);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern int MsiEnableLogW(int mode, string file, int attributes);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern IntPtr MsiSetExternalUIW(Handler handler, int filter, IntPtr context);
    Thread thread; Handler keep; volatile bool cancel; int result = -1;
    System.IO.FileStream held;
    // Installs a package or, with remove, removes a product, and can be cancelled as a person does it in the window.
    public static Setup Start(string what, string line, bool remove, string log)
    {
        return StartWatching(what, line, remove, log, null, null);
    }
    // Same as Start, and when watchPath's SHA-256 equals watchHash during Windows Installer callbacks (e.g. inside
    // InstallFiles), opens watchPath with FileShare.Read (blocking deletion/rename) and cancels immediately (Q-246).
    public static Setup StartWatching(string what, string line, bool remove, string log, string watchPath, string watchHash)
    {
        Setup s = new Setup();
        s.thread = new Thread(delegate()
        {
            s.keep = delegate(IntPtr c, uint t, IntPtr m)
            {
                if (!s.cancel && watchPath != null && watchHash != null && s.held == null)
                {
                    try
                    {
                        using (System.IO.FileStream probe = new System.IO.FileStream(watchPath, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite | System.IO.FileShare.Delete))
                        using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                        {
                            string got = BitConverter.ToString(sha.ComputeHash(probe)).Replace("-", "").ToLowerInvariant();
                            if (got == watchHash)
                            {
                                s.held = new System.IO.FileStream(watchPath, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.Read);
                                s.cancel = true;
                            }
                        }
                    }
                    catch (Exception) { }
                }
                return s.cancel ? 2 : 0;
            };
            MsiSetInternalUI(2, IntPtr.Zero);
            MsiEnableLogW(0x3FFF, log, 0);
            MsiSetExternalUIW(s.keep, 0x1F7F, IntPtr.Zero);
            s.result = remove ? MsiConfigureProductExW(what, 0, 2, line) : MsiInstallProductW(what, line);
            MsiSetExternalUIW(null, 0, IntPtr.Zero);
            MsiEnableLogW(0, null, 0);
        });
        s.thread.Start();
        return s;
    }
    public void Cancel() { cancel = true; }
    public bool Ended { get { return !thread.IsAlive; } }
    public bool Held { get { return held != null; } }
    public void ReleaseHold() { if (held != null) { held.Dispose(); held = null; } }
    public int Wait() { if (!thread.Join(300000)) { throw new TimeoutException("The installation did not end."); } return result; }
}
// The clock that nobody can set (UP-17).
public static class Awake
{
    [DllImport("kernel32.dll")] static extern bool QueryUnbiasedInterruptTime(out ulong ticks);
    public static ulong Milliseconds() { ulong t; QueryUnbiasedInterruptTime(out t); return t / 10000; }
}
// A process of another account. Windows Installer looks at the process that asks, not at the thread.
public static class AsUser
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Startup { public int Size; public string Reserved, Desktop, Title; public int X, Y, Width, Height, Columns, Rows, Fill, Flags; public short Show, More; public IntPtr Extra, In, Out, Error; }
    [StructLayout(LayoutKind.Sequential)] struct Started { public IntPtr Process, Thread; public int ProcessId, ThreadId; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessWithLogonW(string user, string domain, string password, int logon, string program, System.Text.StringBuilder line, int flags, IntPtr environment, string folder, ref Startup startup, out Started started);
    [DllImport("kernel32.dll")] static extern int WaitForSingleObject(IntPtr handle, int milliseconds);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr process, out int code);
    [DllImport("kernel32.dll")] static extern int GetCurrentThreadId();
    [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(int thread);
    [DllImport("user32.dll", SetLastError = true)] static extern bool SetUserObjectSecurity(IntPtr item, ref int what, byte[] descriptor);

    // Without a desktop it may use, a program of another account does not start.
    static void Share(IntPtr item, string list)
    {
        System.Security.AccessControl.RawSecurityDescriptor d = new System.Security.AccessControl.RawSecurityDescriptor(list);
        byte[] bytes = new byte[d.BinaryLength];
        d.GetBinaryForm(bytes, 0);
        int what = 4;
        if (!SetUserObjectSecurity(item, ref what, bytes)) { throw new System.ComponentModel.Win32Exception(); }
    }

    public static int Run(string user, string password, string line)
    {
        Share(GetProcessWindowStation(), "D:(A;;0xF037F;;;WD)");
        Share(GetThreadDesktop(GetCurrentThreadId()), "D:(A;;0xF01FF;;;WD)");
        Startup startup = new Startup();
        startup.Size = Marshal.SizeOf(typeof(Startup));
        Started started;
        if (!CreateProcessWithLogonW(user, ".", password, 1, null, new System.Text.StringBuilder(line), 0x08000000, IntPtr.Zero, "C:\\", ref startup, out started)) { throw new System.ComponentModel.Win32Exception(); }
        if (WaitForSingleObject(started.Process, 120000) != 0) { throw new TimeoutException("The user's program did not end."); }
        int code;
        GetExitCodeProcess(started.Process, out code);
        return code;
    }
}
// A virus scanner, a backup or an indexer that opens every file it finds again and again and keeps each for a moment, on a
// PC with no processor time left. It may open what only SYSTEM may read, as such programs do. The computing threads sleep
// for a moment now and then, as every program does: without that Windows gives others of the same priority nothing for minutes.
public sealed class Busy : IDisposable
{
    [StructLayout(LayoutKind.Sequential, Pack = 4)] struct Privilege { public int Count; public long Id; public int Attributes; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string path, uint access, System.IO.FileShare share, IntPtr security, int how, int flags, IntPtr template);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool ImpersonateSelf(int level);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenThreadToken(IntPtr thread, int access, bool self, out IntPtr token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool LookupPrivilegeValueW(string system, string name, out long id);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool all, ref Privilege to, int length, IntPtr old, IntPtr needed);
    volatile bool stop; readonly System.Collections.Generic.List<Thread> threads = new System.Collections.Generic.List<Thread>();
    readonly System.Collections.Generic.Dictionary<string, int> opened = new System.Collections.Generic.Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
    public Busy(string[] folders, System.IO.FileShare share, int milliseconds)
    {
        System.Collections.Generic.Dictionary<string, bool> initial = new System.Collections.Generic.Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        System.Collections.Generic.List<string> existing = new System.Collections.Generic.List<string>();
        foreach (string folder in folders) { Find(folder, existing); }
        foreach (string file in existing) { initial[file] = true; }
        for (int i = 0; i < 4; i++) { int part = i; Run(delegate { Allow(); Scan(folders, share, milliseconds, part); }, ThreadPriority.Normal); }
        Run(delegate { Allow(); WatchNew(folders, share, milliseconds, initial); }, ThreadPriority.AboveNormal);
        for (int i = 0; i < Environment.ProcessorCount * 2; i++) { Run(delegate { while (!stop) { DateTime until = DateTime.UtcNow.AddMilliseconds(40); while (DateTime.UtcNow < until) { } Thread.Sleep(1); } }, ThreadPriority.Normal); }
    }
    void Run(ThreadStart what, ThreadPriority priority) { Thread t = new Thread(what); t.IsBackground = true; t.Priority = priority; threads.Add(t); t.Start(); }
    // Turns on the right of a backup program, for this thread alone: the cases go on without it.
    static void Allow()
    {
        IntPtr token; Privilege p = new Privilege(); p.Count = 1; p.Attributes = 2;
        if (!ImpersonateSelf(2) || !OpenThreadToken(GetCurrentThread(), 0x28, true, out token)) { return; }
        if (LookupPrivilegeValueW(null, "SeBackupPrivilege", out p.Id)) { AdjustTokenPrivileges(token, false, ref p, 0, IntPtr.Zero, IntPtr.Zero); }
        CloseHandle(token);
    }
    void Hold(int milliseconds)
    {
        DateTime until = DateTime.UtcNow.AddMilliseconds(milliseconds);
        while (!stop && DateTime.UtcNow < until) { Thread.Sleep(10); }
    }
    // Opens each newly-created file once (like an on-access real-time scanner) so short-lived files such as
    // program\removal\ownrmm-agent.exe are contended deterministically without starving deletion in a tight loop (Q-169).
    void WatchNew(string[] folders, System.IO.FileShare share, int milliseconds, System.Collections.Generic.Dictionary<string, bool> seen)
    {
        while (!stop)
        {
            bool openedAny = false;
            System.Collections.Generic.List<string> files = new System.Collections.Generic.List<string>();
            foreach (string folder in folders) { Find(folder, files); }
            foreach (string file in files)
            {
                if (stop) { break; }
                if (seen.ContainsKey(file)) { continue; }
                using (Microsoft.Win32.SafeHandles.SafeFileHandle handle = CreateFileW(file, 0x80000000, share, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
                {
                    if (handle.IsInvalid) { continue; }
                    seen[file] = true;
                    lock (opened) { int n; opened.TryGetValue(file, out n); opened[file] = n + 1; }
                    openedAny = true;
                    Hold(milliseconds);
                }
                // Re-enumerate from folders[0] ($program) next so newly-created files there are not queued behind state temps.
                break;
            }
            if (!openedAny) { Thread.Sleep(10); }
        }
    }
    // One file after the other by name, from the beginning again after the last. Each thread begins at another part, and looks
    // what is there before each file, so that one that is there for a moment only is found too.
    void Scan(string[] folders, System.IO.FileShare share, int milliseconds, int part)
    {
        string last = null;
        while (!stop)
        {
            System.Collections.Generic.List<string> files = new System.Collections.Generic.List<string>();
            foreach (string folder in folders) { Find(folder, files); }
            files.Sort(StringComparer.OrdinalIgnoreCase);
            if (files.Count == 0) { Thread.Sleep(1); continue; }
            int next = last == null ? files.Count * part / 4 : files.FindIndex(delegate(string f) { return StringComparer.OrdinalIgnoreCase.Compare(f, last) > 0; });
            last = files[next < 0 ? 0 : next];
            using (Microsoft.Win32.SafeHandles.SafeFileHandle handle = CreateFileW(last, 0x80000000, share, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
            {
                if (handle.IsInvalid) { continue; }
                lock (opened) { int n; opened.TryGetValue(last, out n); opened[last] = n + 1; }
                Thread.Sleep(milliseconds);
            }
        }
    }
    static void Find(string folder, System.Collections.Generic.List<string> files)
    {
        string[] inside;
        try { files.AddRange(System.IO.Directory.GetFiles(folder)); inside = System.IO.Directory.GetDirectories(folder); } catch (Exception) { return; }
        foreach (string next in inside) { Find(next, files); }
    }
    // What was opened, each once.
    public string[] Files() { lock (opened) { string[] names = new string[opened.Count]; opened.Keys.CopyTo(names, 0); return names; } }
    public void Dispose() { stop = true; foreach (Thread t in threads) { t.Join(); } }
}
public static class Junction
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool RemoveDirectoryW(string path);
}
'@

# Everybody may read it and nobody else may write there, or the package would refuse an input inside it.
$null = [System.IO.Directory]::CreateDirectory($Work, (New-Object System.Security.AccessControl.DirectorySecurity | ForEach-Object { $_.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)'); $_ }))
$first = "$Work\first.msi"; $second = "$Work\second.msi"
Copy-Item -LiteralPath $Package -Destination $first
Copy-Item -LiteralPath $Newer -Destination $second

function Expand-Entry([string]$Path, [string]$To, [string]$Entry, [string]$OutName) {
    $db = New-Object OwnRMMSetup.Database $Path, 0
    try { [System.IO.File]::WriteAllBytes("$To\agent.cab", $db.Stream('SELECT `Data` FROM `_Streams` WHERE `Name` = ''agent.cab''')) } finally { $db.Dispose() }
    $cabDir = Join-Path $To 'cab-extract'
    if (Test-Path -LiteralPath $cabDir) { Remove-Item -LiteralPath $cabDir -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $cabDir
    & "$env:SystemRoot\System32\expand.exe" "$To\agent.cab" "-F:$Entry" $cabDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $cabDir $Entry) -Destination (Join-Path $To $OutName) -Force
    Remove-Item -LiteralPath $cabDir -Recurse -Force
    return (Join-Path $To $OutName)
}
function Expand-Program([string]$Path, [string]$To) {
    return (Expand-Entry $Path $To 'agent' 'agent.bin')
}
function Expand-Notices([string]$Path, [string]$To) {
    return (Expand-Entry $Path $To 'notices' 'notices.txt')
}

function Read-Package([string]$Path) {
    $db = New-Object OwnRMMSetup.Database $Path, 0
    try {
        $p = @{}
        foreach ($r in $db.Rows('SELECT `Property`, `Value` FROM `Property`')) { $p[$r[0]] = $r[1] }
        $target = $db.Rows('SELECT `Target` FROM `CustomAction` WHERE `Action` = ''Configure''')[0][0]
        $noticesPath = Expand-Notices $Path $Work
        return @{
            Code = $p.ProductCode
            Version = $p.ProductVersion
            Image = [regex]::Match($target, '--image ([0-9a-f]{64})').Groups[1].Value
            Notices = (Get-FileHash -LiteralPath $noticesPath -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    } finally { $db.Dispose() }
}
$one = Read-Package $first
$two = Read-Package $second
if ([version]$two.Version -le [version]$one.Version) { throw 'The second package must have a higher version.' }

# A copy of a package that waits at one place in the script, or fails there. It is a product of its own.
Set-Content -LiteralPath "$Work\wait.ps1" -Value "Set-Content '$Work\waiting' 1; while (-not (Test-Path '$Work\go')) { Start-Sleep -Milliseconds 100 }"
function New-Variant([string]$Path, [int]$At, [string]$What) {
    $copy = "$Work\$([Guid]::NewGuid().ToString('N')).msi"
    Copy-Item -LiteralPath $Path -Destination $copy
    $line = if ($What -eq 'wait') { "[System64Folder]WindowsPowerShell\v1.0\powershell.exe -NoProfile -File ""$Work\wait.ps1""" } else { '[System64Folder]cmd.exe /c exit 9' }
    $db = New-Object OwnRMMSetup.Database $copy, 1
    try {
        $db.Run('INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES (?, ?, ?, ?)', @('Test', (34 + 1024 + 2048), 'TARGETDIR', $line))
        $db.Run('INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES (?, ?)', @('Test', $At))
        $db.Run('UPDATE `Property` SET `Value` = ? WHERE `Property` = ''ProductCode''', @([Guid]::NewGuid().ToString('B').ToUpperInvariant()))
        $db.SetSummary(@{ 9 = [Guid]::NewGuid().ToString('B').ToUpperInvariant() })
        $db.Commit()
    } finally { $db.Dispose() }
    return $copy
}

# ---- Things a case does ----

$script:log = 0
function Invoke-Msi([string]$Arguments) {
    $script:log++
    $p = Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "$Arguments /l*v ""$Work\$($script:case)-$($script:log).log""" -Wait -PassThru
    return $p.ExitCode
}
function Start-Setup([string]$What, [string]$Line, [bool]$Remove) {
    Remove-Item "$Work\waiting", "$Work\go" -ErrorAction SilentlyContinue
    $script:log++
    $s = [Setup]::Start($What, $Line, $Remove, "$Work\$($script:case)-$($script:log).log")
    return $s
}
function Wait-Until([scriptblock]$Condition, [int]$Seconds, [string]$What) {
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -gt $until) { throw "Waited $Seconds s for $What." }
        Start-Sleep -Milliseconds 100
    }
}
# Stops the agent and waits until its process has ended. A service counts as stopped a moment before that, and Windows
# deletes and changes no program that still runs.
function Stop-Agent {
    $id = (Get-CimInstance Win32_Service -Filter "Name = 'OwnRMMAgent'").ProcessId
    if (-not $id) { throw 'The agent does not run, so there is nothing to stop.' }
    # Held open, so that no other process can get its number meanwhile.
    $process = Get-Process -Id $id; $null = $process.Handle
    Stop-Service OwnRMMAgent -NoWait
    if (-not $process.WaitForExit(60000)) { throw "The agent's process $id still runs 60 s after its service was told to stop." }
    $process.Dispose()
    (Get-Service OwnRMMAgent).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
}
function Wait-Hold($Setup) { Wait-Until { (Test-Path "$Work\waiting") -or $Setup.Ended } 120 'the hold'; if (-not (Test-Path "$Work\waiting")) { throw "It ended with $($Setup.Wait()) before the hold." } }
function Continue-Setup { $null = New-Item -ItemType File -Path "$Work\go" -Force }

# Takes an installation back that waits at its hold, while the program in place is held open so that nobody may delete it.
# With -KeepHeld, returns the open FileStream handle so the caller can assert immediate rollback and follow-up retries
# while the replacement stays locked (Q-246).
function Undo-Held($Run, [int]$Seconds, [switch]$KeepHeld) {
    Wait-Hold $Run; $held = $(if ($Seconds) { [System.IO.File]::Open($exe, 'Open', 'Read', 'Read') })
    try {
        $Run.Cancel(); Continue-Setup; $until = [DateTime]::UtcNow.AddSeconds($Seconds)
        while (-not $Run.Ended -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 100 }
        if (-not $KeepHeld -and $held) { $held.Dispose(); $held = $null }
        Want $Run.Wait() 1602 "held for $Seconds s, the end"
        if ($KeepHeld) { $out = $held; $held = $null; return $out }
    } finally { if ($held) { $held.Dispose() } }
}
# The first package, which waits at one place when it repairs.
function New-Repair([int]$At) {
    $repair = New-Variant $first $At 'wait'; $db = New-Object OwnRMMSetup.Database $repair, 1
    $db.Run('UPDATE `InstallExecuteSequence` SET `Condition` = ''REINSTALL'' WHERE `Action` = ''Test''', @()); $db.Commit(); $db.Dispose()
    return $repair
}

$folderList = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$fileList = 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)'
function New-Folder([string]$Path, [string]$List = $folderList) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($List)
    $null = [System.IO.Directory]::CreateDirectory($Path, $acl)
}
function New-Token {
    $b = New-Object byte[] 32
    $r = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($b); $r.Dispose()
    return 'ownrmm-enroll-v1.' + [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}
# What an input needs beside a token (PK-24): the choice to go without signed-script mode, or a tenant's trust line. The two
# keys are published test keys (RFC 8032, section 7.1).
$allow = 'ownrmm-allow-unsigned-scripts'
function New-Input([string]$Token = (New-Token), [string]$Choice = $allow) { return "$Token`r`n$Choice" }
function New-Trust([string]$Key) {
    $line = "ownrmm-trust-v1.0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9.$Key.1"; $sha = [System.Security.Cryptography.SHA256]::Create()
    $sum = [BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($line))).Replace('-', '').ToLowerInvariant().Substring(0, 8)
    $sha.Dispose(); return "$line.$sum"
}
$trust = New-Trust '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo'
$otherTrust = New-Trust 'PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw'
$record = "$state\trust.cache"
function Get-Trust { return @(& $exe trust show 2>&1 | ForEach-Object { "$_" }) }
function Write-File([string]$Path, [string]$Text, [string]$List = $fileList) {
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetSecurityDescriptorSddlForm($List)
    $f = New-Object System.IO.FileStream $Path, 'CreateNew', 'Write', 'None', 4096, 'None', $acl
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Text); $f.Write($bytes, 0, $bytes.Length); $f.Dispose()
}
# The state folder as write-input.ps1 and the agent make it, with the proof that it is ours (PK-9).
$folders = 'HKLM:\SOFTWARE\OwnRMM Folders'
function New-State {
    New-Folder $state; $proof = [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')
    [System.IO.File]::WriteAllText("$state\folder.id", $proof)
    $null = New-Item -Path $folders -Force
    Set-ItemProperty -LiteralPath $folders -Name $state.ToLowerInvariant() -Value (Get-FileHash -LiteralPath "$state\folder.id").Hash.ToLowerInvariant()
}
function Write-Fixed([string]$Text = (New-Input)) { if (-not (Test-Path -LiteralPath $state)) { New-State }; Write-File $fixed $Text }
# What is in the state folder beside its proof.
function Get-Left { return (Get-ChildItem -LiteralPath $state -Force | Where-Object { $_.Name -ne 'folder.id' }).Name -join ' ' }
function Install-First { Write-Fixed; Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the installation' }

# ---- What has to be true ----

function Want($Got, $Expected, [string]$What) { if ("$Got" -ne "$Expected") { $script:wrong.Add("${What}: '$Got', not '$Expected'") } }
function Get-Products {
    $i = New-Object -ComObject WindowsInstaller.Installer
    return @($i.GetType().InvokeMember('RelatedProducts', 'GetProperty', $null, $i, @($upgrade)))
}
# By number and not by time: a machine's clock can jump, and a lab machine's does after it has been restored.
function Get-LastEvent { return [long](Get-WinEvent -LogName Application -MaxEvents 1).RecordId }
function Get-Events {
    $query = "*[System[Provider[@Name='OwnRMM'] and EventRecordID > $($script:began)]]"
    return @(Get-WinEvent -LogName Application -FilterXPath $query -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
}
# What Windows will rename or delete in the program's folder at its next restart.
function Get-Scheduled {
    $p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PSObject.Properties['PendingFileRenameOperations']
    if ($p) { return (@($p.Value) -like "*$program\*") -join ' ' }
    return ''
}
function Test-Nothing([string]$When) {
    Want ([bool](Get-Service OwnRMMAgent -ErrorAction SilentlyContinue)) $false "$When, service"
    Want (Test-Path -LiteralPath $program) $false "$When, program folder"
    Want (Test-Path -LiteralPath $source) $false "$When, event source"
    Want ((Get-Products) -join ' ') '' "$When, products"
}
function Test-Gone([string]$When) { Test-Nothing $When; Want (Test-Path -LiteralPath $state) $false "$When, state folder"; Want (Test-Path -LiteralPath $folders) $false "$When, the folder's record" }
function Get-Settings { return "$((Get-FileHash -LiteralPath "$state\config.json").Hash) $(if (Test-Path "$state\enroll.token") { (Get-FileHash -LiteralPath "$state\enroll.token").Hash })" }
# Windows knows no place that the package came from but the program's own folder, and looks on no disc either (PK-38).
function Test-Source([string]$When) {
    $lists = @(Get-ChildItem 'HKLM:\SOFTWARE\Classes\Installer\Products' | Where-Object { $_.GetValue('ProductName') -eq 'OwnRMM Agent' } | ForEach-Object { Get-Item "$($_.PSPath)\SourceList" })
    Want $lists.Count 1 "$When, source lists"
    foreach ($list in $lists) {
        Want $list.GetValue('LastUsedSource') "n;1;$program\" "$When, the last source"
        $all = @(foreach ($kind in 'Net', 'Media', 'URL') { $key = Get-Item "$($list.PSPath)\$kind" -ErrorAction SilentlyContinue; if ($key) { foreach ($n in $key.GetValueNames()) { $key.GetValue($n) } } })
        Want ($all -join ' ') "$program\" "$When, all sources"
    }
}
function Get-PackageCode([string]$Path) {
    $i = New-Object -ComObject WindowsInstaller.Installer; $sum = $i.GetType().InvokeMember('SummaryInformation', 'GetProperty', $null, $i, @($Path, 0))
    try { return $sum.GetType().InvokeMember('Property', 'GetProperty', $null, $sum, @(9)) } finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($sum); [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($i) }
}
# A running agent of one package, with everything around it as it should be.
function Test-Agent($Which, [string]$When) {
    $s = Get-Service OwnRMMAgent -ErrorAction SilentlyContinue
    if (-not $s) { Want 'no service' 'a service' $When; return }
    if ($s.Status -ne 'Running') { try { $s.WaitForStatus('Running', [TimeSpan]::FromSeconds(10)) } catch { $null = $_ } }
    Want $s.Status 'Running' "$When, service"
    Want (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant() $Which.Image "$When, program"
    Want ((Get-Products) -join ' ') $Which.Code "$When, products"
    $check = @(& $exe verify-custody 2>&1 | ForEach-Object { "$_" })
    Want $LASTEXITCODE 0 "$When, verify-custody ($($check -join ' '))"
    $actions = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\OwnRMMAgent').FailureActions
    Want ([BitConverter]::ToString($actions)) '80-51-01-00-00-00-00-00-00-00-00-00-03-00-00-00-14-00-00-00-01-00-00-00-88-13-00-00-01-00-00-00-30-75-00-00-01-00-00-00-C0-D4-01-00' "$When, restart rules"
    Want ((Get-Acl -LiteralPath $program).Sddl -replace 'G:.*?D:', 'D:') 'O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)' "$When, program folder's list"
    $noticesPath = "$program\THIRD-PARTY-NOTICES.txt"
    Want (Test-Path -LiteralPath $noticesPath) $true "$When, THIRD-PARTY-NOTICES.txt"
    if (Test-Path -LiteralPath $noticesPath) {
        Want ((Get-Acl -LiteralPath $noticesPath).Sddl -replace 'G:.*?D:', 'D:') 'O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)' "$When, notices ACL"
        if ($Which.ContainsKey('Notices')) {
            Want (Get-FileHash -LiteralPath $noticesPath -Algorithm SHA256).Hash.ToLowerInvariant() $Which.Notices "$When, notices hash"
        }
    }
    foreach ($left in "$state\setup-undo", "$program\removal", "$state\removal.pending") { Want (Test-Path -LiteralPath $left) $false "$When, $left" }
}
# An agent, its notices, and nothing else in its folder or left for the restart.
function Test-Clean($Which, [string]$When) {
    Test-Agent $Which $When; Want (Get-Scheduled) '' "$When, nothing is scheduled"
    Want ((@(Get-ChildItem -LiteralPath $program -Force | Select-Object -ExpandProperty Name) | Sort-Object) -join ' ') 'ownrmm-agent.exe THIRD-PARTY-NOTICES.txt' "$When, what is in the folder"
}
# The held replacement still occupies ownrmm-agent.exe until the next restart (or unlocked retry), while the previous
# agent is ALREADY running immediately from ownrmm-agent.rollback.exe with its protection, restart rules, and PK-18
# deferred fallback intact (PK-17, PK-18 item 3, Q-246).
function Test-Waiting($Here, $Waiting, [string]$When) {
    $plain = { param($Name) $Name -replace '^[^\\]*\\\?\?\\' }
    $rollbackExe = "$program\ownrmm-agent.rollback.exe"
    Want (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant() $Here.Image "$When, held replacement at ownrmm-agent.exe"
    $svc = Get-Service OwnRMMAgent -ErrorAction SilentlyContinue
    if (-not $svc) { Want 'no service' 'a service' $When; return }
    if ($svc.Status -ne 'Running') { try { $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(10)) } catch { $null = $_ } }
    Want $svc.Status 'Running' "$When, previous agent runs immediately"
    $cim = Get-CimInstance Win32_Service -Filter "Name = 'OwnRMMAgent'"
    Want $cim.PathName """$rollbackExe"" service" "$When, service targets rollback copy"
    $procPath = $(if ($cim.ProcessId) { (Get-CimInstance Win32_Process -Filter "ProcessId = $($cim.ProcessId)").ExecutablePath })
    Want $procPath $rollbackExe "$When, running process is rollback copy"
    Want (Test-Path -LiteralPath $rollbackExe) $true "$When, rollback copy exists"
    if (Test-Path -LiteralPath $rollbackExe) {
        Want (Get-FileHash -LiteralPath $rollbackExe).Hash.ToLowerInvariant() $Waiting.Image "$When, running rollback copy matches pre-installation hash"
        Want ((Get-Acl -LiteralPath $rollbackExe).Sddl -replace 'G:.*?D:', 'D:') 'O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)' "$When, rollback copy ACL"
    }
    $code = $(if ($Here.Code -eq $two.Code) { $Waiting.Code } else { $Here.Code }); Want ((Get-Products) -join ' ') $code "$When, products"
    $check = @(& $rollbackExe verify-custody 2>&1 | ForEach-Object { "$_" })
    Want $LASTEXITCODE 0 "$When, verify-custody ($($check -join ' '))"
    $actions = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\OwnRMMAgent').FailureActions
    Want ([BitConverter]::ToString($actions)) '80-51-01-00-00-00-00-00-00-00-00-00-03-00-00-00-14-00-00-00-01-00-00-00-88-13-00-00-01-00-00-00-30-75-00-00-01-00-00-00-C0-D4-01-00' "$When, restart rules"
    Want ((Get-Acl -LiteralPath $program).Sddl -replace 'G:.*?D:', 'D:') 'O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)' "$When, program folder's list"
    Want (Test-Path "$state\setup-undo") $false "$When, the undo record"
    Want (Get-Events)[0] 104 "$When, the last event"
    Want ((Get-EventText 104) -match 'protected rollback copy') $true "$When, event 104 reports immediate rollback copy"
    $p = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PSObject.Properties['PendingFileRenameOperations']; $ours = @()
    if ($p) { $names = @($p.Value); for ($i = 0; $i + 1 -lt $names.Count; $i += 2) { if ("$($names[$i])$($names[$i + 1])" -like "*$program\*") { $ours += , @((& $plain $names[$i]), (& $plain $names[$i + 1])) } } }
    # Windows renames over nothing that is there, so the deletion has to come first.
    Want $ours.Count 2 "$When, what is scheduled"; if ($ours.Count -ne 2) { return }
    Want ($ours[0] -join '|') "$exe|" "$When, what goes first"; Want $ours[1][1] $exe "$When, what it replaces"; Want (Test-Path -LiteralPath $ours[1][0]) $true "$When, the file"
    if (Test-Path -LiteralPath $ours[1][0]) {
        Want (Get-FileHash -LiteralPath $ours[1][0]).Hash.ToLowerInvariant() $Waiting.Image "$When, what comes"
        Want ((Get-Acl -LiteralPath $ours[1][0]).Sddl -replace 'G:.*?D:', 'D:') 'O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)' "$When, way back ACL"
    }
    $wantNames = (@('ownrmm-agent.exe', 'ownrmm-agent.exe.back', 'ownrmm-agent.rollback.exe', 'THIRD-PARTY-NOTICES.txt', (Split-Path $ours[1][0] -Leaf)) | Sort-Object) -join ' '
    $gotNames = (@(Get-ChildItem -LiteralPath $program -Force | Select-Object -ExpandProperty Name) | Sort-Object) -join ' '
    Want $gotNames $wantNames "$When, what is in the folder"
}
# ---- An update that the agent makes itself (self-update.md) ----

# No server offers one here, and no program that ships trusts a key that a test has. So this script does what the agent does
# before it hands over (UP-12): it lays the programs ready, writes the records, and registers the recovery service. The seal of
# a record is a checksum. What protects it is the folder, and this script is an administrator.
$updates = "$program Update"
$transaction = '0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9'
function Get-Hash([byte[]]$Bytes) { $sha = [System.Security.Cryptography.SHA256]::Create(); try { return , $sha.ComputeHash($Bytes) } finally { $sha.Dispose() } }
function Write-Sealed([string]$Path, [string]$Kind, [string]$Payload) {
    $inner = [System.Text.Encoding]::UTF8.GetBytes($Payload); $sizes = New-Object byte[] 16; $sizes[7] = 1
    for ($i = 0; $i -lt 4; $i++) { $sizes[15 - $i] = ($inner.Length -shr (8 * $i)) -band 255 }
    $tag = [BitConverter]::ToString((Get-Hash ([System.Text.Encoding]::ASCII.GetBytes("ownrmm.v1.cache`0$Kind`0") + $sizes + $inner))).Replace('-', '').ToLowerInvariant()
    $text = [Convert]::ToBase64String($inner).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    Write-File $Path "{""kind"":""$Kind"",""payload"":""$text"",""tag"":""$tag"",""v"":1}"
}
# The SHA-256 of the program in place while an update goes on, or nothing if it cannot be read yet. Get-FileHash lets others only
# read meanwhile. So Windows refuses it while the agent has the program open for writing, to put it on the disk, or for deleting,
# and it would itself be in the way of the exchange. This lets others do everything. Anything else that is wrong is an error.
function Get-Image {
    try { $file = New-Object System.IO.FileStream $exe, 'Open', 'Read', ([System.IO.FileShare]'ReadWrite, Delete') } catch {
        $why = $_.Exception.GetBaseException()
        # A sharing violation, or no file between two exchanges.
        if ($why -is [System.IO.FileNotFoundException] -or $why.HResult -eq 0x80070020) { return '' }
        throw
    }
    try { return (Get-FileHash -InputStream $file).Hash } finally { $file.Dispose() }
}
# The number of the agent's process, and when it was created, as Windows counts.
function Get-AgentProcess {
    $id = (Get-CimInstance Win32_Service -Filter "Name = 'OwnRMMAgent'").ProcessId
    if (-not $id) { return $null }
    try { return @($id, (Get-Process -Id $id -ErrorAction Stop).StartTime.ToFileTimeUtc()) } catch { return $null }
}
# What this PC remembers of its agent's versions.
function Get-Kept([string]$Proven) { return '{"format":1,"retired_keys":["0123456789abcdef"],"barred":null,"failed_swaps":0,"failed_highest":null,"proven":' + $(if ($Proven) { """$Proven""" } else { 'null' }) + ',"last_transaction":null,"last_outcome":null}' }
function Write-Kept([string]$Proven) { Write-Sealed "$state\update-trust.cache" 'update-trust' (Get-Kept $Proven) }
# The agent has replaced its own program, and that has worked. Windows' list still names the first package.
function Set-OtherProgram($Which, [string]$From) {
    Stop-Agent; [System.IO.File]::WriteAllBytes($exe, [System.IO.File]::ReadAllBytes((Expand-Program $From $Work))); Write-Kept $Which.Version; Start-Service OwnRMMAgent
}
# The newer program with a byte more. It runs like that one, never connects, and is no package's.
function Start-Probation([string]$From = $first) {
    Write-Fixed; Want (Invoke-Msi "/i ""$From"" /qn SERVERHOST=$serverHost") 0 'the installation'; $script:settings = Get-Settings; $other = "$Work\other.bin"
    [System.IO.File]::WriteAllBytes($other, [System.IO.File]::ReadAllBytes((Expand-Program $second $Work)) + [byte[]]1); $hash = (Get-FileHash -LiteralPath $other).Hash
    Start-Update $other; Wait-Until { (Get-Image) -eq $hash -and (Get-AgentProcess) } 60 'the new program'; Start-Sleep -Seconds 3
}
# Windows Installer's own processes first, or it would take the installation back because its action has failed.
function Stop-Setup($Run) {
    Stop-Process -Name msiexec -Force -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -like '*wait.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    $null = $Run.Wait()
    # Windows sees a moment later that its own service has gone. Whoever calls it before that waits two minutes for nobody, and gets 1601.
    Wait-Until { (Get-Service msiserver).Status -eq 'Stopped' } 30 'the end of the Windows Installer service'
}
# The recovery service stays registered and rests: what a test does to the update meanwhile is seen only afterwards.
function Stop-Recovery {
    $id = (Get-CimInstance Win32_Service -Filter "Name = 'OwnRMMRecovery'").ProcessId; sc.exe config OwnRMMRecovery start= disabled | Out-Null
    if ($id) { Stop-Process -Id $id -Force; Start-Sleep -Seconds 1 }
}
function Resume-Recovery { sc.exe config OwnRMMRecovery start= auto | Out-Null; Start-Service OwnRMMRecovery }
# No program is good any more: neither the one in place nor a copy.
function Start-Quarantine {
    Start-Probation; Stop-Recovery; Stop-Agent
    foreach ($copy in $exe, "$updates\predecessor.exe", "$updates\recovery.exe") { $f = [System.IO.File]::Open($copy, 'Append'); $f.WriteByte(1); $f.Dispose() }
    Resume-Recovery; Wait-Until { (Get-StartMode) -eq 'Disabled' } 60 'the quarantine'; Test-Event 140
}
function Test-NoUpdate([string]$When) { Want ([bool](Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue)) $false "$When, recovery service"; Want (Test-Path -LiteralPath $updates) $false "$When, update folder" }
function Test-Event([int]$Id) { Want ((Get-Events) -contains $Id) $true "event $Id (there are $((Get-Events) -join ', '))" }
function Get-EventText([int]$Id) { return (Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='OwnRMM'] and EventID=$Id]]" -MaxEvents 1).Properties[0].Value }
function Get-StartMode { return (Get-CimInstance Win32_Service -Filter "Name = 'OwnRMMAgent'").StartMode }
function Start-Update([string]$Candidate) {
    New-Folder $updates; $old = $one.Image; $new = (Get-FileHash -LiteralPath $Candidate).Hash.ToLowerInvariant(); $version = $two.Version
    foreach ($copy in @($Candidate, 'candidate.exe'), @($exe, 'predecessor.exe'), @($exe, 'recovery.exe')) {
        [System.IO.File]::WriteAllBytes("$updates\$($copy[1])", [System.IO.File]::ReadAllBytes($copy[0]))
        $acl = New-Object System.Security.AccessControl.FileSecurity; $acl.SetSecurityDescriptorSddlForm($fileList); [System.IO.File]::SetAccessControl("$updates\$($copy[1])", $acl)
    }
    $kept = Get-Kept; Write-Kept
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SOFTWARE\OwnRMM Update Boot $transaction", $true, [Microsoft.Win32.RegistryOptions]::Volatile); $key.Dispose()
    $writer = Get-AgentProcess; $names = $kept.Replace('"', '\"')
    Write-Sealed "$updates\transaction.cache" 'update-transaction' ("{""began_ms"":null,""candidate"":[""$version"",""$new"",$((Get-Item $Candidate).Length)],""disabled"":false,""id"":""$transaction"",""outcome"":null," +
        """predecessor"":[""$($one.Version)"",""$old"",$((Get-Item $exe).Length)],""prepared_ms"":$([Awake]::Milliseconds()),""record"":""$names"",""started"":null,""state"":""prepared"",""takeovers"":0,""waited_ms"":0,""writer"":[$($writer[0]),""$($writer[1])""]}")
    $line = """$updates\recovery.exe"" recover --service-name OwnRMMAgent --state-dir ""$state"" --transaction $transaction --version $version --predecessor $old --candidate $new"
    $answer = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{ Name = 'OwnRMMRecovery'; DisplayName = 'OwnRMM Agent Update Recovery'; PathName = $line; ServiceType = [byte]16; ErrorControl = [byte]1; StartMode = 'Automatic'; DesktopInteract = $false }
    if ($answer.ReturnValue) { throw "The recovery service was not registered ($($answer.ReturnValue))." }
    sc.exe failure OwnRMMRecovery reset= 86400 actions= restart/1000/restart/5000/restart/10000 | Out-Null
    Start-Service OwnRMMRecovery
}
# The update is over: one agent runs, the record says how it ended, and nothing else of the PC's memory was touched.
function Test-Updated($Which, [string]$Ended, [string]$Reason, [int]$Seconds) {
    Wait-Until { -not (Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue) } $Seconds 'the end of the update'
    # The agent cleans the folder at its next look.
    Wait-Until { -not (Test-Path -LiteralPath $updates) -or -not (Get-ChildItem -LiteralPath $updates -Force -ErrorAction SilentlyContinue) } 30 'an empty update folder'
    Want (Get-Service OwnRMMAgent).Status 'Running' "$Ended, service"; Want (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant() $Which.Image "$Ended, program"
    Want (@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like "$program*" }).Count) 1 "$Ended, processes"; Want (Get-Settings) $script:settings "$Ended, settings"
    Want ((Get-Acl -LiteralPath $exe).Sddl -match ';;;BU\)') $true "$Ended, users may read the program again"; Want (Get-Scheduled) '' "$Ended, nothing is scheduled"
    Want (Test-Path -LiteralPath "$program\THIRD-PARTY-NOTICES.txt") $true "$Ended, THIRD-PARTY-NOTICES.txt"
    $null = & $exe verify-custody 2>&1; Want $LASTEXITCODE 0 "$Ended, verify-custody"
    $said = @(& $exe updates show 2>&1 | ForEach-Object { "$_" }) -join '; '; Want ($said -match "Last update +$([regex]::Escape($two.Version)): $Ended \($Reason\)") $true "$Ended, what the PC remembers ($said)"
    Want ($said -match "Barred up to +$(if ($Ended -eq 'rolled back') { [regex]::Escape($two.Version) } else { 'none' })") $true "$Ended, the bar ($said)"; Want ($said -match '0123456789abcdef') $true "$Ended, the retired key"
}

# Removes only exact deletion-only PendingFileRenameOperations(/2) pairs for $exe (never rename pairs or other paths).
function Clear-ScheduledExeDeletes {
    $manager = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $plain = { param($Name) $Name -replace '^[^\\]*\\\?\?\\' }
    foreach ($propName in 'PendingFileRenameOperations', 'PendingFileRenameOperations2') {
        $prop = (Get-ItemProperty $manager).PSObject.Properties[$propName]
        if (-not $prop) { continue }
        $names = @($prop.Value)
        $kept = New-Object System.Collections.Generic.List[string]
        $changed = $false
        for ($i = 0; $i -lt $names.Count; $i += 2) {
            $src = $names[$i]
            $dst = $(if ($i + 1 -lt $names.Count) { $names[$i + 1] } else { '' })
            if ((& $plain $src) -ieq $exe -and [string]::IsNullOrEmpty($dst)) {
                $changed = $true
                continue
            }
            $kept.Add($src)
            if ($i + 1 -lt $names.Count) { $kept.Add($dst) }
        }
        if ($changed) {
            if ($kept.Count -eq 0) { Remove-ItemProperty -LiteralPath $manager -Name $propName -ErrorAction SilentlyContinue }
            else { Set-ItemProperty -LiteralPath $manager -Name $propName -Type MultiString -Value $kept.ToArray() }
        }
    }
}

# Returns $true iff at least one PendingFileRenameOperations(/2) entry references $program\ AND every such entry is a
# deletion-only pair for $exe.
function Test-ScheduledOnlyExeDeletes {
    $manager = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $plain = { param($Name) $Name -replace '^[^\\]*\\\?\?\\' }
    $found = $false
    foreach ($propName in 'PendingFileRenameOperations', 'PendingFileRenameOperations2') {
        $prop = (Get-ItemProperty $manager).PSObject.Properties[$propName]
        if (-not $prop) { continue }
        $names = @($prop.Value)
        for ($i = 0; $i -lt $names.Count; $i += 2) {
            $src = $names[$i]
            $dst = $(if ($i + 1 -lt $names.Count) { $names[$i + 1] } else { '' })
            if ("$src$dst" -like "*$program\*") {
                if ((& $plain $src) -ine $exe -or -not [string]::IsNullOrEmpty($dst)) { return $false }
                $found = $true
            }
        }
    }
    return $found
}

# Returns $true iff the verbose MSI log proves a Win32 5/32 Note 1:2329 + Info 1903 solely on deleting $exe (with no
# Info 1902 rename or Info 1903 on any other path).
function Test-LogOnlyExeInfo1903([string]$LogPath) {
    if (-not (Test-Path -LiteralPath $LogPath)) { return $false }
    $escaped = [regex]::Escape($exe)
    if (-not (Select-String -LiteralPath $LogPath -Pattern "Note: 1: 2329 2: (?:5|32) 3: $escaped(?:\s|$)" -Quiet)) { return $false }
    if (Select-String -LiteralPath $LogPath -Pattern 'Info 1902\.' -Quiet) { return $false }
    $info1903 = @(Select-String -LiteralPath $LogPath -Pattern 'Info 1903\.')
    if ($info1903.Count -eq 0) { return $false }
    foreach ($line in $info1903) {
        if ($line.Line -notmatch "Info 1903\.\s*Scheduling reboot operation: Deleting file $escaped\.") { return $false }
    }
    return $true
}

function Test-RefusedFileRemoveLocked([string]$LogPath) {
    if (@(Get-Products).Count -or (Get-Service OwnRMMAgent -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $source)) { return $false }
    if (-not (Test-Path -LiteralPath $program)) { return $false }
    $items = @(Get-ChildItem -LiteralPath $program -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    if ($items.Count -ne 1 -or $items[0] -ine 'ownrmm-agent.exe') { return $false }
    if (-not (Test-ScheduledOnlyExeDeletes)) { return $false }
    return (Test-LogOnlyExeInfo1903 $LogPath)
}

# Verifies that a 3010 exit from msiexec /x was caused SOLELY by Windows Installer's zero-retry RemoveFiles hitting a
# transient external lock (Note 1:2329 Win32 5/32 + Info 1903) on $exe while all clean-removal invariants hold.
function Test-RemovalFileRemoveLocked([string]$LogPath, [long]$AttemptBegan, [switch]$KeepState) {
    if (@(Get-Products).Count -or (Get-Service OwnRMMAgent -ErrorAction SilentlyContinue) -or (Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue)) { return $false }
    if ((Test-Path -LiteralPath $source) -or (Test-Path -LiteralPath $updates)) { return $false }
    if (-not $KeepState) {
        if ((Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $folders)) { return $false }
        $query = "*[System[Provider[@Name='OwnRMM'] and EventRecordID > $AttemptBegan]]"
        $events = @(Get-WinEvent -LogName Application -FilterXPath $query -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
        if (($events -notcontains 102) -or ($events -contains 131)) { return $false }
    }
    if (-not (Test-LogOnlyExeInfo1903 $LogPath)) { return $false }
    if (-not (Test-Path -LiteralPath $program)) {
        # FinishRemoval's Patience loop deleted $exe and dropped its pending rename before DeleteRemovalProgram finished.
        return ((Get-Scheduled) -eq '')
    }
    # $exe remained locked past FinishRemoval: ONLY $exe may remain in $program, with deletion-only PendingFileRenameOperations.
    $items = @(Get-ChildItem -LiteralPath $program -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    if ($items.Count -ne 1 -or $items[0] -ine 'ownrmm-agent.exe') { return $false }
    return (Test-ScheduledOnlyExeDeletes)
}

# Runs a clean removal and accepts 3010 ONLY when verbose MSI log forensics prove transient RemoveFiles Info 1903 on
# $exe and every clean-removal invariant holds; any non-Info-1903 3010 or leftover fails immediately.
function Invoke-Removal([string]$Arguments, [string]$When, [switch]$KeepState) {
    $attemptBegan = Get-LastEvent
    $code = Invoke-Msi $Arguments
    if ($code -eq 0) { return }
    $logPath = "$Work\$($script:case)-$($script:log).log"
    if ($code -eq 3010 -and (Test-RemovalFileRemoveLocked $logPath $attemptBegan -KeepState:$KeepState)) {
        if (Test-Path -LiteralPath $program) {
            $until = [DateTime]::UtcNow.AddSeconds(10)
            while ((Test-Path -LiteralPath $program) -and [DateTime]::UtcNow -lt $until) {
                Remove-Item -LiteralPath $program -Recurse -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $program) { Start-Sleep -Milliseconds 100 }
            }
            if (Test-Path -LiteralPath $program) {
                Want $code 0 "$When (Info 1903 lock on ownrmm-agent.exe did not clear within 10 s)"
                return
            }
            Clear-ScheduledExeDeletes
            Want (Get-Scheduled) '' "$When, pending rename cleared after transient Info 1903"
            $script:note = $(if ($script:note) { "$($script:note); " } else { '' }) + "$When got 3010 from transient Info 1903 on ownrmm-agent.exe (cleared after unlock)"
        } else {
            $script:note = $(if ($script:note) { "$($script:note); " } else { '' }) + "$When got 3010 from transient Info 1903 on ownrmm-agent.exe (cleaned by FinishRemoval)"
        }
        return
    }
    Want $code 0 $When
}

function Test-Refused([string]$Line, [int]$Event, [string]$When = 'refused') {
    # Windows Installer does not retry FileRemove during a fresh-install rollback (0 ms on Win32 32/5 -> Info 1903):
    # if an external scanner (such as Microsoft Defender) briefly held ownrmm-agent.exe at that instant, wait for the
    # transient handle to close, clear the leftover, and re-run the exact same refused install so Test-Nothing and
    # Get-Scheduled still prove full rollback without weakening any assertion.
    $retried = $false
    for ($try = 1; $try -le 3; $try++) {
        $attemptBegan = Get-LastEvent
        Want (Invoke-Msi "/i ""$first"" /qn $Line") 1603 $When
        if ($Event) {
            $query = "*[System[Provider[@Name='OwnRMM'] and EventRecordID > $attemptBegan]]"
            $events = @(Get-WinEvent -LogName Application -FilterXPath $query -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
            Want ($events -contains $Event) $true "$When, event $Event (there are $($events -join ', '))"
        }
        $logPath = "$Work\$($script:case)-$($script:log).log"
        if ($try -lt 3 -and (Test-Path -LiteralPath $program) -and (Test-RefusedFileRemoveLocked $logPath)) {
            $retried = $true
            $script:note = $(if ($script:note) { "$($script:note); " } else { '' }) + "$When retried after Info 1903 FileRemove lock on attempt $try"
            $until = [DateTime]::UtcNow.AddSeconds(10)
            while ((Test-Path -LiteralPath $program) -and [DateTime]::UtcNow -lt $until) {
                Remove-Item -LiteralPath $program -Recurse -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $program) { Start-Sleep -Milliseconds 100 }
            }
            if (Test-Path -LiteralPath $program) { break }
            Clear-ScheduledExeDeletes
            continue
        }
        break
    }
    if ($retried) { Want (Get-Scheduled) '' "$When, nothing is scheduled after retry" }
    Test-Nothing $When
}

# PK-39. Inspect the effective policy as the job account, in the same Windows
# PowerShell. Even a permissive policy does not prove the loader allowed the file.
function Get-ProbePolicy($Code, [string]$Text) {
    if ($Code -ne 0) { return 'unknown' }
    $value = $Text -replace '\r?\n\z', ''
    foreach ($policy in 'Restricted', 'AllSigned', 'RemoteSigned', 'Unrestricted') {
        if ([string]::Equals($value, $policy, [StringComparison]::Ordinal)) {
            if ($policy -in 'RemoteSigned', 'Unrestricted') { return 'continue' }
            return $policy
        }
    }
    return 'unknown'
}
function Get-ProbeResult($Code, [string]$Text) {
    if ($Text -match 'PSSecurityException') { return 'security refusal' }
    if ($Code -ne 1) { return 'wrong exit' }
    if (-not $Text) { return 'no output' }
    $expected = 'NOT INSTALLED: -ServerHost is a host name in lower case, without https:// and without a port.'
    if ([string]::Equals(($Text -replace '\r?\n\z', ''), $expected, [StringComparison]::Ordinal)) { return 'validated' }
    return 'unexpected output'
}

# PK-39. Fixed labels only, even if a loader adds private text.
function Test-ScriptProbe {
    Want (Get-ProbePolicy 0 "RemoteSigned`r`n") 'continue' 'effective policy'
    Want (Get-ProbePolicy 0 'Restricted') 'Restricted' 'client refusal'
    Want (Get-ProbePolicy 0 'AllSigned') 'AllSigned' 'unsigned script refusal'
    Want (Get-ProbePolicy 1 'RemoteSigned') 'unknown' 'failed policy check'
    Want (Get-ProbePolicy 0 "RemoteSigned`nprivate") 'unknown' 'ambiguous policy'
    foreach ($bad in "Remote`0Signed", "RemoteSigned`n`n", "RemoteSigned`r") {
        Want (Get-ProbePolicy 0 $bad) 'unknown' 'malformed policy'
    }
    $expected = 'NOT INSTALLED: -ServerHost is a host name in lower case, without https:// and without a port.'
    Want (Get-ProbeResult 1 "$expected`r`n") 'validated' 'exact message'
    Want (Get-ProbeResult 0 $expected) 'wrong exit' 'wrong exit'
    Want (Get-ProbeResult 1 'private: PSSecurityException') 'security refusal' 'blocked loader'
    Want (Get-ProbeResult 1 '') 'no output' 'missing output'
    Want (Get-ProbeResult 1 "$expected`nprivate") 'unexpected output' 'extra output'
    Want (Get-ProbeResult 1 ($expected.ToLowerInvariant())) 'unexpected output' 'wrong case'
}

# ---- Cases ----

$cases = [ordered]@{
    'install-script-without-arguments' = {
        # PK-39, PK-46. Use only a runner where the scripts are permitted.
        # A generic exit 1 from a loader refusal would not prove argument validation.
        $scriptText = [System.IO.File]::ReadAllText("$PSScriptRoot\install-agent.ps1")
        if ($scriptText -match '-ExecutionPolicy') { throw 'The installer must respect PowerShell policy.' }
        Test-ScriptProbe
        if ($script:wrong.Count) { return }
        $code = Invoke-ToolJob '' '' -PolicyOnly
        $policy = Get-ProbePolicy $code $script:said
        $script:note = "LocalSystem script policy: $policy"
        Want $policy 'continue' 'LocalSystem script policy'
        if (-not $script:wrong.Count) {
            $code = Invoke-ToolJob '' ''
            $result = Get-ProbeResult $code $script:said
            $script:note = "missing -ServerHost: $result"
            Want $result 'validated' 'missing -ServerHost'
        }
        Want (Test-Path -LiteralPath $fixed) $false 'no enrollment input'
        Test-Gone 'parameterless script'
    }
    'refuse-no-server' = { Write-Fixed; Test-Refused '' 117; Want (Test-Path $fixed) $true 'the input stays' }
    'refuse-no-input' = { Test-Refused "SERVERHOST=$serverHost" 113; Test-Gone 'without an input' }
    'refuse-bad-server' = { Write-Fixed; Test-Refused 'SERVERHOST=https://agent.example.com' 118; Want (Get-Left) 'enroll.input' 'what is left' }
    'refuse-added-option' = { Write-Fixed; Test-Refused 'SERVERHOST="a"" --input ""C:\other"' 110 }
    'refuse-swallowed-option' = { Write-Fixed; Test-Refused "SERVERHOST=$serverHost ENROLLFILE=""C:\some folder\""" 110 }
    'refuse-other-places' = {
        Write-Fixed
        foreach ($place in '\\localhost\c$\x', 'C:\ProgramData\..\x', '\\?\C:\x', 'C:\x:y', 'x', 'Z:\x') { Test-Refused "SERVERHOST=$serverHost ENROLLFILE=""$place""" 114 $place }
    }
    'refuse-folder-of-others' = {
        # A folder made the ordinary way, as any user can.
        $null = New-Item -ItemType Directory -Path $state
        Write-File $fixed (New-Token)
        Test-Refused "SERVERHOST=$serverHost" 112
        Want (Test-Path $fixed) $true 'nothing in it was touched'
    }
    'refuse-folder-owned-by-a-user' = {
        # Only icacls turns on the privilege for it. SSH has it on already, an administrator's prompt and CI do not.
        New-Folder $state; Write-File $fixed (New-Token)
        icacls $state /setowner "*$($script:user)" | Out-Null
        Want (Get-Acl -LiteralPath $state).GetOwner([System.Security.Principal.SecurityIdentifier]).Value $script:user 'the owner'
        Test-Refused "SERVERHOST=$serverHost" 112
    }
    'refuse-folder-that-looks-like-ours' = {
        # A user has folders in their profile that Administrators own. They move one here, set our own list, and may still
        # have it open. Nothing about it tells it from ours but the proof.
        $user = "cmd.exe /c for %d in (LocalLow Local\Temp) do if not exist $state move ""%USERPROFILE%\AppData\%d"" $state"
        $null = [AsUser]::Run('ownrmm-lifecycle', $password, "$env:SystemRoot\System32\$user & echo x> $state\theirs & icacls $state /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /remove %USERNAME%")
        $script:note = "the user made $(if (Test-Path $state) { (Get-Acl -LiteralPath $state).Sddl } else { 'nothing, so an administrator stood in' })"
        if (-not (Test-Path $state)) { New-Folder $state; Set-Content "$state\theirs" 'x' }
        $ErrorActionPreference = 'Continue'
        New-Token | & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "$PSScriptRoot\write-input.ps1" -AllowUnsignedScripts 2>&1 | Out-Null
        Want ($LASTEXITCODE -eq 0) $false 'write-input.ps1'; Want (Test-Path $fixed) $false 'no token was written there'
        New-Folder "$Work\in"; Write-File "$Work\in\token.txt" (New-Token)
        Test-Refused "SERVERHOST=$serverHost ENROLLFILE=""$Work\in\token.txt""" 112
        Want ((Get-ChildItem $state -Force).Name -join ' ') 'theirs' 'what is in it'; Remove-Item "$Work\in" -Recurse -Force
    }
    'refuse-folder-link' = {
        New-Folder "$Work\elsewhere"; Write-File "$Work\elsewhere\enroll.input" (New-Token)
        $null = New-Item -ItemType Junction -Path $state -Target "$Work\elsewhere"
        Test-Refused "SERVERHOST=$serverHost" 112
        Want ((Get-ChildItem "$Work\elsewhere").Name -join ' ') 'enroll.input' 'the folder the link names'
        $null = [Junction]::RemoveDirectoryW($state); Remove-Item "$Work\elsewhere" -Recurse -Force
    }
    'refuse-readable-input' = {
        New-State; Write-File $fixed (New-Token) 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)'
        Test-Refused "SERVERHOST=$serverHost" 114
        Want (Test-Path $fixed) $true 'the input stays'
    }
    'refuse-input-among-others' = {
        # The file is protected. The folder it is in belongs to everybody.
        $open = "$Work\open"; $null = New-Item -ItemType Directory -Path $open; Write-File "$open\input" (New-Token)
        icacls $open /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
        Test-Refused "SERVERHOST=$serverHost ENROLLFILE=""$open\input""" 114
        Remove-Item $open -Recurse -Force
    }
    'refuse-damaged-trust-line' = { Write-Fixed "$(New-Token)`r`nownrmm-trust-v1.x"; Test-Refused "SERVERHOST=$serverHost" 115 }
    'refuse-both-choices' = { Write-Fixed (New-Input "$(New-Token)`r`n$trust"); Test-Refused "SERVERHOST=$serverHost" 115 }
    'refuse-no-choice' = { Write-Fixed (New-Token); Test-Refused "SERVERHOST=$serverHost" 123; Want (Get-Left) 'enroll.input' 'what is left' }
    'refuse-trust-without-a-token' = { Write-Fixed $trust; Test-Refused "SERVERHOST=$serverHost" 113; Want (Get-Left) 'enroll.input' 'what is left' }
    'refuse-not-a-token' = { Write-Fixed 'hello'; Test-Refused "SERVERHOST=$serverHost" 115; Want ([System.IO.File]::ReadAllText($fixed)) 'hello' 'the file is untouched' }
    'refuse-no-rollback' = { Write-Fixed; Test-Refused "SERVERHOST=$serverHost DISABLEROLLBACK=1" 0; Want (Test-Path "$state\enroll.token") $false 'no copy of the token' }
    'refuse-for-one-user' = { Write-Fixed; Test-Refused "SERVERHOST=$serverHost ALLUSERS=""""" 0 }

    'install' = {
        # The helper makes the folder and the file, and refuses to run twice.
        $token = New-Token
        $helper = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        $token | & $helper -NoProfile -File "$PSScriptRoot\write-input.ps1" -AllowUnsignedScripts | Out-Null
        Want $LASTEXITCODE 0 'write-input.ps1'; Want ([System.IO.File]::ReadAllText($fixed)) (New-Input $token) 'the input'
        # The last three are ignored: the place is fixed, and nothing restarts the PC.
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost INSTALLDIR=C:\other TARGETDIR=C:\other REBOOT=Force") 0 'the installation'
        Test-Agent $one 'installed'
        Want (Test-Path $fixed) $false 'the input is gone'
        Want ([System.IO.File]::ReadAllText("$state\enroll.token")) $token 'the protected copy'
        Want ([System.IO.File]::ReadAllText("$state\config.json")) "{""allow_unsigned_scripts"":true,""format"":1,""origin_host"":""$serverHost""}" 'the configuration'
        Want ((Get-Events) -join ' ') '100' 'events'
        Want ([bool](Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object { $_.PSChildName -eq $one.Code })) $true 'it is listed'
        # A job sends the same command with a new token. Its settings are not taken, and its token is not left behind.
        $token = New-Token; Write-Fixed (New-Input $token); $before = [System.IO.File]::ReadAllText("$state\config.json")
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=other.lifecycle.invalid") 0 'the same package again'
        Test-Agent $one 'after the same package again'
        Want ([System.IO.File]::ReadAllText("$state\config.json")) $before 'the configuration, again'
        Want ([System.IO.File]::ReadAllText("$state\enroll.token")) $token 'the new token'
        Want (Test-Path $fixed) $false 'the new input is gone'
    }
    'refuse-made-up-older-product' = {
        # Named on the command line, an older product would be removed, whatever it is.
        Write-Fixed; Test-Refused 'OLDERFOUND={11111111-2222-3333-4444-555555555555}' 117
        Want ([bool](Select-String -Path "$Work\$($script:case)-1.log" -Pattern '(Deleting|Removing) OLDERFOUND property')) $true 'it was forgotten'
        Want ([bool](Select-String -Path "$Work\$($script:case)-1.log" -Pattern 'configure --repair 0 --older "" ')) $true 'and not believed'
    }
    'install-announced' = {
        # Group Policy announces a package before it is installed. Any user can start it then, elevated.
        Want (Invoke-Msi "/jm ""$first"" /qn") 0 'announcing it'; Write-Fixed
        $code = Invoke-AsUser "/i $($one.Code) /qn SERVERHOST=evil.invalid"
        $script:note = "a user got $code"
        Want ($code -eq 0) $false 'a user chose the server'
        Want (Test-Path "$state\config.json") $false 'and nothing is configured'; Want (Test-Path $fixed) $true 'the input stays'
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the installation'; Test-Agent $one 'installed'
    }
    'install-named-input' = {
        New-Folder "$Work\in put"; Write-File "$Work\in put\token.txt" (New-Input)
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost ENROLLFILE=""$Work\in put\token.txt"" SERVERPROXY=proxy.lifecycle.invalid:3128") 0 'the installation'
        Test-Agent $one 'installed'
        Want (Test-Path "$Work\in put\token.txt") $false 'the input is gone'
        Want ([System.IO.File]::ReadAllText("$state\config.json") -match '"proxy":"proxy.lifecycle.invalid:3128"') $true 'the proxy'
    }
    'install-other-host' = {
        Write-Fixed; Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=other.lifecycle.invalid") 0 'the installation'
        Test-Agent $one 'installed'
        Want ([System.IO.File]::ReadAllText("$state\config.json") -match 'other.lifecycle.invalid') $true 'the same package, another server'
    }
    'install-that-knows-its-server' = {
        # After a power cut Windows can forget a product and keep nothing of it (error 1712). The settings are still there,
        # so the plain upgrade command is enough.
        New-State; $token = New-Token; Write-File "$state\enroll.token" $token
        Write-File "$state\config.json" "{""allow_unsigned_scripts"":true,""format"":1,""origin_host"":""$serverHost""}"; $before = Get-Settings
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the installation'; Test-Agent $two 'installed'; Want (Get-Settings) $before 'the settings'
    }
    'install-restart-pending' = {
        $manager = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        $old = (Get-ItemProperty $manager).PSObject.Properties['PendingFileRenameOperations']
        Set-ItemProperty $manager PendingFileRenameOperations -Type MultiString -Value "\??\$Work\never", ''
        Install-First; Test-Agent $one 'installed'
        if ($old) { Set-ItemProperty $manager PendingFileRenameOperations -Type MultiString -Value $old.Value } else { Remove-ItemProperty $manager PendingFileRenameOperations }
    }
    'install-as-a-job' = {
        # What another management tool does: LocalSystem runs one command line.
        Write-Fixed
        $a = New-ScheduledTaskAction -Execute 'msiexec.exe' -Argument "/i ""$first"" /qn /norestart SERVERHOST=$serverHost"
        $null = Register-ScheduledTask -TaskName 'OwnRMM lifecycle' -Action $a -User 'S-1-5-18' -RunLevel Highest -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries)
        Start-ScheduledTask 'OwnRMM lifecycle'
        Start-Sleep -Milliseconds 500
        Wait-Until { (Get-ScheduledTask 'OwnRMM lifecycle').State -eq 'Ready' } 120 'the job'
        Want (Get-ScheduledTaskInfo 'OwnRMM lifecycle').LastTaskResult 0 'the job'
        Unregister-ScheduledTask 'OwnRMM lifecycle' -Confirm:$false
        Test-Agent $one 'installed'; Want (Test-Path $fixed) $false 'the input is gone'
    }
    'install-with-transform' = {
        # Group Policy gives a package its properties in a transform (PK-29).
        $null = & "$PSScriptRoot\make-transform.ps1" -Package $first -ServerHost $serverHost -Out "$Work\server.mst"
        foreach ($bad in @{ ServerHost = "https://$serverHost" }, @{ ServerHost = $serverHost; EnrollFile = New-Token }, @{ ServerHost = $serverHost; ServerProxy = 'a" --b' }) {
            $refused = $false
            try { $null = & "$PSScriptRoot\make-transform.ps1" -Package $first -Out "$Work\bad.mst" @bad } catch { $refused = $true }
            Want "$refused $(Test-Path "$Work\bad.mst")" 'True False' "a transform with $($bad.Keys -join ' and ')"
        }
        Write-Fixed; Want (Invoke-Msi "/i ""$first"" /qn TRANSFORMS=""$Work\server.mst""") 0 'the installation'
        Test-Agent $one 'installed'; Want (Test-Path $fixed) $false 'the input is gone'
        Want (Invoke-Msi "/i ""$second"" /qn TRANSFORMS=""$Work\server.mst""") 0 'the same transform with a newer package'; Test-Agent $two 'upgraded'
    }
    'install-by-startup-script' = {
        # Group Policy has nobody on the PC who writes the input. A startup script does, as SYSTEM (PK-30).
        New-Folder "$Work\share"; $file = "$Work\share\token.txt"; $token = New-Token
        $owner = { if (Test-Path $fixed) { (Get-Acl -LiteralPath $fixed).Sddl } }
        Write-File $file "$token`r`n"; Want (Invoke-StartupScript $file) 0 'the script'
        Want (& $owner) 'O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)' 'whose the input is'; Want ([System.IO.File]::ReadAllText($fixed)) "$token`r`n$allow" 'what is in it'
        Remove-Item $file; $token = New-Token; Write-File $file $token; Want (Invoke-StartupScript $file) 0 'the script again'
        Want ([System.IO.File]::ReadAllText($fixed)) "$token`r`n$allow" 'a new token replaces the old one'
        # What Windows PowerShell's > writes.
        Remove-Item $file; [System.IO.File]::WriteAllText($file, "$token`r`n", [System.Text.Encoding]::Unicode); Want (Invoke-StartupScript $file) 0 'a token in UTF-16'
        Want ([System.IO.File]::ReadAllText($fixed)) "$token`r`n$allow" 'is read as well'
        foreach ($bad in "$token`r`n$allow", ('x' * 2000), '') {
            Remove-Item $file; Write-File $file $bad; Want (Invoke-StartupScript $file) 1 "a file of $($bad.Length) bytes"
            Want ([System.IO.File]::ReadAllText($fixed)) "$token`r`n$allow" 'and the input stays'
        }
        Want ((Get-Reasons) -join ' ') '140 140 140' 'the reasons'
        Remove-Item $file; Write-File $file $token 'O:BAG:SYD:P(D;;FR;;;SY)(A;;FA;;;BA)'; Want (Invoke-StartupScript $file) 1 'a file that the PC may not read'
        Want (Invoke-StartupScript "$Work\nowhere\token.txt") 1 'a folder that is not there'; Want (Test-Path $fixed) $true 'and the input stays'
        Remove-Item $file -Force; Want (Invoke-StartupScript $file) 0 'without a token file'; Want (Get-Reasons)[-1] 141 'it says so'; Want (Test-Path $fixed) $false 'the input it wrote is gone'
        Write-File $fixed (New-Input); Want (Invoke-StartupScript $file) 0 'and again'; Want (Test-Path $fixed) $true 'an input of an administrator stays'
        # A folder without a record may be a user's, so nothing in it is touched (PK-9).
        $record9 = (Get-ItemProperty -LiteralPath $folders).($state.ToLowerInvariant()); Remove-Item $fixed; Remove-Item $folders; Write-File $file $token
        Want (Invoke-StartupScript $file) 1 'a folder that nobody vouches for'; Want (Test-Path "$state\folder.id") $true 'and it is left alone'
        $null = New-Item -Path $folders; Set-ItemProperty -LiteralPath $folders -Name $state.ToLowerInvariant() -Value $record9; Want (Invoke-StartupScript $file) 0 'the last one'
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the installation'; Test-Agent $one 'installed'
        Want (Invoke-StartupScript $file) 0 'after the installation'; Want (Test-Path $fixed) $false 'no token for a PC that has the agent'
    }
    'install-as-a-job-of-another-tool' = {
        # The tool runs as LocalSystem, may be 32-bit, has no console, gives the token as a variable and keeps the output (PK-33 to PK-36).
        $token = New-Token; $job = { param($More, $Value = $token, $Sum = (Get-FileHash $first).Hash, $HostName = $serverHost) Invoke-ToolJob "-Package ""$first"" -Sha256 $Sum -ServerHost $HostName -AllowUnsignedScripts -WaitSeconds 1 $More" $Value }
        $named = '-TokenVariable OWNRMM_LIFECYCLE_TOKEN'
        Want (& $job $named -Sum ('0' * 64)) 1 'another SHA-256'; Test-Gone 'another SHA-256'
        Want (& $job $named -Value '') 1 'an empty variable'; Want (& $job '-TokenVariable NOT_THERE') 1 'a variable that is not there'; Test-Gone 'no token'
        foreach ($wrong in "-TokenVariable $token", "-Token $token", $token) { Want (& $job $wrong) 1 'a token on the command line'; Want ($script:said -match 'revoke') $true 'it says what to do'; Test-Gone 'a token on the command line' }
        Want (& $job "$named -Pins $('a' * 64)") 1 'an argument that there is not'; Test-Gone 'an argument that there is not'
        Want (& $job $named -Value 'something else') 1 'something that is no token'; Test-Gone 'no token either'
        # A job that was cut off left its input. This one fails too, after setup has configured the agent, and leaves none.
        Write-Fixed; $bad = New-Variant $first 5825 'fail'
        Want (Invoke-ToolJob "-Package ""$bad"" -Sha256 $((Get-FileHash $bad).Hash) -ServerHost $serverHost -AllowUnsignedScripts $named" $token) 1 'a package that fails'
        Test-Nothing 'a package that fails'; Want (Test-Path $fixed) $false 'and leaves no input'; Want (Test-Path "$state\enroll.token") $false 'nor the service''s copy'
        Want ($script:said -match 'MsiInstaller, event 11722') $true 'the reason is in the output'; Want ($script:said -match 'event 100:') $false 'and no word of success'
        Want (& $job $named) 3 'installed, and there is no server'; Test-Agent $one 'installed'
        Want (Test-Path $fixed) $false 'the input is gone'; Want ([System.IO.File]::ReadAllText("$state\enroll.token")) $token 'the token waits for the server'
        # The same command with a new token is the cure for one that has run out.
        [System.IO.File]::Delete("$state\enroll.token"); $token = New-Token
        Want (& $job $named) 3 'the same command again'; Test-Agent $one 'repaired'; Want ([System.IO.File]::ReadAllText("$state\enroll.token")) $token 'the new token'
        # Setup would not take the other name, and the token would go to the first server.
        $before = Get-Settings; Want (& $job $named -HostName 'other.lifecycle.invalid') 1 'another server'; Test-Agent $one 'another server'; Want (Get-Settings) $before 'another server, settings'; Want (Test-Path $fixed) $false 'no input for another server'
    }
    'install-as-a-job-while-something-is-in-the-way' = {
        # Another installation is running. The job waits for it, and meanwhile nobody can change what it has compared (PK-34, PK-35).
        $copy = "$Work\job.msi"; Copy-Item $second $copy; Write-Fixed; $run = Start-Setup (New-Variant $first 5825 'wait') "SERVERHOST=$serverHost" $false; Wait-Hold $run
        Start-ToolJob "-Package ""$copy"" -Sha256 $((Get-FileHash $copy).Hash) -ServerHost $serverHost -AllowUnsignedScripts -WaitSeconds 1 -TokenVariable OWNRMM_LIFECYCLE_TOKEN" (New-Token)
        Start-Sleep -Seconds 14; Want (Get-ScheduledTask 'OwnRMM lifecycle').State 'Running' 'the job waits'
        foreach ($try in @{ write = { [System.IO.File]::Open($copy, 'Open', 'Write', 'ReadWrite, Delete').Dispose() }; rename = { [System.IO.File]::Move($copy, "$copy.x") }; delete = { [System.IO.File]::Delete($copy) } }.GetEnumerator()) {
            $refused = $false; try { & $try.Value } catch { $refused = $true }; Want $refused $true "$($try.Key) while the job holds the package"
        }
        Continue-Setup; Want $run.Wait() 0 'the other installation'; Want (Wait-ToolJob) 3 'the job'; Test-Agent $two 'the job''s package'; Want (Test-Path $fixed) $false 'no input'
        # The variable is gone from the process that reads it, before anything else starts from there.
        [Environment]::SetEnvironmentVariable('OWNRMM_LIFECYCLE_TOKEN', (New-Token)); & "$PSScriptRoot\write-input.ps1" -AllowUnsignedScripts -TokenVariable OWNRMM_LIFECYCLE_TOKEN | Out-Null
        Want ([Environment]::GetEnvironmentVariable('OWNRMM_LIFECYCLE_TOKEN')) '' 'the variable'; & "$PSScriptRoot\write-input.ps1" -Remove | Out-Null; Want (Test-Path $fixed) $false 'removed'
    }
    'repair-with-a-planted-package' = {
        # Somebody makes the folder of the installation again and puts a package there with the same codes and another
        # program. A repair by the product's code would run that as LocalSystem (PK-38).
        New-Folder "$Work\from"; New-Folder "$Work\copy"; $name = [System.IO.Path]::GetFileName($first); Copy-Item $first "$Work\from\$name"; Copy-Item $first "$Work\copy\$name"
        $planted = "$Work\planted.exe"; $b = [System.IO.File]::ReadAllBytes((Expand-Program $first $Work)); $at = [System.Text.Encoding]::ASCII.GetString($b, 0, 512).IndexOf('DOS mode'); Want ($at -gt 0) $true 'a place to change'
        $b[$at] = 0x64; [System.IO.File]::WriteAllBytes($planted, $b); $image = (Get-FileHash $planted).Hash
        & "$PSScriptRoot\build.ps1" -Exe $planted -Notices (Expand-Notices $first $Work) -Architecture $(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }) -Version $one.Version -Out "$Work\planted.msi" | Out-Null
        $db = New-Object OwnRMMSetup.Database "$Work\planted.msi", 1; $db.Run('UPDATE `Property` SET `Value` = ? WHERE `Property` = ''ProductCode''', @($one.Code)); $db.SetSummary(@{ 9 = (Get-PackageCode $first) }); $db.Commit(); $db.Dispose()
        Write-Fixed; Want (Invoke-Msi "/i ""$Work\from\$name"" /qn SERVERHOST=$serverHost") 0 'the installation'; Test-Source 'installed'; $before = Get-Settings
        Copy-Item "$Work\planted.msi" "$Work\from\$name" -Force
        foreach ($try in "/fomus $($one.Code)", "/i $($one.Code) REINSTALL=ALL REINSTALLMODE=amus", "/fomus ""$Work\copy\$name""") {
            Want ((Invoke-Msi "$try /qn") -eq 0) $false $try; Want ([bool](Select-String -LiteralPath "$Work\$($script:case)-$($script:log).log" -SimpleMatch 'Failed to resolve source' -Quiet)) $true "$try, Windows finds no package"; Want ((Get-FileHash $exe).Hash -eq $image) $false "$try, the planted program"
            Test-Agent $one $try; Want (Get-Settings) $before "$try, settings"; Test-Source $try
        }
        Want (Invoke-Msi "/fvomus ""$Work\copy\$name"" /qn") 0 'a repair with the package'; Test-Agent $one 'repaired'; Test-Source 'repaired'
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the upgrade'; Test-Agent $two 'upgraded'; Test-Source 'upgraded'
    }
    'repair-sources-after-other-events' = {
        # The service sees to it as well (PK-38), for an installation that was taken back or cut off.
        New-Folder "$Work\from"; $name = [System.IO.Path]::GetFileName($first); Copy-Item $first "$Work\from\$name"; Write-Fixed
        Want (Invoke-Msi "/i ""$Work\from\$name"" /qn SERVERHOST=$serverHost") 0 'the installation'
        $run = Start-Setup (New-Variant $second 5825 'wait') '' $false; Wait-Hold $run; $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'an upgrade that is cancelled'
        Test-Agent $one 'cancelled'; Test-Source 'cancelled'
        $list = (Get-ChildItem 'HKLM:\SOFTWARE\Classes\Installer\Products' | Where-Object { $_.GetValue('ProductName') -eq 'OwnRMM Agent' }).PSPath + '\SourceList'
        Set-ItemProperty -LiteralPath $list -Name LastUsedSource -Value "n;1;$Work\from\"; Set-ItemProperty -LiteralPath "$list\Net" -Name 1 -Value "$Work\from\"; Set-ItemProperty -LiteralPath "$list\Net" -Name 2 -Value "$Work\copy\"; Set-ItemProperty -LiteralPath "$list\Media" -Name 1 -Value ';'
        Restart-Service OwnRMMAgent; Start-Sleep -Seconds 2; Test-Source 'after a start of the service'
        # A package that is only announced is still to come from its folder.
        Want (Invoke-Msi "/jm ""$second"" /qn") 0 'the announcement'; Restart-Service OwnRMMAgent; Start-Sleep -Seconds 2
        Want (Invoke-Msi "/i $($two.Code) /qn") 0 'the announced package, by its code'; Test-Agent $two 'announced'; Test-Source 'announced'
    }
    'repair-from-another-folder' = {
        # Group Policy installed it from a share, and an administrator repairs it with a copy (Q-175). Without v Windows looks at the share only.
        New-Folder "$Work\from"; New-Folder "$Work\copy"; $name = [System.IO.Path]::GetFileName($first); Copy-Item $first "$Work\from\$name"; Copy-Item $first "$Work\copy\$name"
        Write-Fixed; Want (Invoke-Msi "/i ""$Work\from\$name"" /qn SERVERHOST=$serverHost") 0 'the installation'; Remove-Item "$Work\from" -Recurse -Force
        [System.IO.File]::Delete("$state\enroll.token"); $token = New-Token; Write-Fixed (New-Input $token)
        Want (Invoke-Msi "/fvomus ""$Work\copy\$name"" /qn") 0 'the repair'; Test-Agent $one 'repaired'
        Want ([System.IO.File]::ReadAllText("$state\enroll.token")) $token 'the new token'; Want (Test-Path $fixed) $false 'the input is gone'
    }
    'install-over-script' = {
        # The unsigned scripts of P1.6h installed this PC. The package takes it over, and it stays the same device.
        $scripts = "$oldScripts\install.ps1"
        $token = New-Token
        $old = "$Work\old"; New-Folder $old; Copy-Item (Expand-Program $first $old) "$old\ownrmm-agent.exe"
        $token | & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File $scripts -Origin $serverHost -TokenStdin -AllowUnsignedScripts -AgentExe "$old\ownrmm-agent.exe" | Out-Null
        Want $LASTEXITCODE 0 'the script'; $before = Get-Settings
        Want (Invoke-Msi "/i ""$second"" /qn SERVERHOST=$serverHost") 0 'the package'
        Test-Agent $two 'taken over'; Want (Get-Settings) $before 'the settings'
    }
    'install-script-during-a-removal' = {
        # The console removed the agent and the clean-up is not finished. The unsigned scripts have to wait for it (PK-22).
        $scripts = "$oldScripts\install.ps1"
        New-State; Write-File "$state\removal.pending" ''
        $old = "$Work\old"; New-Folder $old; Copy-Item (Expand-Program $first $old) "$old\ownrmm-agent.exe"
        $ErrorActionPreference = 'Continue'
        $said = @(New-Token | & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File $scripts -Origin $serverHost -TokenStdin -AllowUnsignedScripts -AgentExe "$old\ownrmm-agent.exe" 2>&1 | ForEach-Object { "$_" })
        Want ($LASTEXITCODE -eq 0) $false 'the script'; Want ($said -join ' ' -replace '\s+', ' ' -match 'uninstall\.ps1') $true 'it says what to do'
        Want ([bool](Get-Service OwnRMMAgent -ErrorAction SilentlyContinue)) $false 'service'
        Want (Get-Left) 'removal.pending' 'what is in the folder'
        Want (Test-Path $program) $false 'the program that is being removed was not replaced'; Remove-Item $old -Recurse -Force
    }
    'install-killed' = {
        $waiting = New-Variant $first 5825 'wait'
        $token = New-Token; Write-Fixed (New-Input $token)
        $run = Start-Setup $waiting "SERVERHOST=$serverHost" $false; Wait-Hold $run
        Want (Test-Path "$state\enroll.token") $true 'it was in the middle'
        Stop-Setup $run
        Want (Test-Path $fixed) $true 'the input is still there'
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the next try'
        Test-Agent $one 'the next try'
        Want ([System.IO.File]::ReadAllText("$state\enroll.token")) $token 'the token'
        Want (Test-Path $fixed) $false 'the input is gone'
    }
    'install-cancelled' = {
        $waiting = New-Variant $first 5825 'wait'
        $retried = $false
        for ($try = 1; $try -le 3; $try++) {
            if (-not (Test-Path -LiteralPath $fixed)) { Write-Fixed }
            $run = Start-Setup $waiting "SERVERHOST=$serverHost" $false; Wait-Hold $run
            $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'cancelled'
            $logPath = "$Work\$($script:case)-$($script:log).log"
            if ($try -lt 3 -and (Test-Path -LiteralPath $program) -and (Test-RefusedFileRemoveLocked $logPath)) {
                $retried = $true
                $script:note = $(if ($script:note) { "$($script:note); " } else { '' }) + "cancelled retried after Info 1903 FileRemove lock on attempt $try"
                $until = [DateTime]::UtcNow.AddSeconds(10)
                while ((Test-Path -LiteralPath $program) -and [DateTime]::UtcNow -lt $until) {
                    Remove-Item -LiteralPath $program -Recurse -Force -ErrorAction SilentlyContinue
                    if (Test-Path -LiteralPath $program) { Start-Sleep -Milliseconds 100 }
                }
                if (Test-Path -LiteralPath $program) { break }
                Clear-ScheduledExeDeletes
                continue
            }
            break
        }
        if ($retried) { Want (Get-Scheduled) '' 'cancelled, nothing is scheduled after retry' }
        Test-Nothing 'cancelled'; Want (Get-Left) 'enroll.input' 'only the input is left'
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the next try'; Test-Agent $one 'the next try'
    }

    'join-at-the-first-install' = {
        # The PC enrolls in signed-script mode (PK-24). It makes its key now, so there is no mark.
        $helper = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $token = New-Token; $ErrorActionPreference = 'Continue'
        $token | & $helper -NoProfile -File "$PSScriptRoot\write-input.ps1" 2>&1 | Out-Null
        Want ($LASTEXITCODE -eq 0) $false 'write-input.ps1 without a choice'; Want (Test-Path $state) $false 'it wrote nothing'
        $token | & $helper -NoProfile -File "$PSScriptRoot\write-input.ps1" -TrustLine $trust | Out-Null
        Want ([System.IO.File]::ReadAllText($fixed)) (New-Input $token $trust) 'the input'
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the installation'; Test-Agent $one 'installed'
        Want (Test-Path $fixed) $false 'the input is gone'
        Want ([System.IO.File]::ReadAllText("$state\config.json")) "{""format"":1,""origin_host"":""$serverHost"",""trust"":""$trust""}" 'the configuration'
        Want ((Get-Trust)[0]) 'This PC is in signed-script mode.' 'the PC'; Want ([bool]((Get-Trust) -match '^Refuses')) $false 'there is no mark'
        $said = Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='OwnRMM'] and EventID=100]]" -MaxEvents 1
        Want ($said.Message -match 'is in signed-script mode') $true 'event 100 says so'
        # The same command goes to every PC. Neither the choice to go without nor a repair takes it out again.
        $before = Get-Settings; $kept = (Get-FileHash $record).Hash; Write-Fixed (New-Input $token)
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the same package, with the choice to go without'
        Test-Agent $one 'after that'; Want (Get-Settings) $before 'the settings'; Want (Get-FileHash $record).Hash $kept 'the record'
        # Another root key is refused, and the agent goes on with the first.
        Write-Fixed (New-Input (New-Token) $otherTrust)
        Want (Invoke-Msi "/i ""$second"" /qn") 1603 'another root key'; Want ((Get-Events) -contains 124) $true 'event 124'
        Test-Agent $one 'refused'; Want (Get-Settings) $before 'the settings, again'; Want (Get-FileHash $record).Hash $kept 'the record, again'
        Remove-Item $fixed -Force
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the upgrade'; Test-Agent $two 'upgraded'; Want (Get-FileHash $record).Hash $kept 'the record, upgraded'
        Invoke-Removal "/x ""$second"" /qn" 'the removal'; Test-Gone 'removed'
    }
    'join-in-an-upgrade-that-is-cancelled' = {
        # Whatever the installation did to the mode, an undo takes it back (PK-24, item 2).
        Install-First; $before = Get-Settings; $waiting = New-Variant $second 5825 'wait'
        Write-Fixed $trust; $run = Start-Setup $waiting '' $false; Wait-Hold $run
        Want (Test-Path $record) $true 'it was in the middle'
        $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'cancelled'
        Test-Agent $one 'cancelled'; Want (Get-Settings) $before 'the settings'; Want (Test-Path $record) $false 'the record'
        Want ((Get-Trust)[0] -match 'NOT in signed-script mode') $true 'the PC'
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the next try'; Test-Agent $two 'the next try'
        Want ((Get-Trust)[0]) 'This PC is in signed-script mode.' 'the PC, after the next try'; Want (Test-Path $fixed) $false 'the input is gone'
    }
    'join-killed' = {
        # Cut off between the configuration and the end. The same command brings the PC into the mode.
        $waiting = New-Variant $first 5825 'wait'
        Write-Fixed (New-Input (New-Token) $trust); $run = Start-Setup $waiting "SERVERHOST=$serverHost" $false; Wait-Hold $run
        Stop-Setup $run
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'the next try'; Test-Agent $one 'the next try'
        Want ((Get-Trust)[0]) 'This PC is in signed-script mode.' 'the PC'
    }
    'join-by-the-script' = {
        $scripts = "$oldScripts\install.ps1"
        $shell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $ErrorActionPreference = 'Continue'
        $old = "$Work\old"; New-Folder $old; Copy-Item (Expand-Program $first $old) "$old\ownrmm-agent.exe"
        New-Token | & $shell -NoProfile -File $scripts -Origin $serverHost -TokenStdin -AgentExe "$old\ownrmm-agent.exe" 2>&1 | Out-Null
        Want ($LASTEXITCODE -eq 0) $false 'the script without a choice'; Test-Nothing 'without a choice'
        New-Token | & $shell -NoProfile -File $scripts -Origin $serverHost -TokenStdin -TrustLine $trust -AgentExe "$old\ownrmm-agent.exe" | Out-Null
        Want $LASTEXITCODE 0 'the script'; Want ((Get-Trust)[0]) 'This PC is in signed-script mode.' 'the PC'
        $kept = (Get-FileHash $record).Hash
        Want (Invoke-Msi "/i ""$second"" /qn SERVERHOST=$serverHost") 0 'the package'; Test-Agent $two 'taken over'
        Want (Get-FileHash $record).Hash $kept 'the record'; Remove-Item $old -Recurse -Force
    }

    'repair' = {
        Install-First; $before = Get-Settings
        Stop-Agent; Remove-Item -LiteralPath $exe -Force; sc.exe failure OwnRMMAgent reset= 0 actions= '""' | Out-Null
        icacls $program /inheritance:e | Out-Null
        Want (Invoke-Msi "/fvomus ""$first"" /qn") 0 'the repair'
        Test-Agent $one 'repaired'; Want (Get-Settings) $before 'the settings'
        sc.exe delete OwnRMMAgent | Out-Null; Stop-Process -Name ownrmm-agent -Force -ErrorAction SilentlyContinue
        Wait-Until { -not (Get-Service OwnRMMAgent -ErrorAction SilentlyContinue) -and -not (Get-Process ownrmm-agent -ErrorAction SilentlyContinue) } 30 'the service to go'
        Want (Invoke-Msi "/fvomus ""$first"" /qn SERVERHOST=other.invalid ENROLLFILE=C:\x") 0 'a repair with properties'
        Test-Agent $one 'repaired again'; Want (Get-Settings) $before 'the settings, again'
    }
    'repair-damaged' = {
        # The same size and place, other bytes.
        Install-First; Stop-Agent
        $f = [System.IO.File]::Open($exe, 'Open', 'ReadWrite'); $f.Position = 100000; $f.WriteByte(1); $f.WriteByte(2); $f.Dispose()
        Want (Invoke-Msi "/fvomus ""$first"" /qn") 0 'the repair'; Test-Agent $one 'repaired'
    }
    'upgrade-over-other-program' = {
        # The program on the disk is not the one that the old package installed, as after the agent's own update.
        Install-First; $before = Get-Settings; Stop-Agent
        $f = [System.IO.File]::Open($exe, 'Open', 'ReadWrite'); $f.Position = 100000; $f.WriteByte(1); $f.WriteByte(2); $f.Dispose()
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the upgrade'; Test-Agent $two 'upgraded'; Want (Get-Settings) $before 'the settings'
    }
    'repair-by-a-user' = {
        # Some versions of Windows let any user start a repair, which runs elevated. It finds no package (PK-38), and a property
        # that they add must reach nothing.
        Install-First; $before = Get-Settings
        sc.exe failure OwnRMMAgent reset= 0 actions= '""' | Out-Null
        $code = Invoke-AsUser "/fomus $($one.Code) /qn SERVERHOST=evil.invalid ENROLLFILE=C:\evil"
        $script:note = "a user got $code"
        Want ($code -eq 0) $false 'the repair'; Want (Get-Settings) $before 'the settings'
        Wait-Until { (Get-Service OwnRMMAgent).Status -eq 'Running' } 20 'the service'; Want (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant() $one.Image 'the program'
    }
    'repair-by-a-user-without-a-start' = {
        # A user asks to remove a feature that there is not. What starts the agent must not be skipped for that.
        Install-First; $before = Get-Settings; $codes = @()
        foreach ($line in "/i $($one.Code) /qn REINSTALL=ALL REINSTALLMODE=amus REMOVE=Nothing", "/fomus $($one.Code) /qn REMOVE=Nothing", "/i $($one.Code) /qn REINSTALL=ALL REMOVE=agent") {
            $codes += Invoke-AsUser $line
            Test-Agent $one "after $line"; Want (Get-Settings) $before "the settings after $line"
        }
        # To remove everything and to install it again at once. A user gets neither of the two.
        $codes += Invoke-AsUser "/i $($one.Code) /qn REMOVE=ALL REINSTALL=ALL"
        Test-Agent $one 'after a user removed and reinstalled'; Want (Get-Settings) $before 'the settings after that'
        # An administrator who does it gets a repair that ends with a running agent as well.
        $codes += Invoke-Msi "/i $($one.Code) /qn REINSTALL=ALL REINSTALLMODE=amus REMOVE=Nothing"
        Test-Agent $one 'after an administrator did it'
        $script:note = "got $($codes -join ', ')"
    }
    'repair-refused-with-an-old-record' = {
        # Windows skipped the commit action of a finished install, so its undo record is still there. A repair that is
        # refused must not go back to before that install (PK-15).
        Install-First; $before = Get-Settings
        New-Folder "$state\setup-undo"
        Write-File "$state\setup-undo\config.json" "{""format"":1,""origin_host"":""old.lifecycle.invalid""}"
        Write-File "$state\setup-undo\record" "ownrmm-setup-undo-v1`nconfig.json`n"
        Write-Fixed 'hello'
        Want (Invoke-Msi "/fvomus ""$first"" /qn") 1603 'the repair'; Want ((Get-Events) -contains 115) $true 'event 115'
        Want (Get-Settings) $before 'the settings'; Remove-Item $fixed -Force; Test-Agent $one 'refused'
    }
    'repair-during-a-removal' = {
        # The console removes the agent and has got as far as deleting the service. The deployment job runs again.
        Install-First; Stop-Agent; sc.exe delete OwnRMMAgent | Out-Null
        Remove-Item "$state\enroll.token" -Force; Write-File "$state\removal.pending" ''
        $before = (Get-FileHash "$state\config.json").Hash
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 1603 'without a token'; Want ((Get-Events) -contains 113) $true 'event 113'
        Want (Test-Path "$state\removal.pending") $true 'the removal goes on'; Want (Get-FileHash "$state\config.json").Hash $before 'the configuration'
        $token = New-Token; Write-Fixed (New-Input $token)
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 0 'with a token'
        Test-Agent $one 'installed over the removal'; Want ([System.IO.File]::ReadAllText("$state\enroll.token")) $token 'the new token'
    }
    'upgrade' = {
        Install-First; $before = Get-Settings
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the upgrade'
        Test-Agent $two 'upgraded'; Want (Get-Settings) $before 'the settings'
        Want (Invoke-Msi "/i ""$first"" /qn SERVERHOST=$serverHost") 1603 'the older one'
        Test-Agent $two 'after the older one was refused'; Want (Get-Settings) $before 'the settings, again'
    }
    'upgrade-same-version' = {
        # Another build of the same version replaces the one that is there.
        Install-First; $other = New-Variant $first 1 'fail'
        $db = New-Object OwnRMMSetup.Database $other, 1
        $db.Run('DELETE FROM `InstallExecuteSequence` WHERE `Action` = ''Test''', @()); $db.Commit(); $db.Dispose()
        Want (Invoke-Msi "/i ""$other"" /qn") 0 'the other build'
        Test-Agent @{ Image = $one.Image; Code = (Read-Package $other).Code } 'replaced'
    }
    'upgrade-cancelled' = {
        Install-First; $before = Get-Settings; $waiting = New-Variant $second 5825 'wait'
        $run = Start-Setup $waiting 'SERVERPROXY=proxy.lifecycle.invalid:1' $false; Wait-Hold $run
        Want ((Get-FileHash $exe).Hash.ToLowerInvariant()) $two.Image 'it was in the middle'
        Want ((Get-Settings) -eq $before) $false 'the settings were changed'
        $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'cancelled'
        Test-Agent $one 'cancelled'; Want (Get-Settings) $before 'the settings'
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the next try'; Test-Agent $two 'the next try'
    }
    'upgrade-failed-at-the-end' = {
        Install-First; $before = Get-Settings
        Want (Invoke-Msi "/i ""$(New-Variant $second 6505 'fail')"" /qn") 1603 'the upgrade'
        Test-Agent $one 'failed'; Want (Get-Settings) $before 'the settings'
    }
    'upgrade-does-not-start' = {
        # The new agent ends as soon as it starts: its configuration is damaged just before.
        Install-First; $before = Get-Settings; $bad = New-Variant $second 6450 'fail'
        $db = New-Object OwnRMMSetup.Database $bad, 1
        $db.Run('UPDATE `CustomAction` SET `Target` = ? WHERE `Action` = ''Test''', @('[System64Folder]cmd.exe /c echo x> [CommonAppDataFolder]OwnRMM\config.json')); $db.Commit(); $db.Dispose()
        Want (Invoke-Msi "/i ""$bad"" /qn") 1603 'the upgrade'
        Test-Agent $one 'the old agent'; Want (Get-Settings) $before 'the settings'
    }
    'upgrade-killed' = {
        Install-First; $before = Get-Settings; $waiting = New-Variant $second 5825 'wait'
        $run = Start-Setup $waiting '' $false; Wait-Hold $run
        Stop-Setup $run
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the next try'
        Test-Agent $two 'the next try'; Want (Get-Settings) $before 'the settings'
    }
    'upgrade-killed-at-the-end' = {
        # Cut off after Windows has put the new product on record, and before its commit actions.
        Install-First; $before = Get-Settings; $waiting = New-Variant $second 6505 'wait'; $new = Read-Package $waiting
        $run = Start-Setup $waiting '' $false; Wait-Hold $run
        Stop-Setup $run
        Continue-Setup; $tries = @(Invoke-Msi "/i ""$waiting"" /qn"); if ($tries[0] -ne 0) { $tries += Invoke-Msi "/i ""$waiting"" /qn" }
        $script:note = "got $($tries -join ', ')"; Want $tries[-1] 0 'the last try'
        Test-Agent $new 'the next try'; Want (Get-Settings) $before 'the settings'
    }
    'upgrade-file-held' = {
        # Another program has the file open and lets nobody replace it.
        Install-First; $before = Get-Settings
        $held = [System.IO.File]::Open($exe, 'Open', 'Read', 'Read')
        try { $code = Invoke-Msi "/i ""$second"" /qn" } finally { $held.Dispose() }
        Want $code 1603 'the upgrade'
        Test-Agent $one 'the old agent'; Want (Get-Settings) $before 'the settings'
        # Windows had scheduled the exchange for its next restart, which would undo the next try.
        Want (Get-Scheduled) '' 'nothing is scheduled'
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the next try'; Test-Agent $two 'the next try'
        Want ((@(Get-ChildItem -LiteralPath $program -Force | Select-Object -ExpandProperty Name) | Sort-Object) -join ' ') 'ownrmm-agent.exe THIRD-PARTY-NOTICES.txt' 'what is in the folder'
    }
    'busy-refused-while-held' = {
        # A scanner has the new program open while a refused install takes it back. Windows renames it and deletes it at the
        # next restart, or leaves it where it is. The next try has to work without help, at the latest when the scanner is done.
        foreach ($share in 'ReadWrite, Delete', 'Read') {
            $run = Start-Setup (New-Variant $first 4010 'wait') "SERVERHOST=$serverHost" $false; Wait-Hold $run
            $held = [System.IO.File]::Open($exe, 'Open', 'Read', $share)
            try {
                Continue-Setup; Want $run.Wait() 1603 "$share, without a token"
                $left = @(Get-ChildItem -LiteralPath $program -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name -replace '^TB.*\.tmp$', 'TB*.tmp' }) -join ' '
                Write-Fixed; $code = Invoke-Msi "/i ""$second"" /qn SERVERHOST=$serverHost"
                $script:note = "$($script:note) $($share): left '$left', then $code."
            } finally { $held.Dispose() }
            if ($code -ne 0) { Want $code 1603 "$share, a clean refusal"; Want (Invoke-Msi "/i ""$second"" /qn SERVERHOST=$serverHost") 0 "$share, the next try" }
            Test-Agent $two "$share, afterwards"; Want (Get-Scheduled) '' "$share, nothing is scheduled"
            Want ((@(Get-ChildItem -LiteralPath $program -Force | Select-Object -ExpandProperty Name) | Sort-Object) -join ' ') 'ownrmm-agent.exe THIRD-PARTY-NOTICES.txt' "$share, what is in the folder"
            Invoke-Removal "/x ""$second"" /qn" "$share, the removal"; Test-Gone "$share, removed"
        }
    }
    'busy-taken-back-while-held' = {
        # A scanner has the new program open while an upgrade is taken back, and lets nobody delete it. A moment is no reason
        # to keep the new one. Windows alone leaves the old one for the restart then (PK-18). The second is stopped so early
        # that only the files were written.
        Install-First; $before = Get-Settings
        foreach ($at in 6505, 4002) {
            Undo-Held (Start-Setup (New-Variant $second $at 'wait') '' $false) 8
            Test-Clean $one "an upgrade taken back at $at"; Want (Get-Settings) $before "the settings, $at"
        }
        # Held beyond PK-28 (20 s) throughout rollback: the previous agent runs immediately from ownrmm-agent.rollback.exe
        # before any restart or retry, while the PK-18 deferred fallback (event 104, protected way back, delete+rename)
        # stays intact (Q-246). Test both late (6505) and right after InstallFiles (4002), keeping the lock open across
        # follow-up refused/failed retries, and then verify unlocked in-place recovery and successful upgrade.
        foreach ($at in 6505, 4002) {
            $held = Undo-Held (Start-Setup (New-Variant $second $at 'wait') '' $false) 300 -KeepHeld
            try {
                Test-Waiting $two $one "held beyond PK-28, $at"; Want (Get-Settings) $before "its settings, $at"
                if ($at -eq 4002) {
                    # While the replacement stays held open, another try that is refused, a refused repair of the old
                    # version (which carries the same bytes as the way back), and an upgrade that fails to start must
                    # all keep the previous agent running immediately and preserve the PK-18 fallback.
                    Write-Fixed 'hello'; Want (Invoke-Msi "/i ""$second"" /qn") 1603 'a held try that is refused'; Remove-Item $fixed -Force; Test-Waiting $two $one 'held refused'
                    Write-Fixed 'hello'; Want (Invoke-Msi "/fvomus ""$first"" /qn") 1603 'a held repair that is refused'; Remove-Item $fixed -Force; Test-Waiting $two $one 'held repair refused'
                    $bad = New-Variant $second 6450 'fail'; $db = New-Object OwnRMMSetup.Database $bad, 1
                    $db.Run('UPDATE `CustomAction` SET `Target` = ? WHERE `Action` = ''Test''', @('[System64Folder]cmd.exe /c echo x> [CommonAppDataFolder]OwnRMM\config.json')); $db.Commit(); $db.Dispose()
                    Want (Invoke-Msi "/i ""$bad"" /qn") 1603 'a held try that does not start'; Test-Waiting $two $one 'held did not start'; Want (Get-Settings) $before 'the settings after held retries'
                }
            } finally { if ($held) { $held.Dispose() } }
            # Once the lock is released, a refused retry restores ownrmm-agent.exe cleanly in place (PK-18 item 2).
            Write-Fixed 'hello'; Want (Invoke-Msi "/i ""$second"" /qn") 1603 "unlocked refused retry, $at"; Remove-Item $fixed -Force
            Test-Clean $one "unlocked retry healed in place, $at"; Want (Get-Settings) $before "unlocked retry settings, $at"
        }
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the next try'; Test-Clean $two 'the next try'; Want (Get-Settings) $before 'the settings afterwards'
    }
    'busy-repair-taken-back-while-held' = {
        # A repair with a package older than the program, as after the agent's own update. The newer program has to come back
        # immediately, both after MakeRoom (6450) and when stopped right after / during file copying (4002 and live
        # mid-InstallFiles cancellation) (PK-17, PK-18, Q-246).
        foreach ($at in 6450, 4002) {
            $repair = New-Repair $at; Write-Fixed; Want (Invoke-Msi "/i ""$repair"" /qn SERVERHOST=$serverHost") 0 "install for repair at $at"; $before = Get-Settings; $this = @{ Image = $two.Image; Code = (Read-Package $repair).Code }
            New-Folder "$Work\newer"; $newer = Expand-Program $second "$Work\newer"; Stop-Agent; Copy-Item -LiteralPath $newer -Destination $exe -Force; Start-Service OwnRMMAgent; Remove-Item "$Work\newer" -Recurse -Force
            Undo-Held (Start-Setup $repair 'REINSTALL=ALL REINSTALLMODE=amus' $false) 8
            Test-Clean $this "repair taken back at $at (brief hold)"; Want (Get-Settings) $before "settings after brief hold at $at"
            # Held beyond PK-28 (20 s): previous agent runs immediately from ownrmm-agent.rollback.exe while held.
            $held = Undo-Held (Start-Setup $repair 'REINSTALL=ALL REINSTALLMODE=amus' $false) 300 -KeepHeld
            try {
                Test-Waiting @{ Image = $one.Image; Code = $this.Code } $two "repair held beyond PK-28 at $at"
                # A second repair while still held keeps the previous agent running and preserves the PK-18 fallback.
                $run2 = Start-Setup $repair 'REINSTALL=ALL REINSTALLMODE=amus' $false; Wait-Hold $run2; $run2.Cancel(); Continue-Setup; Want $run2.Wait() 1602 "second held repair at $at"
                Test-Waiting @{ Image = $one.Image; Code = $this.Code } $two "second held repair at $at"
            } finally { if ($held) { $held.Dispose() } }
            # Once released, a cancelled repair restores ownrmm-agent.exe cleanly in place.
            Undo-Held (Start-Setup $repair 'REINSTALL=ALL REINSTALLMODE=amus' $false) 0
            Test-Clean $this "unlocked repair healed in place at $at"; Want (Get-Settings) $before "settings after unlocked repair at $at"
            Invoke-Removal "/x $($this.Code) /qn" "remove after repair at $at"; Test-Gone "removed after repair at $at"
        }
        # Live cancellation during InstallFiles on the unmodified package while locking the replacement against deletion.
        Install-First; $before = Get-Settings
        New-Folder "$Work\newer"; $newer = Expand-Program $second "$Work\newer"; Stop-Agent; Copy-Item -LiteralPath $newer -Destination $exe -Force; Start-Service OwnRMMAgent; Remove-Item "$Work\newer" -Recurse -Force
        $script:log++
        $live = [Setup]::StartWatching($first, 'REINSTALL=ALL REINSTALLMODE=amus', $false, "$Work\$($script:case)-$($script:log).log", $exe, $one.Image)
        try {
            Want $live.Wait() 1602 'live repair cancelled during InstallFiles'
            Want $live.Held $true 'live repair held replacement during InstallFiles'
            Test-Waiting $one $two 'live repair cancelled during InstallFiles'
            Want (Get-Settings) $before 'settings after live InstallFiles cancel'
        } finally { $live.ReleaseHold() }
        # Removing while OwnRMMAgent runs from ownrmm-agent.rollback.exe must remove everything and drop pending renames (PK-18 item 3, PK-21).
        Invoke-Removal "/x ""$first"" /qn" 'remove while running from rollback copy'
        Test-Gone 'removed from rollback copy'; Want (Get-Scheduled) '' 'pending renames dropped on removal'
    }
    'busy-over-the-scripts-taken-back' = {
        # The first package over an agent of the unsigned scripts. No old package makes room, so Windows leaves the old
        # program for the restart. A second try that is taken back must leave that alone.
        $where = $oldScripts; $shell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        $old = "$Work\old"; New-Folder $old; Copy-Item (Expand-Program $first $old) "$old\ownrmm-agent.exe"
        New-Token | & $shell -NoProfile -File "$where\install.ps1" -Origin $serverHost -TokenStdin -AllowUnsignedScripts -AgentExe "$old\ownrmm-agent.exe" | Out-Null
        Want $LASTEXITCODE 0 'the script'; $before = Get-Settings
        foreach ($seconds in 300, 0) {
            Undo-Held (Start-Setup (New-Variant $second 6450 'wait') '' $false) $seconds
            $names = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PSObject.Properties['PendingFileRenameOperations'].Value | ForEach-Object { $_ -replace '^[^\\]*\\\?\?\\' })
            $at = [array]::LastIndexOf($names, $exe); $waiting = $(if ($at -gt 0) { $names[$at - 1] })
            Want ($waiting -and (Test-Path -LiteralPath $waiting) -and (Get-FileHash -LiteralPath $waiting).Hash -eq $one.Image) $true "held for $seconds s, the old program comes back at the restart"
            Want (Get-FileHash $exe).Hash.ToLowerInvariant() $two.Image "held for $seconds s, the program until then"; Want ((Get-Products) -join ' ') '' "held for $seconds s, products"; Want (Get-Settings) $before "held for $seconds s, the settings"
        }
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the next try'; Test-Clean $two 'the next try'; Want (Get-Settings) $before 'the settings afterwards'
        Remove-Item $old -Recurse -Force
    }
    'busy-old-program-held-for-a-while' = {
        # Something has the old program open from before the start and lets go in the middle. Windows has replaced nothing then,
        # or only later, so nothing may be moved away that does not come back.
        Install-First; $before = Get-Settings; $codes = @()
        # The second package, then another one with the same program, which cannot be told from the old one.
        foreach ($next in $second, $first) { foreach ($at in 3900, 4002, 4500, 6450) {
            if ($at -eq 6450 -and $next -eq $second) { continue }
            foreach ($how in 'goes on', 'is cancelled') {
                $package = New-Variant $next $at 'wait'
                $db = New-Object OwnRMMSetup.Database $package, 1
                $db.Run('INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES (?, ?, ?, ?)', @('Fail', (34 + 1024 + 2048), 'TARGETDIR', '[System64Folder]cmd.exe /c exit 9'))
                $db.Run('INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES (?, ?)', @('Fail', 6505)); $db.Commit(); $db.Dispose()
                $held = [System.IO.File]::Open($exe, 'Open', 'Read', 'Read')
                try { $run = Start-Setup $package '' $false; Wait-Hold $run } finally { $held.Dispose() }
                if ($how -ne 'goes on') { $run.Cancel() }
                Continue-Setup; $code = $run.Wait(); $codes += "$at $code"; Want ($code -in 1602, 1603) $true "let go at $at, it $how, the end ($code)"
                Test-Clean $one "let go at $at, it $how"; Want (Get-Settings) $before "the settings, $at, it $how"
            }
        } }
        $script:note = $codes -join ', '
        foreach ($code in Get-Products) { Invoke-Removal "/x $code /qn" 'the removal' }
        # A repair with the program that is there already.
        foreach ($at in 4002, 4500, 6505) {
            $repair = New-Repair $at; Write-Fixed; Want (Invoke-Msi "/i ""$repair"" /qn SERVERHOST=$serverHost") 0 'the installation'; $this = Read-Package $repair
            $held = [System.IO.File]::Open($exe, 'Open', 'Read', 'Read')
            try { $run = Start-Setup $repair 'REINSTALL=ALL REINSTALLMODE=amus' $false; Wait-Hold $run } finally { $held.Dispose() }
            $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 "a repair, $at"; Test-Clean $this "a repair, $at"
            Continue-Setup; Invoke-Removal "/x $($this.Code) /qn" "the removal, $at"; Test-Gone "removed, $at"
        }
    }
    'busy-pc' = {
        # Every file of ours is opened again and again, and there is no processor time left. A step may be slow. One that is
        # refused works once the PC is quiet. A removal leaves nothing, also where the scanner lets nobody delete what it reads.
        # It reads seven files of others too. With four threads and only one file left, somebody would always have that one
        # open, and Windows deletes no such file for anybody.
        $late = New-Variant $second 6505 'fail'; $others = "$Work\others"; New-Folder $others; 1..7 | ForEach-Object { Set-Content "$others\$_" 'x' }
        $seen = @()
        foreach ($share in 'ReadWrite, Delete', 'Read') {
            foreach ($step in 'refused', 'install', 'again', 'failed', 'upgrade', 'remove') {
                if ($step -in 'install', 'again') { Write-Fixed }
                $line = @{ refused = "/i ""$first"" /qn SERVERHOST=$serverHost"; install = "/i ""$first"" /qn SERVERHOST=$serverHost"; again = "/i ""$first"" /qn"; failed = "/i ""$late"" /qn"; upgrade = "/i ""$second"" /qn"; remove = "/x ""$second"" /qn" }[$step]
                $clock = [System.Diagnostics.Stopwatch]::StartNew(); $busy = New-Object Busy @($program, $state, $others), $share, 200
                try { $code = Invoke-Msi $line } finally { $busy.Dispose() }
                $seen += @($busy.Files() | Where-Object { $_ -notlike "$others\*" } | ForEach-Object { $_.Replace($program, 'program').Replace($state, 'state') })
                $script:note = "$($script:note) $step $code in $([int]$clock.Elapsed.TotalSeconds) s"
                if ($step -eq 'refused') {
                    # Windows takes its own program back after our rollback has run. One that was open then stays, and goes with the next.
                    Want $code 1603 "$share, without a token"; Want ((Get-Products) -join ' ') '' "$share, refused, products"
                    Want ([bool](Get-Service OwnRMMAgent -ErrorAction SilentlyContinue)) $false "$share, refused, service"; Want (Test-Path -LiteralPath $state) $false "$share, refused, state folder"; continue
                }
                if ($step -eq 'remove') {
                    # 3010 is the answer when Windows itself could not delete the program at once. It is gone all the same.
                    Want ($code -in 0, 3010) $true "$share, the removal ended with $code"; Test-Gone "$share, removed"
                    Want ((Get-Events) -contains 131) $false "$share, event 131"
                } else {
                    if ($step -eq 'failed') { Want $code 1603 "$share, the upgrade that fails" }
                    # Where the scanner lets others delete, nothing it does may stop an installation. Only the service may take
                    # longer to start than Windows waits (event 122).
                    elseif ($share -ne 'Read' -and (Get-Events) -notcontains 122) { Want ($code -in 0, 3010) $true "$share, $step ended with $code" }
                    elseif ($code -notin 0, 3010) { if ($step -ne 'upgrade' -and -not (Test-Path $fixed)) { Write-Fixed }; Want (Invoke-Msi $line) 0 "$share, $step, the next try after $code" }
                    Test-Agent $(if ($step -eq 'upgrade') { $two } else { $one }) "$share, $step"
                    if ($step -ne 'failed') { Want (Get-Scheduled) '' "$share, $step, nothing is scheduled" }
                }
            }
            # What Windows still has to do at its next restart does not stop an installation before that.
            Install-First; Test-Agent $one "$share, installed after all of it"; Want (Get-Scheduled) '' "$share, nothing is scheduled"
            Invoke-Removal "/x ""$first"" /qn" "$share, the last removal"; Test-Gone "$share, the end"
        }
        # That the scanner met what matters: the undo record, the copy that ends a removal, and the settings.
        foreach ($name in 'state\setup-undo\', 'program\removal\', 'state\config.json') { Want ([bool]($seen -like "$name*")) $true "$name was opened" }
        $script:note = "$($script:note); opened: $(($seen | Sort-Object -Unique) -replace '[0-9a-f]{16,}', '*' -join ' ')"
        Remove-Item $others -Recurse -Force
    }

    'update-that-never-connects' = {
        # The newer package's own program. It runs, and there is no server. The recovery service is ended once meanwhile.
        Install-First; $script:settings = Get-Settings; Start-Update (Expand-Program $second $Work)
        Wait-Until { (Get-Image) -eq $two.Image } 60 'the new program'; Start-Sleep -Seconds 10
        Want ([bool](Get-AgentProcess)) $true 'the new agent runs'
        Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name = 'OwnRMMRecovery'").ProcessId -Force
        Test-Updated $one 'rolled back' 'timeout_connect' 180
    }
    'update-that-ends-at-its-start' = {
        # A program of Windows. As a service it ends at once.
        Install-First; $script:settings = Get-Settings; Start-Update "$env:SystemRoot\System32\where.exe"
        Test-Updated $one 'rolled back' '(exited|not_started)' 120
    }
    'update-that-is-healthy' = {
        # This script says in the new agent's name that the server has acknowledged its heartbeat.
        Install-First; $script:settings = Get-Settings; Start-Update (Expand-Program $second $Work)
        Wait-Until { (Get-Image) -eq $two.Image -and (Get-AgentProcess) } 60 'the new agent'; Start-Sleep -Seconds 5; $now = Get-AgentProcess
        while (Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue) {
            try { Write-Sealed "$updates\health.mark" 'update-health' "{""at_ms"":$([Awake]::Milliseconds()),""id"":""$transaction"",""process"":[$($now[0]),""$($now[1])""],""stage"":""acknowledged""}" } catch { $null = $_ }
            Start-Sleep -Milliseconds 500
        }
        Test-Updated $two 'installed' 'no reason to give' 60
    }
    'update-with-the-program-held-open' = {
        Install-First; $script:settings = Get-Settings; $before = Get-AgentProcess; $held = [System.IO.File]::Open($exe, 'Open', 'Read', 'Read')
        try { Start-Update (Expand-Program $second $Work); Wait-Until { -not (Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue) } 90 'the end' } finally { $held.Dispose() }
        Test-Updated $one 'failed' 'swap_denied' 10; Want ((Get-AgentProcess) -join ' ') ($before -join ' ') 'the agent has never stopped'
    }
    'package-older-than-the-agent' = {
        # Windows has the first package on record and would take both (PK-25).
        Install-First; Set-OtherProgram $two $second; $before = Get-Settings
        foreach ($try in "/fvomus ""$first""", "/i ""$(New-Variant $first 6590 'fail')""") {
            $script:began = Get-LastEvent; Want (Invoke-Msi "$try /qn") 1603 $try; Test-Event 125
            Test-Clean @{ Image = $two.Image; Code = $one.Code } $try; Want (Get-Settings) $before "$try, settings"
        }
        $said = Get-EventText 125; Want ($said -match "version $([regex]::Escape($two.Version))\.") $true "it names the version ($said)"
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the same version'; Test-Clean $two 'the same version'
    }
    'package-older-than-the-agent-of-the-scripts' = {
        $scripts = "$oldScripts\install.ps1"
        $old = "$Work\old"; New-Folder $old; Copy-Item (Expand-Program $second $old) "$old\ownrmm-agent.exe" -Force
        New-Token | & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File $scripts -Origin $serverHost -TokenStdin -AllowUnsignedScripts -AgentExe "$old\ownrmm-agent.exe" | Out-Null
        Want $LASTEXITCODE 0 'the script'; Write-Kept $two.Version; $before = Get-Settings
        Want (Invoke-Msi "/i ""$first"" /qn") 1603 'the older package'; Test-Event 125
        Wait-Until { (Get-Service OwnRMMAgent).Status -eq 'Running' } 30 'the agent'; Want (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant() $two.Image 'the program'
        Want (Get-Scheduled) '' 'nothing is scheduled'; Want (Get-Settings) $before 'the settings'; Want ((Get-Products) -join ' ') '' 'products'
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the same version'; Test-Agent $two 'the same version'
    }
    'package-and-a-damaged-record' = {
        Install-First; Stop-Agent; Write-Kept $one.Version; $f = [System.IO.File]::Open("$state\update-trust.cache", 'Open', 'ReadWrite'); $f.Position = 60; $f.WriteByte(1); $f.Dispose()
        Want (Invoke-Msi "/i ""$second"" /qn") 1603 'the newer package'; Test-Event 126
        Want (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant() $one.Image 'the program'; Write-Kept $one.Version
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'with a good record'; Test-Clean $two 'with a good record'
    }
    'package-in-the-middle-of-an-update' = {
        Start-Probation; Want (Invoke-Msi "/i ""$second"" /qn") 0 'the package'
        Test-Updated $two 'failed' 'superseded' 60; Test-Clean $two 'the package wins'
    }
    'package-refused-in-the-middle-of-an-update' = {
        # The candidate's version counts, although nothing is proven yet. Some versions of Windows let any user start this repair.
        Start-Probation; Want (Invoke-Msi "/fvomus ""$first"" /qn") 1603 'the older package'; Test-Event 125
        Test-Updated $one 'rolled back' '(exited|program_changed|timeout_connect)' 120; Test-Clean $one 'the old agent'
    }
    'package-taken-back-in-the-middle-of-an-update' = {
        # Its agent has run already, and its note says so.
        $waiting = New-Variant $second 6505 'wait'; Start-Probation
        $run = Start-Setup $waiting '' $false; Wait-Hold $run; Want (Test-Path "$updates\package.note") $true 'the note'
        $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'cancelled'
        Test-Updated $one 'rolled back' '(exited|program_changed|timeout_connect)' 120; Test-Clean $one 'the old agent'
    }
    'package-cut-off-in-the-middle-of-an-update' = {
        $waiting = New-Variant $second 5825 'wait'; Start-Probation
        $run = Start-Setup $waiting '' $false; Wait-Hold $run; Want (Test-Path "$updates\package.note") $true 'the note'; Stop-Setup $run
        # Windows takes it back only when the next installation runs.
        Test-Updated $one 'rolled back' '(exited|program_changed|timeout_connect)' 120
        # Windows takes it back when the next installation of anything runs, and would bring the program back that was there
        # when it began: the one that has failed since.
        Want (Invoke-Msi "/i ""$second"" /qn SERVERHOST=""a"""" --input """"b""") 1603 'a refused one'; Wait-Until { (Get-Service OwnRMMAgent).Status -eq 'Running' } 60 'an agent'
        Want (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant() $one.Image 'the program that has failed does not come back'; Test-Clean $one 'after the refused one'
        Want (Invoke-Msi "/i ""$second"" /qn") 0 'the next try'; Test-Clean $two 'the next try'
    }
    'package-cures-a-quarantine' = {
        Start-Quarantine
        # One that is taken back changes nothing.
        $run = Start-Setup (New-Variant $second 5825 'wait') '' $false; Wait-Hold $run; Want (Get-StartMode) 'Auto' 'enabled for the package'
        $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'cancelled'
        Wait-Until { (Get-StartMode) -eq 'Disabled' } 60 'the quarantine again'; Want ([bool](Get-AgentProcess)) $false 'nothing runs in quarantine'
        # The old version is older than the candidate that has failed, and is what is needed.
        Want (Invoke-Msi "/fvomus ""$first"" /qn") 0 'the package'
        Wait-Until { -not (Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue) } 60 'the end'; Wait-Until { -not (Test-Path -LiteralPath $updates) } 30 'an empty update folder'
        Test-Clean $one 'cured'; $said = @(& $exe updates show 2>&1 | ForEach-Object { "$_" }) -join '; '; Want ($said -match 'failed \(superseded\)') $true "what the PC remembers ($said)"
    }
    'package-after-a-package-in-the-middle-of-an-update' = {
        # One has succeeded, and before the recovery service has seen it a second one is refused, and a third is taken back.
        Start-Probation; Stop-Recovery; Want (Invoke-Msi "/i ""$second"" /qn") 0 'the first'
        $script:began = Get-LastEvent; Want (Invoke-Msi "/i ""$(New-Variant $second 6590 'fail')"" /qn SERVERHOST=""a"""" --input """"b""") 1603 'the second'; Test-Event 110
        $run = Start-Setup (New-Variant $second 5835 'wait') '' $false; Wait-Hold $run; $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'the third'
        Resume-Recovery; Test-Updated $two 'failed' 'superseded' 120; Test-Clean $two 'the first one stands'
    }
    'package-exchanged-in-the-middle-of-an-update' = {
        # Something moves another program over the package's before its agent starts. The package must not call that a success.
        $waiting = New-Variant $second 5835 'wait'; Start-Probation; Stop-Recovery
        $run = Start-Setup $waiting '' $false; Wait-Hold $run; [System.IO.File]::WriteAllBytes($exe, [System.IO.File]::ReadAllBytes("$Work\other.bin")); Continue-Setup
        Want $run.Wait() 1603 'the package'; Test-Event 111; Resume-Recovery
        Test-Updated $one 'rolled back' '(exited|program_changed|timeout_connect)' 120; Test-Clean $one 'the old agent'
    }
    'quarantine-with-damaged-records' = {
        Start-Quarantine; Stop-Recovery
        foreach ($record in "$updates\transaction.cache", "$state\update-trust.cache") { $f = [System.IO.File]::Open($record, 'Open', 'ReadWrite'); $f.Position = 60; $f.WriteByte(1); $f.Dispose() }
        Resume-Recovery; Want (Invoke-Msi "/fvomus ""$first"" /qn") 1603 'the package'; Test-Event 126
        $said = @(& $exe updates new-record --none-retired 2>&1 | ForEach-Object { "$_" }) -join ' '; Want $LASTEXITCODE 0 "a new record ($said)"
        Want (Invoke-Msi "/fvomus ""$first"" /qn") 0 'the package, with a new record'
        Wait-Until { -not (Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue) } 60 'the end'; Wait-Until { -not (Test-Path -LiteralPath $updates) } 30 'an empty update folder'; Test-Clean $one 'cured'
    }
    'scripts-in-the-middle-of-an-update' = {
        # The recovery service rests, so that a slow PC has the time it needs.
        Start-Probation; $before = Get-AgentProcess; Stop-Recovery; $ErrorActionPreference = 'Continue'
        foreach ($name in 'install.ps1', 'uninstall.ps1') {
            $script = "$oldScripts\$name"
            $more = $(if ($name -eq 'install.ps1') { @('-Origin', $serverHost, '-TokenStdin', '-AllowUnsignedScripts', '-AgentExe', "$Work\other.bin") } else { @() })
            $said = @(New-Token | & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File $script @more 2>&1 | ForEach-Object { "$_" }) -join ' ' -replace '\s+', ' '
            Want ($LASTEXITCODE -eq 0) $false $name; Want ($said -match 'not over') $true "$name says why ($said)"
        }
        $said = @(& $exe uninstall --skip-report 2>&1 | ForEach-Object { "$_" }) -join ' '; Want ($LASTEXITCODE -eq 0) $false 'the command'; Want ($said -match 'not over') $true "the command says why ($said)"
        Want ((Get-AgentProcess) -join ' ') ($before -join ' ') 'the agent goes on'
        # Stopped, so that the end comes at once.
        Stop-Agent; Resume-Recovery; Test-Updated $one 'rolled back' '(exited|timeout_connect)' 120
    }
    'remove-in-the-middle-of-an-update' = {
        Start-Probation; Invoke-Removal "/x ""$first"" /qn" 'the removal'; Test-Gone 'removed'; Test-NoUpdate 'removed'
        Test-Event 102; $said = Get-EventText 102; Want ($said -match 'had not enrolled') $true "it does not say that the server knows ($said)"
        # What is left of an update that is over goes too.
        Install-First; Stop-Agent; New-Folder $updates; foreach ($left in 'candidate.exe', 'spare.bin') { Write-File "$updates\$left" 'x' }
        Invoke-Removal "/x ""$first"" /qn" 'the second removal'; Test-Gone 'the second removal'; Test-NoUpdate 'the second removal'
    }
    'remove-taken-back-in-the-middle-of-an-update' = {
        $waiting = New-Variant $first 4000 'wait'; $db = New-Object OwnRMMSetup.Database $waiting, 1
        $db.Run('UPDATE `InstallExecuteSequence` SET `Condition` = ''REMOVE="ALL"'' WHERE `Action` = ''Test''', @()); $db.Commit(); $db.Dispose()
        $this = Read-Package $waiting; Start-Probation $waiting
        $run = Start-Setup $this.Code 'REMOVE=ALL' $true; Wait-Hold $run; Want (Test-Path $exe) $false 'it was in the middle'; Start-Sleep -Seconds 15
        Want ([bool](Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue)) $true 'the recovery service waits'
        $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'cancelled'
        Test-Updated $one 'rolled back' '(exited|program_changed|timeout_connect)' 120; Test-Clean $this 'the old agent'
        Remove-Item "$Work\go" -ErrorAction SilentlyContinue; Continue-Setup
    }
    'remove' = {
        Install-First
        # What scripts may leave behind: a read-only file, and a link to something that is not ours.
        New-Folder "$Work\mine"; Set-Content "$Work\mine\keep.txt" 'keep'
        New-Folder "$state\jobs\old"; Set-Content "$state\jobs\old\a b.txt" 'x'; Set-ItemProperty "$state\jobs\old\a b.txt" IsReadOnly $true
        $null = New-Item -ItemType Junction -Path "$state\jobs\old\link" -Target "$Work\mine"
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        Invoke-Removal "/x ""$first"" /qn" 'the removal'
        Want ($clock.Elapsed.TotalSeconds -lt 90) $true "in time ($([int]$clock.Elapsed.TotalSeconds) s)"
        Test-Gone 'removed'; Want (Get-Content "$Work\mine\keep.txt") 'keep' 'what the link named'
        Test-Refused "SERVERHOST=$serverHost" 113 'installing again without a new token'
        Install-First; Test-Agent $one 'installed again'
    }
    'remove-one-feature' = {
        # The package has one feature. Without it there is nothing left, so this is a removal like any other.
        Install-First; Invoke-Removal "/i ""$first"" /qn REMOVE=Agent" 'the removal'; Test-Gone 'removed'
    }
    'refuse-remove-and-reinstall' = {
        # Windows would install it again and run the actions of a removal as well, which erase the identity.
        Install-First; $before = Get-Settings
        Want (Invoke-Msi "/i ""$first"" /qn REMOVE=ALL REINSTALL=ALL") 1603 'both at once'
        Test-Agent $one 'refused'; Want (Get-Settings) $before 'the settings'
    }
    'remove-damaged' = {
        # Nothing of ours can run any more. Windows can still remove the package.
        Install-First; Stop-Agent; Remove-Item -LiteralPath $exe -Force
        Invoke-Removal "/x $($one.Code) /qn" 'the removal' -KeepState; Test-Nothing 'removed'
    }
    'remove-planted-program' = {
        # Somebody deleted the state folder, and a user made it again with a program inside.
        Install-First; Stop-Agent
        takeown.exe /F $state /A /R /D Y 2>&1 | Out-Null; icacls.exe $state /reset /T /C /Q 2>&1 | Out-Null; Remove-Item $state -Recurse -Force
        $null = New-Item -ItemType Directory "$state\removal"; Set-Content "$state\keep.txt" 'keep'
        Add-Type -TypeDefinition ('static class P { static void Main() { System.IO.File.WriteAllText(@"WORK\planted-ran.txt", "x"); } }'.Replace('WORK', $Work)) -OutputAssembly "$state\removal\ownrmm-agent.exe" -OutputType ConsoleApplication
        Invoke-Removal "/x ""$first"" /qn" 'the removal' -KeepState; Test-Nothing 'removed'
        Want (Test-Path "$Work\planted-ran.txt") $false 'the planted program ran'
        Want (Get-Content "$state\keep.txt") 'keep' 'the folder of somebody else'
        Want ((Get-Events) -contains 131) $true 'event 131'
    }
    'remove-by-the-script' = {
        # The unsigned scripts install and remove, and take no folder for theirs that has no proof (PK-9).
        $where = $oldScripts
        $shell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $ErrorActionPreference = 'Continue'
        $old = "$Work\old"; New-Folder $old; Copy-Item (Expand-Program $first $old) "$old\ownrmm-agent.exe"
        New-Token | & $shell -NoProfile -File "$where\install.ps1" -Origin $serverHost -TokenStdin -AllowUnsignedScripts -AgentExe "$old\ownrmm-agent.exe" | Out-Null
        Want $LASTEXITCODE 0 'install.ps1'; Want ([bool](Get-Item -LiteralPath $folders -ErrorAction SilentlyContinue)) $true 'the record'
        # What a job leaves that was cut off: a script that only SYSTEM can open, a link, and a second name of a file that
        # is somewhere else. That file keeps its list, by which an administrator may only read it.
        New-Folder "$Work\elsewhere"; $keep = "$Work\elsewhere\keep"; Write-File $keep 'x'
        New-Folder "$state\jobs"; New-Folder "$state\jobs\one"; Write-File "$state\jobs\one\script.ps1" 'x' 'O:BAG:SYD:P(A;;FA;;;SY)'
        $null = New-Item -ItemType Junction -Path "$state\jobs\one\link" -Target "$Work\elsewhere"
        $null = New-Item -ItemType HardLink -Path "$state\jobs\one\second-name" -Target $keep
        icacls $keep /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:R' | Out-Null; $list = (Get-Acl -LiteralPath $keep).Sddl
        & $shell -NoProfile -File "$where\uninstall.ps1" -SkipReport | Out-Null
        Want $LASTEXITCODE 0 'uninstall.ps1'; Test-Gone 'removed by the script'
        Want (@(Get-ChildItem $env:ProgramData -Filter 'OwnRMM*' -Force).Count) 0 'nothing under another name'
        Want (Get-Acl -LiteralPath $keep).Sddl $list 'what the links name'; [System.IO.File]::Delete($keep); Remove-Item "$Work\elsewhere" -Recurse -Force
        New-Folder $state; Set-Content "$state\theirs" 'x'
        & $shell -NoProfile -File "$where\uninstall.ps1" -SkipReport 2>&1 | Out-Null
        Want ($LASTEXITCODE -eq 0) $false 'a folder of somebody else'; Want ((Get-ChildItem $state -Force).Name -join ' ') 'theirs' 'what is in it'
        Remove-Item $old -Recurse -Force
    }
    'remove-by-the-console-after-the-scripts' = {
        # The clean-up of a console's removal has the agent's own program clear the state folder, as LocalSystem. Another
        # name for the program at the end says that all of it is gone.
        $scripts = "$oldScripts\install.ps1"
        $old = "$Work\old"; New-Folder $old; Copy-Item (Expand-Program $first $old) "$old\ownrmm-agent.exe"
        New-Token | & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File $scripts -Origin $serverHost -TokenStdin -AllowUnsignedScripts -AgentExe "$old\ownrmm-agent.exe" | Out-Null
        Want $LASTEXITCODE 0 'the script'
        Stop-Agent; sc.exe delete OwnRMMAgent | Out-Null
        $clean = {
            $a = New-ScheduledTaskAction -Execute $exe -Argument "msi finish-console-removal --state-dir $state"
            $null = Register-ScheduledTask -TaskName 'OwnRMM lifecycle' -Action $a -User 'S-1-5-18' -RunLevel Highest -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries)
            Start-ScheduledTask 'OwnRMM lifecycle'; Start-Sleep -Milliseconds 500
            Wait-Until { (Get-ScheduledTask 'OwnRMM lifecycle').State -eq 'Ready' } 60 'the clean-up'
            (Get-ScheduledTaskInfo 'OwnRMM lifecycle').LastTaskResult; Unregister-ScheduledTask 'OwnRMM lifecycle' -Confirm:$false
        }
        Want (& $clean) 131 'without the mark'; Want (Test-Path "$state\config.json") $true 'nothing is deleted'
        Write-File "$state\removal.pending" ''
        Want (& $clean) 0 'with the mark'; Want (Test-Path $state) $false 'state folder'
        Want ((Get-ChildItem $program -Force).Name -join ' ') 'ownrmm-agent.exe.removed' 'the program'
        Remove-Item $program, $old -Recurse -Force; Remove-Item -LiteralPath $source -ErrorAction SilentlyContinue
    }
    'start-in-a-folder-of-others' = {
        # The state folder is gone, and a user made one of that name. The service must not make it its own (PK-9).
        Install-First; Stop-Agent
        takeown.exe /F $state /A /R /D Y 2>&1 | Out-Null; icacls.exe $state /reset /T /C /Q 2>&1 | Out-Null; Remove-Item $state -Recurse -Force
        Want ([AsUser]::Run('ownrmm-lifecycle', $password, "$env:SystemRoot\System32\cmd.exe /c md $state\theirs")) 0 'the user made it'
        $before = (Get-Acl -LiteralPath $state).Sddl
        # It has to say why (event 112) and stop. A start takes as long as the machine needs, and the restart rules start
        # it again after a refusal, so one look at a set time proves nothing. An agent that took the folder would go on running.
        $states = New-Object System.Collections.Generic.List[string]
        Start-Service OwnRMMAgent -ErrorAction SilentlyContinue
        Wait-Until {
            $states.Add((Get-Service OwnRMMAgent).Status)
            $states[-1] -eq 'Running' -or ($states[-1] -eq 'Stopped' -and (Get-Events) -contains 112)
        } 60 'the service to refuse the folder'
        Want $states[-1] 'Stopped' 'the service'; Want (Get-Acl -LiteralPath $state).Sddl $before 'the folder of somebody else'
        Want ((Get-ChildItem -LiteralPath $state -Force).Name -join ' ') 'theirs' 'what is in it'
        Invoke-Removal "/x ""$first"" /qn" 'the removal' -KeepState
        Want (Get-Acl -LiteralPath $state).Sddl $before 'the folder, after the removal'
        Want ((Get-ChildItem -LiteralPath $state -Force).Name -join ' ') 'theirs' 'what is in it, after the removal'
    }
    'remove-without-a-mark' = {
        # The mark cannot be written, as on a full disk. The removal goes on without it (PK-19).
        Install-First; New-Folder "$state\removal.pending"
        Invoke-Removal "/x ""$first"" /qn" 'the removal'; Test-Gone 'removed'
    }
    'remove-file-held' = {
        # The rest goes at once, the file at the next restart. An installation before that has to survive the restart.
        Install-First
        $held = [System.IO.File]::Open($exe, 'Open', 'Read', 'Read')
        try { Want (Invoke-Msi "/x ""$first"" /qn") 3010 'the removal' } finally { $held.Dispose() }
        Want ([bool](Get-Service OwnRMMAgent -ErrorAction SilentlyContinue)) $false 'service'; Want (Test-Path $state) $false 'state folder'
        Want ([bool](Get-Scheduled)) $true 'the file is scheduled'
        # The file is still held, so the next installation fails, and Windows schedules it once more. The one after that
        # drops all of it, or the next restart would undo it.
        $held = [System.IO.File]::Open($exe, 'Open', 'Read', 'Read')
        try { Write-Fixed; Want (Invoke-Msi "/i ""$second"" /qn SERVERHOST=$serverHost") 1603 'the next one' } finally { $held.Dispose() }
        Remove-Item $fixed -Force; Install-First; Test-Agent $one 'installed again'; Want (Get-Scheduled) '' 'nothing is scheduled'
    }
    'remove-cancelled' = {
        $waiting = New-Variant $first 4000 'wait'
        $db = New-Object OwnRMMSetup.Database $waiting, 1
        $db.Run('UPDATE `InstallExecuteSequence` SET `Condition` = ''REMOVE="ALL"'' WHERE `Action` = ''Test''', @()); $db.Commit(); $db.Dispose()
        $this = Read-Package $waiting
        Write-Fixed; Want (Invoke-Msi "/i ""$waiting"" /qn SERVERHOST=$serverHost") 0 'the installation'; $before = Get-Settings
        $run = Start-Setup $this.Code 'REMOVE=ALL' $true; Wait-Hold $run
        Want (Test-Path $exe) $false 'it was in the middle'
        $run.Cancel(); Continue-Setup; Want $run.Wait() 1602 'cancelled'
        Test-Agent $this 'cancelled'; Want (Get-Settings) $before 'the settings'
        Remove-Item "$Work\go" -ErrorAction SilentlyContinue; Continue-Setup
    }
}

# ---- Running them ----

# A standard account for the cases that need one. Its password is random and never shown.
$password = 'aA1!' + (New-Token).Substring(17, 24)
$account = New-LocalUser -Name 'ownrmm-lifecycle' -Password (ConvertTo-SecureString $password -AsPlainText -Force)
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $account
$script:user = $account.SID.Value
function Get-Reasons {
    $query = "*[System[Provider[@Name='Application'] and (EventID=140 or EventID=141) and EventRecordID > $($script:began)]]"
    return @(Get-WinEvent -LogName Application -FilterXPath $query -Oldest -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
}
# As Group Policy runs it: LocalSystem, in session 0, without a console.
function Invoke-StartupScript([string]$TokenFile) {
    $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -Command ""try { & '$PSScriptRoot\write-input.ps1' -AllowUnsignedScripts -TokenFile '$TokenFile' } catch { exit 1 }"""
    $null = Register-ScheduledTask -TaskName 'OwnRMM lifecycle' -Action $a -User 'S-1-5-18' -RunLevel Highest -Force -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries)
    Start-ScheduledTask 'OwnRMM lifecycle'
    Start-Sleep -Milliseconds 300
    Wait-Until { (Get-ScheduledTask 'OwnRMM lifecycle').State -eq 'Ready' } 60 'the startup script'
    $code = (Get-ScheduledTaskInfo 'OwnRMM lifecycle').LastTaskResult
    Unregister-ScheduledTask 'OwnRMM lifecycle' -Confirm:$false
    return $code
}
# As another management tool runs install-agent.ps1: LocalSystem, session 0, no console, 32-bit where Windows has it.
function Start-ToolJob([string]$Arguments, [string]$Token, [switch]$PolicyOnly) {
    $shell = @("$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\powershell.exe", "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" | Where-Object { Test-Path $_ })[0]
    # The work directory grants Users read access. Protect both captures before redirection.
    Write-File "$Work\job.txt" ''
    $command = if ($PolicyOnly) {
        '-Command Get-ExecutionPolicy -ErrorAction Stop'
    } else {
        "-File ""$PSScriptRoot\install-agent.ps1"" $Arguments"
    }
    Write-File "$Work\job.token" $Token
    [System.IO.File]::WriteAllText("$Work\job.bat", "@echo off`r`nset /p OWNRMM_LIFECYCLE_TOKEN=<""$Work\job.token""`r`n""$shell"" -NoProfile -NonInteractive $command > ""$Work\job.txt"" 2>&1`r`nexit /b %ERRORLEVEL%`r`n")
    $a = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c ""$Work\job.bat"""
    $null = Register-ScheduledTask -TaskName 'OwnRMM lifecycle' -Action $a -User 'S-1-5-18' -RunLevel Highest -Force -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries)
    Start-ScheduledTask 'OwnRMM lifecycle'; Start-Sleep -Milliseconds 300
}
function Wait-ToolJob {
    Wait-Until { (Get-ScheduledTask 'OwnRMM lifecycle').State -eq 'Ready' } 120 'the job'
    $code = (Get-ScheduledTaskInfo 'OwnRMM lifecycle').LastTaskResult; Unregister-ScheduledTask 'OwnRMM lifecycle' -Confirm:$false
    try { $script:said = [System.IO.File]::ReadAllText("$Work\job.txt") }
    finally { Remove-Item -LiteralPath "$Work\job.txt", "$Work\job.token", "$Work\job.bat" -Force }
    Want ($script:said -match 'ownrmm-(enroll|trust)-v1\.') $false 'a token or a trust line in the output'
    return $code
}
function Invoke-ToolJob([string]$Arguments, [string]$Token, [switch]$PolicyOnly) { Start-ToolJob $Arguments $Token -PolicyOnly:$PolicyOnly; return Wait-ToolJob }
function Invoke-AsUser([string]$Arguments) {
    $script:log++
    return [AsUser]::Run('ownrmm-lifecycle', $password, "$env:SystemRoot\System32\msiexec.exe $Arguments /l*v C:\Users\Public\ownrmm-lifecycle-$($script:log).log")
}

function Clear-Machine {
    if (Get-Service OwnRMMRecovery -ErrorAction SilentlyContinue) {
        $id = (Get-CimInstance Win32_Service -Filter "Name = 'OwnRMMRecovery'").ProcessId; sc.exe delete OwnRMMRecovery | Out-Null
        if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1 }
    }
    # It counts its starts there, and rests after five in ten minutes (UP-11). By itself it deletes the key when it ends.
    Remove-Item -LiteralPath 'HKLM:\SOFTWARE\OwnRMM Update Life OwnRMMAgent' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "$Work\go" -ErrorAction SilentlyContinue
    foreach ($code in Get-Products) { Continue-Setup; $null = Invoke-Msi "/x $code /qn" }
    if (Test-Path -LiteralPath $state) {
        if ((Get-Item -LiteralPath $state -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { $null = [Junction]::RemoveDirectoryW($state) }
        else {
            # The keys folder belongs to SYSTEM alone.
            takeown.exe /F $state /A /R /D Y 2>&1 | Out-Null
            icacls.exe $state /reset /T /C /Q 2>&1 | Out-Null
            Remove-Item -LiteralPath $state -Recurse -Force
        }
    }
    Remove-Item "$Work\waiting", "$Work\go", $folders -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $updates) { Remove-Item -LiteralPath $updates -Recurse -Force }
}

$failed = 0; $ran = 0
try {
    foreach ($name in $cases.Keys) {
        if (-not ($Only | Where-Object { $name -like $_ })) { continue }
        $script:case = $name; $script:log = 0; $script:wrong = New-Object System.Collections.Generic.List[string]; $script:note = $null
        $script:began = Get-LastEvent
        $clock = [System.Diagnostics.Stopwatch]::StartNew(); $ran++
        $probe = $name -eq 'install-script-without-arguments'
        try { & $cases[$name] } catch { $script:wrong.Add("stopped: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage.Split("`n")[0])") }
        if (-not $probe) {
            $script:told = @(Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='OwnRMM'] and EventRecordID > $($script:began)]]" -Oldest -ErrorAction SilentlyContinue | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id) $($_.Properties[0].Value)" })
            if ($script:wrong.Count -and (Test-Path -LiteralPath $program)) {
                $leftItems = @(Get-ChildItem -LiteralPath $program -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ', '
                $leftSched = Get-Scheduled
                $script:told += "program folder: [$leftItems]; scheduled: [$leftSched]"
            }
            if ($script:wrong.Count -and (Test-Path -LiteralPath $exe)) { try { $script:told += @(& $exe updates show 2>&1 | ForEach-Object { "$_" }) } catch { $null = $_ } }
        }
        try { Clear-Machine; Test-Gone 'cleared' } catch { $script:wrong.Add("clearing: $($_.Exception.Message)") }
        # A virus scanner that had the program open leaves a file that goes at the next restart. One case fails for it, not all.
        if (-not (Get-Products)) { Remove-Item -LiteralPath $program -Recurse -Force -ErrorAction SilentlyContinue }
        if ($script:wrong.Count) { $failed++ }
        Write-Output ("{0} {1,-30} {2,4:n0} s{3}" -f $(if ($script:wrong.Count) { 'FAIL' } else { 'ok  ' }), $name, $clock.Elapsed.TotalSeconds, $(if ($script:note) { "  ($($script:note))" }))
        # A blocked probe can include loader diagnostics, paths and event data. Only emit its fixed label.
        if ($probe) {
            if ($script:wrong.Count) { break }
            continue
        }
        foreach ($w in $script:wrong) { Write-Output "       $w" }
        if ($script:wrong.Count) { Write-Output "       the agent's events: $($script:told -join ' | ')" }
    }
} finally { Remove-LocalUser -Name 'ownrmm-lifecycle' }
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Output "$ran cases, $failed failed. $((Get-CimInstance Win32_OperatingSystem).Caption) $($os.CurrentBuildNumber).$($os.UBR), $($env:PROCESSOR_ARCHITECTURE)."
if ($failed -or -not $ran) { exit 1 }

<#
.SYNOPSIS
  Browse a website (or run a Windows app) so the RE Toolkit on Linux can capture and
  decrypt its traffic - however you are connected to that Linux box.

.DESCRIPTION
  The toolkit's eBPF capture only sees programs on the Linux machine. A browser on
  Windows talks to the internet directly, so its packets never pass WSL2, your cloud VM
  or a container. This script fixes both halves of that:

    1. Keys. It starts the browser with SSLKEYLOGFILE set and a throwaway profile, so the
       browser writes its TLS session keys to keys.log. (A separate profile matters: if
       Edge is already open, a normal launch just hands the URL to the running Edge,
       which never saw the variable.)
    2. Packets. It routes the browser through the Linux box, so tcpdump there records
       the traffic (scripts/capture_web.sh), or records on this PC:

       -Proxy HOST:PORT    WSL2, a container, or anything that publishes
                           scripts/tunnel_proxy.py to a port you can reach
       -SshTunnel u@host   SSH / cloud VM: forwards a local port to the recording proxy
                           on the server (ssh -N -L 8080:127.0.0.1:8080). Run
                           `bash scripts/capture_web.sh` on the server first.
                           With -SshSocks instead: `ssh -N -D` (a SOCKS proxy over your
                           login) and `sudo bash scripts/capture_web.sh --no-proxy` there.
       -Capture local      no Linux box in the path: runs the same recording proxy
                           (scripts/tunnel_proxy.py, needs Python on Windows) on this
                           PC. No admin. Copy the folder to Linux later.

    The proxy never decrypts or re-signs anything (no CA, no certificate warnings): it
    forwards the TLS bytes untouched. keys.log is what makes them readable.

  3. Delivery. -SendTo copies keys.log (and case.json, and a -Capture local capture) to where
     the toolkit runs: a WSL2 distro, an SSH server (scp), or a folder (a container's
     mounted volume). -RunTrace then runs scripts/trace_web.sh there for you.

  Run only against sites and apps you're authorised to test. keys.log decrypts every
  session in the capture: treat it like a password file.

.EXAMPLE
  # WSL2 (in WSL first: sudo bash scripts/capture_web.sh --case ~/cases/web1)
  .\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Url https://example.com -SendTo wsl:~/cases/web1 -RunTrace

.EXAMPLE
  # SSH / cloud (on the server first: bash scripts/capture_web.sh --case ~/cases/web1)
  .\windows\capture-web.ps1 -SshTunnel you@server -Url https://example.com -SendTo you@server:cases/web1 -RunTrace

.EXAMPLE
  # Headless, no window (works over an SSH session INTO Windows, or in automation)
  .\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -Headless -Seconds 20 -Url https://example.com,https://example.org

.EXAMPLE
  # Windows only (Python on Windows; no admin), analyse on any Linux box later
  .\windows\capture-web.ps1 -Capture local -Url https://example.com

.EXAMPLE
  # A Windows app instead of a browser: proxy + key-log variables are set for it
  .\windows\capture-web.ps1 -Proxy 127.0.0.1:8080 -App "C:\Program Files\Some App\app.exe" -AppArgs "--flag"
#>
[CmdletBinding()]
param(
  # Pages to open. Interactive mode opens them in one window; -Headless visits each in turn.
  [string[]]$Url = @(),
  # Which installed browser. auto = Chrome if installed, else Edge. Chrome is preferred
  # because Edge signs in with your Windows Microsoft account by itself, even in a fresh
  # InPrivate profile, and those account calls (with tokens) land in the capture.
  # Ignored with -Chromium or -App.
  [ValidateSet('auto', 'edge', 'chrome')][string]$Browser = 'auto',
  # Any other Chromium-based browser or Electron app: gets the same flags as Edge/Chrome.
  [string]$Chromium,
  # Any other program: started with SSLKEYLOGFILE, HTTPS_PROXY/HTTP_PROXY/ALL_PROXY and
  # NODE_OPTIONS=--tls-keylog set. Programs that use Schannel (.NET, WinHTTP, curl.exe)
  # write no key log: use frida\tls_hooks.js (docs/windows.md) for those.
  [string]$App,
  [string]$AppArgs = '',
  # Extra browser command-line flags.
  [string[]]$BrowserArgs = @(),
  # Route through scripts/tunnel_proxy.py at HOST:PORT.
  [string]$Proxy,
  # Route through SSH to this user@host: a port forward to capture_web.sh's proxy there.
  [string]$SshTunnel,
  # Port of capture_web.sh's proxy on the server (its --port).
  [int]$RemotePort = 8080,
  # Local end of the tunnel on this PC.
  [int]$LocalPort = 18080,
  # Use `ssh -D` (SOCKS; sshd opens the connections, tcpdump records them) instead.
  [switch]$SshSocks,
  [int]$SocksPort = 1080,
  [int]$SshPort = 22,
  [string]$SshKey,
  # Record on this PC: run scripts/tunnel_proxy.py here (Python 3.8+ on Windows).
  [ValidateSet('none', 'local')][string]$Capture = 'none',
  # Port for -Capture local's proxy.
  [int]$LocalProxyPort = 18081,
  # No window. With -Seconds: how long each page stays open.
  [switch]$Headless,
  [int]$Seconds = 15,
  # Keep Edge/Chrome's own background traffic (updates, sync, safe browsing). Off by
  # default so the capture is the site's traffic, not the browser's housekeeping.
  [switch]$BrowserNoise,
  # Local case folder. Default: %USERPROFILE%\re-toolkit-cases\web-<UTC time>.
  [string]$Out,
  # wsl:PATH | wsl:DISTRO:PATH | user@host:PATH | a folder path
  [string]$SendTo,
  # After -SendTo: run scripts/trace_web.sh on the case there.
  [switch]$RunTrace,
  # Where the toolkit lives on the receiving side (for -RunTrace).
  [string]$Toolkit = '~/re-toolkit',
  # Keep the throwaway browser profile (cookies, cache) after the run.
  [switch]$KeepProfile,
  # Don't open Edge InPrivate / Chrome Incognito. By default the window is private so
  # Edge does NOT sign in with your Windows Microsoft account by itself - otherwise your
  # account tokens and profile calls end up in the capture. Use this to test a site
  # while signed in to the browser.
  [switch]$NoPrivate
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Say([string]$msg) { Write-Host "[capture-web] $msg" }
function Fail([string]$msg) { Write-Host "[capture-web] $msg" -ForegroundColor Red; exit 1 }

# Wait until something accepts TCP connections on host:port. Used for the SSH tunnel
# (it takes a moment to log in) and to check -Proxy before opening the browser, so a
# typo shows up as a clear message instead of a browser error page.
function Wait-Port([string]$TargetHost, [int]$Port, [int]$Secs) {
  $deadline = (Get-Date).AddSeconds($Secs)
  while ((Get-Date) -lt $deadline) {
    $c = New-Object Net.Sockets.TcpClient
    try { $c.Connect($TargetHost, $Port); $c.Close(); return $true }
    catch { Start-Sleep -Milliseconds 300 }
    finally { $c.Dispose() }
  }
  return $false
}

# True when HOST:PORT is scripts/tunnel_proxy.py (it answers a GET for
# http://tunnel-proxy.check/ with "tunnel_proxy"). Port-open is not enough: an SSH
# forward accepts connections even when nothing listens on the server end.
function Test-TunnelProxy([string]$TargetHost, [int]$Port) {
  $c = New-Object Net.Sockets.TcpClient
  try {
    $c.Connect($TargetHost, $Port); $st = $c.GetStream(); $st.ReadTimeout = 8000
    $req = [Text.Encoding]::ASCII.GetBytes("GET http://tunnel-proxy.check/ HTTP/1.1`r`nHost: tunnel-proxy.check`r`n`r`n")
    $st.Write($req, 0, $req.Length)
    $buf = New-Object byte[] 256; $text = ''
    while ($true) { $n = $st.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $text += [Text.Encoding]::ASCII.GetString($buf, 0, $n) }
    return ($text -match 'tunnel_proxy')
  } catch { return $false }
  finally { $c.Dispose() }
}

# Run a native program without PowerShell 5.1 turning its stderr into a terminating
# error (it does that under -ErrorAction Stop as soon as stderr is redirected).
# Returns the output text; $LASTEXITCODE is the program's exit code.
function Invoke-Quiet {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { $out = & $args[0] @($args | Select-Object -Skip 1) 2>&1 | Out-String } finally { $ErrorActionPreference = $old }
  return $out
}

# Stop every process started with this throwaway profile folder - only those. The
# browser's own child processes, and a copy that relaunched itself, all carry
# --user-data-dir=<folder> on their command line; the person's normal browser does not.
function Stop-ProfileProcesses([string]$Dir) {
  # Same program AND the profile folder on its command line: never a shell or tool that
  # merely mentions the path.
  $exeName = [IO.Path]::GetFileName($script:exe)
  Get-CimInstance Win32_Process -Filter "Name='$exeName'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine.Contains("--user-data-dir=`"$Dir`"") } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Split-HostPort([string]$text) {
  $t = $text -replace '^[a-z0-9]+://', ''
  $i = $t.LastIndexOf(':')
  if ($i -lt 1) { Fail "-Proxy needs HOST:PORT, got '$text'" }
  return @($t.Substring(0, $i).Trim('[', ']'), [int]$t.Substring($i + 1))
}

# C:\Users\me\x -> /mnt/c/Users/me/x (WSL's default automount).
function ConvertTo-WslPath([string]$p) {
  $full = (Resolve-Path $p).Path
  return '/mnt/' + $full.Substring(0, 1).ToLower() + ($full.Substring(2) -replace '\\', '/')
}

# ---------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------
# `powershell -File script.ps1 -Url a,b` passes "a,b" as ONE string (only -Command parses
# arrays), so split on commas here to make both forms work.
$Url = @($Url | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$BrowserArgs = @($BrowserArgs | Where-Object { $_ })

$routes = @()
if ($Proxy) { $routes += '-Proxy' }
if ($SshTunnel) { $routes += '-SshTunnel' }
if ($Capture -eq 'local') { $routes += '-Capture local' }
if ($routes.Count -eq 0) {
  Fail ("pick how the traffic gets captured: -Proxy HOST:PORT (WSL2/container), " +
        "-SshTunnel user@host (SSH/cloud) or -Capture local (Windows only). See docs/web-capture.md")
}
if ($routes.Count -gt 1) { Fail "use only one of: $($routes -join ', ')" }
if ($Chromium -and $App) { Fail "use -Chromium or -App, not both" }
if ($RunTrace -and -not $SendTo) { Fail "-RunTrace needs -SendTo (it runs where the case was sent)" }
$elevated = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $Out) {
  $Out = Join-Path $env:USERPROFILE ("re-toolkit-cases\web-" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path
# Only you (and SYSTEM/admins via their own rights) can read the folder: keys.log
# decrypts everything in the capture.
& icacls $Out /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" | Out-Null
$KeyLog = Join-Path $Out 'keys.log'
# A new profile folder name every run: a browser left over from an earlier run (or one
# that relaunched itself) can then never take over this launch.
$ProfileDir = Join-Path $Out ('profile-' + [DateTime]::UtcNow.Ticks)

# Which program to start.
$exe = $null; $isChromium = $true
if ($App) { $exe = $App; $isChromium = $false }
elseif ($Chromium) { $exe = $Chromium }
else {
  $paths = @{
    'edge'   = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
    'chrome' = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
  }
  if ($Browser -eq 'auto') {
    $Browser = if (@($paths['chrome'] | Where-Object { Test-Path $_ }).Count -gt 0) { 'chrome' } else { 'edge' }
  }
  $candidates = $paths[$Browser]
  $exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $exe) { Fail "$Browser not found (looked in: $($candidates -join '; '))" }
}
if ([IO.Path]::GetFileNameWithoutExtension($exe) -eq 'msedge') {
  Say "note: Edge signs in with your Windows Microsoft account on its own; expect account calls (substrate.office.com...) in the capture. -Browser chrome avoids that."
}
if (-not (Test-Path $exe)) {
  # A bare name like "python" or "node": find it on PATH.
  $cmd = Get-Command $exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($cmd) { $exe = $cmd.Source } else { Fail "not found: $exe" }
}
$exeVersion = (Get-Item $exe).VersionInfo.ProductVersion

# ---------------------------------------------------------------------------------------
# Route: proxy check, SSH tunnel, or a local recording proxy
# ---------------------------------------------------------------------------------------
$proxyUrl = $null; $sshProc = $null
$sshCommon = @('-p', "$SshPort", '-o', 'ExitOnForwardFailure=yes', '-o', 'ServerAliveInterval=30')
if ($SshKey) { $sshCommon += @('-i', $SshKey) }

if ($Proxy) {
  $hp = Split-HostPort $Proxy
  if (-not (Wait-Port $hp[0] $hp[1] 5)) {
    Fail ("nothing is listening on $($hp[0]):$($hp[1]). Start it on the Linux side first: " +
          "bash scripts/capture_web.sh  (WSL2 forwards 127.0.0.1 to Windows by itself)")
  }
  if (-not (Test-TunnelProxy $hp[0] $hp[1])) {
    Say "note: $($hp[0]):$($hp[1]) answers but isn't scripts/tunnel_proxy.py; using it anyway (another proxy records the traffic?)"
  }
  $proxyUrl = "http://$($hp[0]):$($hp[1])"
  Say "proxy $proxyUrl is up"
}
if ($SshTunnel) {
  if ($SshSocks) {
    # -D: a SOCKS proxy on this PC; sshd on the server opens every connection, and
    # tcpdump there (capture_web.sh --no-proxy) records them.
    $lport = $SocksPort
    $fwd = @('-D', "127.0.0.1:$SocksPort")
    $proxyUrl = "socks5://127.0.0.1:$SocksPort"
  } else {
    # -L: this PC's port $LocalPort is the server's 127.0.0.1:$RemotePort, where
    # capture_web.sh's proxy listens and records. Nothing on the server is exposed.
    $lport = $LocalPort
    $fwd = @('-L', "127.0.0.1:${LocalPort}:127.0.0.1:$RemotePort")
    $proxyUrl = "http://127.0.0.1:$LocalPort"
  }
  if (Wait-Port '127.0.0.1' $lport 1) { Fail "port $lport is already in use on this PC; pick another with -LocalPort / -SocksPort" }
  # -N: no remote command, just the tunnel.
  $sshArgs = $sshCommon + @('-N') + $fwd + @($SshTunnel)
  Say "starting: ssh $($sshArgs -join ' ')"
  $sshProc = Start-Process -FilePath 'ssh.exe' -ArgumentList $sshArgs -NoNewWindow -PassThru
  if (-not (Wait-Port '127.0.0.1' $lport 45)) {
    if (-not $sshProc.HasExited) { Stop-Process -Id $sshProc.Id -Force }
    Fail "the SSH tunnel didn't come up (login failed or the forward was refused). Try: ssh -p $SshPort $SshTunnel"
  }
  if (-not $SshSocks -and -not (Test-TunnelProxy '127.0.0.1' $LocalPort)) {
    if (-not $sshProc.HasExited) { Stop-Process -Id $sshProc.Id -Force }
    Fail "the tunnel is up but the recording proxy isn't answering on the server's 127.0.0.1:$RemotePort. Start it there: bash scripts/capture_web.sh"
  }
  Say "SSH tunnel up: $proxyUrl -> $SshTunnel"
}
$localProxy = $null; $stopFile = $null
if ($Capture -eq 'local') {
  # The same recording proxy the Linux side uses, run here with Windows' Python.
  $proxyScript = @((Join-Path $PSScriptRoot '..\scripts\tunnel_proxy.py'), (Join-Path $PSScriptRoot 'tunnel_proxy.py')) |
    Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $proxyScript) { Fail "scripts\tunnel_proxy.py not found next to this script (run it from the repo)" }
  $py = $null; $pyArgs = @()
  foreach ($c in @(@('py', '-3'), @('python3'), @('python'))) {
    $cmd = Get-Command $c[0] -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    # The Microsoft Store "python" stub opens the Store instead of running: skip it.
    if ($cmd -and $cmd.Source -notlike '*WindowsApps*') { $py = $cmd.Source; $pyArgs = @($c | Select-Object -Skip 1); break }
  }
  if (-not $py) { Fail "-Capture local needs Python 3.8+ on Windows (winget install Python.Python.3.12), or use WSL2: -Proxy 127.0.0.1:8080" }
  if (Wait-Port '127.0.0.1' $LocalProxyPort 1) { Fail "port $LocalProxyPort is in use; pick another with -LocalProxyPort" }
  $stopFile = Join-Path $Out '.stop-proxy'
  Remove-Item -Force $stopFile -ErrorAction SilentlyContinue
  $pArgs = $pyArgs + @("`"$proxyScript`"", '--port', "$LocalProxyPort", '--log', "`"$(Join-Path $Out 'tunnels.jsonl')`"",
                       '--pcap', "`"$(Join-Path $Out 'upstream.pcap')`"", '--stop-file', "`"$stopFile`"")
  $localProxy = Start-Process -FilePath $py -ArgumentList $pArgs -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $Out 'proxy.out') -RedirectStandardError (Join-Path $Out 'proxy.log')
  if (-not (Wait-Port '127.0.0.1' $LocalProxyPort 15) -or -not (Test-TunnelProxy '127.0.0.1' $LocalProxyPort)) {
    if (-not $localProxy.HasExited) { Stop-Process -Id $localProxy.Id -Force }
    Fail "the local proxy didn't start: $(Get-Content (Join-Path $Out 'proxy.log') -Raw -ErrorAction SilentlyContinue)"
  }
  $proxyUrl = "http://127.0.0.1:$LocalProxyPort"
  Say "recording proxy on $proxyUrl -> $(Join-Path $Out 'upstream.pcap')"
}

# ---------------------------------------------------------------------------------------
# Start the browser / app
# ---------------------------------------------------------------------------------------
$flags = @("--user-data-dir=`"$ProfileDir`"", '--no-first-run', '--no-default-browser-check',
           # HTTP/3 runs over UDP (QUIC): it can't go through an HTTP or SOCKS proxy and
           # the tcp filters would miss it. Turning it off keeps everything on TCP+TLS.
           '--disable-quic')
if (-not $BrowserNoise) {
  $flags += @('--disable-background-networking', '--disable-component-update', '--disable-sync',
              '--no-pings', '--disable-features=OptimizationHints,MediaRouter,EdgeCollections')
}
if (-not $NoPrivate) {
  $name = [IO.Path]::GetFileNameWithoutExtension($exe).ToLower()
  if ($name -eq 'msedge') { $flags += '--inprivate' } elseif ($name -in @('chrome', 'brave', 'chromium')) { $flags += '--incognito' }
}
if ($elevated) {
  # Started as admin, Chrome/Edge relaunch themselves un-elevated through Explorer, and
  # that new process never sees SSLKEYLOGFILE. Keep this one. (Nothing here needs admin.)
  $flags += '--do-not-de-elevate'
}
if ($proxyUrl) { $flags += "--proxy-server=$proxyUrl" }
$flags += $BrowserArgs

$saved = @{}
function Set-TempEnv([string]$name, [string]$value) {
  $script:saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
  [Environment]::SetEnvironmentVariable($name, $value, 'Process')
}
# Chromium, Firefox (NSS), OpenSSL-based curl and Python's ssl module read this.
Set-TempEnv 'SSLKEYLOGFILE' $KeyLog
if (-not $isChromium) {
  # Node.js ignores SSLKEYLOGFILE; this is its equivalent.
  Set-TempEnv 'NODE_OPTIONS' "--tls-keylog=$KeyLog"
  if ($proxyUrl) {
    # Most runtimes and HTTP libraries (curl, Python requests/urllib, Go, .NET's
    # HttpClient, Java with -Djava.net.useSystemProxies) read these.
    Set-TempEnv 'HTTPS_PROXY' $proxyUrl; Set-TempEnv 'HTTP_PROXY' $proxyUrl; Set-TempEnv 'ALL_PROXY' $proxyUrl
    # Node.js only honours them with this set (Node 22.21+ / 24+).
    Set-TempEnv 'NODE_USE_ENV_PROXY' '1'
  }
}

$started = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
try {
  if (-not $isChromium) {
    Say "starting $exe $AppArgs  (close it when done)"
    # -NoNewWindow: a console program prints here instead of a window that closes when
    # it exits (a GUI program opens its own window either way).
    $p = if ($AppArgs) { Start-Process -FilePath $exe -ArgumentList $AppArgs -NoNewWindow -PassThru } else { Start-Process -FilePath $exe -NoNewWindow -PassThru }
    if ($Headless) { Start-Sleep -Seconds $Seconds; if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force } }
    else { $p.WaitForExit() }
  }
  elseif ($Headless) {
    if ($Url.Count -eq 0) { Fail "-Headless needs at least one -Url" }
    foreach ($u in $Url) {
      Say "headless: $u ($Seconds s)"
      $p = Start-Process -FilePath $exe -ArgumentList ($flags + @('--headless=new', '--window-size=1280,900', $u)) -PassThru -WindowStyle Hidden
      Start-Sleep -Seconds $Seconds
      # The browser writes its key log as it goes; stop it and everything it started.
      Stop-ProfileProcesses $ProfileDir
      Start-Sleep -Milliseconds 500
    }
  }
  else {
    Say "opening $([IO.Path]::GetFileName($exe)) with a fresh profile. Browse, then CLOSE THE WINDOW to finish."
    $p = Start-Process -FilePath $exe -ArgumentList ($flags + $Url) -PassThru
    $p.WaitForExit()
    # Chromium's child processes can outlive the window by a second or two.
    Start-Sleep -Seconds 2
    Stop-ProfileProcesses $ProfileDir
  }
}
finally {
  foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], 'Process') }
  if ($sshProc -and -not $sshProc.HasExited) { Stop-Process -Id $sshProc.Id -Force; Say "SSH tunnel closed" }
  if ($localProxy) {
    # Ask for a clean stop (closes open tunnels, logs them, closes the pcap).
    New-Item -ItemType File -Force -Path $stopFile | Out-Null
    if (-not $localProxy.WaitForExit(15000)) { Stop-Process -Id $localProxy.Id -Force }
    Remove-Item -Force $stopFile, (Join-Path $Out 'proxy.out') -ErrorAction SilentlyContinue
    Say "local proxy stopped: $(Join-Path $Out 'upstream.pcap')"
  }
}
$stopped = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

if (-not $KeepProfile -and (Test-Path $ProfileDir)) {
  Remove-Item -Recurse -Force $ProfileDir -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------------------
# What we got
# ---------------------------------------------------------------------------------------
$keyLines = 0
if (Test-Path $KeyLog) { $keyLines = @(Get-Content $KeyLog | Where-Object { $_ -match '^[A-Z][A-Z0-9_]+ [0-9a-fA-F]+ [0-9a-fA-F]+' }).Count }
$mode = if ($Proxy) { 'proxy' } elseif ($SshTunnel -and $SshSocks) { 'ssh-socks' } elseif ($SshTunnel) { 'ssh-forward' } else { 'local' }
$case = [ordered]@{
  kind = 'web'; started = $started; stopped = $stopped; mode = $mode
  program = [IO.Path]::GetFileName($exe); program_version = $exeVersion; browser = $isChromium
  urls = $Url; proxy = $proxyUrl; ssh = $SshTunnel; headless = [bool]$Headless
  keylog = 'keys.log'; keylog_secrets = $keyLines
  pcap = $(if ($localProxy) { 'upstream.pcap' } else { 'captured on the Linux side (upstream.pcap)' })
}
$case | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 (Join-Path $Out 'case.json')
if ($keyLines -eq 0) {
  Say "WARNING: keys.log has no TLS secrets."
  Say "  Browsers: was the profile already open in another window? (this script always uses its own)"
  Say "  Apps: Schannel/.NET/WinHTTP programs never write a key log - use frida\tls_hooks.js (docs\windows.md)."
} else {
  Say "keys.log: $keyLines TLS secrets -> $Out"
}

# ---------------------------------------------------------------------------------------
# Deliver to where the toolkit runs
# ---------------------------------------------------------------------------------------
if ($SendTo) {
  $files = @('keys.log', 'case.json') | ForEach-Object { Join-Path $Out $_ } | Where-Object { Test-Path $_ }
  foreach ($extra in @('upstream.pcap', 'tunnels.jsonl')) {
    if ($localProxy -and (Test-Path (Join-Path $Out $extra))) { $files += Join-Path $Out $extra }
  }

  if ($SendTo -match '^wsl:') {
    # wsl:PATH or wsl:DISTRO:PATH. The copy runs inside the distro, so "~" is your
    # Linux home and the files keep Linux permissions (600).
    $rest = $SendTo.Substring(4)
    $distro = $null
    if ($rest -match '^([^:/~]+):(.+)$') { $distro = $Matches[1]; $rest = $Matches[2] }
    $src = ConvertTo-WslPath $Out
    $names = ($files | ForEach-Object { [IO.Path]::GetFileName($_) }) -join ' '
    # The copy script goes in a file: Windows PowerShell 5.1 drops the double quotes
    # inside arguments it passes to wsl.exe, which would mangle an inline `sh -c`.
    $helper = Join-Path $env:TEMP 're-toolkit-send.sh'
    $sh = 'd="$1"; case "$d" in "~") d="$HOME";; "~/"*) d="$HOME/${d#\~/}";; esac' + "`n" +
          'mkdir -p "$d" && chmod 700 "$d" && for f in ' + $names + '; do install -m 600 "$2/$f" "$d/$f"; done && echo "$d"' + "`n"
    [IO.File]::WriteAllText($helper, $sh)   # no BOM, LF line ends
    $wslArgs = @()
    if ($distro) { $wslArgs += @('-d', $distro) }
    $dest = & wsl.exe @wslArgs -e sh (ConvertTo-WslPath $helper) $rest $src
    Remove-Item -Force $helper -ErrorAction SilentlyContinue
    if ($LASTEXITCODE -ne 0) { Fail "copy into WSL failed" }
    Say "sent to WSL: $dest"
    if ($RunTrace) {
      Say "running trace_web.sh in WSL"
      & wsl.exe @wslArgs -e bash -lc "cd $Toolkit && bash scripts/trace_web.sh '$dest'"
    }
  }
  elseif ($SendTo -match '^[^\\/:]+@[^:]+:') {
    # user@host:path -> scp (same port/key as the tunnel). Create the folder first.
    $target = $SendTo.Substring(0, $SendTo.IndexOf(':'))
    $rpath = $SendTo.Substring($SendTo.IndexOf(':') + 1)
    $scpArgs = @('-P', "$SshPort", '-q')
    if ($SshKey) { $scpArgs += @('-i', $SshKey) }
    # -n: stdin from nowhere. Started without a console (the launcher, a scheduled task),
    # ssh otherwise waits on an input pipe that never closes, after the command is done.
    $sshOnly = @('-n', '-p', "$SshPort")
    if ($SshKey) { $sshOnly += @('-i', $SshKey) }
    & ssh.exe @sshOnly $target "mkdir -p '$rpath' && chmod 700 '$rpath'"
    # Run native tools with errors as text, not exceptions, so a failed first try can
    # fall back. OpenSSH 9+ scp talks SFTP; a server without the sftp subsystem closes
    # the connection, and -O (the classic scp protocol) still works there.
    $null = Invoke-Quiet scp.exe @scpArgs @files "${target}:$rpath/"
    if ($LASTEXITCODE -ne 0) { $msg = Invoke-Quiet scp.exe -O @scpArgs @files "${target}:$rpath/" }
    if ($LASTEXITCODE -ne 0) { Fail "scp to ${target}:$rpath failed: $msg" }
    & ssh.exe @sshOnly $target "chmod 600 '$rpath'/keys.log 2>/dev/null; true"
    Say "sent to ${target}:$rpath"
    if ($RunTrace) {
      Say "running trace_web.sh on $target"
      # scp paths are relative to the home folder; resolve before cd-ing into the toolkit.
      # (No double quotes inside: Windows PowerShell 5.1 drops them from native arguments.)
      & ssh.exe @sshOnly $target "case_dir=`$(cd ~ && cd '$rpath' && pwd) && cd $Toolkit && bash scripts/trace_web.sh `$case_dir"
    }
  }
  else {
    # A folder: a container's bind mount, \\wsl.localhost\..., a share.
    New-Item -ItemType Directory -Force -Path $SendTo | Out-Null
    Copy-Item -Force $files $SendTo
    Say "copied to $SendTo"
    if ($RunTrace) { Say "-RunTrace with a folder target: run scripts/trace_web.sh on that folder from the Linux side." }
  }
}
else {
  Say "case folder: $Out"
  Say "next: copy keys.log next to the capture on the Linux side and run: bash scripts/trace_web.sh CASE_DIR"
}

# Success. (Without this, Windows PowerShell can report the exit code of the last native
# program that ran - ssh, scp, the app itself - and the launcher would call the job failed.)
exit 0

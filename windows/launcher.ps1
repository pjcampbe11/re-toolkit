<#
.SYNOPSIS
  Lets the RE Toolkit dashboard open a website (or an approved program) on THIS Windows
  PC, routed through the dashboard's recording proxy, so its traffic is captured.

.DESCRIPTION
  The dashboard runs on the Linux box (WSL2, or a server you SSH into). It can start the
  recording proxy there, but it can't start a browser on your PC: a web page can't launch
  programs. This small listener, running on your PC, is the bridge. The dashboard page
  (open in your browser, on this PC) sends it a request; it runs
  windows\capture-web.ps1 for that URL, which opens a fresh Chrome window through the
  proxy and copies the browser's keys.log into the dashboard's case folder when you close
  the window.

  What it will and won't do:
    - Listens on 127.0.0.1 only. Nothing on the network can reach it.
    - Every request needs the token this script prints at start, and must come from the
      dashboard's own address (http://127.0.0.1:<DashboardPort> or localhost), so another
      web page you have open can't use it.
    - It opens http(s) URLs in Chrome or Edge, and starts only the programs you list with
      -AllowApp when you start it, with no extra arguments. Nothing else can be run.

  Stop it with Ctrl-C.

.EXAMPLE
  # The dashboard is on a server you SSH into (keep the ssh -L session open):
  #   ssh -L 8765:127.0.0.1:8765 -L 8080:127.0.0.1:8080 you@server
  .\windows\launcher.ps1 -SendTo you@server

.EXAMPLE
  # The dashboard is in WSL2:
  .\windows\launcher.ps1 -SendTo wsl

.EXAMPLE
  # Also allow two programs to be started from the dashboard:
  .\windows\launcher.ps1 -SendTo you@server -AllowApp 'C:\Program Files\nodejs\node.exe','C:\Tools\agent.exe'
#>
[CmdletBinding()]
param(
  # Where keys.log goes: you@server (scp, as in capture-web.ps1 -SendTo you@server:PATH),
  # wsl, or wsl:DISTRO. The dashboard supplies the case folder path.
  [Parameter(Mandatory = $true)][string]$SendTo,
  # The recording proxy as seen from this PC (your ssh -L forward, or WSL's localhost).
  [string]$Proxy = '127.0.0.1:8080',
  [int]$Port = 8770,
  # The dashboard's port on this PC (for the Origin check).
  [int]$DashboardPort = 8765,
  [string[]]$AllowApp = @(),
  [int]$SshPort = 22,
  [string]$SshKey,
  # Fixed token (tests); by default a random one is printed at start.
  [string]$Token
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$here = $PSScriptRoot
$captureScript = Join-Path $here 'capture-web.ps1'
if (-not (Test-Path $captureScript)) { throw "capture-web.ps1 not found next to launcher.ps1" }
if ($SendTo -notmatch '^(wsl(:[A-Za-z0-9._-]+)?|[A-Za-z0-9._-]+@[A-Za-z0-9._:-]+)$') {
  throw "-SendTo must be you@server, wsl or wsl:DISTRO"
}
if (-not $Token) {
  $bytes = New-Object byte[] 24
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $Token = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}
$apps = @()
foreach ($a in $AllowApp) {
  $full = $a
  if (-not (Test-Path $full)) {
    $cmd = Get-Command $a -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { $full = $cmd.Source } else { throw "-AllowApp: not found: $a" }
  }
  $apps += (Resolve-Path $full).Path
}
$browsers = @()
foreach ($b in @(
    @{ id = 'chrome'; paths = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") },
    @{ id = 'edge'; paths = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") })) {
  if (@($b.paths | Where-Object { Test-Path $_ }).Count -gt 0) { $browsers += $b.id }
}
$origins = @("http://127.0.0.1:$DashboardPort", "http://localhost:$DashboardPort")
$hosts = @("127.0.0.1:$Port", "localhost:$Port")
$jobsDir = Join-Path $env:USERPROFILE 're-toolkit-cases\launcher'
New-Item -ItemType Directory -Force -Path $jobsDir | Out-Null
& icacls $jobsDir /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" | Out-Null
$jobs = [ordered]@{}
$nextId = 1

function Send-Response($stream, [int]$code, [string]$status, $obj, [string]$origin) {
  $body = if ($null -eq $obj) { '' } else { $obj | ConvertTo-Json -Depth 5 -Compress }
  $bytes = [Text.Encoding]::UTF8.GetBytes($body)
  $h = "HTTP/1.1 $code $status`r`nContent-Type: application/json`r`nContent-Length: $($bytes.Length)`r`n" +
       "Cache-Control: no-store`r`nConnection: close`r`nVary: Origin`r`n"
  if ($origin) {
    # CORS for the dashboard's origin only. Private-Network: Chrome asks before a page
    # talks to a loopback service; this answers yes for the dashboard alone.
    $h += "Access-Control-Allow-Origin: $origin`r`nAccess-Control-Allow-Headers: content-type, x-launcher-token`r`n" +
          "Access-Control-Allow-Methods: GET, POST`r`nAccess-Control-Allow-Private-Network: true`r`nAccess-Control-Max-Age: 600`r`n"
  }
  $hb = [Text.Encoding]::ASCII.GetBytes($h + "`r`n")
  $stream.Write($hb, 0, $hb.Length)
  if ($bytes.Length) { $stream.Write($bytes, 0, $bytes.Length) }
}

function Read-Request($client) {
  $stream = $client.GetStream()
  $stream.ReadTimeout = 5000
  $buf = New-Object byte[] 8192
  $data = New-Object System.Collections.Generic.List[byte]
  $headerEnd = -1
  while ($headerEnd -lt 0) {
    $n = $stream.Read($buf, 0, $buf.Length)
    if ($n -le 0) { return $null }
    $data.AddRange([byte[]]$buf[0..($n - 1)])
    $text = [Text.Encoding]::ASCII.GetString($data.ToArray())
    $headerEnd = $text.IndexOf("`r`n`r`n")
    if ($data.Count -gt 65536) { return $null }
  }
  $head = $text.Substring(0, $headerEnd)
  $lines = $head -split "`r`n"
  $first = $lines[0] -split ' '
  $headers = @{}
  foreach ($l in $lines[1..($lines.Count - 1)]) {
    $i = $l.IndexOf(':'); if ($i -gt 0) { $headers[$l.Substring(0, $i).Trim().ToLower()] = $l.Substring($i + 1).Trim() }
  }
  $len = 0; if ($headers.ContainsKey('content-length')) { $len = [int]$headers['content-length'] }
  if ($len -gt 16384) { return $null }
  $bodyStart = $headerEnd + 4
  while ($data.Count - $bodyStart -lt $len) {
    $n = $stream.Read($buf, 0, $buf.Length); if ($n -le 0) { break }
    $data.AddRange([byte[]]$buf[0..($n - 1)])
  }
  $body = ''
  if ($len -gt 0) { $body = [Text.Encoding]::UTF8.GetString($data.ToArray(), $bodyStart, $len) }
  return @{ method = $first[0]; path = $first[1]; headers = $headers; body = $body; stream = $stream }
}

function Get-JobView {
  $list = @()
  foreach ($j in $jobs.Values) {
    if ($j.state -eq 'running' -and $j.proc.HasExited) {
      $j.state = $(if ($j.proc.ExitCode -eq 0) { 'done' } else { 'failed' }); $j.exit = $j.proc.ExitCode
    }
    $tail = ''
    if (Test-Path $j.log) { $tail = ((Get-Content $j.log -Tail 6 -ErrorAction SilentlyContinue) -join "`n") }
    $list += [ordered]@{ id = $j.id; what = $j.what; case = $j.case; state = $j.state; exit = $j.exit; started = $j.started; tail = $tail }
  }
  return , $list
}

function Start-Job2($req) {
  $p = $req.body | ConvertFrom-Json
  $case = [string]$p.case
  # The case path goes into an ssh/wsl command line on the other side: plain path
  # characters only.
  if ($case -notmatch '^[A-Za-z0-9_./~-]{1,200}$' -or $case.Contains('..')) { throw 'case: a plain path please' }
  $args2 = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$captureScript`"", '-Proxy', $Proxy)
  $what = ''
  if ($p.kind -eq 'app') {
    $idx = [int]$p.app
    if ($idx -lt 0 -or $idx -ge $apps.Count) { throw 'app: not in the -AllowApp list' }
    $args2 += @('-App', "`"$($apps[$idx])`"")
    $what = [IO.Path]::GetFileName($apps[$idx])
  } else {
    $urls = @($p.urls | ForEach-Object { [string]$_ } | Where-Object { $_ })
    if ($urls.Count -lt 1 -or $urls.Count -gt 10) { throw 'urls: 1 to 10' }
    foreach ($u in $urls) {
      if ($u -notmatch '^https?://[^\s",;''`]+$') { throw "not an http(s) URL: $u" }
    }
    $br = [string]$p.browser
    if ($browsers -notcontains $br) { throw "browser: one of $($browsers -join ', ')" }
    $args2 += @('-Browser', $br, '-Url', "`"$($urls -join ',')`"")
    $what = "$br $($urls -join ' ')"
  }
  if ($p.headless) {
    $secs = [int]$p.seconds; if ($secs -lt 3 -or $secs -gt 600) { $secs = 20 }
    $args2 += @('-Headless', '-Seconds', "$secs")
  }
  $args2 += @('-SendTo', "${SendTo}:$case", '-SshPort', "$SshPort")
  if ($SshKey) { $args2 += @('-SshKey', "`"$SshKey`"") }
  $id = $script:nextId; $script:nextId++
  $out = Join-Path $jobsDir ("job-$id-" + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))
  $args2 += @('-Out', "`"$out`"")
  $log = "$out.log"
  $proc = Start-Process powershell.exe -ArgumentList $args2 -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -RedirectStandardError "$out.err"
  # Touch the handle now: .NET only keeps a process's exit code for a Process object
  # whose handle was opened while it ran (otherwise ExitCode comes back empty).
  $null = $proc.Handle
  $jobs["$id"] = @{ id = $id; what = $what; case = $case; state = 'running'; exit = $null; proc = $proc; log = $log
                    started = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }
  Write-Host "[launcher] job ${id}: $what -> $case"
  return $id
}

$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
$listener.Start()
Write-Host "[launcher] listening on http://127.0.0.1:$Port  (Ctrl-C to stop)"
Write-Host "[launcher] token: $Token"
Write-Host "[launcher] in the dashboard: Capture a website > Windows launcher, paste the token, Connect"
Write-Host "[launcher] browsers: $($browsers -join ', ')   apps: $(if ($apps.Count) { $apps -join ', ' } else { '(none: -AllowApp)' })"
try {
  while ($true) {
    # Poll instead of blocking in AcceptTcpClient, so Ctrl-C stops the script.
    if (-not $listener.Pending()) { Start-Sleep -Milliseconds 100; continue }
    $client = $listener.AcceptTcpClient()
    try {
      $req = Read-Request $client
      if (-not $req) { continue }
      $origin = $req.headers['origin']
      $okOrigin = $origins -contains $origin
      # Host check stops DNS rebinding; Origin check stops other pages; token stops the rest.
      if ($hosts -notcontains $req.headers['host']) { Send-Response $req.stream 403 'Forbidden' @{ error = 'bad Host header' } $null; continue }
      if (-not $okOrigin) { Send-Response $req.stream 403 'Forbidden' @{ error = 'only the RE Toolkit dashboard may call this' } $null; continue }
      if ($req.method -eq 'OPTIONS') { Send-Response $req.stream 204 'No Content' $null $origin; continue }
      if ($req.headers['x-launcher-token'] -ne $Token) { Send-Response $req.stream 401 'Unauthorized' @{ error = 'wrong token' } $origin; continue }
      $path = ($req.path -split '\?')[0]
      if ($req.method -eq 'GET' -and $path -eq '/status') {
        $appList = @(); for ($i = 0; $i -lt $apps.Count; $i++) { $appList += @{ index = $i; name = [IO.Path]::GetFileName($apps[$i]); path = $apps[$i] } }
        Send-Response $req.stream 200 'OK' ([ordered]@{ ok = $true; proxy = $Proxy; sendTo = $SendTo; browsers = $browsers; apps = $appList; jobs = (Get-JobView) }) $origin
      } elseif ($req.method -eq 'POST' -and $path -eq '/launch') {
        if (-not ($req.headers['content-type'] -like 'application/json*')) { Send-Response $req.stream 415 'Unsupported' @{ error = 'send application/json' } $origin; continue }
        try { $id = Start-Job2 $req; Send-Response $req.stream 200 'OK' @{ ok = $true; id = $id } $origin }
        catch { Send-Response $req.stream 400 'Bad Request' @{ error = "$($_.Exception.Message)" } $origin }
      } else {
        Send-Response $req.stream 404 'Not Found' @{ error = 'not found' } $origin
      }
    } catch {
      Write-Host "[launcher] request error: $($_.Exception.Message)"
    } finally {
      $client.Close()
    }
  }
} finally {
  $listener.Stop()
}

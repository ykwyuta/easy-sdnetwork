# Windows TUN (Wintun) end-to-end check. Run as Administrator with
# wintun.dll next to esdn.exe:
#
#   powershell -ExecutionPolicy Bypass -File scripts\windows-tun-test.ps1 target\release\esdn.exe
#
#   node "win"  : esdn up --tun   (Wintun adapter; Windows' own ping / DNS / curl)
#   node "web"  : esdn up         (userspace, --serve 80 → python http.server)
#
# Checks: adapter + address, ping over the overlay, MagicDNS through the
# Windows resolver (NRPT), HTTP from Windows' TCP stack to netsim-core's.
param([string]$Esdn = "target\release\esdn.exe")
$ErrorActionPreference = "Stop"
$Esdn = (Resolve-Path $Esdn).Path
$work = Join-Path $env:TEMP ("esdn-wintest-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory $work | Out-Null
Set-Location $work
$procs = @()

function Start-Bg($file, $argList, $name) {
    $p = Start-Process -FilePath $file -ArgumentList $argList -PassThru -NoNewWindow `
        -RedirectStandardOutput "$work\$name.out" -RedirectStandardError "$work\$name.err"
    $script:procs += $p
    return $p
}
function Show-Logs {
    foreach ($f in Get-ChildItem $work -Filter *.err) { Write-Host "---- $($f.Name)"; Get-Content $f.FullName -Tail 40 }
    foreach ($f in Get-ChildItem $work -Filter *.out) { Write-Host "---- $($f.Name)"; Get-Content $f.FullName -Tail 20 }
}
function Fail($msg) { Write-Host "FAIL: $msg"; Show-Logs; throw $msg }

try {
    Start-Bg $Esdn "control --listen 127.0.0.1:7443 --state ctl.json" "control" | Out-Null
    Start-Sleep 1
    $ak = & $Esdn admin --admin 127.0.0.1:7444 --state ctl.json authkey --reusable
    $join = ($ak | Select-String "esdn up").Line.Trim().Substring("esdn up ".Length)
    Write-Host "join: $join"

    $py = (Get-Command python).Source
    Start-Bg $py "-m http.server 8000 --bind 127.0.0.1" "http" | Out-Null
    Start-Bg $Esdn "up $join -v --hostname web --state web.json --port 0 --socks5 off --dns 127.0.0.1:53536 --local-api 127.0.0.1:41113 --serve 80=8000" "web" | Out-Null
    Start-Bg $Esdn "up $join -v --hostname win --state win.json --port 0 --tun esdn0" "win" | Out-Null

    # wait for the address on the Wintun adapter
    $ip = $null
    for ($i = 0; $i -lt 60 -and -not $ip; $i++) {
        Start-Sleep -Milliseconds 500
        $ip = (Get-NetIPAddress -InterfaceAlias esdn0 -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress
    }
    if (-not $ip) { Fail "esdn0 got no address" }
    Write-Host "esdn0 address: $ip"
    Get-NetIPInterface -InterfaceAlias esdn0 -AddressFamily IPv4 | Format-Table InterfaceAlias, NlMtu, ConnectionState

    & $Esdn status --state win.json
    $st = & $Esdn status --state win.json --json | ConvertFrom-Json
    $web = ($st.peers | Where-Object { $_.name -eq "web" }).ip
    if (-not $web) { Fail "peer web not in the network map" }
    $web6 = ($st.peers | Where-Object { $_.name -eq "web" }).ip6
    if (-not $web6) { Fail "peer web has no overlay IPv6 address" }

    Write-Host "== ping $web (Windows ICMP → Wintun → esdn → netsim-core)"
    $ok = $false
    for ($i = 0; $i -lt 5 -and -not $ok; $i++) {
        ping.exe -n 3 -w 2000 $web
        $ok = ($LASTEXITCODE -eq 0)
    }
    if (-not $ok) { Fail "ping over the overlay failed" }

    Write-Host "== esdn ping"
    & $Esdn ping --state win.json web -c 3

    Write-Host "== MagicDNS through the Windows resolver (NRPT)"
    Get-DnsClientNrptRule | Format-Table Namespace, NameServers, Comment
    $r = $null
    for ($i = 0; $i -lt 20 -and -not $r; $i++) {
        $r = Resolve-DnsName web.esdn -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress }
        if (-not $r) { Start-Sleep -Milliseconds 500 }
    }
    if (-not $r -or $r.IPAddress -ne $web) { Fail "web.esdn did not resolve to $web" }
    Write-Host "web.esdn -> $($r.IPAddress)"

    Write-Host "== HTTP: Windows TCP → Wintun → esdn → netsim-core TCP → python"
    $code = curl.exe -s -o NUL -w "%{http_code}" --max-time 20 http://web.esdn/
    Write-Host "HTTP $code"
    if ($code -ne "200") { Fail "HTTP over the overlay failed ($code)" }
    $code6 = curl.exe -6 -g -sS -o NUL -w "%{http_code}" --max-time 20 "http://[$web6]/"
    if ($code6 -ne "200") { Fail "IPv6 HTTP over the overlay failed ($code6)" }

    Write-Host "== key and token files are owner-only"
    foreach ($f in "win.json", "win.api-token", "ctl.json", "ctl.api-token") {
        $acl = (icacls.exe $f) -join "`n"
        Write-Host $acl
        if ($acl -match "\(I\)" -or $acl -match "Everyone" -or $acl -match "BUILTIN\\Users" -or $acl -match "Authenticated Users") {
            Fail "$f is readable beyond its owner"
        }
    }
    Write-Host "== the local API refuses a wrong token"
    Set-Content -NoNewline -Path wrong.api-token -Value ("0" * 64)
    # the refusal goes to stderr: do not let PowerShell turn it into a throw
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = (& $Esdn status --state wrong.json 2>&1 | Out-String)
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    Write-Host $out.Trim()
    if ($code -eq 0) { Fail "local API accepted a wrong token" }

    & $Esdn status --state win.json
    Write-Host "OK: Windows TUN (Wintun) works"
}
finally {
    foreach ($p in $procs) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    Start-Sleep 1
    # the agent was killed: remove what it registered
    Get-DnsClientNrptRule | Where-Object { $_.Comment -eq "easy-sdnetwork MagicDNS" } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
}

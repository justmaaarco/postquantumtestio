<#
.SYNOPSIS
Cross-check postquantumtestio JSON scan output against OpenSSL 3.5+ s_client on Windows.

.EXAMPLE
.\verification\crosscheck-openssl.ps1 -ReportPath .\scan.json
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ReportPath
)

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    Write-Error "openssl binary not found in PATH (OpenSSL 3.5+ required for X25519MLKEM768)."
    exit 1
}

$ver = & openssl version
Write-Host "OpenSSL binary: $ver"

$rep = Get-Content -Raw -Path $ReportPath | ConvertFrom-Json
$agree = 0
$disagree = 0
$skip = 0

$rows = @()
foreach ($r in $rep.results) {
    $endpoint = "$($r.host):$($r.port)"
    if ($r.status -eq "unreachable") {
        $skip++
        $rows += [PSCustomObject]@{ Endpoint = $endpoint; ToolStatus = $r.status; OpenSSL_MLKEM = "skipped"; Match = "SKIP" }
        continue
    }

    $out = ("" | & openssl s_client -connect $endpoint -servername $r.host -tls1_3 -groups X25519MLKEM768:X25519 2>&1) -join "`n"
    $osslPQ = "no"
    if ($out -match "Server Temp Key:.*X25519MLKEM768|Negotiated TLS1\.3 group:.*X25519MLKEM768") {
        $osslPQ = "yes"
    } elseif ($out -notmatch "New, TLSv1\.3|Server Temp Key:|Negotiated TLS1\.3 group:") {
        $out12 = ("" | & openssl s_client -connect $endpoint -servername $r.host 2>&1) -join "`n"
        if ($out12 -notmatch "New, TLSv1\.") {
            $osslPQ = "error"
        }
    }

    if ($osslPQ -eq "error") {
        $skip++
        $rows += [PSCustomObject]@{ Endpoint = $endpoint; ToolStatus = $r.status; OpenSSL_MLKEM = "connect-error"; Match = "SKIP" }
        continue
    }

    $toolPQ = if ($r.status -eq "pqc_ready") { "yes" } else { "no" }
    $match = if ($toolPQ -eq $osslPQ) { $agree++; "AGREE" } else { $disagree++; "DISAGREE" }

    $rows += [PSCustomObject]@{ Endpoint = $endpoint; ToolStatus = $r.status; OpenSSL_MLKEM = $osslPQ; Match = $match }
}

$rows | Format-Table -AutoSize
Write-Host "Summary: AGREE=$agree DISAGREE=$disagree SKIP=$skip"

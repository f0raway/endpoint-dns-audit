#requires -RunAsAdministrator
<#
Installs or updates Microsoft Sysmon to retain endpoint DNS attribution.
It records: process creation (1), process DNS query (22), and direct DNS
network connections on port 53 (3).  It does not block or alter traffic.
#>

$ErrorActionPreference = 'Stop'
$AuditRoot = Join-Path $env:ProgramData 'EndpointDnsAudit'
$ConfigPath = Join-Path $AuditRoot 'sysmon-dns-audit.xml'
$ZipPath = Join-Path $AuditRoot 'Sysmon.zip'
$SysmonRoot = Join-Path $AuditRoot 'Sysmon'
$SysmonZipUrl = 'https://download.sysinternals.com/files/Sysmon.zip'

New-Item -ItemType Directory -Path $AuditRoot -Force | Out-Null

# This uses "exclude" with no child rules, which means retain every event of
# that type. NetworkConnect is deliberately limited to DNS port 53 to reduce volume.
$Config = @'
<Sysmon schemaversion="4.90">
  <HashAlgorithms>sha256,imphash</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <DnsQuery onmatch="exclude" />
    <NetworkConnect onmatch="include">
      <DestinationPort condition="is">53</DestinationPort>
    </NetworkConnect>
  </EventFiltering>
</Sysmon>
'@
Set-Content -LiteralPath $ConfigPath -Value $Config -Encoding UTF8

if (-not (Test-Path -LiteralPath (Join-Path $SysmonRoot 'Sysmon64.exe'))) {
    Write-Host 'Downloading Microsoft Sysmon from Sysinternals...'
    Invoke-WebRequest -Uri $SysmonZipUrl -OutFile $ZipPath
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $SysmonRoot -Force
}

$SysmonExe = if ([Environment]::Is64BitOperatingSystem) {
    Join-Path $SysmonRoot 'Sysmon64.exe'
} else {
    Join-Path $SysmonRoot 'Sysmon.exe'
}

if (-not (Test-Path -LiteralPath $SysmonExe)) {
    throw "Sysmon executable was not found at $SysmonExe"
}

$ExistingSysmon = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Sysmon' } | Select-Object -First 1
if ($ExistingSysmon) {
    & $SysmonExe -c $ConfigPath
    if ($LASTEXITCODE -ne 0) { throw "Sysmon configuration update failed (exit $LASTEXITCODE)." }
    Write-Host 'Updated the existing Sysmon configuration.'
} else {
    & $SysmonExe -accepteula -i $ConfigPath
    if ($LASTEXITCODE -ne 0) { throw "Sysmon installation failed (exit $LASTEXITCODE)." }
    Write-Host 'Installed Sysmon DNS audit logging.'
}

Write-Host ''
Write-Host 'Collection has started. Leave the computer in normal use for at least 24 hours.'
Write-Host "Afterward, run Export-EndpointDnsAudit.ps1. Working files are in $AuditRoot"

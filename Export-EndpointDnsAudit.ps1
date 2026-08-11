<#
Exports recent Sysmon DNS queries and correlates them with process-creation
events by ProcessGuid.  Run in PowerShell after collection (administrator is
recommended so all retained events can be read).

The DGA score is only a triage heuristic, not a malware verdict. Review the
full CSV before treating a domain as malicious.
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 720)]
    [int]$Hours = 24,
    [ValidateRange(1, 30)]
    [int]$ProcessLookbackDays = 3
)

$ErrorActionPreference = 'Stop'
$LogName = 'Microsoft-Windows-Sysmon/Operational'
$OutputRoot = Join-Path $env:USERPROFILE 'Desktop\EndpointDnsAudit'
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null

if (-not (Get-WinEvent -ListLog $LogName -ErrorAction SilentlyContinue)) {
    throw 'The Sysmon Operational log is unavailable. Run Install-EndpointDnsAudit.ps1 first.'
}

function Get-EventFields {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Event)
    [xml]$Xml = $Event.ToXml()
    $Fields = @{}
    foreach ($Item in $Xml.Event.EventData.Data) {
        $Fields[$Item.Name] = [string]$Item.'#text'
    }
    return $Fields
}

function Get-DgaHeuristic {
    param([string]$QueryName)

    $Domain = $QueryName.TrimEnd('.').ToLowerInvariant()
    $Labels = @($Domain.Split('.') | Where-Object { $_ })
    # Check the most unusual non-TLD label. This also covers DGA-style subdomains.
    $Label = @($Labels | Where-Object { $_.Length -ge 8 } | Sort-Object Length -Descending | Select-Object -First 1)[0]
    if (-not $Label) { return [pscustomobject]@{ Score = 0; Reasons = ''; Label = '' } }

    $Chars = $Label.ToCharArray()
    $Length = $Chars.Count
    $DigitCount = @($Chars | Where-Object { $_ -match '[0-9]' }).Count
    $LetterCount = @($Chars | Where-Object { $_ -match '[a-z]' }).Count
    $VowelCount = @($Chars | Where-Object { $_ -match '[aeiou]' }).Count
    $Entropy = 0.0
    foreach ($Group in ($Chars | Group-Object)) {
        $Probability = $Group.Count / [double]$Length
        $Entropy -= $Probability * [Math]::Log($Probability, 2)
    }

    $Score = 0
    $Reasons = [System.Collections.Generic.List[string]]::new()
    if ($Length -ge 16) { $Score += 2; $Reasons.Add('long-label') }
    if ($Entropy -ge 3.4) { $Score += 2; $Reasons.Add(('entropy={0:N2}' -f $Entropy)) }
    if (($DigitCount / [double]$Length) -ge 0.15) { $Score += 1; $Reasons.Add('many-digits') }
    if ($LetterCount -ge 8 -and ($VowelCount / [double]$LetterCount) -le 0.15) { $Score += 1; $Reasons.Add('few-vowels') }
    return [pscustomobject]@{ Score = $Score; Reasons = ($Reasons -join ';'); Label = $Label }
}

$Now = Get-Date
$DnsStart = $Now.AddHours(-$Hours)
$ProcessStart = $DnsStart.AddDays(-$ProcessLookbackDays)
Write-Host "Reading process events since $ProcessStart and DNS events since $DnsStart ..."

$ProcessByGuid = @{}
Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = 1; StartTime = $ProcessStart } | ForEach-Object {
    $F = Get-EventFields $_
    if ($F.ProcessGuid) {
        $ProcessByGuid[$F.ProcessGuid] = [pscustomobject]@{
            ProcessImage       = $F.Image
            ProcessCommandLine = $F.CommandLine
            ParentImage        = $F.ParentImage
            ParentCommandLine  = $F.ParentCommandLine
            User               = $F.User
            Hashes             = $F.Hashes
            ProcessStartUtc    = $F.UtcTime
        }
    }
}

$Rows = [System.Collections.Generic.List[object]]::new()
Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = 22; StartTime = $DnsStart } | ForEach-Object {
    $F = Get-EventFields $_
    $Process = $ProcessByGuid[$F.ProcessGuid]
    $Heuristic = Get-DgaHeuristic $F.QueryName
    $Rows.Add([pscustomobject]@{
        QueryUtc           = $F.UtcTime
        QueryName          = $F.QueryName
        QueryStatus        = $F.QueryStatus
        QueryResults       = $F.QueryResults
        ProcessGuid        = $F.ProcessGuid
        ProcessId          = $F.ProcessId
        ProcessImage       = if ($Process) { $Process.ProcessImage } else { $F.Image }
        ProcessCommandLine = if ($Process) { $Process.ProcessCommandLine } else { '' }
        ParentImage        = if ($Process) { $Process.ParentImage } else { '' }
        ParentCommandLine  = if ($Process) { $Process.ParentCommandLine } else { '' }
        User               = if ($Process) { $Process.User } else { $F.User }
        Hashes             = if ($Process) { $Process.Hashes } else { '' }
        DgaScore           = $Heuristic.Score
        DgaReasons         = $Heuristic.Reasons
        ScoredLabel        = $Heuristic.Label
    })
}

$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$AllCsv = Join-Path $OutputRoot "dns-process-all-$Stamp.csv"
$SuspectCsv = Join-Path $OutputRoot "dns-process-dga-candidates-$Stamp.csv"
$SummaryTxt = Join-Path $OutputRoot "summary-$Stamp.txt"

$Rows | Sort-Object QueryUtc | Export-Csv -LiteralPath $AllCsv -NoTypeInformation -Encoding UTF8
$Candidates = @($Rows | Where-Object { $_.DgaScore -ge 4 } | Sort-Object -Property DgaScore, QueryUtc -Descending)
$Candidates | Export-Csv -LiteralPath $SuspectCsv -NoTypeInformation -Encoding UTF8

@(
    "DNS query window: $DnsStart to $Now"
    "Total DNS process-query events: $($Rows.Count)"
    "Heuristic DGA candidates (score >= 4): $($Candidates.Count)"
    "All correlations: $AllCsv"
    "Candidate-only output: $SuspectCsv"
    'A high score is a review lead only; it is not proof of malware.'
) | Set-Content -LiteralPath $SummaryTxt -Encoding UTF8

Get-Content -LiteralPath $SummaryTxt

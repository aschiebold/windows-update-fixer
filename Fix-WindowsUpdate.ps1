#Requires -Version 5.1
<#
.SYNOPSIS
    Diagnose and unstick Windows Update, including dirty UUP/feature-update sandboxes.

.DESCRIPTION
    Targets the failure mode where a feature or Insider update loops on 0xC1900401
    (MOSETUP_E_UA_NO_PACKAGES_TO_DOWNLOAD). That happens when a leftover UUP
    download sandbox still has windlp.state.xml with CompDBsExpanded=1, but the
    CompDB files are gone, so the planner builds an empty ActionList.

    Default action: diagnose, delete dirty sandboxes only, restart update
    services, and kick a scan/download.

    Use -ResetAll after 0x8024200D (WU_E_UH_NEEDANOTHERDOWNLOAD) or if the
    targeted cleanup does not unstick the update.

.PARAMETER DiagnoseOnly
    Print status and dirty-sandbox findings. Do not change anything.

.PARAMETER ResetAll
    Rename SoftwareDistribution and catroot2 (full Windows Update cache reset)
    instead of deleting only dirty UUP sandboxes.

.PARAMETER SkipScan
    Do not call UsoClient after the reset.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Fix-WindowsUpdate.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Fix-WindowsUpdate.ps1 -DiagnoseOnly

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Fix-WindowsUpdate.ps1 -ResetAll
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$DiagnoseOnly,
    [switch]$ResetAll,
    [switch]$SkipScan
)

$ErrorActionPreference = 'Continue'
$DownloadRoot = Join-Path $env:SystemRoot 'SoftwareDistribution\Download'
$MoSetupActionList = Join-Path $env:SystemRoot 'Logs\MoSetup\ActionList.xml'
$UpdateServices = @('bits', 'wuauserv', 'UsoSvc', 'dosvc', 'cryptsvc')
$LogPath = Join-Path $PSScriptRoot 'windows-update-fixer.log'

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0}  [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    Add-Content -Path $LogPath -Value $line -ErrorAction SilentlyContinue
}

function Test-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Request-Elevation {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    foreach ($key in $PSBoundParameters.Keys) {
        $val = $PSBoundParameters[$key]
        if ($val -is [switch]) {
            if ($val) { $argList += "-$key" }
        } else {
            $argList += @("-$key", "`"$val`"")
        }
    }
    Write-Host 'Relaunching elevated...'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argList
    exit 0
}

function Get-DwordStateValue {
    param(
        [xml]$Xml,
        [string]$Name
    )
    $node = $Xml.WINDLP.DwordProperty | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if ($node) { return [string]$node.Value }
    return $null
}

function Get-UupSandboxInfo {
    param([string]$Path)

    $info = [ordered]@{
        Path              = $Path
        Name              = Split-Path $Path -Leaf
        SizeMB            = 0
        HasState          = $false
        HasActionList     = $false
        ErrorCode         = $null
        CompDBsExpanded   = $null
        ExpansionComplete = $null
        StagingDone       = $null
        ActionDownloads   = $null
        CompDbCount       = 0
        DirtyReasons      = @()
    }

    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue
    if ($files) {
        $info.SizeMB = [math]::Round((($files | Measure-Object Length -Sum).Sum / 1MB), 1)
    }

    $statePath = Join-Path $Path 'windlp.state.xml'
    if (Test-Path -LiteralPath $statePath) {
        $info.HasState = $true
        try {
            $xml = [xml](Get-Content -LiteralPath $statePath -Raw -ErrorAction Stop)
            $info.ErrorCode = Get-DwordStateValue $xml 'ErrorCode'
            $info.CompDBsExpanded = Get-DwordStateValue $xml 'CompDBsExpanded'
            $info.ExpansionComplete = Get-DwordStateValue $xml 'ExpansionComplete'
            $info.StagingDone = Get-DwordStateValue $xml 'StagingDone'
        } catch {
            $info.DirtyReasons += 'unreadable windlp.state.xml'
        }
    }

    $meta = Join-Path $Path 'Metadata'
    if (-not (Test-Path -LiteralPath $meta)) {
        $meta = Join-Path $Path 'metadata'
    }
    if (Test-Path -LiteralPath $meta) {
        $info.CompDbCount = @(
            Get-ChildItem -LiteralPath $meta -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match 'CompDB' }
        ).Count
    }

    $actionPath = Join-Path $Path 'ActionList.xml'
    if (Test-Path -LiteralPath $actionPath) {
        $info.HasActionList = $true
        try {
            $actionXml = [xml](Get-Content -LiteralPath $actionPath -Raw -ErrorAction Stop)
            $downloadNode = $actionXml.ActionList.Downloads
            if ($null -eq $downloadNode) {
                $info.ActionDownloads = 0
            } else {
                $packages = @($downloadNode.ChildNodes | Where-Object { $_.LocalName -eq 'Package' })
                $info.ActionDownloads = $packages.Count
            }
        } catch {
            $info.DirtyReasons += 'unreadable ActionList.xml'
            $info.ActionDownloads = -1
        }
    }

    if ($info.ErrorCode -match 'C1900401|c1900401') {
        $info.DirtyReasons += 'ErrorCode 0xC1900401 (no packages to download)'
    }
    if ($info.HasActionList -and $info.ActionDownloads -eq 0) {
        $info.DirtyReasons += 'ActionList Downloads is empty'
    }
    if ($info.CompDBsExpanded -eq '1' -and $info.CompDbCount -eq 0) {
        $info.DirtyReasons += 'CompDBs marked expanded but no CompDB files on disk'
    }
    if ($info.ExpansionComplete -eq '0' -and $info.StagingDone -eq '1') {
        $info.DirtyReasons += 'staging marked done while expansion never completed'
    }

    return [pscustomobject]$info
}

function Get-UupSandboxes {
    if (-not (Test-Path -LiteralPath $DownloadRoot)) { return @() }
    Get-ChildItem -LiteralPath $DownloadRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object {
            (Test-Path -LiteralPath (Join-Path $_.FullName 'windlp.state.xml')) -or
            (Test-Path -LiteralPath (Join-Path $_.FullName 'ActionList.xml'))
        } |
        ForEach-Object { Get-UupSandboxInfo $_.FullName }
}

function Get-PendingReboot {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    )
    $found = @($keys | Where-Object { Test-Path $_ })
    return [pscustomobject]@{
        RebootPending = ($found.Count -gt 0)
        Keys          = $found
    }
}

function Get-AvailableUpdates {
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $result = $searcher.Search('IsInstalled=0')
        $updates = foreach ($u in $result.Updates) {
            [pscustomobject]@{
                Title        = $u.Title
                IsDownloaded = $u.IsDownloaded
                SizeMB       = [math]::Round($u.MaxDownloadSize / 1MB, 1)
                Categories   = (($u.Categories | ForEach-Object { $_.Name }) -join ', ')
            }
        }
        return @($updates)
    } catch {
        Write-Log ("COM update search failed: {0}" -f $_.Exception.Message) 'WARN'
        return @()
    }
}

function Get-RecentUpdateFailures {
    try {
        Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-WindowsUpdateClient/Operational'
            StartTime = (Get-Date).AddDays(-14)
        } -ErrorAction Stop |
            Where-Object { $_.Id -in 20, 24, 25, 31 } |
            Select-Object -First 10 |
            ForEach-Object {
                $msg = ($_.Message -replace '\s+', ' ')
                if ($msg.Length -gt 180) { $msg = $msg.Substring(0, 180) }
                [pscustomobject]@{
                    Time    = $_.TimeCreated
                    Id      = $_.Id
                    Message = $msg
                }
            }
    } catch {
        @()
    }
}

function Write-Diagnosis {
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $insider = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsSelfHost\Applicability' -ErrorAction SilentlyContinue
    $disk = Get-PSDrive -Name C
    $reboot = Get-PendingReboot

    Write-Log '=== OS ==='
    Write-Log ("{0} {1}  build {2}.{3}" -f $os.ProductName, $os.DisplayVersion, $os.CurrentBuild, $os.UBR)
    if ($insider) {
        Write-Log ("Insider ring={0} branch={1} flighting={2}" -f $insider.Ring, $insider.BranchName, $insider.IsBuildFlightingEnabled)
    }

    Write-Log '=== Services ==='
    Get-Service $UpdateServices -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Log ("{0,-12} {1}" -f $_.Name, $_.Status) }

    Write-Log ("=== Disk C: {0:N1} GB free ===" -f ($disk.Free / 1GB))
    Write-Log ("=== Reboot pending: {0} ===" -f $reboot.RebootPending)

    Write-Log '=== Available updates ==='
    $updates = Get-AvailableUpdates
    if ($updates.Count -eq 0) {
        Write-Log 'None reported (or search failed).'
    } else {
        foreach ($u in $updates) {
            Write-Log ("{0}  downloaded={1}  {2} MB  [{3}]" -f $u.Title, $u.IsDownloaded, $u.SizeMB, $u.Categories)
        }
    }

    Write-Log '=== Recent download/install failures ==='
    $fails = @(Get-RecentUpdateFailures)
    if ($fails.Count -eq 0) {
        Write-Log 'None in the last 14 days.'
    } else {
        foreach ($f in $fails) {
            Write-Log ('{0:yyyy-MM-dd HH:mm}  Id={1}  {2}' -f $f.Time, $f.Id, $f.Message)
        }
    }

    Write-Log '=== UUP sandboxes ==='
    $sandboxes = @(Get-UupSandboxes)
    if ($sandboxes.Count -eq 0) {
        Write-Log 'No UUP sandboxes found.'
    } else {
        foreach ($s in $sandboxes) {
            $dirty = if ($s.DirtyReasons.Count -gt 0) { 'DIRTY: ' + ($s.DirtyReasons -join '; ') } else { 'ok' }
            Write-Log ("{0}  {1} MB  CompDBs={2}  ActionDownloads={3}  Error={4}  {5}" -f `
                $s.Name, $s.SizeMB, $s.CompDbCount, $s.ActionDownloads, $s.ErrorCode, $dirty)
        }
    }

    return $sandboxes
}

function Stop-UpdateServices {
    foreach ($name in $UpdateServices) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            Write-Log "Stopping $name"
            Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 2
}

function Start-UpdateServices {
    foreach ($name in @('cryptsvc', 'wuauserv', 'bits', 'UsoSvc')) {
        Write-Log "Starting $name"
        Start-Service -Name $name -ErrorAction SilentlyContinue
    }
}

function Remove-Tree {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    cmd /c "takeown /f `"$Path`" /r /d y >nul 2>&1" | Out-Null
    cmd /c "icacls `"$Path`" /grant administrators:F /t >nul 2>&1" | Out-Null
    Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    return -not (Test-Path -LiteralPath $Path)
}

function Reset-DirtySandboxes {
    param([object[]]$Sandboxes)

    $targets = @($Sandboxes | Where-Object { $_.DirtyReasons.Count -gt 0 })
    if ($targets.Count -eq 0) {
        Write-Log 'No dirty UUP sandboxes to delete.'
        return 0
    }

    $removed = 0
    foreach ($s in $targets) {
        if ($PSCmdlet.ShouldProcess($s.Path, 'Delete dirty UUP sandbox')) {
            Write-Log ("Deleting dirty sandbox {0} ({1} MB)" -f $s.Name, $s.SizeMB)
            if (Remove-Tree $s.Path) {
                $removed++
            } else {
                Write-Log ("Failed to delete {0}" -f $s.Path) 'ERROR'
            }
        }
    }

    if (Test-Path -LiteralPath $MoSetupActionList) {
        try {
            $xml = [xml](Get-Content -LiteralPath $MoSetupActionList -Raw -ErrorAction Stop)
            $count = @($xml.ActionList.Downloads.ChildNodes | Where-Object { $_.LocalName -eq 'Package' }).Count
            if ($count -eq 0 -and $PSCmdlet.ShouldProcess($MoSetupActionList, 'Delete empty MoSetup ActionList')) {
                Write-Log 'Deleting empty MoSetup ActionList.xml'
                Remove-Item -LiteralPath $MoSetupActionList -Force -ErrorAction SilentlyContinue
            }
        } catch {
            Write-Log 'MoSetup ActionList.xml present but unreadable; leaving it.' 'WARN'
        }
    }

    return $removed
}

function Reset-SoftwareDistribution {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $sd = Join-Path $env:SystemRoot 'SoftwareDistribution'
    $cat = Join-Path $env:SystemRoot 'System32\catroot2'
    $sdBak = "$sd.bak.$stamp"
    $catBak = "$cat.bak.$stamp"

    if ($PSCmdlet.ShouldProcess($sd, "Rename to $sdBak")) {
        Write-Log "Renaming SoftwareDistribution -> $sdBak"
        Rename-Item -LiteralPath $sd -NewName (Split-Path $sdBak -Leaf) -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $sd) {
            Write-Log 'Rename failed; attempting delete of Download folder only.' 'WARN'
            $dl = Join-Path $sd 'Download'
            if (-not (Remove-Tree $dl)) {
                Write-Log 'Could not clear SoftwareDistribution\Download.' 'ERROR'
            }
        }
    }

    if ((Test-Path -LiteralPath $cat) -and $PSCmdlet.ShouldProcess($cat, "Rename to $catBak")) {
        Write-Log "Renaming catroot2 -> $catBak"
        Rename-Item -LiteralPath $cat -NewName (Split-Path $catBak -Leaf) -ErrorAction SilentlyContinue
    }
}

function Start-WindowsUpdateScan {
    Write-Log 'Triggering UsoClient StartInteractiveScan'
    & "$env:SystemRoot\System32\UsoClient.exe" StartInteractiveScan | Out-Null
    Start-Sleep -Seconds 3
    Write-Log 'Triggering UsoClient StartDownload'
    & "$env:SystemRoot\System32\UsoClient.exe" StartDownload | Out-Null
}

if (-not (Test-Administrator)) {
    Request-Elevation
}

Write-Log 'Windows Update fixer started'
$sandboxes = Write-Diagnosis

if ($DiagnoseOnly) {
    Write-Log 'DiagnoseOnly set; no changes made.'
    exit 0
}

Stop-UpdateServices
try {
    if ($ResetAll) {
        Reset-SoftwareDistribution
    } else {
        $removed = Reset-DirtySandboxes -Sandboxes $sandboxes
        if ($removed -eq 0) {
            Write-Log 'Targeted cleanup found nothing dirty. Re-run with -ResetAll if the update is still stuck.' 'WARN'
        }
    }
} finally {
    Start-UpdateServices
}

if (-not $SkipScan) {
    Start-WindowsUpdateScan
}

Write-Log 'Done. Check Settings -> Windows Update; reboot if it asks.'
exit 0

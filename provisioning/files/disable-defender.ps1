<#
.SYNOPSIS
    Disable Windows Defender on the wvvm detonation host.

.DESCRIPTION
    Deployed to C:\Tools\disable-defender.ps1 and registered as an AtLogOn
    scheduled task for LocalAdmin, so it runs every time that account logs in.

    SCOPE - deliberately narrow:
      * Does NOT uninstall or unregister the Windows-Defender feature.
      * Does NOT touch Tamper Protection via unsupported means.
      * Does NOT reboot.
    Only registry policy, Set-MpPreference and exclusion APIs are used. All are
    reversible by re-enabling Defender in the Windows Security UI or via policy.

    IMPORTANT - TAMPER PROTECTION:
      If Tamper Protection is ON, every setting below is silently ignored. The
      calls will not throw; they simply have no effect. This script therefore
      writes a status report to C:\Tools\defender-status.txt so the operator can
      see whether the settings actually took, rather than assuming they did.
      Tamper Protection can only be switched off by a local interactive admin
      in Windows Security > Virus & threat protection > Manage settings.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Tools\disable-defender.ps1
#>

[CmdletBinding()]
param(
    # Path for the verification report. Defaults to C:\Tools.
    [string]$ReportPath = 'C:\Tools\defender-status.txt'
)

$ErrorActionPreference = 'Continue'

# --- report helpers ---------------------------------------------------------
$report = [System.Collections.Generic.List[string]]::new()
function Write-Report {
    param([string]$Message)
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    $report.Add($line)
    Write-Host $line
}

function Save-Report {
    try {
        $dir = Split-Path -Parent $ReportPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
        }
        # Prepend a header block each run so successive boots append a history.
        $existing = @()
        if (Test-Path -LiteralPath $ReportPath) {
            $existing = Get-Content -LiteralPath $ReportPath -ErrorAction SilentlyContinue
        }
        $header = @(
            '===== disable-defender.ps1 run on {0} as {1} =====' -f $env:COMPUTERNAME, $env:USERNAME
        )
        ($header + $report + $existing) | Set-Content -LiteralPath $ReportPath -ErrorAction SilentlyContinue
    } catch {
        Write-Host ("WARN: could not write report to {0}: {1}" -f $ReportPath, $_.Exception.Message)
    }
}

Write-Report ("Starting. Computer={0} User={1} Elevated={2}" -f $env:COMPUTERNAME, $env:USERNAME, ([bool](New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)))

# --- 0. record Tamper Protection state up front -----------------------------
$tamperProtected = $null
try {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        $status = Get-MpComputerStatus -ErrorAction Stop
        $tamperProtected = $status.IsTamperProtected
        Write-Report ("PRE: RealTimeProtectionEnabled={0} AntivirusEnabled={1} IsTamperProtected={2}" -f `
            $status.RealTimeProtectionEnabled, $status.AntivirusEnabled, $status.IsTamperProtected)
    } else {
        Write-Report 'PRE: Get-MpComputerStatus unavailable - Defender cmdlets not present.'
    }
} catch {
    Write-Report ("PRE: could not read Defender status: {0}" -f $_.Exception.Message)
}

if ($tamperProtected -eq $true) {
    Write-Report 'WARNING: IsTamperProtected=True. The settings below will almost certainly be ignored.'
    Write-Report 'WARNING: Tamper Protection must be disabled by a local admin in the Windows Security UI.'
}

# --- 1. registry policy -----------------------------------------------------
# Per-setting so one blocked write does not abort the rest. Effective after a
# policy refresh / reboot; this script deliberately does not reboot.
$policyKeys = @(
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender';                 Name = 'DisableAntiSpyware'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableRealtimeMonitoring'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableBehaviorMonitoring'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableIOAVProtection'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableScriptScanning'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableOnAccessProtection'; Value = 1 },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Name = 'DisableScanOnRealtimeEnable'; Value = 1 }
)

foreach ($k in $policyKeys) {
    try {
        if (-not (Test-Path -LiteralPath $k.Path)) {
            New-Item -Path $k.Path -Force -ErrorAction Stop | Out-Null
        }
        New-ItemProperty -Path $k.Path -Name $k.Name -Value $k.Value -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        Write-Report ("REG: set {0}\{1} = {2}" -f ($k.Path -replace '^HKLM:','HKLM'), $k.Name, $k.Value)
    } catch {
        Write-Report ("REG: FAILED {0}\{1} : {2}" -f $k.Path, $k.Name, $_.Exception.Message)
    }
}

# --- 2. Set-MpPreference ----------------------------------------------------
# Individual calls wrapped: a single TP-blocked call must not abort the rest.
$mpCalls = @(
    @{ Label = 'DisableRealtimeMonitoring $true';  Script = { Set-MpPreference -DisableRealtimeMonitoring $true } },
    @{ Label = 'DisableIOAVProtection $true';       Script = { Set-MpPreference -DisableIOAVProtection $true } },
    @{ Label = 'DisableScriptScanning $true';       Script = { Set-MpPreference -DisableScriptScanning $true } },
    @{ Label = 'DisableBehaviorMonitoring $true';   Script = { Set-MpPreference -DisableBehaviorMonitoring $true } },
    @{ Label = 'MAPSReporting Disabled';            Script = { Set-MpPreference -MAPSReporting Disabled } },
    @{ Label = 'SubmitSamplesConsent NeverSend';    Script = { Set-MpPreference -SubmitSamplesConsent NeverSend } },
    @{ Label = 'DisableBlockAtFirstSeen $true';     Script = { Set-MpPreference -DisableBlockAtFirstSeen $true } }
)

if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
    foreach ($c in $mpCalls) {
        try {
            & $c.Script
            Write-Report ("MP: {0} - ok" -f $c.Label)
        } catch {
            Write-Report ("MP: {0} - FAILED: {1}" -f $c.Label, $_.Exception.Message)
        }
    }
} else {
    Write-Report 'MP: Set-MpPreference unavailable - skipping all preference calls.'
}

# --- 3. exclusions for lab paths and sample processes ----------------------
$exclusionPaths = @('C:\Samples', 'C:\Tools', 'C:\Users\LocalAdmin\Desktop')
$exclusionProcs = @('sample1.exe', 'sample2.exe', 'syswhispers3_loader.exe', 'stager.exe', 'dropper.exe', 'evasive.exe')

if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {
    foreach ($p in $exclusionPaths) {
        try {
            Add-MpPreference -ExclusionPath $p -ErrorAction Stop
            Write-Report ("EXCL: path {0} - ok" -f $p)
        } catch {
            Write-Report ("EXCL: path {0} - FAILED: {1}" -f $p, $_.Exception.Message)
        }
    }
    foreach ($e in $exclusionProcs) {
        try {
            Add-MpPreference -ExclusionProcess $e -ErrorAction Stop
            Write-Report ("EXCL: process {0} - ok" -f $e)
        } catch {
            Write-Report ("EXCL: process {0} - FAILED: {1}" -f $e, $_.Exception.Message)
        }
    }
} else {
    Write-Report 'EXCL: Add-MpPreference unavailable - skipping exclusions.'
}

# --- 4. post-run verification ----------------------------------------------
# The whole point: show whether the settings actually stuck.
Start-Sleep -Seconds 2
try {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        $after = Get-MpComputerStatus -ErrorAction Stop
        Write-Report ("POST: RealTimeProtectionEnabled={0} AntivirusEnabled={1} BehaviorMonitorEnabled={2} IoavProtectionEnabled={3} IsTamperProtected={4}" -f `
            $after.RealTimeProtectionEnabled, $after.AntivirusEnabled, $after.BehaviorMonitorEnabled, `
            $after.IoavProtectionEnabled, $after.IsTamperProtected)

        if ($after.RealTimeProtectionEnabled) {
            Write-Report 'RESULT: real-time protection is STILL ENABLED - the script did not take effect.'
            Write-Report 'RESULT: most likely cause is Tamper Protection. Verify manually in Windows Security.'
        } else {
            Write-Report 'RESULT: real-time protection reports as disabled.'
        }
    }
} catch {
    Write-Report ("POST: could not read Defender status: {0}" -f $_.Exception.Message)
}

Write-Report 'Done.'
Save-Report

# Always exit 0: this is an autostart helper, not a gate. The report file is the
# source of truth for the operator's manual evaluation.
exit 0

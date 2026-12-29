#Requires -Version 5.1
<#
.SYNOPSIS
  Apply SMB and/or NTFS permissions from a migration JSON payload.
.PARAMETER PayloadPath
  Path to JSON file with structure:
  {
    "dryRun": true|false,
    "smbMode": "Replace"|"Merge",
    "ntfsMode": "Replace"|"Merge",
    "applySmb": true|false,
    "applyNtfs": true|false,
    "mappings": [
      {
        "sourceName": "Old",
        "targetName": "New",
        "targetPath": "E:\\Shares\\Data",   # optional NTFS path override; default = share path
        "smbPermissions": [ ... ],
        "ntfsSddl": "...",
        "ntfsPermissions": [ ... ]
      }
    ]
  }
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$PayloadPath
)

$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-ResultJson {
    param($Object)
    $json = $Object | ConvertTo-Json -Depth 8 -Compress
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Write-Output $json
}

if (-not (Test-Path -LiteralPath $PayloadPath)) {
    Write-ResultJson ([ordered]@{
            success = $false
            errors  = @("Payload file not found: $PayloadPath")
            results = @()
        })
    exit 1
}

$raw = Get-Content -LiteralPath $PayloadPath -Raw -Encoding UTF8
$payload = $raw | ConvertFrom-Json

$dryRun = [bool]$payload.dryRun
$smbMode = if ($payload.smbMode) { $payload.smbMode } else { "Replace" }
$ntfsMode = if ($payload.ntfsMode) { $payload.ntfsMode } else { "Replace" }
$applySmb = if ($null -eq $payload.applySmb) { $true } else { [bool]$payload.applySmb }
$applyNtfs = if ($null -eq $payload.applyNtfs) { $true } else { [bool]$payload.applyNtfs }

$report = [ordered]@{
    success   = $true
    dryRun    = $dryRun
    isAdmin   = Test-IsAdministrator
    smbMode   = $smbMode
    ntfsMode  = $ntfsMode
    applySmb  = $applySmb
    applyNtfs = $applyNtfs
    results   = @()
    errors    = @()
}

if (-not $report.isAdmin -and -not $dryRun) {
    $report.success = $false
    $report.errors += "Administrator privileges are required to apply permissions."
    Write-ResultJson $report
    exit 1
}

$mappings = @($payload.mappings)
if ($mappings.Count -eq 0) {
    $report.success = $false
    $report.errors += "No mappings provided."
    Write-ResultJson $report
    exit 1
}

foreach ($map in $mappings) {
    $entry = [ordered]@{
        sourceName = [string]$map.sourceName
        targetName = [string]$map.targetName
        targetPath = $null
        ok         = $true
        actions    = @()
        warnings   = @()
        errors     = @()
    }

    $targetName = [string]$map.targetName
    if ([string]::IsNullOrWhiteSpace($targetName)) {
        $entry.ok = $false
        $entry.errors += "Target share name is empty."
        $report.success = $false
        $report.results += $entry
        continue
    }

    $pathOverride = $null
    if ($null -ne $map.targetPath) {
        $pathOverride = [string]$map.targetPath
        if ([string]::IsNullOrWhiteSpace($pathOverride)) { $pathOverride = $null }
    }

    try {
        $share = Get-SmbShare -Name $targetName -ErrorAction Stop
        $entry.sharePath = $share.Path
        if ($pathOverride) {
            $entry.targetPath = $pathOverride.Trim()
            if ($entry.targetPath.TrimEnd('\') -ine $share.Path.TrimEnd('\')) {
                $entry.warnings += "NTFS path override '$($entry.targetPath)' differs from share path '$($share.Path)'."
            }
        }
        else {
            $entry.targetPath = $share.Path
        }
    }
    catch {
        $entry.ok = $false
        $entry.errors += "Target share not found: $targetName. Create the share first, then re-apply."
        $report.success = $false
        $report.results += $entry
        continue
    }

    # --- SMB ---
    if ($applySmb) {
        $smbPerms = @($map.smbPermissions)
        if ($smbPerms.Count -eq 0) {
            $entry.warnings += "No SMB permissions in source payload; SMB skipped."
        }
        else {
            try {
                $existing = @(Get-SmbShareAccess -Name $targetName -ErrorAction Stop)

                if ($smbMode -eq "Replace") {
                    foreach ($ex in $existing) {
                        # Keep built-in default careful: still replace as requested for migration fidelity
                        $msg = "Revoke SMB $($ex.AccessControlType) $($ex.AccessRight) for $($ex.AccountName)"
                        if ($dryRun) {
                            $entry.actions += "[DryRun] $msg"
                        }
                        else {
                            if ($ex.AccessControlType.ToString() -eq "Allow") {
                                Revoke-SmbShareAccess -Name $targetName -AccountName $ex.AccountName -Force -ErrorAction Stop | Out-Null
                            }
                            else {
                                Unblock-SmbShareAccess -Name $targetName -AccountName $ex.AccountName -Force -ErrorAction Stop | Out-Null
                            }
                            $entry.actions += $msg
                        }
                    }
                }

                foreach ($p in $smbPerms) {
                    if (-not $p.account) { continue }
                    $account = [string]$p.account
                    $right = [string]$p.accessRight
                    $act = [string]$p.accessControlType
                    if ([string]::IsNullOrWhiteSpace($act)) { $act = "Allow" }

                    if ($smbMode -eq "Merge") {
                        $already = $existing | Where-Object {
                            $_.AccountName -eq $account -and
                            $_.AccessRight.ToString() -eq $right -and
                            $_.AccessControlType.ToString() -eq $act
                        }
                        if ($already) {
                            $entry.actions += "SMB already present: $act $right for $account"
                            continue
                        }
                    }

                    $msg = "Grant SMB $act $right for $account"
                    if ($dryRun) {
                        $entry.actions += "[DryRun] $msg"
                    }
                    else {
                        if ($act -eq "Deny") {
                            Block-SmbShareAccess -Name $targetName -AccountName $account -Force -ErrorAction Stop | Out-Null
                        }
                        else {
                            # AccessRight: Full, Change, Read
                            Grant-SmbShareAccess -Name $targetName -AccountName $account -AccessRight $right -Force -ErrorAction Stop | Out-Null
                        }
                        $entry.actions += $msg
                    }
                }
            }
            catch {
                $entry.ok = $false
                $entry.errors += "SMB apply failed: $($_.Exception.Message)"
                $report.success = $false
            }
        }
    }

    # --- NTFS ---
    if ($applyNtfs) {
        $path = $entry.targetPath
        if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path)) {
            $entry.ok = $false
            $entry.errors += "Target path missing or inaccessible: $path"
            $report.success = $false
        }
        else {
            try {
                $sddl = [string]$map.ntfsSddl

                if ($ntfsMode -eq "Replace") {
                    if ([string]::IsNullOrWhiteSpace($sddl)) {
                        $entry.warnings += "No NTFS SDDL in payload; cannot Replace NTFS. Skipped."
                    }
                    else {
                        $msg = "Set NTFS ACL from SDDL on $path"
                        if ($dryRun) {
                            $entry.actions += "[DryRun] $msg"
                        }
                        else {
                            $acl = Get-Acl -LiteralPath $path
                            $acl.SetSecurityDescriptorSddlForm($sddl)
                            Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
                            $entry.actions += $msg
                        }
                    }
                }
                else {
                    # Merge: add explicit ACEs from ntfsPermissions list when possible
                    $ntfsPerms = @($map.ntfsPermissions)
                    if ($ntfsPerms.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($sddl)) {
                        $entry.warnings += "Merge mode with SDDL only is ambiguous; using Replace-from-SDDL behavior."
                        $msg = "Set NTFS ACL from SDDL on $path"
                        if ($dryRun) {
                            $entry.actions += "[DryRun] $msg"
                        }
                        else {
                            $acl = Get-Acl -LiteralPath $path
                            $acl.SetSecurityDescriptorSddlForm($sddl)
                            Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
                            $entry.actions += $msg
                        }
                    }
                    elseif ($ntfsPerms.Count -eq 0) {
                        $entry.warnings += "No NTFS permissions to merge."
                    }
                    else {
                        $acl = Get-Acl -LiteralPath $path
                        foreach ($np in $ntfsPerms) {
                            if (-not $np.account) { continue }
                            if ($np.isInherited -eq $true) {
                                $entry.actions += "Skip inherited ACE for $($np.account)"
                                continue
                            }

                            $rights = [System.Security.AccessControl.FileSystemRights]$np.rights
                            $inheritance = [System.Security.AccessControl.InheritanceFlags]$np.inheritance
                            $propagation = [System.Security.AccessControl.PropagationFlags]$np.propagation
                            $type = [System.Security.AccessControl.AccessControlType]$np.type

                            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                                $np.account, $rights, $inheritance, $propagation, $type
                            )

                            $msg = "Add NTFS $($np.type) $($np.rights) for $($np.account)"
                            if ($dryRun) {
                                $entry.actions += "[DryRun] $msg"
                            }
                            else {
                                $acl.AddAccessRule($rule) | Out-Null
                                $entry.actions += $msg
                            }
                        }
                        if (-not $dryRun) {
                            Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
                            $entry.actions += "Saved merged NTFS ACL on $path"
                        }
                    }
                }
            }
            catch {
                $entry.ok = $false
                $entry.errors += "NTFS apply failed: $($_.Exception.Message)"
                $report.success = $false
            }
        }
    }

    $report.results += $entry
}

Write-ResultJson $report
if (-not $report.success) { exit 1 } else { exit 0 }

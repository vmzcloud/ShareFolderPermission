#Requires -Version 5.1
<#
.SYNOPSIS
  Enumerate local SMB shares with SMB and NTFS permissions.
.PARAMETER Names
  Optional comma-separated share names. Empty = all non-special shares.
.PARAMETER IncludeSmb
  Include SMB share ACLs (default true).
.PARAMETER IncludeNtfs
  Include NTFS ACLs / SDDL (default true).
#>
param(
    [string]$Names = "",
    [string]$IncludeSmb = "true",
    [string]$IncludeNtfs = "true"
)

$IncludeSmbBool = ($IncludeSmb -eq "true" -or $IncludeSmb -eq "1" -or $IncludeSmb -eq "$true")
$IncludeNtfsBool = ($IncludeNtfs -eq "true" -or $IncludeNtfs -eq "1" -or $IncludeNtfs -eq "$true")

$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-NtfsPermissionEntries {
    param([System.Security.AccessControl.DirectorySecurity]$Acl)

    $entries = @()
    foreach ($rule in $Acl.Access) {
        $entries += [ordered]@{
            account     = $rule.IdentityReference.Value
            rights      = $rule.FileSystemRights.ToString()
            inheritance = $rule.InheritanceFlags.ToString()
            propagation = $rule.PropagationFlags.ToString()
            type        = $rule.AccessControlType.ToString()
            isInherited = [bool]$rule.IsInherited
        }
    }
    return $entries
}

function Get-SmbPermissionEntries {
    param([string]$ShareName)

    $entries = @()
    try {
        $access = Get-SmbShareAccess -Name $ShareName -ErrorAction Stop
        foreach ($a in $access) {
            $entries += [ordered]@{
                account           = $a.AccountName
                accessRight       = $a.AccessRight.ToString()
                accessControlType = $a.AccessControlType.ToString()
            }
        }
    }
    catch {
        $entries += [ordered]@{
            account           = ""
            accessRight       = ""
            accessControlType = ""
            error             = $_.Exception.Message
        }
    }
    return $entries
}

$result = [ordered]@{
    exportedAt   = (Get-Date).ToString("o")
    computerName = $env:COMPUTERNAME
    version      = 1
    isAdmin      = Test-IsAdministrator
    shares       = @()
    errors       = @()
}

try {
    $filterNames = @()
    if (-not [string]::IsNullOrWhiteSpace($Names)) {
        $filterNames = $Names.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    }

    $shares = Get-SmbShare -ErrorAction Stop | Where-Object {
        -not $_.Special -and $_.Name -notmatch '\$$'
    }

    if ($filterNames.Count -gt 0) {
        $shares = $shares | Where-Object { $filterNames -contains $_.Name }
    }

    foreach ($share in ($shares | Sort-Object Name)) {
        $item = [ordered]@{
            name              = $share.Name
            path              = $share.Path
            description       = $share.Description
            shareState        = $share.ShareState.ToString()
            currentUsers      = $share.CurrentUsers
            folderEnumeration = if ($null -ne $share.FolderEnumerationMode) { $share.FolderEnumerationMode.ToString() } else { $null }
            cachingMode       = if ($null -ne $share.CachingMode) { $share.CachingMode.ToString() } else { $null }
            smbPermissions    = @()
            ntfsPermissions   = @()
            ntfsSddl          = $null
            ntfsError         = $null
        }

        if ($IncludeSmbBool) {
            $item.smbPermissions = @(Get-SmbPermissionEntries -ShareName $share.Name)
        }

        if ($IncludeNtfsBool) {
            if ([string]::IsNullOrWhiteSpace($share.Path) -or -not (Test-Path -LiteralPath $share.Path)) {
                $item.ntfsError = "Path missing or inaccessible: $($share.Path)"
            }
            else {
                try {
                    $acl = Get-Acl -LiteralPath $share.Path -ErrorAction Stop
                    $item.ntfsSddl = $acl.Sddl
                    $item.ntfsPermissions = @(Get-NtfsPermissionEntries -Acl $acl)
                }
                catch {
                    $item.ntfsError = $_.Exception.Message
                }
            }
        }

        $result.shares += $item
    }
}
catch {
    $result.errors += $_.Exception.Message
}

$json = $result | ConvertTo-Json -Depth 8 -Compress
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Write-Output $json

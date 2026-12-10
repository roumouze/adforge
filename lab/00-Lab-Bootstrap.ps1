<#
.SYNOPSIS
    Bootstraps a clean Windows Server 2019/2022 lab Domain Controller for ADForge testing.
.DESCRIPTION
    Installs AD-Domain-Services, DNS, and GPMC features, then promotes the server to the first
    Domain Controller of a new test forest/domain. Supports -WhatIf for safe dry-run inspection.
    Never embeds hard-coded domain names or SafeMode passwords.
.PARAMETER DomainName
    FQDN of the test Active Directory domain to create (e.g., 'lab.internal').
.PARAMETER NetBIOSName
    NetBIOS name for the domain (e.g., 'LAB').
.PARAMETER SafeModeAdministratorPassword
    DSRM password supplied interactively via Read-Host -AsSecureString or caller SecureString.
.PARAMETER ForestMode
    Forest functional level (default WinThreshold / Server 2016+).
.PARAMETER DomainMode
    Domain functional level (default WinThreshold / Server 2016+).
.EXAMPLE
    $pw = Read-Host 'Enter DSRM Password' -AsSecureString
    .\00-Lab-Bootstrap.ps1 -DomainName 'meridian.lab' -NetBIOSName 'MERIDIAN' -SafeModeAdministratorPassword $pw -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$DomainName,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$NetBIOSName,

    [Parameter(Mandatory = $true)]
    [System.Security.SecureString]$SafeModeAdministratorPassword,

    [Parameter()]
    [string]$ForestMode = 'WinThreshold',

    [Parameter()]
    [string]$DomainMode = 'WinThreshold'
)

$ErrorActionPreference = 'Stop'

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '00-Lab-Bootstrap.ps1 must be executed from an elevated Administrator PowerShell session.'
}

Write-Verbose "Checking AD-Domain-Services, DNS, and GPMC Windows features..."
$features = @('AD-Domain-Services', 'DNS', 'GPMC', 'RSAT-AD-PowerShell')

if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Install AD DS, DNS, and GPMC roles')) {
    Install-WindowsFeature -Name $features -IncludeManagementTools | Out-Null
}

if ($PSCmdlet.ShouldProcess($DomainName, "Promote $env:COMPUTERNAME as primary Domain Controller")) {
    Import-Module ADDSDeployment
    $forestParams = @{
        DomainName                    = $DomainName
        DomainNetbiosName             = $NetBIOSName
        ForestMode                    = $ForestMode
        DomainMode                    = $DomainMode
        InstallDns                    = $true
        CreateDnsDelegation           = $false
        SafeModeAdministratorPassword = $SafeModeAdministratorPassword
        NoRebootOnCompletion          = $false
        Force                         = $true
    }
    Install-ADDSForest @forestParams
}

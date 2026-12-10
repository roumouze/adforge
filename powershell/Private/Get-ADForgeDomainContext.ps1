function Get-ADForgeDomainContext {
    <#
    .SYNOPSIS
        Resolves Active Directory domain context dynamically without hard-coded names.
    .DESCRIPTION
        Queries Get-ADDomain (and optionally targets a specific Domain Controller or domain)
        to return DistinguishedName, DNSRoot, NetBIOSName, and DomainController.
    .PARAMETER Server
        Optional target Domain Controller FQDN or domain name.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Server = ''
    )

    $params = @{}
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $params['Server'] = $Server
    }

    $domain = Get-ADDomain @params
    $dc = if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $Server
    } elseif ($domain.PDCEmulator) {
        $domain.PDCEmulator
    } else {
        $domain.DNSRoot
    }

    [PSCustomObject]@{
        DistinguishedName = $domain.DistinguishedName
        DNSRoot           = $domain.DNSRoot
        NetBIOSName       = $domain.NetBIOSName
        DomainController  = $dc
        DomainSID         = $domain.DomainSID.Value
    }
}

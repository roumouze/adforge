function ConvertTo-ADForgeEscapedRdn {
    <#
    .SYNOPSIS
        Escapes special characters in an Active Directory RDN value per RFC 4514.
    .PARAMETER Value
        Raw RDN component string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    # RFC 4514 escaping for RDN values
    $escaped = $Value.Replace('\', '\\')
    foreach ($char in @(',', '+', '"', '<', '>', ';', '=')) {
        $escaped = $escaped.Replace($char, '\' + $char)
    }
    if ($escaped.StartsWith('#') -or $escaped.StartsWith(' ')) {
        $escaped = '\' + $escaped
    }
    if ($escaped.EndsWith(' ')) {
        $escaped = $escaped.Substring(0, $escaped.Length - 1) + '\ '
    }
    return $escaped
}

function ConvertTo-ADForgeEscapedLdapFilter {
    <#
    .SYNOPSIS
        Escapes special characters in an LDAP filter assertion value per RFC 4515.
    .PARAMETER Value
        Raw filter value string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    $escaped = $Value.Replace('\', '\5c')
    $escaped = $escaped.Replace('*', '\2a')
    $escaped = $escaped.Replace('(', '\28')
    $escaped = $escaped.Replace(')', '\29')
    $escaped = $escaped.Replace([string][char]0, '\00')
    return $escaped
}

function Resolve-ADForgeOUPath {
    <#
    .SYNOPSIS
        Converts a canonical relative OU path (e.g., 'Meridian/Users/IT') into a full AD Distinguished Name.
    .PARAMETER RelativePath
        Slash-separated relative OU path from domain root, or '__DOMAIN_ROOT__' / empty for domain root.
    .PARAMETER DomainDN
        Root domain Distinguished Name (e.g., resolved via Get-ADForgeDomainContext).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$RelativePath = '',

        [Parameter(Mandatory = $true)]
        [string]$DomainDN
    )

    if ([string]::IsNullOrWhiteSpace($RelativePath) -or $RelativePath -eq '/' -or $RelativePath -eq '__DOMAIN_ROOT__') {
        return $DomainDN
    }

    $segments = $RelativePath.Trim('/') -split '/' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    if (-not $segments -or $segments.Count -eq 0) {
        return $DomainDN
    }

    [array]::Reverse($segments)
    $ouParts = foreach ($seg in $segments) {
        'OU=' + (ConvertTo-ADForgeEscapedRdn -Value $seg.Trim())
    }
    return (($ouParts -join ',') + ',' + $DomainDN)
}

function Resolve-ADForgeIdentity {
    <#
    .SYNOPSIS
        Safely resolves an AD principal (User or Group) by SamAccountName without string-concatenation injection.
    .PARAMETER Identity
        SamAccountName or Name of the user or group.
    .PARAMETER ObjectClass
        Expected class: 'User', 'Group', or 'Any'.
    .PARAMETER Server
        Optional Domain Controller server.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Identity,

        [Parameter()]
        [ValidateSet('User', 'Group', 'Any')]
        [string]$ObjectClass = 'Any',

        [Parameter()]
        [string]$Server = ''
    )

    $escaped = ConvertTo-ADForgeEscapedLdapFilter -Value $Identity
    $baseParams = @{}
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $baseParams['Server'] = $Server
    }

    if ($ObjectClass -eq 'User' -or $ObjectClass -eq 'Any') {
        $filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$escaped))"
        $user = Get-ADObject -LDAPFilter $filter @baseParams -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($user) {
            return $user
        }
    }

    if ($ObjectClass -eq 'Group' -or $ObjectClass -eq 'Any') {
        $filter = "(&(objectCategory=group)(|(sAMAccountName=$escaped)(cn=$escaped)))"
        $group = Get-ADObject -LDAPFilter $filter @baseParams -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($group) {
            return $group
        }
    }

    return $null
}

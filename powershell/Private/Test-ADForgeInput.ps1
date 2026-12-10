function Test-ADForgeSafeString {
    <#
    .SYNOPSIS
        Validates that an input string matches an allowlisted pattern and contains no injection metacharacters.
    .PARAMETER Value
        String to validate.
    .PARAMETER Pattern
        Regex pattern to enforce.
    .PARAMETER FieldName
        Field name for diagnostic error messages.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Value,

        [Parameter(Mandatory = $true)]
        [string]$Pattern,

        [Parameter(Mandatory = $true)]
        [string]$FieldName
    )

    if ($Value -notmatch $Pattern) {
        throw ("Validation failed for field '{0}': value '{1}' does not match allowed pattern '{2}'." -f $FieldName, $Value, $Pattern)
    }
    return $true
}

function Test-ADForgeInput {
    <#
    .SYNOPSIS
        Performs pre-flight structural and safety validation on a parsed deployment bundle.
    .DESCRIPTION
        Checks required collections, validates object names against safe character allowlists,
        ensures unique identifiers, and warns on AGDLP nesting violations before touching AD.
    .PARAMETER Bundle
        Deserialized deployment bundle object (PSCustomObject from JSON).
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Bundle
    )

    $errors = New-Object 'System.Collections.Generic.List[string]'
    $warnings = New-Object 'System.Collections.Generic.List[string]'

    $namePattern = '^[A-Za-z0-9 _.-]+$'
    $samPattern = '^[A-Za-z0-9._-]+$'
    $pathPattern = '^([A-Za-z0-9 _.-]+(/[A-Za-z0-9 _.-]+)*)?$'

    $ouPaths = @{}
    if ($Bundle.ous) {
        foreach ($ou in $Bundle.ous) {
            try {
                $null = Test-ADForgeSafeString -Value ([string]$ou.name) -Pattern $namePattern -FieldName 'ou.name'
                $parent = if ($null -ne $ou.parent_path) { [string]$ou.parent_path } else { '' }
                $null = Test-ADForgeSafeString -Value $parent -Pattern $pathPattern -FieldName 'ou.parent_path'
                $fullPath = if ([string]::IsNullOrWhiteSpace($parent)) { $ou.name } else { "$parent/$($ou.name)" }
                if ($ouPaths.ContainsKey($fullPath)) {
                    $errors.Add("Duplicate OU path detected: '$fullPath'")
                } else {
                    $ouPaths[$fullPath] = $true
                }
            } catch {
                $errors.Add($_.Exception.Message)
            }
        }
    }

    $userSams = @{}
    if ($Bundle.users) {
        foreach ($user in $Bundle.users) {
            try {
                $null = Test-ADForgeSafeString -Value ([string]$user.sam_account_name) -Pattern $samPattern -FieldName 'user.sam_account_name'
                if ($user.sam_account_name.Length -gt 20) {
                    $errors.Add("User sam_account_name exceeds 20 characters: '$($user.sam_account_name)'")
                }
                $null = Test-ADForgeSafeString -Value ([string]$user.ou) -Pattern $pathPattern -FieldName 'user.ou'
                if ($userSams.ContainsKey($user.sam_account_name)) {
                    $errors.Add("Duplicate user sam_account_name: '$($user.sam_account_name)'")
                } else {
                    $userSams[$user.sam_account_name] = $true
                }
            } catch {
                $errors.Add($_.Exception.Message)
            }
        }
    }

    $groupMap = @{}
    if ($Bundle.groups) {
        foreach ($grp in $Bundle.groups) {
            try {
                $null = Test-ADForgeSafeString -Value ([string]$grp.name) -Pattern $namePattern -FieldName 'group.name'
                if ($grp.scope -notin @('DomainLocal', 'Global', 'Universal')) {
                    $errors.Add("Invalid group scope '$($grp.scope)' for group '$($grp.name)'")
                }
                if ($groupMap.ContainsKey($grp.name)) {
                    $errors.Add("Duplicate group name: '$($grp.name)'")
                } else {
                    $groupMap[$grp.name] = $grp
                }
            } catch {
                $errors.Add($_.Exception.Message)
            }
        }

        # AGDLP sanity check
        foreach ($grp in $Bundle.groups) {
            if ($grp.members) {
                foreach ($member in $grp.members) {
                    if ($grp.scope -eq 'DomainLocal' -and $userSams.ContainsKey($member)) {
                        $warnings.Add("AGDLP warning: User '$member' is directly added to DomainLocal group '$($grp.name)'. Prefer Accounts -> Global -> DomainLocal.")
                    }
                    if ($grp.scope -eq 'Global' -and $groupMap.ContainsKey($member)) {
                        $nested = $groupMap[$member]
                        if ($nested.scope -eq 'DomainLocal') {
                            $errors.Add("Invalid AD group nesting: DomainLocal group '$member' cannot be nested into Global group '$($grp.name)'.")
                        }
                    }
                }
            }
        }
    }

    if ($Bundle.gpos) {
        foreach ($gpo in $Bundle.gpos) {
            try {
                $null = Test-ADForgeSafeString -Value ([string]$gpo.name) -Pattern $namePattern -FieldName 'gpo.name'
            } catch {
                $errors.Add($_.Exception.Message)
            }
        }
    }

    return [PSCustomObject]@{
        IsValid  = ($errors.Count -eq 0)
        Errors   = $errors.ToArray()
        Warnings = $warnings.ToArray()
    }
}

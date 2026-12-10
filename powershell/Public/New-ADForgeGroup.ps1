function New-ADForgeGroup {
    <#
    .SYNOPSIS
        Idempotently creates or updates an Active Directory security/distribution group.
    .DESCRIPTION
        Creates an AD group in the specified OU with DomainLocal/Global/Universal scope
        and optionally reconciles membership in an idempotent manner (AGDLP-compatible).
    .PARAMETER Name
        Group name and SamAccountName.
    .PARAMETER Scope
        Group scope: DomainLocal, Global, or Universal.
    .PARAMETER Category
        Group category: Security or Distribution.
    .PARAMETER OU
        Relative slash-separated OU path.
    .PARAMETER Description
        Optional group description.
    .PARAMETER Members
        Optional list of member SamAccountNames (users or nested groups).
    .PARAMETER DomainDN
        Target domain DN (resolved dynamically if omitted).
    .PARAMETER Server
        Optional Domain Controller.
    .PARAMETER LogPath
        Optional JSONL log path.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9 _.-]+$')]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidateSet('DomainLocal', 'Global', 'Universal')]
        [string]$Scope,

        [Parameter()]
        [ValidateSet('Security', 'Distribution')]
        [string]$Category = 'Security',

        [Parameter(Mandatory = $true)]
        [string]$OU,

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Description = '',

        [Parameter()]
        [string[]]$Members = @(),

        [Parameter()]
        [string]$DomainDN = '',

        [Parameter()]
        [string]$Server = '',

        [Parameter()]
        [string]$LogPath = ''
    )

    $adParams = @{}
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $adParams['Server'] = $Server
    }

    if ([string]::IsNullOrWhiteSpace($DomainDN)) {
        $ctx = Get-ADForgeDomainContext @adParams
        $DomainDN = $ctx.DistinguishedName
    }

    $targetOuDn = Resolve-ADForgeOUPath -RelativePath $OU -DomainDN $DomainDN
    $escapedName = ConvertTo-ADForgeEscapedLdapFilter -Value $Name

    try {
        $existing = Get-ADGroup -LDAPFilter "(sAMAccountName=$escapedName)" -Properties Description, GroupScope, GroupCategory @adParams -ErrorAction SilentlyContinue | Select-Object -First 1
        $actionTaken = 'Skipped'
        $groupObj = $existing

        if ($null -ne $existing) {
            $changes = @{}
            $currentDesc = if ($null -ne $existing.Description) { [string]$existing.Description } else { '' }
            $desiredDesc = if ($null -ne $Description) { [string]$Description } else { '' }
            if ($currentDesc -ne $desiredDesc) { $changes['Description'] = $desiredDesc }
            if ([string]$existing.GroupCategory -ne $Category) { $changes['GroupCategory'] = $Category }
            if ([string]$existing.GroupScope -ne $Scope) { $changes['GroupScope'] = $Scope }

            if ($changes.Count -gt 0) {
                if ($PSCmdlet.ShouldProcess($existing.DistinguishedName, "Update group '$Name'")) {
                    Set-ADGroup -Identity $existing.DistinguishedName @changes @adParams
                    $actionTaken = 'Updated'
                } else {
                    $actionTaken = 'WouldUpdate'
                }
            }
        } else {
            $targetDn = ('CN={0},{1}' -f (ConvertTo-ADForgeEscapedRdn -Value $Name), $targetOuDn)
            if ($PSCmdlet.ShouldProcess($targetDn, "Create group '$Name' ($Scope / $Category)")) {
                $newParams = @{
                    Name           = $Name
                    SamAccountName = $Name
                    GroupScope     = $Scope
                    GroupCategory  = $Category
                    Path           = $targetOuDn
                    PassThru       = $true
                }
                if (-not [string]::IsNullOrWhiteSpace($Description)) {
                    $newParams['Description'] = $Description
                }
                if ($adParams.ContainsKey('Server')) {
                    $newParams['Server'] = $Server
                }
                $groupObj = New-ADGroup @newParams
                $actionTaken = 'Created'
            } else {
                Write-ADForgeLog -Message "Dry-run: would create group '$Name'" -Level 'INFO' -Action 'WouldCreate' -Target $targetDn -LogPath $LogPath
                return [PSCustomObject]@{
                    ObjectType        = 'Group'
                    Name              = $Name
                    Scope             = $Scope
                    DistinguishedName = $targetDn
                    ObjectGUID        = ''
                    Action            = 'WouldCreate'
                    MembersAdded      = 0
                    Message           = 'Dry-run: would create group'
                }
            }
        }

        $membersAdded = 0
        if ($Members -and $Members.Count -gt 0 -and $null -ne $groupObj) {
            $currentMembers = @{}
            $existingMembers = Get-ADGroupMember -Identity $groupObj.DistinguishedName @adParams -ErrorAction SilentlyContinue
            foreach ($em in $existingMembers) {
                $currentMembers[$em.SamAccountName] = $true
            }

            $toAdd = New-Object 'System.Collections.Generic.List[string]'
            foreach ($m in $Members) {
                if (-not $currentMembers.ContainsKey($m)) {
                    $resolved = Resolve-ADForgeIdentity -Identity $m -ObjectClass 'Any' @adParams
                    if ($null -ne $resolved) {
                        $toAdd.Add($resolved.DistinguishedName)
                    } else {
                        Write-ADForgeLog -Message "Member '$m' not found for group '$Name'" -Level 'WARN' -Action 'Warn' -Target $Name -LogPath $LogPath
                    }
                }
            }

            if ($toAdd.Count -gt 0) {
                if ($PSCmdlet.ShouldProcess($groupObj.DistinguishedName, ("Add {0} member(s) to group '{1}'" -f $toAdd.Count, $Name))) {
                    Add-ADGroupMember -Identity $groupObj.DistinguishedName -Members $toAdd.ToArray() @adParams
                    $membersAdded = $toAdd.Count
                    if ($actionTaken -eq 'Skipped') {
                        $actionTaken = 'Updated'
                    }
                } elseif ($actionTaken -eq 'Skipped') {
                    $actionTaken = 'WouldUpdate'
                }
            }
        }

        Write-ADForgeLog -Message "Group '$Name' processed ($actionTaken, +$membersAdded members)" -Level 'INFO' -Action $actionTaken -Target $groupObj.DistinguishedName -LogPath $LogPath
        return [PSCustomObject]@{
            ObjectType        = 'Group'
            Name              = $Name
            Scope             = $Scope
            DistinguishedName = $groupObj.DistinguishedName
            ObjectGUID        = [string]$groupObj.ObjectGUID
            Action            = $actionTaken
            MembersAdded      = $membersAdded
            Message           = if ($membersAdded -gt 0) { "Synchronized (+$membersAdded members)" } else { $actionTaken }
        }
    } catch {
        Write-ADForgeLog -Message ("Failed processing group '{0}': {1}" -f $Name, $_.Exception.Message) -Level 'ERROR' -Action 'Failed' -Target $Name -LogPath $LogPath
        return [PSCustomObject]@{
            ObjectType        = 'Group'
            Name              = $Name
            Scope             = $Scope
            DistinguishedName = ''
            ObjectGUID        = ''
            Action            = 'Failed'
            MembersAdded      = 0
            Message           = $_.Exception.Message
        }
    }
}

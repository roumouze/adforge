function New-ADForgeOU {
    <#
    .SYNOPSIS
        Idempotently creates or updates an Active Directory Organizational Unit.
    .DESCRIPTION
        Resolves the parent DN from a canonical relative OU path and creates the OU if absent,
        or updates its description and accidental-deletion protection if present.
    .PARAMETER Name
        RDN name of the Organizational Unit.
    .PARAMETER ParentPath
        Slash-separated relative OU path from domain root (empty for domain root).
    .PARAMETER Description
        Optional OU description.
    .PARAMETER ProtectFromAccidentalDeletion
        Whether to protect the OU against accidental deletion. Defaults to $true.
    .PARAMETER DomainDN
        Target domain Distinguished Name. Resolved automatically if omitted.
    .PARAMETER Server
        Optional target Domain Controller.
    .PARAMETER LogPath
        Optional JSONL log path.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9 _.-]+$')]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$ParentPath = '',

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Description = '',

        [Parameter()]
        [bool]$ProtectFromAccidentalDeletion = $true,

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

    $parentDn = Resolve-ADForgeOUPath -RelativePath $ParentPath -DomainDN $DomainDN
    $escapedName = ConvertTo-ADForgeEscapedRdn -Value $Name
    $targetDn = "OU=$escapedName,$parentDn"
    $relativeFull = if ([string]::IsNullOrWhiteSpace($ParentPath)) { $Name } else { "$ParentPath/$Name" }

    try {
        $existing = Get-ADOrganizationalUnit -Identity $targetDn -Properties Description, ProtectedFromAccidentalDeletion @adParams -ErrorAction SilentlyContinue
        if ($null -ne $existing) {
            $needsUpdate = $false
            $currentDesc = if ($null -ne $existing.Description) { [string]$existing.Description } else { '' }
            $desiredDesc = if ($null -ne $Description) { [string]$Description } else { '' }
            if ($currentDesc -ne $desiredDesc -or [bool]$existing.ProtectedFromAccidentalDeletion -ne $ProtectFromAccidentalDeletion) {
                $needsUpdate = $true
            }

            if ($needsUpdate) {
                if ($PSCmdlet.ShouldProcess($targetDn, 'Update Organizational Unit properties')) {
                    Set-ADOrganizationalUnit -Identity $existing.DistinguishedName -Description $desiredDesc -ProtectedFromAccidentalDeletion $ProtectFromAccidentalDeletion @adParams
                    Write-ADForgeLog -Message "Updated OU '$relativeFull'" -Level 'INFO' -Action 'Updated' -Target $targetDn -LogPath $LogPath
                    return [PSCustomObject]@{
                        ObjectType        = 'OU'
                        Name              = $Name
                        RelativePath      = $relativeFull
                        DistinguishedName = $existing.DistinguishedName
                        ObjectGUID        = [string]$existing.ObjectGUID
                        Action            = 'Updated'
                        Message           = 'Properties synchronized'
                    }
                }
                return [PSCustomObject]@{
                    ObjectType        = 'OU'
                    Name              = $Name
                    RelativePath      = $relativeFull
                    DistinguishedName = $targetDn
                    ObjectGUID        = [string]$existing.ObjectGUID
                    Action            = 'WouldUpdate'
                    Message           = 'Dry-run: would update OU properties'
                }
            }

            Write-ADForgeLog -Message "OU '$relativeFull' already exists and matches desired state" -Level 'INFO' -Action 'Skipped' -Target $targetDn -LogPath $LogPath
            return [PSCustomObject]@{
                ObjectType        = 'OU'
                Name              = $Name
                RelativePath      = $relativeFull
                DistinguishedName = $existing.DistinguishedName
                ObjectGUID        = [string]$existing.ObjectGUID
                Action            = 'Skipped'
                Message           = 'Already exists'
            }
        }

        if ($PSCmdlet.ShouldProcess($targetDn, 'Create Organizational Unit')) {
            $newParams = @{
                Name                            = $Name
                Path                            = $parentDn
                ProtectedFromAccidentalDeletion = $ProtectFromAccidentalDeletion
                PassThru                        = $true
            }
            if (-not [string]::IsNullOrWhiteSpace($Description)) {
                $newParams['Description'] = $Description
            }
            if ($adParams.ContainsKey('Server')) {
                $newParams['Server'] = $Server
            }

            $created = New-ADOrganizationalUnit @newParams
            Write-ADForgeLog -Message "Created OU '$relativeFull'" -Level 'INFO' -Action 'Created' -Target $created.DistinguishedName -LogPath $LogPath
            return [PSCustomObject]@{
                ObjectType        = 'OU'
                Name              = $Name
                RelativePath      = $relativeFull
                DistinguishedName = $created.DistinguishedName
                ObjectGUID        = [string]$created.ObjectGUID
                Action            = 'Created'
                Message           = 'Created successfully'
            }
        }

        return [PSCustomObject]@{
            ObjectType        = 'OU'
            Name              = $Name
            RelativePath      = $relativeFull
            DistinguishedName = $targetDn
            ObjectGUID        = ''
            Action            = 'WouldCreate'
            Message           = 'Dry-run: would create OU'
        }
    } catch {
        Write-ADForgeLog -Message ("Failed processing OU '{0}': {1}" -f $relativeFull, $_.Exception.Message) -Level 'ERROR' -Action 'Failed' -Target $targetDn -LogPath $LogPath
        return [PSCustomObject]@{
            ObjectType        = 'OU'
            Name              = $Name
            RelativePath      = $relativeFull
            DistinguishedName = $targetDn
            ObjectGUID        = ''
            Action            = 'Failed'
            Message           = $_.Exception.Message
        }
    }
}

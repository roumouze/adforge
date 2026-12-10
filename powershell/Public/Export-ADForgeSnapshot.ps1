function Convert-ADForgeFileTimeToIso {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [AllowNull()]
        $FileTimeValue
    )

    if ($null -eq $FileTimeValue -or $FileTimeValue -eq 0) {
        return $null
    }
    try {
        if ($FileTimeValue -is [datetime]) {
            return $FileTimeValue.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        $ft = [int64]$FileTimeValue
        if ($ft -le 0) { return $null }
        return ([datetime]::FromFileTimeUtc($ft)).ToString('yyyy-MM-ddTHH:mm:ssZ')
    } catch {
        return $null
    }
}

function Export-ADForgeSnapshot {
    <#
    .SYNOPSIS
        Read-only export of Active Directory domain state to a normalized JSON snapshot for auditing.
    .DESCRIPTION
        Queries AD DS and Group Policy using strictly read-only cmdlets and writes a JSON snapshot
        consumed by the Python ADForge audit engine. Never modifies Active Directory.
    .PARAMETER OutputPath
        Path where the snapshot JSON file will be written.
    .PARAMETER Server
        Optional Domain Controller FQDN.
    .PARAMETER PassThru
        Also return the snapshot object to the pipeline.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputPath,

        [Parameter()]
        [string]$Server = '',

        [Parameter()]
        [switch]$PassThru
    )

    $adParams = @{}
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $adParams['Server'] = $Server
    }

    $ctx = Get-ADForgeDomainContext @adParams
    $domain = Get-ADDomain @adParams
    $forest = Get-ADForest @adParams -ErrorAction SilentlyContinue
    $ddp = Get-ADDefaultDomainPasswordPolicy @adParams
    $psos = @(Get-ADFineGrainedPasswordPolicy -Filter * @adParams -ErrorAction SilentlyContinue)

    $defaultUsersContainer = "CN=Users,$($ctx.DistinguishedName)"

    $userProps = @(
        'SamAccountName', 'DisplayName', 'DistinguishedName', 'Enabled',
        'lastLogonTimestamp', 'PasswordLastSet', 'PasswordNeverExpires',
        'PasswordNotRequired', 'AllowReversiblePasswordEncryption',
        'DoesNotRequirePreAuth', 'TrustedForDelegation', 'TrustedToAuthForDelegation',
        'ServicePrincipalNames', 'AdminCount', 'MemberOf', 'SID', 'WhenCreated'
    )
    $rawUsers = @(Get-ADUser -Filter * -Properties $userProps @adParams)
    $users = foreach ($u in $rawUsers) {
        $parentDn = ($u.DistinguishedName -split ',', 2)[1]
        [ordered]@{
            sam_account_name              = [string]$u.SamAccountName
            display_name                  = [string]$u.DisplayName
            distinguished_name            = [string]$u.DistinguishedName
            enabled                       = [bool]$u.Enabled
            last_logon_timestamp          = Convert-ADForgeFileTimeToIso -FileTimeValue $u.lastLogonTimestamp
            pwd_last_set                  = Convert-ADForgeFileTimeToIso -FileTimeValue $u.PasswordLastSet
            password_never_expires        = [bool]$u.PasswordNeverExpires
            password_not_required         = [bool]$u.PasswordNotRequired
            reversible_encryption         = [bool]$u.AllowReversiblePasswordEncryption
            does_not_require_preauth      = [bool]$u.DoesNotRequirePreAuth
            trusted_for_delegation        = [bool]$u.TrustedForDelegation
            trusted_to_auth_for_delegation = [bool]$u.TrustedToAuthForDelegation
            service_principal_names       = @($u.ServicePrincipalNames)
            admin_count                   = if ($null -ne $u.AdminCount) { [int]$u.AdminCount } else { 0 }
            member_of                     = @($u.MemberOf)
            sid                           = [string]$u.SID.Value
            when_created                  = Convert-ADForgeFileTimeToIso -FileTimeValue $u.WhenCreated
            in_default_users_container    = ($parentDn -eq $defaultUsersContainer)
        }
    }

    $compProps = @(
        'SamAccountName', 'DNSHostName', 'OperatingSystem', 'Enabled',
        'lastLogonTimestamp', 'TrustedForDelegation', 'TrustedToAuthForDelegation',
        'DistinguishedName', 'PrimaryGroupID'
    )
    $rawComps = @(Get-ADComputer -Filter * -Properties $compProps @adParams)
    $computers = foreach ($c in $rawComps) {
        [ordered]@{
            sam_account_name               = [string]$c.SamAccountName
            dns_host_name                  = [string]$c.DNSHostName
            operating_system               = [string]$c.OperatingSystem
            enabled                        = [bool]$c.Enabled
            last_logon_timestamp           = Convert-ADForgeFileTimeToIso -FileTimeValue $c.lastLogonTimestamp
            trusted_for_delegation         = [bool]$c.TrustedForDelegation
            trusted_to_auth_for_delegation = [bool]$c.TrustedToAuthForDelegation
            distinguished_name             = [string]$c.DistinguishedName
            is_dc                          = ($c.PrimaryGroupID -eq 516)
        }
    }

    $rawGroups = @(Get-ADGroup -Filter * -Properties GroupScope, GroupCategory, DistinguishedName, AdminCount, Members @adParams)
    $groups = foreach ($g in $rawGroups) {
        $membersList = @(Get-ADGroupMember -Identity $g.DistinguishedName @adParams -ErrorAction SilentlyContinue | ForEach-Object {
            [ordered]@{
                sam_account_name   = [string]$_.SamAccountName
                object_class       = [string]$_.objectClass
                distinguished_name = [string]$_.DistinguishedName
            }
        })
        [ordered]@{
            name               = [string]$g.Name
            sam_account_name   = [string]$g.SamAccountName
            scope              = [string]$g.GroupScope
            category           = [string]$g.GroupCategory
            distinguished_name = [string]$g.DistinguishedName
            admin_count        = if ($null -ne $g.AdminCount) { [int]$g.AdminCount } else { 0 }
            members            = $membersList
        }
    }

    $rawOUs = @(Get-ADOrganizationalUnit -Filter * -Properties ProtectedFromAccidentalDeletion, LinkedGroupPolicyObjects @adParams)
    $ous = foreach ($o in $rawOUs) {
        [ordered]@{
            name                               = [string]$o.Name
            distinguished_name                 = [string]$o.DistinguishedName
            protected_from_accidental_deletion = [bool]$o.ProtectedFromAccidentalDeletion
            linked_gpos                        = @($o.LinkedGroupPolicyObjects)
        }
    }

    $gpos = @()
    $gpoCmdAvailable = $null -ne (Get-Command -Name 'Get-GPO' -ErrorAction SilentlyContinue)
    if ($gpoCmdAvailable) {
        $gpoParams = @{ All = $true; Domain = $ctx.DNSRoot }
        if (-not [string]::IsNullOrWhiteSpace($Server)) { $gpoParams['Server'] = $Server }
        $rawGpos = @(Get-GPO @gpoParams -ErrorAction SilentlyContinue)
        $gpos = foreach ($gp in $rawGpos) {
            $links = New-Object 'System.Collections.Generic.List[object]'
            $hasSettings = $true
            try {
                [xml]$xmlReport = Get-GPOReport -Guid $gp.Id -ReportType Xml -Domain $ctx.DNSRoot @adParams
                if ($xmlReport.GPO.LinksTo) {
                    foreach ($lnk in @($xmlReport.GPO.LinksTo)) {
                        $links.Add([ordered]@{
                            target  = [string]$lnk.SOMPath
                            enabled = ([string]$lnk.Enabled -eq 'true')
                            enforced = ([string]$lnk.NoOverride -eq 'true')
                        })
                    }
                }
                $compExt = $xmlReport.GPO.Computer.ExtensionData
                $userExt = $xmlReport.GPO.User.ExtensionData
                if ($null -eq $compExt -and $null -eq $userExt) {
                    $hasSettings = $false
                }
            } catch {
                Write-Verbose ("Could not inspect XML report for GPO '{0}'" -f $gp.DisplayName)
            }

            [ordered]@{
                id           = [string]$gp.Id
                name         = [string]$gp.DisplayName
                gpo_status   = [string]$gp.GpoStatus
                links        = $links.ToArray()
                has_settings = $hasSettings
            }
        }
    }

    # Check LAPS schema presence (Windows LAPS or Legacy LAPS)
    $lapsPresent = $false
    $lapsAttr = $null
    try {
        $rootDse = Get-ADRootDSE @adParams
        $schemaPath = $rootDse.schemaNamingContext
        $lapsObj = Get-ADObject -SearchBase $schemaPath -LDAPFilter '(|(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=ms-Mcs-AdmPwd))' @adParams -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $lapsObj) {
            $lapsPresent = $true
            $lapsAttr = [string]$lapsObj.Name
        }
    } catch {
        Write-Verbose 'Unable to query AD schema for LAPS attributes.'
    }

    # Optional local DC SMB/LDAP/NTLM checks (safe fallback to null when run remotely without WinRM)
    $smbSigningRequired = $null
    $ldapSigningLevel = $null
    $ntlmLevel = $null
    try {
        $smbCfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
        if ($null -ne $smbCfg) {
            $smbSigningRequired = [bool]$smbCfg.RequireSecuritySignature
        }
        $ntdsKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        if (Test-Path -LiteralPath $ntdsKey) {
            $val = (Get-ItemProperty -LiteralPath $ntdsKey -Name 'LDAPServerIntegrity' -ErrorAction SilentlyContinue).LDAPServerIntegrity
            if ($null -ne $val) { $ldapSigningLevel = [int]$val }
        }
        $lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        if (Test-Path -LiteralPath $lsaKey) {
            $lm = (Get-ItemProperty -LiteralPath $lsaKey -Name 'LmCompatibilityLevel' -ErrorAction SilentlyContinue).LmCompatibilityLevel
            if ($null -ne $lm) { $ntlmLevel = [int]$lm }
        }
    } catch {
        Write-Verbose 'Local DC registry/SMB inspection skipped.'
    }

    $snapshot = [ordered]@{
        metadata = [ordered]@{
            snapshot_version        = '1.0'
            collected_at            = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            collector               = 'powershell_export'
            domain_dns_root         = $ctx.DNSRoot
            domain_dn               = $ctx.DistinguishedName
            domain_controller       = $ctx.DomainController
            domain_functional_level = [string]$domain.DomainMode
            forest_functional_level = if ($forest) { [string]$forest.ForestMode } else { '' }
        }
        password_policy = [ordered]@{
            min_password_length                = [int]$ddp.MinPasswordLength
            complexity_enabled                 = [bool]$ddp.ComplexityEnabled
            max_password_age_days              = [int]$ddp.MaxPasswordAge.Days
            min_password_age_days              = [int]$ddp.MinPasswordAge.Days
            password_history_count             = [int]$ddp.PasswordHistoryCount
            reversible_encryption              = [bool]$ddp.ReversibleEncryptionEnabled
            lockout_threshold                  = [int]$ddp.LockoutThreshold
            lockout_duration_minutes           = [int]$ddp.LockoutDuration.TotalMinutes
            lockout_observation_window_minutes = [int]$ddp.LockoutObservationWindow.TotalMinutes
        }
        fine_grained_policies = @($psos | ForEach-Object {
            [ordered]@{
                name                  = [string]$_.Name
                precedence            = [int]$_.Precedence
                min_password_length   = [int]$_.MinPasswordLength
                max_password_age_days = [int]$_.MaxPasswordAge.Days
                applies_to            = @($_.AppliesTo)
            }
        })
        users             = @($users)
        computers         = @($computers)
        groups            = @($groups)
        ous               = @($ous)
        gpos              = @($gpos)
        security_settings = [ordered]@{
            laps_schema_present      = $lapsPresent
            laps_attribute           = $lapsAttr
            smb_signing_required     = $smbSigningRequired
            ldap_server_integrity    = $ldapSigningLevel
            lm_compatibility_level   = $ntlmLevel
        }
    }

    $outDir = Split-Path -Path $OutputPath -Parent
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        $null = New-Item -Path $outDir -ItemType Directory -Force
    }

    $snapshot | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8

    if ($PassThru) {
        return [PSCustomObject]$snapshot
    }
}

function Set-ADForgeGpoAuditCsv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$GpoId,

        [Parameter(Mandatory = $true)]
        [string]$DomainDNSRoot,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$AuditPolicy
    )

    $sysvolAuditDir = "\\$DomainDNSRoot\SYSVOL\$DomainDNSRoot\Policies\{$GpoId}\Machine\Microsoft\Windows NT\Audit"
    if (-not (Test-Path -LiteralPath $sysvolAuditDir)) {
        $null = New-Item -Path $sysvolAuditDir -ItemType Directory -Force
    }

    $csvPath = Join-Path -Path $sysvolAuditDir -ChildPath 'audit.csv'
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')

    foreach ($prop in $AuditPolicy.PSObject.Properties) {
        $subcat = [string]$prop.Name
        $settingText = [string]$prop.Value
        $settingVal = switch ($settingText) {
            'Success'             { '1' }
            'Failure'             { '2' }
            'Success and Failure' { '3' }
            'No Auditing'         { '0' }
            default               { '0' }
        }
        $lines.Add((',System,{0},,{1},,{2}' -f $subcat, $settingText, $settingVal))
    }

    Set-Content -LiteralPath $csvPath -Value $lines -Encoding UTF8
}

function Set-ADForgeGpoDriveMappings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$GpoId,

        [Parameter(Mandatory = $true)]
        [string]$DomainDNSRoot,

        [Parameter(Mandatory = $true)]
        [object[]]$DriveMappings,

        [Parameter()]
        [string]$Server = ''
    )

    $sysvolDrivesDir = "\\$DomainDNSRoot\SYSVOL\$DomainDNSRoot\Policies\{$GpoId}\User\Preferences\Drives"
    if (-not (Test-Path -LiteralPath $sysvolDrivesDir)) {
        $null = New-Item -Path $sysvolDrivesDir -ItemType Directory -Force
    }

    $xmlDoc = New-Object System.Xml.XmlDocument
    $root = $xmlDoc.CreateElement('Drives')
    $root.SetAttribute('clsid', '{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}')
    $null = $xmlDoc.AppendChild($root)

    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    foreach ($dm in $DriveMappings) {
        $actionCode = switch ($dm.action) {
            'Create'  { 'C' }
            'Replace' { 'R' }
            'Delete'  { 'D' }
            default   { 'U' }
        }
        $driveElem = $xmlDoc.CreateElement('Drive')
        $driveElem.SetAttribute('clsid', '{935D1B74-9CB8-4e3c-9914-7DD559B7A417}')
        $driveElem.SetAttribute('name', ('{0}:' -f $dm.letter.ToUpper()))
        $driveElem.SetAttribute('status', ('{0}:' -f $dm.letter.ToUpper()))
        $driveElem.SetAttribute('changed', $timestamp)
        $driveElem.SetAttribute('uid', ('{' + [guid]::NewGuid().ToString().ToUpper() + '}'))

        $props = $xmlDoc.CreateElement('Properties')
        $props.SetAttribute('action', $actionCode)
        $props.SetAttribute('thisDrive', 'SHOW')
        $props.SetAttribute('allDrives', 'NOCHANGE')
        $props.SetAttribute('userName', '')
        $props.SetAttribute('path', [string]$dm.unc_path)
        $props.SetAttribute('label', $(if ($dm.label) { [string]$dm.label } else { '' }))
        $props.SetAttribute('persistent', '1')
        $props.SetAttribute('useLetter', '1')
        $props.SetAttribute('letter', $dm.letter.ToUpper())
        $null = $driveElem.AppendChild($props)

        if ($dm.target_group) {
            $adParams = @{}
            if (-not [string]::IsNullOrWhiteSpace($Server)) { $adParams['Server'] = $Server }
            $escapedGrp = ConvertTo-ADForgeEscapedLdapFilter -Value ([string]$dm.target_group)
            $grpObj = Get-ADGroup -LDAPFilter "(sAMAccountName=$escapedGrp)" @adParams -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($grpObj) {
                $filters = $xmlDoc.CreateElement('Filters')
                $filterGrp = $xmlDoc.CreateElement('FilterGroup')
                $filterGrp.SetAttribute('bool', 'AND')
                $filterGrp.SetAttribute('not', '0')
                $filterGrp.SetAttribute('name', ([string]$dm.target_group))
                $filterGrp.SetAttribute('sid', $grpObj.SID.Value)
                $filterGrp.SetAttribute('userContext', '1')
                $filterGrp.SetAttribute('primaryGroup', '0')
                $filterGrp.SetAttribute('localGroup', '0')
                $null = $filters.AppendChild($filterGrp)
                $null = $driveElem.AppendChild($filters)
            }
        }

        $null = $root.AppendChild($driveElem)
    }

    $xmlPath = Join-Path -Path $sysvolDrivesDir -ChildPath 'Drives.xml'
    $xmlDoc.Save($xmlPath)
}

function New-ADForgeGpo {
    <#
    .SYNOPSIS
        Idempotently creates or updates a Group Policy Object (and optional Fine-Grained PSO) and links it to target OUs.
    .PARAMETER Name
        Name of the Group Policy Object.
    .PARAMETER Comment
        Optional GPO comment.
    .PARAMETER LinkedOUs
        Array of relative OU paths (or '__DOMAIN_ROOT__') to link the GPO to.
    .PARAMETER LinkOrder
        GPO link precedence order (integer >= 1).
    .PARAMETER Enforced
        Whether the GPO link is enforced.
    .PARAMETER SecurityFiltering
        Array of security principal names granted GpoApply permission.
    .PARAMETER BackupImport
        Optional object with backup_path, backup_gpo_name, backup_id for Import-GPO.
    .PARAMETER Settings
        Settings object supporting password_policy, account_lockout, screen_lock_timeout_seconds,
        block_usb_storage, restrict_control_panel, legal_logon_banner, windows_update,
        audit_policy, and drive_mappings.
    .PARAMETER DomainDN
        Target domain DN (resolved dynamically if omitted).
    .PARAMETER DomainDNSRoot
        Target domain DNS root (resolved dynamically if omitted).
    .PARAMETER Server
        Optional Domain Controller.
    .PARAMETER LogPath
        Optional JSONL log path.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9 _.-]+$')]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Comment = '',

        [Parameter()]
        [string[]]$LinkedOUs = @(),

        [Parameter()]
        [ValidateRange(1, 100)]
        [int]$LinkOrder = 1,

        [Parameter()]
        [bool]$Enforced = $false,

        [Parameter()]
        [string[]]$SecurityFiltering = @('Authenticated Users'),

        [Parameter()]
        [PSCustomObject]$BackupImport = $null,

        [Parameter()]
        [PSCustomObject]$Settings = $null,

        [Parameter()]
        [string]$DomainDN = '',

        [Parameter()]
        [string]$DomainDNSRoot = '',

        [Parameter()]
        [string]$Server = '',

        [Parameter()]
        [string]$LogPath = ''
    )

    $adParams = @{}
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $adParams['Server'] = $Server
    }

    if ([string]::IsNullOrWhiteSpace($DomainDN) -or [string]::IsNullOrWhiteSpace($DomainDNSRoot)) {
        $ctx = Get-ADForgeDomainContext @adParams
        if ([string]::IsNullOrWhiteSpace($DomainDN)) { $DomainDN = $ctx.DistinguishedName }
        if ([string]::IsNullOrWhiteSpace($DomainDNSRoot)) { $DomainDNSRoot = $ctx.DNSRoot }
    }

    $gpoParams = @{ Domain = $DomainDNSRoot }
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $gpoParams['Server'] = $Server
    }

    try {
        $existingGpo = Get-GPO -Name $Name @gpoParams -ErrorAction SilentlyContinue
        $actionTaken = if ($null -eq $existingGpo) { 'Created' } else { 'Updated' }
        $psoCreatedName = ''

        if (-not $PSCmdlet.ShouldProcess($Name, "$actionTaken Group Policy Object and apply settings/links")) {
            $dryAction = if ($null -eq $existingGpo) { 'WouldCreate' } else { 'WouldUpdate' }
            return [PSCustomObject]@{
                ObjectType  = 'GPO'
                Name        = $Name
                GpoId       = if ($existingGpo) { [string]$existingGpo.Id } else { '' }
                PsoName     = ''
                Action      = $dryAction
                Message     = "Dry-run: $dryAction GPO"
            }
        }

        if ($null -ne $BackupImport -and -not [string]::IsNullOrWhiteSpace($BackupImport.backup_path)) {
            $impParams = @{
                TargetName     = $Name
                Path           = $BackupImport.backup_path
                CreateIfNeeded = $true
            } + $gpoParams
            if ($BackupImport.backup_id) { $impParams['BackupId'] = $BackupImport.backup_id }
            elseif ($BackupImport.backup_gpo_name) { $impParams['BackupGpoName'] = $BackupImport.backup_gpo_name }
            $gpoObj = Import-GPO @impParams
        } elseif ($null -eq $existingGpo) {
            $newGpoParams = @{ Name = $Name } + $gpoParams
            if (-not [string]::IsNullOrWhiteSpace($Comment)) { $newGpoParams['Comment'] = $Comment }
            $gpoObj = New-GPO @newGpoParams
        } else {
            $gpoObj = $existingGpo
            if (-not [string]::IsNullOrWhiteSpace($Comment) -and $gpoObj.Description -ne $Comment) {
                $gpoObj.Description = $Comment
            }
        }

        if ($null -ne $Settings) {
            # Password policy (Domain Default or Fine-Grained PSO)
            if ($null -ne $Settings.password_policy) {
                $pp = $Settings.password_policy
                if ($pp.apply_as_pso -eq $true -and $pp.pso_name) {
                    $psoName = [string]$pp.pso_name
                    $existingPso = Get-ADFineGrainedPasswordPolicy -Identity $psoName @adParams -ErrorAction SilentlyContinue
                    $psoParams = @{
                        ComplexityEnabled           = [bool]$pp.complexity_enabled
                        MinPasswordLength           = [int]$pp.min_length
                        MaxPasswordAge              = (New-TimeSpan -Days ([int]$pp.max_password_age_days))
                        MinPasswordAge              = (New-TimeSpan -Days ([int]$pp.min_password_age_days))
                        PasswordHistoryCount        = [int]$pp.password_history_count
                        ReversibleEncryptionEnabled = [bool]$pp.reversible_encryption
                        Precedence                  = [int]$(if ($pp.pso_precedence) { $pp.pso_precedence } else { 10 })
                    } + $adParams

                    if ($null -eq $existingPso) {
                        $null = New-ADFineGrainedPasswordPolicy -Name $psoName @psoParams
                        $psoCreatedName = $psoName
                    } else {
                        $null = Set-ADFineGrainedPasswordPolicy -Identity $psoName @psoParams
                    }
                    if ($pp.pso_targets) {
                        Add-ADFineGrainedPasswordPolicySubject -Identity $psoName -Subjects @($pp.pso_targets) @adParams
                    }
                } else {
                    $ddpParams = @{} + $adParams
                    if ($null -ne $pp.min_length) { $ddpParams['MinPasswordLength'] = [int]$pp.min_length }
                    if ($null -ne $pp.complexity_enabled) { $ddpParams['ComplexityEnabled'] = [bool]$pp.complexity_enabled }
                    if ($null -ne $pp.max_password_age_days) { $ddpParams['MaxPasswordAge'] = (New-TimeSpan -Days ([int]$pp.max_password_age_days)) }
                    if ($null -ne $pp.min_password_age_days) { $ddpParams['MinPasswordAge'] = (New-TimeSpan -Days ([int]$pp.min_password_age_days)) }
                    if ($null -ne $pp.password_history_count) { $ddpParams['PasswordHistoryCount'] = [int]$pp.password_history_count }
                    if ($null -ne $pp.reversible_encryption) { $ddpParams['ReversibleEncryptionEnabled'] = [bool]$pp.reversible_encryption }
                    if ($ddpParams.Count -gt $adParams.Count) {
                        Set-ADDefaultDomainPasswordPolicy -Identity $DomainDN @ddpParams
                    }
                }
            }

            # Account Lockout
            if ($null -ne $Settings.account_lockout) {
                $lo = $Settings.account_lockout
                $loParams = @{} + $adParams
                if ($null -ne $lo.threshold) { $loParams['LockoutThreshold'] = [int]$lo.threshold }
                if ($null -ne $lo.duration_minutes) { $loParams['LockoutDuration'] = (New-TimeSpan -Minutes ([int]$lo.duration_minutes)) }
                if ($null -ne $lo.observation_window_minutes) { $loParams['LockoutObservationWindow'] = (New-TimeSpan -Minutes ([int]$lo.observation_window_minutes)) }
                if ($loParams.Count -gt $adParams.Count) {
                    Set-ADDefaultDomainPasswordPolicy -Identity $DomainDN @loParams
                }
            }

            # Screen lock timeout
            if ($null -ne $Settings.screen_lock_timeout_seconds) {
                $deskKey = 'HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
                $null = Set-GPRegistryValue -Name $Name -Key $deskKey -ValueName 'ScreenSaveActive' -Type String -Value '1' @gpoParams
                $null = Set-GPRegistryValue -Name $Name -Key $deskKey -ValueName 'ScreenSaverIsSecure' -Type String -Value '1' @gpoParams
                $null = Set-GPRegistryValue -Name $Name -Key $deskKey -ValueName 'ScreenSaveTimeOut' -Type String -Value ([string]$Settings.screen_lock_timeout_seconds) @gpoParams
            }

            # USB storage block
            if ($null -ne $Settings.block_usb_storage) {
                $usbVal = if ($Settings.block_usb_storage) { 4 } else { 3 }
                $null = Set-GPRegistryValue -Name $Name -Key 'HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR' -ValueName 'Start' -Type DWord -Value $usbVal @gpoParams
            }

            # Control Panel restriction
            if ($null -ne $Settings.restrict_control_panel) {
                $cpVal = if ($Settings.restrict_control_panel) { 1 } else { 0 }
                $null = Set-GPRegistryValue -Name $Name -Key 'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ValueName 'NoControlPanel' -Type DWord -Value $cpVal @gpoParams
            }

            # Legal logon banner
            if ($null -ne $Settings.legal_logon_banner) {
                $sysKey = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
                $null = Set-GPRegistryValue -Name $Name -Key $sysKey -ValueName 'LegalNoticeCaption' -Type String -Value ([string]$Settings.legal_logon_banner.caption) @gpoParams
                $null = Set-GPRegistryValue -Name $Name -Key $sysKey -ValueName 'LegalNoticeText' -Type String -Value ([string]$Settings.legal_logon_banner.text) @gpoParams
            }

            # Windows Update
            if ($null -ne $Settings.windows_update) {
                $wu = $Settings.windows_update
                $wuKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
                if ($null -ne $wu.au_options) {
                    $null = Set-GPRegistryValue -Name $Name -Key $wuKey -ValueName 'NoAutoUpdate' -Type DWord -Value 0 @gpoParams
                    $null = Set-GPRegistryValue -Name $Name -Key $wuKey -ValueName 'AUOptions' -Type DWord -Value ([int]$wu.au_options) @gpoParams
                }
                if ($null -ne $wu.scheduled_install_day) {
                    $null = Set-GPRegistryValue -Name $Name -Key $wuKey -ValueName 'ScheduledInstallDay' -Type DWord -Value ([int]$wu.scheduled_install_day) @gpoParams
                }
                if ($null -ne $wu.scheduled_install_time) {
                    $null = Set-GPRegistryValue -Name $Name -Key $wuKey -ValueName 'ScheduledInstallTime' -Type DWord -Value ([int]$wu.scheduled_install_time) @gpoParams
                }
                if ($null -ne $wu.no_auto_reboot_with_logged_on_users) {
                    $nr = if ($wu.no_auto_reboot_with_logged_on_users) { 1 } else { 0 }
                    $null = Set-GPRegistryValue -Name $Name -Key $wuKey -ValueName 'NoAutoRebootWithLoggedOnUsers' -Type DWord -Value $nr @gpoParams
                }
            }

            # Advanced Audit Policy
            if ($null -ne $Settings.audit_policy) {
                $null = Set-GPRegistryValue -Name $Name -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'SCENoApplyLegacyAuditPolicy' -Type DWord -Value 1 @gpoParams
                Set-ADForgeGpoAuditCsv -GpoId ([string]$gpoObj.Id) -DomainDNSRoot $DomainDNSRoot -AuditPolicy $Settings.audit_policy
            }

            # Drive Mappings (GPP)
            if ($Settings.drive_mappings -and $Settings.drive_mappings.Count -gt 0) {
                Set-ADForgeGpoDriveMappings -GpoId ([string]$gpoObj.Id) -DomainDNSRoot $DomainDNSRoot -DriveMappings @($Settings.drive_mappings) -Server $Server
            }
        }

        # Linking
        if ($LinkedOUs) {
            foreach ($relOu in $LinkedOUs) {
                $targetLinkDn = Resolve-ADForgeOUPath -RelativePath $relOu -DomainDN $DomainDN
                $existingLinks = (Get-GPInheritance -Target $targetLinkDn @gpoParams -ErrorAction SilentlyContinue).GpoLinks
                $matchedLink = $existingLinks | Where-Object { $_.GpoId -eq $gpoObj.Id } | Select-Object -First 1
                $enforcedStr = if ($Enforced) { 'Yes' } else { 'No' }
                if ($null -eq $matchedLink) {
                    $null = New-GPLink -Name $Name -Target $targetLinkDn -LinkEnabled Yes -Order $LinkOrder -Enforced $enforcedStr @gpoParams
                } else {
                    $null = Set-GPLink -Name $Name -Target $targetLinkDn -LinkEnabled Yes -Order $LinkOrder -Enforced $enforcedStr @gpoParams
                }
            }
        }

        # Security Filtering
        if ($SecurityFiltering -and $SecurityFiltering.Count -gt 0 -and -not ($SecurityFiltering.Count -eq 1 -and $SecurityFiltering[0] -eq 'Authenticated Users')) {
            $null = Set-GPPermission -Name $Name -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead @gpoParams -Replace
            foreach ($secTarget in $SecurityFiltering) {
                $null = Set-GPPermission -Name $Name -TargetName $secTarget -TargetType Group -PermissionLevel GpoApply @gpoParams
            }
        }

        Write-ADForgeLog -Message "GPO '$Name' processed ($actionTaken)" -Level 'INFO' -Action $actionTaken -Target ([string]$gpoObj.Id) -LogPath $LogPath
        return [PSCustomObject]@{
            ObjectType = 'GPO'
            Name       = $Name
            GpoId      = [string]$gpoObj.Id
            PsoName    = $psoCreatedName
            Action     = $actionTaken
            Message    = "GPO $actionTaken and linked"
        }
    } catch {
        Write-ADForgeLog -Message ("Failed processing GPO '{0}': {1}" -f $Name, $_.Exception.Message) -Level 'ERROR' -Action 'Failed' -Target $Name -LogPath $LogPath
        return [PSCustomObject]@{
            ObjectType = 'GPO'
            Name       = $Name
            GpoId      = ''
            PsoName    = ''
            Action     = 'Failed'
            Message    = $_.Exception.Message
        }
    }
}

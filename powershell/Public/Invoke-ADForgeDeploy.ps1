function Invoke-ADForgeDeploy {
    <#
    .SYNOPSIS
        Orchestrates idempotent, multi-pass Active Directory provisioning from a validated JSON bundle.
    .DESCRIPTION
        Reads a JSON deployment bundle (validated by Python or Test-ADForgeInput), creates/updates
        OUs (topologically ordered), Users (with CSPRNG passwords written to a restricted-ACL file),
        Manager links, AGDLP Groups and memberships, and GPOs/PSOs. Emits a deployment manifest for
        safe rollback via Undo-ADForgeDeploy.
    .PARAMETER InputPath
        Path to the validated deployment JSON bundle.
    .PARAMETER OutputDir
        Directory for manifest, structured logs, transcript, and protected credentials CSV.
    .PARAMETER Server
        Optional target Domain Controller FQDN.
    .PARAMETER PasswordPolicy
        Optional hashtable overriding password generation rules.
    .PARAMETER ExportCredentials
        Whether to write newly generated initial passwords to a restricted-ACL CSV. Defaults to $true.
    .PARAMETER JsonOutput
        Emit compact JSON summary to stdout for Python orchestrator consumption.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
        [string]$InputPath,

        [Parameter()]
        [string]$OutputDir = (Join-Path -Path (Get-Location).Path -ChildPath 'output\deploy'),

        [Parameter()]
        [string]$Server = '',

        [Parameter()]
        [hashtable]$PasswordPolicy = @{},

        [Parameter()]
        [bool]$ExportCredentials = $true,

        [Parameter()]
        [switch]$JsonOutput
    )

    $raw = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8
    $bundle = $raw | ConvertFrom-Json

    $validation = Test-ADForgeInput -Bundle $bundle
    if (-not $validation.IsValid) {
        $msg = "Pre-flight validation failed:`n - " + ($validation.Errors -join "`n - ")
        throw $msg
    }

    if (-not $WhatIfPreference -and -not (Test-Path -LiteralPath $OutputDir)) {
        $null = New-Item -Path $OutputDir -ItemType Directory -Force
    }

    $runId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $jsonLogPath = Join-Path -Path $OutputDir -ChildPath "deploy-$runId.jsonl"
    $textLogPath = Join-Path -Path $OutputDir -ChildPath "deploy-$runId.log"
    $transcriptPath = Join-Path -Path $OutputDir -ChildPath "transcript-$runId.txt"
    $manifestPath = Join-Path -Path $OutputDir -ChildPath "manifest-$runId.json"
    $credentialsPath = Join-Path -Path $OutputDir -ChildPath "initial-credentials-$runId.csv"

    $transcriptStarted = $false
    if (-not $WhatIfPreference) {
        try {
            $null = Start-Transcript -Path $transcriptPath -Force -ErrorAction SilentlyContinue
            $transcriptStarted = $true
        } catch {
            Write-Verbose 'Transcript could not be started in this host.'
        }
    }

    try {
        foreach ($warn in $validation.Warnings) {
            Write-ADForgeLog -Message $warn -Level 'WARN' -Action 'Validation' -LogPath $jsonLogPath -TextLogPath $textLogPath
        }

        $adParams = @{}
        if (-not [string]::IsNullOrWhiteSpace($Server)) {
            $adParams['Server'] = $Server
        }
        $domainCtx = Get-ADForgeDomainContext @adParams

        $results = New-Object 'System.Collections.Generic.List[PSCustomObject]'
        $createdCredentials = New-Object 'System.Collections.Generic.List[PSCustomObject]'

        # Pass 1: OUs ordered by depth
        $sortedOUs = @($bundle.ous) | Sort-Object {
            $p = if ($null -ne $_.parent_path) { [string]$_.parent_path } else { '' }
            if ([string]::IsNullOrWhiteSpace($p)) { 0 } else { ($p -split '/').Count }
        }

        foreach ($ou in $sortedOUs) {
            $protect = if ($null -ne $ou.protect_from_accidental_deletion) { [bool]$ou.protect_from_accidental_deletion } else { $true }
            $res = New-ADForgeOU -Name $ou.name `
                -ParentPath ([string]$ou.parent_path) `
                -Description ([string]$ou.description) `
                -ProtectFromAccidentalDeletion $protect `
                -DomainDN $domainCtx.DistinguishedName `
                -Server $Server `
                -LogPath $jsonLogPath
            $results.Add($res)
        }

        # Pass 2: Users
        foreach ($u in @($bundle.users)) {
            $enabled = if ($null -ne $u.enabled) { [bool]$u.enabled } else { $true }
            $mustChange = if ($null -ne $u.must_change_password_at_logon) { [bool]$u.must_change_password_at_logon } else { $true }
            $res = New-ADForgeUser -SamAccountName $u.sam_account_name `
                -GivenName $u.given_name `
                -Surname $u.surname `
                -DisplayName $u.display_name `
                -UserPrincipalName ([string]$u.upn) `
                -EmailAddress ([string]$u.email) `
                -Department ([string]$u.department) `
                -Title ([string]$u.title) `
                -OU $u.ou `
                -Enabled $enabled `
                -MustChangePasswordAtLogon $mustChange `
                -AccountExpires ([string]$u.account_expires) `
                -PasswordPolicy $PasswordPolicy `
                -DomainDN $domainCtx.DistinguishedName `
                -DomainDNSRoot $domainCtx.DNSRoot `
                -Server $Server `
                -LogPath $jsonLogPath

            if ($null -ne $res.InitialPasswordSecure -and $ExportCredentials) {
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($res.InitialPasswordSecure)
                try {
                    $plainTemp = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                    $createdCredentials.Add([PSCustomObject]@{
                        SamAccountName    = $res.SamAccountName
                        UserPrincipalName = $res.UserPrincipalName
                        InitialPassword   = $plainTemp
                        MustChangeAtLogon = $mustChange
                    })
                } finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                }
            }
            $cleanRes = $res | Select-Object -Property * -ExcludeProperty InitialPasswordSecure
            $results.Add($cleanRes)
        }

        if ($createdCredentials.Count -gt 0 -and $ExportCredentials -and -not $WhatIfPreference) {
            $createdCredentials | Export-Csv -LiteralPath $credentialsPath -NoTypeInformation -Encoding UTF8
            Set-ADForgeRestrictedAcl -Path $credentialsPath
            Write-ADForgeLog -Message "Wrote $($createdCredentials.Count) initial credential(s) to restricted-ACL file '$credentialsPath'" -Level 'INFO' -Action 'CredentialsExported' -Target $credentialsPath -LogPath $jsonLogPath -TextLogPath $textLogPath
        }

        # Pass 3: User Managers
        foreach ($u in @($bundle.users)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$u.manager)) {
                try {
                    $userObj = Resolve-ADForgeIdentity -Identity $u.sam_account_name -ObjectClass 'User' @adParams
                    $mgrObj = Resolve-ADForgeIdentity -Identity $u.manager -ObjectClass 'User' @adParams
                    if ($userObj -and $mgrObj) {
                        if ($PSCmdlet.ShouldProcess($u.sam_account_name, "Set Manager to '$($u.manager)'")) {
                            Set-ADUser -Identity $userObj.DistinguishedName -Manager $mgrObj.DistinguishedName @adParams
                            Write-ADForgeLog -Message "Linked manager '$($u.manager)' to '$($u.sam_account_name)'" -Level 'INFO' -Action 'Updated' -Target $u.sam_account_name -LogPath $jsonLogPath
                        }
                    }
                } catch {
                    Write-ADForgeLog -Message ("Failed linking manager '{0}' to '{1}': {2}" -f $u.manager, $u.sam_account_name, $_.Exception.Message) -Level 'WARN' -Action 'Warn' -Target $u.sam_account_name -LogPath $jsonLogPath
                }
            }
        }

        # Pass 4: Groups (creation first)
        $orderedGroups = @($bundle.groups) | Sort-Object {
            switch ($_.scope) {
                'Global'      { 0 }
                'Universal'   { 1 }
                'DomainLocal' { 2 }
                default       { 3 }
            }
        }
        foreach ($g in $orderedGroups) {
            $cat = if ($g.category) { [string]$g.category } else { 'Security' }
            $res = New-ADForgeGroup -Name $g.name `
                -Scope $g.scope `
                -Category $cat `
                -OU $g.ou `
                -Description ([string]$g.description) `
                -Members @() `
                -DomainDN $domainCtx.DistinguishedName `
                -Server $Server `
                -LogPath $jsonLogPath
            $results.Add($res)
        }

        # Pass 5: Group Memberships (Users -> Global -> DomainLocal)
        foreach ($g in $orderedGroups) {
            if ($g.members -and $g.members.Count -gt 0) {
                $cat = if ($g.category) { [string]$g.category } else { 'Security' }
                $res = New-ADForgeGroup -Name $g.name `
                    -Scope $g.scope `
                    -Category $cat `
                    -OU $g.ou `
                    -Description ([string]$g.description) `
                    -Members @($g.members) `
                    -DomainDN $domainCtx.DistinguishedName `
                    -Server $Server `
                    -LogPath $jsonLogPath
                # Replace earlier group creation status only if membership added changes or failed
                if ($res.MembersAdded -gt 0 -or $res.Action -eq 'Failed') {
                    $results.Add($res)
                }
            }
        }

        # Pass 6: GPOs & PSOs
        foreach ($gpo in @($bundle.gpos)) {
            $res = New-ADForgeGpo -Name $gpo.name `
                -Comment ([string]$gpo.comment) `
                -LinkedOUs @($gpo.linked_ous) `
                -LinkOrder $(if ($gpo.link_order) { [int]$gpo.link_order } else { 1 }) `
                -Enforced ([bool]$gpo.enforced) `
                -SecurityFiltering @($gpo.security_filtering) `
                -BackupImport $gpo.backup_import `
                -Settings $gpo.settings `
                -DomainDN $domainCtx.DistinguishedName `
                -DomainDNSRoot $domainCtx.DNSRoot `
                -Server $Server `
                -LogPath $jsonLogPath
            $results.Add($res)
        }

        $manifest = [ordered]@{
            run_id           = $runId
            timestamp_utc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            dry_run          = [bool]$WhatIfPreference
            domain_dns_root  = $domainCtx.DNSRoot
            domain_dn        = $domainCtx.DistinguishedName
            credentials_file = if ($createdCredentials.Count -gt 0 -and $ExportCredentials -and -not $WhatIfPreference) { $credentialsPath } else { '' }
            log_jsonl        = $jsonLogPath
            results          = $results.ToArray()
        }

        if (-not $WhatIfPreference) {
            $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
        }

        $summary = [PSCustomObject]@{
            RunId           = $runId
            DryRun          = [bool]$WhatIfPreference
            DomainDNSRoot   = $domainCtx.DNSRoot
            ManifestPath    = if (-not $WhatIfPreference) { $manifestPath } else { '' }
            CredentialsFile = $manifest.credentials_file
            LogPath         = $jsonLogPath
            CreatedCount    = @($results | Where-Object { $_.Action -eq 'Created' }).Count
            UpdatedCount    = @($results | Where-Object { $_.Action -eq 'Updated' }).Count
            SkippedCount    = @($results | Where-Object { $_.Action -eq 'Skipped' }).Count
            FailedCount     = @($results | Where-Object { $_.Action -eq 'Failed' }).Count
            WouldChangeCount = @($results | Where-Object { $_.Action -in @('WouldCreate', 'WouldUpdate') }).Count
            Results         = $results.ToArray()
        }

        if ($JsonOutput) {
            $summary | ConvertTo-Json -Depth 8
        } else {
            return $summary
        }
    } finally {
        if ($transcriptStarted) {
            try { $null = Stop-Transcript -ErrorAction SilentlyContinue } catch { Write-Verbose 'Transcript already stopped.' }
        }
    }
}

function New-ADForgeUser {
    <#
    .SYNOPSIS
        Idempotently creates or updates an Active Directory user account.
    .DESCRIPTION
        Creates a new AD user with a cryptographically random password (returned only as a
        SecureString property on the result for protected credential export) or updates
        attributes on an existing account without overwriting its password.
    .PARAMETER SamAccountName
        Pre-Windows 2000 logon name (max 20 characters).
    .PARAMETER GivenName
        User first name.
    .PARAMETER Surname
        User last name.
    .PARAMETER DisplayName
        Display name in AD.
    .PARAMETER UserPrincipalName
        Optional UPN. Defaults to <SamAccountName>@<DomainDNSRoot>.
    .PARAMETER EmailAddress
        Optional mail attribute.
    .PARAMETER Department
        Optional department attribute.
    .PARAMETER Title
        Optional job title attribute.
    .PARAMETER OU
        Relative slash-separated OU path where the user belongs.
    .PARAMETER Enabled
        Account enabled state (default $true).
    .PARAMETER MustChangePasswordAtLogon
        Require password change on first logon (default $true).
    .PARAMETER AccountExpires
        Optional ISO-8601 expiration date (YYYY-MM-DD).
    .PARAMETER PasswordPolicy
        Optional hashtable/object specifying Length, MinUpper, MinLower, MinDigits, MinSpecial, SpecialChars.
    .PARAMETER DomainDN
        Target domain DN (resolved dynamically if omitted).
    .PARAMETER DomainDNSRoot
        Target domain DNS root (resolved dynamically if omitted).
    .PARAMETER Server
        Optional Domain Controller.
    .PARAMETER LogPath
        Optional JSONL log path.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9._-]+$')]
        [string]$SamAccountName,

        [Parameter(Mandatory = $true)]
        [string]$GivenName,

        [Parameter(Mandatory = $true)]
        [string]$Surname,

        [Parameter(Mandatory = $true)]
        [string]$DisplayName,

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$UserPrincipalName = '',

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$EmailAddress = '',

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Department = '',

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Title = '',

        [Parameter(Mandatory = $true)]
        [string]$OU,

        [Parameter()]
        [bool]$Enabled = $true,

        [Parameter()]
        [bool]$MustChangePasswordAtLogon = $true,

        [Parameter()]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$AccountExpires = '',

        [Parameter()]
        [hashtable]$PasswordPolicy = @{},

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

    $targetOuDn = Resolve-ADForgeOUPath -RelativePath $OU -DomainDN $DomainDN
    $resolvedUpn = if ([string]::IsNullOrWhiteSpace($UserPrincipalName)) {
        '{0}@{1}' -f $SamAccountName, $DomainDNSRoot
    } else {
        $UserPrincipalName
    }

    $expiresDate = $null
    if (-not [string]::IsNullOrWhiteSpace($AccountExpires)) {
        $expiresDate = [datetime]::ParseExact($AccountExpires, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    }

    try {
        $escapedSam = ConvertTo-ADForgeEscapedLdapFilter -Value $SamAccountName
        $existing = Get-ADUser -LDAPFilter "(sAMAccountName=$escapedSam)" -Properties GivenName, Surname, DisplayName, EmailAddress, Department, Title, Enabled, AccountExpirationDate, UserPrincipalName @adParams -ErrorAction SilentlyContinue | Select-Object -First 1

        if ($null -ne $existing) {
            $changes = @{}
            if ($existing.GivenName -ne $GivenName) { $changes['GivenName'] = $GivenName }
            if ($existing.Surname -ne $Surname) { $changes['Surname'] = $Surname }
            if ($existing.DisplayName -ne $DisplayName) { $changes['DisplayName'] = $DisplayName }
            if (-not [string]::IsNullOrWhiteSpace($EmailAddress) -and $existing.EmailAddress -ne $EmailAddress) { $changes['EmailAddress'] = $EmailAddress }
            if (-not [string]::IsNullOrWhiteSpace($Department) -and $existing.Department -ne $Department) { $changes['Department'] = $Department }
            if (-not [string]::IsNullOrWhiteSpace($Title) -and $existing.Title -ne $Title) { $changes['Title'] = $Title }
            if ([bool]$existing.Enabled -ne $Enabled) { $changes['Enabled'] = $Enabled }
            if ($null -ne $expiresDate) {
                if ($null -eq $existing.AccountExpirationDate -or $existing.AccountExpirationDate.Date -ne $expiresDate.Date) {
                    $changes['AccountExpirationDate'] = $expiresDate
                }
            }

            $currentParent = ($existing.DistinguishedName -split ',', 2)[1]
            $needsMove = ($currentParent -ne $targetOuDn)

            if ($changes.Count -gt 0 -or $needsMove) {
                if ($PSCmdlet.ShouldProcess($existing.DistinguishedName, 'Update existing AD user attributes')) {
                    if ($changes.Count -gt 0) {
                        Set-ADUser -Identity $existing.DistinguishedName @changes @adParams
                    }
                    if ($needsMove) {
                        Move-ADObject -Identity $existing.DistinguishedName -TargetPath $targetOuDn @adParams
                    }
                    Write-ADForgeLog -Message "Updated user '$SamAccountName'" -Level 'INFO' -Action 'Updated' -Target $SamAccountName -LogPath $LogPath
                    return [PSCustomObject]@{
                        ObjectType            = 'User'
                        SamAccountName        = $SamAccountName
                        UserPrincipalName     = $resolvedUpn
                        DistinguishedName     = $existing.DistinguishedName
                        ObjectGUID            = [string]$existing.ObjectGUID
                        Action                = 'Updated'
                        Message               = 'User attributes synchronized'
                        InitialPasswordSecure = $null
                    }
                }
                return [PSCustomObject]@{
                    ObjectType            = 'User'
                    SamAccountName        = $SamAccountName
                    UserPrincipalName     = $resolvedUpn
                    DistinguishedName     = $existing.DistinguishedName
                    ObjectGUID            = [string]$existing.ObjectGUID
                    Action                = 'WouldUpdate'
                    Message               = 'Dry-run: would update user attributes'
                    InitialPasswordSecure = $null
                }
            }

            Write-ADForgeLog -Message "User '$SamAccountName' already exists and matches desired state" -Level 'INFO' -Action 'Skipped' -Target $SamAccountName -LogPath $LogPath
            return [PSCustomObject]@{
                ObjectType            = 'User'
                SamAccountName        = $SamAccountName
                UserPrincipalName     = $resolvedUpn
                DistinguishedName     = $existing.DistinguishedName
                ObjectGUID            = [string]$existing.ObjectGUID
                Action                = 'Skipped'
                Message               = 'Already exists'
                InitialPasswordSecure = $null
            }
        }

        $targetDn = ('CN={0},{1}' -f (ConvertTo-ADForgeEscapedRdn -Value $DisplayName), $targetOuDn)
        if ($PSCmdlet.ShouldProcess($targetDn, "Create AD user '$SamAccountName'")) {
            $pwParams = @{}
            foreach ($key in @('Length', 'MinUpper', 'MinLower', 'MinDigits', 'MinSpecial', 'SpecialChars')) {
                if ($PasswordPolicy.ContainsKey($key)) {
                    $pwParams[$key] = $PasswordPolicy[$key]
                }
            }
            $securePassword = New-ADForgePassword @pwParams

            $newUserParams = @{
                Name                  = $DisplayName
                SamAccountName        = $SamAccountName
                UserPrincipalName     = $resolvedUpn
                GivenName             = $GivenName
                Surname               = $Surname
                DisplayName           = $DisplayName
                Path                  = $targetOuDn
                AccountPassword       = $securePassword
                Enabled               = $Enabled
                ChangePasswordAtLogon = $MustChangePasswordAtLogon
                PassThru              = $true
            }
            if (-not [string]::IsNullOrWhiteSpace($EmailAddress)) { $newUserParams['EmailAddress'] = $EmailAddress }
            if (-not [string]::IsNullOrWhiteSpace($Department)) { $newUserParams['Department'] = $Department }
            if (-not [string]::IsNullOrWhiteSpace($Title)) { $newUserParams['Title'] = $Title }
            if ($null -ne $expiresDate) { $newUserParams['AccountExpirationDate'] = $expiresDate }
            if ($adParams.ContainsKey('Server')) { $newUserParams['Server'] = $Server }

            $created = New-ADUser @newUserParams
            Write-ADForgeLog -Message "Created user '$SamAccountName' in '$OU'" -Level 'INFO' -Action 'Created' -Target $created.DistinguishedName -LogPath $LogPath
            return [PSCustomObject]@{
                ObjectType            = 'User'
                SamAccountName        = $SamAccountName
                UserPrincipalName     = $resolvedUpn
                DistinguishedName     = $created.DistinguishedName
                ObjectGUID            = [string]$created.ObjectGUID
                Action                = 'Created'
                Message               = 'Created with random initial password'
                InitialPasswordSecure = $securePassword
            }
        }

        return [PSCustomObject]@{
            ObjectType            = 'User'
            SamAccountName        = $SamAccountName
            UserPrincipalName     = $resolvedUpn
            DistinguishedName     = $targetDn
            ObjectGUID            = ''
            Action                = 'WouldCreate'
            Message               = 'Dry-run: would create user account'
            InitialPasswordSecure = $null
        }
    } catch {
        Write-ADForgeLog -Message ("Failed processing user '{0}': {1}" -f $SamAccountName, $_.Exception.Message) -Level 'ERROR' -Action 'Failed' -Target $SamAccountName -LogPath $LogPath
        return [PSCustomObject]@{
            ObjectType            = 'User'
            SamAccountName        = $SamAccountName
            UserPrincipalName     = $resolvedUpn
            DistinguishedName     = ''
            ObjectGUID            = ''
            Action                = 'Failed'
            Message               = $_.Exception.Message
            InitialPasswordSecure = $null
        }
    }
}

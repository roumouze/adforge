#Requires -Version 5.1

$moduleManifest = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'ADForge.psd1'
$repoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
$script:sampleBundlePath = Join-Path -Path $repoRoot -ChildPath 'samples\deploy_bundle.json'

# Define lightweight RSAT stubs only when ActiveDirectory/GroupPolicy modules are absent
# so Pester Mocks work identically on developer/CI machines without RSAT installed.
$rsatStubs = @(
    'Get-ADDomain', 'Get-ADForest', 'Get-ADRootDSE',
    'Get-ADOrganizationalUnit', 'New-ADOrganizationalUnit', 'Set-ADOrganizationalUnit', 'Remove-ADOrganizationalUnit',
    'Get-ADUser', 'New-ADUser', 'Set-ADUser', 'Remove-ADUser', 'Move-ADObject',
    'Get-ADGroup', 'New-ADGroup', 'Set-ADGroup', 'Remove-ADGroup', 'Get-ADGroupMember', 'Add-ADGroupMember',
    'Get-ADObject', 'Get-ADComputer',
    'Get-ADDefaultDomainPasswordPolicy', 'Set-ADDefaultDomainPasswordPolicy',
    'Get-ADFineGrainedPasswordPolicy', 'New-ADFineGrainedPasswordPolicy', 'Set-ADFineGrainedPasswordPolicy',
    'Add-ADFineGrainedPasswordPolicySubject', 'Remove-ADFineGrainedPasswordPolicy',
    'Get-GPO', 'New-GPO', 'Remove-GPO', 'Import-GPO', 'New-GPLink', 'Set-GPLink',
    'Get-GPInheritance', 'Set-GPRegistryValue', 'Set-GPPermission', 'Get-GPOReport'
)
foreach ($cmdName in $rsatStubs) {
    if (-not (Get-Command -Name $cmdName -ErrorAction SilentlyContinue)) {
        Set-Item -Path "function:global:$cmdName" -Value { param() }
    }
}

Import-Module -Name $moduleManifest -Force

Describe 'ADForge Module Manifest and Exports' {
    It 'Exports all expected public functions' {
        $exported = (Get-Module -Name 'ADForge').ExportedFunctions.Keys
        $exported -contains 'Invoke-ADForgeDeploy' | Should Be $true
        $exported -contains 'New-ADForgeOU' | Should Be $true
        $exported -contains 'New-ADForgeUser' | Should Be $true
        $exported -contains 'New-ADForgeGroup' | Should Be $true
        $exported -contains 'New-ADForgeGpo' | Should Be $true
        $exported -contains 'Export-ADForgeSnapshot' | Should Be $true
        $exported -contains 'Undo-ADForgeDeploy' | Should Be $true
    }
}

Describe 'ADForge Private Helpers' {
    It 'Generates cryptographically random passwords meeting length and complexity' {
        InModuleScope 'ADForge' {
            $sec = New-ADForgePassword -Length 20 -MinUpper 3 -MinLower 3 -MinDigits 3 -MinSpecial 3
            $sec | Should Not BeNullOrEmpty
            $sec.Length | Should Be 20
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
            try {
                $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                ($plain -cmatch '[A-Z]') | Should Be $true
                ($plain -cmatch '[a-z]') | Should Be $true
                ($plain -match '[0-9]') | Should Be $true
            } finally {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        }
    }

    It 'Escapes RFC 4515 LDAP filter metacharacters safely' {
        InModuleScope 'ADForge' {
            $escaped = ConvertTo-ADForgeEscapedLdapFilter -Value 'alice*(admin)\test'
            $escaped | Should Be 'alice\2a\28admin\29\5ctest'
        }
    }

    It 'Translates canonical relative OU paths into escaped Distinguished Names' {
        InModuleScope 'ADForge' {
            $dn = Resolve-ADForgeOUPath -RelativePath 'Meridian/Users/IT' -DomainDN 'DC=meridian,DC=lab'
            $dn | Should Be 'OU=IT,OU=Users,OU=Meridian,DC=meridian,DC=lab'

            $root = Resolve-ADForgeOUPath -RelativePath '__DOMAIN_ROOT__' -DomainDN 'DC=meridian,DC=lab'
            $root | Should Be 'DC=meridian,DC=lab'
        }
    }

    It 'Validates sample deploy bundle and rejects injection payloads' {
        InModuleScope 'ADForge' {
            $bundleFile = Join-Path -Path (Split-Path -Path (Get-Module 'ADForge').ModuleBase -Parent) -ChildPath 'samples\deploy_bundle.json'
            $bundle = Get-Content -LiteralPath $bundleFile -Raw | ConvertFrom-Json
            $res = Test-ADForgeInput -Bundle $bundle
            $res.IsValid | Should Be $true
            $res.Errors.Count | Should Be 0

            $bad = '{"ous":[{"name":"Bad;Remove-ADUser","parent_path":""}],"users":[],"groups":[],"gpos":[]}' | ConvertFrom-Json
            $badRes = Test-ADForgeInput -Bundle $bad
            $badRes.IsValid | Should Be $false
        }
    }
}

Describe 'New-ADForgeOU Idempotency & WhatIf' {
    Context 'When OU does not exist' {
        It 'Creates missing OU when not in WhatIf mode' {
            Mock -ModuleName 'ADForge' Get-ADOrganizationalUnit { return $null }
            Mock -ModuleName 'ADForge' New-ADOrganizationalUnit {
                return [PSCustomObject]@{
                    DistinguishedName = 'OU=Meridian,DC=meridian,DC=lab'
                    ObjectGUID        = '11111111-1111-1111-1111-111111111111'
                }
            }

            $res = New-ADForgeOU -Name 'Meridian' -Description 'Root OU' -DomainDN 'DC=meridian,DC=lab'
            $res.Action | Should Be 'Created'
            Assert-MockCalled -ModuleName 'ADForge' -CommandName New-ADOrganizationalUnit -Times 1
        }
    }

    Context 'When OU already exists' {
        It 'Skips existing OU when properties already match' {
            Mock -ModuleName 'ADForge' Get-ADOrganizationalUnit {
                return [PSCustomObject]@{
                    DistinguishedName               = 'OU=Meridian,DC=meridian,DC=lab'
                    ObjectGUID                      = '11111111-1111-1111-1111-111111111111'
                    Description                     = 'Root OU'
                    ProtectedFromAccidentalDeletion = $true
                }
            }
            Mock -ModuleName 'ADForge' New-ADOrganizationalUnit { }
            Mock -ModuleName 'ADForge' Set-ADOrganizationalUnit { }

            $res = New-ADForgeOU -Name 'Meridian' -Description 'Root OU' -ProtectFromAccidentalDeletion $true -DomainDN 'DC=meridian,DC=lab'
            $res.Action | Should Be 'Skipped'
            Assert-MockCalled -ModuleName 'ADForge' -CommandName New-ADOrganizationalUnit -Times 0
            Assert-MockCalled -ModuleName 'ADForge' -CommandName Set-ADOrganizationalUnit -Times 0
        }
    }

    Context 'When -WhatIf is passed' {
        It 'Reports WouldCreate and makes no AD calls under -WhatIf' {
            Mock -ModuleName 'ADForge' Get-ADOrganizationalUnit { return $null }
            Mock -ModuleName 'ADForge' New-ADOrganizationalUnit { }

            $res = New-ADForgeOU -Name 'Meridian' -DomainDN 'DC=meridian,DC=lab' -WhatIf
            $res.Action | Should Be 'WouldCreate'
            Assert-MockCalled -ModuleName 'ADForge' -CommandName New-ADOrganizationalUnit -Times 0
        }
    }
}

Describe 'New-ADForgeUser Idempotency & Security' {
    Context 'When user does not exist' {
        It 'Creates a new user with SecureString password' {
            Mock -ModuleName 'ADForge' Get-ADUser { return $null }
            Mock -ModuleName 'ADForge' New-ADUser {
                return [PSCustomObject]@{
                    DistinguishedName = 'CN=Alice Chen,OU=IT,OU=Users,OU=Meridian,DC=meridian,DC=lab'
                    ObjectGUID        = '22222222-2222-2222-2222-222222222222'
                }
            }

            $res = New-ADForgeUser -SamAccountName 'alice.chen' -GivenName 'Alice' -Surname 'Chen' `
                -DisplayName 'Alice Chen' -OU 'Meridian/Users/IT' `
                -DomainDN 'DC=meridian,DC=lab' -DomainDNSRoot 'meridian.lab'

            $res.Action | Should Be 'Created'
            $res.UserPrincipalName | Should Be 'alice.chen@meridian.lab'
            $res.InitialPasswordSecure | Should Not BeNullOrEmpty
            Assert-MockCalled -ModuleName 'ADForge' -CommandName New-ADUser -Times 1
        }
    }

    Context 'When user already exists' {
        It 'Skips existing user when attributes match without resetting password' {
            Mock -ModuleName 'ADForge' Get-ADUser {
                return [PSCustomObject]@{
                    DistinguishedName     = 'CN=Alice Chen,OU=IT,OU=Users,OU=Meridian,DC=meridian,DC=lab'
                    ObjectGUID            = '22222222-2222-2222-2222-222222222222'
                    GivenName             = 'Alice'
                    Surname               = 'Chen'
                    DisplayName           = 'Alice Chen'
                    EmailAddress          = $null
                    Department            = $null
                    Title                 = $null
                    Enabled               = $true
                    AccountExpirationDate = $null
                    UserPrincipalName     = 'alice.chen@meridian.lab'
                }
            }
            Mock -ModuleName 'ADForge' New-ADUser { }
            Mock -ModuleName 'ADForge' Set-ADUser { }

            $res = New-ADForgeUser -SamAccountName 'alice.chen' -GivenName 'Alice' -Surname 'Chen' `
                -DisplayName 'Alice Chen' -OU 'Meridian/Users/IT' `
                -DomainDN 'DC=meridian,DC=lab' -DomainDNSRoot 'meridian.lab'

            $res.Action | Should Be 'Skipped'
            $res.InitialPasswordSecure | Should BeNullOrEmpty
            Assert-MockCalled -ModuleName 'ADForge' -CommandName New-ADUser -Times 0
        }
    }
}

Describe 'New-ADForgeGroup Idempotency' {
    It 'Creates group and adds only missing members' {
        Mock -ModuleName 'ADForge' Get-ADGroup { return $null }
        Mock -ModuleName 'ADForge' New-ADGroup {
            return [PSCustomObject]@{
                DistinguishedName = 'CN=GG_IT_Staff,OU=Roles,OU=Groups,OU=Meridian,DC=meridian,DC=lab'
                ObjectGUID        = '33333333-3333-3333-3333-333333333333'
            }
        }
        Mock -ModuleName 'ADForge' Get-ADGroupMember { return @() }
        Mock -ModuleName 'ADForge' Get-ADObject {
            return [PSCustomObject]@{
                DistinguishedName = 'CN=Alice Chen,OU=IT,OU=Users,OU=Meridian,DC=meridian,DC=lab'
            }
        }
        Mock -ModuleName 'ADForge' Add-ADGroupMember { }

        $res = New-ADForgeGroup -Name 'GG_IT_Staff' -Scope 'Global' -Category 'Security' `
            -OU 'Meridian/Groups/Roles' -Members @('alice.chen') -DomainDN 'DC=meridian,DC=lab'

        $res.Action | Should Be 'Created'
        $res.MembersAdded | Should Be 1
        Assert-MockCalled -ModuleName 'ADForge' -CommandName Add-ADGroupMember -Times 1
    }
}

Describe 'Invoke-ADForgeDeploy & Undo-ADForgeDeploy' {
    It 'Runs full sample bundle in -WhatIf mode without modifying AD or writing credentials' {
        Mock -ModuleName 'ADForge' Get-ADDomain {
            return [PSCustomObject]@{
                DistinguishedName = 'DC=meridian,DC=lab'
                DNSRoot           = 'meridian.lab'
                NetBIOSName       = 'MERIDIAN'
                PDCEmulator       = 'dc01.meridian.lab'
                DomainSID         = [PSCustomObject]@{ Value = 'S-1-5-21-1000-2000-3000' }
            }
        }
        Mock -ModuleName 'ADForge' Get-ADOrganizationalUnit { return $null }
        Mock -ModuleName 'ADForge' Get-ADUser { return $null }
        Mock -ModuleName 'ADForge' Get-ADGroup { return $null }
        Mock -ModuleName 'ADForge' Get-ADObject { return $null }
        Mock -ModuleName 'ADForge' Get-GPO { return $null }
        Mock -ModuleName 'ADForge' New-ADOrganizationalUnit { }
        Mock -ModuleName 'ADForge' New-ADUser { }
        Mock -ModuleName 'ADForge' New-ADGroup { }
        Mock -ModuleName 'ADForge' New-GPO { }

        $tmpOut = Join-Path -Path $env:TEMP -ChildPath ('adforge_pester_' + [guid]::NewGuid().ToString('N'))
        try {
            $summary = Invoke-ADForgeDeploy -InputPath $sampleBundlePath -OutputDir $tmpOut -WhatIf
            $summary.DryRun | Should Be $true
            $summary.CreatedCount | Should Be 0
            $summary.WouldChangeCount | Should BeGreaterThan 0
            Assert-MockCalled -ModuleName 'ADForge' -CommandName New-ADOrganizationalUnit -Times 0
            Assert-MockCalled -ModuleName 'ADForge' -CommandName New-ADUser -Times 0
        } finally {
            if (Test-Path -LiteralPath $tmpOut) { Remove-Item -LiteralPath $tmpOut -Recurse -Force }
        }
    }

    It 'Undo-ADForgeDeploy removes only Created items from manifest and ignores Skipped items' {
        $tmpDir = Join-Path -Path $env:TEMP -ChildPath ('adforge_undo_' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -Path $tmpDir -ItemType Directory -Force
        $manifestFile = Join-Path -Path $tmpDir -ChildPath 'manifest.json'
        $manifestObj = @{
            domain_dns_root = 'meridian.lab'
            results         = @(
                @{ ObjectType = 'OU'; RelativePath = 'Meridian'; DistinguishedName = 'OU=Meridian,DC=meridian,DC=lab'; ObjectGUID = '1111'; Action = 'Created' },
                @{ ObjectType = 'OU'; RelativePath = 'Meridian/Users'; DistinguishedName = 'OU=Users,OU=Meridian,DC=meridian,DC=lab'; ObjectGUID = '1112'; Action = 'Created' },
                @{ ObjectType = 'User'; SamAccountName = 'existing.user'; DistinguishedName = 'CN=Existing,DC=meridian,DC=lab'; ObjectGUID = '2222'; Action = 'Skipped' },
                @{ ObjectType = 'User'; SamAccountName = 'alice.chen'; DistinguishedName = 'CN=Alice,DC=meridian,DC=lab'; ObjectGUID = '2223'; Action = 'Created' }
            )
        }
        $manifestObj | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestFile -Encoding UTF8

        Mock -ModuleName 'ADForge' Remove-ADUser { }
        Mock -ModuleName 'ADForge' Set-ADOrganizationalUnit { }
        Mock -ModuleName 'ADForge' Remove-ADOrganizationalUnit { }

        try {
            $undoRes = Undo-ADForgeDeploy -ManifestPath $manifestFile -Confirm:$false
            $undoRes.RemovedCount | Should Be 3
            $undoRes.FailedCount | Should Be 0
            Assert-MockCalled -ModuleName 'ADForge' -CommandName Remove-ADUser -Times 1
            Assert-MockCalled -ModuleName 'ADForge' -CommandName Remove-ADOrganizationalUnit -Times 2
        } finally {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force
        }
    }
}

Describe 'Export-ADForgeSnapshot Read-Only Export' {
    It 'Exports normalized JSON snapshot from mocked AD cmdlets' {
        Mock -ModuleName 'ADForge' Get-ADDomain {
            return [PSCustomObject]@{
                DistinguishedName = 'DC=meridian,DC=lab'
                DNSRoot           = 'meridian.lab'
                NetBIOSName       = 'MERIDIAN'
                PDCEmulator       = 'dc01.meridian.lab'
                DomainMode        = 'Windows2016Domain'
                DomainSID         = [PSCustomObject]@{ Value = 'S-1-5-21-1000-2000-3000' }
            }
        }
        Mock -ModuleName 'ADForge' Get-ADForest { return [PSCustomObject]@{ ForestMode = 'Windows2016Forest' } }
        Mock -ModuleName 'ADForge' Get-ADDefaultDomainPasswordPolicy {
            return [PSCustomObject]@{
                MinPasswordLength          = 14
                ComplexityEnabled          = $true
                MaxPasswordAge             = (New-TimeSpan -Days 180)
                MinPasswordAge             = (New-TimeSpan -Days 1)
                PasswordHistoryCount       = 24
                ReversibleEncryptionEnabled = $false
                LockoutThreshold           = 5
                LockoutDuration            = (New-TimeSpan -Minutes 15)
                LockoutObservationWindow   = (New-TimeSpan -Minutes 15)
            }
        }
        Mock -ModuleName 'ADForge' Get-ADFineGrainedPasswordPolicy { return @() }
        Mock -ModuleName 'ADForge' Get-ADUser {
            return @(
                [PSCustomObject]@{
                    SamAccountName                    = 'alice.chen'
                    DisplayName                       = 'Alice Chen'
                    DistinguishedName                 = 'CN=Alice Chen,OU=IT,DC=meridian,DC=lab'
                    Enabled                           = $true
                    lastLogonTimestamp                = ([datetime]'2026-11-01T10:00:00Z').ToFileTimeUtc()
                    PasswordLastSet                   = [datetime]'2026-10-01T10:00:00Z'
                    PasswordNeverExpires              = $false
                    PasswordNotRequired               = $false
                    AllowReversiblePasswordEncryption = $false
                    DoesNotRequirePreAuth             = $false
                    TrustedForDelegation              = $false
                    TrustedToAuthForDelegation        = $false
                    ServicePrincipalNames             = @()
                    AdminCount                        = 0
                    MemberOf                          = @()
                    SID                               = [PSCustomObject]@{ Value = 'S-1-5-21-1000-2000-3000-1105' }
                    WhenCreated                       = [datetime]'2026-01-01T00:00:00Z'
                }
            )
        }
        Mock -ModuleName 'ADForge' Get-ADComputer { return @() }
        Mock -ModuleName 'ADForge' Get-ADGroup { return @() }
        Mock -ModuleName 'ADForge' Get-ADOrganizationalUnit { return @() }
        Mock -ModuleName 'ADForge' Get-GPO { return @() }
        Mock -ModuleName 'ADForge' Get-ADRootDSE { return [PSCustomObject]@{ schemaNamingContext = 'CN=Schema,CN=Configuration,DC=meridian,DC=lab' } }
        Mock -ModuleName 'ADForge' Get-ADObject { return $null }

        $tmpSnap = Join-Path -Path $env:TEMP -ChildPath ('adforge_snap_' + [guid]::NewGuid().ToString('N') + '.json')
        try {
            $snap = Export-ADForgeSnapshot -OutputPath $tmpSnap -PassThru
            Test-Path -LiteralPath $tmpSnap | Should Be $true
            $snap.metadata.domain_dns_root | Should Be 'meridian.lab'
            $snap.users.Count | Should Be 1
            $snap.users[0].sam_account_name | Should Be 'alice.chen'
        } finally {
            if (Test-Path -LiteralPath $tmpSnap) { Remove-Item -LiteralPath $tmpSnap -Force }
        }
    }
}

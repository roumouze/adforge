function New-ADForgePassword {
    <#
    .SYNOPSIS
        Generates a cryptographically strong random password as a SecureString.
    .DESCRIPTION
        Uses System.Security.Cryptography.RandomNumberGenerator to build a randomized
        password meeting character-class minimums, appending characters directly to
        a SecureString without relying on ConvertTo-SecureString -AsPlainText.
    .PARAMETER Length
        Total password length (minimum 12, default 18).
    .PARAMETER MinUpper
        Minimum uppercase characters.
    .PARAMETER MinLower
        Minimum lowercase characters.
    .PARAMETER MinDigits
        Minimum numeric characters.
    .PARAMETER MinSpecial
        Minimum special characters.
    .PARAMETER SpecialChars
        Allowed special character pool.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.SecureString])]
    param(
        [Parameter()]
        [ValidateRange(12, 128)]
        [int]$Length = 18,

        [Parameter()]
        [ValidateRange(1, 32)]
        [int]$MinUpper = 3,

        [Parameter()]
        [ValidateRange(1, 32)]
        [int]$MinLower = 3,

        [Parameter()]
        [ValidateRange(1, 32)]
        [int]$MinDigits = 3,

        [Parameter()]
        [ValidateRange(0, 32)]
        [int]$MinSpecial = 3,

        [Parameter()]
        [string]$SpecialChars = '!@#$%^&*-_=+'
    )

    if (($MinUpper + $MinLower + $MinDigits + $MinSpecial) -gt $Length) {
        throw 'Sum of minimum character class counts cannot exceed password Length.'
    }

    $upperPool = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lowerPool = 'abcdefghijkmnopqrstuvwxyz'
    $digitPool = '23456789'
    $allPool = $upperPool + $lowerPool + $digitPool + $SpecialChars

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $getRandomIndex = {
            param([int]$MaxExclusive)
            $bytes = New-Object byte[] 4
            $limit = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$MaxExclusive)
            do {
                $rng.GetBytes($bytes)
                $val = [System.BitConverter]::ToUInt32($bytes, 0)
            } while ($val -ge $limit)
            return [int]($val % [uint32]$MaxExclusive)
        }

        $chars = New-Object 'System.Collections.Generic.List[char]'
        for ($i = 0; $i -lt $MinUpper; $i++) {
            $chars.Add($upperPool[(& $getRandomIndex $upperPool.Length)])
        }
        for ($i = 0; $i -lt $MinLower; $i++) {
            $chars.Add($lowerPool[(& $getRandomIndex $lowerPool.Length)])
        }
        for ($i = 0; $i -lt $MinDigits; $i++) {
            $chars.Add($digitPool[(& $getRandomIndex $digitPool.Length)])
        }
        for ($i = 0; $i -lt $MinSpecial; $i++) {
            $chars.Add($SpecialChars[(& $getRandomIndex $SpecialChars.Length)])
        }
        while ($chars.Count -lt $Length) {
            $chars.Add($allPool[(& $getRandomIndex $allPool.Length)])
        }

        # Fisher-Yates shuffle with CSPRNG
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $j = & $getRandomIndex ($i + 1)
            $tmp = $chars[$i]
            $chars[$i] = $chars[$j]
            $chars[$j] = $tmp
        }

        $secure = New-Object System.Security.SecureString
        foreach ($ch in $chars) {
            $secure.AppendChar($ch)
        }
        $secure.MakeReadOnly()

        # Clear temporary character list
        for ($i = 0; $i -lt $chars.Count; $i++) {
            $chars[$i] = [char]0
        }
        return $secure
    } finally {
        $rng.Dispose()
    }
}

function Set-ADForgeRestrictedAcl {
    <#
    .SYNOPSIS
        Restricts file NTFS permissions exclusively to the current user and NT AUTHORITY\SYSTEM.
    .PARAMETER Path
        Target file path to lock down.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)

    $existingRules = @($acl.Access)
    foreach ($rule in $existingRules) {
        $null = $acl.RemoveAccessRule($rule)
    }

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $userRule = New-Object System.Security.AccessControl.FileSystemAccessRule($currentUser, $rights, $allow)
    $sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, $rights, $allow)

    $acl.AddAccessRule($userRule)
    $acl.AddAccessRule($sysRule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

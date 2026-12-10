@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Allow Write-Host only if explicitly needed? No, we do not use Write-Host at all.
    )
    Rules        = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1')
        }
    }
}

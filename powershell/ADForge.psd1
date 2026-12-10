@{
    RootModule        = 'ADForge.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '9a4b7d6f-3c8e-4e1a-9f54-2b7e81d04c12'
    Author            = 'ADForge Contributors'
    CompanyName       = 'ADForge'
    Copyright         = '(c) 2026 ADForge. Licensed under the MIT License.'
    Description       = 'Idempotent Active Directory deployment and read-only security snapshot export module.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Export-ADForgeSnapshot',
        'Invoke-ADForgeDeploy',
        'New-ADForgeGpo',
        'New-ADForgeGroup',
        'New-ADForgeOU',
        'New-ADForgeUser',
        'Undo-ADForgeDeploy'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags       = @('ActiveDirectory', 'GroupPolicy', 'DevSecOps', 'Automation', 'Audit')
            LicenseUri = 'https://opensource.org/licenses/MIT'
        }
    }
}

function Write-ADForgeLog {
    <#
    .SYNOPSIS
        Writes a structured log entry (JSONL + human-readable) for ADForge operations.
    .DESCRIPTION
        Appends a JSON-lines record to the structured log file (if specified) and emits
        formatted verbose/warning/error output without ever logging sensitive values.
    .PARAMETER Message
        Log message text. Must never contain passwords or secrets.
    .PARAMETER Level
        Severity level: INFO, WARN, ERROR, DEBUG.
    .PARAMETER Action
        Operation action tag (e.g., Created, Skipped, Updated, Failed, WhatIf).
    .PARAMETER Target
        Target AD object identifier or relative path.
    .PARAMETER LogPath
        Optional path to the JSONL log file.
    .PARAMETER TextLogPath
        Optional path to the human-readable log file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [Parameter()]
        [ValidateSet('INFO', 'WARN', 'ERROR', 'DEBUG')]
        [string]$Level = 'INFO',

        [Parameter()]
        [string]$Action = '',

        [Parameter()]
        [string]$Target = '',

        [Parameter()]
        [string]$LogPath = '',

        [Parameter()]
        [string]$TextLogPath = ''
    )

    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $entry = [ordered]@{
        timestamp = $timestamp
        level     = $Level
        action    = $Action
        target    = $Target
        message   = $Message
    }

    $humanLine = '[{0}] [{1}]' -f $timestamp, $Level
    if (-not [string]::IsNullOrWhiteSpace($Action)) {
        $humanLine += (' [{0}]' -f $Action)
    }
    if (-not [string]::IsNullOrWhiteSpace($Target)) {
        $humanLine += (' ({0})' -f $Target)
    }
    $humanLine += (' {0}' -f $Message)

    if (-not [string]::IsNullOrWhiteSpace($LogPath) -and -not $WhatIfPreference) {
        $logDir = Split-Path -Path $LogPath -Parent
        if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
            $null = New-Item -Path $logDir -ItemType Directory -Force
        }
        $jsonLine = $entry | ConvertTo-Json -Compress -Depth 5
        Add-Content -LiteralPath $LogPath -Value $jsonLine -Encoding UTF8
    }

    if (-not [string]::IsNullOrWhiteSpace($TextLogPath) -and -not $WhatIfPreference) {
        $textDir = Split-Path -Path $TextLogPath -Parent
        if ($textDir -and -not (Test-Path -LiteralPath $textDir)) {
            $null = New-Item -Path $textDir -ItemType Directory -Force
        }
        Add-Content -LiteralPath $TextLogPath -Value $humanLine -Encoding UTF8
    }

    switch ($Level) {
        'ERROR' { Write-Warning $humanLine }
        'WARN'  { Write-Warning $humanLine }
        'DEBUG' { Write-Verbose $humanLine }
        default { Write-Verbose $humanLine }
    }
}

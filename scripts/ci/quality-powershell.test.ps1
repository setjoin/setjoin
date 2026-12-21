# Run the public quality gate on an isolated scripts tree.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ("sj-ps-quality-" + [guid]::NewGuid().ToString('N'))
$entry = Join-Path $fixture 'tools/ci/quality-powershell.ps1'
$folder = Join-Path $fixture 'scripts/dev'
$file = Join-Path $folder 'sample.ps1'

function Assert-GateResult {
    param([int]$Expected, [string]$Message)
    $result = & pwsh -NoProfile -NonInteractive -File $entry -SyntaxOnly 2>&1
    if ($LASTEXITCODE -ne $Expected -or ($result -join ' ') -notmatch $Message) {
        throw "Unexpected PowerShell gate result ($LASTEXITCODE) $result"
    }
}

New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    New-Item -ItemType Directory -Path (Split-Path -Parent $entry), $folder | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'quality-powershell.ps1') -Destination $entry
    Assert-GateResult 1 'No PowerShell scripts'
    Set-Content -LiteralPath $file -Value "Write-Output 'ok'"
    Assert-GateResult 0 '1 file'
    Set-Content -LiteralPath $file -Value 'if ('
    Assert-GateResult 1 'sample\.ps1'
    Write-Output 'PowerShell input controls passed.'
} finally {
    $resolved = (Resolve-Path -LiteralPath $fixture).ProviderPath
    if ($resolved -ne [IO.Path]::GetFullPath($fixture)) { throw "Unexpected fixture path $resolved" }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}

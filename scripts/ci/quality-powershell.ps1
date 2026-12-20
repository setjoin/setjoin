param(
    [switch]$SyntaxOnly
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$scripts = Join-Path $root 'scripts'
$files = @(Get-ChildItem -LiteralPath $scripts -Filter '*.ps1' -Recurse -File)
if ($files.Count -eq 0) {
    throw "No PowerShell scripts found under $scripts"
}
$syntaxErrors = foreach ($file in $files) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        $file.FullName,
        [ref]$tokens,
        [ref]$errors
    )
    foreach ($issue in $errors) {
        "$($file.FullName) at line $($issue.Extent.StartLineNumber) $($issue.Message)"
    }
}
if ($syntaxErrors) {
    Write-Error ($syntaxErrors -join [Environment]::NewLine)
    exit 1
}

Write-Output "PowerShell syntax: clean ($($files.Count) file(s))"
if ($SyntaxOnly) {
    exit 0
}

if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
    throw 'PSScriptAnalyzer is required on the Windows CI quality lane'
}

$findings = foreach ($file in $files) {
    Invoke-ScriptAnalyzer -Path $file.FullName -Severity Error, Warning
}
if ($findings) {
    $findings | Format-Table -AutoSize | Out-String | Write-Error
    exit 1
}

Write-Output 'PSScriptAnalyzer: clean'

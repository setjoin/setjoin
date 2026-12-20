# Exercise the public launcher with no project services or network.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Distribution)

$ErrorActionPreference = 'Stop'
$entry = Join-Path $PSScriptRoot 'run-wsl-check.ps1'
$cases = @(
    @{ Script = "printf 'ok\n'`r`nexit 0"; Code = 0; Output = 'ok' },
    @{ Script = 'exit 1'; Code = 1 },
    @{ Script = 'exit 17'; Code = 17 },
    @{ Script = "false`n`nprintf 'unreachable'"; Code = 1 },
    @{ Script = "false | true`nexit 0"; Code = 1 },
    @{ Script = 'pwd'; Code = 0; Output = '/tmp' }
)
foreach ($case in $cases) {
    $result = & $entry -Distribution $Distribution -Directory '/tmp' -Command $case.Script
    $code = $LASTEXITCODE
    if ($code -ne $case.Code -or ($result -join '') -ne [string]$case.Output) {
        throw "WSL check returned $code, expected $($case.Code)."
    }
}
Write-Output "WSL exit controls passed ($($cases.Count) cases)."

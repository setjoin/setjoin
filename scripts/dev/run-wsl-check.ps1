# Run a local check in the selected Linux checkout. Keep the caller's script
# on stdin so PowerShell and wsl.exe need not reinterpret its shell quoting.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Distribution,
    [Parameter(Mandatory)][ValidatePattern('^/')][string]$Directory,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Command
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [Text.UTF8Encoding]::new($false)
if ([string]::IsNullOrWhiteSpace($Command) -or $Command.Contains([char]0)) {
    throw 'Supply a nonempty Bash check.'
}
# PowerShell appends a native newline on Windows. End on a comment so that
# the extra CR never becomes part of the final command or its exit code.
$script = $Command.Replace("`r`n", "`n") + "`n# end"
$script | wsl.exe --distribution $Distribution --cd $Directory --exec /usr/bin/env -u BASH_ENV /bin/bash --noprofile --norc -e -u -o pipefail -s
exit $LASTEXITCODE

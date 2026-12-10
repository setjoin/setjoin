<#
.SYNOPSIS
Safely create, list, or remove temporary git worktrees on Windows with webmail node_modules junctions.

.DESCRIPTION
Always unlinks `<worktree>\webmail\node_modules` via `cmd /c rmdir` BEFORE calling
`git worktree remove`, preventing recursive deletion through a directory junction.
#>
[CmdletBinding()]
param(
	[Parameter(Mandatory = $true)]
	[ValidateSet('add', 'remove', 'list')]
	[string]$Action,

	[string]$Name,
	[string]$Branch,
	[string]$Base = 'HEAD',
	[string]$Root = 'C:\Setjoin-wt',
	[string[]]$SparsePaths,
	[switch]$DeleteBranch
)

$ErrorActionPreference = 'Stop'

function Invoke-Git {
	param([string[]]$GitArgs)
	& git @GitArgs
	if ($LASTEXITCODE -ne 0) {
		throw "git $($GitArgs -join ' ') failed with exit code $LASTEXITCODE"
	}
}

function Remove-JunctionSafe {
	param([string]$LinkPath)
	if (-not (Test-Path -LiteralPath $LinkPath)) {
		return
	}
	$item = Get-Item -LiteralPath $LinkPath -Force
	if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
		throw "Refusing to unlink non-junction directory via rmdir: $LinkPath"
	}
	cmd /c rmdir "$LinkPath" | Out-Null
	if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $LinkPath)) {
		throw "Failed to unlink junction cleanly: $LinkPath"
	}
}

$repoRoot = (git rev-parse --show-toplevel).Trim()
if ($LASTEXITCODE -ne 0 -or -not $repoRoot) {
	throw 'Must run inside the git repository.'
}

switch ($Action) {
	'list' {
		Invoke-Git @('worktree', 'list')
	}
	'add' {
		if (-not $Name) { throw '-Name is required for -Action add' }
		if (-not $Branch) { throw '-Branch is required for -Action add' }
		$wtPath = Join-Path $Root $Name
		if (-not (Test-Path -LiteralPath $Root)) {
			New-Item -ItemType Directory -Path $Root | Out-Null
		}
		$useSparseCheckout = $SparsePaths -and $SparsePaths.Count -gt 0
		$addArgs = @('-c', 'core.autocrlf=false', 'worktree', 'add')
		if ($useSparseCheckout) {
			$addArgs += '--no-checkout'
		}
		Invoke-Git ($addArgs + @('-b', $Branch, $wtPath, $Base))
		if ($useSparseCheckout) {
			Invoke-Git (@('-C', $wtPath, '-c', 'core.autocrlf=false', 'sparse-checkout', 'set', '--cone') + $SparsePaths)
			Invoke-Git (@('-C', $wtPath, '-c', 'core.autocrlf=false', 'checkout', $Branch))
		}
		$rootNm = Join-Path $repoRoot 'webmail\node_modules'
		$wtWebmail = Join-Path $wtPath 'webmail'
		$wtNm = Join-Path $wtWebmail 'node_modules'
		if ((Test-Path -LiteralPath $rootNm) -and (Test-Path -LiteralPath $wtWebmail) -and -not (Test-Path -LiteralPath $wtNm)) {
			cmd /c mklink /J "$wtNm" "$rootNm" | Out-Null
			if ($LASTEXITCODE -ne 0) {
				throw "Failed to create node_modules junction at $wtNm"
			}
		}
		$rootEdgeNm = Join-Path $repoRoot 'contracts\edge\node_modules'
		$wtEdge = Join-Path $wtPath 'contracts\edge'
		$wtEdgeNm = Join-Path $wtEdge 'node_modules'
		if ((Test-Path -LiteralPath $rootEdgeNm) -and (Test-Path -LiteralPath $wtEdge) -and -not (Test-Path -LiteralPath $wtEdgeNm)) {
			cmd /c mklink /J "$wtEdgeNm" "$rootEdgeNm" | Out-Null
			if ($LASTEXITCODE -ne 0) {
				throw "Failed to create node_modules junction at $wtEdgeNm"
			}
		}
		Write-Output "Created worktree $wtPath ($Branch)"
	}
	'remove' {
		if (-not $Name) { throw '-Name is required for -Action remove' }
		$wtPath = Join-Path $Root $Name
		if (Test-Path -LiteralPath $wtPath) {
			Remove-JunctionSafe (Join-Path $wtPath 'webmail\node_modules')
			Remove-JunctionSafe (Join-Path $wtPath 'contracts\edge\node_modules')
			Invoke-Git @('worktree', 'remove', $wtPath)
		}
		if ($DeleteBranch -and $Branch) {
			Invoke-Git @('branch', '-d', $Branch)
		}
		if ((Test-Path -LiteralPath $Root) -and ((Get-ChildItem -LiteralPath $Root -Force | Measure-Object).Count -eq 0)) {
			Remove-Item -LiteralPath $Root
		}
		Write-Output "Removed worktree $wtPath"
	}
}

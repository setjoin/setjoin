<#
.SYNOPSIS
Safely create, list, or remove temporary git worktrees on Windows with node_modules junctions.

.DESCRIPTION
Unlinks webmail and Edge node_modules junctions before calling git worktree remove.
Use -ForceCleanupRealNodeModules to remove real dependency directories inside the
worktree. Use -BaseBranch with -DeleteBranch to check ancestry against an integration branch.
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
	[switch]$DeleteBranch,
	[switch]$ForceCleanupRealNodeModules,
	[string]$BaseBranch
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
	[CmdletBinding(SupportsShouldProcess = $true)]
	param([string]$LinkPath, [string]$WorktreePath, [switch]$AllowRealDirectory)
	if (-not (Test-Path -LiteralPath $LinkPath)) {
		return
	}
	$item = Get-Item -LiteralPath $LinkPath -Force
	$worktreeFullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorktreePath)
	$worktreePrefix = $worktreeFullPath.TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
	if (-not $item.PSIsContainer -or -not $item.FullName.StartsWith($worktreePrefix, [StringComparison]::OrdinalIgnoreCase)) {
		throw "Refusing to clean a path outside the worktree or a path that is not a directory: $LinkPath"
	}
	for ($parent = $item.Parent; $null -ne $parent; $parent = $parent.Parent) {
		if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) {
			throw "Refusing to clean through reparse point: $($parent.FullName)"
		}
	}
	if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
		if (-not $AllowRealDirectory) {
			throw "Refusing to unlink non-junction directory at $LinkPath. Use -ForceCleanupRealNodeModules for a real directory."
		}
		# Walk one level at a time so Windows PowerShell never recurses through a nested link.
		$directories = New-Object 'System.Collections.Generic.Stack[string]'
		$directories.Push($item.FullName)
		while ($directories.Count -gt 0) {
			foreach ($child in Get-ChildItem -LiteralPath ($directories.Pop()) -Force) {
				if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
					throw "Refusing recursive node_modules cleanup with a nested reparse point: $($child.FullName)"
				}
				if ($child.PSIsContainer) {
					$directories.Push($child.FullName)
				}
			}
		}
		if (-not $PSCmdlet.ShouldProcess($item.FullName, 'Remove real dependency directory')) {
			throw 'Worktree cleanup cancelled.'
		}
		$LinkPath = $item.FullName
		Write-Output "Removing real node_modules directory: $LinkPath"
		Remove-Item -LiteralPath $LinkPath -Recurse -Force
		return
	}
	if (-not $PSCmdlet.ShouldProcess($item.FullName, 'Unlink dependency junction')) {
		throw 'Worktree cleanup cancelled.'
	}
	$item.Delete()
	if (Test-Path -LiteralPath $LinkPath) {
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
		if ($DeleteBranch -and $Branch -and $BaseBranch) {
			& git merge-base --is-ancestor -- "refs/heads/$Branch" $BaseBranch
			if ($LASTEXITCODE -ne 0) {
				throw "Refusing to delete '$Branch': could not verify it is an ancestor of '$BaseBranch'."
			}
		}
		if (Test-Path -LiteralPath $wtPath) {
			Remove-JunctionSafe (Join-Path $wtPath 'webmail\node_modules') $wtPath -AllowRealDirectory:$ForceCleanupRealNodeModules
			Remove-JunctionSafe (Join-Path $wtPath 'contracts\edge\node_modules') $wtPath -AllowRealDirectory:$ForceCleanupRealNodeModules
			Invoke-Git @('worktree', 'remove', $wtPath)
		}
		if ($DeleteBranch -and $Branch) {
			$deleteFlag = '-d'
			if ($BaseBranch) { $deleteFlag = '-D' }
			Invoke-Git @('branch', $deleteFlag, '--', $Branch)
		}
		if ((Test-Path -LiteralPath $Root) -and ((Get-ChildItem -LiteralPath $Root -Force | Measure-Object).Count -eq 0)) {
			Remove-Item -LiteralPath $Root
		}
		Write-Output "Removed worktree $wtPath"
	}
}

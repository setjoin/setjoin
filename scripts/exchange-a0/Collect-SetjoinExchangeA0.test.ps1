#requires -Version 5.1
# Offline tests. Run in a fresh, no-profile process with no Exchange session.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$collector = Join-Path $PSScriptRoot 'Collect-SetjoinExchangeA0.ps1'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$registry = Join-Path $repo 'server/bins/mailctl/src/exchange_a0_registry_v0.json'
$catalog = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $repo 'config/exchange-replacement/discovery-catalog-v1.json') | ConvertFrom-Json

function Assert-True {
    param([bool]$Condition, [string]$Reason)
    if (-not $Condition) { throw $Reason }
}

# All Exchange reads must resolve to local fixtures. Include canaries in raw data,
# calendar rights, exceptions, credentials, and configuration fields.
function Get-ExchangeServer {
    @{ Name = 'CANARY'; AdminDisplayVersion = $fixtureBuild; ServerRole = 'CANARY'; Edition = 'CANARY' }
    @{ Name = 'CANARY'; AdminDisplayVersion = '15.2.2956.17'; ServerRole = 'Mailbox'; Edition = 'Enterprise' }
}
function Get-OrganizationConfig { @{ Credential = 'CANARY' } }
function Get-Mailbox {
    param([switch]$Archive)
    if ($scenario -eq 'empty' -or $scenario -eq 'conflict') { return }
    if ($scenario -eq 'denied') { throw [UnauthorizedAccessException]::new('CANARY') }
    @{ Identity = 'CANARY-1'; RecipientTypeDetails = 'SharedMailbox'; DistinguishedName = 'CANARY'; PrimarySmtpAddress = 'CANARY' }
    if (-not $Archive) {
        @{ Identity = 'CANARY-2'; RecipientTypeDetails = 'RoomMailbox'; DistinguishedName = 'CANARY'; PrimarySmtpAddress = 'CANARY' }
    }
}
function Get-Recipient {
    param($RecipientType)
    if ($RecipientType -and $scenario -eq 'conflict') { @{ Identity = 'CANARY' } }
}
function Get-DistributionGroup {}
function Get-DistributionGroupMember { throw 'Unexpected membership read' }
function Get-PublicFolder {
    @{ Identity = '\' }
    if ($scenario -ne 'empty' -and $scenario -ne 'partial') { @{ Identity = 'CANARY' } }
}
function Get-PublicFolderStatistics {
    if ($scenario -eq 'partial') { throw [UnauthorizedAccessException]::new('CANARY') }
}
function Get-TransportRule {
    if ($scenario -eq 'empty') { return }
    @{ Name = 'CANARY' }; @{ Name = 'CANARY' }
}
function Get-RetentionPolicy { @{ Name = 'CANARY' } }
function Get-MailboxStatistics {
    param($Identity)
    if ($Identity -eq 'CANARY-1') {
        @{ TotalItemSize = [pscustomobject]@{ Value = '2 KB (2,048 bytes)' }; ItemCount = 2 }
    } elseif ($scenario -eq 'partial') {
        @{ TotalItemSize = 'CANARY'; ItemCount = 1 }
    } else {
        @{ TotalItemSize = 1024; ItemCount = 3 }
    }
}
function Get-MailboxPermission {
    @{ User = 'CANARY'; IsInherited = $false; Deny = $false; AccessRights = @('FullAccess') }
    @{ User = 'CANARY'; IsInherited = $false; Deny = $false; AccessRights = @('ReadPermission') }
    @{ User = 'NT AUTHORITY\SELF'; IsInherited = $false; Deny = $false; AccessRights = @('FullAccess') }
}
function Get-ADPermission {
    @{ User = 'CANARY'; IsInherited = $false; Deny = $false; ExtendedRights = @('Send-As') }
}
function Get-InboxRule {
    param($Mailbox)
    if ($scenario -eq 'partial' -and $Mailbox -eq 'CANARY-2') {
        Write-Error 'CANARY' -Category PermissionDenied -ErrorId 'CANARY'
    }
    @{ Description = 'CANARY' }
}
function Get-MailboxAutoReplyConfiguration { @{ AutoReplyState = 'Scheduled'; InternalMessage = 'CANARY' } }
function Get-MailboxFolderStatistics { @{ FolderType = 'Calendar'; FolderPath = '/CANARY' } }
function Get-MailboxFolderPermission {
    param($Identity)
    if ($Identity -ne ('CANARY:' + '\CANARY')) { throw 'Invalid folder path' }
    @{ User = @{ DisplayName = 'Default' }; AccessRights = @('CANARY') }
}
function Get-CalendarProcessing {
    @{ AutomateProcessing = 'AutoAccept'; AllBookInPolicy = $true; AllRequestInPolicy = $false
        AllRequestOutOfPolicy = $false; AllowConflicts = $false }
}
function Get-SendConnector { @{ AddressSpaces = 'CANARY' } }
function Get-ReceiveConnector {
    if ($scenario -eq 'partial') { Write-Warning 'CANARY' }
}
function Get-AcceptedDomain {}
function Get-EmailAddressPolicy {}
function Get-DynamicDistributionGroup {}
function Get-AddressList {}
function Get-ComplianceSearch {
    if ($scenario -eq 'partial') { throw [Management.Automation.CommandNotFoundException]::new('CANARY') }
}
function Get-JournalRule {}
function Get-AdminAuditLogConfig { @{ Name = 'CANARY' } }
function Get-DlpPolicy {
    if ($scenario -eq 'partial') {
        @{ Name = 'CANARY' }
        throw 'CANARY'
    }
}
function Get-ContentFilterConfig { @{ Name = 'CANARY' } }
function Get-ActiveSyncMailboxPolicy {}
function Get-OrganizationRelationship {}
function Get-HybridConfiguration {}
function Get-CASMailbox {}
function Get-ExchangeCertificate { @{ Certificate = 'CANARY' } }
function Get-DatabaseAvailabilityGroup {}
function Get-TransportConfig { @{ Name = 'CANARY' } }
function Get-RoleGroup {}
function Get-Queue { @{ Name = 'CANARY' } }

$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($collector, [ref]$null, [ref]$errors)
Assert-True ($errors.Count -eq 0) 'Collector syntax'
$commands = $ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)
$exchange = @($catalog.roots.enumerator) + @($catalog.probes.command) + @(
    'Get-ADPermission', 'Get-MailboxFolderStatistics', 'Get-ReceiveConnector', 'Get-Recipient', 'Get-PublicFolderStatistics'
)
$local = @(
    'Set-StrictMode', 'Get-FileHash', 'Test-Path', 'Sort-Object', 'ForEach-Object', 'Where-Object',
    'ConvertTo-Json', 'Write-Output', 'Invoke-InventoryRead', 'Get-InventoryCounter', 'New-InventoryRoot',
    'New-InventoryProbe', 'New-A0Probe', 'Get-RequiredIdentity', 'ConvertTo-ExchangeBuild',
    'ConvertTo-ByteCount', 'Measure-FullAccess'
)
foreach ($command in $commands) {
    $name = $command.GetCommandName()
    if ($null -eq $name) {
        Assert-True ($command.CommandElements.Count -eq 1 -and $command.CommandElements[0].Extent.Text -ceq '$Read' -and
            $command.InvocationOperator -eq 'Ampersand') 'Unexpected dynamic dispatch'
    } elseif ($name -in $exchange) {
        Assert-True ($name -clike 'Get-*' -and $command.Extent.Text -match '-ErrorAction Stop') "Read-only contract for $name"
        Assert-True ((Get-Command $name).CommandType -eq 'Function') "Missing fixture for $name"
    } else {
        Assert-True ($name -cin $local) "Unexpected command $name"
    }
}
foreach ($name in $exchange) {
    Assert-True ($name -cin $commands.GetCommandName()) "Missing catalog read $name"
}

function Invoke-Fixture {
    param([string]$Scenario, [string]$FixtureBuild = 'Version 15.2 (Build 2956.4)', [int]$Limit = 2)
    $file = Join-Path $PSScriptRoot ("fixture-{0}.json" -f [guid]::NewGuid())
    Assert-True (-not (Test-Path -LiteralPath $file)) 'Fixture collision'
    Write-Verbose "Temporary output $file for $Scenario, removed in finally"
    try {
        $options = @{ RegistryPath = $registry; OutputPath = $file; OrganizationLabel = 'Partner A'; MaxMailboxes = $Limit }
        if ($Scenario -eq 'normal') {
            $refused = $false
            try {
                & $collector -RegistryPath $collector -OutputPath $file -OrganizationLabel 'Partner A'
            } catch {
                $refused = $_.Exception.Message -eq 'Expected the unmodified mailctl exchange-a0 registry.'
            }
            Assert-True ($refused -and -not (Test-Path -LiteralPath $file)) 'Registry digest enforcement'
        }
        $messages = & $collector @options *>&1
        $json = [IO.File]::ReadAllText($file)
        if ($Scenario -eq 'normal') {
            $refused = $false
            try { & $collector @options } catch {
                $refused = $_.Exception.Message -eq 'Refusing to replace existing output.'
            }
            Assert-True ($refused -and [IO.File]::ReadAllText($file) -ceq $json) 'Output must be create-only'
        }
        Assert-True ($json -notmatch 'CANARY|\r' -and "$messages" -notmatch 'CANARY') "Redaction and LF in $Scenario"
        $doc = $json | ConvertFrom-Json
        Assert-True ($doc.schemaVersion -ceq 'setjoin.exchange.a0.input/v0' -and
            $doc.artifactKind -ceq 'assessment-input' -and $doc.collectorVersion -ceq 'a0-v0' -and
            $doc.registryDigest -ceq (Get-FileHash -LiteralPath $registry).Hash.ToLowerInvariant()) 'A0 envelope'
        $expected = (Get-Content -LiteralPath $registry -Raw | ConvertFrom-Json).capabilities.id
        Assert-True (($doc.probes.capabilityId -join ',') -ceq ($expected -join ',')) 'A0 capability order'
        foreach ($probe in $doc.probes) {
            if ($probe.status -eq 'observed') {
                Assert-True (-not $probe.diagnosticId) 'Observed diagnostic'
            } else {
                Assert-True ($probe.status -eq 'blocked' -and $probe.diagnosticId -and $probe.detail) 'Incomplete diagnostic'
            }
        }
        $inv = $doc.probes[0].facts.inventory
        Assert-True ($inv.schemaVersion -ceq 'setjoin.exchange.a0.inventory/v1') 'Inventory version'
        Assert-True ($inv.roots.Count -eq 7 -and ($inv.roots.id -join ',') -ceq ($catalog.roots.id -join ',')) 'Root denominator'
        Assert-True ($inv.probes.Count -eq 31 -and ($inv.probes.id -join ',') -ceq ($catalog.probes.id -join ',') -and
            ($inv.probes.rootId -join ',') -ceq ($catalog.probes.rootId -join ',')) 'Probe denominator and roots'
        foreach ($row in @($inv.roots) + @($inv.probes) + @($inv.counters.PSObject.Properties.Value)) {
            if ($row.status -in 'unreadable', 'permission_denied', 'cmdlet_missing', 'unverified_zero') {
                Assert-True ($null -eq $row.count) 'Failure leaked a count'
            } else {
                Assert-True ($row.status -in 'observed', 'complete_zero' -and $null -ne $row.count -and $row.count -ge 0) 'Invalid counter'
            }
        }
        return $doc
    } finally {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
}

$doc = Invoke-Fixture normal
$inv = $doc.probes[0].facts.inventory
$c = $inv.counters
Assert-True (($doc.source.builds -join ',') -ceq '15.2.2956.17,15.2.2956.4' -and $c.exchangeSeCu1ServerCount.count -eq 2) 'CU1 formats'
Assert-True (($doc.probes.status -join ',') -ceq 'observed,observed,observed,observed') 'Legacy observations'
Assert-True ($c.totalItemSizeBytes.count -eq 3072 -and $c.itemCount.count -eq 5) 'Exact size and item count'
Assert-True ($c.archiveCount.count -eq 1 -and $c.publicFolderCount.count -eq 1 -and $c.sharedMailboxCount.count -eq 1) 'Dependencies'
Assert-True ($c.inboxRuleCount.count -eq 2 -and $c.transportRuleCount.count -eq 2 -and
    $c.explicitFullAccessGrantCount.count -eq 2 -and $c.explicitSendAsGrantCount.count -eq 2) 'Rules and delegation'
Assert-True ($c.receiveConnectorCount.status -eq 'observed' -and $c.receiveConnectorCount.count -eq 0) 'Successful empty read'

$doc = Invoke-Fixture partial '15.2.29560.1'
$inv = $doc.probes[0].facts.inventory
Assert-True ($inv.counters.exchangeSeCu1ServerCount.count -eq 1) 'Adjacent build is not CU1'
Assert-True ($doc.probes[0].status -eq 'blocked' -and $inv.counters.receiveConnectorCount.status -eq 'unreadable') 'Warnings block completion'
Assert-True ($inv.counters.totalItemSizeBytes.status -eq 'unreadable' -and $inv.counters.inboxRuleCount.status -eq 'permission_denied') 'Partial mailbox reads'
Assert-True ($inv.counters.itemCount.count -eq 3 -and
    ($inv.probes | Where-Object id -eq 'PROBE-MIGRATION-SIZING').status -eq 'unreadable') 'Independent item total'
Assert-True ($inv.counters.explicitFullAccessGrantCount.count -eq 2) 'Independent delegation'
Assert-True (($inv.probes | Where-Object id -eq 'PROBE-EDISCOVERY').status -eq 'cmdlet_missing') 'Missing command'
Assert-True (($inv.probes | Where-Object id -eq 'PROBE-DLP').status -eq 'unreadable') 'Partial pipeline'
Assert-True ($inv.roots[6].status -eq 'unverified_zero' -and $inv.roots[6].zeroProof.status -eq 'permission_denied') 'Denied proof'

$doc = Invoke-Fixture empty '15.2.2956.4-CANARY'
$inv = $doc.probes[0].facts.inventory
Assert-True ($doc.source.builds[0] -eq 'unknown' -and $doc.probes[0].status -eq 'blocked') 'Malformed build'
Assert-True ($inv.roots[3].status -eq 'unverified_zero' -and $null -eq $inv.roots[3].zeroProof) 'No independent source'
Assert-True ($inv.roots[1].status -eq 'complete_zero' -and $inv.roots[6].status -eq 'complete_zero' -and
    $inv.counters.totalItemSizeBytes.count -eq 0) 'Independent empty inventories'
foreach ($case in 'conflict', 'denied', 'limit') {
    $doc = Invoke-Fixture $case -Limit 1
    $inv = $doc.probes[0].facts.inventory
    $expected = @{ conflict = 'unverified_zero'; denied = 'permission_denied'; limit = 'unreadable' }
    Assert-True ($inv.roots[1].status -eq $expected[$case] -and $null -eq $inv.counters.inboxRuleCount.count -and
        $doc.probes[1].status -eq 'blocked' -and $inv.counters.transportRuleCount.count -eq 2) "Mailbox isolation in $case"
}
Write-Output 'Exchange A0 offline collector checks passed'

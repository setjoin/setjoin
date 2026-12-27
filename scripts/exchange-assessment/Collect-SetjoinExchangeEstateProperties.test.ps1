#requires -Version 5.1
# Offline only. Each Exchange command must resolve to a local fixture.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$collector = Join-Path $PSScriptRoot 'Collect-SetjoinExchangeEstateProperties.ps1'

function Assert-Fact {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Get-Mailbox {
    if ($scenario -eq 'zero') { return }
    if ($scenario -eq 'denied') { throw [UnauthorizedAccessException]::new('CANARY') }
    foreach ($kind in 'SharedMailbox', 'RoomMailbox', 'EquipmentMailbox') {
        $warning = if ($scenario -eq 'partial' -and $kind -eq 'SharedMailbox') { 'CANARY' } else { 1024 }
        @{
            Identity = "CANARY-$kind"; DistinguishedName = 'CANARY'; RecipientTypeDetails = $kind
            MessageCopyForSentAsEnabled = $false; MessageCopyForSendOnBehalfEnabled = $true
            GrantSendOnBehalfTo = @('CANARY-1'); HiddenFromAddressListsEnabled = $false
            LegacyExchangeDN = 'CANARY'; EmailAddresses = @('SMTP:CANARY', 'smtp:CANARY', 'smtp:CANARY', 'X500:CANARY', 'sip:CANARY', 'OTHER:CANARY')
            IssueWarningQuota = $warning
            ProhibitSendQuota = '2 KB (2,048 bytes)'; ProhibitSendReceiveQuota = 'Unlimited'
        }
    }
}

function Get-MailboxPermission {
    @{ User = 'canary-1'; IsInherited = $false; Deny = $false; AccessRights = @('FullAccess') }
    @{ User = 'CANARY-2'; IsInherited = $true; Deny = $true; AccessRights = @('FullAccess') }
    @{ User = 'CANARY-2'; IsInherited = $false; Deny = $false; AccessRights = @('FullAccess') }
    @{ User = 'CANARY-3'; IsInherited = $true; Deny = $false; AccessRights = @('FullAccess') }
    @{ User = 'NT AUTHORITY\SELF'; IsInherited = $false; Deny = $false; AccessRights = @('FullAccess') }
}

function Get-RecipientPermission {
    if ($scenario -eq 'fallback') { throw [Management.Automation.CommandNotFoundException]::new() }
    if ($scenario -eq 'partial') { throw [UnauthorizedAccessException]::new('CANARY') }
    @{ Trustee = 'CANARY-1'; Inherited = $false; AccessControlType = 'Allow'; AccessRights = @('SendAs') }
    if ($scenario -eq 'normal') { return }
    @{ Trustee = 'CANARY-1'; IsInherited = $false; AccessControlType = 'Deny'; AccessRights = @('SendAs') }
}

function Get-ADPermission {
    @{ User = 'CANARY-1'; IsInherited = $false; Deny = $false; ExtendedRights = @('Send-As') }
}

function Get-CalendarProcessing {
    if ($scenario -eq 'partial') { throw 'CANARY' }
    @{ AutomateProcessing = 'AutoAccept'; BookingWindowInDays = 180; MaximumDurationInMinutes = 60
       AllowConflicts = $false; AllBookInPolicy = $true; ResourceDelegates = @('CANARY') }
}

function Get-AcceptedDomain {
    foreach ($type in 'Authoritative', 'InternalRelay', 'ExternalRelay') {
        @{ DomainType = $type; DomainName = 'CANARY' }
    }
}

function Get-AddressBookPolicy {
    if ($scenario -eq 'partial') { Write-Warning 'CANARY' }
    if ($scenario -ne 'zero') { @{ Name = 'CANARY' } }
}

$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($collector, [ref]$null, [ref]$errors)
Assert-Fact ($errors.Count -eq 0) 'Collector syntax'
$commands = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)
$exchange = @('Get-Mailbox', 'Get-MailboxPermission', 'Get-RecipientPermission', 'Get-ADPermission',
    'Get-CalendarProcessing', 'Get-AcceptedDomain', 'Get-AddressBookPolicy')
$local = @('Set-StrictMode', 'ConvertTo-Json', 'ConvertTo-EstateId', 'Measure-AddressSchemes',
    'Measure-AddressBookPolicies', 'New-RowProbe', 'Read-CalendarPolicy', 'Read-Delegates', 'Read-Domains',
    'Read-Flag', 'Read-MailboxFacts', 'Read-Mailboxes', 'Read-Quota', 'Resolve-FailureStatus')
foreach ($command in $commands) {
    $name = $command.GetCommandName()
    if ($name -cin $exchange) {
        Assert-Fact ($command.Extent.Text -match '-ErrorAction Stop') "Nonterminating read $name"
        Assert-Fact ((Get-Command $name).CommandType -eq 'Function') "Missing fixture $name"
    } else {
        Assert-Fact ($name -cin $local) "Unexpected or dynamic command $name"
    }
}

function Invoke-Fixture {
    param([string]$Scenario)
    $file = Join-Path $PSScriptRoot ("estate-{0}.json" -f [guid]::NewGuid())
    Assert-Fact (-not (Test-Path -LiteralPath $file)) 'Fixture collision'
    Write-Verbose "Temporary output $file for $Scenario, removed in finally"
    try {
        $messages = @(& $collector -Output $file *>&1)
        Assert-Fact ($messages.Count -eq 0) 'Unexpected collector output'
        $json = [IO.File]::ReadAllText($file)
        Assert-Fact ($json -notmatch 'CANARY|NT AUTHORITY|\r') 'Leaked fixture or CR'
        return ($json | ConvertFrom-Json)
    } finally {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
}

$report = Invoke-Fixture normal
Assert-Fact ($report.schemaVersion -ceq 'setjoin.exchange.estate-properties/v2') 'Schema'
Assert-Fact ($report.mailboxes.status -eq 'complete' -and $report.mailboxes.count -eq 3) 'Mailbox coverage'
$shared = $report.mailboxes.items[0]
Assert-Fact ($shared.mailboxId -cmatch '^[0-9a-f]{64}$' -and $shared.legacyExchangeDnPresent) 'Redacted identifiers'
Assert-Fact ($shared.messageCopyForSentAsEnabled -eq $false -and $shared.messageCopyForSendOnBehalfEnabled) 'Copy flags'
Assert-Fact ($shared.issueWarningQuota -eq 1024 -and $shared.prohibitSendQuota -eq 2048 -and
    $shared.prohibitSendReceiveQuota -ceq 'Unlimited') 'Quota representation'
$schemes = $shared.emailAddresses
Assert-Fact ($schemes.primarySmtp -eq 1 -and $schemes.secondarySmtp -eq 2 -and $schemes.x500 -eq 1 -and
    $schemes.sip -eq 1 -and $schemes.other -eq 1) 'Address scheme split'
Assert-Fact ($shared.fullAccess.count -eq 1 -and $shared.sendAs.items[0] -ceq $shared.fullAccess.items[0] -and
    $shared.grantSendOnBehalfTo.items[0] -ceq $shared.fullAccess.items[0]) 'Direct delegates and denies'
Assert-Fact ((Invoke-Fixture denySendAs).mailboxes.items[0].sendAs.status -eq 'complete_zero') 'Recipient deny wins'
foreach ($resource in $report.mailboxes.items[1,2]) {
    Assert-Fact ($resource.calendarProcessing.items[0].resourceDelegatesCount -eq 1) 'Resource policy'
}
Assert-Fact ($report.acceptedDomains.count -eq 3 -and $report.acceptedDomains.domainTypes.externalRelay -eq 1 -and
    $report.addressBookPolicies.count -eq 1) 'Organization counts'
$partial = Invoke-Fixture partial
Assert-Fact ($partial.mailboxes.status -eq 'partial' -and $partial.mailboxes.count -eq 2 -and
    $partial.mailboxes.items[0].sendAs.status -eq 'not_permitted' -and
    $partial.mailboxes.items[0].calendarProcessing.status -eq 'failed' -and
    $partial.addressBookPolicies.status -eq 'failed') 'Partial observations and failures'
$fallback = (Invoke-Fixture fallback).mailboxes.items[0]
Assert-Fact ($fallback.sendAs.items[0] -ceq $fallback.fullAccess.items[0] -and
    $fallback.mailboxId -cne $shared.mailboxId) 'On-premises Send-As and fresh report key'
Assert-Fact ((Invoke-Fixture denied).mailboxes.status -eq 'not_permitted') 'Denied enumeration'
Assert-Fact ((Invoke-Fixture zero).mailboxes.status -eq 'complete_zero') 'Successful zero'
Write-Output 'Exchange estate properties fixtures passed'

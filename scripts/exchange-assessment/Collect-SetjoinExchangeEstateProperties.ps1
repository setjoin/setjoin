#requires -Version 5.1
# Offline assessment only. All Exchange calls below are literal read-only commands.
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Output)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'

function Resolve-FailureStatus {
    param($Record)
    if ($Record.Exception -is [UnauthorizedAccessException] -or
        $Record.CategoryInfo.Category -in 'PermissionDenied', 'SecurityError', 'AuthenticationError' -or
        $Record.FullyQualifiedErrorId -match 'AccessDenied|UnauthorizedAccess|PermissionDenied|AuthorizationException') {
        return 'not_permitted'
    }
    return 'failed'
}

function New-RowProbe {
    param([object[]]$Rows = @(), [string]$Status)
    if (-not $Status) {
        $Status = if ($Rows.Count) { 'complete' } else { 'complete_zero' }
    }
    [ordered]@{ status = $Status; count = $Rows.Count; items = $Rows }
}

# The default HMAC constructor creates a random key. Only correlate principals
# inside this report. Never write the key, raw identities or error records.
function ConvertTo-EstateId {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { throw 'Missing identity' }
    $bytes = [Text.Encoding]::UTF8.GetBytes($Value.Trim().ToUpperInvariant())
    [BitConverter]::ToString($script:mac.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
}

function Read-Flag {
    param($Value)
    if ($Value -isnot [bool]) { throw 'Missing boolean' }
    if ($Value) { return $true }
    return $false
}

function Read-Quota {
    param($Quota)
    # Both native Unlimited<ByteQuantifiedSize> and remote deserialized values.
    if ($null -eq $Quota) { throw 'Missing quota' }
    if ($Quota.PSObject.Properties['IsUnlimited'] -and (Read-Flag $Quota.IsUnlimited)) { return 'Unlimited' }
    if ($Quota.PSObject.Properties['Value']) { $Quota = $Quota.Value }
    if ($null -eq $Quota) { throw 'Missing quota' }
    if ($Quota.PSObject.Methods['ToBytes']) { return [long]$Quota.ToBytes() }
    $text = [string]$Quota
    if ($text -ceq 'Unlimited') { return 'Unlimited' }
    # Use the exact byte count, never the rounded display quantity.
    if ($text -match '\(([0-9]+|[0-9]{1,3}(?:[,.\s][0-9]{3})+) bytes\)\z') {
        $text = $Matches[1] -replace '[,.\s]', ''
    }
    if ($text -cnotmatch '^[0-9]+\z') { throw 'Invalid quota' }
    return [long]$text
}

function Measure-AddressSchemes {
    param($Addresses)
    if ($null -eq $Addresses) { throw 'Missing address list' }
    # PowerShell dictionaries have case-insensitive keys. Keep SMTP and smtp distinct.
    $counts = [ordered]@{ primarySmtp = 0; secondarySmtp = 0; x500 = 0; sip = 0; other = 0 }
    foreach ($address in $Addresses) {
        switch -CaseSensitive (([string]$address -split ':', 2)[0]) {
            'SMTP' { $counts.primarySmtp++ }
            'smtp' { $counts.secondarySmtp++ }
            'X500' { $counts.x500++ }
            'x500' { $counts.x500++ }
            'SIP'  { $counts.sip++ }
            'sip'  { $counts.sip++ }
            default { $counts.other++ }
        }
    }
    return $counts
}

function Read-Delegates {
    param($Mailbox, [ValidateSet('FullAccess', 'SendAs', 'SendOnBehalf')][string]$Right)
    try {
        $allow = [Collections.Generic.HashSet[string]]::new()
        $deny = [Collections.Generic.HashSet[string]]::new()
        $directory = $false
        if ($Right -eq 'SendOnBehalf') {
            foreach ($trustee in $Mailbox.GrantSendOnBehalfTo) {
                [void]$allow.Add((ConvertTo-EstateId $trustee))
            }
            return New-RowProbe -Rows @($allow)
        }
        if ($Right -eq 'FullAccess') {
            $entries = @(Get-MailboxPermission -Identity $Mailbox.Identity -ResultSize Unlimited -ErrorAction Stop)
        } else {
            try {
                $entries = @(Get-RecipientPermission -Identity $Mailbox.Identity -ResultSize Unlimited -ErrorAction Stop)
            } catch [System.Management.Automation.CommandNotFoundException] {
                # Exchange Server exposes Send-As on the directory object.
                $directory = $true
                $dn = [string]$Mailbox.DistinguishedName
                if ([string]::IsNullOrWhiteSpace($dn)) { throw 'Missing directory identity' }
                $entries = @(Get-ADPermission -Identity $dn -ErrorAction Stop)
            }
        }

        # Direct rights only. A matching deny wins regardless of order or
        # inheritance. Group expansion and target identity resolution stay offline.
        foreach ($entry in $entries) {
            if ($directory) {
                if ($entry.ExtendedRights -notcontains 'Send-As') { continue }
            } elseif (-not $entry.AccessRights) {
                throw 'Missing access rights'
            } elseif ($entry.AccessRights -notcontains $Right) { continue }

            if ($Right -eq 'SendAs' -and -not $directory) {
                $trustee = [string]$entry.Trustee
                $access = [string]$entry.AccessControlType
                if ($access -notin 'Allow', 'Deny') { throw 'Unknown access type' }
                $denied = $access -eq 'Deny'
                # RecipientPermission exposes Inherited on some remote objects.
                if ($entry.PSObject.Properties['Inherited'] -or
                    ($entry -is [Collections.IDictionary] -and $entry.Contains('Inherited'))) {
                    $inherited = Read-Flag $entry.Inherited
                } else {
                    $inherited = Read-Flag $entry.IsInherited
                }
            } else {
                $trustee = [string]$entry.User
                $denied = Read-Flag $entry.Deny
                $inherited = Read-Flag $entry.IsInherited
            }
            if ($trustee -like 'NT AUTHORITY\*' -or $trustee -eq 'S-1-5-10') { continue }
            $id = ConvertTo-EstateId $trustee
            if ($denied) { [void]$deny.Add($id) }
            elseif (-not $inherited) { [void]$allow.Add($id) }
        }
        $allow.ExceptWith($deny)
        return New-RowProbe -Rows @($allow)
    } catch {
        return New-RowProbe -Status (Resolve-FailureStatus $_)
    }
}

function Read-CalendarPolicy {
    param($Identity)
    try {
        $rows = @(Get-CalendarProcessing -Identity $Identity -ErrorAction Stop)
        if ($rows.Count -ne 1) { throw 'Missing or ambiguous resource policy' }
        $policy = $rows[0]
        $mode = [string]$policy.AutomateProcessing
        if ($mode -cnotin 'None', 'AutoUpdate', 'AutoAccept' -or
            [string]$policy.BookingWindowInDays -notmatch '^[0-9]+\z' -or
            [int]$policy.BookingWindowInDays -gt 1080 -or
            [string]$policy.MaximumDurationInMinutes -notmatch '^[0-9]+\z') { throw 'Invalid resource policy' }
        $delegates = if ($null -eq $policy.ResourceDelegates) { 0 } else { @($policy.ResourceDelegates).Count }
        return New-RowProbe -Rows @([ordered]@{
            automateProcessing = $mode
            bookingWindowInDays = [int]$policy.BookingWindowInDays
            maximumDurationInMinutes = [int]$policy.MaximumDurationInMinutes
            allowConflicts = Read-Flag $policy.AllowConflicts
            allBookInPolicy = Read-Flag $policy.AllBookInPolicy
            resourceDelegatesCount = $delegates
        })
    } catch {
        return New-RowProbe -Status (Resolve-FailureStatus $_)
    }
}

function Read-MailboxFacts {
    param($Mailbox)
    $type = [string]$Mailbox.RecipientTypeDetails
    if ($type -cnotin 'UserMailbox', 'SharedMailbox', 'RoomMailbox', 'EquipmentMailbox',
        'LinkedMailbox', 'LinkedRoomMailbox', 'TeamMailbox', 'DiscoveryMailbox', 'SchedulingMailbox' -or
        [string]::IsNullOrWhiteSpace([string]$Mailbox.Identity)) { throw 'Unsupported mailbox' }
    $legacy = [string]$Mailbox.LegacyExchangeDN
    $hasLegacy = -not [string]::IsNullOrWhiteSpace($legacy)
    $facts = [ordered]@{
        mailboxId = ConvertTo-EstateId $Mailbox.Identity
        recipientTypeDetails = $type
        messageCopyForSentAsEnabled = Read-Flag $Mailbox.MessageCopyForSentAsEnabled
        messageCopyForSendOnBehalfEnabled = Read-Flag $Mailbox.MessageCopyForSendOnBehalfEnabled
        hiddenFromAddressListsEnabled = Read-Flag $Mailbox.HiddenFromAddressListsEnabled
        legacyExchangeDnPresent = $hasLegacy
        legacyExchangeDnHash = if ($hasLegacy) { ConvertTo-EstateId $legacy } else { '' }
        emailAddresses = Measure-AddressSchemes $Mailbox.EmailAddresses
        issueWarningQuota = Read-Quota $Mailbox.IssueWarningQuota
        prohibitSendQuota = Read-Quota $Mailbox.ProhibitSendQuota
        prohibitSendReceiveQuota = Read-Quota $Mailbox.ProhibitSendReceiveQuota
        grantSendOnBehalfTo = Read-Delegates $Mailbox SendOnBehalf
        fullAccess = Read-Delegates $Mailbox FullAccess
        sendAs = Read-Delegates $Mailbox SendAs
    }
    if ($type -in 'RoomMailbox', 'EquipmentMailbox', 'LinkedRoomMailbox') {
        $facts.calendarProcessing = Read-CalendarPolicy $Mailbox.Identity
    }
    return $facts
}

function Read-Mailboxes {
    $rows = [Collections.Generic.List[object]]::new()
    $status = ''
    try {
        foreach ($mailbox in (Get-Mailbox -ResultSize Unlimited -ErrorAction Stop)) {
            try { $rows.Add((Read-MailboxFacts $mailbox)) }
            catch { $status = 'partial' }
        }
    } catch {
        $status = Resolve-FailureStatus $_
    }
    return New-RowProbe -Rows $rows.ToArray() -Status $status
}

function Read-Domains {
    $counts = [ordered]@{ authoritative = 0; internalRelay = 0; externalRelay = 0 }
    $status = ''
    try {
        foreach ($domain in (Get-AcceptedDomain -ErrorAction Stop)) {
            switch ([string]$domain.DomainType) {
                'Authoritative' { $counts.authoritative++ }
                'InternalRelay' { $counts.internalRelay++ }
                'ExternalRelay' { $counts.externalRelay++ }
                default { $status = 'partial' }
            }
        }
    } catch {
        $status = Resolve-FailureStatus $_
    }
    $total = $counts.authoritative + $counts.internalRelay + $counts.externalRelay
    if ($total -and $status) { $status = 'partial' }
    if (-not $status) { $status = if ($total) { 'complete' } else { 'complete_zero' } }
    [ordered]@{ status = $status; count = $total; domainTypes = $counts }
}

function Measure-AddressBookPolicies {
    try {
        $total = @(Get-AddressBookPolicy -ErrorAction Stop).Count
        $status = if ($total) { 'complete' } else { 'complete_zero' }
        return [ordered]@{ status = $status; count = $total }
    } catch {
        return [ordered]@{ status = Resolve-FailureStatus $_; count = 0 }
    }
}

$script:mac = [Security.Cryptography.HMACSHA256]::new()
try {
    # A terminating Exchange warning can still write identity-bearing text
    # before catch runs. Discard diagnostic streams at every probe boundary.
    $document = [ordered]@{
        schemaVersion = 'setjoin.exchange.estate-properties/v2'
        mailboxes = Read-Mailboxes 3>$null 4>$null 5>$null 6>$null
        acceptedDomains = Read-Domains 3>$null 4>$null 5>$null 6>$null
        addressBookPolicies = Measure-AddressBookPolicies 3>$null 4>$null 5>$null 6>$null
    }
    $json = $document | ConvertTo-Json -Depth 12 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json + [char]10)
    if ($bytes.Length -gt 64MB) { throw 'Oversize report' }
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
    $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
} catch {
    throw 'Unable to create estate properties report. Use a new output file.'
} finally {
    $script:mac.Dispose()
}

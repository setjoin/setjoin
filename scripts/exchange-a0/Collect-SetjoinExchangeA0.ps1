#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RegistryPath,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[\p{L}\p{N}][\p{L}\p{N} _-]{0,63}\z')]
    [string]$OrganizationLabel,

    [ValidateSet('on-premises', 'hybrid')]
    [string]$Topology = 'on-premises',

    [ValidateRange(1, 100000)]
    [int]$MaxMailboxes = 10000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'Stop'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

# Pin the exact mailctl v0 registry. Neither registry nor catalog supplies executable input.
$registryDigest = (Get-FileHash -LiteralPath $RegistryPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($registryDigest -cne '6e1584b90bcb22c7359867392f0c1b852d10f2c608cd3ce0f99184863d3dcfe1') {
    throw 'Expected the unmodified mailctl exchange-a0 registry.'
}
if (Test-Path -LiteralPath $OutputPath) { throw 'Refusing to replace existing output.' }

# Only literal blocks below are executed. Discard partial results and never serialize
# error records, including remote error IDs which can contain identities.
function Invoke-InventoryRead {
    param([scriptblock]$Read, [object[]]$DependsOn = @())
    foreach ($dependency in $DependsOn) {
        if ($dependency.status -notin 'observed', 'complete_zero') {
            return @{ status = $dependency.status; data = $null }
        }
    }
    try {
        $data = & $Read 3>$null 4>$null 5>$null 6>$null
        if ($null -eq $data -or $data -is [array]) { throw 'Invalid aggregate' }
        return @{ status = 'observed'; data = $data }
    } catch {
        $status = 'unreadable'
        if ($_.Exception -is [System.Management.Automation.CommandNotFoundException]) {
            $status = 'cmdlet_missing'
        } elseif ($_.Exception -is [UnauthorizedAccessException] -or
            $_.CategoryInfo.Category -in 'PermissionDenied', 'SecurityError', 'AuthenticationError' -or
            $_.FullyQualifiedErrorId -match 'AccessDenied|UnauthorizedAccess|PermissionDenied|AuthorizationException') {
            $status = 'permission_denied'
        }
        return @{ status = $status; data = $null }
    }
}

function Get-InventoryCounter {
    param($Result, [string]$Field = '')
    $number = $null
    if ($Result.status -eq 'observed') {
        $number = $Result.data
        if ($Field) { $number = $number[$Field] }
        if (($number -isnot [int] -and $number -isnot [long]) -or $number -lt 0) {
            return [ordered]@{ status = 'unreadable'; count = $null }
        }
    }
    [ordered]@{ status = $Result.status; count = $number }
}

function New-InventoryRoot {
    param([string]$Id, $Counter, [scriptblock]$CrossCheck)
    $proof = $null
    if ($Counter.status -eq 'observed' -and $Counter.count -eq 0) {
        if ($CrossCheck) { $proof = Get-InventoryCounter (Invoke-InventoryRead $CrossCheck) }
        if ($null -ne $proof -and $proof.status -eq 'observed' -and $proof.count -eq 0) {
            $Counter.status = 'complete_zero'
        } else {
            $Counter.status = 'unverified_zero'
            $Counter.count = $null
        }
    }
    [ordered]@{ id = $Id; status = $Counter.status; count = $Counter.count; zeroProof = $proof }
}

function New-InventoryProbe {
    param([string]$Id, [string]$RootId, $Counter)
    [ordered]@{ id = $Id; rootId = $RootId; status = $Counter.status; count = $Counter.count }
}

function New-A0Probe {
    param([string]$Id, $Facts, [object[]]$Requires)
    $status = 'observed'
    $diagnostic = ''
    $detail = ''
    foreach ($result in $Requires) {
        if ($result.status -notin 'observed', 'complete_zero') {
            $status = 'blocked'
            $diagnostic = $Id.Replace('EX-A0-', 'A0-COLLECT-')
            $detail = $result.status
            break
        }
    }
    [ordered]@{ capabilityId = $Id; status = $status; diagnosticId = $diagnostic; detail = $detail; facts = $Facts }
}

function Get-RequiredIdentity {
    param([string]$Identity)
    if ([string]::IsNullOrWhiteSpace($Identity) -or $Identity.Contains('*')) { throw 'Invalid identity' }
    $Identity
}

function ConvertTo-ExchangeBuild {
    param([string]$Version)
    if ($Version -match '^Version ([0-9]{1,2})\.([0-9]{1,2}) \(Build ([0-9]{1,5})\.([0-9]{1,5})\)\z' -or
        $Version -match '^([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,5})\.([0-9]{1,5})\z') {
        return ([version]"$($Matches[1]).$($Matches[2]).$($Matches[3]).$($Matches[4])").ToString()
    }
    throw 'Unrecognized Exchange build'
}

function ConvertTo-ByteCount {
    param($Size)
    if ($null -eq $Size) { throw 'Missing size' }
    if ($Size.PSObject.Properties['Value']) { $Size = $Size.Value }
    if ($null -eq $Size) { throw 'Missing byte value' }
    if ($Size.PSObject.Methods['ToBytes']) { $Size = $Size.ToBytes() }
    # Deserialized ByteQuantifiedSize has a rounded display and exact integer bytes.
    if ("$Size" -match '\(([0-9]+|[0-9]{1,3}(?:,[0-9]{3})+) bytes\)\z') {
        return [long]$Matches[1].Replace(',', '')
    }
    if ("$Size" -match '^[0-9]+\z') { return [long]$Size }
    throw 'Unrecognized byte value'
}

# Finish all root reads before dependent work. Never expose source rows in facts.
$organization = Invoke-InventoryRead {
    if (@(Get-OrganizationConfig -ErrorAction Stop).Count -ne 1) { throw 'Expected one organization' }
    1
}
$mailboxes = Invoke-InventoryRead {
    $rows = @(Get-Mailbox -ResultSize ($MaxMailboxes + 1) -ErrorAction Stop)
    if ($rows.Count -gt $MaxMailboxes) { throw 'Mailbox limit exceeded' }
    @{ rows = $rows; count = $rows.Count }
}
$roomLists = Invoke-InventoryRead {
    $rows = @(Get-DistributionGroup -ResultSize Unlimited -RecipientTypeDetails RoomList -ErrorAction Stop)
    @{ rows = $rows; count = $rows.Count }
}
$transport = Invoke-InventoryRead { @(Get-TransportRule -ErrorAction Stop).Count }
$retention = Invoke-InventoryRead { @(Get-RetentionPolicy -ErrorAction Stop).Count }
$servers = Invoke-InventoryRead {
    $rows = @(Get-ExchangeServer -ErrorAction Stop)
    if ($rows.Count -eq 0) { throw 'No servers returned' }
    @{ rows = $rows; count = $rows.Count }
}
$publicFolders = Invoke-InventoryRead {
    @(Get-PublicFolder -Recurse -ResultSize Unlimited -ErrorAction Stop | Where-Object {
        (Get-RequiredIdentity $_.Identity) -ne '\'
    }).Count
}

$organizationRoot = New-InventoryRoot 'ROOT-ORGANIZATION' (Get-InventoryCounter $organization)
$mailboxRoot = New-InventoryRoot 'ROOT-MAILBOXES' (Get-InventoryCounter $mailboxes count) {
    @(Get-Recipient -RecipientType UserMailbox -ResultSize Unlimited -ErrorAction Stop).Count
}
$roomRoot = New-InventoryRoot 'ROOT-ROOM-LISTS' (Get-InventoryCounter $roomLists count) {
    @(Get-Recipient -RecipientTypeDetails RoomList -ResultSize Unlimited -ErrorAction Stop).Count
}
$transportRoot = New-InventoryRoot 'ROOT-TRANSPORT' (Get-InventoryCounter $transport)
$complianceRoot = New-InventoryRoot 'ROOT-COMPLIANCE' (Get-InventoryCounter $retention)
$serverRoot = New-InventoryRoot 'ROOT-INFRASTRUCTURE' (Get-InventoryCounter $servers count)
$folderRoot = New-InventoryRoot 'ROOT-PUBLIC-FOLDERS' (Get-InventoryCounter $publicFolders) {
    @(Get-PublicFolderStatistics -ResultSize Unlimited -ErrorAction Stop).Count
}

$builds = @('unknown')
$serverFacts = @()
$versionInfo = Invoke-InventoryRead {
    $signatures = @{}
    $versions = @(foreach ($server in $servers.data.rows) {
        $build = ConvertTo-ExchangeBuild $server.AdminDisplayVersion
        $role = [string]$server.ServerRole
        $edition = [string]$server.Edition
        if ($role -notin 'Mailbox', 'Edge', 'EdgeTransport', 'Mailbox, ClientAccess', 'ClientAccess, Mailbox') {
            $role = 'Other'
        }
        if ($edition -notin 'Standard', 'Enterprise', 'StandardEvaluation', 'EnterpriseEvaluation') { $edition = 'Other' }
        $key = "$role|$edition|$build"
        if (-not $signatures.ContainsKey($key)) { $signatures[$key] = 0 }
        $signatures[$key]++
        $build
    })
    $distinct = @($versions | Sort-Object -Unique)
    if ($distinct.Count -gt 64) { throw 'Too many builds' }
    @{
        builds = $distinct
        cu1 = @($versions | Where-Object { $_ -match '^15\.2\.2956\.[0-9]+\z' }).Count
        signatures = @($signatures.GetEnumerator() | Sort-Object Name | ForEach-Object {
            [ordered]@{ signature = $_.Name; count = $_.Value }
        })
    }
} $serverRoot
if ($versionInfo.status -eq 'observed') {
    $builds = $versionInfo.data.builds
    $serverFacts = $versionInfo.data.signatures
}

$sizing = Invoke-InventoryRead {
    $bytes = 0L
    $items = 0L
    foreach ($mailbox in $mailboxes.data.rows) {
        $stats = @(Get-MailboxStatistics -Identity (Get-RequiredIdentity $mailbox.Identity) -ErrorAction Stop)
        if ($stats.Count -ne 1) { throw 'Incomplete mailbox statistics' }
        # Invalidate only the affected total on a malformed field. A failed
        # command still invalidates both totals, including all earlier rows.
        if ($null -ne $bytes) {
            try { $bytes += ConvertTo-ByteCount $stats[0].TotalItemSize } catch { $bytes = $null }
        }
        if ($null -ne $items) {
            try {
                if ("$($stats[0].ItemCount)" -notmatch '^[0-9]+\z') { throw 'Invalid item count' }
                $items += [long]$stats[0].ItemCount
            } catch { $items = $null }
        }
    }
    @{ totalItemSizeBytes = $bytes; itemCount = $items }
} $mailboxRoot

$archives = Invoke-InventoryRead {
    @(Get-Mailbox -Archive -ResultSize Unlimited -ErrorAction Stop).Count
} $mailboxRoot
$inboxRules = Invoke-InventoryRead {
    [long]$total = 0
    foreach ($mailbox in $mailboxes.data.rows) {
        $total += @(Get-InboxRule -Mailbox (Get-RequiredIdentity $mailbox.Identity) -IncludeHidden -ResultSize Unlimited -ErrorAction Stop).Count
    }
    $total
} $mailboxRoot
$autoReplies = Invoke-InventoryRead {
    $total = 0
    foreach ($mailbox in $mailboxes.data.rows) {
        $settings = @(Get-MailboxAutoReplyConfiguration -Identity (Get-RequiredIdentity $mailbox.Identity) -ErrorAction Stop)
        if ($settings.Count -ne 1 -or $settings[0].AutoReplyState -notin 'Enabled', 'Scheduled', 'Disabled') {
            throw 'Incomplete reply state'
        }
        if ($settings[0].AutoReplyState -ne 'Disabled') { $total++ }
    }
    $total
} $mailboxRoot

function Measure-FullAccess {
    param($MailboxesToCheck)
    [long]$total = 0
    foreach ($mailbox in $MailboxesToCheck) {
        $entries = @(Get-MailboxPermission -Identity (Get-RequiredIdentity $mailbox.Identity) -ResultSize Unlimited -ErrorAction Stop)
        foreach ($entry in $entries) {
            if ($entry.IsInherited -isnot [bool] -or $entry.Deny -isnot [bool] -or
                -not $entry.User -or -not $entry.AccessRights) { throw 'Incomplete access entry' }
            if (-not $entry.IsInherited -and -not $entry.Deny -and $entry.User -notlike 'NT AUTHORITY\*' -and
                $entry.AccessRights -contains 'FullAccess') { $total++ }
        }
    }
    $total
}

$shared = Invoke-InventoryRead {
    $rows = @($mailboxes.data.rows | Where-Object {
        if (-not $_.RecipientTypeDetails) { throw 'Missing mailbox type' }
        $_.RecipientTypeDetails -eq 'SharedMailbox'
    })
    @{ rows = $rows; count = $rows.Count }
} $mailboxRoot
$sharedAccess = Invoke-InventoryRead { Measure-FullAccess $shared.data.rows } $shared
$fullAccess = Invoke-InventoryRead {
    $others = @($mailboxes.data.rows | Where-Object { $_.RecipientTypeDetails -ne 'SharedMailbox' })
    $sharedAccess.data + (Measure-FullAccess $others)
} $sharedAccess
# Exchange Server stores Send-As on the AD object.
$sendAs = Invoke-InventoryRead {
    [long]$total = 0
    foreach ($mailbox in $mailboxes.data.rows) {
        $entries = @(Get-ADPermission -Identity (Get-RequiredIdentity $mailbox.DistinguishedName) -ErrorAction Stop)
        foreach ($entry in $entries) {
            if ($entry.IsInherited -isnot [bool] -or $entry.Deny -isnot [bool] -or -not $entry.User) {
                throw 'Incomplete directory permission'
            }
            if (-not $entry.IsInherited -and -not $entry.Deny -and $entry.User -notlike 'NT AUTHORITY\*' -and
                $entry.ExtendedRights -contains 'Send-As') { $total++ }
        }
    }
    $total
} $mailboxRoot

$calendar = Invoke-InventoryRead {
    $calendarFolders = 0
    [long]$permissionCount = 0
    $levels = @{}
    foreach ($mailbox in $mailboxes.data.rows) {
        $folders = @(Get-MailboxFolderStatistics -Identity (Get-RequiredIdentity $mailbox.Identity) -FolderScope Calendar -ErrorAction Stop |
            Where-Object { $_.FolderType -eq 'Calendar' })
        if ($folders.Count -eq 0) { throw 'Missing calendar' }
        foreach ($folder in $folders) {
            $calendarFolders++
            $path = (Get-RequiredIdentity $folder.FolderPath).Replace('/', '\')
            $address = Get-RequiredIdentity $mailbox.PrimarySmtpAddress
            $permissions = @(Get-MailboxFolderPermission -Identity "$address`:$path" -ErrorAction Stop)
            $permissionCount += $permissions.Count
            foreach ($permission in $permissions) {
                if ($permission.User.DisplayName -ne 'Default') { continue }
                $level = [string]($permission.AccessRights -join ',')
                if ($level -notin 'None','AvailabilityOnly','LimitedDetails','Reviewer','Contributor','Author',
                    'NonEditingAuthor','PublishingAuthor','Editor','PublishingEditor','Owner') { $level = 'Other' }
                if (-not $levels.ContainsKey($level)) { $levels[$level] = 0 }
                $levels[$level]++
            }
        }
    }
    [ordered]@{
        calendarFolderCount = $calendarFolders
        permissionEntryCount = $permissionCount
        defaultAccessDistribution = @($levels.GetEnumerator() | Sort-Object Name | ForEach-Object {
            [ordered]@{ level = $_.Name; count = $_.Value }
        })
    }
} $mailboxRoot

$resources = Invoke-InventoryRead {
    $counts = [ordered]@{ resourceMailboxCount = 0; autoAcceptCount = 0; approvalRequiredCount = 0; conflictAllowedCount = 0 }
    foreach ($mailbox in $mailboxes.data.rows) {
        if (-not $mailbox.RecipientTypeDetails) { throw 'Missing mailbox type' }
        if ($mailbox.RecipientTypeDetails -notin 'RoomMailbox', 'EquipmentMailbox') { continue }
        $rows = @(Get-CalendarProcessing -Identity (Get-RequiredIdentity $mailbox.Identity) -ErrorAction Stop)
        if ($rows.Count -ne 1) { throw 'Missing resource policy' }
        $policy = $rows[0]
        if ($policy.AutomateProcessing -notin 'AutoAccept', 'AutoUpdate', 'None' -or
            $policy.AllBookInPolicy -isnot [bool] -or $policy.AllRequestInPolicy -isnot [bool] -or
            $policy.AllRequestOutOfPolicy -isnot [bool] -or $policy.AllowConflicts -isnot [bool]) {
            throw 'Incomplete resource policy'
        }
        $counts.resourceMailboxCount++
        if ($policy.AutomateProcessing -eq 'AutoAccept') { $counts.autoAcceptCount++ }
        if (-not $policy.AllBookInPolicy -or $policy.AllRequestInPolicy -or $policy.AllRequestOutOfPolicy) {
            $counts.approvalRequiredCount++
        }
        if ($policy.AllowConflicts) { $counts.conflictAllowedCount++ }
    }
    $counts
} $mailboxRoot
$memberships = Invoke-InventoryRead {
    [long]$total = 0
    foreach ($room in $roomLists.data.rows) {
        $total += @(Get-DistributionGroupMember -Identity (Get-RequiredIdentity $room.Identity) -ResultSize Unlimited -ErrorAction Stop).Count
    }
    $total
} $roomRoot

$certificates = Invoke-InventoryRead {
    $total = 0
    foreach ($server in $servers.data.rows) {
        $total += @(Get-ExchangeCertificate -Server (Get-RequiredIdentity $server.Name) -ErrorAction Stop).Count
    }
    $total
} $serverRoot
$queues = Invoke-InventoryRead {
    $total = 0
    foreach ($server in $servers.data.rows) {
        $total += @(Get-Queue -Server (Get-RequiredIdentity $server.Name) -ResultSize Unlimited -ErrorAction Stop).Count
    }
    $total
} $serverRoot

# Project numeric counters only. A failed read has null count even after partial output.
$counters = [ordered]@{
    exchangeSeCu1ServerCount = Get-InventoryCounter $versionInfo cu1
    totalItemSizeBytes = Get-InventoryCounter $sizing totalItemSizeBytes
    itemCount = Get-InventoryCounter $sizing itemCount
    archiveCount = Get-InventoryCounter $archives
    publicFolderCount = [ordered]@{ status = $folderRoot.status; count = $folderRoot.count }
    sharedMailboxCount = Get-InventoryCounter $shared count
    inboxRuleCount = Get-InventoryCounter $inboxRules
    explicitFullAccessGrantCount = Get-InventoryCounter $fullAccess
    explicitSendAsGrantCount = Get-InventoryCounter $sendAs
    transportRuleCount = [ordered]@{ status = $transportRoot.status; count = $transportRoot.count }
    sendConnectorCount = Get-InventoryCounter (Invoke-InventoryRead { @(Get-SendConnector -ErrorAction Stop).Count })
    receiveConnectorCount = Get-InventoryCounter (Invoke-InventoryRead { @(Get-ReceiveConnector -ErrorAction Stop).Count })
}

$sizedMailboxes = Invoke-InventoryRead { $mailboxRoot.count } @($counters.totalItemSizeBytes, $counters.itemCount)
$inventory = [ordered]@{
    schemaVersion = 'setjoin.exchange.a0.inventory/v1'
    roots = @($organizationRoot, $mailboxRoot, $roomRoot, $transportRoot, $complianceRoot, $serverRoot, $folderRoot)
    probes = @(
        New-InventoryProbe 'PROBE-CALENDAR-VISIBILITY' 'ROOT-MAILBOXES' (Get-InventoryCounter $calendar permissionEntryCount)
        New-InventoryProbe 'PROBE-MAILBOX-DELEGATION' 'ROOT-MAILBOXES' $counters.explicitFullAccessGrantCount
        New-InventoryProbe 'PROBE-RESOURCE-BOOKING' 'ROOT-MAILBOXES' (Get-InventoryCounter $resources resourceMailboxCount)
        New-InventoryProbe 'PROBE-ROOM-LISTS' 'ROOT-ROOM-LISTS' (Get-InventoryCounter $memberships)
        New-InventoryProbe 'PROBE-MIGRATION-SIZING' 'ROOT-MAILBOXES' (Get-InventoryCounter $sizedMailboxes)
        New-InventoryProbe 'PROBE-SHARED-MAILBOX' 'ROOT-MAILBOXES' (Get-InventoryCounter $sharedAccess)
        New-InventoryProbe 'PROBE-MAIL-FLOW-RULES' 'ROOT-TRANSPORT' $counters.transportRuleCount
        New-InventoryProbe 'PROBE-CONNECTORS' 'ROOT-TRANSPORT' $counters.sendConnectorCount
        New-InventoryProbe 'PROBE-ACCEPTED-DOMAINS' 'ROOT-TRANSPORT' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-AcceptedDomain -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-ADDRESS-POLICIES' 'ROOT-ORGANIZATION' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-EmailAddressPolicy -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-DISTRIBUTION-GROUPS' 'ROOT-ROOM-LISTS' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-DynamicDistributionGroup -ResultSize Unlimited -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-ADDRESS-LISTS' 'ROOT-ORGANIZATION' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-AddressList -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-INBOX-RULES' 'ROOT-MAILBOXES' $counters.inboxRuleCount
        New-InventoryProbe 'PROBE-AUTO-REPLIES' 'ROOT-MAILBOXES' (Get-InventoryCounter $autoReplies)
        New-InventoryProbe 'PROBE-ARCHIVE' 'ROOT-MAILBOXES' $counters.archiveCount
        New-InventoryProbe 'PROBE-RETENTION' 'ROOT-COMPLIANCE' $complianceRoot
        New-InventoryProbe 'PROBE-EDISCOVERY' 'ROOT-COMPLIANCE' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-ComplianceSearch -ResultSize Unlimited -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-JOURNALING' 'ROOT-COMPLIANCE' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-JournalRule -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-MAILBOX-AUDIT' 'ROOT-MAILBOXES' (Get-InventoryCounter (Invoke-InventoryRead {
            if (@(Get-AdminAuditLogConfig -ErrorAction Stop).Count -ne 1) { throw 'Missing audit configuration' }
            1
        }))
        New-InventoryProbe 'PROBE-DLP' 'ROOT-COMPLIANCE' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-DlpPolicy -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-ANTISPAM' 'ROOT-TRANSPORT' (Get-InventoryCounter (Invoke-InventoryRead {
            if (@(Get-ContentFilterConfig -ErrorAction Stop).Count -ne 1) { throw 'Missing content filter configuration' }
            1
        }))
        New-InventoryProbe 'PROBE-MOBILE' 'ROOT-MAILBOXES' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-ActiveSyncMailboxPolicy -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-PUBLIC-FOLDERS' 'ROOT-PUBLIC-FOLDERS' $counters.publicFolderCount
        New-InventoryProbe 'PROBE-FEDERATION' 'ROOT-ORGANIZATION' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-OrganizationRelationship -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-HYBRID' 'ROOT-ORGANIZATION' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-HybridConfiguration -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-CLIENT-PROTOCOLS' 'ROOT-MAILBOXES' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-CASMailbox -ResultSize Unlimited -ErrorAction Stop).Count
        } $mailboxRoot))
        New-InventoryProbe 'PROBE-CERTIFICATES' 'ROOT-INFRASTRUCTURE' (Get-InventoryCounter $certificates)
        New-InventoryProbe 'PROBE-DATABASE-HA' 'ROOT-INFRASTRUCTURE' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-DatabaseAvailabilityGroup -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-QUOTAS' 'ROOT-MAILBOXES' (Get-InventoryCounter (Invoke-InventoryRead {
            if (@(Get-TransportConfig -ErrorAction Stop).Count -ne 1) { throw 'Missing transport configuration' }
            1
        }))
        New-InventoryProbe 'PROBE-RBAC' 'ROOT-ORGANIZATION' (Get-InventoryCounter (Invoke-InventoryRead {
            @(Get-RoleGroup -ResultSize Unlimited -ErrorAction Stop).Count
        }))
        New-InventoryProbe 'PROBE-OPERATIONS' 'ROOT-INFRASTRUCTURE' (Get-InventoryCounter $queues)
    )
    counters = $counters
}

$topologyFacts = [ordered]@{
    serverCount = $serverRoot.count
    serverSignatures = $serverFacts
    organizationConfigReadable = $organization.status -eq 'observed'
    inventory = $inventory
}
$delegationFacts = [ordered]@{
    mailboxCount = $mailboxRoot.count
    explicitFullAccessGrantCount = $counters.explicitFullAccessGrantCount.count
    explicitSendAsGrantCount = $counters.explicitSendAsGrantCount.count
}
$calendarFacts = [ordered]@{}
if ($calendar.status -eq 'observed') { $calendarFacts = $calendar.data }
$resourceFacts = [ordered]@{}
if ($resources.status -eq 'observed') { $resourceFacts = $resources.data }
$resourceFacts.roomListCount = $roomRoot.count
$resourceFacts.roomListMembershipCount = (Get-InventoryCounter $memberships).count

$inventoryResults = $inventory.roots + $inventory.probes + @($counters.Values)
$artifact = [ordered]@{
    schemaVersion = 'setjoin.exchange.a0.input/v0'
    artifactKind = 'assessment-input'
    collectorVersion = 'a0-v0'
    registryDigest = $registryDigest
    collectedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    source = [ordered]@{
        organization = $OrganizationLabel
        topology = $Topology
        builds = $builds
    }
    probes = @(
        New-A0Probe 'EX-A0-TOPOLOGY' $topologyFacts $inventoryResults
        New-A0Probe 'EX-A0-MAILBOX-DELEGATION' $delegationFacts @($mailboxRoot, $fullAccess, $sendAs)
        New-A0Probe 'EX-A0-CALENDAR-VISIBILITY' $calendarFacts @($calendar)
        New-A0Probe 'EX-A0-RESOURCE-BOOKING' $resourceFacts @($resources, $roomRoot, $memberships)
    )
}

$outputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputFile))
$json = ($artifact | ConvertTo-Json -Depth 12 -Compress) + "`n"
$bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
$stream = [IO.File]::Open($outputFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
Write-Output 'A0/v0 read-only collector output written. Review inventory statuses before use.'
Write-Output 'This artifact is local concierge evidence and cannot be imported as a product assessment.'

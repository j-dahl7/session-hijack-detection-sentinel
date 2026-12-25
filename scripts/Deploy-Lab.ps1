#Requires -Version 7.4

<#
.SYNOPSIS
    Deploys the Infostealer Session Hijacking Detection Lab.

.DESCRIPTION
    Deploys detection resources to an existing Microsoft Sentinel workspace:
    1. Verifies Entra ID diagnostic settings (SigninLogs, NonInteractiveUserSignInLogs)
    2. Sentinel analytics rules (5 scheduled rules for session hijacking detection),
       created disabled unless -EnableRules is supplied
    3. Sentinel workbook (Session Hijack Threat Dashboard)
    4. Points to the optional session-hijacking telemetry helper

.PARAMETER ResourceGroup
    Resource group containing the Sentinel workspace.

.PARAMETER WorkspaceName
    Name of the Log Analytics workspace with Sentinel enabled.

.PARAMETER SkipDiagnostics
    Skip verifying Entra ID diagnostic settings.

.PARAMETER SkipSentinel
    Skip deploying analytics rules and workbook.

.PARAMETER EnableRules
    Create or update the five analytics rules enabled. Without this switch the
    rules are created or updated disabled, so they do not run, raise alerts, or
    create incidents until an operator has reviewed the queries. A later run
    without this switch sets the lab's rules back to disabled. Not valid with
    -Destroy or -SkipSentinel. Alias: -EnableSentinelRules.

.PARAMETER Destroy
    Tear down all lab resources (analytics rules and workbook).

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab"
    Deploy the five detection rules disabled, plus the workbook, to an existing Sentinel workspace.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab" -EnableRules
    After reviewing the queries, redeploy with the five analytics rules enabled.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab" -Destroy
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$ResourceGroup,

    [Parameter(Mandatory)]
    [string]$WorkspaceName,

    [Parameter()]
    [switch]$SkipDiagnostics,

    [Parameter()]
    [switch]$SkipSentinel,

    [Parameter()]
    [Alias('EnableSentinelRules')]
    [switch]$EnableRules,

    [Parameter()]
    [switch]$Destroy
)

$ErrorActionPreference = 'Stop'
$confirmed = [Collections.Generic.List[string]]::new()
$declined = [Collections.Generic.List[string]]::new()
function Assert-CompleteSentinelChanges {
    param([string]$Operation)
    if ($WhatIfPreference) { return }
    Write-Host "$Operation confirmed ($($confirmed.Count)) $($confirmed -join ', ')"
    if ($declined.Count) {
        $effect = if ($Operation -eq 'Cleanup') { 'still present' } else { 'unchanged' }
        throw "Partial $Operation. Skipped ($($declined.Count)), $effect - $($declined -join ', '). Inspect these resources before rerunning."
    }
}

$PSNativeCommandUseErrorActionPreference = $true
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LabRoot = Split-Path -Parent $ScriptDir
. (Join-Path $ScriptDir 'Invoke-AzChecked.ps1')
$LabOwnerMarker = 'nine-lives-zero-trust:session-hijack-detection-sentinel'
$LabRuleNames = @(
    "LAB - Token Replay from New Device or IP",
    "LAB - Impossible Travel on Token Refresh",
    "LAB - Anomalous Non-Interactive Sign-in Surge",
    "LAB - Browser or OS Mismatch in Same Session",
    "LAB - Revoked Grant Followed by New-IP Authentication"
)
$LegacyRuleNames = @('LAB - CAE Revocation Followed by New Location Auth')
$LabWorkbookTitle = 'Session Hijack Threat Dashboard'

if ($EnableRules -and ($Destroy -or $SkipSentinel)) {
    throw '-EnableRules applies only to a deployment that writes the analytics rules and cannot be combined with -Destroy or -SkipSentinel.'
}
# Safe default: the analytics rules are created or updated disabled. They run,
# raise alerts, and create incidents only after an explicit -EnableRules.
$RulesEnabled = [bool]$EnableRules
$ruleStateWord = if ($RulesEnabled) { 'enabled' } else { 'disabled' }

function Get-LabResourceGuid {
    param([Parameter(Mandatory)][string]$ResourceKey)

    $hash = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes("$workspaceId|$LabOwnerMarker|$ResourceKey")
    )
    return [guid]::new([byte[]]$hash[0..15]).ToString()
}

function Get-ArmOrigin {
    $origin = $null
    $originUrl = Invoke-AzChecked cloud show --query endpoints.resourceManager --output tsv
    if (-not [uri]::TryCreate($originUrl, [System.UriKind]::Absolute, [ref]$origin) -or
        $origin.Scheme -ne 'https' -or $origin.Port -ne 443 -or
        $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/') {
        throw 'Alert-rule pagination requires a valid HTTPS resource-manager origin from the active Azure cloud.'
    }
    return $origin
}

function Get-AllLabAlertRules {
    param([Parameter(Mandatory)][string]$WorkspaceId)

    # Read the entire collection before treating an ID or name as absent.
    # Continuations may change the query, never the ARM origin or workspace.
    $origin = Get-ArmOrigin
    $initial = [uri]::new($origin, "$WorkspaceId/providers/Microsoft.SecurityInsights/alertRules?api-version=2024-03-01")
    $nextUrl = $initial.AbsoluteUri
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $resourceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $rules = [System.Collections.Generic.List[object]]::new()
    $pageCount = 0

    while ($nextUrl) {
        $pageCount++
        if ($pageCount -gt 100) {
            throw 'Alert-rule pagination exceeded 100 pages; refusing an incomplete inventory.'
        }
        $pageUri = $null
        if (-not [uri]::TryCreate($initial, $nextUrl, [ref]$pageUri) -or
            $pageUri.Scheme -ne 'https' -or $pageUri.Host -ne $origin.Host -or
            $pageUri.Port -ne 443 -or $pageUri.UserInfo -or $pageUri.Fragment -or
            $pageUri.AbsolutePath -ine $initial.AbsolutePath) {
            throw 'Alert-rule pagination left the trusted ARM collection; refusing the continuation.'
        }
        if (-not $visited.Add($pageUri.AbsoluteUri)) {
            throw 'Alert-rule pagination repeated a page; refusing an incomplete inventory.'
        }

        $page = Invoke-AzChecked rest --method GET --url $pageUri.AbsoluteUri | ConvertFrom-Json
        if (-not $page -or $page.value -isnot [array]) {
            throw 'Alert-rule pagination returned an invalid value array; refusing an incomplete inventory.'
        }
        foreach ($rule in $page.value) {
            if (-not $rule -or $rule.name -isnot [string] -or
                [string]::IsNullOrWhiteSpace($rule.name) -or -not $resourceIds.Add($rule.name)) {
                throw 'Alert-rule pagination returned a missing or duplicate resource ID; refusing an ambiguous inventory.'
            }
            $rules.Add($rule)
        }
        if ($null -ne $page.nextLink -and $page.nextLink -isnot [string]) {
            throw 'Alert-rule pagination returned an invalid nextLink; refusing the continuation.'
        }
        $nextUrl = $page.nextLink
    }

    return $rules.ToArray()
}

Write-Host "`n=== Infostealer Session Hijacking Detection Lab ===" -ForegroundColor Cyan
Write-Host "Resource Group: $ResourceGroup"
Write-Host "Workspace:      $WorkspaceName"
if (-not $Destroy -and -not $SkipSentinel) {
    Write-Host "Rule state:     $(if ($RulesEnabled) { 'ENABLED by -EnableRules' } else { 'DISABLED (safe default; add -EnableRules to enable)' })"
}
Write-Host ""

# --- [0/7] Pre-flight ---
Write-Host "[0/7] Verifying prerequisites..." -ForegroundColor Yellow
$workspace = Invoke-AzChecked monitor log-analytics workspace show `
    --resource-group $ResourceGroup `
    --workspace-name $WorkspaceName | ConvertFrom-Json

if (-not $workspace) {
    Write-Error "Workspace '$WorkspaceName' not found in resource group '$ResourceGroup'"
}

$workspaceId = $workspace.id
if ($workspaceId -isnot [string] -or $workspaceId -notmatch '^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/%?#]+/providers/Microsoft[.]OperationalInsights/workspaces/[A-Za-z0-9-]+$') {
    throw 'Workspace response did not contain a canonical workspace resource ID.'
}
$labArmOrigin = Get-ArmOrigin
$customerId = $workspace.customerId
$subscriptionId = ($workspaceId -split '/')[2]
Write-Host "  Workspace ID: $customerId" -ForegroundColor DarkGray

$sentinel = Invoke-AzChecked rest --method GET `
    --url "$workspaceId/providers/Microsoft.SecurityInsights/onboardingStates?api-version=2024-03-01" `
    | ConvertFrom-Json

if (-not $sentinel.value) {
    Write-Error "Microsoft Sentinel is not enabled on workspace '$WorkspaceName'"
}
Write-Host "  Sentinel: Enabled" -ForegroundColor Green

# --- Destroy mode ---
if ($Destroy) {
    Write-Host "`nDestroying lab resources..." -ForegroundColor Red

    $existingRules = @(Get-AllLabAlertRules -WorkspaceId $workspaceId)
    $ownedRules = @()

    foreach ($labRuleName in @($LabRuleNames + $LegacyRuleNames)) {
        $expectedRuleId = Get-LabResourceGuid -ResourceKey "rule:$labRuleName"
        $existingRule = $existingRules |
            Where-Object { $_.name -eq $expectedRuleId } |
            Select-Object -First 1
        if ($existingRule) {
            $ownedRule = $existingRule.properties.displayName -eq $labRuleName -and
                $existingRule.properties.description -like "*$LabOwnerMarker*"
            if (-not $ownedRule) {
                throw "Refusing to delete analytics rule '$expectedRuleId': ownership marker or display name does not match this lab."
            }
            $ownedRules += @{ Name = $labRuleName; Id = $expectedRuleId }
        }
        elseif (@($existingRules | Where-Object { $_.properties.displayName -eq $labRuleName }).Count) {
            Write-Warning "A rule named '$labRuleName' has a different ID. It is outside this lab's ownership proof and needs manual review; it will not be deleted."
        }
    }

    function Get-CleanupWorkbooks {
        $inventory = Invoke-AzChecked resource list --subscription $subscriptionId `
            --resource-group $ResourceGroup `
            --resource-type Microsoft.Insights/workbooks `
            | ConvertFrom-Json -NoEnumerate
        if ($inventory -isnot [array]) { throw 'Incomplete workbook inventory. Check ownership manually.' }
        foreach ($item in $inventory) {
            if ($item.name -isnot [string] -or [string]::IsNullOrWhiteSpace($item.name)) {
                throw 'Missing workbook name. Check ownership manually.'
            }
            $item
        }
    }
    $existingWorkbooks = @(Get-CleanupWorkbooks)
    $expectedWorkbookId = Get-LabResourceGuid -ResourceKey 'workbook'
    $labWorkbook = $existingWorkbooks | Where-Object { $_.name -eq $expectedWorkbookId } | Select-Object -First 1
    if ($labWorkbook) {
        $ownedWorkbook = $labWorkbook.tags.'hidden-title' -eq $LabWorkbookTitle -and
            $labWorkbook.tags.'nlzt-owner' -eq $LabOwnerMarker
        if (-not $ownedWorkbook) {
            throw "Refusing to delete workbook '$expectedWorkbookId': ownership tags do not match this lab."
        }
    }

    # Display the complete verified scope before prompting, including legacy IDs.
    Write-Host "Subscription $subscriptionId | Workspace $workspaceId"
    Write-Host "Verified ownership marker $LabOwnerMarker"
    foreach ($ownedRule in $ownedRules) {
        Write-Host "Rule $($ownedRule.Id) | $($ownedRule.Name) | ownership verified"
    }
    if ($labWorkbook) {
        $expectedWorkbookResource = "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/workbooks/$expectedWorkbookId"
        if ($labWorkbook.id -ne $expectedWorkbookResource) { throw 'Refusing to delete workbook outside verified scope.' }
        Write-Host "Workbook $expectedWorkbookId | $LabWorkbookTitle | ownership verified"
    }

    foreach ($ownedRule in $ownedRules) {
        if ($PSCmdlet.ShouldProcess($ownedRule.Name, 'Delete owned Sentinel analytics rule')) {
            $fresh = Get-AllLabAlertRules -WorkspaceId $workspaceId | Where-Object name -eq $ownedRule.Id
            if (-not $fresh -or $fresh.properties.displayName -ne $ownedRule.Name -or
                $fresh.properties.description -notlike "*$LabOwnerMarker*") {
                throw 'Rule ownership changed after review. Cleanup stopped.'
            }
            Write-Host "  Deleting rule: $($ownedRule.Name)"
            Invoke-AzChecked rest --method DELETE `
                --url "$workspaceId/providers/Microsoft.SecurityInsights/alertRules/$($ownedRule.Id)?api-version=2024-03-01" `
                | Out-Null
            if (Get-AllLabAlertRules -WorkspaceId $workspaceId | Where-Object name -eq $ownedRule.Id) {
                throw 'Rule deletion is pending or failed. Verify the remaining inventory before retrying.'
            }
            Write-Host "    Deleted" -ForegroundColor Green
            $confirmed.Add($ownedRule.Name)
        } elseif (-not $WhatIfPreference) {
            $declined.Add($ownedRule.Name)
        }
    }
    if ($labWorkbook) {
        if ($PSCmdlet.ShouldProcess($LabWorkbookTitle, 'Delete owned Sentinel workbook')) {
            $fresh = @(Get-CleanupWorkbooks | Where-Object name -eq $expectedWorkbookId)
            if ($fresh.Count -ne 1 -or $fresh[0].id -ne $expectedWorkbookResource -or
                $fresh[0].tags.'hidden-title' -ne $LabWorkbookTitle -or $fresh[0].tags.'nlzt-owner' -ne $LabOwnerMarker) {
                throw 'Workbook ownership changed after review. Cleanup stopped.'
            }
            Write-Host "  Deleting workbook: $LabWorkbookTitle"
            Invoke-AzChecked rest --method DELETE `
                --url "$($labWorkbook.id)?api-version=2022-04-01" `
                | Out-Null
            if (Get-CleanupWorkbooks | Where-Object name -eq $expectedWorkbookId) {
                throw 'Workbook deletion is pending or failed. Verify the remaining inventory before retrying.'
            }
            Write-Host "    Deleted" -ForegroundColor Green
            $confirmed.Add($LabWorkbookTitle)
        } elseif (-not $WhatIfPreference) {
            $declined.Add($LabWorkbookTitle)
        }
    }

    Assert-CompleteSentinelChanges -Operation 'Cleanup'
    if ($WhatIfPreference) {
        Write-Host "`nCleanup preview complete; no resources were deleted." -ForegroundColor Yellow
    }
    else {
        Write-Host "`nLab resources destroyed." -ForegroundColor Green
    }
    return
}

# --- [1/7] Verify diagnostic settings ---
if (-not $SkipDiagnostics) {
    Write-Host "`n[1/7] Verifying Entra ID diagnostic settings..." -ForegroundColor Yellow

    $diagSettings = Invoke-AzChecked rest --method GET `
        --url "$($labArmOrigin.AbsoluteUri.TrimEnd('/'))/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview" `
        | ConvertFrom-Json

    $requiredCategories = @("SignInLogs", "NonInteractiveUserSignInLogs")
    $missingCategories = @()

    foreach ($cat in $requiredCategories) {
        $found = $false
        foreach ($setting in @($diagSettings.value)) {
            $enabledLogs = @($setting.properties.logs | Where-Object { $_.enabled -eq $true })
            if ($enabledLogs.category -contains $cat) {
                $targetWs = $setting.properties.workspaceId
                if ($targetWs -is [string] -and $targetWs.TrimEnd('/') -ieq $workspaceId.TrimEnd('/')) {
                    $found = $true
                    break
                }
            }
        }
        if ($found) {
            Write-Host "  $cat : Enabled -> $WorkspaceName" -ForegroundColor Green
        } else {
            $missingCategories += $cat
            Write-Host "  $cat : NOT FOUND" -ForegroundColor Red
        }
    }

    if ($missingCategories.Count -gt 0) {
        Write-Host ""
        Write-Host "  WARNING: Missing diagnostic categories: $($missingCategories -join ', ')" -ForegroundColor Yellow
        Write-Host "  Enable them in Entra admin center > Monitoring > Diagnostic settings." -ForegroundColor Yellow
        Write-Host "  Continuing deployment — rules will deploy but may not fire until logs are flowing." -ForegroundColor Yellow
        Write-Host ""
    }
} else {
    Write-Host "`n[1/7] Skipping diagnostic settings check (-SkipDiagnostics)" -ForegroundColor DarkGray
}

# Query support must be present before any resource write; never install it implicitly.
$extensions = @(Invoke-AzChecked extension list --output json | ConvertFrom-Json)
if (@($extensions | Where-Object { $_.name -eq 'log-analytics' }).Count -ne 1) {
    throw 'Install the query prerequisite explicitly: az extension add --name log-analytics'
}

# --- [2/7] Data verification ---
Write-Host "`n[2/7] Verifying sign-in data in workspace..." -ForegroundColor Yellow

$signinCheck = Invoke-AzChecked monitor log-analytics query `
    --workspace $customerId `
    --analytics-query "SigninLogs | take 1 | project TimeGenerated" `
    | ConvertFrom-Json

if ($signinCheck.Count -gt 0 -and $signinCheck[0].TimeGenerated) {
    Write-Host "  SigninLogs: Data present" -ForegroundColor Green
} else {
    Write-Host "  SigninLogs: No data found (may take 15-30 min after enabling diagnostics)" -ForegroundColor Yellow
}

$nonInteractiveCheck = Invoke-AzChecked monitor log-analytics query `
    --workspace $customerId `
    --analytics-query "AADNonInteractiveUserSignInLogs | take 1 | project TimeGenerated" `
    | ConvertFrom-Json

if ($nonInteractiveCheck.Count -gt 0 -and $nonInteractiveCheck[0].TimeGenerated) {
    Write-Host "  AADNonInteractiveUserSignInLogs: Data present" -ForegroundColor Green
} else {
    Write-Host "  AADNonInteractiveUserSignInLogs: No data found" -ForegroundColor Yellow
}

if ($SkipSentinel) {
    Write-Host "`nSkipping Sentinel deployment (-SkipSentinel)" -ForegroundColor DarkGray
    return
}

# --- [3/7] Deploy Analytics Rules ---
Write-Host "`n[3/7] Deploying Sentinel analytics rules..." -ForegroundColor Yellow

$rules = @(
    @{
        displayName = "LAB - Token Replay from New Device or IP"
        description = "Flags a user, device and IP combination absent from the preceding 13-day comparison period. Review expected changes of network or device."
        severity    = "Medium"
        query       = @"
let LookbackPeriod = 14d;
let DetectionWindow = 1d;
let MinUnfamiliarEvents = 1;
let KnownUserFootprint = AADNonInteractiveUserSignInLogs
    | where TimeGenerated between (ago(LookbackPeriod) .. ago(DetectionWindow))
    | where ResultType == "0"
| where isnotempty(UserId)
    | extend DeviceId = tostring(parse_json(DeviceDetail).deviceId)
    | summarize by UserId, IPAddress, DeviceId
    | extend Known = true;
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(DetectionWindow)
| where ResultType == "0"
| where isnotempty(UserId)
| where isnotempty(UserPrincipalName)
| extend DeviceId = tostring(parse_json(DeviceDetail).deviceId)
| extend OS = tostring(parse_json(DeviceDetail).operatingSystem)
| extend Browser = tostring(parse_json(DeviceDetail).browser)
| extend ArrivalTime = coalesce(ingestion_time(), TimeGenerated)
| join kind=leftouter (KnownUserFootprint)
    on UserId, IPAddress, DeviceId
| extend IsUnfamiliar = isnull(Known)
| summarize LatestEvidence = maxif(ArrivalTime, IsUnfamiliar), UnfamiliarEvents = countif(IsUnfamiliar), NewIPCount = dcountif(IPAddress, IsUnfamiliar), IPs = make_set_if(IPAddress, IsUnfamiliar, 10), Apps = make_set_if(AppDisplayName, IsUnfamiliar, 10), OS_Set = make_set_if(OS, IsUnfamiliar, 5), Browser_Set = make_set_if(Browser, IsUnfamiliar, 5), EventCount = count() by UserId, UserPrincipalName, bin(TimeGenerated, 1h)
| where UnfamiliarEvents >= MinUnfamiliarEvents
| where LatestEvidence > ago(2h)
| project TimeGenerated, UserId, UserPrincipalName, UnfamiliarEvents, NewIPCount, IPs, Apps, OS_Set, Browser_Set, EventCount
"@
        # LookbackPeriod is 14d, so the rule must be able to see 14 days. Under the
        # default P1D the KnownUserFootprint subquery resolves to an empty set, the
        # leftouter join leaves Known null on every row, and IsUnfamiliar becomes
        # true for every sign-in - the rule alerts on all normal traffic.
        queryPeriod    = "P14D"
        tactics        = @("CredentialAccess", "LateralMovement")
        techniques     = @("T1539", "T1550")
    },
    @{
        displayName = "LAB - Impossible Travel on Token Refresh"
        description = "Detects consecutive non-interactive sign-ins exceeding 500 km/h. Legitimate flights, VPN egress, and GeoIP error require analyst context and tenant tuning."
        severity    = "High"
        query       = @"
let SpeedThresholdKmH = 500;
let MinDistanceKm = 100;
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1d)
| where ResultType == "0"
| where isnotempty(UserId)
| extend LocDetails = parse_json(tostring(LocationDetails))
| extend Lat = toreal(LocDetails.geoCoordinates.latitude)
| extend Lon = toreal(LocDetails.geoCoordinates.longitude)
| extend City = tostring(LocDetails.city)
| extend Country = tostring(LocDetails.countryOrRegion)
| where isnotnull(Lat) and isnotnull(Lon)
// Order by the sign-in time. Microsoft Entra says TimeGenerated on a sign-in record might not match the time of the sign-in.
| extend ArrivalTime = coalesce(ingestion_time(), TimeGenerated), EventTime = coalesce(CreatedDateTime, TimeGenerated)
| sort by UserId asc, EventTime asc
| extend PrevLat = prev(Lat, 1), PrevLon = prev(Lon, 1), PrevTime = prev(EventTime, 1), PrevUser = prev(UserId, 1), PrevArrivalTime = prev(ArrivalTime, 1), PrevCity = prev(City, 1), PrevCountry = prev(Country, 1)
| where UserId == PrevUser
| where max_of(ArrivalTime, PrevArrivalTime) > ago(2h)
| extend TimeDeltaHours = (EventTime - PrevTime) / 1h
| where TimeDeltaHours >= 0
| extend DistanceKm = geo_distance_2points(Lon, Lat, PrevLon, PrevLat) / 1000.0
| extend Simultaneous = TimeDeltaHours == 0
| extend SpeedKmH = iff(Simultaneous, real(null), DistanceKm / TimeDeltaHours)
| where (Simultaneous or SpeedKmH > SpeedThresholdKmH) and DistanceKm > MinDistanceKm
| project TimeGenerated, PrevTime, EventTime, UserId, UserPrincipalName, FromCity = PrevCity, FromCountry = PrevCountry, ToCity = City, ToCountry = Country, DistanceKm = round(DistanceKm, 0), Simultaneous, TimeDeltaMinutes = round(TimeDeltaHours * 60, 1), SpeedKmH = round(SpeedKmH, 0), AppDisplayName, IPAddress
"@
        tactics        = @("CredentialAccess", "InitialAccess")
        techniques     = @("T1539")
    },
    @{
        displayName = "LAB - Anomalous Non-Interactive Sign-in Surge"
        description = "Flags over 20 successful non-interactive sign-ins in one hour above three times the preceding 167-hour average. With no history only the absolute threshold applies."
        severity    = "Medium"
        query       = @"
let BaselinePeriod = 7d;
let DetectionWindow = 1h;
let SpikeMultiplier = 3;
let MinAbsoluteThreshold = 20;
let BaselineHours = (BaselinePeriod - DetectionWindow) / 1h;
// Revisit one-hour windows ending every 30 minutes over the last two hours.
// Each window excludes its starting instant and includes its ending instant.
let Candidates = materialize(
    AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(3h) and TimeGenerated <= now()
    | where ResultType == "0" and isnotempty(UserId)
    | extend ArrivalTime = coalesce(ingestion_time(), TimeGenerated)
    | extend WindowEnd = range(ago(2h), now(), 30m)
    | mv-expand WindowEnd to typeof(datetime)
    | where TimeGenerated > WindowEnd - DetectionWindow and TimeGenerated <= WindowEnd
    | summarize LatestEvidence = max(ArrivalTime), CurrentCount = count(), UserPrincipalName = take_any(UserPrincipalName), DistinctApps = dcount(AppDisplayName), Apps = make_set(AppDisplayName, 15), DistinctIPs = dcount(IPAddress), IPs = make_set(IPAddress, 10) by UserId, WindowEnd
    | where LatestEvidence > ago(2h) and CurrentCount > MinAbsoluteThreshold
);
// Eight days of source data cover a full seven-day span for every older window.
let Baseline = AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(8d)
    | where ResultType == "0" and isnotempty(UserId)
    | project UserId, TimeGenerated
    | join kind=inner (Candidates | project UserId, WindowEnd) on UserId
    | where TimeGenerated > WindowEnd - BaselinePeriod and TimeGenerated <= WindowEnd - DetectionWindow
    | summarize BaselineHourlyAvg = count() / BaselineHours by UserId, WindowEnd;
Candidates
| join kind=leftouter (Baseline) on UserId, WindowEnd
| extend HasBaseline = isnotnull(BaselineHourlyAvg), BaselineHourlyAvg = coalesce(BaselineHourlyAvg, 0.0)
| where CurrentCount > BaselineHourlyAvg * SpikeMultiplier and CurrentCount > MinAbsoluteThreshold
| extend SpikeRatio = iff(HasBaseline, round(CurrentCount / BaselineHourlyAvg, 1), real(null))
| summarize arg_max(WindowEnd, *) by UserId
| project TimeGenerated = WindowEnd, UserId, UserPrincipalName, CurrentCount, HasBaseline, BaselineHourlyAvg = round(BaselineHourlyAvg, 1), SpikeRatio, DistinctApps, Apps, DistinctIPs, IPs
"@
        queryPeriod    = "P8D"
        tactics        = @("CredentialAccess", "LateralMovement")
        techniques     = @("T1539", "T1550")
    },
    @{
        displayName = "LAB - Browser or OS Mismatch in Same Session"
        description = "Detects 3+ distinct browser/OS fingerprints for the same recorded Entra session in a rolling four-hour window. Rows without SessionId are excluded."
        severity    = "Medium"
        query       = @"
let FingerprintThreshold = 3;
let TimeWindowHours = 4h;
let SessionRows = AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(1d) and TimeGenerated <= now()
    | where ResultType == "0"
    | where isnotempty(UserId)
    | where isnotempty(UserPrincipalName) and isnotempty(SessionId)
    | extend OS = tostring(parse_json(DeviceDetail).operatingSystem)
    | extend Browser = tostring(parse_json(DeviceDetail).browser)
    | where isnotempty(OS) and isnotempty(Browser)
    | extend Fingerprint = strcat(OS, "|", Browser)
    | extend ArrivalTime = coalesce(ingestion_time(), TimeGenerated)
    | project TimeGenerated, UserId, UserPrincipalName, SessionId, Fingerprint, IPAddress, AppDisplayName, ArrivalTime;
// Restrict the rolling comparison to active sessions that can meet the threshold.
let ActiveSessions = SessionRows
    | summarize LastArrival = max(ArrivalTime), FingerprintCount = dcount(Fingerprint) by UserId, SessionId
    | where LastArrival > ago(2h) and FingerprintCount >= FingerprintThreshold;
let Candidates = materialize(SessionRows | join kind=leftsemi (ActiveSessions) on UserId, SessionId);
// A distinct end per timestamp avoids repeating tied anchors. Each event
// belongs only to its own or the next four-hour bucket of possible ends.
let Ends = Candidates
    | distinct UserId, SessionId, WindowEnd = TimeGenerated
    | extend Bucket = bin(WindowEnd, TimeWindowHours);
Ends
| join kind=inner (
    Candidates
    | extend Bucket = pack_array(bin(TimeGenerated, TimeWindowHours), bin(TimeGenerated, TimeWindowHours) + TimeWindowHours)
    | mv-expand Bucket to typeof(datetime)
) on UserId, SessionId, Bucket
| where TimeGenerated > WindowEnd - TimeWindowHours and TimeGenerated <= WindowEnd
| summarize LatestEvidence = max(ArrivalTime), UserPrincipalName = take_any(UserPrincipalName), DistinctFingerprints = dcount(Fingerprint), Fingerprints = make_set(Fingerprint, 10), DistinctIPs = dcount(IPAddress), IPs = make_set(IPAddress, 10), Apps = make_set(AppDisplayName, 10), EventCount = count() by UserId, SessionId, WindowEnd
| where DistinctFingerprints >= FingerprintThreshold
| where LatestEvidence > ago(2h)
| summarize arg_max(WindowEnd, *) by UserId, SessionId
| project TimeGenerated = WindowEnd, UserId, UserPrincipalName, SessionId, DistinctFingerprints, Fingerprints, DistinctIPs, IPs, Apps, EventCount
"@
        tactics        = @("DefenseEvasion", "CredentialAccess")
        techniques     = @("T1539", "T1550")
    },
    @{
        displayName = "LAB - Revoked Grant Followed by New-IP Authentication"
        description = "Detects Microsoft Entra error 50173 followed by successful authentication for the same immutable user ID from a different IP within 30 minutes. This is a triage lead, not proof of token theft or CAE enforcement."
        severity    = "Medium"
        query       = @"
let CorrelationWindow = 30m;
let RevokedGrants = union withsource=RevocationTable isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(1d)
    | where tostring(ResultType) == "50173"
    | where isnotempty(UserId) and isnotempty(IPAddress)
    | project RevocationArrival = coalesce(ingestion_time(), TimeGenerated), RevocationTime = coalesce(CreatedDateTime, TimeGenerated), UserId, RevokedUPN = UserPrincipalName, RevokedIP = IPAddress, RevocationTable;
let SuccessfulAuth = union withsource=AuthTable isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(1d)
    | where tostring(ResultType) == "0"
    | where isnotempty(UserId) and isnotempty(IPAddress)
    | project AuthArrival = coalesce(ingestion_time(), TimeGenerated), AuthTime = coalesce(CreatedDateTime, TimeGenerated), UserId, AuthUPN = UserPrincipalName, AuthIP = IPAddress, AppDisplayName, AuthTable;
RevokedGrants
| join kind=inner (SuccessfulAuth) on UserId
| where AuthTime > RevocationTime and AuthTime <= RevocationTime + CorrelationWindow
| where RevokedIP != AuthIP
| where max_of(RevocationArrival, AuthArrival) > ago(2h)
| project TimeGenerated = RevocationTime, RevocationTime, AuthTime, UserId, UserPrincipalName = coalesce(AuthUPN, RevokedUPN), RevokedIP, AuthIP, AppDisplayName, RevocationTable, AuthTable, TimeDelta = AuthTime - RevocationTime
"@
        tactics        = @("CredentialAccess", "Persistence", "LateralMovement")
        techniques     = @("T1539", "T1550")
    }
)

$existingRules = @(Get-AllLabAlertRules -WorkspaceId $workspaceId)
foreach ($legacyName in $LegacyRuleNames) {
    $legacyId = Get-LabResourceGuid -ResourceKey "rule:$legacyName"
    if (@($existingRules | Where-Object { $_.name -eq $legacyId -or $_.properties.displayName -eq $legacyName }).Count) {
        throw "Legacy rule '$legacyName' remains. Preview -Destroy and verify ownership before redeploying; unmarked resources require manual review."
    }
}
$ruleStates = foreach ($rule in $rules) {
    $ruleId = Get-LabResourceGuid -ResourceKey "rule:$($rule.displayName)"
    $existingById = $existingRules | Where-Object { $_.name -eq $ruleId } | Select-Object -First 1
    $foreignSameName = $existingRules | Where-Object {
        $_.properties.displayName -eq $rule.displayName -and $_.name -ne $ruleId
    } | Select-Object -First 1
    if ($foreignSameName) {
        throw "A non-lab analytics rule already uses '$($rule.displayName)' (ID $($foreignSameName.name)); refusing to overwrite or shadow it."
    }
    if ($existingById -and ($existingById.properties.displayName -ne $rule.displayName -or
        $existingById.properties.description -notlike "*$LabOwnerMarker*")) {
        throw "Analytics rule ID '$ruleId' has an unexpected display name or ownership marker; refusing to overwrite it."
    }
    @{ Definition = $rule; ResourceId = $ruleId; Existing = $existingById }
}

# Complete workbook ownership preflight before the first rule write.
$workbookContentPath = "$LabRoot/workbook/session-hijack-workbook.json"
$workbookDefinition = Get-Content -Path $workbookContentPath -Raw | ConvertFrom-Json
$workbookDefinition.fallbackResourceIds = @($workspaceId)
$workbookContent = $workbookDefinition | ConvertTo-Json -Depth 100 -Compress

$workbookDisplayName = $LabWorkbookTitle
$workbookId = Get-LabResourceGuid -ResourceKey 'workbook'
$allWorkbooks = @(
    Invoke-AzChecked resource list --subscription $subscriptionId `
        --resource-group $ResourceGroup `
        --resource-type Microsoft.Insights/workbooks `
        | ConvertFrom-Json
)
$existingWorkbook = $allWorkbooks | Where-Object { $_.name -eq $workbookId } | Select-Object -First 1
$foreignSameTitleWorkbook = $allWorkbooks | Where-Object {
    $_.tags.'hidden-title' -eq $workbookDisplayName -and $_.name -ne $workbookId
} | Select-Object -First 1
if ($foreignSameTitleWorkbook) {
    throw "A non-lab workbook already uses '$workbookDisplayName' (ID $($foreignSameTitleWorkbook.name)); refusing to overwrite or shadow it."
}
if ($existingWorkbook -and $existingWorkbook.tags.'nlzt-owner' -ne $LabOwnerMarker) {
    throw "Workbook ID '$workbookId' exists without this lab's ownership tag; refusing to overwrite it."
}
$workbookAction = if ($existingWorkbook) { "Updated" } else { "Created" }
$workbookBody = @{
    location   = $workspace.location
    kind       = "shared"
    tags       = @{
        'hidden-title' = $workbookDisplayName
        'nlzt-owner'   = $LabOwnerMarker
    }
    properties = @{
        displayName    = $workbookDisplayName
        serializedData = $workbookContent
        category       = "sentinel"
        sourceId       = $workspaceId
    }
} | ConvertTo-Json -Depth 10


foreach ($state in $ruleStates) {
    $rule = $state.Definition
    $ruleId = $state.ResourceId
    $existingById = $state.Existing
    Write-Host "  Deploying: $($rule.displayName)"
    if (-not $RulesEnabled -and $existingById -and $existingById.properties.enabled -eq $true) {
        Write-Host "    Currently enabled; deploying without -EnableRules sets it to disabled." -ForegroundColor Yellow
    }

    $ruleBody = @{
        kind       = "Scheduled"
        properties = @{
            displayName           = $rule.displayName
            description           = "$($rule.description) [Owner: $LabOwnerMarker]"
            severity              = $rule.severity
            query                 = $rule.query
            queryFrequency        = "PT1H"
            queryPeriod           = if ($rule.queryPeriod) { $rule.queryPeriod } else { "P1D" }
            triggerOperator       = "GreaterThan"
            triggerThreshold      = 0
            suppressionDuration   = "PT5H"
            suppressionEnabled    = $false
            tactics               = $rule.tactics
            techniques            = $rule.techniques
            eventGroupingSettings = @{ aggregationKind = 'AlertPerResult' }
            entityMappings        = @(@{
                entityType = 'Account'
                fieldMappings = @(@{ identifier = 'AadUserId'; columnName = 'UserId' })
            }) + $(if ($rule.displayName -eq $LabRuleNames[1]) {
                @(@{ entityType = 'IP'; fieldMappings = @(@{ identifier = 'Address'; columnName = 'IPAddress' }) })
            } elseif ($rule.displayName -eq $LabRuleNames[4]) {
                @(@{ entityType = 'IP'; fieldMappings = @(@{ identifier = 'Address'; columnName = 'AuthIP' }) })
            } else { @() })
            enabled               = $RulesEnabled
            incidentConfiguration = @{
                createIncident        = $true
                groupingConfiguration = @{
                    enabled               = $true
                    reopenClosedIncident  = $false
                    lookbackDuration      = "PT5H"
                    matchingMethod        = "AllEntities"
                }
            }
        }
    } | ConvertTo-Json -Depth 10

    $ruleAction = if ($existingById) { "Updated" } else { "Created" }
    if ($PSCmdlet.ShouldProcess($rule.displayName, "$ruleAction Sentinel analytics rule ($ruleStateWord)")) {
        $bodyFile = New-TemporaryFile -Confirm:$false
        try {
            [System.IO.File]::WriteAllText($bodyFile.FullName, $ruleBody, [System.Text.Encoding]::UTF8)
            $result = Invoke-AzChecked rest --method PUT `
                --url "$workspaceId/providers/Microsoft.SecurityInsights/alertRules/${ruleId}?api-version=2024-03-01" `
                --body "@$($bodyFile.FullName)" `
                --headers 'Content-Type=application/json' | ConvertFrom-Json

            if (-not $result.name) {
                throw "Sentinel did not return an analytics rule resource"
            }
            # The summary reports the rule state, so require the service to echo it.
            if ($result.properties.enabled -isnot [bool] -or $result.properties.enabled -ne $RulesEnabled) {
                throw "Sentinel did not confirm analytics rule '$($rule.displayName)' as $ruleStateWord. Inspect the rule in the workspace before relying on its state."
            }
            Write-Host "    ${ruleAction}: $($result.name) ($ruleStateWord)" -ForegroundColor Green
        }
        finally {
            Remove-Item $bodyFile.FullName -Confirm:$false -Force -ErrorAction SilentlyContinue
        }
        $confirmed.Add($rule.displayName)
    } elseif (-not $WhatIfPreference) {
        $declined.Add($rule.displayName)
    }
}

# --- [4/7] Hunting queries ---
Write-Host "`n[4/7] Hunting queries available at:" -ForegroundColor Yellow
Write-Host "  $LabRoot/detection/hunting-queries.kql" -ForegroundColor DarkGray

# --- [5/7] Deploy Workbook ---
Write-Host "`n[5/7] Deploying Sentinel workbook..." -ForegroundColor Yellow

if ($PSCmdlet.ShouldProcess($workbookDisplayName, "$workbookAction Sentinel workbook")) {
    $bodyFile = New-TemporaryFile -Confirm:$false
    try {
        [System.IO.File]::WriteAllText($bodyFile.FullName, $workbookBody, [System.Text.Encoding]::UTF8)
        $wbResult = Invoke-AzChecked rest --method PUT `
            --url "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/workbooks/${workbookId}?api-version=2022-04-01" `
            --body "@$($bodyFile.FullName)" `
            --headers 'Content-Type=application/json' | ConvertFrom-Json

        if (-not $wbResult.name) {
            throw "Azure did not return a workbook resource"
        }
        Write-Host "  Workbook $($workbookAction.ToLower()): $($wbResult.properties.displayName)" -ForegroundColor Green
    }
    finally {
        Remove-Item $bodyFile.FullName -Confirm:$false -Force -ErrorAction SilentlyContinue
    }
    $confirmed.Add($LabWorkbookTitle)
} elseif (-not $WhatIfPreference) {
    $declined.Add($LabWorkbookTitle)
}

Assert-CompleteSentinelChanges -Operation 'Deployment'

# --- [6/7] Simulation ---
Write-Host "`n[6/7] Session hijacking simulation..." -ForegroundColor Yellow
Write-Host "  Run Test-SessionHijack.ps1 to generate detectable telemetry:" -ForegroundColor DarkGray
Write-Host "  $ScriptDir/Test-SessionHijack.ps1" -ForegroundColor DarkGray

# --- [7/7] Summary ---
$completionLabel = if ($WhatIfPreference) { 'Deployment preview complete; no changes applied.' } else { 'Deployment complete!' }
Write-Host "`n[7/7] $completionLabel" -ForegroundColor Green
Write-Host ""
Write-Host "=== $(if ($WhatIfPreference) { 'Planned Resources' } else { 'Deployed Resources' }) ===" -ForegroundColor Cyan
Write-Host "  Analytics Rules: 5 scheduled rules"
Write-Host "    - LAB - Token Replay from New Device or IP (Medium)"
Write-Host "    - LAB - Impossible Travel on Token Refresh (High)"
Write-Host "    - LAB - Anomalous Non-Interactive Sign-in Surge (Medium)"
Write-Host "    - LAB - Browser or OS Mismatch in Same Session (Medium)"
Write-Host "    - LAB - Revoked Grant Followed by New-IP Authentication (Medium)"
if ($RulesEnabled) {
    Write-Host "  Rule state:      ENABLED by -EnableRules (hourly runs; each result requests an alert, with incident creation on)"
} else {
    Write-Host "  Rule state:      DISABLED (safe default; disabled rules do not run, raise alerts, or create incidents)"
}
Write-Host "  Workbook:        Session Hijack Threat Dashboard"
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  1. Open Microsoft Sentinel > Configuration > Analytics to review the 5 LAB rules"
if ($RulesEnabled) {
    Write-Host "  2. -EnableRules deploys the rules enabled. To disable them, rerun without"
    Write-Host "     -EnableRules or disable each rule on the Active rules tab."
} else {
    Write-Host "  2. The rules deploy disabled. After reviewing the queries, enable them with:"
    Write-Host "       ./scripts/Deploy-Lab.ps1 -ResourceGroup '$ResourceGroup' -WorkspaceName '$WorkspaceName' -EnableRules"
    Write-Host "     A rerun rewrites each rule from this repository; if you edited a rule in the"
    Write-Host "     portal, enable it on the Active rules tab instead. A later run without"
    Write-Host "     -EnableRules disables the rules again. Enable them before generating test"
    Write-Host "     activity: each rule alerts only on evidence ingested in the two hours before a run."
}
Write-Host "  3. Open Workbooks > 'Session Hijack Threat Dashboard'"
Write-Host "  4. Run hunting queries in detection/hunting-queries.kql"
if ($RulesEnabled) {
    Write-Host "  5. Run Test-SessionHijack.ps1 to generate test telemetry"
    Write-Host "  6. Wait ~1 hour for analytics rules to evaluate"
} else {
    Write-Host "  5. After enabling the rules, run Test-SessionHijack.ps1 to generate test telemetry"
    Write-Host "  6. Wait ~1 hour for the enabled rules to evaluate"
}
Write-Host ""

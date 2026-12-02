<#
.SYNOPSIS
Creates a standalone HTML report of enabled Entra users and their MFA registrations.

.DESCRIPTION
Reads enabled user profiles and authentication-method registration details from
Microsoft Graph, joins the records by user ID, and writes a self-contained HTML
report. The report includes filters, registration summaries, and CSV export.

.PARAMETER OutputPath
Full path for the generated HTML file. Defaults to Mfa-Security-Report.html in
the current directory.

.EXAMPLE
.\New-MfaSecurityReport.ps1 -OutputPath 'C:\Reports\Mfa-Security-Report.html'

.NOTES
Requires the Microsoft Graph PowerShell SDK and delegated User.Read.All and
AuditLog.Read.All permissions. Sign-in log collection is currently disabled.
The output contains employee data and should be stored and shared securely.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path -Path (Get-Location).Path -ChildPath "Mfa-Security-Report.html")
)

# Fail on invalid state and stop on command errors instead of generating an incomplete report.
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Check SDK dependencies before prompting for Graph sign-in.
$requiredCommands = @(
    "Connect-MgGraph",
    "Get-MgContext",
    "Invoke-MgGraphRequest"
)
$missingCommands = @($requiredCommands | Where-Object { -not (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
if ($missingCommands.Count -gt 0) {
    throw "Microsoft Graph PowerShell commands are missing: $($missingCommands -join ', '). Install the SDK with: Install-Module Microsoft.Graph -Scope CurrentUser"
}

function Get-GraphProperty {
    param(
        [AllowNull()][object]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )

    # Optional Graph properties can be absent, especially on incomplete registration records.
    if ($null -eq $InputObject) {
        return $null
    }

    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }

    return $property.Value
}

function Get-GraphCollectionWithProgress {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$Activity
    )

    # Graph returns collections in pages; follow each nextLink and report page progress.
    $items = [System.Collections.Generic.List[object]]::new()
    $page = 0
    $nextUri = $Uri

    try {
        do {
            $page++
            Write-Progress -Activity $Activity -Status (
                "Retrieving page {0}; {1:N0} records received." -f $page, $items.Count
            )

            $response = Invoke-MgGraphRequest -Method GET -Uri $nextUri -OutputType PSObject
            foreach ($item in $response.value) {
                $items.Add($item)
            }

            # The final page may omit @odata.nextLink, so read it as an optional property.
            $nextUri = Get-GraphProperty $response '@odata.nextLink'
            Write-Progress -Activity $Activity -Status (
                "Retrieved {0:N0} records across {1:N0} page(s)." -f $items.Count, $page
            )
        } while ($nextUri)
    }
    finally {
        Write-Progress -Activity $Activity -Completed
    }

    return $items.ToArray()
}

function ConvertTo-ReportMethod {
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) {
        return ""
    }

    $method = ([string]$Value).Trim()
    if (-not $method) {
        return ""
    }

    # Normalize Graph's method identifiers before mapping them to report-friendly labels.
    $key = $method -replace "[^a-zA-Z0-9]", ""
    $methodMap = @{
        passkeydevicebound                    = "Passkey: Device-bound on FIDO2 security key"
        passkeydeviceboundauthenticator       = "Passkey: Device-bound on Microsoft Authenticator"
        passkeydeviceboundwindowshello        = "Passkey: Device-bound on Windows Hello"
        passkeysynced                         = "Passkey: Synced"
        windowshelloforbusiness               = "Platform credential: Windows Hello for Business"
        macossecureenclavekey                 = "Platform credential: MacOS"
        microsoftauthenticatorpush            = "Microsoft Authenticator push notification"
        microsoftauthenticatorpasswordless    = "Microsoft Authenticator phone sign-in"
        softwareonetimepasscode               = "Software OATH token"
        hardwareonetimepasscode               = "Hardware OATH token"
        mobilephone                           = "Mobile phone (SMS or voice call)"
        alternatemobilephone                  = "Alternate mobile phone"
        officephone                           = "Office phone (voice call)"
        externalauthmethod                    = "External authentication method (EAM)"
        temporaryaccesspass                   = "Temporary Access Pass (TAP)"
        email                                 = "Email OTP"
        securityquestion                      = "Security questions"
    }

    if ($methodMap.ContainsKey($key.ToLowerInvariant())) {
        return $methodMap[$key.ToLowerInvariant()]
    }

    return (($method -creplace "([a-z0-9])([A-Z])", '$1 $2' -replace "[_-]+", " ").Trim())
}


# Read directory profiles and the authentication-method registration report.
$scopes = @("User.Read.All", "AuditLog.Read.All")
Write-Host "Connecting to Microsoft Graph with delegated read permissions..." -ForegroundColor Cyan
Connect-MgGraph -Scopes $scopes -NoWelcome
if (-not (Get-MgContext)) {
    throw "Microsoft Graph sign-in did not establish an authenticated session."
}

$userProperties = @(
    "id",
    "userPrincipalName",
    "displayName",
    "companyName",
    "department",
    "jobTitle",
    "officeLocation",
    "userType",
    "employeeType",
    "accountEnabled"
)
$registrationProperties = @(
    "id",
    "userPrincipalName",
    "userDisplayName",
    "isMfaRegistered",
    "isMfaCapable",
    "methodsRegistered"
)
$hiddenRegistrationMethods = @("Email OTP", "Security questions")
Write-Host "Retrieving user accounts..." -ForegroundColor Cyan
# Filter disabled accounts at the source so they are excluded from every report view.
$userUri = 'https://graph.microsoft.com/v1.0/users?$filter=' +
    [uri]::EscapeDataString("accountEnabled eq true") +
    '&$select=' + [uri]::EscapeDataString(($userProperties -join ','))
$allUsers = @(Get-GraphCollectionWithProgress -Uri $userUri -Activity "Retrieving user accounts")
$selectedUsers = @($allUsers)

Write-Host "Retrieving authentication registration records..." -ForegroundColor Cyan
$registrationUri = 'https://graph.microsoft.com/beta/reports/authenticationMethods/userRegistrationDetails?$select=' +
    [uri]::EscapeDataString(($registrationProperties -join ','))
$registrationRows = @(Get-GraphCollectionWithProgress `
    -Uri $registrationUri `
    -Activity "Retrieving MFA registration report")
# Index registration records once so each user can be joined in constant time.
$registrationById = @{}
foreach ($registration in $registrationRows) {
    $id = [string](Get-GraphProperty $registration "Id")
    if ($id) {
        $registrationById[$id.ToLowerInvariant()] = $registration
    }
}

$reportUsers = [System.Collections.Generic.List[object]]::new()
$eventsByUser = @{}
# Build a normalized report record for each enabled account; missing report values remain unknown.
foreach ($user in $selectedUsers) {
    $id = [string](Get-GraphProperty $user "Id")
    if (-not $id) {
        continue
    }

    $registration = $registrationById[$id.ToLowerInvariant()]
    $methods = [System.Collections.Generic.List[string]]::new()
    foreach ($rawMethod in @(Get-GraphProperty $registration "MethodsRegistered")) {
        $label = ConvertTo-ReportMethod $rawMethod
        if ($label -and $label -notin $hiddenRegistrationMethods -and
            $label -ne "Password" -and -not $methods.Contains($label)) {
            $methods.Add($label)
        }
    }

    # Preserve the report's capability value rather than treating record presence as capability.
    $mfaCapableValue = Get-GraphProperty $registration "IsMfaCapable"
    $mfaCapable = $null
    if ($null -ne $mfaCapableValue) {
        $mfaCapable = $mfaCapableValue -eq $true
    }

    $mfaRegistered = $null
    $mfaRegisteredValue = Get-GraphProperty $registration "IsMfaRegistered"
    if ($null -ne $mfaRegisteredValue) {
        $mfaRegistered = $mfaRegisteredValue -eq $true
    }
    $hasPasskey = @($methods | Where-Object { $_.StartsWith("Passkey:", [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0

    $accountEnabledValue = Get-GraphProperty $user "AccountEnabled"
    $accountEnabled = $null
    if ($null -ne $accountEnabledValue) {
        $accountEnabled = $accountEnabledValue -eq $true
    }

    $userType = [string](Get-GraphProperty $user "UserType")
    if (-not $userType) {
        $userType = "Unknown"
    }

    $reportUser = [pscustomobject]@{
        id                 = $id
        userPrincipalName  = [string](Get-GraphProperty $user "UserPrincipalName")
        displayName        = [string](Get-GraphProperty $user "DisplayName")
        company            = [string](Get-GraphProperty $user "CompanyName")
        department         = [string](Get-GraphProperty $user "Department")
        jobTitle           = [string](Get-GraphProperty $user "JobTitle")
        officeLocation     = [string](Get-GraphProperty $user "OfficeLocation")
        userType           = $userType
        employeeType       = [string](Get-GraphProperty $user "EmployeeType")
        accountEnabled     = $accountEnabled
        mfaCapable         = $mfaCapable
        mfaRegistered      = $mfaRegistered
        methods            = @($methods.ToArray())
        hasPasskey         = $hasPasskey
        signIns            = @()
    }
    $reportUsers.Add($reportUser)
    $eventsByUser[$id.ToLowerInvariant()] = [System.Collections.Generic.List[object]]::new()
}

# Sign-in log collection is paused. Uncomment this block to resume it later.
<#
$signInProperties = @(
    "id",
    "userId",
    "userPrincipalName",
    "userDisplayName",
    "createdDateTime",
    "authenticationRequirement",
    "authenticationMethodsUsed",
    "authenticationDetails",
    "status"
)
$startUtc = [DateTimeOffset]::UtcNow.AddDays(-30).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
Write-Host "Retrieving sign-in logs since $startUtc..." -ForegroundColor Cyan
$signInRows = @(Get-MgAuditLogSignIn -All -Filter "createdDateTime ge $startUtc" -Property $signInProperties)
$successfulMfaSignIns = 0

foreach ($signIn in $signInRows) {
    $status = Get-GraphProperty $signIn "Status"
    $errorCode = Get-GraphProperty $status "ErrorCode"
    $requirement = [string](Get-GraphProperty $signIn "AuthenticationRequirement")
    $userId = [string](Get-GraphProperty $signIn "UserId")
    $createdDateTime = Get-GraphProperty $signIn "CreatedDateTime"
    if ($errorCode -ne 0 -or $requirement -ine "multiFactorAuthentication" -or -not $userId -or -not $createdDateTime) {
        continue
    }

    $userKey = $userId.ToLowerInvariant()
    if (-not $eventsByUser.ContainsKey($userKey)) {
        continue
    }

    $methodsUsed = [System.Collections.Generic.List[string]]::new()
    foreach ($detail in @(Get-GraphProperty $signIn "AuthenticationDetails")) {
        if ((Get-GraphProperty $detail "Succeeded") -eq $true) {
            $label = ConvertTo-ReportMethod (Get-GraphProperty $detail "AuthenticationMethod")
            if ($label -and $label -ne "Password" -and -not $methodsUsed.Contains($label)) {
                $methodsUsed.Add($label)
            }
        }
    }
    if ($methodsUsed.Count -eq 0) {
        foreach ($rawMethod in @(Get-GraphProperty $signIn "AuthenticationMethodsUsed")) {
            $label = ConvertTo-ReportMethod $rawMethod
            if ($label -and $label -ne "Password" -and -not $methodsUsed.Contains($label)) {
                $methodsUsed.Add($label)
            }
        }
    }
    if ($methodsUsed.Count -eq 0) {
        $methodsUsed.Add("MFA method not present in sign-in detail")
    }

    $parsedDate = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$createdDateTime, [ref]$parsedDate)) {
        continue
    }
    $signInId = [string](Get-GraphProperty $signIn "Id")
    if (-not $signInId) {
        $signInId = "$userKey-$($parsedDate.ToUnixTimeMilliseconds())"
    }

    $eventsByUser[$userKey].Add([pscustomobject]@{
        id      = $signInId
        time    = $parsedDate.ToUniversalTime().ToString("o")
        methods = @($methodsUsed.ToArray())
    })
    $successfulMfaSignIns++
}
#>

foreach ($reportUser in $reportUsers) {
    $reportUser.signIns = @($eventsByUser[$reportUser.id.ToLowerInvariant()].ToArray())
}

# Serialize the data once for embedding in the HTML; escape markup characters for safe script-tag content.
$reportData = [pscustomobject]@{
    generatedAt = [DateTimeOffset]::Now.ToString("o")
    signInLogsCollected = $false
    users = @($reportUsers.ToArray())
}
$json = ConvertTo-Json -InputObject $reportData -Depth 8 -Compress
$json = $json.Replace("&", "\u0026").Replace("<", "\u003c").Replace(">", "\u003e")

# Build the standalone report UI. Its embedded JavaScript handles filters, summaries, and CSV export.
$html = @'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="Microsoft Entra MFA registration and successful MFA sign-in report.">
  <title>MFA Registration &amp; Sign-in Report</title>
  <script>
    (() => {
      const param = new URLSearchParams(window.location.search).get("clawpilotTheme");
      const theme =
        param || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
      document.documentElement.setAttribute("data-theme", theme);
    })();
  </script>
  <style>
    :root {
      color-scheme: light;
      --cp-bg: #f7f4ef;
      --cp-bg-elevated: #fcfbf8;
      --cp-surface: #ffffff;
      --cp-surface-soft: #f5f5f5;
      --cp-border: #dedede;
      --cp-border-strong: #919191;
      --cp-text: #242424;
      --cp-text-muted: #5c5c5c;
      --cp-text-soft: #6f6f6f;
      --cp-accent: #b11f4b;
      --cp-accent-hover: #9a1a41;
      --cp-accent-soft: rgba(177, 31, 75, 0.08);
      --cp-accent-fg: #ffffff;
      --cp-success: #16a34a;
      --cp-danger: #dc2626;
      --cp-warning: #f59e0b;
      --cp-link: #0078d4;
      --cp-shadow: 0 18px 48px rgba(0, 0, 0, 0.12);
      --cp-overlay: rgba(255, 255, 255, 0.8);
      --cp-panel: rgba(255, 255, 255, 0.86);
      --cp-panel-strong: rgba(255, 255, 255, 0.96);
      --cp-sheen: rgba(255, 255, 255, 0.55);
      --cp-highlight: rgba(177, 31, 75, 0.12);
    }
    html[data-theme="dark"] {
      color-scheme: dark;
      --cp-bg: #3d3b3a;
      --cp-bg-elevated: #343231;
      --cp-surface: #292929;
      --cp-surface-soft: #2e2e2e;
      --cp-border: #474747;
      --cp-border-strong: #5f5f5f;
      --cp-text: #dedede;
      --cp-text-muted: #919191;
      --cp-text-soft: #b0b0b0;
      --cp-accent: #fd8ea1;
      --cp-accent-hover: #fb7b91;
      --cp-accent-soft: rgba(253, 142, 161, 0.14);
      --cp-accent-fg: #1a1a1a;
      --cp-success: #4ade80;
      --cp-danger: #f87171;
      --cp-warning: #fbbf24;
      --cp-link: #4da6ff;
      --cp-shadow: 0 18px 48px rgba(0, 0, 0, 0.32);
      --cp-overlay: rgba(41, 41, 41, 0.88);
      --cp-panel: rgba(41, 41, 41, 0.72);
      --cp-panel-strong: rgba(41, 41, 41, 0.96);
      --cp-sheen: rgba(255, 255, 255, 0.04);
      --cp-highlight: rgba(253, 142, 161, 0.12);
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--cp-bg); color: var(--cp-text); font: 14px/1.5 "Segoe UI", Aptos, Calibri, -apple-system, BlinkMacSystemFont, sans-serif; }
    button, input, select { font: inherit; }
    button { cursor: pointer; }
    .page { max-width: 1440px; margin: 0 auto; padding: 30px 34px 48px; }
    .topbar { display: flex; justify-content: space-between; gap: 18px; margin-bottom: 20px; }
    .eyebrow { color: var(--cp-accent); font-size: 11px; font-weight: 750; letter-spacing: .12em; text-transform: uppercase; }
    h1 { margin: 5px 0 4px; font-size: clamp(24px, 3vw, 32px); line-height: 1.2; letter-spacing: -.025em; }
    h2 { margin: 0; font-size: 16px; }
    .subtitle, .description { margin: 0; color: var(--cp-text-muted); }
    .header-meta { display: grid; justify-items: end; gap: 7px; color: var(--cp-text-muted); font-size: 12px; }
    .filterbar { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; padding: 14px; margin-bottom: 16px; border: 1px solid var(--cp-border); border-radius: 16px; background: var(--cp-surface); }
    .filter { display: grid; gap: 4px; }
    .filter label { color: var(--cp-text-muted); font-size: 11px; font-weight: 700; }
    .filter-label { color: var(--cp-text-muted); font-size: 11px; font-weight: 700; }
    .filter-group { flex: 1 1 100%; border: 1px solid var(--cp-border-strong); border-radius: .75rem; background: var(--cp-surface-soft); padding: 9px 12px; }
    .filter-group summary { color: var(--cp-accent); cursor: pointer; font-size: 12px; font-weight: 750; }
    .filter-group[open] summary { margin-bottom: 9px; }
    .filter-group-content { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; padding-top: 9px; border-top: 1px solid var(--cp-border); }
    select, input[type="search"] { min-width: 145px; border: 1px solid var(--cp-border); border-radius: .625rem; background: var(--cp-bg-elevated); color: var(--cp-text); padding: 8px 10px; }
    .multi-filter { position: relative; min-width: 175px; }
    .multi-filter summary { display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 37px; padding: 8px 10px; border: 1px solid var(--cp-border); border-radius: .625rem; background: var(--cp-bg-elevated); color: var(--cp-text); cursor: pointer; list-style: none; }
    .multi-filter summary::-webkit-details-marker { display: none; }
    .multi-filter summary::after { width: 7px; height: 7px; margin: -4px 2px 0 0; border-right: 1px solid var(--cp-text-muted); border-bottom: 1px solid var(--cp-text-muted); content: ""; flex: 0 0 auto; transform: rotate(45deg); }
    .multi-filter[open] summary::after { margin-top: 4px; transform: rotate(225deg); }
    .multi-filter-panel { position: absolute; top: calc(100% + 4px); left: 0; z-index: 20; display: grid; width: min(280px, 85vw); max-height: 300px; gap: 6px; overflow: auto; padding: 8px; border: 1px solid var(--cp-border); border-radius: .625rem; background: var(--cp-surface); }
    .multi-filter-actions { display: flex; justify-content: space-between; border-bottom: 1px solid var(--cp-border); padding-bottom: 5px; }
    .multi-filter-actions button { border: 0; background: transparent; color: var(--cp-link); padding: 3px 4px; font-size: 11px; font-weight: 650; }
    .multi-filter-options { display: grid; gap: 2px; overflow: auto; }
    .filter .multi-filter-option { display: flex; align-items: center; gap: 8px; border-radius: .375rem; padding: 5px 4px; color: var(--cp-text); cursor: pointer; font-size: 12px; font-weight: 500; }
    .multi-filter-option:hover { background: var(--cp-bg-elevated); }
    .multi-filter-option input { margin: 0; accent-color: var(--cp-accent); }
    .segmented { display: inline-flex; gap: 3px; padding: 3px; border: 1px solid var(--cp-border); border-radius: .625rem; background: var(--cp-surface-soft); }
    .range-button { border: 0; border-radius: 7px; background: transparent; color: var(--cp-text-muted); padding: 6px 11px; font-weight: 650; }
    .range-button[aria-pressed="true"] { background: var(--cp-accent); color: var(--cp-accent-fg); }
    .range-button:disabled { cursor: not-allowed; opacity: .55; }
    .export-button { border: 1px solid var(--cp-accent); border-radius: .625rem; background: var(--cp-accent); color: var(--cp-accent-fg); padding: 8px 12px; font-weight: 650; white-space: nowrap; }
    .export-button:hover { background: var(--cp-accent-hover); }
    .clear-filters-button { min-height: 37px; border: 1px solid var(--cp-border-strong); border-radius: .625rem; background: var(--cp-surface-soft); color: var(--cp-text); padding: 8px 12px; font-weight: 650; white-space: nowrap; }
    .clear-filters-button:hover { border-color: var(--cp-accent); background: var(--cp-accent-soft); }
    .toggle { display: flex; align-items: center; gap: 7px; min-height: 37px; color: var(--cp-text); font-weight: 600; }
    .toggle input { accent-color: var(--cp-accent); }
    .card { min-width: 0; border: 1px solid var(--cp-border); border-radius: 16px; background: var(--cp-surface); box-shadow: 0 0 2px rgba(0,0,0,0.12), 0 1px 2px rgba(0,0,0,0.14); }
    .small-note { margin-top: 4px; color: var(--cp-text-soft); font-size: 11px; }
    .grid-two { display: grid; grid-template-columns: minmax(0, 1.6fr) minmax(0, .8fr); gap: 16px; margin-bottom: 16px; }
    .panel { padding: 18px 20px; }
    .panel-head { display: flex; justify-content: space-between; gap: 12px; margin-bottom: 15px; }
    .description { margin-top: 3px; font-size: 12px; }
    .method-list, .signin-list { display: grid; gap: 11px; }
    .method-groups { display: grid; gap: 15px; }
    .method-group { display: grid; gap: 8px; }
    .method-group-title { margin: 0; padding-left: 9px; border-left: 3px solid var(--method-color); color: var(--method-color); font-size: 13px; }
    .method-group.passkeys { --method-color: #15803d; }
    .method-group.platform-credentials { --method-color: #2563eb; }
    .method-group.authenticator { --method-color: #7c3aed; }
    .method-group.oath { --method-color: #c2410c; }
    .method-group.telephony { --method-color: #dc2626; }
    .method-group.external { --method-color: #be185d; }
    html[data-theme="dark"] .method-group.passkeys { --method-color: #4ade80; }
    html[data-theme="dark"] .method-group.platform-credentials { --method-color: #60a5fa; }
    html[data-theme="dark"] .method-group.authenticator { --method-color: #a78bfa; }
    html[data-theme="dark"] .method-group.oath { --method-color: #fb923c; }
    html[data-theme="dark"] .method-group.telephony { --method-color: #f87171; }
    html[data-theme="dark"] .method-group.external { --method-color: #f472b6; }
    .method-group .bar-fill { background: var(--method-color); }
    .method-row { display: grid; grid-template-columns: minmax(150px, .8fr) minmax(90px, 1.4fr) 40px; align-items: center; gap: 10px; }
    .signin-row { display: grid; grid-template-columns: minmax(145px, .8fr) minmax(90px, 1.5fr) 90px 55px; align-items: center; gap: 9px; }
    .method-name { font-weight: 600; }
    .bar-track { height: 9px; overflow: hidden; border-radius: 99px; background: var(--cp-surface-soft); }
    .bar-fill { height: 100%; border-radius: inherit; background: var(--cp-accent); }
    .bar-fill.success { background: var(--cp-success); }
    .bar-fill.warning { background: var(--cp-warning); }
    .count, .signin-count { text-align: right; font-weight: 700; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .signin-users { text-align: right; color: var(--cp-text-muted); font-size: 11px; white-space: nowrap; }
    .passkey-split { display: grid; grid-template-columns: repeat(2, 1fr); gap: 9px; margin-bottom: 14px; }
    .split-box { padding: 11px; border: 1px solid var(--cp-border); border-radius: .625rem; background: var(--cp-bg-elevated); }
    .split-number { display: block; font-size: 23px; font-weight: 750; line-height: 1.1; }
    .split-label { display: block; margin-top: 4px; color: var(--cp-text-muted); font-size: 11px; }
    .metrics { display: grid; grid-template-columns: 1fr auto; gap: 8px 12px; padding-top: 12px; border-top: 1px solid var(--cp-border); }
    .metric-label { color: var(--cp-text-muted); }
    .metric-value { font-weight: 700; }
    .callout { display: flex; justify-content: space-between; align-items: center; gap: 15px; padding: 13px 15px; margin-bottom: 16px; border: 1px solid var(--cp-border); border-radius: .625rem; background: var(--cp-accent-soft); }
    .callout-title { font-weight: 700; }
    .callout-copy { color: var(--cp-text-muted); font-size: 12px; }
    .callout-value { color: var(--cp-accent); font-size: 24px; font-weight: 750; }
    .table-panel { padding-top: 17px; overflow: hidden; }
    .table-head { display: flex; justify-content: space-between; gap: 12px; padding: 0 18px 13px; }
    .table-actions { display: flex; align-items: center; gap: 8px; }
    .table-actions input { width: min(340px, 30vw); }
    .table-scroll { overflow-x: auto; border-top: 1px solid var(--cp-border); }
    table { width: 100%; min-width: 1250px; border-collapse: collapse; text-align: left; }
    th { padding: 10px 11px; background: var(--cp-surface-soft); color: var(--cp-text-muted); font-size: 10px; letter-spacing: .06em; text-transform: uppercase; white-space: nowrap; }
    th:first-child, td:first-child { padding-left: 18px; }
    td { padding: 11px; border-top: 1px solid var(--cp-border); vertical-align: top; }
    tbody tr:hover { background: var(--cp-bg-elevated); }
    .person-name { font-weight: 700; white-space: nowrap; }
    .secondary { color: var(--cp-text-muted); font-size: 11px; }
    .chips { display: flex; flex-wrap: wrap; gap: 4px; max-width: 250px; }
    .chip { display: inline-flex; border: 1px solid var(--cp-border); border-radius: 999px; background: var(--cp-bg-elevated); padding: 2px 7px; color: var(--cp-text-muted); font-size: 10px; white-space: nowrap; }
    .chip.passkey { border-color: var(--cp-success); color: var(--cp-success); }
    .status { display: inline-flex; align-items: center; gap: 5px; font-size: 11px; font-weight: 650; white-space: nowrap; }
    .status::before { width: 6px; height: 6px; border-radius: 50%; background: var(--cp-success); content: ""; }
    .status.no::before { background: var(--cp-text-soft); }
    .empty { padding: 25px; color: var(--cp-text-muted); text-align: center; }
    .footer { display: flex; justify-content: space-between; gap: 10px; padding: 10px 18px; color: var(--cp-text-muted); font-size: 11px; }
    .footnote { margin: 12px 2px 0; color: var(--cp-text-soft); font-size: 11px; }
    @media (max-width: 980px) { .grid-two { grid-template-columns: 1fr; } }
    @media (max-width: 650px) {
      .page { padding: 20px 14px 30px; }
      .topbar { display: block; }
      .header-meta { justify-items: start; margin-top: 12px; }
      .filterbar { align-items: start; }
      .panel { padding: 15px; }
      .method-row { grid-template-columns: minmax(115px, .9fr) minmax(50px, 1fr) 30px; gap: 7px; }
      .signin-row { grid-template-columns: minmax(105px, .9fr) minmax(45px, 1fr) 65px 36px; gap: 5px; }
      .signin-count, .signin-users { font-size: 10px; }
      .passkey-split { grid-template-columns: 1fr; }
      .table-head { display: block; }
      .table-actions { display: grid; grid-template-columns: 1fr; margin-top: 10px; }
      .table-actions input, .export-button { width: 100%; }
    }
  </style>
</head>
<body>
  <main class="page">
    <header class="topbar">
      <div>
        <div class="eyebrow">Identity &amp; access · workforce security</div>
        <h1>MFA registration &amp; sign-in</h1>
        <p class="subtitle">MFA registration, successful MFA-required sign-ins, and workforce attributes.</p>
      </div>
      <div class="header-meta"><strong>Microsoft Graph snapshot</strong><span>Generated <span id="generatedAt"></span></span></div>
    </header>

    <section class="filterbar" aria-label="Report filters">
      <div class="filter">
        <label>Sign-in activity</label>
        <div class="segmented" role="group" aria-label="Sign-in time range">
          <button class="range-button" type="button" data-days="1" aria-pressed="false">1 day</button>
          <button class="range-button" type="button" data-days="7" aria-pressed="false">7 days</button>
          <button class="range-button" type="button" data-days="30" aria-pressed="true">30 days</button>
        </div>
      </div>
      <div class="filter"><label for="typeFilter">Account type</label><select id="typeFilter"><option value="all">Members and guests</option><option value="member" selected>Members only</option><option value="guest">Guests only</option></select></div>
      <div class="filter"><span class="filter-label">Company</span><details class="multi-filter" id="companyFilter"><summary id="companyFilterSummary" data-filter-name="Company" aria-label="Company: All companies">All companies</summary><div class="multi-filter-panel"><div class="multi-filter-actions"><button type="button" data-select-all>Select all</button><button type="button" data-clear-selection>Clear</button></div><div class="multi-filter-options" id="companyFilterOptions"></div></div></details></div>
      <div class="filter"><span class="filter-label">Office location</span><details class="multi-filter" id="officeFilter"><summary id="officeFilterSummary" data-filter-name="Office location" aria-label="Office location: All offices">All offices</summary><div class="multi-filter-panel"><div class="multi-filter-actions"><button type="button" data-select-all>Select all</button><button type="button" data-clear-selection>Clear</button></div><div class="multi-filter-options" id="officeFilterOptions"></div></div></details></div>
      <div class="filter"><span class="filter-label">Department</span><details class="multi-filter" id="departmentFilter"><summary id="departmentFilterSummary" data-filter-name="Department" aria-label="Department: All departments">All departments</summary><div class="multi-filter-panel"><div class="multi-filter-actions"><button type="button" data-select-all>Select all</button><button type="button" data-clear-selection>Clear</button></div><div class="multi-filter-options" id="departmentFilterOptions"></div></div></details></div>
      <label class="toggle"><input id="includeNonCapableFilter" type="checkbox"> <span>Include non-MFA-capable users</span></label>
      <button id="clearFiltersButton" class="clear-filters-button" type="button">Clear all filters</button>
      <details class="filter-group">
        <summary>Filter by MFA Registration</summary>
        <div class="filter-group-content">
          <label class="toggle"><input id="telephonyOnlyFilter" type="checkbox"> <span>Users with only telephony methods</span></label>
          <label class="toggle"><input id="telephonyAndOtherNonPlatformFilter" type="checkbox"> <span>Users with telephony and other non-platform methods</span></label>
          <label class="toggle"><input id="telephonyPlatformMethodsFilter" type="checkbox"> <span>Users with telephony and platform methods</span></label>
          <label class="toggle"><input id="platformCredentialOnlyFilter" type="checkbox"> <span>Users with platform credentials only</span></label>
          <label class="toggle"><input id="softwareOtpFilter" type="checkbox"> <span>Users with Software OATH but no Microsoft Authenticator</span></label>
          <label class="toggle"><input id="employeeAttributesNoMfaMethodsFilter" type="checkbox"> <span>Users with employee attributes but no MFA methods</span></label>
        </div>
      </details>
      <details class="filter-group">
        <summary>Filter by MFA usage</summary>
        <div class="filter-group-content">
          <label class="toggle"><input id="smsReadyFilter" type="checkbox"> <span id="smsFilterLabel">SMS sign-ins + authenticator or passkey</span></label>
        </div>
      </details>
    </section>

    <section class="grid-two">
      <article class="card panel">
        <div class="panel-head"><div><h2>Registered authentication methods</h2><p class="description">Unique users per registered method in the selected view.</p></div></div>
        <div id="registrationChart" class="method-list"></div>
      </article>
      <article class="card panel">
        <div class="panel-head"><div><h2>Passkeys &amp; phone factors</h2><p class="description">Passkey status for users in the selected view.</p></div></div>
        <div id="passkeySummary"></div>
      </article>
    </section>
    <section class="card panel" style="margin-bottom:16px">
      <div class="panel-head"><div><h2>Methods used to sign in</h2><p class="description" id="signinDescription">Authentication methods from successful sign-ins Graph marked as requiring MFA.</p></div><span class="small-note" id="signinRange"></span></div>
      <div id="signinChart" class="signin-list"></div>
    </section>
    <section class="callout">
      <div><div class="callout-title">SMS sign-in users with an authenticator or passkey</div><div class="callout-copy" id="phoneCallout"></div></div>
      <div id="phoneCalloutCount" class="callout-value"></div>
    </section>
    <section class="card table-panel">
      <div class="table-head">
        <div><h2>User detail</h2><p class="description">Enabled accounts only. Employment attributes, authentication status, factors, passkeys, and recent sign-ins.</p></div>
        <div class="table-actions">
          <input id="searchBox" type="search" aria-label="Search users" placeholder="Search name, UPN, role, company…">
          <button id="exportCsvButton" class="export-button" type="button">Export CSV</button>
        </div>
      </div>
      <div class="table-scroll">
        <table>
          <thead><tr>
            <th>User</th><th>User type</th><th>Company</th><th>Job title</th><th>Department</th>
            <th>Office</th><th>Employee type</th><th>MFA status</th><th>Registered factors</th>
            <th>Passkey</th><th>Recent MFA sign-in</th>
          </tr></thead>
          <tbody id="userRows"></tbody>
        </table>
      </div>
      <div class="footer"><span id="rowCount"></span><span id="rangeFooter"></span></div>
    </section>
    <p class="footnote">The report identifies a mobile-phone method but cannot establish whether SMS, voice, or both are enabled. Sign-in log collection is temporarily disabled in this script version. “Usable alternative” includes authenticator, passkey, platform credential, OATH token, or external authentication factors. This report contains employee data; store and share it securely.</p>
  </main>
  <script id="reportData" type="application/json">__REPORT_JSON__</script>
  <script>
    const DATA = JSON.parse(document.getElementById("reportData").textContent);
    const SIGNIN_LOGS_COLLECTED = DATA.signInLogsCollected === true;
    const hasJobInfo = user =>
      [user.company,user.department,user.jobTitle,user.officeLocation,user.employeeType]
        .some(value => String(value ?? "").trim().length > 0);
    const compareDisplayName = (left, right) =>
      String(left.displayName ?? "").localeCompare(String(right.displayName ?? ""), undefined, {sensitivity: "base"});
    const METHODS = [
      "Passkey: Device-bound on FIDO2 security key",
      "Passkey: Device-bound on Microsoft Authenticator",
      "Passkey: Device-bound on Windows Hello",
      "Passkey: Synced",
      "Platform credential: Windows Hello for Business",
      "Platform credential: MacOS",
      "Microsoft Authenticator push notification",
      "Microsoft Authenticator phone sign-in",
      "Software OATH token",
      "Hardware OATH token",
      "Mobile phone (SMS or voice call)",
      "Alternate mobile phone",
      "Office phone (voice call)",
      "External authentication method (EAM)"
    ];
    const PASSKEY_METHODS = new Set(METHODS.filter(method => method.startsWith("Passkey:")));
    const PLATFORM_CREDENTIAL_METHODS = new Set(["Platform credential: Windows Hello for Business", "Platform credential: MacOS"]);
    const AUTHENTICATOR_PUSH_METHOD = "Microsoft Authenticator push notification";
    const AUTHENTICATOR_METHODS = new Set([AUTHENTICATOR_PUSH_METHOD, "Microsoft Authenticator phone sign-in"]);
    const SOFTWARE_OATH_METHOD = "Software OATH token";
    const OATH_METHODS = new Set([SOFTWARE_OATH_METHOD, "Hardware OATH token"]);
    const REGISTERED_PHONE_METHODS = new Set(["Mobile phone (SMS or voice call)", "Alternate mobile phone", "Office phone (voice call)"]);
    const PHONE_METHODS = new Set(["SMS", "Voice call", "Voice call (mobile)", "Alternate mobile voice", "Mobile phone (SMS or voice call)", "Alternate mobile phone", "Office phone (voice call)"]);
    const EXTERNAL_METHODS = new Set(["External authentication method (EAM)"]);
    // These sets drive both method grouping and the registration-specific filters.
    const REGISTRATION_METHOD_GROUPS = [
      {title: "Passkeys", className: "passkeys", methods: PASSKEY_METHODS},
      {title: "Platform Credentials", className: "platform-credentials", methods: PLATFORM_CREDENTIAL_METHODS},
      {title: "Microsoft Authenticator", className: "authenticator", methods: AUTHENTICATOR_METHODS},
      {title: "OAUTH Tokens", className: "oath", methods: OATH_METHODS},
      {title: "Telephony-based Methods", className: "telephony", methods: REGISTERED_PHONE_METHODS},
      {title: "External Methods", className: "external", methods: EXTERNAL_METHODS}
    ];
    const ALTERNATIVES = new Set([
      ...PASSKEY_METHODS,
      ...AUTHENTICATOR_METHODS,
      ...PLATFORM_CREDENTIAL_METHODS,
      ...OATH_METHODS,
      ...EXTERNAL_METHODS
    ]);
    const hasAuthenticatorOrPasskey = methods => methods.some(method => AUTHENTICATOR_METHODS.has(method) || PASSKEY_METHODS.has(method));
    const HIDDEN_REGISTRATION_METHOD = "Temporary Access Pass (TAP)";
    let days = 30;
    const escapeHtml = value => String(value ?? "").replace(/[&<>"']/g, char => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]));
    const eventsInRange = user => {
      const cutoff = Date.now() - days * 86400000;
      return (user.signIns || []).filter(event => {
        const time = Date.parse(event.time);
        return Number.isFinite(time) && time >= cutoff && time <= Date.now();
      });
    };
    const distinct = values => [...new Set(values.filter(Boolean))].sort((a,b) => a.localeCompare(b));
    const width = (count, max) => `${max ? Math.max(count ? 3 : 0, Math.round(count / max * 100)) : 0}%`;
    const status = (yes, label) => `<span class="status ${yes ? "" : "no"}">${label}</span>`;

    function updateMultiFilterSummary(id, allLabel) {
      const options = document.getElementById(`${id}Options`);
      const inputs = Array.from(options.querySelectorAll('input[type="checkbox"]'));
      const selected = inputs.filter(input => input.checked);
      const summary = document.getElementById(`${id}Summary`);
      if (selected.length === 0 || selected.length === inputs.length) {
        summary.textContent = allLabel;
      } else if (selected.length === 1) {
        summary.textContent = selected[0].nextElementSibling.textContent;
      } else {
        summary.textContent = `${selected.length} selected`;
      }
      summary.setAttribute("aria-label", `${summary.dataset.filterName}: ${summary.textContent}`);
    }

    function getSelectedFilterOptions(id) {
      return Array.from(document.querySelectorAll(`#${id}Options input:checked`));
    }

    function populateMultiFilter(id, property, blankLabel, allLabel) {
      const options = document.getElementById(`${id}Options`);
      distinct(DATA.users.map(user => user[property]).filter(value => String(value ?? "").trim().length > 0)).forEach(value => {
        const label = document.createElement("label");
        label.className = "multi-filter-option";
        const input = document.createElement("input");
        input.type = "checkbox";
        input.value = value;
        const text = document.createElement("span");
        text.textContent = value;
        input.addEventListener("change", () => {
          updateMultiFilterSummary(id, allLabel);
          render();
        });
        label.append(input, text);
        options.append(label);
      });
      const blankLabelElement = document.createElement("label");
      blankLabelElement.className = "multi-filter-option";
      const blankInput = document.createElement("input");
      blankInput.type = "checkbox";
      blankInput.value = "";
      blankInput.dataset.blank = "true";
      const blankText = document.createElement("span");
      blankText.textContent = blankLabel;
      blankInput.addEventListener("change", () => {
        updateMultiFilterSummary(id, allLabel);
        render();
      });
      blankLabelElement.append(blankInput, blankText);
      options.append(blankLabelElement);

      const filter = document.getElementById(id);
      filter.querySelector("[data-select-all]").addEventListener("click", () => {
        options.querySelectorAll('input[type="checkbox"]').forEach(input => { input.checked = true; });
        updateMultiFilterSummary(id, allLabel);
        render();
      });
      filter.querySelector("[data-clear-selection]").addEventListener("click", () => {
        clearMultiFilter(id, allLabel);
        render();
      });
      updateMultiFilterSummary(id, allLabel);
    }

    function clearMultiFilter(id, allLabel) {
      document.querySelectorAll(`#${id}Options input[type="checkbox"]`).forEach(input => { input.checked = false; });
      updateMultiFilterSummary(id, allLabel);
    }

    function closeMultiFiltersOnOutsideClick(event) {
      document.querySelectorAll(".multi-filter[open]").forEach(filter => {
        if (!filter.contains(event.target)) {
          filter.open = false;
        }
      });
    }

    function closeMultiFilterOnEscape(event) {
      if (event.key !== "Escape") {
        return;
      }
      const openFilters = Array.from(document.querySelectorAll(".multi-filter[open]"));
      const filter = openFilters[openFilters.length - 1];
      if (filter) {
        filter.open = false;
        filter.querySelector("summary").focus();
      }
    }

    function matchesSelectedOptions(value, selectedOptions) {
      if (!selectedOptions.length) {
        return true;
      }

      const normalizedValue = String(value ?? "").trim();
      return selectedOptions.some(option => option.dataset.blank === "true"
        ? !normalizedValue
        : normalizedValue === option.value.trim());
    }

    function getFilteredUsers() {
      // All active controls are combined so the table, charts, and CSV share the same cohort.
      const accountType = document.getElementById("typeFilter").value;
      const companyOptions = getSelectedFilterOptions("companyFilter");
      const officeOptions = getSelectedFilterOptions("officeFilter");
      const departmentOptions = getSelectedFilterOptions("departmentFilter");
      const search = document.getElementById("searchBox").value.trim().toLowerCase();
      const smsReady = document.getElementById("smsReadyFilter").checked;
      const telephonyOnly = document.getElementById("telephonyOnlyFilter").checked;
      const telephonyAndOtherNonPlatform = document.getElementById("telephonyAndOtherNonPlatformFilter").checked;
      const softwareOathWithoutAuthenticatorPush = document.getElementById("softwareOtpFilter").checked;
      const platformCredentialOnly = document.getElementById("platformCredentialOnlyFilter").checked;
      const telephonyAndPlatformMethods = document.getElementById("telephonyPlatformMethodsFilter").checked;
      const employeeAttributesWithoutMfaMethods = document.getElementById("employeeAttributesNoMfaMethodsFilter").checked;
      const includeNonCapable = document.getElementById("includeNonCapableFilter").checked;
      return DATA.users.filter(user => {
        const signIns = eventsInRange(user);
        const methods = user.methods || [];
        const capabilityMatch = includeNonCapable || user.mfaCapable === true;
        const accountMatch = accountType === "all" || String(user.userType).toLowerCase() === accountType;
        const companyMatch = matchesSelectedOptions(user.company, companyOptions);
        const officeMatch = matchesSelectedOptions(user.officeLocation, officeOptions);
        const departmentMatch = matchesSelectedOptions(user.department, departmentOptions);
        const employmentMatch = companyMatch && officeMatch && departmentMatch;
        const smsMatch = !SIGNIN_LOGS_COLLECTED || !smsReady || (signIns.some(event => (event.methods || []).includes("SMS")) && hasAuthenticatorOrPasskey(user.methods || []));
        const telephonyOnlyMatch = !telephonyOnly || (methods.length > 0 && methods.every(method => REGISTERED_PHONE_METHODS.has(method)));
        const telephonyAndOtherNonPlatformMatch = !telephonyAndOtherNonPlatform ||
          (methods.some(method => REGISTERED_PHONE_METHODS.has(method)) &&
            methods.some(method => !REGISTERED_PHONE_METHODS.has(method) && !PLATFORM_CREDENTIAL_METHODS.has(method)));
        const softwareOathMatch = !softwareOathWithoutAuthenticatorPush ||
          (methods.includes(SOFTWARE_OATH_METHOD) && !methods.includes(AUTHENTICATOR_PUSH_METHOD));
        const platformCredentialOnlyMatch = !platformCredentialOnly ||
          (methods.length > 0 && methods.every(method => PLATFORM_CREDENTIAL_METHODS.has(method)));
        const telephonyAndPlatformMethodsMatch = !telephonyAndPlatformMethods ||
          (methods.some(method => REGISTERED_PHONE_METHODS.has(method)) && methods.some(method => PLATFORM_CREDENTIAL_METHODS.has(method)));
        const employeeAttributesWithoutMfaMethodsMatch = !employeeAttributesWithoutMfaMethods ||
          (hasJobInfo(user) && methods.length === 0);
        const searchable = [user.displayName,user.userPrincipalName,user.company,user.department,user.jobTitle,user.officeLocation,user.employeeType,user.userType,...methods].join(" ").toLowerCase();
        return capabilityMatch && accountMatch && employmentMatch && smsMatch && telephonyOnlyMatch &&
          telephonyAndOtherNonPlatformMatch && telephonyAndPlatformMethodsMatch && softwareOathMatch && platformCredentialOnlyMatch &&
          employeeAttributesWithoutMfaMethodsMatch && searchable.includes(search);
      }).sort(compareDisplayName);
    }

    function clearAllFilters() {
      document.getElementById("typeFilter").value = "member";
      clearMultiFilter("companyFilter", "All companies");
      clearMultiFilter("officeFilter", "All offices");
      clearMultiFilter("departmentFilter", "All departments");

      document.getElementById("includeNonCapableFilter").checked = false;
      [
        "smsReadyFilter",
        "telephonyOnlyFilter",
        "telephonyAndOtherNonPlatformFilter",
        "telephonyPlatformMethodsFilter",
        "platformCredentialOnlyFilter",
        "softwareOtpFilter",
        "employeeAttributesNoMfaMethodsFilter"
      ].forEach(id => {
        document.getElementById(id).checked = false;
      });

      document.getElementById("searchBox").value = "";
      days = 30;
      document.querySelectorAll(".range-button").forEach(button => {
        button.setAttribute("aria-pressed", String(Number(button.dataset.days) === days));
      });
      document.querySelectorAll(".filter-group").forEach(group => { group.open = false; });
      document.querySelectorAll(".multi-filter").forEach(filter => { filter.open = false; });
      render();
    }

    function csvCell(value) {
      const text = String(value ?? "");
      const safeText = /^[\s]*[=+\-@]/.test(text) ? `'${text}` : text;
      return `"${safeText.replace(/"/g, '""')}"`;
    }

    function exportFilteredUsers() {
      const users = getFilteredUsers();
      const headers = [
        "Display name", "User principal name", "User type", "Account", "Company", "Job title",
        "Department", "Office location", "Employee type", "MFA status", "Registered factors",
        "Passkey", "Recent MFA sign-in"
      ];
      const rows = users.map(user => {
        const account = user.accountEnabled === null ? "Unknown" : user.accountEnabled ? "Enabled" : "Disabled";
        const mfaStatus = user.mfaRegistered === true ? "Registered" : user.mfaRegistered === false ? "Not registered" : "Not reported";
        let recentSignIn = "Not collected";
        if (SIGNIN_LOGS_COLLECTED) {
          const recent = eventsInRange(user).sort((a,b) => Date.parse(b.time) - Date.parse(a.time));
          const latest = recent[0];
          recentSignIn = latest
            ? `${(latest.methods || []).join(", ") || "MFA method unavailable"}; ${recent.length} sign-in${recent.length === 1 ? "" : "s"}; ${new Date(latest.time).toLocaleString()}`
            : "No activity";
        }
        return [
          user.displayName,
          user.userPrincipalName,
          user.userType,
          account,
          user.company,
          user.jobTitle,
          user.department,
          user.officeLocation,
          user.employeeType,
          mfaStatus,
          (user.methods || []).join("; "),
          user.hasPasskey ? "Yes" : "No",
          recentSignIn
        ];
      });
      const csv = [headers, ...rows].map(row => row.map(csvCell).join(",")).join("\r\n");
      const blob = new Blob(["\uFEFF", csv], {type: "text/csv;charset=utf-8"});
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `mfa-user-details-${new Date().toISOString().slice(0,10)}.csv`;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function render() {
      // Recompute summary cards, method counts, and user rows from the currently filtered cohort.
      const filtered = getFilteredUsers();
      const totalEnabledAccounts = filtered.filter(user => user.accountEnabled === true).length;
      const accountsWithJobInfo = filtered.filter(user => user.accountEnabled === true && hasJobInfo(user)).length;
      const mfaCapableUsers = filtered.filter(user => user.mfaCapable === true).length;
      const passkeys = filtered.filter(user => user.hasPasskey).length;
      const noPasskeys = filtered.length - passkeys;
      const registrationNotReported = filtered.filter(user => user.mfaCapable === null).length;
      const phoneUsers = filtered.filter(user => (user.methods || []).some(method => PHONE_METHODS.has(method)));
      const mobileUsers = filtered.filter(user => (user.methods || []).some(method => ["Mobile phone (SMS or voice call)","Alternate mobile phone"].includes(method)));
      const officeUsers = filtered.filter(user => (user.methods || []).includes("Office phone (voice call)"));
      const withAlternative = phoneUsers.filter(user => (user.methods || []).some(method => ALTERNATIVES.has(method))).length;
      const inRangeSignIns = filtered.flatMap(user => eventsInRange(user).map(event => ({...event,userId:user.id})));
      const smsUsers = filtered.filter(user => eventsInRange(user).some(event => (event.methods || []).includes("SMS")));
      const voiceUsers = filtered.filter(user => eventsInRange(user).some(event => (event.methods || []).some(method => ["Voice call","Voice call (mobile)","Alternate mobile voice","Office phone (voice)"].includes(method))));
      const smsWithAlternative = smsUsers.filter(user => hasAuthenticatorOrPasskey(user.methods || [])).length;
      const voiceWithAlternative = voiceUsers.filter(user => (user.methods || []).some(method => ALTERNATIVES.has(method))).length;
      const methodCounts = [...new Set([...METHODS,...filtered.flatMap(user => user.methods || []).filter(method => !METHODS.includes(method) && method !== HIDDEN_REGISTRATION_METHOD)])]
        .map(method => [method,filtered.filter(user => (user.methods || []).includes(method)).length]);
      const methodCountByName = new Map(methodCounts);
      const maxMethod = Math.max(1,...methodCounts.map(([,count]) => count));
      document.getElementById("registrationChart").innerHTML = filtered.length
        ? `<div class="method-groups">${REGISTRATION_METHOD_GROUPS.map(group => {
            const methods = [...methodCountByName.keys()].filter(method => group.methods.has(method));
            const rows = methods.map(method => {
              const count = methodCountByName.get(method);
              return `<div class="method-row"><span class="method-name">${escapeHtml(method)}</span><div class="bar-track"><div class="bar-fill" style="width:${width(count,maxMethod)}"></div></div><span class="count">${count}</span></div>`;
            }).join("");
            return `<section class="method-group ${group.className}"><h3 class="method-group-title">${group.title}</h3>${rows}</section>`;
          }).join("")}</div><div class="small-note">Users can have multiple factors.</div>`
        : `<div class="empty">No users match the selected filters.</div>`;

      document.getElementById("passkeySummary").innerHTML = `
        <div class="passkey-split">
          <div class="split-box"><span class="split-number">${totalEnabledAccounts}</span><span class="split-label">Total enabled accounts</span></div>
          <div class="split-box"><span class="split-number">${accountsWithJobInfo}</span><span class="split-label">Total accounts with job info</span></div>
          <div class="split-box"><span class="split-number">${mfaCapableUsers}</span><span class="split-label">MFA-capable users</span></div>
          <div class="split-box"><span class="split-number">${passkeys}</span><span class="split-label">Passkey registered</span></div>
          <div class="split-box"><span class="split-number">${noPasskeys}</span><span class="split-label">No passkey registered</span></div>
          <div class="split-box"><span class="split-number">${registrationNotReported}</span><span class="split-label">Registration data unavailable</span></div>
        </div>
        <div class="metrics">
          <span class="metric-label">Mobile phone registered (SMS/voice eligible)</span><span class="metric-value">${mobileUsers.length}</span>
          <span class="metric-label">Office phone registered (voice)</span><span class="metric-value">${officeUsers.length}</span>
          <span class="metric-label">Phone-factor users with another usable method</span><span class="metric-value">${withAlternative}</span>
          <span class="metric-label">Phone-factor users without another usable method</span><span class="metric-value">${phoneUsers.length - withAlternative}</span>
          <span class="metric-label">Users who signed in with SMS</span><span class="metric-value">${SIGNIN_LOGS_COLLECTED ? smsUsers.length : "—"}</span>
          <span class="metric-label">SMS users with authenticator or passkey</span><span class="metric-value">${SIGNIN_LOGS_COLLECTED ? smsWithAlternative : "—"}</span>
          <span class="metric-label">Users who signed in with voice</span><span class="metric-value">${SIGNIN_LOGS_COLLECTED ? voiceUsers.length : "—"}</span>
          <span class="metric-label">Voice users with another usable method</span><span class="metric-value">${SIGNIN_LOGS_COLLECTED ? voiceWithAlternative : "—"}</span>
        </div>`;
      document.getElementById("phoneCalloutCount").textContent = SIGNIN_LOGS_COLLECTED ? `${smsWithAlternative} / ${smsUsers.length}` : "Not collected";
      document.getElementById("phoneCallout").textContent = SIGNIN_LOGS_COLLECTED
        ? `${smsWithAlternative} of ${smsUsers.length} users signing in with SMS have Microsoft Authenticator or a passkey registered.`
        : "Sign-in log retrieval is temporarily disabled; SMS sign-in usage cannot be calculated.";

      const byMethod = new Map();
      inRangeSignIns.forEach(event => (event.methods || []).forEach(method => {
        if (!byMethod.has(method)) byMethod.set(method,{signIns:new Set(),users:new Set()});
        byMethod.get(method).signIns.add(event.id);
        byMethod.get(method).users.add(event.userId);
      }));
      const signInStats = [...byMethod.entries()].map(([method,item]) => [method,{count:item.signIns.size,users:item.users.size}]).sort((a,b) => b[1].count - a[1].count);
      const maxSignIn = Math.max(1,...signInStats.map(([,item]) => item.count));
      document.getElementById("signinRange").textContent = SIGNIN_LOGS_COLLECTED ? `${signInIds.size.toLocaleString()} successful sign-ins` : "Not collected";
      document.getElementById("signinDescription").textContent = SIGNIN_LOGS_COLLECTED
        ? "Authentication methods from successful sign-ins Graph marked as requiring MFA."
        : "Sign-in log retrieval is temporarily disabled.";
      document.getElementById("signinChart").innerHTML = SIGNIN_LOGS_COLLECTED && signInStats.length ? signInStats.map(([method,item]) =>
        `<div class="signin-row"><span class="method-name">${escapeHtml(method)}</span><div class="bar-track"><div class="bar-fill ${method === "Passkey" || method === "FIDO2 security key" ? "success" : method === "SMS" || method.startsWith("Voice") ? "warning" : ""}" style="width:${width(item.count,maxSignIn)}"></div></div><span class="signin-count">${item.count} sign-ins</span><span class="signin-users">${item.users} users</span></div>`
      ).join("") : `<div class="empty">${SIGNIN_LOGS_COLLECTED ? `No successful MFA-required sign-ins in the last ${days} day${days === 1 ? "" : "s"}.` : "Sign-in log collection is paused."}</div>`;

      const displayUsers = filtered;
      document.getElementById("userRows").innerHTML = displayUsers.length ? displayUsers.map(user => {
        const recent = eventsInRange(user).sort((a,b) => Date.parse(b.time) - Date.parse(a.time));
        const factors = user.methods?.length ? `<div class="chips">${user.methods.map(method => `<span class="chip ${PASSKEY_METHODS.has(method) ? "passkey" : ""}">${escapeHtml(method)}</span>`).join("")}</div>` : `<span class="secondary">${user.mfaCapable === null ? "Not reported" : "No factors listed"}</span>`;
        const mfaLabel = user.mfaRegistered === true ? "Registered" : user.mfaRegistered === false ? "Not registered" : "Not reported";
        const passkeyLabel = user.mfaCapable === null ? "Unknown" : (user.hasPasskey ? "Yes" : "No");
        const latest = recent[0];
        const latestMethod = latest ? (latest.methods || []).join(", ") : "";
        const recentText = !SIGNIN_LOGS_COLLECTED
          ? `<span class="secondary">Not collected</span>`
          : latest ? `<strong>${escapeHtml(latestMethod || "MFA method unavailable")}</strong><div class="secondary">${recent.length} sign-in${recent.length === 1 ? "" : "s"} · ${new Date(latest.time).toLocaleString()}</div>` : `<span class="secondary">No activity</span>`;
        return `<tr>
          <td><div class="person-name">${escapeHtml(user.displayName || "—")}</div><div class="secondary">${escapeHtml(user.userPrincipalName || "")}</div></td>
          <td>${escapeHtml(user.userType || "Unknown")}</td><td>${escapeHtml(user.company || "—")}</td>
          <td>${escapeHtml(user.jobTitle || "—")}</td><td>${escapeHtml(user.department || "—")}</td>
          <td>${escapeHtml(user.officeLocation || "—")}</td><td>${escapeHtml(user.employeeType || "—")}</td>
          <td>${status(user.mfaRegistered === true, mfaLabel)}</td><td>${factors}</td>
          <td>${status(user.hasPasskey, passkeyLabel)}</td><td>${recentText}</td>
        </tr>`;
      }).join("") : `<tr><td class="empty" colspan="11">No users match the selected filters.</td></tr>`;
      document.getElementById("rowCount").textContent = `Showing ${displayUsers.length.toLocaleString()} users`;
      document.getElementById("rangeFooter").textContent = SIGNIN_LOGS_COLLECTED ? `Rolling ${days}-day activity window` : "Sign-in log collection paused";
    }

    document.getElementById("generatedAt").textContent = new Date(DATA.generatedAt).toLocaleString();
    document.getElementById("clearFiltersButton").addEventListener("click", clearAllFilters);
    if (!SIGNIN_LOGS_COLLECTED) {
      document.querySelectorAll(".range-button").forEach(button => { button.disabled = true; });
      document.getElementById("smsReadyFilter").disabled = true;
      document.getElementById("smsFilterLabel").textContent = "SMS sign-in filter temporarily disabled";
    }
    populateMultiFilter("companyFilter","company","No company info","All companies");
    populateMultiFilter("officeFilter","officeLocation","No office location","All offices");
    populateMultiFilter("departmentFilter","department","No department","All departments");
    document.addEventListener("click", closeMultiFiltersOnOutsideClick);
    document.addEventListener("keydown", closeMultiFilterOnEscape);
    document.querySelectorAll(".range-button").forEach(button => button.addEventListener("click",() => {
      days = Number(button.dataset.days);
      document.querySelectorAll(".range-button").forEach(item => item.setAttribute("aria-pressed",String(item === button)));
      render();
    }));
    ["typeFilter","includeNonCapableFilter","smsReadyFilter","telephonyOnlyFilter","telephonyAndOtherNonPlatformFilter","telephonyPlatformMethodsFilter","platformCredentialOnlyFilter","softwareOtpFilter","employeeAttributesNoMfaMethodsFilter"].forEach(id => document.getElementById(id).addEventListener("change",render));
    document.getElementById("searchBox").addEventListener("input",render);
    document.getElementById("exportCsvButton").addEventListener("click",exportFilteredUsers);
    render();
  </script>
</body>
</html>
'@

# Resolve the destination and create its parent directory only when needed.
$html = $html.Replace("__REPORT_JSON__", $json)
$resolvedOutputPath = [System.IO.Path]::GetFullPath($OutputPath)
$outputDirectory = [System.IO.Path]::GetDirectoryName($resolvedOutputPath)
if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
[System.IO.File]::WriteAllText($resolvedOutputPath, $html, [System.Text.UTF8Encoding]::new($false))

Write-Host ""
Write-Host "HTML report created: $resolvedOutputPath" -ForegroundColor Green
Write-Host "Users included: $($reportUsers.Count); authentication registration records: $($registrationRows.Count); sign-in logs: not collected (temporarily disabled)."
Write-Warning "The report contains employee data. Protect the HTML file and share it only with authorized recipients."

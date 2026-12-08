## Generate MFA Security Report

Creates a standalone HTML report of enabled Microsoft Entra users, their MFA registrations and SSPR capability, and (for all-user reports) tenant-wide successful sign-in counts by authentication method. An optional group scope limits user data to enabled users in the selected group, including nested groups. Per-user last-used MFA method data is optional.

The company, office location, and department dropdowns support multiple selections with checkboxes. You can also choose up to three additional scalar Entra user attributes when prompted; each is added as a multi-select filter using the report label you provide. When per-user last-used method collection is enabled, its dropdown also supports multiple selections. Use **Select all** or **Clear** in a dropdown; with no options checked, all values are included. User-based charts, summaries, the table, and CSV export respond to these filters. The Passkeys & phone factors section includes a filtered count by last-used method; tenant-wide sign-in totals remain unchanged by user filters.

## Requirements

- Microsoft Graph PowerShell SDK
- Delegated Microsoft Graph permissions: `User.Read.All` and `AuditLog.Read.All`
- For group-scoped reports: delegated `GroupMember.Read.All`
- To collect per-user last-used methods: `UserAuthenticationMethod.Read.All` and a supported Microsoft Entra role (Global Reader, Authentication Administrator, or Privileged Authentication Administrator)

## Run

From this folder, run:

```powershell
.\Get-MfaSecurityReport.ps1
```

The script asks whether to collect per-user last-used sign-in methods. Press **Enter** to skip collection (the default). Collecting this data makes authentication-method requests for every enabled user and may take a very long time in large tenants.

The script also asks whether to include up to three additional Entra user attributes as report filters. Enter the Graph user attribute name (for example, `employeeType`) and the label to display in the report. Press **Enter** at the initial prompt to skip. These attributes are included in the retrieved user profiles and appear as multi-select filters in the report.

When `-GroupId` is omitted, the script prompts for an Entra group object ID. Press **Enter** at that prompt to include all enabled users. To pass a group directly:

```powershell
.\Get-MfaSecurityReport.ps1 -GroupId '00000000-0000-0000-0000-000000000000'
```

In group mode, user profiles, MFA registration details, and optional per-user authentication methods are retrieved only for enabled users in that group's direct or nested membership. The tenant-wide sign-in summary is omitted because Microsoft Graph does not provide a group-scoped version of that summary.

To collect the optional data without a prompt, pass:

```powershell
.\Get-MfaSecurityReport.ps1 -CollectPerUserLastUsedSignInMethod $true
```

To explicitly skip collection and the prompt, pass `$false`:

```powershell
.\Get-MfaSecurityReport.ps1 -CollectPerUserLastUsedSignInMethod $false
```

By default, the report is written as `Mfa-Security-Report.html` in the current directory. Set a different output path with:

```powershell
.\Get-MfaSecurityReport.ps1 -OutputPath 'C:\Reports\Mfa-Security-Report.html'
```

## Notes

- Without `-GroupId`, tenant-wide sign-in method counts are requested for 7 and 30 days and are not narrowed by user profile filters. Group-scoped reports omit these totals.
- Password and Temporary Access Pass (`temporaryAccessPass`) are excluded from the "Methods used to sign in" summaries.
- When collected, a user's last-used method is the authentication method with the newest `lastUsedDateTime` from `/beta/users/{id}/authentication/methods`. It may no longer be usable because Graph does not currently return an `isUsable` attribute. Password, email, security-question, QR-code, and Temporary Access Pass methods are excluded; methods without a usage timestamp are ignored. If collection is skipped, the report marks the data as **Not collected** and omits the per-user method filter and breakdown.
- The script batches per-user method requests in groups of 20. Microsoft Graph cautions against iterating the authentication-method API across an entire population for auditing; large tenants may take a very long time or encounter throttling.
- Sign-in summaries and per-user authentication-method details use Microsoft Graph beta APIs, which are subject to change.
- The generated report contains employee data. Store it securely and share it only with authorized recipients.

## Sample mockup

The sample uses fictional data and previews the report with optional per-user last-used method collection enabled.

[Open the sample MFA security report mockup](Mfa-Security-Report-Mockup.html)

![Screenshot of the sample MFA security report mockup](Mfa-Security-Report-Mockup.png)

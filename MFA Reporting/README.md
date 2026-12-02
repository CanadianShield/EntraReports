## Generate MFA Security Report

Creates a standalone HTML report of enabled Microsoft Entra users and their MFA registrations. The script reads user profiles (including jobe related data) and authentication-method registration details from Microsoft Graph, joins the records by user ID, and generates a report with filters, registration summaries, and CSV export.

The company, office location, and department dropdowns support multiple selections with checkboxes. Use **Select all** or **Clear** in a dropdown; with no options checked, all values are included.

## Requirements

- Microsoft Graph PowerShell SDK
- Delegated Microsoft Graph permissions: `User.Read.All` and `AuditLog.Read.All`

## Run

From this folder, run:

```powershell
.\Get-MfaSecurityReport.ps1
```

By default, the report is written as `Mfa-Security-Report.html` in the current directory. Set a different output path with:

```powershell
.\Get-MfaSecurityReport.ps1 -OutputPath 'C:\Reports\Mfa-Security-Report.html'
```

## Notes

- Sign-in log collection is currently disabled, so sign-in activity and SMS sign-in usage are not included.
- The generated report contains employee data. Store it securely and share it only with authorized recipients.

## Sample mockup

The sample uses fictional data and is for preview purposes only.

[Open the sample MFA security report mockup](Mfa-Security-Report-Mockup.html)

![Screenshot of the sample MFA security report mockup](Mfa-Security-Report-Mockup.png)

<#
.SYNOPSIS
    Logging & Monitoring Hardening Script

.DESCRIPTION
    Implements key actions from the "Logging and Monitoring" section:
    - Enables successful and failed Logon auditing and reads back the effective policy
    - Sets log capacity and verifies how each log handles new events when full
    - Configures PowerShell script block logging & transcription
    - Creates a custom Event Viewer view for security events

.NOTES
    Author: Ghazi Sultan
    Requires: PowerShell 5.1+, Local Admin rights
    Test before deployment in production.
#>

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

# Use the stable Logon subcategory GUID on all Windows display languages.
$logon = '{0CCE9215-69AE-11D9-BED3-505054503030}'
& auditpol.exe /set "/subcategory:$logon" /success:enable /failure:enable
if ($LASTEXITCODE -ne 0) { throw "auditpol /set failed with exit code $LASTEXITCODE." }
Write-Host "Effective Logon policy (expect success and failure):"
& auditpol.exe /get "/subcategory:$logon"
if ($LASTEXITCODE -ne 0) { throw "auditpol /get failed with exit code $LASTEXITCODE." }

# Keep existing automatic archives. Otherwise, rotate the oldest records when full.
foreach ($log in 'Security', 'System', 'Application') {
    $before = Get-WinEvent -ListLog $log
    $size = [Math]::Max([long]100MB, [long]$before.MaximumSizeInBytes)
    $mode = 'Circular'
    $options = @('/rt:false', '/ab:false')
    if ($before.LogMode -eq 'AutoBackup') {
        $mode = 'AutoBackup'
        $options = @('/rt:true', '/ab:true')
    }
    & wevtutil.exe sl $log "/ms:$size" @options
    if ($LASTEXITCODE -ne 0) { throw "Could not configure $log (exit $LASTEXITCODE)." }
    $after = Get-WinEvent -ListLog $log
    if ($after.LogMode -ne $mode -or $after.MaximumSizeInBytes -lt $size) {
        throw "$log did not retain the requested log size and mode."
    }
    Write-Host "$log configured for $($after.LogMode), $($after.MaximumSizeInBytes / 1MB) MB."
}

# -------------------------------
# Enable PowerShell Script Block Logging & Transcription
# -------------------------------
Write-Host "[*] Enabling PowerShell script block logging & transcription..." -ForegroundColor Cyan
try {
    foreach ($policy in 'ScriptBlockLogging', 'Transcription') {
        $key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\$policy"
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    }
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
                     -Name "EnableScriptBlockLogging" -Value 1 -Force
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" `
                     -Name "EnableTranscripting" -Value 1 -Force
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" `
                     -Name "OutputDirectory" -Value "C:\PowerShell_Logs" -Force
    New-Item -Path "C:\PowerShell_Logs" -ItemType Directory -Force | Out-Null
    Write-Host "[+] PowerShell logging enabled. Logs will be stored in C:\PowerShell_Logs" -ForegroundColor Green
} catch {
    throw "Failed to enable PowerShell logging: $_"
}

# -------------------------------
# Create Custom Event Viewer View (Security-focused)
# -------------------------------
Write-Host "[*] Creating custom Event Viewer view for critical security events..." -ForegroundColor Cyan
$customViewXml = @"
<ViewerConfig>
 <QueryConfig><QueryParams/><QueryNode><Name>Security Monitor</Name>
 <QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4720 or EventID=4722 or EventID=4723 or EventID=4724 or EventID=4725 or EventID=4726)]]</Select>
  </Query>
 </QueryList>
 </QueryNode></QueryConfig>
</ViewerConfig>
"@

$viewPath = "$env:ProgramData\Microsoft\Event Viewer\Views\Security_Monitor.xml"
New-Item -ItemType Directory -Path (Split-Path $viewPath) -Force | Out-Null
$customViewXml | Out-File -Encoding UTF8 -FilePath $viewPath
Write-Host "[+] Custom Event Viewer security view created at: $viewPath" -ForegroundColor Green

# -------------------------------
# Final Output
# -------------------------------
Write-Host "`n[✔] Logging & Monitoring configuration completed." -ForegroundColor Green
Write-Host "Tip: Configure Windows Event Forwarding or SIEM integration for centralized monitoring." -ForegroundColor Yellow

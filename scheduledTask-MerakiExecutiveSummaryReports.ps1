# ============================================================
# Meraki MSP Quarterly Summary - Scheduled Task Setup
# Runs at 02:00 on the first day after each quarter ends.
# Fires 4 hours after the audit starts at 22:00, ensuring
# the audit has fully completed before PDF generation.
#
#   Q1 audit Mar 31 22:00  ->  Summary Apr  1 02:00
#   Q2 audit Jun 30 22:00  ->  Summary Jul  1 02:00
#   Q3 audit Sep 30 22:00  ->  Summary Oct  1 02:00
#   Q4 audit Dec 31 22:00  ->  Summary Jan  1 02:00
# ============================================================

$TaskName   = "Meraki-MSP-Quarterly-Summary"
$PythonPath = "C:\Program Files\Python312\python.exe"
$ScriptPath = "C:\LOGS\Meraki\meraki_executive_summary.py"

# --- Validate paths ---
if (!(Test-Path $PythonPath)) { throw "Python not found at: $PythonPath" }
if (!(Test-Path $ScriptPath)) { throw "Script not found at: $ScriptPath" }

# --- Remove existing task if it exists ---
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Existing task '$TaskName' removed."
}

# --- Build task XML ---
# Four CalendarTrigger blocks, one per quarter result day.
# Network not required - script reads local files only.
$TaskXML = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Meraki MSP quarterly executive summary - runs at 02:00 the day after each quarter ends. Reads local audit output only, no API calls.</Description>
  </RegistrationInfo>
  <Triggers>
    <!-- Q1 result: April 1 at 02:00 (audit was March 31 22:00) -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T02:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth><Day>1</Day></DaysOfMonth>
        <Months><April /></Months>
      </ScheduleByMonth>
    </CalendarTrigger>
    <!-- Q2 result: July 1 at 02:00 (audit was June 30 22:00) -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T02:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth><Day>1</Day></DaysOfMonth>
        <Months><July /></Months>
      </ScheduleByMonth>
    </CalendarTrigger>
    <!-- Q3 result: October 1 at 02:00 (audit was September 30 22:00) -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T02:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth><Day>1</Day></DaysOfMonth>
        <Months><October /></Months>
      </ScheduleByMonth>
    </CalendarTrigger>
    <!-- Q4 result: January 1 at 02:00 (audit was December 31 22:00) -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T02:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth><Day>1</Day></DaysOfMonth>
        <Months><January /></Months>
      </ScheduleByMonth>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <Enabled>true</Enabled>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$PythonPath</Command>
      <Arguments>"$ScriptPath"</Arguments>
    </Exec>
  </Actions>
</Task>
"@

# --- Register task via XML ---
try {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Xml      $TaskXML `
        -Force | Out-Null
    Write-Host "Task '$TaskName' created successfully."
    Write-Host "  Execute : $PythonPath"
    Write-Host "  Script  : $ScriptPath"
    Write-Host "  Schedule: Apr 1 | Jul 1 | Oct 1 | Jan 1 at 02:00 (SYSTEM / Highest)"
    Write-Host "  Network : Not required (local file reads only)"
    Write-Host "  Limit   : 1 hour (PT1H)"
}
catch {
    Write-Error "Failed to create task: $_"
    exit 1
}
# ============================================================
# Meraki MSP Monthly Stable Firmware - Scheduled Task Setup
# Uses XML registration for exact first-Sunday-of-month trigger
# ============================================================

$TaskName   = "Meraki-MSP-Monthly-Stable-Firmware"
$PythonPath = "C:\Program Files\Python312\python.exe"
$ScriptPath = "C:\LOGS\Meraki\meraki_msp_monthly_stable_upgrade.py"

# --- Validate paths ---
if (!(Test-Path $PythonPath)) { throw "Python not found at: $PythonPath" }
if (!(Test-Path $ScriptPath)) { throw "Script not found at: $ScriptPath" }

# --- Remove existing task if it exists ---
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Existing task '$TaskName' removed."
}

# --- Build task XML directly ---
# This is the only reliable way to express "first Sunday of every month"
# in PowerShell 5.1 - New-ScheduledTaskTrigger does not support this natively
$TaskXML = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Meraki MSP monthly stable firmware upgrade - first Sunday of each month</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2024-01-01T01:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonthDayOfWeek>
        <Weeks>
          <Week>2</Week>
        </Weeks>
        <DaysOfWeek>
          <Sunday />
        </DaysOfWeek>
        <Months>
          <January /><February /><March /><April />
          <May /><June /><July /><August />
          <September /><October /><November /><December />
        </Months>
      </ScheduleByMonthDayOfWeek>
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
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <Enabled>true</Enabled>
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
    Write-Host "  Schedule: First Sunday of every month at 01:00 (SYSTEM / Highest)"
}
catch {
    Write-Error "Failed to create task: $_"
    exit 1
}
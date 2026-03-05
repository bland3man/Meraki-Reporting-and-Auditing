# ============================================================
# Meraki MSP Quarterly Audit - Scheduled Task Setup
# Runs last day of each quarter at 22:00
#   Q1: March 31  | Q2: June 30
#   Q3: Sept 30   | Q4: December 31
# ============================================================

$TaskName   = "Meraki-MSP-Quarterly-Audit"
$PythonPath = "C:\Program Files\Python312\python.exe"
$ScriptPath = "C:\LOGS\Meraki\meraki_Audit.py"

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
# Four separate CalendarTrigger blocks because quarter-end days differ:
#   March=31, June=30, September=30, December=31
$TaskXML = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Meraki MSP quarterly audit - last day of each quarter at 22:00</Description>
  </RegistrationInfo>
  <Triggers>

    <!-- Q1: March 31 at 22:00 -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T22:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth>
          <Day>31</Day>
        </DaysOfMonth>
        <Months>
          <March />
        </Months>
      </ScheduleByMonth>
    </CalendarTrigger>

    <!-- Q2: June 30 at 22:00 -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T22:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth>
          <Day>30</Day>
        </DaysOfMonth>
        <Months>
          <June />
        </Months>
      </ScheduleByMonth>
    </CalendarTrigger>

    <!-- Q3: September 30 at 22:00 -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T22:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth>
          <Day>30</Day>
        </DaysOfMonth>
        <Months>
          <September />
        </Months>
      </ScheduleByMonth>
    </CalendarTrigger>

    <!-- Q4: December 31 at 22:00 -->
    <CalendarTrigger>
      <StartBoundary>2024-01-01T22:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth>
          <Day>31</Day>
        </DaysOfMonth>
        <Months>
          <December />
        </Months>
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
    Write-Host "  Schedule: Mar 31 | Jun 30 | Sep 30 | Dec 31 at 22:00 (SYSTEM / Highest)"
}
catch {
    Write-Error "Failed to create task: $_"
    exit 1
}
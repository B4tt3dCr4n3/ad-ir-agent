<#
.SYNOPSIS
  Перевести агента Caldera на цьому хості під заданий привілейований акаунт
  (scheduled task), прибравши autologon-залежний Run-ключ (ADR 0014, in-place).

  Ідемпотентний. Не містить секретів: акаунт і пароль — параметри (з .env).
  Запуск per-host через WinRM (див. ludus/apply-caldera-runas.py).

.PARAMETER User
  Актор, напр. "galactic\darth.vader" (galactic-хости) або "rebel\luke.skywalker".
.PARAMETER Password
  Пароль актора (береться з .env, не комітиться).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$User,
    [Parameter(Mandatory = $true)][string]$Password
)
# === BODY === (драйвер WinRM передає $User/$Password як змінні й шле все нижче)

$ErrorActionPreference = 'Stop'
$TaskName = 'CalderaAgent'
$RunKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValue = 'caldera'
$log = [System.Collections.Generic.List[string]]::new()
function Note($m) { $log.Add($m) }

# 1) Визначити команду запуску агента: з Run-ключа або з наявного таска CalderaAgent.
$exe = $null; $arguments = $null
$runCmd = (Get-ItemProperty -Path $RunKey -Name $RunValue -ErrorAction SilentlyContinue).$RunValue
if ($runCmd) {
    # формат: "<powershell.exe>" <args...>  або  path args
    if ($runCmd -match '^\s*"([^"]+)"\s*(.*)$') { $exe = $matches[1]; $arguments = $matches[2] }
    elseif ($runCmd -match '^\s*(\S+)\s*(.*)$') { $exe = $matches[1]; $arguments = $matches[2] }
    Note "джерело команди: Run-ключ"
}
else {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        $act = $existing.Actions | Select-Object -First 1
        $exe = $act.Execute; $arguments = $act.Arguments
        Note "джерело команди: наявний таск $TaskName"
    }
}
if (-not $exe) { throw "не знайдено команди запуску агента (ні Run-ключа '$RunValue', ні таска '$TaskName')" }
Note "команда агента: $exe $arguments"

# 2) Зупинити поточний таск і процес агента (щоб не лишилось дубля під старою ідентичністю).
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Note "старий таск $TaskName прибрано"
}
# sandcat маскується під splunkd.exe (exe_name у Caldera); зупиняємо лише його.
$killed = 0
foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='splunkd.exe'" -ErrorAction SilentlyContinue)) {
    try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; $killed++ } catch {}
}
if ($killed) { Note "зупинено процесів агента (splunkd.exe): $killed" }

# 3) Прибрати Run-ключ, щоб autologon-користувач не піднімав свого агента.
if ($runCmd) {
    Remove-ItemProperty -Path $RunKey -Name $RunValue -ErrorAction SilentlyContinue
    Note "Run-ключ '$RunValue' прибрано"
}

# 4) Зареєструвати таск під актором: AtStartup, найвищі привілеї, LogonType Password.
#    Task Scheduler при реєстрації з паролем сам надає право 'Log on as a batch job'.
$action = New-ScheduledTaskAction -Execute $exe -Argument $arguments
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -User $User -Password $Password -RunLevel Highest | Out-Null
Note "таск $TaskName зареєстровано під $User (Highest, AtStartup)"

# 5) Запустити одразу (без reboot) і коротко перевірити.
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 3
$info = Get-ScheduledTaskInfo -TaskName $TaskName
$principal = (Get-ScheduledTask -TaskName $TaskName).Principal.UserId
Note "принципал таска: $principal; LastTaskResult=$($info.LastTaskResult)"

"OK " + ($log -join " | ")

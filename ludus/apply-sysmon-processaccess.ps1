<#
  apply-sysmon-processaccess.ps1 — вмикає Sysmon ProcessAccess (event 10) для lsass
  (ADR 0012, паритет телеметрії для LLM-детекту LSASS-дампа).

  Навіщо: конфіг SwiftOnSecurity лишає ProcessAccess порожнім (нічого не логує),
  тож event 10 (доступ до пам'яті lsass) не генерується і LLM не бачить дампа.
  Правило логує доступ до lsass.exe, ВИКЛЮЧАЮЧИ відомих легітимних читачів
  (Elastic Endpoint/Agent, системні процеси) — інакше ~8-23k подій/хв.

  Ідемпотентно; запускати на КОЖНОМУ Windows-хості з правами адміна (напр. через WinRM).
  Потрібно після повного ребілду лаби (на хостах) — у golden-снапшоті вже збережено.
#>
$path = "C:\Program Files (x86)\Sysmon\Sysmon.xml"
$exe  = "C:\Program Files (x86)\Sysmon\Sysmon.exe"
$clean = @'
<!--SYSMON EVENT ID 10 : INTER-PROCESS ACCESS [ProcessAccess]-->
	<RuleGroup name="" groupRelation="or">
		<ProcessAccess onmatch="exclude"> <!-- ADIR-lsass: drop known-good lsass readers -->
			<SourceImage condition="contains">\Elastic\</SourceImage>
			<SourceImage condition="end with">MsMpEng.exe</SourceImage>
			<SourceImage condition="end with">\svchost.exe</SourceImage>
			<SourceImage condition="end with">\wininit.exe</SourceImage>
			<SourceImage condition="end with">\csrss.exe</SourceImage>
			<SourceImage condition="end with">\services.exe</SourceImage>
			<SourceImage condition="end with">\lsass.exe</SourceImage>
			<SourceImage condition="end with">\wmiprvse.exe</SourceImage>
		</ProcessAccess>
		<ProcessAccess onmatch="include"> <!-- ADIR-lsass -->
			<TargetImage name="ADIR-lsass" condition="image">lsass.exe</TargetImage>
		</ProcessAccess>
	</RuleGroup>
'@
$c = Get-Content $path -Raw
# Замінити весь RuleGroup ProcessAccess (якір — унікальний коментар event 10)
$c = [regex]::Replace($c, '(?s)<!--SYSMON EVENT ID 10 : INTER-PROCESS ACCESS \[ProcessAccess\]-->.*?</RuleGroup>', $clean, 1)
[System.IO.File]::WriteAllText($path, $c)
& $exe -c $path   # перезавантажити конфіг у драйвер; очікується exit 0 + "Configuration updated."

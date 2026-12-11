# ============================================================================
# NAME: AUTOMATION - IIS Vulnerability Component Detection
# AUTHORED BY: Cogan Goldwater
# TYPE: Evaluation
# SCOPE: Windows workstations and servers
# VERSION: 2026.12.11-v2-PILOT
# EXECUTION: Windows PowerShell 5.1, native architecture, SYSTEM
# VARIABLES: None
# OUTPUT TOKENS: TRIGGER | NO_ACTION | ERROR; exit 0
# CUSTOM FIELDS: None
# LOGGING PATH: C:\MME\AutoLogs\IIS_Vulnerability_Component_Detection.log
# DESCRIPTION: Detects applicable IIS, ASP.NET and HTTP.sys components and
# evaluates security patch compliance, including superseding cumulative updates.
# CVE COVERAGE:
#   CVE-2026-142748 - NemesIIS
#   CVE-2026-145705 - IIS2Bleed
#   CVE-2026-105519 - IIS Access Restriction Bypass
# READ-ONLY: No remediation, configuration changes, patching or restarts.
# ============================================================================
$ErrorActionPreference='Stop'
$log='C:\MME\AutoLogs\IIS_Vulnerability_Component_Detection.log'
$token='ERROR'; $summary='Not completed'; $stage='Initialize'
function Log([string]$message) {
    Add-Content -LiteralPath $log -Value ('{0} {1}' -f [DateTime]::UtcNow.ToString('o'),$message) -Encoding UTF8
}
try {
    $null=New-Item -ItemType Directory -Path (Split-Path $log) -Force
    Log 'Start Build=2026.12.11-v2-PILOT'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Requires native 64-bit PowerShell.' }
    $stage='Components'
    $iis=$null -ne (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)
    $http=Test-Path -LiteralPath "$env:windir\System32\drivers\http.sys" -PathType Leaf
    $asp=Test-Path -LiteralPath "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll" -PathType Leaf
    $asp=$asp -or (Test-Path -LiteralPath "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll" -PathType Leaf)
    # Registry URL reservations are not evidence of active consumers. Query HTTP service state only if running.
    $activeHttp=$false; $httpState='NotRunning'
    if ($http) {
        $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='HTTP'"
        if ($driver -and $driver.State -eq 'Running') {
            $raw=@(& "$env:windir\System32\netsh.exe" http show servicestate view=requestq verbose=no 2>&1)
            if ($LASTEXITCODE -ne 0) { throw "HTTP service state query failed: $LASTEXITCODE" }
            # URL registrations in service state indicate active HTTP.sys consumers.
            $activeHttp=($raw -join "`n") -match '(?im)^\s*https?://\S+'
            $httpState=if ($activeHttp) {'ActiveURLs'} else {'NoURLsObserved'}
        }
    }
    $stage='PatchBaseline'
    $os=Get-CimInstance Win32_OperatingSystem
    $build=[int]$os.BuildNumber; $server=$os.ProductType -ne 1
    $ubr=[int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR).UBR
    $release=0
    $netReg=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    if ($netReg) { $release=[int]$netReg.Release }
    $pending=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    Log "OS=$($os.Caption) Build=$build UBR=$ubr Release=$release IIS=$iis ASPNET=$asp HTTPsys=$http HTTPUsage=$httpState RebootPending=$pending"
    # Separate Dec 8 HTTP.sys baseline from Dec 10 IIS baseline. Unknown thresholds remain review items.
    $osKB=''; $oob=0; $httpMin=0; $netKB=''; $netMin=''; $v2Min=''; $netInOS=$false; $httpListed=$false
    switch ($build) {
        14393 { $osKB='5143581'; $oob=9784; if ($release -ge 528040 -and $release -lt 533320) {$netKB='5137295';$netMin='4.8.4813.0'} elseif ($release -ge 394802 -and $release -lt 528040) {$netKB='5134786';$netInOS=$true;$netMin='4.7.4152.0'}; $v2Min='2.0.50727.8990' }
        17763 { $osKB='5143582';$oob=9625;$httpMin=9623;$httpListed=$true; if ($release -ge 528040 -and $release -lt 533320) {$netKB='5137289';$netMin='4.8.4813.0'} elseif ($release -ge 394802 -and $release -lt 528040) {$netKB='5137290';$netMin='4.7.4152.0'}; $v2Min='2.0.50727.9077' }
        20348 { $osKB='5143584';$oob=6019;$httpMin=6016;$httpListed=$true; if ($release -ge 533320) {$netKB='5137284';$netMin='4.8.9366.0'} elseif ($release -ge 528040) {$netKB='5137287';$netMin='4.8.4813.0'}; $v2Min='2.0.50727.9192' }
        26100 { $httpListed=$true; if ($server) {$osKB='5143580';$oob=34034;$httpMin=34029;$v2Min='2.0.50727.9192'} else {$osKB='5143579';$oob=10251}; if ($release -ge 533320) {$netKB='5137282';$netMin='4.8.9366.0'} }
        {$_ -in @(19044,19045)} { $osKB='5143583';$oob=7943;$httpListed=$true; if ($release -ge 533320) {$netKB='5137285'} elseif ($release -ge 528040) {$netKB='5137288'} }
        26200 { $osKB='5143579';$oob=10251;$httpListed=$true;if ($release -ge 533320) {$netKB='5137282';$netMin='4.8.9366.0'} }
        26300 { $osKB='5143579';$oob=10251;$httpListed=$true;if ($release -ge 533320) {$netKB='5137299'} }
        28000 { $osKB='5143578';$oob=3782;$httpListed=$true;if ($release -ge 533320) {$netKB='5137297'} }
    }
    $nem='NotDetected';$bleed='NotDetected';$bypass='NotDetected';$targets=@()
    if ($iis) {
        if ($oob -eq 0) {$bypass='ReviewRequired'} elseif ($ubr -ge $oob) {$bypass='Patched'} else {$bypass='PatchRequired';$targets+=$osKB}
    }
    if ($http -and ($iis -or $activeHttp)) {
        if (-not $httpListed) {$bleed='ReviewRequired'} elseif ($oob -gt 0 -and $ubr -ge $oob) {$bleed='Patched'} elseif ($httpMin -gt 0 -and $ubr -ge $httpMin) {$bleed='Patched'} elseif ($httpMin -gt 0) {$bleed='PatchRequired';if ($osKB) {$targets+=$osKB}} else {$bleed='ReviewRequired';if ($osKB) {$targets+=$osKB}}
    }
    if ($iis -and $asp) {
        $stage='DotNetPatch'
        $nem='ReviewRequired'
        if ($netKB) {
            # Reuse established server thresholds. Where no threshold is established, exact KB is evidence only.
            $versionsOK=$true;$found=0;$unknown=$false
            foreach ($family in @('Framework','Framework64')) {
                foreach ($runtime in @('v4.0.30319','v2.0.50727')) {
                    $path=Join-Path $env:windir "Microsoft.NET\$family\$runtime\System.Web.dll"
                    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {continue}
                    $found++
                    $min=if ($runtime -eq 'v4.0.30319') {$netMin} else {$v2Min}
                    if (-not $min) {$unknown=$true;continue}
                    try {
                        $v=(Get-Item -LiteralPath $path).VersionInfo
                        $actual=[version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart)
                        Log "DLL=$path Actual=$actual Required=$min"
                        if ($actual -lt [version]$min) {$versionsOK=$false}
                    } catch [System.IO.IOException] {$unknown=$true;Log "WARN DLL read unavailable: $path"}
                }
            }
            if ($netInOS -and $ubr -lt 9782) {$versionsOK=$false}
            if ($found -gt 0 -and $versionsOK -and -not $unknown) {$nem='Patched'}
            elseif (-not $versionsOK) {$nem='PatchRequired';$targets+=$netKB}
            else {
                $reported=Get-HotFix -Id ('KB'+$netKB) -ErrorAction SilentlyContinue
                if ($reported) {$nem='KBReported_ReviewRequired'} else {$nem='PatchOrReviewRequired';$targets+=$netKB}
            }
        }
    }
    $review=(@($nem,$bleed,$bypass) | Where-Object {$_ -notin @('Patched','NotDetected')})
    $token=if (@($review).Count -gt 0) {'TRIGGER'} else {'NO_ACTION'}
    $summary="IIS=$iis ASPNET=$asp HTTPsys=$http HTTPUsage=$httpState NemesIIS=$nem IIS2Bleed=$bleed CVE105519=$bypass TargetKBs=$((@($targets | Sort-Object -Unique)) -join ',') RebootPending=$pending"
    Log "Final $token $summary"
} catch {
    $token='ERROR';$summary="Stage=$stage Type=$($_.Exception.GetType().Name) Reason=$($_.Exception.Message)"
    try {Log "Final $token $summary"} catch {}
}
Write-Output ('{0} | {1}' -f $token,($summary -replace '[\r\n|]',' '))
exit 0

# ============================================================================
# NAME: AUTOMATION - ASP.NET Security Patching
# AUTHORED BY: Cogan Goldwater
# TYPE: Technician-initiated remediation (pilot)
# SCOPE: Windows Server 2016, 2019, 2022, 2025; mapped security updates only
# VARIABLES: None
# OUTPUT TOKENS: RESULT | NO_ACTION | ERROR; exit 0
# CUSTOM FIELDS: lastRemediationDate (overwrite); remediationSummary (append)
# LOGGING PATH: C:\MME\AutoLogs\ASPNet_Security_Patching.log
# DESCRIPTION: Fixed Microsoft MSU URLs, sequential WUSA installation, version verification.
# No IIS changes, key rotation, automatic reboot or unrelated updates.
# ============================================================================
$ScriptBuild='2026.12.10-Patching-v12-MSU-PILOT'
$RecoveryCaseId='NemesIIS-2026-12'
$LogPath='C:\MME\AutoLogs\ASPNet_Security_Patching.log'
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
function Write-Log {
    param([string]$Level,[string]$Message)
    $safe = $Message -replace '[\r\n|]',' '
    Add-Content -LiteralPath $LogPath -Value ('{0} [{1}] {2}' -f [DateTime]::UtcNow.ToString('o'),$Level,$safe) -Encoding UTF8 -ErrorAction Stop
}
function Get-PatchState {
    $os = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    if ($os.ProductType -eq 1 -or $build -notin @(14393,17763,20348,26100)) { throw 'MME_CHECK: Unsupported server build; manual patching required.' }
    $release = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release).Release
    $netKB = $null; $osKB = $null; $parentKB = $null
    switch ($build) {
        26100 { if ($release -lt 533320) { throw 'MME_CHECK: Unexpected .NET release.' }; $required='4.8.9366.0'; $v2required='2.0.50727.9192'; $minUbr=34029; $netKB='5137282'; $osKB='5134635' }
        20348 { if ($release -ge 533320) { $required='4.8.9366.0'; $netKB='5137284' } elseif ($release -ge 528040) { $required='4.8.4813.0'; $netKB='5137287' } else { throw 'MME_CHECK: Unexpected .NET release.' }; $v2required='2.0.50727.9192'; $minUbr=6016; $osKB='5133464'; $parentKB='5139776' }
        17763 { if ($release -ge 533320) { throw 'MME_CHECK: Unexpected .NET release.' }; if ($release -ge 528040) { $required='4.8.4813.0'; $netKB='5137289' } elseif ($release -ge 394802) { $required='4.7.4152.0'; $netKB='5137290' } else { throw 'MME_CHECK: Unsupported .NET release.' }; $v2required='2.0.50727.9077'; $minUbr=9623; $osKB='5134640'; $parentKB='5139772' }
        14393 { if ($release -ge 533320) { throw 'MME_CHECK: Unexpected .NET release.' }; if ($release -ge 528040) { $required='4.8.4813.0'; $netKB='5137295' } elseif ($release -ge 394802) { $required='4.7.4152.0'; $netKB='5134786' } else { throw 'MME_CHECK: Unsupported .NET release.' }; $v2required='2.0.50727.8990'; $minUbr=9782; $osKB='5134786' }
    }
    $ubr = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR).UBR
    $boot=$os.LastBootUpTime.ToUniversalTime().ToString('o')
    $net35 = Get-WindowsFeature -Name NET-Framework-Core -ErrorAction Stop
    if ($null -eq $net35) { throw 'MME_CHECK: Cannot determine .NET 3.5 feature status.' }
    $hotfixes=@(); try { $hotfixes=@(Get-HotFix | ForEach-Object { $_.HotFixID }) } catch { Write-Log 'WARN' "QFE inventory unavailable Type=$($_.Exception.GetType().Name); DLL/build checks remain authoritative." }
    Write-Log 'INFO' "OS=$($os.Caption) Build=$build UBR=$ubr RequiredUBR=$minUbr NetRelease=$release Net35=$($net35.Installed) BootUtc=$boot"
    Write-Log 'INFO' "PatchMap NetKB=$netKB OSKB=$osKB ParentKB=$parentKB NetKBReported=$($hotfixes -contains ('KB'+$netKB)) OSKBReported=$($hotfixes -contains ('KB'+$osKB))"
    $checks=@(@{Dir='v4.0.30319';Min=$required;KB=$netKB;Root=(Join-Path $env:windir 'Microsoft.NET\assembly');Prefix='v4.0_4.0.0.0__'})
    if ($net35.Installed) { $v2KB=$netKB; if ($build -eq 14393) { $v2KB=$osKB }; $checks+=@{Dir='v2.0.50727';Min=$v2required;KB=$v2KB;Root=(Join-Path $env:windir 'assembly');Prefix='2.0.0.0__'} }
    $missing=@()
    # On 2016 this also gates on the December OS cumulative update as requested.
    if ($ubr -lt $minUbr) { $missing+=$osKB }
    foreach ($check in $checks) {
        foreach ($framework in @('Framework','Framework64')) {
            $file=Get-Item -LiteralPath (Join-Path $env:windir "Microsoft.NET\$framework\$($check.Dir)\System.Web.dll")
            $v=$file.VersionInfo; $actual=[version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart)
            Write-Log 'INFO' "DLL=$($file.FullName) Actual=$actual Required=$($check.Min) MeetsThreshold=$($actual -ge [version]$check.Min)"
            if ($actual -lt [version]$check.Min) { $missing+=$check.KB }
        }
        $found=0
        foreach ($cache in @('GAC_MSIL','GAC_32','GAC_64','GAC')) {
            $folder=Join-Path $check.Root "$cache\System.Web"
            if (-not (Test-Path -LiteralPath $folder)) { continue }
            foreach ($dir in @(Get-ChildItem -LiteralPath $folder -Directory -Force)) {
                if (-not $dir.Name.StartsWith($check.Prefix,[StringComparison]::OrdinalIgnoreCase)) { continue }
                $file=Get-Item -LiteralPath (Join-Path $dir.FullName 'System.Web.dll')
                $v=$file.VersionInfo; $actual=[version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart); $found++
                Write-Log 'INFO' "GAC=$($file.FullName) Actual=$actual Required=$($check.Min) MeetsThreshold=$($actual -ge [version]$check.Min)"
                if ($actual -lt [version]$check.Min) { $missing+=$check.KB }
            }
        }
        if ($found -eq 0) { throw 'MME_CHECK: Applicable System.Web GAC assembly not found.' }
    }
    $pending=$false
    foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
        if (Test-Path -LiteralPath $path) { $pending=$true; Write-Log 'WARN' "Pending reboot indicator=$path" }
    }
    $systemInfo=New-Object -ComObject Microsoft.Update.SystemInfo
    if ($systemInfo.RebootRequired) { $pending=$true; Write-Log 'WARN' 'Windows Update reports reboot required.' }
    $missing=@($missing | Sort-Object -Unique)
    Write-Log 'INFO' "PatchState MissingKBs=$($missing -join ',') RebootPending=$pending"
    return [pscustomobject]@{Missing=$missing; NetKB=$netKB; OSKB=$osKB; ParentKB=$parentKB; Boot=$boot; Pending=$pending; Build=$build; UBR=$ubr; ReportedKBs=@($hotfixes)}
}
# Retry only transient Windows sharing violations; other verification errors remain fatal.
function Get-PatchStateWithRetry {
    for ($attempt=1; $attempt -le 4; $attempt++) {
        try { return (Get-PatchState) } catch {
            if ($_.Exception.HResult -ne -2147024864 -or $attempt -eq 4) { throw }
            Write-Log 'WARN' "Patch verification sharing violation Attempt=$attempt RetrySeconds=5"
            Start-Sleep -Seconds 5
        }
    }
}
function Test-TargetsReported {
    param($State)
    foreach ($kb in $State.Missing) {
        if (('KB'+$kb) -notin $State.ReportedKBs) { return $false }
    }
    return ($State.Missing.Count -gt 0)
}
# Fixed package URLs for the approved December security baseline.
$PackageUrls=@{
    '5043080'='https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/d8b7f92b-bd35-4b4c-96e5-46ce984b31e0/public/windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu'
    '5133464'='https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5133464-x64_03280fdd4419915e875b858fd85926b3b376d546.msu'
    '5134635'='https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/f321f7a8-2097-4fbd-8270-d2160a7f4f31/public/windows11.0-kb5134635-x64_39198a99115deedebc29b7aa44bd3746df594696.msu'
    '5134640'='https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134640-x64_9d1428622b27678313a588b26212f593d05aa4da.msu'
    '5134786'='https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5134786-x64_1498fc079b1f3c70dc69653c435792a33b606c28.msu'
    '5137282'='https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/940be41d-b818-4d89-8567-4d27a94b54c4/public/windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu'
    '5137284'='https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137284-x64-ndp481_5c0042077c156198fe75e13ab56d5e8fdb854723.msu'
    '5137287'='https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu'
    '5137289'='https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137289-x64-ndp48_5d3b4f017d57280abb45c0854871a2cf447a75b4.msu'
    '5137290'='https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137290-x64_b2bf6dc14335be77b22e703848812954a6cdca6c.msu'
    '5137295'='https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137295-x64-ndp48_eb1ccfedc79b8ab6da4e1084f3139ee6e71c2205.msu'
}
function Get-StaticPackage {
    param([string]$KB)
    if (-not $PackageUrls.ContainsKey($KB)) { throw 'MME_CHECK: No approved static MSU URL for mapped KB.' }
    $url=$PackageUrls[$KB]
    Write-Log 'INFO' "Static package KB=$KB URL=$url"
    return [pscustomobject]@{KB=$KB;Url=$url}
}
function Install-StaticPackage {
    param($State,$Package)
    $folder=Join-Path $env:windir ('Temp\MME-MSU-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $folder
    try {
        $uri=[uri]$Package.Url
        $file=Join-Path $folder ([IO.Path]::GetFileName($uri.AbsolutePath))
        Write-Log 'INFO' "Download BEGIN KB=$($Package.KB)"
        Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $file -TimeoutSec 1800 -MaximumRedirection 0
        Write-Log 'INFO' "MSU Download KB=$($Package.KB) Bytes=$((Get-Item -LiteralPath $file).Length) SHA256=$((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash)"
        $expectedHash=[regex]::Match([IO.Path]::GetFileName($uri.AbsolutePath),'(?i)_([0-9a-f]{40})\.msu$')
        if (-not $expectedHash.Success -or (Get-FileHash -LiteralPath $file -Algorithm SHA1).Hash -ne $expectedHash.Groups[1].Value) { throw 'MME_CHECK: Downloaded MSU hash does not match approved filename.' }
        # WUSA validates the original signed Microsoft package and handles dependencies.
        Write-Log 'INFO' "PATCH_INSTALL_BEGIN Case=$RecoveryCaseId Boot=$($State.Boot) KBs=$($Package.KB) Source=MSU"
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $p=Start-Process -FilePath "$env:windir\System32\wusa.exe" -ArgumentList @(('"'+$file+'"'),'/quiet','/norestart') -PassThru
        Write-Log 'INFO' "WUSA started KB=$($Package.KB) PID=$($p.Id)"
        while (-not $p.WaitForExit(30000)) {
            Write-Log 'INFO' "WUSA running KB=$($Package.KB) ElapsedSeconds=$([int]$timer.Elapsed.TotalSeconds)"
        }
        $p.Refresh()
        Write-Log 'INFO' "WUSA finished KB=$($Package.KB) ExitCode=$($p.ExitCode) ElapsedSeconds=$([int]$timer.Elapsed.TotalSeconds)"
        if ($p.ExitCode -notin @(0,3010,2359302)) { throw "MME_CHECK: WUSA failed with exit code $($p.ExitCode)." }
        return [pscustomobject]@{KB=$Package.KB; ExitCode=$p.ExitCode; Reboot=($p.ExitCode -eq 3010)}
    } finally { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}
function Update-RemediationLedger {
    $now = [DateTime]::UtcNow.ToString('o')
    $ledgerEntry = "$now - ASP.NET security patching: applicable OS and .NET security thresholds verified ($RecoveryCaseId)."
    $ok = $true
    try {
        Ninja-Property-Set lastRemediationDate $now | Out-Null
        Write-Log 'INFO' 'lastRemediationDate write submitted.'
    } catch {
        $ok = $false
        Write-Log 'WARN' "lastRemediationDate update failed Type=$($_.Exception.GetType().Name) HResult=$($_.Exception.HResult)"
    }
    try {
        $existing = [string](Ninja-Property-Get remediationSummary)
        $newValue = if ([string]::IsNullOrWhiteSpace($existing)) {
            $ledgerEntry
        } else {
            $existing.TrimEnd() + "`r`n" + $ledgerEntry
        }
        Ninja-Property-Set remediationSummary $newValue | Out-Null
        Write-Log 'INFO' 'remediationSummary append submitted.'
    } catch {
        $ok = $false
        Write-Log 'WARN' "remediationSummary append failed Type=$($_.Exception.GetType().Name) HResult=$($_.Exception.HResult)"
    }
    return $ok
}


$token='ERROR'; $summary='Not completed'; $stage='Initialize'; $mutex=$null; $held=$false; $loggingReady=$false
try {
    $null=New-Item -ItemType Directory -Path (Split-Path -Parent $LogPath) -Force
    $loggingReady=$true
    $mutex=[Threading.Mutex]::new($false,'Global\MME_ASPNet_Security_Patching')
    try { $held=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held=$true }
    if (-not $held) { throw 'MME_CHECK: Another standalone patching job is active.' }
    Write-Log 'INFO' "Start Build=$ScriptBuild Host=$env:COMPUTERNAME"
    if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess) { throw 'MME_CHECK: Requires 64-bit Windows PowerShell 5.1.' }
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'MME_CHECK: Requires local SYSTEM.' }
    $stage='PatchDiscovery'; $state=Get-PatchStateWithRetry
    if ($state.Missing.Count -eq 0) {
        $token='NO_ACTION'; $summary="PatchesVerified=True RebootPending=$($state.Pending)"
    } elseif ($state.Pending -and (Test-TargetsReported $state)) {
        $token='NO_ACTION'; $summary="REBOOT_REQUIRED PatchesVerified=False MissingKBs=$($state.Missing -join ',') RebootPending=True VerificationPending=True"
        Write-Log 'INFO' 'All missing target KBs are reported installed and reboot is pending; no reinstallation attempted.'
    } else {
        # .NET first to avoid an OS cumulative update blocking .NET servicing until reboot.
        $attempted=@(); $accepted=@(); $failed=@(); $reboot=$false
        $queue=@(@($state.NetKB,$state.OSKB) | Select-Object -Unique | Where-Object { $_ -in $state.Missing })
        # Server 2025 September 2024 checkpoint: later active builds already include it.
        if ($state.Build -eq 26100 -and $state.UBR -lt 1742) {
            $queue=@('5043080')+$queue
            Write-Log 'INFO' 'Server 2025 checkpoint required before target MSUs.'
        }
        foreach ($kb in $queue) {
            if ($kb -in $attempted) { continue }
            $attempted+=$kb
            try {
                $stage='StaticPackageSelection'
                $package=Get-StaticPackage $kb
                $stage='PatchInstall'
                $result=Install-StaticPackage $state $package
                $accepted+=$result.KB
                $reboot=($reboot -or $result.Reboot)
            } catch {
                $failed+=$kb
                Write-Log 'ERROR' "KB=$kb Stage=$stage Exception=$($_.Exception.Message)"
                if ($kb -eq '5043080') { Write-Log 'ERROR' 'Checkpoint installation failed; dependent MSUs not attempted.'; break }
            }
            # WUSA has exited before the next package is downloaded or installed.
        }
        if ($reboot) {
            # WUSA returned 3010: active DLLs may still be old or locked during servicing.
            # Do not read them again in this run or claim active patch compliance.
            $stage='PatchResult'
            if ($failed.Count -eq 0) { $token='NO_ACTION'; $prefix='REBOOT_REQUIRED ' } else { $token='ERROR'; $prefix='' }
            $summary="${prefix}PatchesVerified=False InstallerAcceptedKBs=$($accepted -join ',') FailedKBs=$($failed -join ',') RebootPending=True VerificationPending=True"
            Write-Log 'INFO' 'Immediate DLL/GAC verification skipped after WUSA returned 3010; active compliance not yet established.'
        } else {
            $stage='PatchVerification'
            try {
                $state=Get-PatchStateWithRetry
                if ($state.Missing.Count -eq 0) {
                    $token='RESULT'; $summary="PatchesVerified=True RebootPending=$($state.Pending)"
                    if ($failed.Count -gt 0) { $token='ERROR'; $summary+=" FailedKBs=$($failed -join ',')" }
                    if (Update-RemediationLedger) { $summary+=' Ledger=Submitted' } else { $summary+=' Ledger=Warning' }
                } elseif ($failed.Count -eq 0 -and $state.Pending -and (Test-TargetsReported $state)) {
                    $token='NO_ACTION'
                    $summary="REBOOT_REQUIRED PatchesVerified=False InstallerAcceptedKBs=$($accepted -join ',') MissingKBs=$($state.Missing -join ',') RebootPending=True VerificationPending=True"
                } else {
                    $token='ERROR'
                    $summary="PatchesVerified=False InstallerAcceptedKBs=$($accepted -join ',') FailedKBs=$($failed -join ',') MissingKBs=$($state.Missing -join ',') RebootPending=$($state.Pending) VerificationPending=$($state.Pending)"
                }
            } catch {
                $token='ERROR'
                $summary="PatchesVerified=False InstallerAcceptedKBs=$($accepted -join ',') FailedKBs=$($failed -join ',') VerificationPending=True Stage=PatchVerification Type=$($_.Exception.GetType().Name) HResult=$($_.Exception.HResult)"
            }
        }
    }
} catch {
    $token='ERROR'; $summary="Stage=$stage Type=$($_.Exception.GetType().Name) HResult=$($_.Exception.HResult)"
    if ($_.Exception.Message -match '^MME_CHECK: [A-Za-z0-9 .,/;()_-]+$') { $summary+=" Reason=$($_.Exception.Message.Substring(11))" }
} finally {
    if ($loggingReady) { try { Write-Log 'INFO' "Final Token=$token $summary" } catch { $token='ERROR'; $summary='FinalLogFailure' } }
    if ($held) { try { $mutex.ReleaseMutex() } catch {} }
    if ($null -ne $mutex) { $mutex.Dispose() }
}
Write-Output ('{0} | {1}' -f $token,($summary -replace '[\r\n|]',' '))
exit 0

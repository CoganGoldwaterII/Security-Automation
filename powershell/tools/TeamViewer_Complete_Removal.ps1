# ============================================================================
# NAME: AUTOMATION - TeamViewer Complete Removal
# AUTHORED BY: Cogan Goldwater
# TYPE: REMEDIATION
# SCOPE: Windows endpoints | SYSTEM | 64-bit PowerShell 5.1
# VARIABLES: None
# OUTPUT TOKENS: RESULT | NO_ACTION | ERROR (always exit 0)
# CUSTOM FIELDS: lastRemediationDate (overwrite); remediationSummary (append, capped)
# LOGGING PATH: C:\MME\AutoLogs\TeamViewer_Removal.log
# DESCRIPTION: Remove identifiable TeamViewer versions and variants from registered
# installations, AppX/MSIX packages (all users, staged and provisioned), dedicated
# directories and common standalone-client locations.
# No automatic reboot. Standalone, manually authorized destructive remediation.
# ============================================================================

# ScriptBuild: 2026.12.08-v12
# No unrestricted drive traversal. No security-product directory inspection.
# Order: stop services, terminate processes, native uninstall, residual cleanup, verify.
# -------- CONFIG --------
$ErrorActionPreference = 'Stop'
$ScriptBuild = '2026.12.08-v12'
$LogDir = 'C:\MME\AutoLogs'
$LogFile = Join-Path $LogDir 'TeamViewer_Removal.log'
$LedgerLimit = 4000
$MaxLines = 50
# Parse on legacy hosts and report unsupported engines without a parser crash.
if ($PSVersionTable.PSVersion -lt [version]'5.1') {
    try {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        Add-Content -LiteralPath $LogFile -Value "$([DateTime]::UtcNow.ToString('o')) | ERROR: Windows PowerShell 5.1 required; detected $($PSVersionTable.PSVersion) | ScriptBuild=$ScriptBuild"
    } catch {}
    Write-Output 'ERROR | TeamViewer removal or verification incomplete'
    exit 0
}
$script:Issues = [System.Collections.Generic.List[string]]::new()
$script:Changed = 0
$script:Remaining = 0
$script:VerificationIncomplete = $true
$script:Warnings = 0
$script:CoverageIncomplete = $false
$script:ExcludedRoots = @()
$script:Phase = 'Cleanup'
$script:processPaths = @()
$script:ServiceFiles = @()
$script:StandaloneFiles = @()
$script:ShortcutFiles = @()
# -------- HELPERS --------
function Log($Message) { Add-Content -LiteralPath $LogFile -Value "$([DateTime]::UtcNow.ToString('o')) | $Message" }
# Intermediate errors are recoverable if independent verification establishes absence.
function Issue($Message) {
    if ($script:Phase -eq 'Cleanup') { Warn $Message; return }
    $script:Issues.Add([string]$Message)
    Log "ERROR: $Message"
}
function Warn($Message) { $script:Warnings++; Log "WARNING: $Message" }
function Is-ExcludedPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $candidate = $Path.TrimEnd('\')
    if ($candidate -match '(?i)(?:^|\\)(?:Sentinel|SentinelOne|Sentinel Labs)(?:\\|$)') { return $true }
    foreach ($root in $script:ExcludedRoots) {
        $boundary = $root.TrimEnd('\')
        if ($candidate.Equals($boundary, [StringComparison]::OrdinalIgnoreCase) -or
            $candidate.StartsWith(($boundary + '\'), [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return ($candidate -match '(?i)^[A-Z]:\\(?:System Volume Information|\$Recycle\.Bin|(?:ProgramData|Program Files(?: \(x86\))?)\\(?:Sentinel|SentinelOne|Sentinel Labs))(?:\\|$)')
}
function Is-MissingItem($Record) {
    return ($Record.CategoryInfo.Category -eq 'ObjectNotFound' -or
        $Record.Exception -is [System.IO.FileNotFoundException] -or
        $Record.Exception -is [System.IO.DirectoryNotFoundException] -or
        $Record.Exception -is [System.Management.Automation.ItemNotFoundException])
}
function Stage($Name, [scriptblock]$Work) {
    Log "STAGE START: $Name"
    $before = $script:Issues.Count
    $warningsBefore = $script:Warnings
    try { & $Work }
    catch { Issue "$Name | Command=$($_.InvocationInfo.MyCommand) | Line=$($_.InvocationInfo.ScriptLineNumber) | $($_.Exception.Message) | $($_.ScriptStackTrace)" }
    finally { Log "STAGE END: $Name | NewErrors=$($script:Issues.Count - $before) | NewWarnings=$($script:Warnings - $warningsBefore)" }
}
function Act($Description, [scriptblock]$Action) {
    try { & $Action | Out-Null; $script:Changed++; Log "ACTION COMPLETED: $Description" }
    catch { Issue "$Description | Line=$($_.InvocationInfo.ScriptLineNumber) | $($_.Exception.Message) | $($_.ScriptStackTrace)" }
}
function Is-TVFile($Path, [System.IO.FileInfo]$File = $null) {
    if (!$Path -or (Is-ExcludedPath $Path)) { return $false }
    try {
        if (@('.exe','.dll','.sys','.msi') -notcontains [IO.Path]::GetExtension($Path)) { return $false }
        # Reuse enumerated FileInfo; -Force also permits hidden/system files for direct lookups.
        if ($null -eq $File) { $File = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
        if ($File.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        if ($File.Extension -eq '.msi') {
            $signature = Get-AuthenticodeSignature -LiteralPath $Path
            return ($signature.Status -eq 'Valid' -and $signature.SignerCertificate.Subject -match '(?i)(CN|O)\s*=\s*"?TeamViewer\b')
        }
        $v = $File.VersionInfo
        return ($v.CompanyName -match '(?i)^TeamViewer\b' -or $v.ProductName -match '(?i)^TeamViewer\b' -or $v.OriginalFilename -match '(?i)^TeamViewer.*\.exe$')
    } catch {
        $firstError = $_
        # Retry the individual file. An enumerated file may disappear during an uninstall or scan.
        try {
            $retryFile = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if ($retryFile.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            if ($retryFile.Extension -eq '.msi') {
                $signature = Get-AuthenticodeSignature -LiteralPath $Path
                return ($signature.Status -eq 'Valid' -and $signature.SignerCertificate.Subject -match '(?i)(CN|O)\s*=\s*"?TeamViewer\b')
            }
            $v = $retryFile.VersionInfo
            return ($v.CompanyName -match '(?i)^TeamViewer\b' -or $v.ProductName -match '(?i)^TeamViewer\b' -or $v.OriginalFilename -match '(?i)^TeamViewer.*\.exe$')
        } catch {
            if (Is-MissingItem $_) {
                Warn "File no longer resolves; continuing scan: $Path"
                return $false
            }
            Issue "File inspection $Path | First=$($firstError.Exception.Message) | Retry=$($_.Exception.Message)"
            return $false
        }
    }
}
function Get-Apps {
    foreach ($base in $script:RegBases) {
        foreach ($sub in 'Software\Microsoft\Windows\CurrentVersion\Uninstall','Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
            $root = Join-Path $base $sub
            try {
                if (Test-Path -LiteralPath $root -ErrorAction Stop) {
                    foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
                        try {
                            $app = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
                            if ($app.DisplayName -match '(?i)\bTeamViewer\b') { $app }
                        } catch {
                            if (!(Is-MissingItem $_)) { Issue "Application registry entry $($key.PSPath) | $($_.Exception.Message)" }
                        }
                    }
                }
            } catch { Issue "Application registry inventory $root | $($_.Exception.Message)" }
        }
    }
}
# Match TeamViewer package identities only; never touch unrelated Windows apps.
function Get-TVAppxPackages([string[]]$PackageTypes = @('Bundle','Main')) {
    if ([Environment]::OSVersion.Version -lt [version]'6.2') { return }
    Get-AppxPackage -AllUsers -Name '*TeamViewer*' -PackageTypeFilter $PackageTypes -ErrorAction Stop |
        Where-Object { $_.Name -match '(?i)^(?:\d+)?TeamViewer' } |
        Sort-Object PackageFullName -Unique
}
# Remove both installed registrations and staged SYSTEM package references.
function Remove-TVAppxPackage($Package, [string]$PackageType) {
    $identity = [string]$Package.PackageFullName
    if ([string]::IsNullOrWhiteSpace($identity) -or $Package.Name -notmatch '(?i)^(?:\d+)?TeamViewer') {
        throw 'Invalid TeamViewer AppX/MSIX identity'
    }
    $remaining = @($Package)
    try {
        Remove-AppxPackage -Package $identity -AllUsers -Confirm:$false -ErrorAction Stop | Out-Null
    } catch {
        Warn "AppX/MSIX all-users removal failed for $identity : $($_.Exception.Message)"
    }
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $remaining = @(Get-TVAppxPackages -PackageTypes @($PackageType) | Where-Object { $_.PackageFullName -eq $identity })
        if ($remaining.Count -eq 0) { return }
        $sids = @(foreach ($entry in $remaining[0].PackageUserInformation) {
            $sid = [regex]::Match([string]$entry.UserSecurityId, 'S-\d+(?:-\d+)+').Value
            if (!$sid) { $sid = [regex]::Match([string]$entry, 'S-\d+(?:-\d+)+').Value }
            if ($sid) {
                Log "APPX USER STATE: $identity | SID=$sid | State=$($entry.InstallState)"
                $sid
            }
        })
        foreach ($sid in @(($sids + @("S-1-5-18")) | Sort-Object -Unique)) {
            try {
                Log "APPX SID REMOVAL: $identity | SID=$sid | Attempt=$attempt"
                Remove-AppxPackage -Package $identity -User $sid -Confirm:$false -ErrorAction Stop | Out-Null
            } catch {
                Warn "AppX/MSIX SID removal failed for $identity | SID=$sid : $($_.Exception.Message)"
            }
        }
        Start-Sleep -Seconds 2
        $remaining = @(Get-TVAppxPackages -PackageTypes @($PackageType) | Where-Object { $_.PackageFullName -eq $identity })
        if ($remaining.Count -eq 0) { return }
    }
    throw "TeamViewer AppX/MSIX package still present after all-users and SID removal: $identity"
}
function Get-TVProvisionedPackages {
    if ([Environment]::OSVersion.Version -lt [version]'6.2') { return }
    Get-AppxProvisionedPackage -Online -ErrorAction Stop |
        Where-Object { $_.DisplayName -match '(?i)^(?:\d+)?TeamViewer' -or $_.PackageName -match '(?i)^(?:\d+)?TeamViewer' } |
        Sort-Object PackageName -Unique
}
function Get-TVServiceRecords([switch]$Driver) {
    # Use the Service Control Manager, not WMI, then read only TeamViewer service keys.
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $names = @{}
    Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop
    $inventory = if ($Driver) { [System.ServiceProcess.ServiceController]::GetDevices() } else { [System.ServiceProcess.ServiceController]::GetServices() }
    foreach ($svc in @($inventory)) {
        try {
            if ($svc.ServiceName -match '(?i)^TeamViewer' -or $svc.DisplayName -match '(?i)^TeamViewer\b') {
                $names[$svc.ServiceName] = [pscustomobject]@{Name=$svc.ServiceName;DisplayName=$svc.DisplayName;Type=[int]$svc.ServiceType;ImagePath=$null}
            }
        } finally { $svc.Dispose() }
    }
    foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Where-Object { $_.PSChildName -match '(?i)^TeamViewer' })) {
        if (!$names.ContainsKey($key.PSChildName)) { $names[$key.PSChildName] = $null }
    }
    foreach ($name in @($names.Keys)) {
        $path = Join-Path $root $name
        try {
            if (Test-Path -LiteralPath $path -ErrorAction Stop) {
                $v = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
                [pscustomobject]@{Name=$name;DisplayName=$v.DisplayName;Type=[int]$v.Type;ImagePath=$v.ImagePath}
            } elseif ($null -ne $names[$name]) { $names[$name] }
        } catch { if (!(Is-MissingItem $_)) { Issue "TeamViewer service inventory $name | $($_.Exception.Message)" } }
    }
}
function Get-TVDrivers { Get-TVServiceRecords -Driver | Where-Object { $_.Type -band 3 } }
function Get-DismDriverInventory {
    $output = @(& "$env:SystemRoot\System32\dism.exe" /Online /English /Get-Drivers /Format:List 2>&1)
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "DISM driver inventory failed (exit $code): $($output -join ' ')" }
    $raw = $output -join "`n"
    $names = [regex]::Matches($raw, '(?im)^[ \t]*Published Name[ \t]*:[ \t]*(oem\d+\.inf)[ \t]*\r?$')
    $providers = [regex]::Matches($raw, '(?im)^[ \t]*Provider Name[ \t]*:[ \t]*([^\r\n]+)')
    if ($names.Count -eq 0) {
        if ($raw -match '(?i)No (?:third.party )?drivers (?:were )?found|No drivers are installed') { return }
        throw 'DISM driver inventory returned no recognizable package records'
    }
    if ($names.Count -ne $providers.Count) { throw 'DISM driver inventory provider count mismatch' }
    $records = @()
    for ($i = 0; $i -lt $names.Count; $i++) {
        $end = if ($i + 1 -lt $names.Count) { $names[$i + 1].Index } else { $raw.Length }
        $block = $raw.Substring($names[$i].Index, $end - $names[$i].Index)
        $provider = [regex]::Matches($block, '(?im)^[ \t]*Provider Name[ \t]*:[ \t]*([^\r\n]+)')
        if ($provider.Count -ne 1) { throw 'DISM driver inventory record could not be validated' }
        $records += [pscustomobject]@{ Driver = $names[$i].Groups[1].Value; ProviderName = $provider[0].Groups[1].Value.Trim() }
    }
    return $records
}
function Get-TVDriverPackages {
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $inventory = @(Get-WindowsDriver -Online -ErrorAction Stop)
            if ($attempt -gt 1) { Log "Driver inventory recovered on attempt $attempt" }
            return @($inventory | Where-Object { $_.ProviderName -match '(?i)^TeamViewer\b' })
        } catch {
            Warn "Driver inventory attempt $attempt of 3 failed: $($_.Exception.Message)"
            if ($attempt -lt 3) { Start-Sleep -Seconds (2 * $attempt) }
        }
    }
    Log 'Driver inventory: trying DISM command-line fallback'
    $inventory = @(Get-DismDriverInventory)
    Log 'Driver inventory: DISM fallback completed successfully'
    return @($inventory | Where-Object { $_.ProviderName -match '(?i)^TeamViewer\b' })
}
function Get-TVProcesses {
    foreach ($p in @(Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -match '(?i)^(?:TeamViewer.*|tv_w32|tv_x64)$' })) {
        try {
            $file = $p.Path
            if (!$file) {
                if ($p.HasExited) { continue }
                throw 'Process executable path unavailable'
            }
            if (Is-ExcludedPath $file) { continue }
            if (Is-TVFile $file) {
                [pscustomobject]@{Name=$p.ProcessName;ProcessId=$p.Id;ExecutablePath=$file}
            } elseif ($p.ProcessName -match '(?i)^TeamViewer' -and !$p.HasExited) {
                Issue "TeamViewer-named process could not be confirmed by executable metadata: PID=$($p.Id) | Path=$file"
            }
        } catch { if (!$p.HasExited) { Issue "TeamViewer process $($p.Id) | $($_.Exception.Message)" } }
    }
}
function Get-TVServices { Get-TVServiceRecords | Where-Object { $_.Type -band 48 } }
function Assert-SafeLocalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\') { throw "Not a local absolute filesystem path: $Path" }
    $full = [IO.Path]::GetFullPath($Path)
    if ((Is-ExcludedPath $full) -or $full.TrimEnd('\') -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) { throw "Protected or root path: $Path" }
    $root = [IO.Path]::GetPathRoot($full)
    $current = $root
    foreach ($part in $full.Substring($root.Length).Split([char]'\')) {
        if (!$part) { continue }
        $current = Join-Path $current $part
        if (!(Test-Path -LiteralPath $current -ErrorAction Stop)) { break }
        $entry = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse path not traversed: $current" }
    }
}
function Remove-Path($Path) {
    if (Is-ExcludedPath $Path) { Log "EXCLUDED: $Path"; return }
    try { $exists = Test-Path -LiteralPath $Path -ErrorAction Stop }
    catch { Issue "Path check $Path | $($_.Exception.Message)"; return }
    if ($exists) { Act $Path {
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.PSProvider.Name -eq 'FileSystem') {
            Assert-SafeLocalPath $item.FullName
            if ($item.PSIsContainer) {
                # Never let a recursive delete follow nested reparse points.
                $queue = [System.Collections.Generic.Queue[string]]::new()
                $queue.Enqueue($item.FullName)
                while ($queue.Count) {
                    foreach ($child in @(Get-ChildItem -LiteralPath ($queue.Dequeue()) -Force -ErrorAction Stop)) {
                        if ((Is-ExcludedPath $child.FullName) -or ($child.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Protected or redirected child not traversed: $($child.FullName)" }
                        if ($child.PSIsContainer) { $queue.Enqueue($child.FullName) }
                    }
                }
            }
        }
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
    } }
}
function Get-Tree($Root, [switch]$RequireRoot) {
    if (Is-ExcludedPath $Root) { Log "EXCLUDED ROOT: $Root"; return }
    if (!(Test-Path -LiteralPath $Root)) {
        if ($RequireRoot) { Issue "Fixed drive root unavailable: $Root" }
        return
    }
    Assert-SafeLocalPath $Root
    $rootItem = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
    if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        if ($RequireRoot) { Issue "Fixed drive root is a reparse point: $Root" }
        else { Log "EXCLUDED REPARSE ROOT: $Root" }
        return
    }
    $queue = [System.Collections.Generic.Queue[string]]::new(); $queue.Enqueue($Root)
    $directories = 0; $files = 0; $excluded = 0; $reparse = 0; $unreadable = 0
    try {
        while ($queue.Count) {
            $dir = $queue.Dequeue()
            if (Is-ExcludedPath $dir) { $excluded++; Log "EXCLUDED: $dir"; continue }
            try { $items = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop); $directories++ }
            catch {
                if (Is-MissingItem $_) { Warn "Directory no longer resolves: $dir" }
                else { $unreadable++; Warn "Optional shortcut location $dir : $($_.Exception.Message)" }
                continue
            }
            foreach ($item in $items) {
                if (Is-ExcludedPath $item.FullName) { $excluded++; Log "EXCLUDED: $($item.FullName)"; continue }
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $reparse++; continue }
                if ($item.PSIsContainer) { $queue.Enqueue($item.FullName) }
                else { $files++; $item }
            }
        }
    } finally { Log "SCAN SUMMARY | Root=$Root Directories=$directories Files=$files Excluded=$excluded ReparseSkipped=$reparse Unreadable=$unreadable" }
}
function Get-TVShortcuts($Root) {
    if (Is-ExcludedPath $Root) { return }
    if (!(Test-Path -LiteralPath $Root)) { return }
    Assert-SafeLocalPath $Root
    $item = Get-Item -LiteralPath $Root -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    if ($Root -match '(?i)\\Start Menu$') {
        Get-Tree $Root | Where-Object { $_.Extension -eq '.lnk' -and $_.BaseName -match '(?i)^TeamViewer\b' }
    } else {
        Get-ChildItem -LiteralPath $Root -Filter 'TeamViewer*.lnk' -File -Force | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
    }
}
function Get-Standalone {
    foreach ($root in $script:ScanRoots) {
        if ($root -match '^[A-Za-z]:\\?$') { throw 'Drive root scanning is prohibited' }
        if (Is-ExcludedPath $root) { continue }
        # Do not recurse through application trees or inspect unrelated executables.
        try {
            if (!(Test-Path -LiteralPath $root -ErrorAction Stop)) { continue }
            Assert-SafeLocalPath $root
            $rootItem = Get-Item -LiteralPath $root -Force -ErrorAction Stop
            if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { Log "EXCLUDED REPARSE ROOT: $root"; continue }
            $files = @(Get-ChildItem -LiteralPath $root -Filter '*TeamViewer*' -File -Force -ErrorAction Stop)
            foreach ($f in $files) {
                if ((@('.exe','.dll','.msi') -contains $f.Extension) -and (Is-TVFile $f.FullName $f)) { $f }
            }
            Log "TARGETED SCAN | Root=$root Candidates=$($files.Count)"
        } catch {
            if (Is-MissingItem $_) { Warn "Standalone location no longer exists: $root" }
            else { Warn "Optional standalone location $root | $($_.Exception.Message)" }
        }
    }
}
function Get-TVTasks {
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        return @($tasks | Where-Object { $_.TaskName -match '(?i)^TeamViewer' -or $_.TaskPath -match '(?i)\\TeamViewer\\' -or @($_.Actions | Where-Object { $_.Execute -match '(?i)(^|\\)TeamViewer[^\\]*\.exe"?$' }).Count -gt 0 })
    } catch { Warn "ScheduledTask inventory failed; using task-definition fallback: $($_.Exception.Message)" }
    # Read-only fallback: task definitions are XML even when the CIM provider rejects their version.
    # Never modify task files directly; deletion uses the Task Scheduler API.
    $root = Join-Path $env:SystemRoot 'System32\Tasks'
    $queue = [System.Collections.Generic.Queue[string]]::new(); $queue.Enqueue($root)
    while ($queue.Count) {
        $dir = $queue.Dequeue()
        if (Is-ExcludedPath $dir) { continue }
        try { $entries = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) }
        catch { Issue "Task inventory $dir | $($_.Exception.Message)"; continue }
        foreach ($entry in $entries) {
            if (Is-ExcludedPath $entry.FullName) { continue }
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($entry.PSIsContainer) { $queue.Enqueue($entry.FullName); continue }
            $relative = $entry.FullName.Substring($root.Length).TrimStart('\')
            $parts = $relative -split '\\'
            $name = $parts[-1]
            $folder = if ($parts.Count -gt 1) { '\' + ($parts[0..($parts.Count-2)] -join '\') + '\' } else { '\' }
            $match = ($name -match '(?i)^TeamViewer' -or $folder -match '(?i)\\TeamViewer\\')
            if (!$match) {
                try {
                    $rawDefinition = Get-Content -LiteralPath $entry.FullName -Raw -ErrorAction Stop
                    if ($rawDefinition -notmatch '(?i)TeamViewer') { continue }
                    [xml]$definition = $rawDefinition
                    $commands = @($definition.SelectNodes("//*[local-name()='Exec']/*[local-name()='Command']"))
                    $match = @($commands | Where-Object { $_.InnerText -match '(?i)(^|\\)TeamViewer[^\\]*\.exe"?$' }).Count -gt 0
                } catch {
                    if (!(Is-MissingItem $_)) { Issue "Task definition $relative | $($_.Exception.Message)" }
                    continue
                }
            }
            if ($match) { [pscustomobject]@{TaskName=$name;TaskPath=$folder} }
        }
    }
    Log 'Task-definition fallback completed'
}
function Remove-TVTask($Task) {
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folderPath = $Task.TaskPath.TrimEnd('\')
    if (!$folderPath) { $folderPath = '\' }
    $folder = $service.GetFolder($folderPath)
    $folder.DeleteTask($Task.TaskName,0)
}
function Get-TVRules {
    try {
        $rules = @(Get-NetFirewallRule -ErrorAction Stop)
        foreach ($r in $rules) {
            if ($r.DisplayName -match '(?i)^TeamViewer\b' -or $r.Name -match '(?i)^TeamViewer') {
                [pscustomobject]@{Name=$r.Name;DisplayName=$r.DisplayName;Method='NetSecurity'}
            }
        }
    } catch {
        Warn "Firewall inventory using Windows Firewall COM fallback: $($_.Exception.Message)"
        $policy = New-Object -ComObject HNetCfg.FwPolicy2
        foreach ($r in $policy.Rules) {
            if ($r.Name -match '(?i)^TeamViewer\b') {
                [pscustomobject]@{Name=$r.Name;DisplayName=$r.Name;Method='COM'}
            }
        }
    }
}
function Remove-TVRule($Rule) {
    if ($Rule.Method -eq 'COM') {
        $policy = New-Object -ComObject HNetCfg.FwPolicy2
        $policy.Rules.Remove($Rule.Name)
    } else { Remove-NetFirewallRule -Name $Rule.Name -ErrorAction Stop }
}
function Get-RunEntries {
    foreach ($base in $script:RegBases) {
        foreach ($suffix in 'Software\Microsoft\Windows\CurrentVersion\Run','Software\Microsoft\Windows\CurrentVersion\RunOnce','Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
            $p = Join-Path $base $suffix
            if (Test-Path $p) {
                $k = Get-Item -LiteralPath $p
                foreach ($n in $k.GetValueNames()) { if ($n -match '(?i)^TeamViewer' -or [string]$k.GetValue($n) -match '(?i)\\TeamViewer[^\\"]*\.exe') { [pscustomobject]@{Path=$p;Name=$n} } }
            }
        }
    }
}
function Invoke-Uninstall($App) {
    $cmd = $App.QuietUninstallString; if (!$cmd) { $cmd = $App.UninstallString }
    $guid = [regex]::Match([string]$cmd,'\{[0-9a-fA-F-]{36}\}').Value
    if (!$guid -and $App.WindowsInstaller -eq 1 -and $App.PSChildName -match '^\{[0-9a-fA-F-]{36}\}$') { $guid = $App.PSChildName }
    if ($guid -and ($cmd -match '(?i)msiexec' -or $App.WindowsInstaller -eq 1)) { $exe = "$env:SystemRoot\System32\msiexec.exe"; $arguments = "/x $guid /qn /norestart REBOOT=ReallySuppress" }
    else {
        $m = [regex]::Match([string]$cmd,'^\s*"?(.+?\.exe)"?\s*(.*)$','IgnoreCase')
        if (!$m.Success) { throw 'No supported uninstall command' }
        $exe = [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value); $arguments = $m.Groups[2].Value
        # Never execute an arbitrary registry command as SYSTEM.
        Assert-SafeLocalPath $exe
        $sig = Get-AuthenticodeSignature -LiteralPath $exe
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?i)(CN|O)\s*=\s*"?TeamViewer\b') { throw "Untrusted uninstaller: $exe" }
        if (!$App.QuietUninstallString -and $arguments -notmatch '(?i)(^|\s)/S(\s|$)') { $arguments += ' /S' }
    }
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru
    if (!$p.WaitForExit(180000)) {
        try { $p.Kill(); $p.WaitForExit(10000) | Out-Null } catch { Warn "Unable to stop timed-out uninstaller: $($_.Exception.Message)" }
        throw 'Uninstaller timed out; continuing targeted cleanup'
    }
    Log "Uninstall exit code: $($p.ExitCode)"
    if (@(0,1605,1614,3010) -notcontains $p.ExitCode) { throw "Uninstall exit code $($p.ExitCode)" }
    if ($p.ExitCode -eq 3010) { Log 'Reboot required; not initiated' }
}
function Stop-TVWorkload {
    Stage 'Stop TeamViewer services' {
        foreach ($s in @(Get-TVServices)) {
            try {
                $m = [regex]::Match([Environment]::ExpandEnvironmentVariables([string]$s.ImagePath),'^\s*"?([A-Za-z]:\\[^"\r\n]+?\.exe)(?="|\s|$)','IgnoreCase')
                if ($m.Success -and !(Is-ExcludedPath $m.Groups[1].Value)) {
                    if (Is-TVFile $m.Groups[1].Value) { $script:ServiceFiles += $m.Groups[1].Value }
                }
                $service = Get-Service -Name $s.Name -ErrorAction Stop
                try {
                    if ($service.Status -ne 'Stopped') {
                        # SCM stop request for this service only; never stop unrelated dependencies.
                        $previousPreference = $ErrorActionPreference
                        try {
                            $ErrorActionPreference = 'Continue'
                            $stopOutput = @(& "$env:SystemRoot\System32\sc.exe" stop $s.Name 2>&1)
                            $stopCode = $LASTEXITCODE
                        } finally { $ErrorActionPreference = $previousPreference }
                        if (@(0,1062) -notcontains $stopCode) { throw "Service stop exit $stopCode | $($stopOutput -join ' ')" }
                        $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(15))
                        $service.Refresh()
                        if ($service.Status -ne 'Stopped') { throw 'Service did not stop' }
                        $script:Changed++
                        Log "ACTION COMPLETED: Stop service $($s.Name)"
                    }
                } finally { $service.Dispose() }
            } catch { Warn "Service stop $($s.Name) | $($_.Exception.Message)" }
        }
    }
    Stage 'Terminate TeamViewer executables' {
        foreach ($p in @(Get-TVProcesses)) {
            if ($p.ExecutablePath) { $script:processPaths += $p.ExecutablePath }
            try {
                $live = Get-Process -Id $p.ProcessId -ErrorAction Stop
                try {
                    # Recheck identity before killing a PID that could have been reused.
                    if ($live.ProcessName -ne $p.Name -or $live.Path -ne $p.ExecutablePath) { throw 'Process identity changed' }
                    $live.Kill()
                    if (!$live.WaitForExit(10000)) { throw 'Process did not exit' }
                    $script:Changed++
                    Log "ACTION COMPLETED: Process $($p.ProcessId)"
                } finally { $live.Dispose() }
            } catch { if (!(Is-MissingItem $_)) { Warn "Process $($p.ProcessId) | $($_.Exception.Message)" } }
        }
    }
    Stage 'Check stopped TeamViewer workload' {
        foreach ($s in @(Get-TVServices)) {
            try {
                $service = Get-Service -Name $s.Name -ErrorAction Stop
                try { if ($service.Status -ne 'Stopped') { Warn "Service still active before next stage: $($s.Name)" } }
                finally { $service.Dispose() }
            } catch { if (!(Is-MissingItem $_)) { Warn "Service status $($s.Name) | $($_.Exception.Message)" } }
        }
        foreach ($p in @(Get-TVProcesses)) { Warn "Process still active before next stage: $($p.Name) PID=$($p.ProcessId)" }
    }
}
# -------- START --------
$mounted = @()
try {
    New-Item -ItemType Directory -Path (Split-Path $LogFile) -Force | Out-Null
    # Never enter these SentinelOne or Windows servicing directories.
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
        if ($base) { foreach ($name in 'Sentinel','SentinelOne','Sentinel Labs') { $script:ExcludedRoots += (Join-Path $base $name) } }
    }
    foreach ($sub in 'WinSxS','Installer','System32\DriverStore','System32\drivers\SentinelOne','System32\drivers\Sentinel','System32\drivers\Sentinel Labs') {
        $script:ExcludedRoots += (Join-Path $env:SystemRoot $sub)
    }
    Log "==== TeamViewer removal start | ScriptBuild=$ScriptBuild ===="
    foreach ($excludedRoot in $script:ExcludedRoots) { Log "SCAN EXCLUSION POLICY: $excludedRoot" }
    if (![Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) { throw 'Run in 64-bit PowerShell' }
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Run as SYSTEM' }
    Stop-TVWorkload

    $profiles = @()
    Log 'STAGE START: User profile discovery'
    try {
        $profileRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        $profiles = @(foreach ($key in @(Get-ChildItem -LiteralPath $profileRoot -ErrorAction Stop)) {
            if ($key.PSChildName -notmatch '^S-1-(?:5-21|12-1)-[\d-]+$') { continue }
            try {
                $v = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
                $localPath = [Environment]::ExpandEnvironmentVariables([string]$v.ProfileImagePath)
                if ($localPath -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $localPath -PathType Container -ErrorAction Stop)) {
                    [pscustomobject]@{SID=$key.PSChildName;LocalPath=$localPath}
                }
            } catch { $script:CoverageIncomplete = $true; Issue "Profile $($key.PSChildName) | $($_.Exception.Message)" }
        })
    } catch {
        $script:CoverageIncomplete = $true
        Issue "User profile inventory | Line=$($_.InvocationInfo.ScriptLineNumber) | $($_.Exception.Message)"
    }
    Log "STAGE END: User profile discovery | Profiles=$($profiles.Count)"
    $script:RegBases = @('HKLM:\')
    $script:paths = @(); $script:ScanRoots = @()
    foreach ($base in @($env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramData) | Where-Object { $_ }) { $script:paths += Join-Path $base 'TeamViewer' }
    foreach ($p in $profiles) {
        try {
        # Build filesystem targets independently of registry hive access.
        foreach ($sub in 'AppData\Local\TeamViewer','AppData\Roaming\TeamViewer','AppData\LocalLow\TeamViewer','AppData\Local\Programs\TeamViewer','AppData\Local\Temp\TeamViewer') { $script:paths += Join-Path $p.LocalPath $sub }
        foreach ($sub in 'Desktop','Downloads','Documents','AppData\Local\Temp') { $script:ScanRoots += Join-Path $p.LocalPath $sub }
        $hive = "Registry::HKEY_USERS\$($p.SID)"
        Log "STAGE START: User hive $($p.SID)"
        try {
            if (!(Test-Path -LiteralPath $hive -ErrorAction Stop)) {
                $nt = Join-Path $p.LocalPath 'NTUSER.DAT'
                $alias = 'MME_TV_' + ($p.SID -replace '-','_')
                $lastFailure = 'Hive unavailable'
                $loaded = $false
                for ($attempt = 1; $attempt -le 3; $attempt++) {
                    # A profile may become loaded while the script is running.
                    if (Test-Path -LiteralPath $hive -ErrorAction Stop) { $loaded = $true; break }
                    if (!(Test-Path -LiteralPath $nt -ErrorAction Stop)) { $lastFailure = "Missing hive: $nt"; break }
                    # Windows PowerShell 5.1 can promote redirected native stderr to a
                    # terminating error under Stop. Capture native exit status explicitly.
                    $previousPreference = $ErrorActionPreference
                    try {
                        $ErrorActionPreference = 'Continue'
                        $nativeOutput = @(& "$env:SystemRoot\System32\reg.exe" load "HKU\$alias" $nt 2>&1)
                        $nativeExit = $LASTEXITCODE
                    } finally { $ErrorActionPreference = $previousPreference }
                    if ($nativeExit -eq 0) {
                        $mounted += $alias
                        $hive = "Registry::HKEY_USERS\$alias"
                        if (!(Test-Path -LiteralPath $hive -ErrorAction Stop)) { throw 'Loaded hive could not be opened' }
                        $loaded = $true
                        break
                    }
                    $lastFailure = "reg.exe exit $nativeExit | $($nativeOutput -join ' ')"
                    Log "HIVE LOAD RETRY: SID=$($p.SID) | Attempt=$attempt | $lastFailure"
                    if ($attempt -lt 3) { Start-Sleep -Seconds 2 }
                }
                if (!$loaded -and (Test-Path -LiteralPath $hive -ErrorAction Stop)) { $loaded = $true }
                if (!$loaded) { throw $lastFailure }
            }
            $script:RegBases += $hive
            Log "STAGE END: User hive $($p.SID) | Accessible=True"
        } catch {
            $script:CoverageIncomplete = $true
            Issue "User hive $($p.SID) | Path=$($p.LocalPath) | Line=$($_.InvocationInfo.ScriptLineNumber) | $($_.Exception.Message)"
            Log "STAGE END: User hive $($p.SID) | Accessible=False | Continuing machine-wide removal"
        }
        } catch { $script:CoverageIncomplete = $true; Warn "Profile target setup $($p.SID) | $($_.Exception.Message)" }
    }
    $script:paths += Join-Path $env:SystemRoot 'Temp\TeamViewer'
    $script:ScanRoots += @("$env:PUBLIC\Desktop", "$env:SystemRoot\Temp", "$env:PUBLIC\Downloads")
    # Exact TeamViewer directories only; never enumerate a drive root.
    Stage "Exact fixed-drive TeamViewer paths" {
    foreach ($disk in @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [System.IO.DriveType]::Fixed -and $_.IsReady })) {
        $driveRoot = $disk.RootDirectory.FullName
        foreach ($sub in 'TeamViewer','Program Files\TeamViewer','Program Files (x86)\TeamViewer','Tools\TeamViewer','ProgramData\TeamViewer') {
            $script:paths += Join-Path $driveRoot $sub
        }
    }
    }
    $script:paths = @($script:paths | Sort-Object -Unique)
    $script:ScanRoots = @($script:ScanRoots | Where-Object { $_ -and !(Is-ExcludedPath $_) } | Sort-Object -Unique)
    Log "Targeted standalone locations (nonrecursive; inaccessible ordinary folders logged as warnings): $($script:ScanRoots -join ', ')"
    $script:RegisteredFiles = @()
    $script:AppTargets = @{}
    Stage 'Registered TeamViewer locations' {
        foreach ($app in @(Get-Apps)) {
            try {
                $locations = @()
                $explicitFiles = @()
                $location = [Environment]::ExpandEnvironmentVariables([string]$app.InstallLocation).Trim('"').TrimEnd('\')
                if ($location -match '^[A-Za-z]:\\.+') { if (Is-ExcludedPath $location) { throw 'Registered install location is protected' }; $locations += $location }
                foreach ($command in @($app.DisplayIcon, $app.UninstallString, $app.QuietUninstallString)) {
                    if (!$command) { continue }
                    $m = [regex]::Match([Environment]::ExpandEnvironmentVariables([string]$command),'^\s*"?([A-Za-z]:\\[^"\r\n]+?\.(?:exe|dll))(?="|\s|,|$)','IgnoreCase')
                    if (!$m.Success) { continue }
                    $file = $m.Groups[1].Value
                    if (Is-ExcludedPath $file) { continue }
                    Assert-SafeLocalPath $file
                    if ([IO.Path]::GetFileName($file) -match '(?i)^msiexec\.exe$') { continue }
                    $parent = Split-Path -Path $file -Parent
                    if ((Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop) -and (Is-TVFile $file)) {
                        $explicitFiles += $file
                        $locations += $parent
                    } elseif ((Split-Path -Path $parent -Leaf) -match '(?i)^TeamViewer(?:[ _-]?(?:Host|Remote|QS|QuickSupport|Portable|Classic|\d+))?$') {
                        $locations += $parent
                    }
                }
                $appFiles = @($explicitFiles)
                $appDirs = @()
                foreach ($location in @($locations | Sort-Object -Unique)) {
                    if (Is-ExcludedPath $location) { continue }
                    Assert-SafeLocalPath $location
                    $leaf = Split-Path -Path $location -Leaf
                    if ($leaf -match '(?i)^TeamViewer(?:[ _-]?(?:Host|Remote|QS|QuickSupport|Portable|Classic|\d+))?$' -and (Test-Path -LiteralPath $location -PathType Container -ErrorAction Stop)) {
                        # A named, registered vendor directory is only eligible for recursive removal
                        # if vendor executable metadata confirms its identity, or it is already a standard path.
                        $confirmed = $script:paths -contains $location
                        if (!$confirmed) {
                            foreach ($candidate in @(Get-ChildItem -LiteralPath $location -Filter 'TeamViewer*.exe' -File -Force -ErrorAction Stop)) {
                                if (Is-TVFile $candidate.FullName $candidate) { $confirmed = $true; break }
                            }
                        }
                        if ($confirmed) { $appDirs += $location; $script:paths += $location; continue }
                    }
                    if (Test-Path -LiteralPath $location -PathType Container -ErrorAction Stop) {
                        # Never recurse through a shared/custom installation directory.
                        foreach ($candidate in @(Get-ChildItem -LiteralPath $location -Filter '*TeamViewer*' -File -Force -ErrorAction Stop)) {
                            if (Is-TVFile $candidate.FullName $candidate) { $appFiles += $candidate.FullName }
                        }
                    }
                }
                $script:RegisteredFiles += $appFiles
                $script:AppTargets[[string]$app.PSPath] = [pscustomobject]@{Locations=@($locations | Sort-Object -Unique);Files=@($appFiles | Sort-Object -Unique);Directories=@($appDirs | Sort-Object -Unique)}
                Log "REGISTERED APP: $($app.DisplayName) | Version=$($app.DisplayVersion) | Locations=$($locations -join '; ')"
            } catch { $script:CoverageIncomplete = $true; Warn "Registered location discovery $($app.DisplayName) | $($_.Exception.Message)" }
        }
        $script:paths = @($script:paths | Sort-Object -Unique)
    }
    Stop-TVWorkload
    Stage "Uninstall" {
    foreach ($a in @(Get-Apps)) {
        if ($a.PSPath -match '(?i)HKEY_USERS') {
            # Never execute user-controlled uninstall commands as SYSTEM.
            Log "Per-user registration: $($a.DisplayName) | $($a.PSPath)"
            continue
        }
        try {
            Invoke-Uninstall $a
            $script:Changed++
            Log "ACTION COMPLETED: Native uninstall $($a.DisplayName)"
        } catch { Warn "Native uninstall failed for $($a.DisplayName); proceeding with targeted manual cleanup | $($_.Exception.Message)" }
    }
    }
    Stage 'Provisioned TeamViewer AppX/MSIX packages' {
        foreach ($package in @(Get-TVProvisionedPackages)) {
            Log "FOUND PROVISIONED PACKAGE: $($package.DisplayName) | $($package.PackageName)"
            Act "Deprovision AppX/MSIX $($package.PackageName)" {
                if ([string]::IsNullOrWhiteSpace($package.PackageName)) { throw 'Missing provisioned package identity' }
                Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction Stop | Out-Null
            }
        }
    }
    Stage 'TeamViewer AppX/MSIX bundles' {
        foreach ($package in @(Get-TVAppxPackages -PackageTypes @('Bundle'))) {
            Log "FOUND APPX BUNDLE: $($package.Name) | $($package.PackageFullName)"
            Act "Remove AppX/MSIX bundle $($package.PackageFullName) (all users)" {
                if ([string]::IsNullOrWhiteSpace($package.PackageFullName)) { throw 'Missing bundle identity' }
                Remove-TVAppxPackage -Package $package -PackageType 'Bundle'
            }
        }
    }
    Stage 'TeamViewer AppX/MSIX applications' {
        # Refresh inventory after bundle removal rather than processing stale child packages.
        foreach ($package in @(Get-TVAppxPackages -PackageTypes @('Main'))) {
            Log "FOUND APPX PACKAGE: $($package.Name) | $($package.PackageFullName)"
            Act "Remove AppX/MSIX $($package.PackageFullName) (all users)" {
                if ([string]::IsNullOrWhiteSpace($package.PackageFullName)) { throw 'Missing app package identity' }
                Remove-TVAppxPackage -Package $package -PackageType 'Main'
            }
        }
    }
    Stage "Scheduled tasks" {
    foreach ($t in @(Get-TVTasks)) { Act "Task $($t.TaskPath)$($t.TaskName)" { Remove-TVTask $t } }
    }
    # Residual tasks can have relaunched the tray client during native removal.
    Stop-TVWorkload
    Stage "Driver packages" {
    foreach ($d in @(Get-TVDriverPackages)) {
        Act "Driver package $($d.Driver)" {
            if ($d.Driver -notmatch '^oem\d+\.inf$') { throw 'Unexpected published INF name' }
            & pnputil.exe /delete-driver $d.Driver /uninstall | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "pnputil exit $LASTEXITCODE" }
        }
    }
    }
    $script:DriverFiles = @()
    Stage 'TeamViewer driver file discovery' {
        $driverRoot = Join-Path $env:SystemRoot 'System32\drivers'
        foreach ($f in @(Get-ChildItem -LiteralPath $driverRoot -Filter 'TeamViewer*.sys' -File -Force -ErrorAction Stop)) {
            if (Is-TVFile $f.FullName $f) { $script:DriverFiles += $f.FullName }
        }
    }
    Stage "Driver services" {
    foreach ($d in @(Get-TVDrivers)) {
        $image = [Environment]::ExpandEnvironmentVariables([string]$d.ImagePath).Trim('"')
        if ($image -match '(?i)^\\SystemRoot\\(.+)$') { $image = Join-Path $env:SystemRoot $Matches[1] }
        elseif ($image -match '(?i)^System32\\(.+)$') { $image = Join-Path $env:SystemRoot $image }
        if ($image -match '^[A-Za-z]:\\.*\.sys$' -and !(Is-ExcludedPath $image) -and (Test-Path -LiteralPath $image -PathType Leaf) -and (Is-TVFile $image)) { $script:DriverFiles += $image }
        Act "Driver service $($d.Name)" {
            $oldPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $stopOutput = @(& sc.exe stop $d.Name 2>&1)
                $stopCode = $LASTEXITCODE
                $deleteOutput = @(& sc.exe delete $d.Name 2>&1)
                $deleteCode = $LASTEXITCODE
            } finally { $ErrorActionPreference = $oldPreference }
            if (@(0,1060,1062) -notcontains $stopCode) { Warn "Driver stop $($d.Name) exit $stopCode | $($stopOutput -join ' ')" }
            if (@(0,1060,1072) -notcontains $deleteCode) { throw "sc.exe exit $deleteCode | $($deleteOutput -join ' ')" }
        }
    }
    }
    Stage "Residual services" {
    foreach ($s in @(Get-TVServices)) {
        Act "Service $($s.Name)" {
            $oldPreference = $ErrorActionPreference
            try { $ErrorActionPreference = 'Continue'; $native = @(& sc.exe delete $s.Name 2>&1); $code = $LASTEXITCODE }
            finally { $ErrorActionPreference = $oldPreference }
            if (@(0,1060,1072) -notcontains $code) { throw "sc.exe exit $code | $($native -join ' ')" }
        }
    }
    }
    Stop-TVWorkload
    Stage "Firewall rules" {
    foreach ($r in @(Get-TVRules)) { Act "Firewall rule $($r.Name)" { Remove-TVRule $r } }
    }
    Stage "Startup entries" {
    foreach ($r in @(Get-RunEntries)) { Act "Startup $($r.Path) $($r.Name)" { Remove-ItemProperty -LiteralPath $r.Path -Name $r.Name } }
    }
    Stage "Registry cleanup" {
    foreach ($base in $script:RegBases) { foreach ($sub in 'Software\TeamViewer','Software\WOW6432Node\TeamViewer') { Remove-Path (Join-Path $base $sub) } }
    }
    Stage "Known directories" {
    foreach ($path in $script:paths) { Remove-Path $path }
    }
    Stage "Process files" {
    foreach ($path in @($script:processPaths + $script:RegisteredFiles + $script:ServiceFiles + $script:DriverFiles | Sort-Object -Unique)) { if ((Test-Path -LiteralPath $path -PathType Leaf) -and (Is-TVFile $path)) { Remove-Path $path } }
    }
    Stage "Targeted standalone scan" {
    foreach ($f in @(Get-Standalone)) {
        $script:StandaloneFiles += $f.FullName
        if ($f.Extension -eq '.sys') { Issue "Residual driver file requires review: $($f.FullName)"; continue }
        Remove-Path $f.FullName
    }
    }
    Stage 'Residual uninstall registrations' {
        # Native failure is recoverable. Do not hide a remaining payload by deleting its ARP record.
        foreach ($a in @(Get-Apps)) {
            try {
                $target = $script:AppTargets[[string]$a.PSPath]
                if ($null -eq $target) { throw 'Registration was not included in initial discovery' }
                $remainingTargets = @($target.Files + $target.Directories | Where-Object { Test-Path -LiteralPath $_ -ErrorAction Stop })
                if ($remainingTargets.Count) { throw "Registered TeamViewer artifacts remain: $($remainingTargets -join '; ')" }
                if (@(Get-TVProcesses).Count -or @(Get-TVServices).Count) { throw 'TeamViewer process/service still present' }
                foreach ($location in $target.Locations) {
                    if (Is-ExcludedPath $location) { throw 'Protected location cannot be inspected' }
                    if (Test-Path -LiteralPath $location -PathType Container -ErrorAction Stop) {
                        $remainingFiles = @(Get-ChildItem -LiteralPath $location -Filter '*TeamViewer*' -File -Force -ErrorAction Stop | Where-Object { Is-TVFile $_.FullName $_ })
                        if ($remainingFiles.Count) { throw "TeamViewer files remain in $location" }
                    }
                }
                if (!$target.Locations.Count -and !$target.Files.Count) { Warn "No usable installation path in registration $($a.DisplayName); checking standard TeamViewer locations" }
                if (@($script:paths | Where-Object { Test-Path -LiteralPath $_ -ErrorAction Stop }).Count) { throw 'TeamViewer directory still present' }
                if ($a.WindowsInstaller -eq 1 -and $a.PSChildName -match '^\{[0-9a-fA-F-]{36}\}$') {
                    throw 'Native MSI registration remains; do not conceal Windows Installer product registration'
                }
                # Remove the exact vendor uninstall entry, never the Windows Installer database.
                if ($a.PSPath -notmatch '(?i)\\(?:Uninstall)\\[^\\]+$') { throw 'Unexpected uninstall registration path' }
                Remove-Path $a.PSPath
            } catch { Issue "Residual registration $($a.DisplayName) | $($_.Exception.Message)" }
        }
    }
    Stage "Shortcuts" {
    $script:shortcutRoots = @("$env:ProgramData\Microsoft\Windows\Start Menu", "$env:PUBLIC\Desktop")
    foreach ($p in $profiles) { $script:shortcutRoots += @((Join-Path $p.LocalPath 'Desktop'),(Join-Path $p.LocalPath 'AppData\Roaming\Microsoft\Windows\Start Menu')) }
    foreach ($root in $script:shortcutRoots) { try { foreach ($f in @(Get-TVShortcuts $root)) { $script:ShortcutFiles += $f.FullName; Remove-Path $f.FullName } } catch { Warn "Optional shortcut location $root | $($_.Exception.Message)" } }
    }
    $script:Phase = 'Verify'
    Log "Beginning independent post-removal verification"
    # Independently verify actual removal and registration cleanup.
    $script:Remaining = 0
    $verificationStart = $script:Issues.Count
    foreach ($check in @('Get-Apps','Get-TVProcesses','Get-TVServices','Get-TVTasks','Get-TVRules','Get-RunEntries','Get-Standalone','Get-TVDrivers','Get-TVDriverPackages')) {
        Stage "Verify $check" {
            $items = @(& $check)
            $script:Remaining += $items.Count
            foreach ($item in $items) { Log "REMAINING [$check]: $($item.Name) $($item.DisplayName) $($item.FullName) $($item.PSPath) $($item.Driver)" }
        }
    }
    Stage 'Verify TeamViewer AppX/MSIX applications and bundles' {
        $packages = @(Get-TVAppxPackages)
        $script:Remaining += $packages.Count
        foreach ($package in $packages) { Log "REMAINING APPX/MSIX: $($package.Name) | $($package.PackageFullName)" }
    }
    Stage 'Verify provisioned TeamViewer AppX/MSIX packages' {
        $packages = @(Get-TVProvisionedPackages)
        $script:Remaining += $packages.Count
        foreach ($package in $packages) { Log "REMAINING PROVISIONED APPX/MSIX: $($package.DisplayName) | $($package.PackageName)" }
    }
    Stage 'Verify confirmed files' {
        foreach ($path in @($script:processPaths + $script:RegisteredFiles + $script:ServiceFiles + $script:DriverFiles + $script:StandaloneFiles + $script:ShortcutFiles | Sort-Object -Unique)) {
            try {
                if (Test-Path -LiteralPath $path -ErrorAction Stop) { $script:Remaining++; Log "REMAINING: $path" }
            } catch { Issue "Verify confirmed file $path | $($_.Exception.Message)" }
        }
    }
    Stage 'Verify targeted driver files' {
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers') -Filter 'TeamViewer*.sys' -File -Force -ErrorAction Stop)) {
            if (Is-TVFile $f.FullName $f) { $script:Remaining++; Log "REMAINING DRIVER FILE: $($f.FullName)" }
        }
    }
    Stage 'Verify directories' {
        foreach ($path in $script:paths) {
            try { if (Test-Path -LiteralPath $path -ErrorAction Stop) { $script:Remaining++; Log "REMAINING: $path" } }
            catch { Issue "Verify TeamViewer directory $path | $($_.Exception.Message)" }
        }
    }
    Stage 'Verify registry' { foreach ($base in $script:RegBases) { foreach ($sub in 'Software\TeamViewer','Software\WOW6432Node\TeamViewer') { if (Test-Path -LiteralPath (Join-Path $base $sub)) { $script:Remaining++; Log "REMAINING: $base $sub" } } } }
    Stage 'Verify shortcuts' { foreach ($root in $script:shortcutRoots) { try { $script:Remaining += @(Get-TVShortcuts $root).Count } catch { Warn "Optional shortcut location $root | $($_.Exception.Message)" } } }
    $script:VerificationIncomplete = ($script:CoverageIncomplete -or $script:Issues.Count -gt $verificationStart)
    if ($script:CoverageIncomplete) { Log 'Essential initial installation/profile discovery was incomplete; cannot certify absence.' }
    Log "Post-verification remaining items: $script:Remaining | VerificationIncomplete=$script:VerificationIncomplete | Warnings=$script:Warnings"
    if ($script:Remaining) { Issue "Post-verification found $script:Remaining remaining items" }

} catch { $script:Phase = 'Verify'; try { Issue "Startup or main operation | Command=$($_.InvocationInfo.MyCommand) | Line=$($_.InvocationInfo.ScriptLineNumber) | $($_.Exception.Message) | $($_.ScriptStackTrace)" } catch { $script:Issues.Add($_.Exception.Message) } }
finally {
    $script:Phase = 'Verify'
    foreach ($alias in $mounted) {
        try {
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            $previousPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $nativeOutput = @(& "$env:SystemRoot\System32\reg.exe" unload "HKU\$alias" 2>&1)
                $nativeExit = $LASTEXITCODE
            } finally { $ErrorActionPreference = $previousPreference }
            if ($nativeExit -ne 0) { Issue "Could not unload $alias | Exit=$nativeExit | $($nativeOutput -join ' ')" }
        } catch { try { Issue "Hive unload $alias | $($_.Exception.Message)" } catch { $script:Issues.Add($_.Exception.Message) } }
    }
}
if ($script:Changed -gt 0 -and $script:Issues.Count -eq 0 -and !$script:VerificationIncomplete -and $script:Remaining -eq 0) {
    try {
        $now = [DateTime]::UtcNow.ToString('o')
        $status = if ($script:Issues.Count) { 'INCOMPLETE' } else { 'SUCCESS' }
        if (!(Get-Command ninja-property-set -ErrorAction SilentlyContinue) -or !(Get-Command ninja-property-get -ErrorAction SilentlyContinue)) { throw 'Ninja custom field CLI unavailable' }
        $old = (ninja-property-get remediationSummary | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw 'Could not read remediationSummary' }
        $lines = @(($old -split '\r?\n') | Where-Object { $_.Trim() }) + "$now - TeamViewer removal $status | Actions=$script:Changed"
        $lines = @($lines | Select-Object -Last $MaxLines)
        while (($lines -join "`r`n").Length -gt $LedgerLimit -and $lines.Count -gt 1) { $lines = @($lines | Select-Object -Skip 1) }
        ninja-property-set lastRemediationDate $now | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'lastRemediationDate update failed' }
        ninja-property-set remediationSummary ($lines -join "`r`n") | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'remediationSummary update failed' }
    } catch { try { Issue $_.Exception.Message } catch { $script:Issues.Add($_.Exception.Message) } }
}
$result = if ($script:Issues.Count -or $script:VerificationIncomplete -or $script:Remaining) { "ERROR | TeamViewer removal or verification incomplete | Actions=$script:Changed Errors=$($script:Issues.Count) Remaining=$script:Remaining VerificationIncomplete=$script:VerificationIncomplete" } elseif ($script:Changed) { "RESULT | TeamViewer removed within targeted scope | Actions=$script:Changed Errors=0 Remaining=0 VerificationIncomplete=False" } else { 'NO_ACTION | No TeamViewer found within targeted scope | Actions=0 Errors=0 Remaining=0 VerificationIncomplete=False' }
$result += " | Warnings=$script:Warnings | ScriptBuild=$ScriptBuild"
# Preserve full diagnostics in the log; Ninja receives only the outcome.
if ($result.StartsWith('ERROR |')) { $output = 'ERROR | TeamViewer removal or verification incomplete' }
elseif ($result.StartsWith('RESULT |')) { $output = 'RESULT | TeamViewer successfully removed' }
else { $output = 'NO_ACTION | TeamViewer not detected' }
try { Log $result } catch { $output = 'ERROR | TeamViewer removal status could not be logged' }
Write-Output $output
exit 0

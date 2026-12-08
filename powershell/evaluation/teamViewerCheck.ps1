# ============================================================================
# NAME: EVALUATION - TeamViewer Version Check
# AUTHORED BY: Cogan Goldwater
# TYPE: EVALUATION
# SCOPE: Windows endpoints | SYSTEM | 64-bit PowerShell 5.1 (32-bit on x86 OS)
# VARIABLES: None
# OUTPUT TOKENS: TRIGGER | NO_ACTION | ERROR (always exit 0)
# CUSTOM FIELDS: None
# LOGGING PATH: C:\MME\AutoLogs\TeamViewer_Eval.log
# DESCRIPTION: Inventory TeamViewer and compare desktop releases against the current official Windows release. Detect machine and per-user installations, installed/staged and provisioned packages, and targeted standalone clients. No software changes. Temporary read-only hive access is cleaned up.
# ============================================================================
# ScriptBuild: 2026.12.08-v8
# -------- CONFIG --------
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ScriptBuild = '2026.12.08-v8'
$LogDir = 'C:\MME\AutoLogs'
$LogFile = Join-Path $LogDir 'TeamViewer_Eval.log'
if ($PSVersionTable.PSVersion -lt [version]'5.1') {
    try {New-Item -ItemType Directory -Path $LogDir -Force | Out-Null; Add-Content -LiteralPath $LogFile -Value "$([DateTime]::UtcNow.ToString('o')) | ERROR: Windows PowerShell 5.1 required | Version=$($PSVersionTable.PSVersion)"} catch {}
    Write-Output 'ERROR | Windows PowerShell 5.1 required'
    exit 0
}
$TeamViewerPattern = '(?i)team[\s_-]*viewer'
$OtherProductPattern = '(?i)DEX|Frontline|Engage|Meeting|Assist[ _-]?AR|Remote Management|Endpoint Protection|Monitoring|VPN Driver|Printer Driver|Printing|Outlook'
$CurrentUrls = @('https://www.teamviewer.com/en-us/download/portal/windows/', 'https://www.teamviewer.com/en/download/portal/windows/')
$script:InventoryErrors = New-Object 'System.Collections.Generic.List[string]'
$script:Records = New-Object 'System.Collections.Generic.List[object]'
# -------- HELPERS --------
function Log($Message) {
    $line="$([DateTime]::UtcNow.ToString('o')) | $Message"
    $destinations=if ($script:FallbackLog){@($script:FallbackLog)}else{@($LogFile,"$LogFile.$PID.fallback")}
    foreach ($destination in $destinations) {
        for ($attempt=1;$attempt -le 3;$attempt++) {
            $stream=$null;$writer=$null
            try {
                $stream=[IO.File]::Open($destination,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
                $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false))
                $writer.WriteLine($line);$writer.Flush()
                if ($destination -ne $LogFile){$script:FallbackLog=$destination}
                return
            } catch {if($attempt -lt 3){Start-Sleep -Milliseconds 100}}
            finally {try {if($writer){$writer.Dispose()}elseif($stream){$stream.Dispose()}}catch{$script:LogIncomplete=$true}}
        }
    }
    $script:LogIncomplete=$true
}
function InventoryError($Message) {
    $script:InventoryErrors.Add([string]$Message)
    Log "ERROR: $Message"
}
function Convert-Version($Raw) {
    $m = [regex]::Match([string]$Raw, '^\s*(\d+\.\d+\.\d+(?:\.\d+)?)(?:\s|$|[-+])')
    if (!$m.Success) { return $null }
    try {
        $v = [version]$m.Groups[1].Value
        $revision = [Math]::Max(0,$v.Revision)
        return (New-Object System.Version -ArgumentList $v.Major,$v.Minor,$v.Build,$revision)
    } catch { return $null }
}
function Get-LatestTeamViewerVersion([switch]$Legacy) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $urls=$CurrentUrls;$pathPattern='/download/portal/windows/?$'
    if ($Legacy){$urls=@('https://www.teamviewer.com/en-us/download/previous-versions/previous-version-15x/','https://www.teamviewer.com/en/download/previous-versions/previous-version-15x/');$pathPattern='/download/previous-versions/previous-version-15x/?$'}
    foreach ($url in $urls) {
        try {
            Log "VERSION SOURCE: $url"
            $r=Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 30 -MaximumRedirection 5 -Headers @{'User-Agent'='Mozilla/5.0 (Windows NT 10.0; Win64; x64)';'Accept-Language'='en-US,en;q=0.9'}
            $final=$r.BaseResponse.ResponseUri
            if (!$final -or $final.Scheme -ne 'https' -or $final.Host -notmatch '^(?:www\.)?teamviewer\.com$' -or $final.AbsolutePath -notmatch $pathPattern){throw 'Unexpected version source redirect'}
            $html=[regex]::Replace([string]$r.Content,'(?is)<(script|style)\b[^>]*>.*?</\1>',' ')
            $text=[Net.WebUtility]::HtmlDecode([regex]::Replace($html,'<[^>]+>',' '))
            if ($Legacy) {
                # The previous-version portal also publishes Linux releases. Use the Windows heading and section only.
                $section=[regex]::Match($html,'(?is)<h[1-6]\b[^>]*>\s*Windows\s*</h[1-6]>\s*(?<body>.*?)(?=<h[1-6]\b[^>]*>\s*Linux\s*</h[1-6]>)')
                if ($section.Success){$text=[Net.WebUtility]::HtmlDecode([regex]::Replace($section.Groups['body'].Value,'<[^>]+>',' '))}
                else {
                    $section=[regex]::Match($text,'(?is)\bWindows\s+Current\s+version\s*:\s*(?<body>\d+\.\d+\.\d+(?:\.\d+)?\b.*?)\bLinux\s+Current\s+version\s*:')
                    if (!$section.Success){throw 'Cannot isolate legacy Windows release section'}
                    $text='Current version: '+$section.Groups['body'].Value
                }
                if ($text -notmatch '(?i)For\s+Windows\s+7\s+and\s+8'){throw 'Legacy compatibility label missing'}
            }
            $versions=@([regex]::Matches($text,'(?i)\bCurrent\s+version\s*:\s*(\d+\.\d+\.\d+(?:\.\d+)?)(?![\d.])') | ForEach-Object {$_.Groups[1].Value} | Sort-Object -Unique)
            if ($versions.Count -ne 1){throw "Ambiguous or missing Windows release: $($versions -join ', ')"}
            $v=Convert-Version $versions[0];if (!$v){throw 'Invalid Windows release version'}
            $script:ReleaseText=$versions[0]
            $script:LegacyRelease=[bool]$Legacy
            Log "LATEST: $v | Source=$url | Legacy=$Legacy"
            return $v
        } catch {Log "WARNING: Version source $url | $($_.Exception.Message)"}
    }
    throw 'Cannot establish authoritative Windows release; no removal authorized by lookup failure'
}
function Get-Variant($Name) {
    if ($Name -match $OtherProductPattern) { return 'Other' }
    if ($Name -match '(?i)(?:\bHost\b|Team[\s_-]*Viewer[\s_-]*Host(?:\b|_))') { return 'Host' }
    if ($Name -match '(?i)Quick[\s_-]*Support|team[\s_-]*viewer[\s_-]*qs(?:\b|_)') { return 'QuickSupport' }
    if ($Name -match '(?i)Portable|QuickJoin') { return 'Portable' }
    if ($Name -match '(?i)^Team[\s_-]*Viewer(?:\s+(?:Full(?:\s+Client)?|Remote|Classic|Tensor|ONE|Client|\d+(?:\.\d+)*|\(?(?:x86|x64|32-bit|64-bit)\)?))*\s*$') { return 'Full' }
    return 'Unknown'
}
function Read-ModuleHint($Hive,$View,$Prefix,$Scope,$ProfilePath=$null) {
    $base=$null;$key=$null
    try {
        $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive,$View)
        foreach ($suffix in 'Software\TeamViewer','Software\WOW6432Node\TeamViewer') {
            $key=$base.OpenSubKey(($Prefix+$suffix),$false)
            if (!$key){continue}
            try {

                $value=$key.GetValue('IsHostModule',$null)
                if ($null -ne $value) {
                    $module=if ([string]$value -eq '1'){'Host'}else{'Full'}
                    if (!$script:ModuleHints.ContainsKey($Scope)){$script:ModuleHints[$Scope]=@()}
                    $script:ModuleHints[$Scope]=@($script:ModuleHints[$Scope]+$module | Sort-Object -Unique)
                }
            } finally {$key.Dispose();$key=$null}
        }
    } catch {Log "WARNING: Module hint $Scope | $($_.Exception.Message)"}
    finally {if($key){$key.Dispose()};if($base){$base.Dispose()}}
}
function Get-FileVariant($File,$Scope) {
    $info=$File.VersionInfo
    $name=$File.Name+' '+$info.OriginalFilename+' '+$info.ProductName+' '+$info.FileDescription
    if ($name -match $OtherProductPattern){return 'Other'}
    if ($name -match '(?i)team[\s_-]*viewer[\s_-]*(?:qs|quick[\s_-]*support)'){return 'QuickSupport'}
    if ($name -match '(?i)portable|quick[\s_-]*join' -or $File.DirectoryName -match '(?i)team[\s_-]*viewer[\s_-]*portable' -or (Test-Path -LiteralPath (Join-Path $File.DirectoryName 'TeamViewer.ini') -PathType Leaf)){return 'Portable'}
    if ($File.Extension -eq '.msi' -or $File.Name -match '(?i)setup|install'){return 'Installer'}
    if ($name -match '(?i)team[\s_-]*viewer[\s_-]*host|\bhost\b'){return 'Host'}
    if ($info.OriginalFilename -match '(?i)^TeamViewer\.exe$' -or $File.Name -match '(?i)^Team[\s_-]*Viewer\.exe$' -or $info.ProductName -match '(?i)^TeamViewer\s+(?:Full Client|Full Version)$') {
        if ($script:ModuleHints.ContainsKey($Scope) -and $script:ModuleHints[$Scope].Count -eq 1){return $script:ModuleHints[$Scope][0]}
        if ($File.DirectoryName -match '(?i)team[\s_-]*viewer[\s_-]*host'){return 'Host'}
        if ($script:ModuleHints.ContainsKey($Scope) -and $script:ModuleHints[$Scope].Count -gt 1){return 'Unknown'}
        return 'Full'
    }
    return 'Unknown'
}
function Test-AllowedClient($Item) {
    return ($Item.Variant -in 'Full','Host' -and $Item.Kind -in 'EXE','MSI','Standalone')
}
function Test-VersionCurrent($Version,$Target) {
    if ($script:NoCompatibleRelease -or !$Version -or !$Target -or $Version -lt $Target){return $false}
    if ($script:LegacyRelease -and ($Version.Major -ne $Target.Major -or $Version.Minor -ne $Target.Minor)){return $false}
    return $true
}
function Test-PolicyCurrent($Item,$Target) {return ((Test-AllowedClient $Item) -and (Test-VersionCurrent $Item.Version $Target))}
function Get-LocalPath($Raw) {
    $s = [Environment]::ExpandEnvironmentVariables([string]$Raw).Trim().Trim('"')
    if ($s -notmatch '^[A-Za-z]:\\' -or $s -match '(?i)(?:^|\\)(?:Sentinel|SentinelOne|Sentinel Labs|WindowsApps|WinSxS|DriverStore)(?:\\|$)') { return $null }
    try {
        $full = [IO.Path]::GetFullPath($s)
        if ($full -eq (Join-Path $env:SystemRoot 'Installer') -or $full.StartsWith((Join-Path $env:SystemRoot 'Installer')+'\',[StringComparison]::OrdinalIgnoreCase)) {return $null}
        if ($full -match '(?i)(?:^|\\)(?:Sentinel|SentinelOne|Sentinel Labs|WindowsApps|WinSxS|DriverStore)(?:\\|$)') { return $null }
        return $full
    } catch { return $null }
}
function Get-PEArchitecture($Path) {
    $stream = $null; $reader = $null
    try {
        $stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $reader = New-Object IO.BinaryReader -ArgumentList $stream
        if ($reader.ReadUInt16() -ne 0x5A4D) { return 'Unknown' }
        $stream.Position = 0x3c; $offset = $reader.ReadInt32()
        if ($offset -lt 0 -or $offset -gt ($stream.Length - 6)) { return 'Unknown' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { return 'Unknown' }
        switch ($reader.ReadUInt16()) { 0x14c {return 'x86'} 0x8664 {return 'x64'} 0xaa64 {return 'ARM64'} default {return 'Unknown'} }
    } catch { Log "WARNING: Architecture unavailable for $Path | $($_.Exception.Message)"; return 'Unknown' }
    finally { if ($reader) {$reader.Dispose()} elseif ($stream) {$stream.Dispose()} }
}
function Assert-SafeLocalPath([string]$Path) {
    $full=Get-LocalPath $Path
    if (!$full -or $full.TrimEnd('\') -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) {throw "Unsafe local path: $Path"}
    $root=[IO.Path]::GetPathRoot($full); $current=$root
    foreach ($part in $full.Substring($root.Length).Split([char]'\')) {
        if (!$part){continue}; $current=Join-Path $current $part
        if (!(Test-Path -LiteralPath $current -ErrorAction Stop)){break}
        $entry=Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Reparse path skipped: $current"}
    }
}
function Test-TVBinary($Path,$File=$null) {
    if (!(Get-LocalPath $Path)){return $false}
    if (!$File){$File=Get-Item -LiteralPath $Path -Force -ErrorAction Stop}
    if ($File.PSIsContainer -or ($File.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $File.Extension -notmatch '(?i)^\.(exe|msi|dll|sys)$'){return $false}
    $matched=($File.Name -match $TeamViewerPattern -or $File.VersionInfo.ProductName -match $TeamViewerPattern -or $File.VersionInfo.OriginalFilename -match $TeamViewerPattern -or $File.VersionInfo.CompanyName -match $TeamViewerPattern)
    if ($matched){Assert-SafeLocalPath $Path}
    return $matched
}
function Test-SupportFile($Name) {
    return ($Name -match '(?i)(?:^WriteDump\.exe$|^uninstall(?:er)?\.exe$|^team[\s_-]*viewer[\s_-]*(?:note|service|desktop|resource|helper|crash|update|logfile|printer|vpn|watchdog|setuphelper|ui|assignment|uninstall|monitor|webview|remoteprint)(?:[\w-]*)\.exe$|^tv_(?:w32|x64)\.exe$)')
}
function Get-BinaryVersion($Path) {
    $info=[Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    $v=Convert-Version $info.ProductVersion
    if (!$v){$v=Convert-Version $info.FileVersion}
    return $v
}
function Test-DedicatedDirectory($Directory) {
    if (!$Directory){return $false}
    $leaf=[IO.Path]::GetFileName($Directory.TrimEnd('\'))
    return ($leaf -match $TeamViewerPattern)
}
function Get-FileProductVersion($File) {
    if ($File.Extension -ne '.msi'){return (Get-BinaryVersion $File.FullName)}
    # Read the package database only; never install or execute a loose MSI.
    $installer=$null;$db=$null;$view=$null;$record=$null
    try {
        $installer=New-Object -ComObject WindowsInstaller.Installer
        $db=$installer.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$installer,@($File.FullName,0))
        $sql="SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductVersion'"
        $view=$db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@($sql))
        $null=$view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)
        $record=$view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)
        if($record){return [string]$record.GetType().InvokeMember('StringData','GetProperty',$null,$record,@(1))}
    } catch {Log "WARNING: MSI package version unavailable: $($File.FullName) | $($_.Exception.Message)"}
    finally {foreach($obj in @($record,$view,$db,$installer)){if($obj -and [Runtime.InteropServices.Marshal]::IsComObject($obj)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($obj)}}}
    return $null
}
function Get-ClientFile($App, $ProfilePath, $Variant) {
    $candidates = @()
    if ($App.InstallLocation) { $d = Get-LocalPath $App.InstallLocation; if ($d) {$leaves=switch ($Variant) { 'QuickSupport' {@('TeamViewerQS.exe','TeamViewer_QuickSupport.exe')}; 'Portable' {@('TeamViewer.exe','TeamViewerPortable.exe')}; 'Other' {@('TeamViewerMeeting.exe','TeamViewer_Meeting.exe')}; default {@('TeamViewer.exe','TeamViewer_Host.exe','TeamViewerHost.exe')} }; foreach ($leaf in $leaves) {$candidates += Join-Path $d $leaf}} }
    foreach ($raw in @($App.DisplayIcon,$App.UninstallString,$App.QuietUninstallString)) {
        $m = [regex]::Match([Environment]::ExpandEnvironmentVariables([string]$raw),'(?i)^\s*"?([A-Z]:\\[^"\r\n]+?\.exe)(?="|\s|,|$)')
        if ($m.Success) {
            $p = Get-LocalPath $m.Groups[1].Value
            if ($p -and ([IO.Path]::GetFileName($p) -notmatch '(?i)^msiexec\.exe$')) { if ($Variant -in 'Full','Host','Unknown'){$candidates += Join-Path (Split-Path -Parent $p) 'TeamViewer.exe'}; if (!(Test-SupportFile ([IO.Path]::GetFileName($p))) -and [IO.Path]::GetFileName($p) -notmatch '(?i)setup|install') {$candidates += $p} }
        }
    }
    if ($candidates.Count -eq 0 -and $ProfilePath -and $Variant -in 'Full','Host') {
        foreach ($sub in 'AppData\Local\TeamViewer','AppData\Local\Programs\TeamViewer','AppData\Roaming\TeamViewer') { $candidates += Join-Path (Join-Path $ProfilePath $sub) 'TeamViewer.exe' }
    } elseif ($candidates.Count -eq 0 -and !$ProfilePath -and $Variant -in 'Full','Host') {
        $base = if ($App.View -eq 'Registry32' -and ${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} } else { $env:ProgramFiles }
        if ($base) {$candidates += Join-Path (Join-Path $base 'TeamViewer') 'TeamViewer.exe'}
    }
    foreach ($c in @($candidates | Select-Object -Unique)) {
        $p = Get-LocalPath $c
        if (!$p) {continue}
        try { if ((Test-Path -LiteralPath $p -PathType Leaf -ErrorAction Stop) -and (Test-TVBinary $p)) { return $p } }
        catch { Log "WARNING: Client file $p | $($_.Exception.Message)" }
    }
    return $null
}
function Add-Record($Record) {
    $script:Records.Add($Record)
    if ($Record.Path -and $Record.Kind -in 'EXE','MSI','Standalone','Component','Service') {
        $script:RecordPaths[$Record.Path]=$true
        $dir=Split-Path -Parent $Record.Path
        if ($Record.Kind -in 'EXE','MSI','Standalone' -and $Record.Variant -ne 'Installer' -and (Test-DedicatedDirectory $dir) -and (Test-Path -LiteralPath $Record.Path -PathType Leaf)) {
            $script:OwnedDirectories[$dir.TrimEnd('\')]=$true
        }
    }
    Log "FOUND: Scope=$($Record.Scope) | Type=$($Record.Kind) | Name=$($Record.Name) | Version=$($Record.RawVersion) | BinaryVersion=$($Record.BinaryVersion) | Variant=$($Record.Variant) | Arch=$($Record.Arch) | Path=$($Record.Path) | Identity=$($Record.Identity)"
}
function Read-Uninstall($Hive,$View,$SubPath,$Scope,$ProfilePath) {
    $root = $null; $sub = $null
    try {
        $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive,$View)
        $sub = $root.OpenSubKey($SubPath,$false)
        if (!$sub) {return}
        foreach ($keyName in $sub.GetSubKeyNames()) {
            $k = $null
            try {
                $k = $sub.OpenSubKey($keyName,$false); if (!$k) {continue}
                $name = [string]$k.GetValue('DisplayName','')
                if ($name -notmatch $TeamViewerPattern -and $keyName -notmatch $TeamViewerPattern -and [string]$k.GetValue('Publisher','') -notmatch $TeamViewerPattern -and [string]$k.GetValue('InstallLocation','') -notmatch $TeamViewerPattern -and [string]$k.GetValue('DisplayIcon','') -notmatch $TeamViewerPattern) {continue}
                $variant = Get-Variant $name.Trim()
                
                $a = [pscustomobject]@{View=[string]$View;InstallLocation=$k.GetValue('InstallLocation','');DisplayIcon=$k.GetValue('DisplayIcon','');UninstallString=$k.GetValue('UninstallString','');QuietUninstallString=$k.GetValue('QuietUninstallString','')}
                $raw = [string]$k.GetValue('DisplayVersion','')
                $v = Convert-Version $raw
                $isMsi = ($k.GetValue('WindowsInstaller',0) -eq 1 -or $a.UninstallString -match '(?i)\bmsiexec(?:\.exe)?\b' -or $a.QuietUninstallString -match '(?i)\bmsiexec(?:\.exe)?\b')
                $file = Get-ClientFile $a $ProfilePath $variant
                $arch = 'Unknown'; $binaryVersion = $null
                if ($file) { $arch = Get-PEArchitecture $file; $binaryVersion = Get-BinaryVersion $file }
                if ($binaryVersion) {$v=$binaryVersion}
                if ($file -and $variant -in 'Unknown','Full','Host') {
                    $actual=Get-FileVariant (Get-Item -LiteralPath $file -Force -ErrorAction Stop) $Scope
                    if ($actual -in 'QuickSupport','Portable','Other','Installer' -or ($variant -in 'Unknown','Full' -and $actual -eq 'Host') -or ($variant -eq 'Unknown' -and $actual -eq 'Full')) {$variant=$actual}
                }
                if (!$file -or !$binaryVersion) {$v=$null}
                if (!$file -and $a.InstallLocation) {
                    $d=Get-LocalPath $a.InstallLocation
                    if ($d -and (Test-DedicatedDirectory $d)) {$file=Join-Path $d 'TeamViewer.exe'}
                }
                Add-Record ([pscustomobject]@{Scope=$Scope;Kind=$(if($isMsi){'MSI'}else{'EXE'});Name=$name;RawVersion=$raw;Version=$v;BinaryVersion=$binaryVersion;Variant=$variant;Arch=$arch;Path=$file;Identity="$Scope|$View|$($SubPath -replace '^[^\\]+\\(?=Software\\)','')\$keyName";RegistryView=[string]$View;RegistrySubPath=($SubPath -replace '^[^\\]+\\(?=Software\\)','');RegistryKey=$keyName;ProfilePath=$ProfilePath;UninstallString=$a.UninstallString;QuietUninstallString=$a.QuietUninstallString;InstallLocation=$a.InstallLocation})
            } catch { InventoryError "Uninstall entry $Scope/$keyName | $($_.Exception.Message)" }
            finally {if($k){$k.Dispose()}}
        }
    } catch { InventoryError "Uninstall inventory $Scope/$SubPath | $($_.Exception.Message)" }
    finally {if($sub){$sub.Dispose()};if($root){$root.Dispose()}}
}
function Invoke-RegNative($Arguments) {
    $old = $ErrorActionPreference
    try { $ErrorActionPreference = 'Continue'; $out = @(& "$env:SystemRoot\System32\reg.exe" @Arguments 2>&1); $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $old }
    return [pscustomobject]@{Code=$code;Text=($out -join ' ')}
}
function Get-Profiles {
    $base = $null; $root = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Default)
        $root = $base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList',$false)
        if (!$root) {throw 'ProfileList unavailable'}
        foreach ($sid in $root.GetSubKeyNames()) {
            if ($sid -notmatch '^S-1-(?:5-21|12-1)-[\d-]+$') {continue}
            $k = $null
            try {
                $k = $root.OpenSubKey($sid,$false); if (!$k) {continue}
                $path = Get-LocalPath ($k.GetValue('ProfileImagePath',''))
                if (!$path) {InventoryError "Invalid local profile path for $sid";continue}
                if (Test-Path -LiteralPath $path -PathType Container -ErrorAction Stop) { [pscustomobject]@{SID=$sid;Path=$path} }
                else { Log "WARNING: Profile directory absent: $sid | $path" }
            } catch {InventoryError "Profile $sid | $($_.Exception.Message)"}
            finally {if($k){$k.Dispose()}}
        }
    } catch {InventoryError "Profile inventory | $($_.Exception.Message)"}
    finally {if($root){$root.Dispose()};if($base){$base.Dispose()}}
}
function Read-UserInventory($Profile) {
    $sid = $Profile.SID; $mount = $null; $alias = $sid
    try {
        if (!(Test-Path -LiteralPath "Registry::HKEY_USERS\$sid" -ErrorAction Stop)) {
            $nt = Join-Path $Profile.Path 'NTUSER.DAT'
            Assert-SafeLocalPath $nt
            if (!(Test-Path -LiteralPath $nt -PathType Leaf -ErrorAction Stop)) {throw 'NTUSER.DAT absent'}
            $alias = 'MME_TV_INV_' + [guid]::NewGuid().ToString('N')
            for ($attempt=1;$attempt -le 2;$attempt++) {
                if (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid" -ErrorAction Stop){$alias=$sid;break}
                $result=Invoke-RegNative @('load',"HKU\$alias",$nt)
                if ($result.Code -eq 0){$mount=$alias;break}
                Log "WARNING: Hive load retry | SID=$sid | Attempt=$attempt | $($result.Text)"
                if ($attempt -eq 1){Start-Sleep -Milliseconds 500}
            }
            if (!$mount -and $alias -ne $sid) {
                if (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid" -ErrorAction Stop){$alias=$sid}
                else {throw "Hive load exit $($result.Code): $($result.Text)"}
            }
        }
        Read-ModuleHint ([Microsoft.Win32.RegistryHive]::Users) ([Microsoft.Win32.RegistryView]::Default) "$alias\" $sid $Profile.Path
        foreach ($sub in 'Software\Microsoft\Windows\CurrentVersion\Uninstall','Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
            Read-Uninstall ([Microsoft.Win32.RegistryHive]::Users) ([Microsoft.Win32.RegistryView]::Default) "$alias\$sub" $sid $Profile.Path
        }
    } catch {$script:InventoryErrors.Add("User hive $sid | $($_.Exception.Message)");Log "WARNING: User hive $sid unavailable; continuing independent filesystem and machine inventory | $($_.Exception.Message)"}
    finally {
        if ($mount) {
            try {
                $result = Invoke-RegNative @('unload',"HKU\$mount")
                if ($result.Code -ne 0) {Start-Sleep -Milliseconds 500; $result=Invoke-RegNative @('unload',"HKU\$mount")}
                if ($result.Code -ne 0) {throw "Hive unload exit $($result.Code): $($result.Text)"}
            } catch {InventoryError "Temporary hive cleanup $mount | $($_.Exception.Message)"}
        }
    }
}
function Read-PackageInventory {
    $os = [Environment]::OSVersion.Version
    if ($os -lt [version]'6.2') {return}
    try {
        if (!(Get-Command Get-AppxPackage -ErrorAction SilentlyContinue)) {throw 'AppX inventory cmdlet unavailable'}
        foreach ($p in @(Get-AppxPackage -AllUsers -Name '*team*viewer*' -PackageTypeFilter Main,Bundle -ErrorAction Stop | Where-Object {$_.Name -match $TeamViewerPattern} | Sort-Object PackageFullName -Unique)) {
            Log "PACKAGE USERS: $($p.PackageFullName) | $($p.PackageUserInformation -join '; ') | Package version is not a verified desktop release number"
            Add-Record ([pscustomobject]@{Scope='AllUsers';Kind='AppX';Name=$p.Name;RawVersion=[string]$p.Version;Version=$null;BinaryVersion=$null;Variant='Package';Arch=[string]$p.Architecture;Path=$p.InstallLocation;Identity=$p.PackageFullName;PackageFamily=$p.PackageFamilyName;IsBundle=[bool]$p.IsBundle})
        }
    } catch {InventoryError "Installed/staged AppX inventory | $($_.Exception.Message)"}
    try {
        foreach ($p in @(Get-AppxProvisionedPackage -Online -ErrorAction Stop | Where-Object {($_.DisplayName -match $TeamViewerPattern -or $_.PackageName -match $TeamViewerPattern)})) {
            Add-Record ([pscustomobject]@{Scope='Provisioned';Kind='AppX';Name=$p.DisplayName;RawVersion=[string]$p.Version;Version=$null;BinaryVersion=$null;Variant='Package';Arch=[string]$p.Architecture;Path=$null;Identity=$p.PackageName})
        }
    } catch {InventoryError "Provisioned AppX inventory | $($_.Exception.Message)"}
}
# Inventory is installation-level. Search named candidates, not every unrelated executable.
function Test-OwnedDirectoryPath($Path) {
    if (!$Path){return $false}
    $current=$Path.TrimEnd('\')
    while ($current) {
        if ($script:OwnedDirectories.ContainsKey($current)){return $true}
        $parent=[IO.Path]::GetDirectoryName($current)
        if (!$parent -or $parent -eq $current){break}
        $current=$parent.TrimEnd('\')
    }
    return $false
}

function Read-InstallationDirectory($Directory,$Scope) {
    $dir=Get-LocalPath $Directory
    if (!$dir -or $script:ScannedRoots.ContainsKey($dir)){return}
    $script:ScannedRoots[$dir]=$true
    if (Test-OwnedDirectoryPath $dir){return}
    try {
        if (!(Test-Path -LiteralPath $dir -PathType Container -ErrorAction Stop)){return}
        Assert-SafeLocalPath $dir
        # Inspect only known primary executables, not supporting binaries or descendants.
        foreach ($leaf in 'TeamViewer.exe','TeamViewer_Host.exe','TeamViewerHost.exe','TeamViewerQS.exe','TeamViewer_QuickSupport.exe','TeamViewerMeeting.exe','TeamViewer_Meeting.exe','TeamViewerPortable.exe') {
            $path=Join-Path $dir $leaf
            if ($script:RecordPaths.ContainsKey($path)){return}
            if (!(Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop)){continue}
            $file=Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if (!(Test-TVBinary $path $file)){continue}
            $variant=Get-FileVariant $file $Scope
            $version=Get-BinaryVersion $path
            Add-Record ([pscustomobject]@{Scope=$Scope;Kind='Standalone';Name=$file.Name;RawVersion=$file.VersionInfo.ProductVersion;Version=$version;BinaryVersion=$version;Variant=$variant;Arch=(Get-PEArchitecture $path);Path=$path;Identity=$path;InstallLocation=$dir})
            $script:OwnedDirectories[$dir]=$true
            return
        }
        # Settings-only folders are not installations. Orphan services are checked separately.
    } catch {InventoryError "Installation directory $dir | $($_.Exception.Message)"}
}
function Read-StandardRoot($Root,$Scope) {
    $dir=Get-LocalPath $Root
    if (!$dir){return}
    try {
        if (!(Test-Path -LiteralPath $dir -PathType Container -ErrorAction Stop)){return}
        Assert-SafeLocalPath $dir
        foreach ($child in @(Get-ChildItem -LiteralPath $dir -Directory -Filter '*team*viewer*' -Force -ErrorAction Stop)) {
            if ($child.Name -match $TeamViewerPattern -and !($child.Attributes -band [IO.FileAttributes]::ReparsePoint)) {Read-InstallationDirectory $child.FullName $Scope}
        }
    } catch {InventoryError "Standard location $dir | $($_.Exception.Message)"}
}
function Get-TVServiceCandidates {
    $base='HKLM:\SYSTEM\CurrentControlSet\Services'
    foreach ($s in @(Get-Service -ErrorAction Stop)) {
        $matched=$false
        try {
            
            if ($s.Name -match $TeamViewerPattern -or $s.DisplayName -match $TeamViewerPattern){$matched=$true}
            else {
                try {
                    $raw=(Get-ItemProperty -LiteralPath (Join-Path $base $s.Name) -Name ImagePath -ErrorAction Stop).ImagePath
                    if ($raw -match $TeamViewerPattern){$matched=$true}
                } catch {continue}
            }
            if ($matched){$s}
        } finally {if (!$matched){$s.Dispose()}}
    }
}
function Initialize-Inventory {
    $script:Records.Clear();$script:InventoryErrors.Clear()
    $script:ModuleHints=@{};$script:ScannedRoots=@{};$script:OwnedDirectories=@{};$script:RecordPaths=@{}
}
function Read-MachineInventory {
    $views=@([Microsoft.Win32.RegistryView]::Registry32)
    if ([Environment]::Is64BitOperatingSystem){$views += [Microsoft.Win32.RegistryView]::Registry64}
    foreach ($view in $views){Read-ModuleHint ([Microsoft.Win32.RegistryHive]::LocalMachine) $view '' 'Machine'}
    foreach ($view in $views){Read-Uninstall ([Microsoft.Win32.RegistryHive]::LocalMachine) $view 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' 'Machine' $null}
}
function Read-SystemInventory {
    foreach ($sid in 'S-1-5-18','S-1-5-19','S-1-5-20') {
        if (!(Test-Path -LiteralPath "Registry::HKEY_USERS\$sid")){continue}
        $profile=switch ($sid) {'S-1-5-18' {"$env:SystemRoot\System32\config\systemprofile"};'S-1-5-19' {"$env:SystemRoot\ServiceProfiles\LocalService"};'S-1-5-20' {"$env:SystemRoot\ServiceProfiles\NetworkService"}}
        Read-ModuleHint ([Microsoft.Win32.RegistryHive]::Users) ([Microsoft.Win32.RegistryView]::Default) "$sid\" $sid $profile
        foreach ($sub in 'Software\Microsoft\Windows\CurrentVersion\Uninstall','Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {Read-Uninstall ([Microsoft.Win32.RegistryHive]::Users) ([Microsoft.Win32.RegistryView]::Default) "$sid\$sub" $sid $profile}
    }
}
function Read-InstallationServices {
    try {
        foreach ($svc in @(Get-TVServiceCandidates)) {
            try {
                $entry=Get-ItemProperty -LiteralPath (Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Services' $svc.Name) -Name ImagePath -ErrorAction Stop
                $m=[regex]::Match([Environment]::ExpandEnvironmentVariables([string]$entry.ImagePath),'(?i)^\s*"?([A-Z]:\\[^"\r\n]+?\.exe)(?="|\s|$)')
                if (!$m.Success){throw 'Service executable path unavailable'}
                $servicePath=Get-LocalPath $m.Groups[1].Value
                if (!$servicePath){throw 'Service executable path excluded or invalid'}
                $dir=Split-Path -Parent $servicePath
                Read-InstallationDirectory $dir 'Machine'
                if (!@($script:Records.ToArray() | Where-Object {$_.Kind -in 'EXE','MSI','Standalone' -and $_.Path -and (Split-Path -Parent $_.Path) -eq $dir}).Count) {
                    Add-Record ([pscustomobject]@{Scope='Machine';Kind='Service';Name=$svc.Name;RawVersion='Unknown';Version=$null;BinaryVersion=$null;Variant='Unknown';Arch='Unknown';Path=$servicePath;Identity=('Service|'+$svc.Name)})
                }
            } catch {InventoryError "TeamViewer service $($svc.Name) | $($_.Exception.Message)"}
            finally {$svc.Dispose()}
        }
    } catch {InventoryError "TeamViewer service inventory | $($_.Exception.Message)"}
}
function Get-TeamViewerInventory {
    Initialize-Inventory
    Log 'STAGE START: Registered installations'
    Read-MachineInventory
    $profiles=@(Get-Profiles)
    foreach ($profile in $profiles){Read-UserInventory $profile}
    Read-SystemInventory
    Log 'STAGE END: Registered installations'
    Log 'STAGE START: Package inventory'
    Read-PackageInventory
    Log 'STAGE END: Package inventory'
    Log 'STAGE START: Standard installation directories and services'
    foreach ($base in @($env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramData) | Where-Object {$_} | Sort-Object -Unique){Read-StandardRoot $base 'Machine'}
    $profiles+=@([pscustomobject]@{SID='S-1-5-18';Path="$env:SystemRoot\System32\config\systemprofile"},[pscustomobject]@{SID='S-1-5-18';Path="$env:SystemRoot\SysWOW64\config\systemprofile"},[pscustomobject]@{SID='S-1-5-19';Path="$env:SystemRoot\ServiceProfiles\LocalService"},[pscustomobject]@{SID='S-1-5-20';Path="$env:SystemRoot\ServiceProfiles\NetworkService"})
    foreach ($profile in $profiles){
        foreach ($sub in 'AppData\Local','AppData\Local\Programs','AppData\LocalLow','AppData\Roaming'){Read-StandardRoot (Join-Path $profile.Path $sub) $profile.SID}
    }
    Read-InstallationServices
    Log "STAGE END: Standard installation directories and services | Detected=$($script:Records.Count)"
    $script:Records.ToArray()
}
function Get-Assessment($Items,$Latest) {
    $old=@();$unknown=@();$purge=@()
    foreach ($item in $Items) {
        if (!(Test-AllowedClient $item)) {$purge+=$item;Log "REMOVE BY POLICY: $($item.Identity) | Variant=$($item.Variant)";continue}
        if (!$Latest -or !$item.Version) {$unknown+=$item;Log "UNVERIFIED: $($item.Identity)";continue}
        if (!(Test-PolicyCurrent $item $Latest)) {$old+=$item;Log "OUTDATED: $($item.Identity) | Installed=$($item.Version) | Target=$Latest"}
        else {Log "CURRENT: $($item.Identity) | Installed=$($item.Version) | Target=$Latest"}
    }
    return [pscustomobject]@{Old=$old;Unknown=$unknown;Purge=$purge}
}
function Resolve-PolicyRelease($Items) {
    $script:ReleaseLookupFailed=$false
    if (!@($Items | Where-Object {Test-AllowedClient $_}).Count){return $null}
    try {return (Get-TargetVersion)} catch {$script:ReleaseLookupFailed=$true;Log "ERROR: Release lookup failed: $($_.Exception.Message)";return $null}
}
function Get-TargetVersion {
    $os=[Environment]::OSVersion.Version
    try {
        $win=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if ($null -ne $win.CurrentMajorVersionNumber){$os=New-Object System.Version -ArgumentList ([int]$win.CurrentMajorVersionNumber),([int]$win.CurrentMinorVersionNumber)}
        elseif ($win.CurrentVersion){$os=[version]$win.CurrentVersion}
    } catch {Log "WARNING: Windows registry version unavailable; using runtime OS version | $($_.Exception.Message)"}
    Log "WINDOWS VERSION: $os"
    # Windows 7/8/8.1 and corresponding Server releases have a vendor-maintained compatibility branch.
    if ($os -lt [version]'6.1') {
        # No supported branch for XP/Vista/Server 2008. Still require a successful authoritative lookup.
        $v=Get-LatestTeamViewerVersion
        $script:NoCompatibleRelease=$true
        Log "UNSUPPORTED OS: $os | No supported compatible installer"
        return $v
    }
    $script:NoCompatibleRelease=$false
    if ($os -lt [version]'10.0'){return (Get-LatestTeamViewerVersion -Legacy)}
    return (Get-LatestTeamViewerVersion)
}
function Assert-Environment {
    if ($PSVersionTable.PSVersion -lt [version]'5.1'){throw 'Windows PowerShell 5.1 or later is required'}
    if ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess){throw 'Use 64-bit PowerShell'}
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'Run as SYSTEM'}
}
# -------- START --------
$outcome='ERROR | TeamViewer evaluation incomplete'
try {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    Log "==== TeamViewer policy evaluation | ScriptBuild=$ScriptBuild ===="
    Assert-Environment
    $apps=@(Get-TeamViewerInventory)
    $latest=Resolve-PolicyRelease $apps
    $assessment=Get-Assessment $apps $latest
    if ($assessment.Purge.Count -or (!$script:ReleaseLookupFailed -and ($assessment.Old.Count -or $assessment.Unknown.Count))) {$outcome='TRIGGER | TeamViewer update or removal required'}
    elseif ($script:InventoryErrors.Count -or $script:ReleaseLookupFailed){throw 'Inventory or release verification incomplete'}
    elseif (!$apps.Count){$outcome='NO_ACTION | TeamViewer not detected'}
    else {$outcome='NO_ACTION | TeamViewer compliant'}
    Log "ASSESSMENT: Latest=$latest Detected=$($apps.Count) Outdated=$($assessment.Old.Count) Unknown=$($assessment.Unknown.Count) Remove=$($assessment.Purge.Count) InventoryErrors=$($script:InventoryErrors.Count)"
} catch {try{Log "ERROR: $($_.Exception.Message) | Line=$($_.InvocationInfo.ScriptLineNumber)"}catch{}}
try {Log "$outcome | ScriptBuild=$ScriptBuild"}catch{$outcome='ERROR | TeamViewer evaluation incomplete'}
if ($script:LogIncomplete){$outcome='ERROR | TeamViewer log unavailable'}
if ($script:FallbackLog){$outcome += ' | Log='+$script:FallbackLog}
Write-Output $outcome
exit 0

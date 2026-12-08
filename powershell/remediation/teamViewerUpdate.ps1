# ============================================================================
# NAME: REMEDIATION - TeamViewer Update
# AUTHORED BY: Cogan Goldwater
# TYPE: REMEDIATION
# SCOPE: Windows endpoints | SYSTEM | 64-bit PowerShell 5.1 (32-bit on x86 OS)
# VARIABLES: None
# OUTPUT TOKENS: RESULT | NO_ACTION | ERROR (always exit 0)
# CUSTOM FIELDS: lastRemediationDate (overwrite); remediationSummary (append, capped)
# LOGGING PATH: C:\MME\AutoLogs\TeamViewer_Remediation.log
# DESCRIPTION: Retain only current Host and Full Client. Update, clean reinstall, or remove; remove other TeamViewer variants regardless of version. No reboot initiated.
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
$LogFile = Join-Path $LogDir 'TeamViewer_Remediation.log'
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
# -------- REMEDIATION HELPERS --------
$LedgerLimit = 4000
$MaxLines = 50
$script:Attempted = $false
$script:InstallSucceeded = $false
function Set-NinjaField($Name,$Value) {
    if (!(Get-Command ninja-property-set -ErrorAction SilentlyContinue)) {throw 'Ninja property-set unavailable'}
    $output = @(ninja-property-set $Name ([string]$Value))
    if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) {throw "Ninja field $Name exit $LASTEXITCODE"}
    Log "NINJA FIELD: $Name updated"
}
function Append-RemediationSummary($Entry) {
    if (!(Get-Command ninja-property-get -ErrorAction SilentlyContinue)) {throw 'Ninja property-get unavailable; refusing to overwrite existing ledger'}
    $existing = @(ninja-property-get 'remediationSummary')
    if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) {throw "Ninja property-get exit $LASTEXITCODE"}
    $lines = @(($existing -join "`n") -split '\r?\n' | Where-Object { ![string]::IsNullOrWhiteSpace($_) })
    $lines += $Entry
    if ($lines.Count -gt $MaxLines) {$lines = @($lines | Select-Object -Last $MaxLines)}
    while (($lines -join "`r`n").Length -gt $LedgerLimit -and $lines.Count -gt 1) {$lines = @($lines | Select-Object -Skip 1)}
    $value = $lines -join "`r`n"
    if ($value.Length -gt $LedgerLimit) {$value = $value.Substring(0,$LedgerLimit)}
    Set-NinjaField 'remediationSummary' $value
}
function Get-InstallerUrl($Variant,$Arch) {
    if ($script:NoCompatibleRelease){return $null}
    $name=switch ("$Variant|$Arch") {
        'Full|x86' {'TeamViewer_Setup.exe'}
        'Full|x64' {'TeamViewer_Setup_x64.exe'}
        'Host|x86' {'TeamViewer_Host_Setup.exe'}
        'Host|x64' {'TeamViewer_Host_Setup_x64.exe'}
        'Full|ARM64' {'TeamViewer_Setup_ARM64.exe'}
        'Host|ARM64' {'TeamViewer_Host_Setup_ARM64.exe'}
        default {return $null}
    }
    if ($script:LegacyRelease) {
        if ($Arch -eq 'ARM64'){return $null}
        $major=($script:ReleaseText -split '\.')[0]
        return "https://download.teamviewer.com/download/version_${major}x/$($script:ReleaseText)/$name"
    }
    return "https://download.teamviewer.com/download/$name"
}




function Run-TeamViewerInstaller($InstallerPath) {
    Test-Installer $InstallerPath $latest
    if ([IO.Path]::GetExtension($InstallerPath) -eq '.msi') {
        Log "MSI INSTALL: $InstallerPath"
        $p=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/i `"$InstallerPath`" /qn /norestart REBOOT=ReallySuppress" -PassThru -ErrorAction Stop
    } else {
        Log "INSTALL: $InstallerPath /S /norestart"
        $p=Start-Process -FilePath $InstallerPath -ArgumentList '/S /norestart' -PassThru -ErrorAction Stop
    }
    try {
        if (!$p.WaitForExit(300000)){$script:InstallerActive=$true;throw 'Installer timed out; no further mutation while installer may be active'}
        $code=$p.ExitCode;Log "INSTALLER EXIT: $code"
        if ($code -eq 3010){Log 'WARNING: Reboot requested; not initiated'}
        elseif ($code -ne 0){throw "Installer exit $code"}
    } finally {$p.Dispose()}
}
function Test-Installer($Path,$Target) {
    $signature=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate -or $signature.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)(?:CN|O)\s*=\s*"?TeamViewer\b'){throw 'Downloaded installer is not signed by a trusted TeamViewer publisher'}
    $info=[Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    $version=Convert-Version $info.ProductVersion
    if (!$version){$version=Convert-Version $info.FileVersion}
    if (!$version){Log 'WARNING: Signed official installer has no parseable version metadata; actual installed version will be verified'}
    elseif ($version -lt $Target){Log "WARNING: Installer metadata $version differs from target $Target; actual installed version will be verified"}
    Log "VALIDATED INSTALLER: $version | SHA256=$((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash) | Publisher=$($signature.SignerCertificate.Subject)"
}

function Warn($Message){Log "WARNING: $Message"}
function Get-TVAppxPackages([string[]]$PackageTypes = @('Bundle','Main')) {
    if ([Environment]::OSVersion.Version -lt [version]'6.2') { return }
    Get-AppxPackage -AllUsers -Name '*team*viewer*' -PackageTypeFilter $PackageTypes -ErrorAction Stop |
        Where-Object { $_.Name -match $TeamViewerPattern } |
        Sort-Object PackageFullName -Unique
}
# Remove both installed registrations and staged SYSTEM package references.
function Remove-TVAppxPackage($Package, [string]$PackageType) {
    $identity = [string]$Package.PackageFullName
    if ([string]::IsNullOrWhiteSpace($identity) -or $Package.Name -notmatch $TeamViewerPattern) {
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
        Where-Object { $_.DisplayName -match $TeamViewerPattern -or $_.PackageName -match $TeamViewerPattern } |
        Sort-Object PackageName -Unique
}
# Scoped cleanup: no global TeamViewer registry, driver, firewall or directory purge.
# A current installation may share these resources. Remove only proven target-owned artifacts.
function Test-CurrentOverlap($Item,$Items,$Target) {
    if (!$Item.Path){return $false}
    $path=Get-LocalPath $Item.Path
    if (!$path){return $true}
    foreach ($other in $Items) {
        if ($other.Identity -eq $Item.Identity -or !$other.Path -or !(Test-AllowedClient $other)){continue}
        # With release lookup unavailable, protect all identified retained clients.
        $dir=Split-Path -Parent $path
        if (($other.Path -eq $path -or ((Test-DedicatedDirectory $dir) -and $other.Path.StartsWith($dir.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase))) -and (!$Target -or (Test-PolicyCurrent $other $Target))){return $true}
    }
    return $false
}
function Test-TargetPath($Path,$Item,[bool]$Dedicated) {
    $p=Get-LocalPath $Path
    if (!$p -or !$Item.Path){return $false}
    if ($p -eq $Item.Path){return $true}
    if ($Dedicated) {
        $dir=Split-Path -Parent $Item.Path
        if ((Test-DedicatedDirectory $dir) -and $p.StartsWith($dir.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){return $true}
        if ((Split-Path -Parent $p) -eq $dir){return $true}
    }
    return $false
}
function Get-CommandPath($Raw) {
    $m=[regex]::Match([Environment]::ExpandEnvironmentVariables([string]$Raw),'(?i)^\s*"?([A-Z]:\\[^"\r\n]+?\.exe)(?="|\s|,|$)')
    if ($m.Success){return (Get-LocalPath $m.Groups[1].Value)}
    return $null
}
function Invoke-Native($Exe,$Arguments,[int]$Timeout=180000) {
    $p=Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru -ErrorAction Stop
    try {
        if (!$p.WaitForExit($Timeout)){$script:InstallerActive=$true;throw 'Native operation timed out; no further mutation while it may be active'}
        $code=$p.ExitCode;Log "NATIVE EXIT: $code | $Exe"
        if ($code -eq 3010){Log 'WARNING: Restart required; script does not initiate one'}
        if (@(0,1605,1614,3010) -notcontains $code){throw "Native operation exit $code"}
    } finally {$p.Dispose()}
}
function Stop-ScopedWorkload($Item,[bool]$Dedicated) {
    $services=@()
    foreach ($s in @(Get-TVServiceCandidates)) {
        try {
            $reg=Get-ItemProperty -LiteralPath (Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Services' $s.Name) -Name ImagePath -ErrorAction Stop
            $exe=Get-CommandPath $reg.ImagePath
            if (!$exe){Warn "Cannot scope service: $($s.Name)";continue}
            if (!(Test-TargetPath $exe $Item $Dedicated)){continue}
            if ($s.Status -eq 'Running'){$script:PreviouslyRunning[$s.Name]=$exe}
            if ($s.Status -ne 'Stopped') {Stop-Service -InputObject $s -ErrorAction Stop;$s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20));$s.Refresh();if ($s.Status -ne 'Stopped'){throw "Service still running: $($s.Name)"}}
            $services += [pscustomobject]@{Name=$s.Name;Path=$exe}
            Log "SERVICE STOPPED: $($s.Name) | $exe"
        } finally {$s.Dispose()}
    }
    foreach ($proc in @(Get-Process -ErrorAction Stop)) {
        $exe=$null
        try {
            if ($proc.HasExited){continue}
            if ($proc.Path -match '(?i)\\WindowsApps\\'){continue}
            $exe=Get-LocalPath $proc.Path
            if (!$exe){if ($proc.ProcessName -match $TeamViewerPattern){throw "Cannot scope running process $($proc.Id)"};continue}
            if (!(Test-TargetPath $exe $Item $Dedicated)){continue}
            if (!(Test-TVBinary $exe)){throw "Process identity unconfirmed: $exe"}
            $proc.Kill();if (!$proc.WaitForExit(15000)){throw "Process still running: $($proc.Id)"}
            Log "PROCESS STOPPED: $($proc.Id) | $exe"
        } catch {if ($proc.ProcessName -match $TeamViewerPattern -or ($exe -and (Test-TargetPath $exe $Item $Dedicated))){throw}} finally {$proc.Dispose()}
    }
    foreach ($entry in $services) {
        $check=Get-Service -Name $entry.Name -ErrorAction SilentlyContinue
        if ($check){try {if ($check.Status -ne 'Stopped'){throw "Service restarted: $($entry.Name)"}}finally{$check.Dispose()}}
    }
    foreach ($proc in @(Get-Process -ErrorAction Stop)) {
        $exe=$null
        try {if (!$proc.HasExited -and (Test-TargetPath $proc.Path $Item $Dedicated)){throw "Target process restarted: $($proc.Id)"}} catch {if ($proc.ProcessName -match $TeamViewerPattern -or ($exe -and (Test-TargetPath $exe $Item $Dedicated))){throw}} finally {$proc.Dispose()}
    }
    return $services
}
function Remove-ScopedTasks($Item,[bool]$Dedicated) {
    # COM API avoids the invalid ScheduledTask CIM class encountered previously.
    try {
        $scheduler=New-Object -ComObject 'Schedule.Service';$scheduler.Connect()
        $queue=New-Object 'System.Collections.Generic.Queue[object]';$queue.Enqueue($scheduler.GetFolder('\'))
    } catch {Warn "Scheduled task enumeration unavailable: $($_.Exception.Message)";$script:CleanupIncomplete=$true;return}
    while ($queue.Count) {
        $folder=$queue.Dequeue()
        try {
            foreach ($child in $folder.GetFolders(0)){$queue.Enqueue($child)}
            foreach ($task in $folder.GetTasks(1)) {
                try {
                    $matching=@()
                    $actions=@($task.Definition.Actions | ForEach-Object {$_})
                    if (!$actions.Count){continue}
                    $matching=@($actions | Where-Object {$_.Type -eq 0 -and (Test-TargetPath $_.Path $Item $Dedicated) -and ([IO.Path]::GetFileName($_.Path) -match $TeamViewerPattern -or $_.Path -eq $Item.Path)})
                    if ($matching.Count -eq $actions.Count) {Log "DELETE TASK: $($task.Path)";$folder.DeleteTask($task.Name,0);if (@($folder.GetTasks(1) | Where-Object {$_.Name -eq $task.Name}).Count){throw 'Task still present after deletion'}}
                    elseif ($matching.Count){Warn "Mixed-action task retained: $($task.Path)"; $script:CleanupIncomplete=$true}
                } catch {Warn "Task inspection/cleanup $($task.Name) | $($_.Exception.Message)";if($matching.Count){$script:CleanupIncomplete=$true}}
            }
        } catch {Warn "Optional task folder enumeration | $($_.Exception.Message)"}
    }
}
function Remove-ScopedFirewall($Item,[bool]$Dedicated) {
    $policy=$null
    try {
        $policy=New-Object -ComObject HNetCfg.FwPolicy2 -ErrorAction Stop
        $rules=@($policy.Rules | ForEach-Object {$_})
        foreach ($rule in $rules) {
            if (!$rule.ApplicationName -or !(Test-TargetPath $rule.ApplicationName $Item $Dedicated)){continue}
            if ($rule.Name -notmatch $TeamViewerPattern -and [IO.Path]::GetFileName($rule.ApplicationName) -notmatch $TeamViewerPattern){continue}
            # The COM removal API is name-based. Never remove a same-name rule for another application.
            $same=@($rules | Where-Object {$_.Name -eq $rule.Name})
            if (@($same | Where-Object {!$_.ApplicationName -or !(Test-TargetPath $_.ApplicationName $Item $Dedicated)}).Count){$script:CleanupIncomplete=$true;Warn "Shared firewall rule retained: $($rule.Name)";continue}
            $policy.Rules.Remove($rule.Name)
            if (@($policy.Rules | Where-Object {$_.Name -eq $rule.Name}).Count){throw "Firewall rule still present: $($rule.Name)"}
            Log "DELETE FIREWALL RULE: $($rule.Name)"
        }
    } catch {$script:CleanupIncomplete=$true;Warn "Scoped firewall cleanup: $($_.Exception.Message)"}
    finally {if($policy -and [Runtime.InteropServices.Marshal]::IsComObject($policy)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($policy)}}
}
function Remove-ScopedStartup($Item,[bool]$Dedicated) {
    $bases=@('HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node')
    foreach ($h in @(Get-ChildItem -LiteralPath Registry::HKEY_USERS -ErrorAction Stop | Where-Object {$_.PSChildName -match '^S-1-\d+(?:-\d+)+$'})) {$bases+=($h.PSPath+'\Software');$bases+=($h.PSPath+'\Software\WOW6432Node')}
    foreach ($base in $bases) {
        foreach ($suffix in 'Microsoft\Windows\CurrentVersion\Run','Microsoft\Windows\CurrentVersion\RunOnce') {
            $path=Join-Path $base $suffix;$key=$null
            try {
                if (!(Test-Path -LiteralPath $path -ErrorAction Stop)){continue}
                $key=Get-Item -LiteralPath $path -ErrorAction Stop
                foreach ($name in $key.GetValueNames()) {
                    $exe=Get-CommandPath ([string]$key.GetValue($name))
                    if ($exe -and (Test-TargetPath $exe $Item $Dedicated) -and ([IO.Path]::GetFileName($exe) -match $TeamViewerPattern -or $name -match $TeamViewerPattern)) {
                        Remove-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop
                        Log "DELETE STARTUP VALUE: $path | $name"
                    }
                }
            } catch {$script:CleanupIncomplete=$true;Warn "Scoped startup cleanup: $path | $($_.Exception.Message)"}
            finally {if($key){$key.Dispose()}}
        }
    }
}
function Get-SafeShortcuts($Root) {
    $queue=New-Object 'System.Collections.Generic.Queue[string]';$queue.Enqueue($Root)
    while($queue.Count){
        $dir=$queue.Dequeue();Assert-SafeLocalPath $dir
        foreach($entry in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)){
            if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}
            if($entry.PSIsContainer){$queue.Enqueue($entry.FullName)}elseif($entry.Extension -eq '.lnk'){$entry}
        }
    }
}
function Remove-ScopedShortcuts($Item,[bool]$Dedicated) {
    $roots=@("$env:ProgramData\Microsoft\Windows\Start Menu","$env:PUBLIC\Desktop")
    foreach ($profile in @(Get-Profiles)) {$roots+=@((Join-Path $profile.Path 'Desktop'),(Join-Path $profile.Path 'AppData\Roaming\Microsoft\Windows\Start Menu'))}
    $shell=New-Object -ComObject WScript.Shell
    foreach ($root in $roots | Sort-Object -Unique) {
        try {
            if (!(Test-Path -LiteralPath $root -PathType Container)){continue}
            Assert-SafeLocalPath $root
            foreach ($file in @(Get-SafeShortcuts $root)) {
                try {
                    Assert-SafeLocalPath $file.FullName
                    $shortcut=$shell.CreateShortcut($file.FullName)
                    if ((Test-TargetPath $shortcut.TargetPath $Item $Dedicated) -and ($file.Name -match $TeamViewerPattern -or $shortcut.TargetPath -match $TeamViewerPattern)) {Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop;Log "DELETE SHORTCUT: $($file.FullName)"}
                } catch {if ($file.Name -match $TeamViewerPattern){$script:CleanupIncomplete=$true;Warn "Shortcut cleanup: $($_.Exception.Message)"}}
            }
        } catch {Warn "Shortcut root: $root | $($_.Exception.Message)"}
    }
}
function Remove-ExactRegistration($Item) {
    if ($Item.Kind -ne 'EXE' -or !$Item.RegistryKey){return}
    $root=$null;$parent=$null;$key=$null;$mount=$null
    try {
        $sub=$Item.RegistrySubPath
        $view=[Microsoft.Win32.RegistryView]([Enum]::Parse([Microsoft.Win32.RegistryView],$Item.RegistryView))
        if ($Item.Scope -eq 'Machine'){$hive=[Microsoft.Win32.RegistryHive]::LocalMachine}
        else {
            $hive=[Microsoft.Win32.RegistryHive]::Users;$alias=$Item.Scope
            if (!(Test-Path -LiteralPath "Registry::HKEY_USERS\$alias" -ErrorAction Stop)){
                $nt=Join-Path $Item.ProfilePath 'NTUSER.DAT';Assert-SafeLocalPath $nt
                $alias='MME_TV_CLEAN_'+[guid]::NewGuid().ToString('N')
                $result=Invoke-RegNative @('load',"HKU\$alias",$nt)
                if ($result.Code -eq 0){$mount=$alias}
                elseif (Test-Path -LiteralPath "Registry::HKEY_USERS\$($Item.Scope)"){$alias=$Item.Scope}
                else {throw "Hive load failed: $($result.Text)"}
            }
            $sub="$alias\$sub"
        }
        $root=[Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,$view)
        $parent=$root.OpenSubKey($sub,$true);if (!$parent){return}
        $key=$parent.OpenSubKey($Item.RegistryKey,$false);if (!$key){return}
        if ([string]$key.GetValue('DisplayName','') -ne $Item.Name -or [string]$key.GetValue('DisplayVersion','') -ne $Item.RawVersion -or $key.GetValue('WindowsInstaller',0) -eq 1 -or [string]$key.GetValue('UninstallString','') -ne [string]$Item.UninstallString){throw 'Registration changed or belongs to MSI; refusing registry deletion'}
        $key.Dispose();$key=$null
        $parent.DeleteSubKeyTree($Item.RegistryKey,$false)
        Log "DELETE REGISTRATION: $($Item.Identity)"
    } finally {
        if($key){$key.Dispose()};if($parent){$parent.Dispose()};if($root){$root.Dispose()}
        if ($mount){$result=Invoke-RegNative @('unload',"HKU\$mount");if($result.Code -ne 0){Start-Sleep -Milliseconds 500;$result=Invoke-RegNative @('unload',"HKU\$mount")};if($result.Code -ne 0){throw "Hive unload failed: $($result.Text)"}}
    }
}
function Invoke-UserUninstall($Item) {
    $exe=$null;$argsText=$null
    if ($Item.Kind -eq 'MSI') {
        $code=[regex]::Match([string]$Item.RegistryKey,'^\{[0-9a-fA-F-]{36}\}$').Value
        if (!$code){throw 'User MSI product code unavailable'}
        $exe="$env:SystemRoot\System32\msiexec.exe";$argsText="/x $code /qn /norestart REBOOT=ReallySuppress"
    } else {
        $exe=Get-CommandPath $Item.QuietUninstallString
        if (!$exe){$exe=Get-CommandPath $Item.UninstallString}
        if (!$exe -and $Item.Path){foreach ($leaf in 'uninstall.exe','uninstaller.exe'){$candidate=Join-Path (Split-Path -Parent $Item.Path) $leaf;if(Test-Path -LiteralPath $candidate -PathType Leaf){$exe=$candidate;break}}}
        if (!$exe -or !$Item.Path -or (Split-Path -Parent $exe) -ne (Split-Path -Parent $Item.Path) -or [IO.Path]::GetFileName($exe) -notmatch '(?i)^uninstall(?:er)?\.exe$'){throw 'No recognized user uninstaller'}
        Assert-SafeLocalPath $exe
        $sig=Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
        if ($sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)(?:CN|O)\s*=\s*"?TeamViewer\b'){throw 'User uninstaller not trusted'}
        $argsText='/S'
    }
    $name='MME_TV_Uninstall_'+[guid]::NewGuid().ToString('N')
    $svc=New-Object -ComObject 'Schedule.Service';$svc.Connect();$root=$svc.GetFolder('\')
    $def=$svc.NewTask(0);$def.Principal.UserId=$Item.Scope;$def.Principal.LogonType=3;$def.Principal.RunLevel=0
    $def.Settings.Enabled=$true;$def.Settings.AllowDemandStart=$true;$def.Settings.ExecutionTimeLimit='PT3M';$def.Settings.DisallowStartIfOnBatteries=$false;$def.Settings.StopIfGoingOnBatteries=$false
    $action=$def.Actions.Create(0);$action.Path=$exe;$action.Arguments=$argsText
    $task=$null;$running=$null
    try {
        $task=$root.RegisterTaskDefinition($name,$def,2,$Item.Scope,$null,3,$null)
        $running=$task.Run($null)
        $deadline=[DateTime]::UtcNow.AddMinutes(3)
        while ($running.State -in 2,4 -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Seconds 2;$running.Refresh()}
        if ($running.State -in 2,4){$running.Stop();throw 'User native uninstall timed out'}
        $result=$root.GetTask($name).LastTaskResult
        Log "USER NATIVE UNINSTALL: $($Item.Scope) | Result=$result"
        if ($result -notin 0,1605,1614,3010){throw "User uninstall exit $result"}
    } finally {if($task){try{$root.DeleteTask($name,0)}catch{$script:CleanupIncomplete=$true;Warn "Temporary uninstall task cleanup: $($_.Exception.Message)"}}}
}
function Remove-ScopedInstallation($Item,$Items,$Target) {
    # Recheck inventory immediately before mutation, and protect shared current paths.
    if (Test-PolicyCurrent $Item $Target){throw 'Current allowed client; no destructive fallback'}
    if (Test-CurrentOverlap $Item $Items $Target){throw 'Target overlaps a current installation; no destructive cleanup'}
    $path=$null;$dedicated=$false
    if ($Item.Path){
        $path=Get-LocalPath $Item.Path;if(!$path){throw 'Unsafe target path'}
        Assert-SafeLocalPath $path
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $liveFile=Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if (!(Test-TVBinary $path) -and !($Item.Kind -eq 'Service' -and (Test-DedicatedDirectory (Split-Path -Parent $path)))){throw 'Target identity changed'}
            $liveVersion=Convert-Version (Get-FileProductVersion $liveFile)
            if ((Test-AllowedClient $Item) -and (Test-VersionCurrent $liveVersion $Target)){throw 'Target is now current; refusing removal'}
        }
        $dir=Split-Path -Parent $path
        $dedicated=($Item.Kind -in 'EXE','MSI','Service','Component','Standalone') -and (Test-DedicatedDirectory $dir)
        $associated=$dedicated -or ($Item.Kind -in 'EXE','MSI' -and $dir -and $dir -ne $env:SystemRoot -and $dir -notin @($env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramData))
        if (!$associated -and $Item.Kind -eq 'Standalone' -and (Test-AllowedClient $Item) -and (Test-Path -LiteralPath $dir -PathType Container)) {
            $associated=@(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop | Where-Object {(Test-SupportFile $_.Name) -and (Test-TVBinary $_.FullName $_)}).Count -gt 0
        }
        # Do not sweep a directory containing any other registered/standalone installation.
        if (@($Items | Where-Object {$_.Identity -ne $Item.Identity -and $_.Kind -in 'EXE','MSI','Standalone' -and $_.Variant -ne 'Installer' -and $_.Path -and $_.Path -ne $path -and (Split-Path -Parent $_.Path) -eq $dir}).Count){$dedicated=$false;$associated=$false}
    }
    $script:Attempted=$true
    if ($path){$null=Stop-ScopedWorkload $Item $associated}
    # Native uninstallation first. Never run per-user EXE uninstall commands as SYSTEM.
    try {
        if ($Item.Kind -eq 'MSI' -and $Item.Scope -in 'Machine','S-1-5-18') {
            $guid=[regex]::Match([string]$Item.RegistryKey,'^\{[0-9a-fA-F-]{36}\}$').Value
            if (!$guid){throw 'No verified MSI product code'}
            Invoke-Native "$env:SystemRoot\System32\msiexec.exe" "/x $guid /qn /norestart REBOOT=ReallySuppress"
        } elseif ($Item.Kind -in 'EXE','Standalone' -and $Item.Scope -in 'Machine','S-1-5-18' -and $path -and $associated) {
            $cmd=$Item.QuietUninstallString;if(!$cmd){$cmd=$Item.UninstallString}
            $exe=Get-CommandPath $cmd
            if (!$exe) {
                foreach ($leaf in 'uninstall.exe','uninstaller.exe') {
                    $candidate=Join-Path $dir $leaf
                    if (Test-Path -LiteralPath $candidate -PathType Leaf){$exe=$candidate;break}
                }
            }
            $pf=@($env:ProgramFiles,${env:ProgramFiles(x86)} | Where-Object {$_})
            $trustedRoot=@($pf | Where-Object {$exe -and $exe.StartsWith($_.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)}).Count -gt 0
            if (!$exe -or !$trustedRoot -or !$associated -or (Split-Path -Parent $exe) -ne $dir -or [IO.Path]::GetFileName($exe) -notmatch '(?i)^uninstall(?:er)?\.exe$'){throw 'No safe machine EXE uninstall command'}
            Assert-SafeLocalPath $exe
            $sig=Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
            if ($sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch '(?i)(?:^|,\s*)(?:CN|O)\s*=\s*"?TeamViewer\b'){throw 'Native uninstaller not trusted; use targeted manual cleanup'}
            Log "NATIVE UNINSTALLER PUBLISHER: $($sig.SignerCertificate.Subject)"
            Invoke-Native $exe '/S'
        } elseif ($Item.Kind -in 'EXE','MSI','Standalone' -and $Item.Scope -match '^S-1-(?:5-21|12-1)-' -and ($associated -or $Item.Kind -eq 'MSI')) {
            Invoke-UserUninstall $Item
        } else {Log "No registered native uninstall command: $($Item.Identity)"}
    } catch {Warn "Native uninstall $($Item.Identity) | $($_.Exception.Message)";if($script:InstallerActive){throw}}
    if ($path) {
        Remove-ScopedTasks $Item $associated
        Remove-ScopedFirewall $Item $associated
        Remove-ScopedStartup $Item $associated
        Remove-ScopedShortcuts $Item $associated
        $services=@(Stop-ScopedWorkload $Item $associated)
        foreach ($s in $services) {
            # Only delete exact services whose registered binary points to this target.
            $reg=Get-ItemProperty -LiteralPath (Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Services' $s.Name) -Name ImagePath -ErrorAction Stop
            if ((Get-CommandPath $reg.ImagePath) -ne $s.Path){throw 'Service identity changed'}
            $result=Invoke-RegNative @('query',"HKLM\SYSTEM\CurrentControlSet\Services\$($s.Name)")
            if ($result.Code -ne 0){throw "Service registry verification failed: $($s.Name)"}
            $old=$ErrorActionPreference;try {$ErrorActionPreference='Continue';$msg=@(& "$env:SystemRoot\System32\sc.exe" delete $s.Name 2>&1);$code=$LASTEXITCODE}finally{$ErrorActionPreference=$old}
            if (@(0,1060) -notcontains $code){throw "Service deletion exit $code | $($msg -join ' ')"}
            Log "DELETE SERVICE: $($s.Name)"
            $remainingService=Get-Service -Name $s.Name -ErrorAction SilentlyContinue
            if ($remainingService){$remainingService.Dispose();Log "WARNING: Service still registered after deletion; final inventory will recheck: $($s.Name)"}
        }
        # Dedicated application directory is the cleanup unit, after native uninstall.
        if ($dedicated -and (Test-Path -LiteralPath $dir -PathType Container)) {
            Remove-ExactDataDirectory $dir
        }
        # Shared directories still require exact-file cleanup.
        $files=@()
        if ($associated -and (Test-Path -LiteralPath $dir -PathType Container)) {
            Assert-SafeLocalPath $dir
            $files=@(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop | Where-Object {$_.Extension -match '(?i)^\.(exe|dll|sys|msi)$' -and ($dedicated -or $_.FullName -eq $path -or (Test-SupportFile $_.Name) -or $_.Extension -in '.dll','.sys') -and (Test-TVBinary $_.FullName)})
        } elseif (Test-Path -LiteralPath $path -PathType Leaf){$files=@(Get-Item -LiteralPath $path -Force -ErrorAction Stop)}
        foreach ($f in $files){
            Assert-SafeLocalPath $f.FullName
            if (!(Test-TVBinary $f.FullName)){throw "File identity changed: $($f.FullName)"}
            $fv=Convert-Version (Get-FileProductVersion $f)
            if ($f.FullName -ne $path -and (Test-VersionCurrent $fv $Target) -and (Get-FileVariant $f $Item.Scope) -in 'Full','Host'){throw "Current binary retained: $($f.FullName)"}
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
            Log "DELETE FILE: $($f.FullName)"
        }
        if (Test-Path -LiteralPath $path -ErrorAction Stop){throw "Target binary still present: $path"}
        if ($dedicated -and (Test-Path -LiteralPath $dir -PathType Container)) {
            Assert-SafeLocalPath $dir
            if (!@(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop).Count){Remove-Item -LiteralPath $dir -Force -ErrorAction Stop;Log "DELETE EMPTY DIRECTORY: $dir"}
        }
    } elseif ($Item.Kind -eq 'EXE') {Log 'No confirmed client binary; checking exact registration'}
    # A failed MSI transaction must not be hidden by removing its registry entry.
    if ($Item.Kind -eq 'EXE'){Remove-ExactRegistration $Item}
}

function Remove-ExactDataDirectory($Path) {
    Assert-SafeLocalPath $Path
    # Do not traverse reparse points during deletion (including within vendor directory).
    $pending=New-Object 'System.Collections.Generic.Stack[string]';$pending.Push($Path)
    $dirs=New-Object 'System.Collections.Generic.List[string]'
    while($pending.Count){
        $dir=$pending.Pop();Assert-SafeLocalPath $dir;$dirs.Add($dir)
        foreach($child in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)){
            if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Reparse point retained during vendor data cleanup: $($child.FullName)"}
            if($child.PSIsContainer){$pending.Push($child.FullName)}
        }
    }
    foreach ($dir in @($dirs.ToArray() | Sort-Object Length -Descending)) {
        Assert-SafeLocalPath $dir
        foreach ($file in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop)) {Assert-SafeLocalPath $file.FullName;Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop}
        if (@(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop).Count){throw "Residual files in vendor directory: $dir"}
        Remove-Item -LiteralPath $dir -Force -ErrorAction Stop
    }
    Log "DELETE VENDOR DATA DIRECTORY: $Path"
}
function New-StagingDirectory {
    # Create a unique directory with SYSTEM/Admin-only ACL before placing executable content there.
    $dir=Join-Path "$env:SystemRoot\Temp" ('MME_TV_UPDATE_'+[guid]::NewGuid().ToString('N'))
    $acl=New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
        $id=New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    [void][IO.Directory]::CreateDirectory($dir,$acl)
    return $dir
}
function Get-VerifiedDownload($Url,$Target,$Folder) {
    $u=[uri]$Url
    if ($u.Scheme -ne 'https' -or $u.Host -ne 'download.teamviewer.com'){throw 'Unexpected installer source'}
    $file=Join-Path $Folder ([IO.Path]::GetFileName($u.AbsolutePath))
    Log "DOWNLOAD: $Url"
    Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 180 -MaximumRedirection 5 -OutFile $file | Out-Null
    Test-Installer $file $Target
    return $file
}
function Test-TargetGone($Item,$Items) {
    return (@($Items | Where-Object {$_.Identity -eq $Item.Identity -and $_.Kind -eq $Item.Kind -and $_.Scope -eq $Item.Scope}).Count -eq 0)
}
function Get-InstallCandidate($Item,$Items,$Target) {
    foreach ($x in $Items) {
        if (!(Test-PolicyCurrent $x $Target) -or $x.Variant -ne $Item.Variant -or $x.Arch -ne $Item.Arch){continue}
        if ($x.Path -eq $Item.Path -or $x.Scope -eq 'Machine' -or $x.Identity -eq $Item.Identity){$x}
    }
}
function Wait-VerifiedInstall($Item,$Target) {
    for ($i=1;$i -le 3;$i++) {
        if ($i -gt 1){Start-Sleep -Seconds 3}
        $live=@(Get-TargetInventory)
        $matches=@(Get-InstallCandidate $Item $live $Target)
        if ($matches.Count){return $matches[0]}
    }
    return $null
}
function Get-InstallArchitecture($Item) {
    if ($Item.Arch -in 'x86','x64','ARM64'){return $Item.Arch}
    # Missing binary metadata: registry view is a useful secondary architecture hint.
    if ($Item.RegistryView -eq 'Registry32'){return 'x86'}
    if ($Item.RegistryView -eq 'Registry64'){return 'x64'}
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -and !$script:LegacyRelease){return 'ARM64'}
    if ([Environment]::Is64BitOperatingSystem){return 'x64'}
    return 'x86'
}
function Get-LiveTarget($Item,$Items) {
    return @($Items | Where-Object {$_.Identity -eq $Item.Identity -and $_.Kind -eq $Item.Kind -and $_.Scope -eq $Item.Scope} | Select-Object -First 1)
}
function Remove-PartialInstall($Item,$Before,$Target) {
    $live=@(Get-TargetInventory)
    $oldIds=@($Before | ForEach-Object {$_.Identity})
    $targets=@($live | Where-Object {$_.Kind -ne 'AppX' -and ($_.Identity -eq $Item.Identity -or ($_.Variant -eq $Item.Variant -and $oldIds -notcontains $_.Identity)) -and !(Test-PolicyCurrent $_ $Target)})
    foreach ($x in $targets){Remove-ScopedInstallation $x $live $Target}
}
function Get-MsiIdentity($Path) {
    $installer=$null;$db=$null;$view=$null;$rec=$null;$summary=$null
    try {
        $installer=New-Object -ComObject WindowsInstaller.Installer
        $db=$installer.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$installer,@($Path,0))
        $properties=@{}
        foreach ($name in 'ProductName','ProductVersion') {
            $sql="SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$name'"
            $view=$db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@($sql))
            $null=$view.GetType().InvokeMember('Execute','InvokeMethod',$null,$view,$null)
            $rec=$view.GetType().InvokeMember('Fetch','InvokeMethod',$null,$view,$null)
            if($rec){$properties[$name]=[string]$rec.GetType().InvokeMember('StringData','GetProperty',$null,$rec,@(1));[void][Runtime.InteropServices.Marshal]::ReleaseComObject($rec);$rec=$null}
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($view);$view=$null
        }
        $summary=$db.GetType().InvokeMember('SummaryInformation','GetProperty',$null,$db,@(0))
        $template=[string]$summary.GetType().InvokeMember('Property','GetProperty',$null,$summary,@(7))
        $arch=switch -Regex ($template.Split(';')[0]) {'^Intel$'{'x86';break} '^x64$'{'x64';break} '^Arm64$'{'ARM64';break} default{'Unknown'}}
        return [pscustomobject]@{Variant=(Get-Variant $properties.ProductName);Version=(Convert-Version $properties.ProductVersion);Arch=$arch}
    } finally {foreach($obj in @($rec,$view,$summary,$db,$installer)){if($obj -and [Runtime.InteropServices.Marshal]::IsComObject($obj)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($obj)}}}
}
function Get-LocalMsiSource($Item,$Items,$Target,$Folder) {
    foreach ($candidate in @($Items | Where-Object {$_.Kind -eq 'Standalone' -and $_.Variant -eq 'Installer' -and $_.Path -match '(?i)\.msi$' -and (Test-VersionCurrent $_.Version $Target)})) {
        try {
            Assert-SafeLocalPath $candidate.Path
            $dest=Join-Path $Folder ([guid]::NewGuid().ToString('N')+'.msi')
            Copy-Item -LiteralPath $candidate.Path -Destination $dest -ErrorAction Stop
            Test-Installer $dest $Target
            $metadata=Get-MsiIdentity $dest
            if ($metadata.Variant -eq $Item.Variant -and $metadata.Arch -eq $Item.Arch -and (Test-VersionCurrent $metadata.Version $Target)){Log "MATCHING MSI SOURCE: $($candidate.Path)";return $dest}
        } catch {Warn "MSI source unusable: $($candidate.Path) | $($_.Exception.Message)"}
    }
    return $null
}

function Get-TargetInventory {
    $target=$script:ActiveTarget
    if (!$target){throw 'Target verification requested without an active target'}
    $previous=@($script:LiveSnapshot)
    Initialize-Inventory
    if ($target.Kind -eq 'AppX') {
        Read-PackageInventory
        $fresh=@($previous | Where-Object {$_.Kind -ne 'AppX'})+@($script:Records.ToArray())
    } else {
        # Refresh just machine registrations (installer may create a machine replacement)
        # and the affected user hive, if applicable. No full profile or package discovery.
        $scopes=@('Machine',$target.Scope) | Sort-Object -Unique
        Read-MachineInventory
        if ($target.Scope -match '^S-1-(?:5-21|12-1)-') {
            $profilePath=$target.ProfilePath
            if (!$profilePath -and $target.Path) {
                $m=[regex]::Match($target.Path,'(?i)^(.+?)\\AppData\\')
                if ($m.Success){$profilePath=$m.Groups[1].Value}
            }
            if ($profilePath){Read-UserInventory ([pscustomobject]@{SID=$target.Scope;Path=$profilePath})}
            else {InventoryError "Cannot verify target user hive $($target.Scope)"}
        } elseif ($target.Scope -in 'S-1-5-18','S-1-5-19','S-1-5-20') {
            Read-SystemInventory
            $scopes=@('Machine','S-1-5-18','S-1-5-19','S-1-5-20')
        }
        # Only check exact previously identified installation directories and standard replacement paths.
        foreach ($old in @($previous+$target | Where-Object {$_.Kind -in 'EXE','MSI','Standalone','Service' -and $_.Scope -in $scopes -and $_.Path})) {
            Read-InstallationDirectory (Split-Path -Parent $old.Path) $old.Scope
        }
        foreach ($base in @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object {$_} | Sort-Object -Unique) {
            foreach ($leaf in 'TeamViewer','TeamViewer Host'){Read-InstallationDirectory (Join-Path $base $leaf) 'Machine'}
        }
        # Verify exact orphan service identity without enumerating other services again.
        foreach ($old in @($previous | Where-Object {$_.Kind -eq 'Service' -and $_.Scope -in $scopes})) {
            if (Test-Path -LiteralPath (Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Services' $old.Name)) {
                if (!@($script:Records.ToArray() | Where-Object {$_.Path -and $old.Path -and (Split-Path -Parent $_.Path) -eq (Split-Path -Parent $old.Path)}).Count){Add-Record $old}
            }
        }
        $fresh=@($previous | Where-Object {$_.Kind -eq 'AppX' -or $_.Scope -notin $scopes})+@($script:Records.ToArray())
    }
    if ($script:InventoryErrors.Count){throw "Target verification incomplete | Errors=$($script:InventoryErrors.Count)"}
    $script:LiveSnapshot=@($fresh)
    return $fresh
}
function Remove-PackageBatch {
    # v12 ordering: deprovision, bundles, fresh main inventory, explicit SYSTEM SID fallback.
    # Each failure is isolated; final independent inventory decides compliance.
    $provisioned=@()
    try {$provisioned=@(Get-TVProvisionedPackages)} catch {Warn "Provisioned package inventory | $($_.Exception.Message)"}
    foreach ($p in $provisioned) {
        try {
            $script:Attempted=$true
            if ([string]::IsNullOrWhiteSpace($p.PackageName)){throw 'Missing provisioned package identity'}
            Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -ErrorAction Stop | Out-Null
            Log "DEPROVISION: $($p.PackageName)"
        } catch {Warn "Deprovision $($p.PackageName) | $($_.Exception.Message)"}
    }
    foreach ($type in 'Bundle','Main') {
        $packages=@()
        try {$packages=@(Get-TVAppxPackages -PackageTypes @($type))} catch {Warn "Package inventory $type | $($_.Exception.Message)"}
        foreach ($p in $packages) {
            try {
                $script:Attempted=$true
                # Stop only processes executing inside this package, as in v7.
                if ($p.InstallLocation) {
                    foreach ($proc in @(Get-Process -ErrorAction Stop)) {
                        $exe=$null
                        try {
                            $exe=$proc.Path
                            if ($exe -and $exe.StartsWith($p.InstallLocation.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {
                                $proc.Kill();if(!$proc.WaitForExit(15000)){throw 'Package process did not stop'}
                                Log "PACKAGE PROCESS STOPPED: $($proc.Id)"
                            }
                        } catch {if($exe -and $exe.StartsWith($p.InstallLocation.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw}}finally{$proc.Dispose()}
                    }
                }
                Remove-TVAppxPackage $p $type
                Log "PACKAGE REMOVED: $($p.PackageFullName)"
            } catch {Warn "Package $($p.PackageFullName) | $($_.Exception.Message)"}
        }
    }
}
# -------- START --------
$outcome='ERROR | TeamViewer update or removal incomplete'
$latest=$null;$staging=$null;$updated=0;$reinstalled=0;$removed=0;$migrated=0
$script:InstallerActive=$false;$script:CleanupIncomplete=$false;$script:PreviouslyRunning=@{}
$script:OperationIncomplete=$false
try {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    Log "==== TeamViewer policy remediation | ScriptBuild=$ScriptBuild ===="
    Assert-Environment
    $before=@(Get-TeamViewerInventory)
    $script:LiveSnapshot=@($before)
    $latest=Resolve-PolicyRelease $before
    $assessment=Get-Assessment $before $latest
    $targets=@($assessment.Purge+$assessment.Old+$assessment.Unknown | Sort-Object @{Expression={if($_.Scope -eq 'Provisioned'){0}elseif($_.Kind -eq 'AppX'){1}elseif(!(Test-AllowedClient $_)){2}elseif($_.Scope -eq 'Machine'){3}else{4}}},Identity)
    if (!$targets.Count){if($script:InventoryErrors.Count -or $script:ReleaseLookupFailed){throw 'Inventory or release verification incomplete'};$outcome=if($before.Count){'NO_ACTION | TeamViewer compliant'}else{'NO_ACTION | TeamViewer not detected'}}
    else {
        $staging=New-StagingDirectory
        if (@($targets | Where-Object {$_.Kind -eq 'AppX'}).Count) {
            try {Remove-PackageBatch} catch {Warn "Package batch | $($_.Exception.Message)"}
        }
        $targets=@($targets | Where-Object {$_.Kind -ne 'AppX'})
        foreach ($target in $targets) {
            $script:ActiveTarget=$target
            try {
                $live=@(Get-TargetInventory)
                $match=@(Get-LiveTarget $target $live)
                if (!$match.Count){continue}
                $item=$match[0]
                if (Test-PolicyCurrent $item $latest){continue}
                if (!(Test-AllowedClient $item)) {
                    Remove-ScopedInstallation $item $live $latest
                    if (!(Test-TargetGone $item @(Get-TargetInventory))){throw 'Disallowed variant remains'}
                    $removed++;Log "POLICY REMOVAL VERIFIED: $($item.Identity)";continue
                }
                if ($script:ReleaseLookupFailed -or !$latest){throw 'Allowed client retained: release lookup failed; no destructive action authorized'}
                if ($script:NoCompatibleRelease){Remove-ScopedInstallation $item $live $latest;if (!(Test-TargetGone $item @(Get-TargetInventory))){throw 'Unsupported client remains'};$removed++;continue}
                $item.Arch=Get-InstallArchitecture $item
                # Protect a healthy, different machine client from a public installer that cannot target a specific scope.
                $conflict=@($live | Where-Object {$_.Scope -eq 'Machine' -and $_.Identity -ne $item.Identity -and (Test-PolicyCurrent $_ $latest) -and ($_.Variant -ne $item.Variant -or $_.Arch -ne $item.Arch)})
                if ($conflict.Count){
                    Log "Cannot install $($item.Variant)/$($item.Arch) without replacing a current machine client; removing outdated copy under policy"
                    Remove-ScopedInstallation $item $live $latest
                    if (!(Test-TargetGone $item @(Get-TargetInventory))){throw 'Conflicting outdated installation remains'}
                    $removed++;continue
                }
                $replacement=@(Get-InstallCandidate $item $live $latest | Where-Object {$_.Scope -eq 'Machine' -and $_.Identity -ne $item.Identity})
                if ($replacement.Count -and $item.Scope -ne 'Machine') {
                    Remove-ScopedInstallation $item $live $latest
                    $check=@(Get-TargetInventory)
                    if (!@(Get-InstallCandidate $item $check $latest).Count){throw 'Existing replacement not verified'}
                    if (!(Test-TargetGone $item $check)){if($item.Kind -ne 'MSI' -or @((Get-LiveTarget $item $check) | Where-Object {$_.Path -and (Test-Path -LiteralPath $_.Path -PathType Leaf)}).Count){throw 'Obsolete user copy remains'};Warn 'Old MSI registration remains; final verification will report incomplete'}
                    $migrated++;Log "REPLACED BY EXISTING CURRENT MACHINE CLIENT: $($item.Identity)";continue
                }
                $url=Get-InstallerUrl $item.Variant $item.Arch
                if (!$url){Remove-ScopedInstallation $item $live $latest;if (!(Test-TargetGone $item @(Get-TargetInventory))){throw 'Unsupported client remains'};$removed++;continue}
                # A transient download or publisher verification failure is not proof of incompatibility. Acquire before destructive actions.
                $folder=Join-Path $staging ([guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null
                $download=$null
                if ($item.Kind -eq 'MSI'){$download=Get-LocalMsiSource $item $live $latest $folder}
                if (!$download){$download=Get-VerifiedDownload $url $latest $folder}
                $fallback=$null
                if ([IO.Path]::GetExtension($download) -eq '.msi') {try {$fallback=Get-VerifiedDownload $url $latest $folder}catch{Warn "Public EXE fallback not staged: $($_.Exception.Message)"}}
                $script:Attempted=$true
                $prior=$live
                try {
                    if ($item.Path){
                        $dir=Split-Path -Parent $item.Path
                        $siblings=@($live | Where-Object {$_.Identity -ne $item.Identity -and $_.Path -and $_.Path -ne $item.Path -and (Test-PolicyCurrent $_ $latest) -and (Split-Path -Parent $_.Path) -eq $dir})
                        $null=Stop-ScopedWorkload $item ($siblings.Count -eq 0)
                    }
                    Log "IN-PLACE ATTEMPT: $($item.Identity) | Scope=$($item.Scope) | Source=$download"
                    Run-TeamViewerInstaller $download
                } catch {Warn "In-place attempt failed: $($_.Exception.Message)";if($script:InstallerActive){throw}}
                $candidate=Wait-VerifiedInstall $item $latest
                $live=@($script:LiveSnapshot)
                $residual=@(Get-LiveTarget $item $live)
                if ($candidate -and (!$residual.Count -or (Test-PolicyCurrent $residual[0] $latest))){$updated++;Log "UPDATE VERIFIED: $($candidate.Identity)";continue}
                # SYSTEM installer may create a machine replacement rather than alter an offline user's copy.
                if ($candidate -and $item.Scope -ne 'Machine' -and $candidate.Scope -eq 'Machine') {
                    if ($residual.Count){Remove-ScopedInstallation $residual[0] $live $latest}
                    $check=@(Get-TargetInventory)
                    if (!@(Get-InstallCandidate $item $check $latest).Count){throw 'User-to-machine replacement not verified'}
                    if (!(Test-TargetGone $item $check)){if($item.Kind -ne 'MSI' -or @((Get-LiveTarget $item $check) | Where-Object {$_.Path -and (Test-Path -LiteralPath $_.Path -PathType Leaf)}).Count){throw 'Obsolete user copy remains'};Warn 'Old MSI registration remains; final verification will report incomplete'}
                    $migrated++;Log "USER/SYSTEM PROFILE REPLACED BY MACHINE CLIENT: $($item.Identity)";continue
                }
                # Failed update: native uninstall followed by targeted residual cleanup, then clean install.
                if ($residual.Count){Remove-ScopedInstallation $residual[0] $live $latest}
                else {Remove-PartialInstall $item $prior $latest}
                $clean=@(Get-TargetInventory)
                if (!(Test-TargetGone $item $clean)) {
                    $stale=@(Get-LiveTarget $item $clean)
                    if ($item.Kind -eq 'MSI' -and $stale.Count -and !@($stale | Where-Object {$_.Path -and (Test-Path -LiteralPath $_.Path -PathType Leaf)}).Count) {
                        Warn 'MSI registration remains but payload is absent; attempting clean replacement; final compliance still requires registration cleanup'
                    } else {throw 'Old installation payload remains after cleanup; cannot safely reinstall'}
                }
                if ($fallback){$download=$fallback;Log 'MSI fallback: official EXE, same product and architecture'}
                try {Log "CLEAN REINSTALL: $($item.Identity) | Source=$download";Run-TeamViewerInstaller $download}
                catch {Warn "Clean reinstall attempt failed: $($_.Exception.Message)";if($script:InstallerActive){throw}}
                $candidate=Wait-VerifiedInstall $item $latest
                $check=@($script:LiveSnapshot)
                $remaining=@(Get-LiveTarget $item $check | Where-Object {!(Test-PolicyCurrent $_ $latest)})
                if ($candidate -and (!$remaining.Count -or !@($remaining | Where-Object {$_.Path -and (Test-Path -LiteralPath $_.Path -PathType Leaf)}).Count)){$reinstalled++;if($item.Scope -ne 'Machine' -and $candidate.Scope -eq 'Machine'){$migrated++};Log "CLEAN REINSTALL VERIFIED: $($candidate.Identity)";continue}
                $unexpected=@($check | Where-Object {(Test-AllowedClient $_) -and $_.Variant -ne $item.Variant -and @($clean | ForEach-Object {$_.Identity}) -notcontains $_.Identity})
                if ($unexpected.Count){throw 'Installer introduced a different client variant; replacement could not be verified'}
                Remove-PartialInstall $item $clean $latest
                $check=@(Get-TargetInventory)
                if (@(Get-LiveTarget $item $check | Where-Object {!(Test-PolicyCurrent $_ $latest)}).Count){throw 'Failed reinstall residue remains'}
                $removed++;Log "REMOVED AFTER FAILED REINSTALL: $($item.Identity)"
            } catch {$script:OperationIncomplete=$true;Warn "Target $($target.Identity) | $($_.Exception.Message)";if($script:InstallerActive){throw}}
        }
        $after=@(Get-TeamViewerInventory)
        $script:LiveSnapshot=@($after)
        foreach ($package in @($before | Where-Object {$_.Kind -eq 'AppX'})) {
            if (Test-TargetGone $package $after){$removed++;Log "PACKAGE REMOVAL VERIFIED: $($package.Identity)"}
        }
        $final=Get-Assessment $after $latest
        foreach ($priorCurrent in @($before | Where-Object {Test-PolicyCurrent $_ $latest})) {
            if (!@($after | Where-Object {$_.Identity -eq $priorCurrent.Identity -and (Test-PolicyCurrent $_ $latest)}).Count){throw "Previously current client no longer verified: $($priorCurrent.Identity)"}
        }
        if ($final.Purge.Count -or $final.Old.Count -or $final.Unknown.Count -or $script:InventoryErrors.Count -or $script:ReleaseLookupFailed -or $script:CleanupIncomplete -or $script:OperationIncomplete){throw "Post-check incomplete | Remove=$($final.Purge.Count) Outdated=$($final.Old.Count) Unknown=$($final.Unknown.Count) InventoryErrors=$($script:InventoryErrors.Count) CleanupIncomplete=$script:CleanupIncomplete"}
        if (!$script:Attempted){throw 'No action could be performed'}
        $outcome='RESULT | TeamViewer updated or removed successfully'
    }
} catch {try{Log "ERROR: $($_.Exception.Message) | Line=$($_.InvocationInfo.ScriptLineNumber)"}catch{}}
finally {
    if (!$script:InstallerActive) {
        foreach ($name in $script:PreviouslyRunning.Keys) {
            try {
                $svc=Get-Service -Name $name -ErrorAction SilentlyContinue;if(!$svc){continue}
                try {
                    $exe=Get-CommandPath (Get-ItemProperty -LiteralPath (Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Services' $name) -Name ImagePath -ErrorAction Stop).ImagePath
                    if (!$exe -or !(Test-Path -LiteralPath $exe -PathType Leaf)){continue}
                    $retained=@($script:LiveSnapshot | Where-Object {(Test-PolicyCurrent $_ $latest) -and $_.Path -and (Split-Path -Parent $_.Path) -eq (Split-Path -Parent $exe)})
                    if ($retained.Count -and $svc.Status -ne 'Running'){Start-Service -InputObject $svc -ErrorAction Stop;$svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(20));Log "SERVICE RESTORED: $name"}
                } finally {$svc.Dispose()}
            } catch {$outcome='ERROR | TeamViewer update or removal incomplete';try{Log "ERROR: Service restoration $name | $($_.Exception.Message)"}catch{}}
        }
        if ($staging){try{Assert-SafeLocalPath $staging;Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction Stop}catch{try{Warn "Installer staging cleanup | $($_.Exception.Message)"}catch{}}}
    }
    if ($script:LogIncomplete){$outcome='ERROR | TeamViewer log unavailable'}
    if ($script:Attempted) {
        try {$now=[DateTime]::UtcNow.ToString('o');Set-NinjaField 'lastRemediationDate' $now;Append-RemediationSummary "$now - $outcome | Target=$latest | Updated=$updated | Reinstalled=$reinstalled | Removed=$removed | Migrated=$migrated"}
        catch {$outcome='ERROR | TeamViewer update or removal incomplete';try{Log "ERROR: Ninja reporting | $($_.Exception.Message)"}catch{}}
    }
    try {Log "$outcome | Updated=$updated Reinstalled=$reinstalled Removed=$removed Migrated=$migrated | ScriptBuild=$ScriptBuild"}catch{$outcome='ERROR | TeamViewer update or removal incomplete'}
}
if ($script:LogIncomplete){$outcome='ERROR | TeamViewer log unavailable'}
if ($script:FallbackLog){$outcome += ' | Log='+$script:FallbackLog}
Write-Output $outcome
exit 0

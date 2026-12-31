# ============================================================================
# NAME: AUTOMATION - Datamine Endpoint Push Sync
# AUTHORED BY: Cogan Goldwater
# TYPE: AUTOMATION
# SCOPE: Domain-joined Windows workstations | Windows PowerShell 5.1 (64-bit) | NinjaOne Preferred Domain Admin | Windows Server SMB
# VARIABLES:
#   Required: None
#   Optional: None
# OUTPUT TOKENS: RESULT | NO_ACTION | ERROR
# CUSTOM FIELDS: Reads: None | Writes: None
# LOGGING PATH: C:\MME\AutoLogs\Datamine_Sync.log
# DESCRIPTION:
#   Scheduled incremental synchronization (approved combined evaluation and
#   execution). Discover AD Windows servers, select the sole server or the
#   writable DC, and require an unambiguous local-site DC when multiple exist.
#   Validate/create C:\MME\Datamines through C$ with restricted permissions.
#   Collect approved local user and Public data folders, selected Office and
#   Outlook AppData files, and verified Chrome, Edge, Brave and Firefox
#   bookmark HTML. Preserve the source-relative layout and verify both manifests.
#   No raw Outlook profiles, registry exports, account/authentication files,
#   OST caches, unrestricted AppData, browser passwords, directory redirection,
#   source changes, network provisioning, or NAS/workgroup support.
#   No endpoint configuration remediation or ledger changes. Always exits 0.
# ============================================================================

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ScriptBuild = '2026.12.31-endpoint-v8'
$LogPath = 'C:\MME\AutoLogs\Datamine_Sync.log'
$RunId = [guid]::NewGuid().ToString('N')
# Reserved internally for the prior dedicated SMB implementation.
# Domain-only pilot always uses StrictWindows; no storage SID input required.
$AdditionalRepositoryAdminSids = @()
$RepositoryAclMode = 'StrictWindows'
$RepositoryAllowedSids = @()
$StorageStatus = 'NotTested'
$DiscoveryMode = 'NotResolved'
$ADServerCount = 0
$ADDCCount = 0
$ServerSelection = 'NotResolved'
$RepositoryMode = 'NotResolved'
$RepositoryCreated = $false
$RepositoryParentCreated = $false
$ChromeProfiles = 0
$DestinationManifestName = 'Datamine_Destination_Manifest.csv'
$BookmarkManifestName = 'Datamine_Bookmark_Manifest.csv'
$BookmarkLocalManifestPath = 'C:\MME\CS\Datamine_Bookmark_Manifest.csv'
$BookmarkRemoteManifestPath = 'NotResolved'
$BookmarkWorkRoot = ''
$BookmarkWorkOwned = $false
$BookmarkExpected = @{}
$BookmarkRows = @()
$BookmarkStats = @{Status='NOT_RUN'; BrowserProfiles=0; Exported=0; Links=0; Empty=0; NoFile=0; Manual=0; Failed=0; Partial=0; Warnings=0; FirefoxLive=0; PlaintextCompanion=0; New=0; Updated=0; Unchanged=0; Verified=0; SourceWritten=$false; DestinationWritten=$false; CleanupFailed=0}
$Stage = 'Initialize'
$Token = 'ERROR'
$Summary = 'Collection did not complete.'
$Target = 'NotResolved'
$Warnings = 0

# Process-local switches only; no registry or system configuration changes.
$LogQueue = New-Object 'System.Collections.Generic.Queue[string]'
$LogRetryAfter = [datetime]::MinValue
$LogRecovered = 0
$LogRecoveryPath = ''
$LogEncoding = New-Object System.Text.UTF8Encoding($false)
function Flush-Log([switch]$Force) {
    if (-not $LogQueue.Count) { return }
    if (-not $OwnMutex) { return }
    if (-not $Force -and [datetime]::UtcNow -lt $script:LogRetryAfter) { return }
    for ($Attempt=1; $Attempt -le 5; $Attempt++) {
        $Stream = $null
        try {
            $Stream = [IO.FileStream]::new($LogPath,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
            while ($LogQueue.Count) {
                $Bytes = $LogEncoding.GetBytes($LogQueue.Peek() + [Environment]::NewLine)
                $Stream.Write($Bytes,0,$Bytes.Length)
                $Stream.Flush()
                [void]$LogQueue.Dequeue()
            }
            $script:LogRetryAfter = [datetime]::MinValue
            return
        } catch {
            $script:LogRecovered++
            if ($Attempt -lt 5) { Start-Sleep -Milliseconds (200 * $Attempt) }
        } finally { if ($null -ne $Stream) { try { $Stream.Dispose() } catch { $script:LogRecovered++ } } }
    }
    $script:LogRetryAfter = [datetime]::UtcNow.AddSeconds(10)
}
function Write-Log {
    param([string]$Level, [string]$Message)
    $Message = ($Message -replace '[\r\n]+',' ').Trim()
    $LogQueue.Enqueue(('[{0:yyyy-MM-dd HH:mm:ss.fff}] [{1}] [PUSH-SYNC/{2}] {3}' -f (Get-Date),$Level,$RunId,$Message))
    Flush-Log
}

$Repository = ''
$DeviceRoot = ''
$Stats = @{ Profiles=0; Folders=0; Dirs=0; Copied=0; New=0; Updated=0; Skipped=0; Failed=0; Excluded=0; ExpectedSkips=0; CleanupFailed=0; StageDirsRemaining=0; Locked=0; Missing=0; DevicesAttempted=0; DevicesComplete=0; DevicesFailed=0; Bytes=[long]0 }
$SourceManifestPath = 'C:\MME\CS\Datamine_Source_Manifest.csv'
$DestinationManifestPath = 'NotResolved'
$Manifest = @{ Status='NOT_RUN'; Written=$false; SourceWritten=$false; DestinationWritten=$false; SourceFiles=0; DestinationFiles=0; Matched=0; Missing=0; Mismatched=0; MissingDirs=0; DestinationOnly=0; StageDirs=0; StageFiles=0; Errors=0 }
$Affected = @{}
# The original four folders retain their missing-folder reporting. Other
# standard folders and Office data are optional; absent folders are normal.
$RequiredTargets = @('Desktop','Documents','Downloads','Pictures')
$Targets = @($RequiredTargets + @('Music','Videos','Favorites','Contacts','Links','Saved Games','Searches','3D Objects'))
$PublicTargets = @('Desktop','Documents','Downloads','Pictures','Music','Videos')
$OfficeTargets = @(
    [pscustomobject]@{Path='AppData\Roaming\Microsoft\Signatures'; Required=$false; Public=$false; FilePolicy='Signature'; Recurse=$true}
    [pscustomobject]@{Path='AppData\Roaming\Microsoft\Templates'; Required=$false; Public=$false; FilePolicy='Template'; Recurse=$true}
    [pscustomobject]@{Path='AppData\Roaming\Microsoft\UProof'; Required=$false; Public=$false; FilePolicy='Dictionary'; Recurse=$true}
    [pscustomobject]@{Path='AppData\Roaming\Microsoft\Outlook'; Required=$false; Public=$false; FilePolicy='OutlookSettings'; Recurse=$false}
    [pscustomobject]@{Path='AppData\Local\Microsoft\Outlook'; Required=$false; Public=$false; FilePolicy='OutlookPST'; Recurse=$false}
    [pscustomobject]@{Path='AppData\Local\Microsoft\Forms'; Required=$false; Public=$false; FilePolicy='OutlookForms'; Recurse=$true}
)
$CollectionProfiles = @()
$Mutex = $null
$OwnMutex = $false
$AdminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$SystemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$TrustedOwners = @($AdminSid.Value,$SystemSid.Value)
$Robocopy = Join-Path $env:SystemRoot 'System32\robocopy.exe'

# ============================================================================
# REPOSITORY SAFETY AND INCREMENTAL COPY
# ============================================================================
function Join-FsPath([string]$Parent,[string]$Child) { return ($Parent.TrimEnd('\') + '\' + $Child) }
function Convert-LongPath([string]$Path) {
    if ($Path.Length -lt 240) { return $Path }
    if ($Path.StartsWith('\\')) { return ('\\?\UNC\' + $Path.Substring(2)) }
    return ('\\?\' + $Path)
}
function Get-FsItem([string]$Path) {
    $Native = Convert-LongPath $Path
    $Attributes = [IO.File]::GetAttributes($Native)
    $IsDirectory = [bool]($Attributes -band [IO.FileAttributes]::Directory)
    if ($IsDirectory) { $Info = [IO.DirectoryInfo]::new($Native); $Length = [long]0 }
    else { $Info = [IO.FileInfo]::new($Native); $Length = if ($Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline -bor [IO.FileAttributes]::Encrypted)) { [long]0 } else { $Info.Length } }
    [pscustomobject]@{ FullName=$Path; Name=($Path.TrimEnd('\').Split('\')[-1]); PSIsContainer=$IsDirectory; Attributes=$Attributes; Length=$Length; LastWriteTimeUtc=$Info.LastWriteTimeUtc }
}
function Get-ExistingItem([string]$Path) {
    try { Get-FsItem $Path }
    catch {
        $E = $_.Exception
        while ($E.InnerException) { $E = $E.InnerException }
        if ($E -is [IO.FileNotFoundException] -or $E -is [IO.DirectoryNotFoundException]) { return $null }
        throw
    }
}
function Get-FsChildren([string]$Path) {
    $Dir = [IO.DirectoryInfo]::new((Convert-LongPath $Path))
    foreach ($Entry in $Dir.GetFileSystemInfos()) {
        $Child = Join-FsPath $Path $Entry.Name
        try { Get-FsItem $Child }
        catch { [pscustomobject]@{ FullName=$Child; Name=$Entry.Name; InventoryError=$_.Exception.Message } }
    }
}
function Get-FsHash([string]$Path) {
    $Stream=$null; $Sha=$null
    try {
        $Stream=[IO.File]::Open((Convert-LongPath $Path),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $Sha=[Security.Cryptography.SHA256]::Create()
        return ([BitConverter]::ToString($Sha.ComputeHash($Stream))).Replace('-','')
    } finally { if ($null -ne $Sha) { $Sha.Dispose() }; if ($null -ne $Stream) { $Stream.Dispose() } }
}
function Test-SharingViolation($ErrorRecord) {
    $E=$ErrorRecord.Exception
    while ($E) {
        if (($E.HResult -band 65535) -in @(32,33)) { return $true }
        $E=$E.InnerException
    }
    return $false
}
function Invoke-FileRetry([scriptblock]$Operation) {
    for ($Attempt=1; $Attempt -le 3; $Attempt++) {
        try { return (& $Operation) }
        catch { if ($Attempt -eq 3 -or -not (Test-SharingViolation $_)) { throw }; Write-Log WARN "FILE_RETRY Attempt=$Attempt Reason=$($_.Exception.Message)"; Start-Sleep -Seconds 2 }
    }
}
function Assert-Normal([object]$Item,[bool]$Directory) {
    if ($null -eq $Item -or $Item.PSIsContainer -ne $Directory -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected item type or reparse point.'
    }
}
function Assert-PrivateAcl([string]$Path,[bool]$Root) {
    $Native = Convert-LongPath $Path
    if ((Get-FsItem $Path).PSIsContainer) { $Acl = [IO.Directory]::GetAccessControl($Native) }
    else { $Acl = [IO.File]::GetAccessControl($Native) }
    $RemotePortable = $RepositoryAclMode -eq 'RestrictedSMB' -and $Path.StartsWith('\\')
    if ($Root -and -not $RemotePortable -and -not $Acl.AreAccessRulesProtected) { throw 'Existing repository root has inherited permissions; manual review required.' }
    if ($Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @($TrustedOwners + $(if ($RemotePortable) { $RepositoryAllowedSids }))) { throw ('Unexpected repository item owner: ' + $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) }
    $Allowed = if ($RemotePortable) { @($RepositoryAllowedSids) } else { @($AdminSid.Value,$SystemSid.Value) }
    $Rules = @($Acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    foreach ($Rule in $Rules) {
        if ($Rule.IdentityReference.Value -notin $Allowed -or $Rule.AccessControlType -ne 'Allow') { throw ('Unexpected repository access rule SID=' + $Rule.IdentityReference.Value + '; no ACL changes attempted.') }
    }
    if ($RemotePortable) {
        # Restricted SMB shares can expose different server-side administrator SIDs.
        # Do not waive ACL verification if the appliance cannot expose its ACL.
        $Full = @($Rules | Where-Object { $_.IdentityReference.Value -in $Allowed -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl -and $_.PropagationFlags -eq 'None' -and (-not $Root -or [int]$_.InheritanceFlags -eq 3) })
        if (-not $Full.Count) { throw 'RepositoryAclUnsupported: no approved inheritable full-control administrator rule.' }
        return
    }
    foreach ($Sid in $Allowed) {
        $Full = @($Rules | Where-Object { $_.IdentityReference.Value -eq $Sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl -and $_.PropagationFlags -eq 'None' })
        if (-not $Full.Count) { throw 'Required repository full-control ACL missing.' }
    }
    if ($Root) {
        foreach ($Sid in $Allowed) {
            $Inheritable = @($Rules | Where-Object { $_.IdentityReference.Value -eq $Sid -and [int]$_.InheritanceFlags -eq 3 -and $_.PropagationFlags -eq 'None' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl })
            if (-not $Inheritable.Count) { throw 'Repository ACL does not propagate required permissions.' }
        }
    }
}
function New-PrivateDirectory([string]$Path) {
    if ($RepositoryAclMode -eq 'RestrictedSMB' -and $Path.StartsWith('\\')) {
        # Inherit the already verified private SMB parent; do not modify existing ACLs.
        Assert-PrivateAcl ($Path.Substring(0,$Path.LastIndexOf('\'))) $true
        [void][IO.Directory]::CreateDirectory((Convert-LongPath $Path))
        Assert-PrivateAcl $Path $true
        return
    }
    $Acl = New-Object Security.AccessControl.DirectorySecurity
    $Acl.SetAccessRuleProtection($true,$false)
    $Acl.SetOwner($AdminSid)
    foreach ($Sid in @($AdminSid,$SystemSid)) {
        $Rule = [Security.AccessControl.FileSystemAccessRule]::new($Sid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.InheritanceFlags]3,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $Acl.AddAccessRule($Rule)
    }
    [void][IO.Directory]::CreateDirectory((Convert-LongPath $Path),$Acl)
}
function Ensure-PrivateDirectory([string]$Path) {
    $Item = Get-ExistingItem $Path
    if ($null -eq $Item) {
        New-PrivateDirectory $Path
        $Stats.Dirs++
        Write-Log INFO "DIRECTORY_CREATED Path=$Path"
        $Item = Get-FsItem $Path
    }
    Assert-Normal $Item $true
    Assert-PrivateAcl $Path $true
}
function Convert-ProfilePath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\[^:]+$' -or $Path -match '(^|\\)\.\.?(\\|$)') { throw 'Unsupported or non-local profile path.' }
    $Current = $Path.Substring(0,3)
    foreach ($Part in $Path.Substring(3).TrimEnd('\').Split('\')) {
        if ([string]::IsNullOrWhiteSpace($Part)) { throw 'Invalid profile path component.' }
        $Current = Join-FsPath $Current $Part
        $Item = Get-FsItem $Current
        Assert-Normal $Item $true
        if (Test-UnsafeSource $Item) { throw 'Unsafe profile path.' }
    }
    return $Current
}
# Resolve only approved targets. Check intermediate source path components
# (especially AppData ancestors) before accessing a deeper directory.
function Get-CollectionSpecs($Profile) {
    if ($Profile.IsPublic) {
        foreach ($Folder in $PublicTargets) {
            [pscustomobject]@{Path=$Folder; Required=$false; Public=$true; FilePolicy='All'; Recurse=$true}
        }
        return
    }
    foreach ($Folder in $Targets) {
        [pscustomobject]@{Path=$Folder; Required=($Folder -in $RequiredTargets); Public=$false; FilePolicy='All'; Recurse=$true}
    }
    $OfficeTargets
}
function Get-CollectionSource([string]$ProfileRoot,$Spec) {
    $Parts = $Spec.Path.Split('\')
    $Current = $ProfileRoot
    for ($I=0; $I -lt $Parts.Count; $I++) {
        $Current = Join-FsPath $Current $Parts[$I]
        $Item = Get-ExistingItem $Current
        if ($null -eq $Item) {
            if ($Spec.Required -and $I -eq ($Parts.Count-1)) { return $Current }
            return $null
        }
        if ($I -lt ($Parts.Count-1)) {
            Assert-Normal $Item $true
            if (Test-UnsafeSource $Item) { throw "Unsafe collection ancestor: $Current" }
        }
    }
    # The existing sync/manifest routines validate the leaf itself.
    return $Current
}
function Ensure-CollectionParents([string]$DestinationRoot,$Spec) {
    $Parts = $Spec.Path.Split('\')
    $Current = $DestinationRoot
    for ($I=0; $I -lt ($Parts.Count-1); $I++) {
        $Current = Join-FsPath $Current $Parts[$I]
        Ensure-PrivateDirectory $Current
    }
}
function Test-CollectionFile([string]$Name,[string]$Policy) {
    if ($Policy -eq 'All') { return $true }
    $Ext = [IO.Path]::GetExtension($Name)
    switch ($Policy) {
        'Signature' {
            return ($Ext -in @('.htm','.html','.rtf','.txt','.css','.xml','.png','.jpg','.jpeg','.jfif','.gif','.bmp','.svg','.ico','.webp','.emf','.wmf','.mso','.thmx'))
        }
        'Template' {
            return ($Ext -in @('.oft','.dot','.dotx','.dotm','.xlt','.xltx','.xltm','.pot','.potx','.potm','.thmx'))
        }
        'Dictionary' {
            return ($Ext -in @('.dic','.lex','.exc','.acl'))
        }
        'OutlookSettings' {
            # Outlook.xml is the conventional default-profile Navigation Pane
            # file, not the registry mail profile. Other XML names are not
            # collected because they can include account/autodiscover data.
            # Credentials, caches and identity stores are not collected.
            return ($Name -in @('Outlprnt','Outlook.xml') -or $Ext -in @('.srs','.rwz','.oft','.pst','.fav'))
        }
        'OutlookPST' {
            return ($Ext -eq '.pst')
        }
        'OutlookForms' {
            return ($Ext -in @('.oft','.frm','.frx','.fdm','.cfg'))
        }
        default { throw "Unrecognized collection file policy: $Policy" }
    }
}
function Get-RepositoryFreeBytes {
    [UInt64]$Available=0; [UInt64]$Total=0; [UInt64]$TotalFree=0
    if (-not [MME.EndpointDiskSpace]::GetDiskFreeSpaceExW(($Repository.TrimEnd('\')+'\'),[ref]$Available,[ref]$Total,[ref]$TotalFree)) {
        throw ('Destination free-space query failed: ' + [Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
    return $Available
}
function Record-Issue([string]$Label,[string]$Path,[string]$Reason) {
    $Affected[$Label] = $true
    $Stats.Failed++
    $script:Warnings++
    Write-Log WARN "NOT_COPIED Target=$Label Path=$Path Reason=$Reason"
}
function Record-Excluded([string]$Label,[string]$Path,[string]$Reason) {
    $Affected[$Label] = $true
    $Stats.Excluded++
    $script:Warnings++
    Write-Log WARN "EXCLUDED Target=$Label Path=$Path Reason=$Reason"
}
function Test-UnsafeSource($Item) {
    return [bool]($Item.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline -bor [IO.FileAttributes]::Encrypted))
}
# Staging cleanup is limited to private, ordinary files and flat directories.
# Do not recursively delete, alter ACLs, or follow reparse points.
function Invoke-StageCleanupRetry([scriptblock]$Operation,[string]$Path) {
    for ($Attempt=1; $Attempt -le 3; $Attempt++) {
        try { & $Operation; return }
        catch {
            if ($Attempt -eq 3) { throw }
            Write-Log WARN "STAGE_CLEANUP_RETRY Path=$Path Attempt=$Attempt Reason=$($_.Exception.Message)"
            Start-Sleep -Seconds 2
        }
    }
}
function Remove-StageFile([string]$Path) {
    Invoke-StageCleanupRetry {
        $Current = Get-ExistingItem $Path
        if ($null -eq $Current) { return }
        Assert-Normal $Current $false
        Assert-PrivateAcl $Path $false
        [IO.File]::SetAttributes((Convert-LongPath $Path),[IO.FileAttributes]::Normal)
        [IO.File]::Delete((Convert-LongPath $Path))
        if ($null -ne (Get-ExistingItem $Path)) { throw 'Staged file still exists after deletion.' }
    } $Path
}
function Remove-EmptyStageDirectory([string]$Path) {
    Invoke-StageCleanupRetry {
        $Current = Get-ExistingItem $Path
        if ($null -eq $Current) { return }
        Assert-Normal $Current $true
        Assert-PrivateAcl $Path $true
        if (@(Get-FsChildren $Path).Count -ne 0) { throw 'Staging directory is not empty; refusing directory deletion.' }
        [IO.File]::SetAttributes((Convert-LongPath $Path),[IO.FileAttributes]::Normal)
        [IO.Directory]::Delete((Convert-LongPath $Path),$false)
        if ($null -ne (Get-ExistingItem $Path)) { throw 'Staging directory still exists after deletion.' }
    } $Path
}
function Report-RemainingStages {
    # New-format stages may contain an irreplaceable pre-update version. Never
    # auto-delete leftovers from another run based on their names alone.
    foreach ($Item in @(Get-FsChildren $DeviceRoot)) {
        if ($Item.Name -match '^\.s-(?:[0-9a-f]{16}|probe-[0-9a-f]{12})$') {
            $Stats.StageDirsRemaining++
            $script:Warnings++
            Write-Log WARN "STAGE_REVIEW_REQUIRED Path=$($Item.FullName) Reason=Previous or incomplete staging operation; preserved for review."
        }
    }
}
function Invoke-CopyBatch([string]$Source,[string]$Destination,[object[]]$Files,[string]$Label) {
    if ($Files.Count -eq 0) { return }
    # Short, private, unique staging on the same destination volume.
    $StageDir = Join-FsPath $DeviceRoot ('.s-' + [guid]::NewGuid().ToString('N').Substring(0,16))
    $StageCreated = $false
    $PreserveStage = $false
    try {
        $Required = [long]0
        foreach ($File in $Files) { $Required += [long]$File.Length }
        $Free = Get-RepositoryFreeBytes
        if ($Free -lt ($Required + 1GB)) { throw 'Insufficient destination free space for this batch and 1 GiB reserve.' }
        if ($null -ne (Get-ExistingItem $StageDir)) { throw 'Unexpected staging path collision.' }
        New-PrivateDirectory $StageDir
        $StageCreated = $true
        Assert-PrivateAcl $StageDir $true
        $Names = @($Files | ForEach-Object { $_.Name })
        # Literal filenames only, no recursion, no ACL copying, no deletion flags.
        $RoboArgs = @($Source,$StageDir) + $Names + @('/COPY:DT','/DCOPY:D','/R:3','/W:2','/XJ','/XJD','/XJF','/NP','/NJH','/NJS','/NDL','/BYTES')
        $OldError = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $RoboOutput = @(& $Robocopy @RoboArgs 2>&1)
            $RoboCode = $LASTEXITCODE
        } finally { $ErrorActionPreference = $OldError }
        foreach ($Line in $RoboOutput) { Write-Log INFO "ROBOCOPY Target=$Label $Line" }
        Write-Log INFO "ROBOCOPY_EXIT Target=$Label Code=$RoboCode BatchFiles=$($Files.Count)"
        if ($RoboCode -ge 8) { $script:Warnings++; Write-Log WARN 'Robocopy reported failures; only individually verified staged files can be committed.' }
        foreach ($File in $Files) {
            $Backup = $null
            $Temp = Join-FsPath $StageDir $File.Name
            $Final = Join-FsPath $Destination $File.Name
            try {
                $Staged = Get-ExistingItem $Temp
                if ($null -eq $Staged) {
                    $LockLine = @($RoboOutput | Where-Object { ([string]$_ -match '(?i)ERROR\s+(32|33)\s+\(0x0000002[01]\)') -and ([string]$_).IndexOf($File.FullName,[StringComparison]::OrdinalIgnoreCase) -ge 0 })
                    if ($LockLine.Count) { $Stats.Locked++; throw 'Source file remained locked after Robocopy retries.' }
                    throw "Robocopy did not produce staged file; batch exit=$RoboCode (see Robocopy output for lock or transfer errors)."
                }
                Assert-Normal $Staged $false
                $Fresh = Get-FsItem $File.FullName
                Assert-Normal $Fresh $false
                if ((Test-UnsafeSource $Fresh) -or $Fresh.Length -ne $File.Length -or $Fresh.LastWriteTimeUtc.Ticks -ne $File.Ticks -or $Staged.Length -ne $File.Length -or $Staged.LastWriteTimeUtc.Ticks -ne $File.Ticks) { throw 'Staged file incomplete or source changed during transfer.' }
                $SourceHash = Invoke-FileRetry { Get-FsHash $File.FullName }
                $TempHash = Invoke-FileRetry { Get-FsHash $Temp }
                $Fresh = Get-FsItem $File.FullName
                if ((Test-UnsafeSource $Fresh) -or $Fresh.Length -ne $File.Length -or $Fresh.LastWriteTimeUtc.Ticks -ne $File.Ticks -or $SourceHash -ne $TempHash) { throw 'Source changed or staged SHA256 verification failed.' }
                $Old = Get-ExistingItem $Final
                if ($null -ne $Old) {
                    Assert-Normal $Old $false
                    Assert-PrivateAcl $Final $false
                    $Backup = Join-FsPath $StageDir ('.MME-previous-' + [guid]::NewGuid().ToString('N'))
                    Invoke-FileRetry { [IO.File]::Replace((Convert-LongPath $Temp),(Convert-LongPath $Final),(Convert-LongPath $Backup)) }
                } else { Invoke-FileRetry { [IO.File]::Move((Convert-LongPath $Temp),(Convert-LongPath $Final)) } }
                $Verified = Get-FsItem $Final
                Assert-Normal $Verified $false
                Assert-PrivateAcl $Final $false
                if ($Verified.Length -ne $File.Length -or $Verified.LastWriteTimeUtc.Ticks -ne $File.Ticks -or (Invoke-FileRetry { Get-FsHash $Final }) -ne $TempHash) { throw 'Committed destination verification failed.' }
                $Stats.Copied++
                if ($null -eq $Old) { $Stats.New++ } else { $Stats.Updated++ }
                $Affected[$Label] = $true
                $Stats.Bytes += [long]$File.Length
                Write-Log INFO "COPIED Target=$Label Path=$($File.FullName) Bytes=$($File.Length) Verified=True"
                # Previous version is deleted only after verified commit, as part of this run's staging cleanup.
            } catch {
                $Reason = $_.Exception.Message
                if (Test-SharingViolation $_) { $Stats.Locked++; $Reason = "Sharing violation after bounded retries: $Reason" }
                if ($Backup) {
                    # If a replacement failed or cannot be verified, retain any prior copy.
                    try {
                        if ($null -ne (Get-ExistingItem $Backup)) {
                            $PreserveStage = $true
                            Write-Log WARN "PREVIOUS_COPY_RETAINED Target=$Label Path=$Backup"
                        }
                    } catch { $PreserveStage = $true }
                }
                Record-Issue $Label $File.FullName $Reason
            }
        }
    } catch {
        foreach ($File in $Files) { Record-Issue $Label $File.FullName $_.Exception.Message }
    } finally {
        if ($StageCreated -and -not $PreserveStage) {
            try {
                # Only remove the current batch's flat private stage. Retain failed replacement backups.
                Assert-Normal (Get-FsItem $StageDir) $true
                Assert-PrivateAcl $StageDir $true
                $StageItems = @(Get-FsChildren $StageDir)
                foreach ($Item in $StageItems) { if ($Item.InventoryError) { throw $Item.InventoryError }; Assert-Normal $Item $false; Assert-PrivateAcl $Item.FullName $false }
                foreach ($Item in $StageItems) { Remove-StageFile $Item.FullName }
                Remove-EmptyStageDirectory $StageDir
                Write-Log INFO "STAGE_CLEANUP_OK Target=$Label Path=$StageDir"
            } catch { $Stats.CleanupFailed++; $script:Warnings++; Write-Log WARN "CLEANUP_FAILED Target=$Label Path=$StageDir Reason=$($_.Exception.Message)" }
        }
    }
}
function Sync-Directory([string]$Source,[string]$Destination,[string]$Label,[string]$FilePolicy='All',[bool]$Recurse=$true) {
    try {
        $SourceItem = Get-ExistingItem $Source
        if ($null -eq $SourceItem) { $Stats.Missing++; $script:Warnings++; Write-Log WARN "SOURCE_MISSING Target=$Label Path=$Source"; return }
        if (Test-UnsafeSource $SourceItem) { Record-Excluded $Label $Source 'Reparse, offline or encrypted directory'; return }
        Assert-Normal $SourceItem $true
        $Entries = @(Get-FsChildren $Source)
        Ensure-PrivateDirectory $Destination
    } catch { Record-Issue $Label $Source $_.Exception.Message; return }
    $Batch = New-Object 'System.Collections.Generic.List[object]'
    $BatchChars = 0
    foreach ($Item in $Entries) {
        if ($Item.InventoryError) { Record-Issue $Label $Item.FullName $Item.InventoryError; continue }
        if ($Item.PSIsContainer -and -not $Recurse) { continue }
        if (-not $Item.PSIsContainer -and -not (Test-CollectionFile $Item.Name $FilePolicy)) { continue }
        if ($Item.PSIsContainer -and ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $Label.EndsWith('\Documents',[StringComparison]::OrdinalIgnoreCase) -and $Item.Name -in @('My Music','My Pictures','My Videos')) {
            $Stats.ExpectedSkips++
            Write-Log INFO "COMPATIBILITY_LINK_SKIPPED Target=$Label Path=$($Item.FullName)"
            continue
        }
        if (Test-UnsafeSource $Item) { Record-Excluded $Label $Item.FullName 'Reparse, offline or encrypted item'; continue }
        if ($Item.PSIsContainer) {
            Sync-Directory $Item.FullName (Join-FsPath $Destination $Item.Name) $Label $FilePolicy $Recurse
            continue
        }
        if ($Item.Name -match '(?i)(password|credential|login.?data|logins)[^\\]*\.(csv|tsv|json|txt|xlsx?|zip)$') {
            Record-Excluded $Label $Item.FullName 'Recognizable credential export filename'; continue
        }
        try {
            if ($Item.Name -match '^[/-]' -or $Item.Name -match '[\*?]') { throw 'Filename cannot safely be passed to Robocopy.' }
            $Final = Join-FsPath $Destination $Item.Name
            $Existing = Get-ExistingItem $Final
            if ($null -ne $Existing) {
                Assert-Normal $Existing $false
                Assert-PrivateAcl $Final $false
                if ($Existing.Length -eq $Item.Length -and $Existing.LastWriteTimeUtc.Ticks -eq $Item.LastWriteTimeUtc.Ticks) { $Stats.Skipped++; continue }
            }
            if ($Batch.Count -ge 64 -or ($BatchChars + $Item.Name.Length + 3) -gt 5000) {
                Invoke-CopyBatch $Source $Destination ($Batch.ToArray()) $Label
                $Batch.Clear(); $BatchChars=0
            }
            $Batch.Add([pscustomobject]@{Name=$Item.Name; FullName=$Item.FullName; Length=[long]$Item.Length; Ticks=$Item.LastWriteTimeUtc.Ticks})
            $BatchChars += $Item.Name.Length + 3
        } catch { Record-Issue $Label $Item.FullName $_.Exception.Message }
    }
    if ($Batch.Count) { Invoke-CopyBatch $Source $Destination ($Batch.ToArray()) $Label }
}


# ============================================================================
# VALIDATED BOOKMARK CONVERTER (standalone pilot v4; isolated function scope)
# ============================================================================
function Invoke-BookmarkCollection([object[]]$Profiles,[string]$OutputRoot) {
    $Utf8 = [Text.UTF8Encoding]::new($false,$true)
    $MaxBytes = 64MB
    $Rows = [Collections.Generic.List[object]]::new()
    $Stats = @{ WindowsProfiles=0; BrowserProfiles=0; Exported=0; Empty=0; NoFile=0; Manual=0; Failed=0; Partial=0; FirefoxLive=0; PlaintextCompanion=0; Links=0; Warnings=0 }
function Get-SafeItem([string]$Path) {
    # Reject redirected/reparse/offline paths at every level, not just the leaf.
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path -match '(^|\\)\.\.?(\\|$)') { throw 'Nonlocal or unsafe path.' }
    $Full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $Current = $Full.Substring(0,2)+'\'
    foreach ($Part in $Full.Substring(3).Split('\')) {
        if (-not $Part) { continue }
        $Current = Join-Path $Current $Part
        try { $Attr = [IO.File]::GetAttributes($Current) }
        catch {
            $E = $_.Exception
            while ($E.InnerException) { $E = $E.InnerException }
            if ($E -is [IO.FileNotFoundException] -or $E -is [IO.DirectoryNotFoundException]) { return $null }
            throw
        }
        if ($Attr -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline -bor [IO.FileAttributes]::Encrypted)) {
            throw 'Reparse, offline, or filesystem-encrypted path.'
        }
    }
    return (Get-Item -LiteralPath $Full -Force -ErrorAction Stop)
}

function Ensure-StandardDirectory([string]$Path) {
    $Item = Get-SafeItem $Path
    if ($null -eq $Item) { [void][IO.Directory]::CreateDirectory($Path); $Item = Get-SafeItem $Path }
    if (-not $Item.PSIsContainer) { throw 'Expected standard working directory.' }
}

function Get-SafeErrorReason($Record) {
    # Avoid exposing browser data in parser exceptions. Match only fixed,
    # script-authored messages and well-known Windows I/O error codes.
    $Known = @(
        'Nonlocal or unsafe path.','Reparse, offline, or filesystem-encrypted path.',
        'Source absent, not a file, or exceeds 64 MB limit.','Source exceeds size limit.',
        'Source changed during read.','Windows SQLite library unavailable.',
        'Firefox bookmark row limit exceeded.','Firefox bookmark tree invalid.',
        'Firefox bookmark root missing.','Firefox bookmark link count mismatch.',
        'Firefox SQLite source is not a file.','Firefox bookmark data limit exceeded.',
        'Firefox SQLite connection is not read-only.','Firefox SQLite statement is not read-only.',
        'Chromium bookmark roots missing.','Chromium bookmark roots empty or invalid.',
        'Firefox bookmark root children missing.','Folder children property missing.',
        'Unsupported bookmark node type.','Bookmark URL missing.','Bookmark nesting exceeds pilot limit.',
        'HTML structural verification failed.','Written HTML verification failed.','Export filename collision.',
        'Windows PowerShell 5.1 x64 is required.','Elevated administrator execution required.',
        'Another bookmark pilot is running.','Private output ACL verification failed.',
        'Unexpected output ACL.','Required inheritable output ACL missing.',
        'Invoking account SID unavailable.','Invoking account inheritable output ACL missing.',
        'Duplicate Windows profile names; collection refused.',
        'Manifest row verification failed.','Manifest HTML hash verification failed.',
        'Chromium converter self-test failed.',
        'Firefox converter self-test failed.'
    )
    $E=$Record.Exception
    while ($E) {
        if ($E.Message -match '^Firefox SQLite (Open|Prepare|Step|Timeout|Pragma|Finalize|Close) rc=\d+$') { return $E.Message }
        $Code=$E.HResult -band 65535
        if ($Code -in @(32,33)) { return 'SharingViolation' }
        if ($E -is [UnauthorizedAccessException] -or $Code -eq 5) { return 'AccessDenied' }
        if ($E -is [IO.FileNotFoundException] -or $E -is [IO.DirectoryNotFoundException]) { return 'SourceMissing' }
        if ($E.Message -in $Known) { return $E.Message }
        $E=$E.InnerException
    }
    return $Record.Exception.GetType().Name
}

function Get-BytesHash([byte[]]$Bytes) {
    $Sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($Sha.ComputeHash($Bytes))).Replace('-','') }
    finally { $Sha.Dispose() }
}

function Read-SourceBytes([string]$Path) {
    # Open shared/read-only; never stop a browser or copy its native files to disk.
    # Compare two successive reads and metadata to catch typical live rewrites.
    for ($Attempt=1; $Attempt -le 3; $Attempt++) {
        try {
            $Before = Get-SafeItem $Path
            if ($null -eq $Before -or $Before.PSIsContainer -or $Before.Length -gt $MaxBytes) { throw 'Source absent, not a file, or exceeds 64 MB limit.' }
            $Snapshots = @()
            for ($Read=0; $Read -lt 2; $Read++) {
                $Stream = $null; $Memory = $null
                try {
                    $Stream = [IO.File]::Open($Path,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    if ($Stream.Length -gt $MaxBytes) { throw 'Source exceeds size limit.' }
                    $Memory = [IO.MemoryStream]::new()
                    $Buffer = New-Object byte[] 65536
                    while (($N = $Stream.Read($Buffer,0,$Buffer.Length)) -gt 0) {
                        if ($Memory.Length+$N -gt $MaxBytes) { throw 'Source exceeds size limit.' }
                        $Memory.Write($Buffer,0,$N)
                    }
                    $Bytes = $Memory.ToArray()
                    $Snapshots += [pscustomobject]@{ Bytes=$Bytes; Hash=(Get-BytesHash $Bytes) }
                } finally { if ($Stream) { $Stream.Dispose() }; if ($Memory) { $Memory.Dispose() } }
            }
            $After = Get-SafeItem $Path
            if ($null -eq $After -or $Before.Length -ne $After.Length -or $Before.LastWriteTimeUtc -ne $After.LastWriteTimeUtc -or $Snapshots[0].Hash -ne $Snapshots[1].Hash -or $Snapshots[0].Bytes.Length -ne $After.Length) { throw 'Source changed during read.' }
            return [pscustomobject]@{ Bytes=$Snapshots[0].Bytes; Hash=$Snapshots[0].Hash; ModifiedUtc=$After.LastWriteTimeUtc.ToString('o') }
        } catch {
            if ($Attempt -eq 3) { throw }
            Write-Log WARN "SOURCE_READ_RETRY File=$([IO.Path]::GetFileName($Path)) Attempt=$Attempt Reason=$(Get-SafeErrorReason $_)"
            Start-Sleep -Milliseconds 400
        }
    }
}

function Convert-JsonBytes([byte[]]$Bytes) {
    $Json = $Utf8.GetString($Bytes).TrimStart([char]0xFEFF)
    return (ConvertFrom-Json -InputObject $Json -ErrorAction Stop)
}

# Native Windows SQLite; use only the system library and read-only connections.
# No SQL statements mutate source databases. The only PRAGMAs set connection-local
# controls, including memory-only temp storage and query_only.
function Initialize-FirefoxSqlite {
    if ('MME.DatamineFirefoxSqliteV3' -as [type]) { return }
    if (-not (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\winsqlite3.dll') -PathType Leaf)) { throw 'Windows SQLite library unavailable.' }
    Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
namespace MME {
    public static class DatamineFirefoxSqliteV3 {
        public sealed class BookmarkRow {
            public long Id, Parent;
            public int Type, Position, Depth;
            public string Title, Url, Guid;
        }
        // Only Mozilla's four user-content roots; exclude tags, history and
        // any unbookmarked moz_places rows. Single SELECT gives a consistent
        // committed SQLite snapshot, including visible WAL transactions.
        private const string ReadQuery = @"
WITH RECURSIVE bookmark_tree(id,parent,type,position,title,fk,guid,depth) AS (
  SELECT id,parent,type,position,title,fk,guid,0
    FROM moz_bookmarks
    WHERE type=2 AND guid IN ('toolbar_____','menu________','unfiled_____','mobile______')
  UNION ALL
  SELECT b.id,b.parent,b.type,b.position,b.title,b.fk,b.guid,t.depth+1
    FROM moz_bookmarks AS b JOIN bookmark_tree AS t ON b.parent=t.id
    WHERE t.type=2 AND t.depth<100
)
SELECT t.id,t.parent,t.type,t.position,t.title,p.url,t.guid,t.depth
  FROM bookmark_tree AS t
  LEFT JOIN moz_places AS p ON t.type=1 AND t.fk=p.id
  LIMIT 100001;";
        private const int OK=0, ROW=100, DONE=101, OPEN_READONLY=1;
        private const string DLL="winsqlite3.dll";
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false,true);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_open_v2(byte[] filename,out IntPtr db,int flags,IntPtr vfs);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_close(IntPtr db);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_db_readonly(IntPtr db,byte[] schema);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_busy_timeout(IntPtr db,int ms);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_prepare_v2(IntPtr db,byte[] sql,int n,out IntPtr stmt,IntPtr tail);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_stmt_readonly(IntPtr stmt);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_step(IntPtr stmt);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_finalize(IntPtr stmt);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern long sqlite3_column_int64(IntPtr stmt,int column);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_column_int(IntPtr stmt,int column);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern IntPtr sqlite3_column_text(IntPtr stmt,int column);
        [DllImport(DLL,CallingConvention=CallingConvention.Cdecl)]
        private static extern int sqlite3_column_bytes(IntPtr stmt,int column);
        private static byte[] Z(string text) { return Utf8.GetBytes(text+"\0"); }
        private static void Require(int rc,string stage) {
            if (rc!=OK) throw new InvalidOperationException("Firefox SQLite "+stage+" rc="+rc);
        }
        private static string Text(IntPtr stmt,int col) {
            IntPtr ptr=sqlite3_column_text(stmt,col);
            if (ptr==IntPtr.Zero) return "";
            int n=sqlite3_column_bytes(stmt,col);
            if (n<0 || n>4194304) throw new InvalidOperationException("Firefox bookmark data limit exceeded.");
            byte[] bytes=new byte[n];
            if (n>0) Marshal.Copy(ptr,bytes,0,n);
            return Utf8.GetString(bytes);
        }
        private static void ConnectionPragma(IntPtr db,string sql) {
            IntPtr stmt=IntPtr.Zero;
            try {
                Require(sqlite3_prepare_v2(db,Z(sql),-1,out stmt,IntPtr.Zero),"Pragma");
                int rc=sqlite3_step(stmt);
                if (rc!=DONE) throw new InvalidOperationException("Firefox SQLite Pragma rc="+rc);
            } finally { if (stmt!=IntPtr.Zero) sqlite3_finalize(stmt); }
        }
        public static BookmarkRow[] Read(string path) {
            IntPtr db=IntPtr.Zero, stmt=IntPtr.Zero;
            List<BookmarkRow> result=new List<BookmarkRow>();
            long chars=0;
            try {
                Require(sqlite3_open_v2(Z(path),out db,OPEN_READONLY,IntPtr.Zero),"Open");
                if (sqlite3_db_readonly(db,Z("main"))!=1)
                    throw new InvalidOperationException("Firefox SQLite connection is not read-only.");
                Require(sqlite3_busy_timeout(db,2000),"Timeout");
                ConnectionPragma(db,"PRAGMA temp_store=MEMORY;");
                ConnectionPragma(db,"PRAGMA query_only=ON;");
                Require(sqlite3_prepare_v2(db,Z(ReadQuery),-1,out stmt,IntPtr.Zero),"Prepare");
                if (sqlite3_stmt_readonly(stmt)!=1)
                    throw new InvalidOperationException("Firefox SQLite statement is not read-only.");
                int rc;
                while ((rc=sqlite3_step(stmt))==ROW) {
                    if (result.Count>=100000) throw new InvalidOperationException("Firefox bookmark row limit exceeded.");
                    BookmarkRow r=new BookmarkRow();
                    r.Id=sqlite3_column_int64(stmt,0); r.Parent=sqlite3_column_int64(stmt,1);
                    r.Type=sqlite3_column_int(stmt,2); r.Position=sqlite3_column_int(stmt,3);
                    r.Title=Text(stmt,4); r.Url=Text(stmt,5); r.Guid=Text(stmt,6);
                    r.Depth=sqlite3_column_int(stmt,7);
                    chars+=(long)r.Title.Length+r.Url.Length+r.Guid.Length;
                    if (chars>33554432) throw new InvalidOperationException("Firefox bookmark data limit exceeded.");
                    result.Add(r);
                }
                if (rc!=DONE) throw new InvalidOperationException("Firefox SQLite Step rc="+rc);
                rc=sqlite3_finalize(stmt); stmt=IntPtr.Zero; Require(rc,"Finalize");
                rc=sqlite3_close(db); if (rc==OK) db=IntPtr.Zero; Require(rc,"Close");
                return result.ToArray();
            } finally {
                if (stmt!=IntPtr.Zero) sqlite3_finalize(stmt);
                if (db!=IntPtr.Zero) sqlite3_close(db);
            }
        }
    }
}
'@
}

function New-FirefoxTree($QueryRows) {
    $Nodes=@{}; $Depths=@{}; $RootNodes=[Collections.Generic.List[object]]::new()
    $RootLabels=@{'toolbar_____'='Bookmarks Toolbar';'menu________'='Bookmarks Menu';'unfiled_____'='Other Bookmarks';'mobile______'='Mobile Bookmarks'}
    $SeenRoots=@{}
    $Canonical=[Collections.Generic.List[object]]::new()
    $LinkCount=0
    foreach ($R in @($QueryRows | Sort-Object Id)) {
        $Id=[long]$R.Id; $Parent=[long]$R.Parent; $Kind=[int]$R.Type; $Depth=[int]$R.Depth
        if ($Id -le 0 -or $Nodes.ContainsKey($Id) -or $Kind -notin @(1,2,3) -or $Depth -lt 0 -or $Depth -ge 100) { throw 'Firefox bookmark tree invalid.' }
        if ($Kind -eq 1) { if ([string]::IsNullOrWhiteSpace($R.Url)) { throw 'Bookmark URL missing.' }; $LinkCount++ }
        $Title=[string]$R.Title
        if ($Depth -eq 0) {
            if ($Kind -ne 2 -or -not $RootLabels.ContainsKey([string]$R.Guid) -or $SeenRoots.ContainsKey([string]$R.Guid)) { throw 'Firefox bookmark tree invalid.' }
            $SeenRoots[[string]$R.Guid]=$true
            if ([string]::IsNullOrWhiteSpace($Title)) { $Title=$RootLabels[[string]$R.Guid] }
        }
        $Nodes[$Id]=[pscustomobject]@{typeCode=$Kind;title=$Title;uri=[string]$R.Url;children=[Collections.Generic.List[object]]::new()}
        $Depths[$Id]=$Depth
        $Canonical.Add([pscustomobject][ordered]@{Id=$Id;Parent=$Parent;Type=$Kind;Position=[int]$R.Position;Title=[string]$R.Title;Url=[string]$R.Url;Guid=[string]$R.Guid;Depth=$Depth})
    }
    foreach ($Guid in @('toolbar_____','menu________','unfiled_____')) {
        if (-not $SeenRoots.ContainsKey($Guid)) { throw 'Firefox bookmark root missing.' }
    }
    foreach ($R in @($QueryRows | Sort-Object Depth,Parent,Position,Id)) {
        $Id=[long]$R.Id; $Parent=[long]$R.Parent
        if ([int]$R.Depth -eq 0) { $RootNodes.Add($Nodes[$Id]); continue }
        if (-not $Nodes.ContainsKey($Parent) -or $Nodes[$Parent].typeCode -ne 2 -or $Depths[$Parent] -ne ([int]$R.Depth-1)) { throw 'Firefox bookmark tree invalid.' }
        $Nodes[$Parent].children.Add($Nodes[$Id])
    }
    $Json=ConvertTo-Json -InputObject ($Canonical.ToArray()) -Depth 4 -Compress
    return [pscustomobject]@{Data=[pscustomobject]@{children=$RootNodes.ToArray()};Links=$LinkCount;Hash=(Get-BytesHash ($Utf8.GetBytes($Json)))}
}

function Read-FirefoxLive([string]$Database) {
    Initialize-FirefoxSqlite
    # Validate the main file and any existing SQLite sidecars without reading
    # their content. SQLite handles its normal shared read locks/WAL state.
    $Item=Get-SafeItem $Database
    if ($null -eq $Item -or $Item.PSIsContainer) { throw 'Firefox SQLite source is not a file.' }
    foreach ($Suffix in @('-wal','-shm','-journal')) {
        $Aux=Get-SafeItem ($Database+$Suffix)
        if ($null -ne $Aux -and $Aux.PSIsContainer) { throw 'Firefox SQLite source is not a file.' }
    }
    for ($Attempt=1; $Attempt -le 2; $Attempt++) {
        try {
            $QueryRows=[MME.DatamineFirefoxSqliteV3]::Read($Database)
            $Snapshot=[datetime]::UtcNow.ToString('o')
            $Tree=New-FirefoxTree $QueryRows
            return [pscustomobject]@{Data=$Tree.Data;Links=$Tree.Links;Hash=$Tree.Hash;ModifiedUtc=$Item.LastWriteTimeUtc.ToString('o');SnapshotUtc=$Snapshot}
        } catch {
            $Reason=Get-SafeErrorReason $_
            if ($Attempt -eq 2 -or $Reason -notmatch '^Firefox SQLite (Open|Prepare|Step|Pragma) rc=(5|6)$') { throw }
            Write-Log WARN "FIREFOX_SQLITE_RETRY Attempt=$Attempt Reason=$Reason"
            Start-Sleep -Milliseconds 400
        }
    }
}

function Encode-Html([string]$Value) {
    return [Net.WebUtility]::HtmlEncode($Value)
}
function Add-Line($Builder,[int]$Depth,[string]$Value) {
    [void]$Builder.AppendLine(('    '*$Depth)+$Value)
}
function Add-BookmarkNode($Node,[string]$Format,$Builder,$Counts,[int]$Depth) {
    if ($Depth -gt 100) { throw 'Bookmark nesting exceeds pilot limit.' }
    if ($null -eq $Node) { throw 'Null bookmark node.' }
    if ($Format -eq 'Chromium') {
        $Kind = [string]$Node.type; $Name = [string]$Node.name; $Url = [string]$Node.url
        $IsFolder = $Kind -eq 'folder'; $IsLink = $Kind -eq 'url'; $IsSeparator = $false
    } else {
        $Kind = [string]$Node.type; $Name = [string]$Node.title; $Url = [string]$Node.uri
        $IsFolder = $Kind -eq 'text/x-moz-place-container' -or $Node.typeCode -eq 2
        $IsLink = $Kind -eq 'text/x-moz-place' -or $Node.typeCode -eq 1
        $IsSeparator = $Kind -eq 'text/x-moz-place-separator' -or $Node.typeCode -eq 3
    }
    if ($IsFolder) {
        # Firefox omits children entirely for empty folders. Chromium requires it.
        if ($Format -eq 'Chromium' -and -not $Node.PSObject.Properties['children']) { throw 'Folder children property missing.' }
        Add-Line $Builder $Depth ('<DT><H3>'+(Encode-Html $Name)+'</H3>')
        Add-Line $Builder $Depth '<DL><p>'
        $Counts.Folders++
        foreach ($Child in $Node.children) { Add-BookmarkNode $Child $Format $Builder $Counts ($Depth+1) }
        Add-Line $Builder $Depth '</DL><p>'
    } elseif ($IsLink) {
        if ([string]::IsNullOrWhiteSpace($Url)) { throw 'Bookmark URL missing.' }
        if ([string]::IsNullOrEmpty($Name)) { $Name=$Url }
        # Encode both text and attributes; no script execution or URL requests.
        Add-Line $Builder $Depth ('<DT><A HREF="'+(Encode-Html $Url)+'">'+(Encode-Html $Name)+'</A>')
        $Counts.Links++
    } elseif ($IsSeparator) {
        Add-Line $Builder $Depth '<HR>'; $Counts.Separators++
    } else { throw 'Unsupported bookmark node type.' }
}

function Get-ChromiumRootCount($Data) {
    if ($null -eq $Data) { throw 'Chromium bookmark roots missing.' }
    $Property = $Data.PSObject.Properties['roots']
    if ($null -eq $Property -or $null -eq $Property.Value) { throw 'Chromium bookmark roots missing.' }
    if ($Property.Value -isnot [pscustomobject]) { throw 'Chromium bookmark roots empty or invalid.' }
    return @($Property.Value.PSObject.Properties).Count
}

function Test-EmptyAccountStore([string]$Scope,[int]$RootCount,[bool]$Encrypted) {
    return ($Scope -eq 'Account' -and $RootCount -eq 0 -and -not $Encrypted)
}

function New-BookmarkHtml($Inputs) {
    $Builder = [Text.StringBuilder]::new()
    $Counts = @{ Links=0; Folders=0; Separators=0 }
    foreach ($Line in @('<!DOCTYPE NETSCAPE-Bookmark-file-1>','<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">','<TITLE>Bookmarks</TITLE>','<H1>Bookmarks</H1>','<DL><p>')) { [void]$Builder.AppendLine($Line) }
    foreach ($InputSet in $Inputs) {
        if ($InputSet.Format -eq 'Chromium') {
            if ((Get-ChromiumRootCount $InputSet.Data) -eq 0) { throw 'Chromium bookmark roots empty or invalid.' }
            $Roots = @($InputSet.Data.roots.PSObject.Properties)
            if ($Inputs.Count -gt 1 -or $InputSet.Scope -eq 'Account') {
                Add-Line $Builder 1 ('<DT><H3>'+(Encode-Html $InputSet.Scope)+'</H3>'); Add-Line $Builder 1 '<DL><p>'
                $Counts.Folders++; $Depth=2
            } else { $Depth=1 }
            foreach ($Root in $Roots) { Add-BookmarkNode $Root.Value 'Chromium' $Builder $Counts $Depth }
            if ($Depth -eq 2) { Add-Line $Builder 1 '</DL><p>' }
        } else {
            if (-not $InputSet.Data.PSObject.Properties['children']) { throw 'Firefox bookmark root children missing.' }
            foreach ($Root in $InputSet.Data.children) { Add-BookmarkNode $Root 'Firefox' $Builder $Counts 1 }
        }
    }
    [void]$Builder.AppendLine('</DL><p>')
    $Html = $Builder.ToString()
    if ([regex]::Matches($Html,'(?m)^\s*<DT><A HREF="').Count -ne $Counts.Links -or [regex]::Matches($Html,'(?m)^\s*<DL><p>').Count -ne [regex]::Matches($Html,'(?m)^\s*</DL><p>').Count) { throw 'HTML structural verification failed.' }
    return [pscustomobject]@{Html=$Html;Links=$Counts.Links;Folders=$Counts.Folders;Separators=$Counts.Separators}
}

function Test-Converters {
    # Synthetic tests run before collection; no real browser data used.
    $Json = '{"roots":{"bookmark_bar":{"type":"folder","name":"A & B","children":[{"type":"url","name":"<Sample>","url":"https://example.invalid/?a=1&b=2"}]}}}'
    $InputSet = [pscustomobject]@{Format='Chromium';Scope='Local';Data=(ConvertFrom-Json $Json)}
    $Output = New-BookmarkHtml @($InputSet)
    if ($Output.Links -ne 1 -or $Output.Folders -ne 1 -or -not $Output.Html.Contains('A &amp; B') -or -not $Output.Html.Contains('&lt;Sample&gt;') -or -not $Output.Html.Contains('a=1&amp;b=2')) { throw 'Chromium converter self-test failed.' }
    if ((Get-ChromiumRootCount (ConvertFrom-Json '{"roots":{}}')) -ne 0 -or (Get-ChromiumRootCount $InputSet.Data) -ne 1) { throw 'Chromium converter self-test failed.' }
    if (-not (Test-EmptyAccountStore 'Account' 0 $false) -or (Test-EmptyAccountStore 'Local' 0 $false) -or (Test-EmptyAccountStore 'Account' 0 $true)) { throw 'Chromium converter self-test failed.' }
    $MissingRejected=$false
    try { $null=Get-ChromiumRootCount (ConvertFrom-Json '{"version":1}') } catch { $MissingRejected=$true }
    if (-not $MissingRejected) { throw 'Chromium converter self-test failed.' }
    $FakeRows=@(
        [pscustomobject]@{Id=2;Parent=1;Type=2;Position=0;Title='Toolbar';Url='';Guid='toolbar_____';Depth=0},
        [pscustomobject]@{Id=3;Parent=1;Type=2;Position=1;Title='Menu';Url='';Guid='menu________';Depth=0},
        [pscustomobject]@{Id=4;Parent=1;Type=2;Position=2;Title='Other';Url='';Guid='unfiled_____';Depth=0},
        [pscustomobject]@{Id=5;Parent=2;Type=2;Position=0;Title='Empty folder';Url='';Guid='testempty___';Depth=1},
        [pscustomobject]@{Id=6;Parent=2;Type=1;Position=1;Title='Test';Url='https://example.invalid/';Guid='testlink____';Depth=1},
        [pscustomobject]@{Id=7;Parent=2;Type=3;Position=2;Title='';Url='';Guid='testsep_____';Depth=1}
    )
    $Tree=New-FirefoxTree $FakeRows
    $Output=New-BookmarkHtml @([pscustomobject]@{Format='Firefox';Scope='Live';Data=$Tree.Data})
    if ($Tree.Links -ne 1 -or $Output.Links -ne 1 -or $Output.Folders -ne 4 -or $Output.Separators -ne 1 -or -not $Output.Html.Contains('Empty folder')) { throw 'Firefox converter self-test failed.' }
    Write-Log INFO 'SELF_TEST PASS Chromium empty account, HTML escaping, Firefox query-row hierarchy, separators and empty folders.'
}

function Safe-Label([string]$Name,[int]$Limit=48) {
    $Name = ($Name -replace '[<>:"/\\|?*\x00-\x1f]','_').Trim([char[]]' .')
    if (-not $Name) { $Name='Unnamed' }
    if ($Name.Length -gt $Limit) { $Name=$Name.Substring(0,$Limit).TrimEnd([char[]]' .') }
    return $Name
}

function Add-Row([string]$WindowsProfile,[string]$Browser,[string]$BrowserProfile,[string]$Status,[string]$Reason,[string]$Sources='', [string]$SourceModifiedUtc='', [string]$SourceSHA256='', [string]$HtmlPath='', [int]$Links=0,[int]$Folders=0,[string]$HtmlSHA256='', [string]$BrowserProfileName='', [string]$SourceHashType='', [string]$SnapshotUtc='') {
    if ([string]::IsNullOrWhiteSpace($BrowserProfileName)) { $BrowserProfileName=$BrowserProfile }
    $Rows.Add([pscustomobject][ordered]@{
        RunId=$RunId; Device=$env:COMPUTERNAME; WindowsProfile=$WindowsProfile; Browser=$Browser; BrowserProfile=$BrowserProfile; BrowserProfileName=$BrowserProfileName
        Status=$Status; Reason=$Reason; Sources=$Sources; SourceModifiedUtc=$SourceModifiedUtc; SourceSHA256=$SourceSHA256; SourceHashType=$SourceHashType; SnapshotUtc=$SnapshotUtc
        HtmlPath=$HtmlPath; Bookmarks=$Links; Folders=$Folders; HtmlSHA256=$HtmlSHA256
    })
    Write-Log INFO "PROFILE_RESULT Windows=$WindowsProfile Browser=$Browser BrowserProfile=$BrowserProfile BrowserProfileName=$BrowserProfileName Status=$Status Reason=$Reason Bookmarks=$Links"
}

function Write-VerifiedHtml($Profile,[string]$Browser,[string]$BrowserProfile,[string]$FriendlyName,$Inputs,[bool]$Partial,[string]$Reason,[bool]$EncryptedCompanion=$false) {
    $Html = New-BookmarkHtml $Inputs
    if ($Browser -eq 'Firefox' -and $Html.Links -ne $Inputs[0].ExpectedLinks) { throw 'Firefox bookmark link count mismatch.' }
    $Names = @($Inputs | ForEach-Object {$_.Name}) -join ';'
    $Dates = @($Inputs | ForEach-Object {$_.ModifiedUtc}) -join ';'
    $Hashes = @($Inputs | ForEach-Object {$_.Hash}) -join ';'
    $HashTypes = @($Inputs | ForEach-Object {$_.HashType}) -join ';'
    $Snapshots = @($Inputs | ForEach-Object {$_.SnapshotUtc}) -join ';'
    if (($Partial -or $EncryptedCompanion) -and $Html.Links -eq 0) {
        $Stats.Manual++
        Add-Row $Profile.Name $Browser $BrowserProfile 'MANUAL_EXPORT_REQUIRED' ($Reason+' Plaintext contains zero links; no HTML written.') $Names $Dates $Hashes -BrowserProfileName $FriendlyName -SourceHashType $HashTypes -SnapshotUtc $Snapshots
        return
    }
    $ProfileFolder = Join-Path $OutputRoot $Profile.Name
    Ensure-StandardDirectory $ProfileFolder
    # User requested one Windows-profile folder with friendly browser profile
    # name followed by browser type; internal identity only resolves collisions.
    $Name = Safe-Label $FriendlyName
    $File = Join-Path $ProfileFolder ("$Name - $Browser.html")
    if ($null -ne (Get-SafeItem $File)) {
        $Internal=Safe-Label $BrowserProfile 25
        $File=Join-Path $ProfileFolder ("$Name - $Browser ($Internal).html")
        if ($null -ne (Get-SafeItem $File)) {
            $Key=(Get-BytesHash ($Utf8.GetBytes($Browser+'|'+$BrowserProfile))).Substring(0,10)
            $File=Join-Path $ProfileFolder ("$Name - $Browser ($Internal-$Key).html")
        }
    }
    if ($null -ne (Get-SafeItem $File)) { throw 'Export filename collision.' }
    $Bytes = $Utf8.GetBytes($Html.Html)
    $Hash = Get-BytesHash $Bytes
    $Created = $false
    try {
        $Stream = [IO.File]::Open($File,'CreateNew','Write','None'); $Created=$true
        try { $Stream.Write($Bytes,0,$Bytes.Length); $Stream.Flush() } finally { $Stream.Dispose() }
        $Readback = [IO.File]::ReadAllBytes($File)
        if ((Get-BytesHash $Readback) -ne $Hash -or [regex]::Matches($Utf8.GetString($Readback),'(?m)^\s*<DT><A HREF="').Count -ne $Html.Links) { throw 'Written HTML verification failed.' }
    } catch {
        if ($Created) { try { [IO.File]::Delete($File) } catch { Write-Log ERROR 'Unverified HTML cleanup failed.' } }
        throw
    }
    if ($Partial) { $Status='PARTIAL_MANUAL_EXPORT'; $Stats.Partial++; $Stats.Manual++ }
    elseif ($Browser -eq 'Firefox') { $Status='EXPORTED_LIVE'; $Stats.FirefoxLive++; if ($Html.Links -eq 0) { $Stats.Empty++ } }
    elseif ($EncryptedCompanion) { $Status='EXPORTED_PLAINTEXT'; $Stats.PlaintextCompanion++; $Stats.Warnings++ }
    elseif ($Html.Links -eq 0) { $Status='EMPTY'; $Stats.Empty++ }
    else { $Status='EXPORTED' }
    $Stats.Exported++; $Stats.Links += $Html.Links
    Add-Row $Profile.Name $Browser $BrowserProfile $Status $Reason $Names $Dates $Hashes $File $Html.Links $Html.Folders $Hash -BrowserProfileName $FriendlyName -SourceHashType $HashTypes -SnapshotUtc $Snapshots
}

function Export-Chromium($Profile,[string]$Browser,[string]$RelativeRoot) {
    $RootPath = Join-Path $Profile.LocalPath $RelativeRoot
    $Root = Get-SafeItem $RootPath
    if ($null -eq $Root) { return }
    if (-not $Root.PSIsContainer) { throw 'Browser root is not a directory.' }
    $Metadata = $null
    try {
        # Read only for friendly profile labels; do not log or store Local State.
        $StatePath = Join-Path $RootPath 'Local State'
        if ($null -ne (Get-SafeItem $StatePath)) { $State = Convert-JsonBytes (Read-SourceBytes $StatePath).Bytes; $Metadata=$State.profile.info_cache; $State=$null }
    } catch { $Stats.Warnings++; Write-Log WARN "PROFILE_LABELS_UNAVAILABLE Windows=$($Profile.Name) Browser=$Browser" }
    foreach ($Dir in @(Get-ChildItem -LiteralPath $RootPath -Directory -Force -ErrorAction Stop | Sort-Object Name)) {
        if ($Dir.Name -in @('Guest Profile','System Profile')) { continue }
        $Id = $Dir.Name
        $Listed = $Metadata -and $Metadata.PSObject.Properties[$Id]
        if (($Dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            if ($Listed -or $Id -match '^(Default|Profile .+)$') {
                $Stats.BrowserProfiles++; $Stats.Failed++; Add-Row $Profile.Name $Browser $Id 'ERROR' 'Browser profile is a reparse point.'
            }
            continue
        }
        try {
            $null = Get-SafeItem $Dir.FullName
            $Files = @(Get-ChildItem -LiteralPath $Dir.FullName -File -Force -ErrorAction Stop)
            $Markers = @($Files | Where-Object { $_.Name -in @('Preferences','Bookmarks','AccountBookmarks','Bookmarks.bak','AccountBookmarks.bak') -or $_.Name -like 'Encrypted*Bookmarks*' })
            if (-not $Listed -and -not $Markers.Count -and $Id -notmatch '^(Default|Profile .+)$') { continue }
        } catch {
            $Stats.Failed++; Add-Row $Profile.Name $Browser $Id 'ERROR' 'Browser directory inventory failed.'; continue
        }
        $Stats.BrowserProfiles++
        $Friendly = $Id
        if ($Listed) {
            $Candidate = [string]$Metadata.PSObject.Properties[$Id].Value.name
            if (-not [string]::IsNullOrWhiteSpace($Candidate)) { $Friendly=$Candidate }
        }
        try {
            $Inputs=@(); $MissingEncrypted=$false; $BackupOnly=$false; $EncryptedPresent=$false; $EmptyAccount=$false; $ScopeErrors=@()
            $StoreFiles=@($Files | Where-Object { $_.Name -in @('Bookmarks','AccountBookmarks','Bookmarks.bak','AccountBookmarks.bak') -or $_.Name -like 'Encrypted*Bookmarks*' })
            foreach ($Store in $StoreFiles) {
                Write-Log INFO "BOOKMARK_STORE Windows=$($Profile.Name) Browser=$Browser BrowserProfile=$Id File=$($Store.Name) Bytes=$($Store.Length) ModifiedUtc=$($Store.LastWriteTimeUtc.ToString('o'))"
            }
            foreach ($Scope in @('Local','Account')) {
                $PlainName=if ($Scope -eq 'Local') { 'Bookmarks' } else { 'AccountBookmarks' }
                $EncryptedPattern=if ($Scope -eq 'Local') { '^EncryptedBookmarks\d*$' } else { '^EncryptedAccountBookmarks\d*$' }
                $Encrypted=@($Files | Where-Object Name -match $EncryptedPattern).Count -gt 0
                $EncryptedPresent=$EncryptedPresent -or $Encrypted
                $Plain=@($Files | Where-Object Name -eq $PlainName)
                $Backup=@($Files | Where-Object Name -eq ($PlainName+'.bak')).Count -gt 0
                try {
                    if ($Plain.Count) {
                        $Data=Read-SourceBytes (Join-Path $Dir.FullName $PlainName)
                        $Parsed=Convert-JsonBytes $Data.Bytes
                        $RootCount=Get-ChromiumRootCount $Parsed
                        Write-Log INFO "BOOKMARK_STORE_PARSED Windows=$($Profile.Name) Browser=$Browser BrowserProfile=$Id File=$PlainName Roots=$RootCount EncryptedCounterpart=$Encrypted BackupPresent=$Backup"
                        if (Test-EmptyAccountStore $Scope $RootCount $Encrypted) {
                            $EmptyAccount=$true
                            Write-Log INFO "ACCOUNT_STORE_EMPTY Windows=$($Profile.Name) Browser=$Browser BrowserProfile=$Id"
                            continue
                        }
                        if ($RootCount -eq 0) {
                            if ($Encrypted) { $MissingEncrypted=$true; continue }
                            if ($Backup) { $BackupOnly=$true; continue }
                            throw 'Chromium bookmark roots empty or invalid.'
                        }
                        # Validate this scope before adding it, preserving any other valid store.
                        $CandidateInput=[pscustomobject]@{Format='Chromium';Scope=$Scope;Name=$PlainName;Data=$Parsed;ModifiedUtc=$Data.ModifiedUtc;Hash=$Data.Hash;HashType='FILE_SHA256';SnapshotUtc=[datetime]::UtcNow.ToString('o')}
                        $null=New-BookmarkHtml @($CandidateInput)
                        $Inputs+=$CandidateInput
                    } elseif ($Encrypted) { $MissingEncrypted=$true }
                    elseif ($Backup) { $BackupOnly=$true }
                } catch {
                    $ScopeReason=Get-SafeErrorReason $_
                    $ScopeErrors+=("$PlainName="+$ScopeReason)
                    Write-Log WARN "BOOKMARK_SCOPE_FAILED Windows=$($Profile.Name) Browser=$Browser BrowserProfile=$Id File=$PlainName Reason=$ScopeReason"
                }
            }
            if ($ScopeErrors.Count) { $Stats.Failed++ }
            if (-not $Inputs.Count) {
                $SourceNames=@($StoreFiles | ForEach-Object {$_.Name}) -join ';'
                $SourceDates=@($StoreFiles | ForEach-Object {$_.LastWriteTimeUtc.ToString('o')}) -join ';'
                if ($ScopeErrors.Count) {
                    $Stats.Manual++
                    Add-Row $Profile.Name $Browser $Id 'ERROR' ("No valid current plaintext scope. "+($ScopeErrors -join '; ')) $SourceNames $SourceDates -BrowserProfileName $Friendly
                } elseif ($MissingEncrypted -or $BackupOnly) {
                    $Stats.Manual++
                    $Reason=if ($MissingEncrypted) { 'Encrypted bookmark store detected; no usable current plaintext roots. Manual export required.' } else { 'Backup-only bookmark store; no usable current plaintext roots. Manual export required.' }
                    Add-Row $Profile.Name $Browser $Id 'MANUAL_EXPORT_REQUIRED' $Reason $SourceNames $SourceDates -BrowserProfileName $Friendly
                } elseif ($EmptyAccount) {
                    $Stats.Empty++
                    Add-Row $Profile.Name $Browser $Id 'EMPTY' 'Account store is valid but empty; no local bookmark store.' $SourceNames $SourceDates -BrowserProfileName $Friendly
                } else { $Stats.NoFile++; Add-Row $Profile.Name $Browser $Id 'NO_BOOKMARK_FILE' 'No current bookmark file found in standard profile.' -BrowserProfileName $Friendly }
                continue
            }
            $Partial=$MissingEncrypted -or $BackupOnly -or $ScopeErrors.Count -gt 0
            $Reason='Current readable plaintext store(s); hierarchy preserved.'
            if ($EmptyAccount) { $Reason+=' Empty account store safely skipped.' }
            if ($EncryptedPresent) { $Reason+=' Encrypted companion exists; plaintext export verified, encrypted-store parity unverified.' }
            if ($MissingEncrypted) { $Reason+=' A required scope is encrypted-only; manual export required.' }
            if ($BackupOnly) { $Reason+=' A scope is backup-only; manual export required.' }
            if ($ScopeErrors.Count) { $Reason+=' Unavailable scope(s): '+($ScopeErrors -join '; ') }
            Write-VerifiedHtml $Profile $Browser $Id $Friendly $Inputs $Partial $Reason $EncryptedPresent
        } catch {
            $Stats.Failed++; Add-Row $Profile.Name $Browser $Id 'ERROR' ("Source read, JSON conversion or HTML verification failed: "+(Get-SafeErrorReason $_)) -BrowserProfileName $Friendly
        }
    }
}

function Get-FirefoxProfileNames([string]$Base) {
    $Mapping=@{}
    $IniPath=Join-Path $Base 'profiles.ini'
    if ($null -eq (Get-SafeItem $IniPath)) { return $Mapping }
    $Text=$Utf8.GetString((Read-SourceBytes $IniPath).Bytes).TrimStart([char]0xFEFF)
    $Blocks=[Collections.Generic.List[object]]::new()
    $Current=$null
    foreach ($Line in ($Text -split '\r?\n')) {
        if ($Line -match '^\s*\[([^\]]+)\]\s*$') {
            if ($null -ne $Current) { $Blocks.Add($Current) }
            $Current=if ($Matches[1] -match '^Profile\d+$') { @{} } else { $null }
        } elseif ($null -ne $Current -and $Line -match '^\s*(Name|IsRelative|Path)\s*=\s*(.*)$') {
            $Current[$Matches[1]]=$Matches[2].Trim()
        }
    }
    if ($null -ne $Current) { $Blocks.Add($Current) }
    foreach ($Block in $Blocks) {
        $Path=[string]$Block.Path; $Name=[string]$Block.Name
        if ($Block.IsRelative -eq '1' -and $Path -match '^Profiles[/\\]([^/\\]+)$' -and -not [string]::IsNullOrWhiteSpace($Name)) {
            $Mapping[$Matches[1]]=$Name
        } elseif ($Block.IsRelative -eq '0' -and $Path -match '^[A-Za-z]:[/\\]') {
            $Full=[IO.Path]::GetFullPath($Path.Replace('/','\'))
            if ([IO.Path]::GetDirectoryName($Full) -ieq (Join-Path $Base 'Profiles') -and -not [string]::IsNullOrWhiteSpace($Name)) { $Mapping[[IO.Path]::GetFileName($Full)]=$Name }
            else { Write-Log WARN 'FIREFOX_CUSTOM_PROFILE_OUTSIDE_STANDARD_ROOT'; $Stats.Warnings++ }
        } elseif ($Path) { Write-Log WARN 'FIREFOX_CUSTOM_PROFILE_OUTSIDE_STANDARD_ROOT'; $Stats.Warnings++ }
    }
    return $Mapping
}

function Export-Firefox($Profile) {
    $Base=Join-Path $Profile.LocalPath 'AppData\Roaming\Mozilla\Firefox'
    $RootPath=Join-Path $Base 'Profiles'
    $Root=Get-SafeItem $RootPath
    if ($null -eq $Root) { return }
    if (-not $Root.PSIsContainer) { throw 'Firefox profile root is not a directory.' }
    $Names=@{}
    try { $Names=Get-FirefoxProfileNames $Base } catch { $Stats.Warnings++; Write-Log WARN "FIREFOX_PROFILE_NAMES_UNAVAILABLE Windows=$($Profile.Name) Reason=$(Get-SafeErrorReason $_)" }
    foreach ($Dir in @(Get-ChildItem -LiteralPath $RootPath -Directory -Force -ErrorAction Stop | Sort-Object Name)) {
        $Id=$Dir.Name; $Stats.BrowserProfiles++
        $Friendly=$Id
        if ($Names.ContainsKey($Id) -and -not [string]::IsNullOrWhiteSpace($Names[$Id])) { $Friendly=[string]$Names[$Id] }
        try {
            $null=Get-SafeItem $Dir.FullName
            $Database=Join-Path $Dir.FullName 'places.sqlite'
            $Item=Get-SafeItem $Database
            if ($null -eq $Item) {
                $Stats.NoFile++
                Add-Row $Profile.Name 'Firefox' $Id 'NO_BOOKMARK_FILE' 'No places.sqlite in this standard profile; no live bookmark store.' -BrowserProfileName $Friendly
                continue
            }
            if ($Item.PSIsContainer) { throw 'Firefox SQLite source is not a file.' }
            Write-Log INFO "FIREFOX_LIVE_QUERY Windows=$($Profile.Name) BrowserProfile=$Id BrowserProfileName=$Friendly Bytes=$($Item.Length)"
            $Data=Read-FirefoxLive $Database
            $InputSet=[pscustomobject]@{Format='Firefox';Scope='Live';Name='places.sqlite (bookmark query)';Data=$Data.Data;ModifiedUtc=$Data.ModifiedUtc;Hash=$Data.Hash;HashType='QUERY_ROWS_SHA256';SnapshotUtc=$Data.SnapshotUtc;ExpectedLinks=$Data.Links}
            Write-VerifiedHtml $Profile 'Firefox' $Id $Friendly @($InputSet) $false 'Read-only query of current committed Firefox user bookmarks; no history rows exported.'
        } catch {
            $Stats.Failed++; $Stats.Manual++
            Add-Row $Profile.Name 'Firefox' $Id 'ERROR' ("Live SQLite bookmark query or HTML verification failed; manual export required: "+(Get-SafeErrorReason $_)) -BrowserProfileName $Friendly
        }
    }
}

    Test-Converters
    $Stats.WindowsProfiles=$Profiles.Count
    foreach ($Profile in $Profiles) {
        foreach ($BrowserSpec in @(
            [pscustomobject]@{Name='Chrome';Root='AppData\Local\Google\Chrome\User Data'},
            [pscustomobject]@{Name='Edge';Root='AppData\Local\Microsoft\Edge\User Data'},
            [pscustomobject]@{Name='Brave';Root='AppData\Local\BraveSoftware\Brave-Browser\User Data'},
            [pscustomobject]@{Name='Firefox';Root=''}
        )) {
            try {
                if ($BrowserSpec.Name -eq 'Firefox') { Export-Firefox $Profile }
                else { Export-Chromium $Profile $BrowserSpec.Name $BrowserSpec.Root }
            } catch { $Stats.Failed++; Add-Row $Profile.Name $BrowserSpec.Name '' 'ERROR' ("Browser root inventory failed: "+(Get-SafeErrorReason $_)) }
        }
    }
    if (-not $Rows.Count) { Add-Row '' '' '' 'NO_BROWSER_PROFILES' 'No eligible browser profiles found in standard local roots.' }
    return [pscustomobject]@{ Stats=$Stats; Rows=$Rows.ToArray() }
}

# ============================================================================
# BOOKMARK SYNCHRONIZATION AND AUDIT
# ============================================================================
function Invoke-BookmarkSync {
    $LocalDir = 'C:\MME\CS'
    $null = Convert-ProfilePath 'C:\MME'
    if ($null -eq (Get-ExistingItem $LocalDir)) { New-PrivateDirectory $LocalDir }
    $null = Convert-ProfilePath $LocalDir
    $script:BookmarkWorkRoot = Join-FsPath $LocalDir ('.DatamineBookmarks-' + $RunId)
    if ($null -ne (Get-ExistingItem $BookmarkWorkRoot)) { throw 'Bookmark work directory collision.' }
    New-PrivateDirectory $BookmarkWorkRoot
    $script:BookmarkWorkOwned = $true
    Assert-PrivateAcl $BookmarkWorkRoot $true
    $Collection = Invoke-BookmarkCollection $Eligible $BookmarkWorkRoot
    foreach ($Key in @('BrowserProfiles','Exported','Links','Empty','NoFile','Manual','Failed','Partial','Warnings','FirefoxLive','PlaintextCompanion')) {
        $BookmarkStats[$Key] = $Collection.Stats[$Key]
    }
    $script:Warnings += $BookmarkStats.Warnings
    $script:BookmarkRows = @($Collection.Rows)
    $BookmarkStats.Status = 'COLLECTED'
    $CountedDirs = @{}
    foreach ($Row in $BookmarkRows) {
        $Row | Add-Member -NotePropertyName RelativePath -NotePropertyValue ''
        $Row | Add-Member -NotePropertyName DestinationSHA256 -NotePropertyValue ''
        $Row | Add-Member -NotePropertyName TransferStatus -NotePropertyValue 'NOT_APPLICABLE'
        $Row | Add-Member -NotePropertyName SourcePath -NotePropertyValue ([string]$Row.HtmlPath)
        $Row | Add-Member -NotePropertyName Profile -NotePropertyValue ([string]$Row.WindowsProfile)
        if (-not $Row.HtmlPath) { continue }
        $Label = "$env:COMPUTERNAME\$($Row.WindowsProfile)\Bookmarks"
        try {
            $Source = Join-FsPath $BookmarkWorkRoot $Row.WindowsProfile
            $FileName = [IO.Path]::GetFileName($Row.HtmlPath)
            if ($Row.HtmlPath -ine (Join-FsPath $Source $FileName) -or $FileName -notmatch '\.html$' -or $FileName -match '^[/-]' -or $FileName -match '[\*?]') { throw 'Unexpected generated bookmark path.' }
            $Relative = Join-FsPath (Join-FsPath $Row.WindowsProfile 'Bookmarks') $FileName
            $Row.RelativePath = $Relative
            # A partial read must not overwrite a previously complete export.
            if ($Row.Status -eq 'PARTIAL_MANUAL_EXPORT') {
                $Row.TransferStatus = 'NOT_PUBLISHED_PARTIAL'
                Write-Log WARN "BOOKMARK_PARTIAL_NOT_PUBLISHED RelativePath=$Relative"
                continue
            }
            if ($Row.Status -notin @('EXPORTED','EXPORTED_PLAINTEXT','EXPORTED_LIVE','EMPTY')) { throw 'Unexpected bookmark publication status.' }
            if ($BookmarkExpected.ContainsKey($Relative)) { throw 'Duplicate generated bookmark path.' }
            $BookmarkExpected[$Relative] = $Row
            $Row.TransferStatus = 'PENDING'
            $Item = Get-FsItem $Row.HtmlPath
            Assert-Normal $Item $false
            if ((Test-UnsafeSource $Item) -or (Invoke-FileRetry { Get-FsHash $Row.HtmlPath }) -ne $Row.HtmlSHA256) { throw 'Generated bookmark SHA256 mismatch.' }
            $UserRoot = Join-FsPath $DeviceRoot $Row.WindowsProfile
            Ensure-PrivateDirectory $UserRoot
            $Destination = Join-FsPath $UserRoot 'Bookmarks'
            Ensure-PrivateDirectory $Destination
            if (-not $CountedDirs.ContainsKey($Destination)) { $Stats.Folders++; $CountedDirs[$Destination] = $true }
            $Final = Join-FsPath $Destination $FileName
            $Existing = Get-ExistingItem $Final
            if ($null -ne $Existing) {
                Assert-Normal $Existing $false
                Assert-PrivateAcl $Final $false
                if ($Existing.Length -eq $Item.Length -and (Invoke-FileRetry { Get-FsHash $Final }) -eq $Row.HtmlSHA256) {
                    # Align metadata only on the generated local HTML. Never touch
                    # browser stores or the unchanged destination.
                    [IO.File]::SetLastWriteTimeUtc($Row.HtmlPath,$Existing.LastWriteTimeUtc)
                    if ((Get-FsItem $Row.HtmlPath).LastWriteTimeUtc.Ticks -ne $Existing.LastWriteTimeUtc.Ticks) { throw 'Bookmark unchanged timestamp alignment failed.' }
                    $BookmarkStats.Unchanged++
                    $Stats.Skipped++
                    $Row.TransferStatus = 'UNCHANGED_PENDING_VERIFICATION'
                    Write-Log INFO "BOOKMARK_UNCHANGED RelativePath=$Relative SHA256=$($Row.HtmlSHA256)"
                    continue
                }
            }
            # Use the proven staging, individual SHA256, replacement and cleanup
            # path. Bypass only its caller's metadata skip for generated HTML.
            $BeforeCopied = $Stats.Copied
            $File = [pscustomobject]@{Name=$Item.Name; FullName=$Item.FullName; Length=[long]$Item.Length; Ticks=$Item.LastWriteTimeUtc.Ticks}
            Invoke-CopyBatch $Source $Destination @($File) $Label
            if ($Stats.Copied -ne ($BeforeCopied + 1)) {
                $BookmarkStats.Failed++
                $Row.TransferStatus = 'COPY_FAILED'
                continue
            }
            if ($null -eq $Existing) { $BookmarkStats.New++; $Row.TransferStatus = 'NEW_PENDING_VERIFICATION' }
            else { $BookmarkStats.Updated++; $Row.TransferStatus = 'UPDATED_PENDING_VERIFICATION' }
        } catch {
            $BookmarkStats.Failed++
            $Row.TransferStatus = 'COPY_FAILED'
            if (Test-SharingViolation $_) { $Stats.Locked++ }
            Record-Issue $Label $Row.HtmlPath $_.Exception.Message
        }
    }
    Write-Log INFO "BOOKMARK_COLLECTION BrowserProfiles=$($BookmarkStats.BrowserProfiles) HTMLFiles=$($BookmarkStats.Exported) Links=$($BookmarkStats.Links) New=$($BookmarkStats.New) Updated=$($BookmarkStats.Updated) Unchanged=$($BookmarkStats.Unchanged) Partial=$($BookmarkStats.Partial) Manual=$($BookmarkStats.Manual) Failed=$($BookmarkStats.Failed)"
}

function Assert-BookmarkAuditAcl([string]$Path) {
    if ($Path.StartsWith('\\')) { Assert-PrivateAcl $Path $false; return }
    if ($Path -ine $BookmarkLocalManifestPath) { throw 'Unexpected local bookmark audit path.' }
    Assert-Normal (Get-FsItem $Path) $false
    $Acl = [IO.File]::GetAccessControl($Path)
    $RunSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $Allowed = @($AdminSid.Value,$SystemSid.Value,$RunSid.Value)
    if (-not $Acl.AreAccessRulesProtected -or $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $TrustedOwners) { throw 'Unexpected local bookmark audit owner or inheritance.' }
    $Rules = @($Acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    foreach ($Rule in $Rules) {
        if ($Rule.IdentityReference.Value -notin $Allowed -or $Rule.AccessControlType -ne 'Allow') { throw 'Unexpected local bookmark audit access rule.' }
    }
    foreach ($Sid in @($AdminSid,$SystemSid)) {
        if (-not @($Rules | Where-Object { $_.IdentityReference.Value -eq $Sid.Value -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl }).Count) { throw 'Required local bookmark audit administrator access missing.' }
    }
    if (-not @($Rules | Where-Object { $_.IdentityReference.Value -eq $RunSid.Value -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify }).Count) { throw 'Local bookmark audit invoking account access missing.' }
}

function Write-BookmarkAudit([string]$Path,[object[]]$Rows) {
    # Same restrictive local/SMB ACL and existing-schema guard as the primary
    # manifests. The audit contains no URLs, only metadata and expected/actual hashes.
    $Columns = @('RunId','Device','WindowsProfile','Browser','BrowserProfile','BrowserProfileName','Status','Reason','Sources','SourceModifiedUtc','SourceSHA256','SourceHashType','SnapshotUtc','RelativePath','Bookmarks','Folders','HtmlSHA256','DestinationSHA256','TransferStatus')
    $Lines = @($Rows | Select-Object -Property $Columns | ConvertTo-Csv -NoTypeInformation)
    if (-not $Lines.Count) { throw 'Bookmark audit has no rows.' }
    $Header = $Lines[0]
    $Text = ($Lines -join [Environment]::NewLine) + [Environment]::NewLine
    $Stream = $null; $Writer = $null
    try {
        $Existing = Get-ExistingItem $Path
        if ($null -eq $Existing -and $RepositoryAclMode -eq 'RestrictedSMB' -and $Path.StartsWith('\\')) {
            Assert-PrivateAcl ($Path.Substring(0,$Path.LastIndexOf('\'))) $true
            $Empty = [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            $Empty.Dispose()
            Assert-BookmarkAuditAcl $Path
            $Stream = [IO.FileStream]::new($Path,[IO.FileMode]::Truncate,[IO.FileAccess]::Write,[IO.FileShare]::None)
        } elseif ($null -eq $Existing) {
            $Acl = New-Object Security.AccessControl.FileSecurity
            $Acl.SetAccessRuleProtection($true,$false)
            $Acl.SetOwner($AdminSid)
            foreach ($Sid in @($AdminSid,$SystemSid)) {
                $Rule = [Security.AccessControl.FileSystemAccessRule]::new($Sid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)
                $Acl.AddAccessRule($Rule)
            }
            if (-not $Path.StartsWith('\\')) {
                $RunSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
                if ($RunSid.Value -notin @($AdminSid.Value,$SystemSid.Value)) {
                    $Rule = [Security.AccessControl.FileSystemAccessRule]::new($RunSid,[Security.AccessControl.FileSystemRights]::Modify,[Security.AccessControl.AccessControlType]::Allow)
                    $Acl.AddAccessRule($Rule)
                }
            }
            $Stream = [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$Acl)
        } else {
            Assert-Normal $Existing $false
            Assert-BookmarkAuditAcl $Path
            $Reader = [IO.StreamReader]::new($Path,[Text.Encoding]::UTF8,$true)
            try { $OldHeader = $Reader.ReadLine() } finally { $Reader.Dispose() }
            if ($OldHeader -cne $Header) { throw 'Unexpected existing bookmark audit schema; refusing overwrite.' }
            $Stream = [IO.FileStream]::new($Path,[IO.FileMode]::Truncate,[IO.FileAccess]::Write,[IO.FileShare]::None)
        }
        $Writer = [IO.StreamWriter]::new($Stream,[Text.UTF8Encoding]::new($true))
        $Writer.Write($Text)
        $Writer.Flush()
    } finally {
        if ($null -ne $Writer) { $Writer.Dispose() }
        elseif ($null -ne $Stream) { $Stream.Dispose() }
    }
    Assert-BookmarkAuditAcl $Path
    if ([IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8) -cne $Text) { throw 'Bookmark audit readback mismatch.' }
    $Readback = @(Import-Csv -LiteralPath $Path -Encoding UTF8)
    if ($Readback.Count -ne $Rows.Count -or @($Readback | Where-Object { $_.RunId -ne $RunId }).Count) { throw 'Bookmark audit row/run verification failed.' }
    Write-Log INFO "BOOKMARK_AUDIT_WRITTEN Path=$Path Rows=$($Rows.Count) RunId=$RunId"
}

function Complete-BookmarkAudit {
    foreach ($Row in $BookmarkExpected.Values) {
        if ($Row.TransferStatus -ne 'VERIFIED') { $Row.TransferStatus = 'VERIFICATION_FAILED' }
    }
    if (-not $BookmarkRows.Count) {
        $BookmarkStats.Status = 'ERROR'
        Write-Log WARN 'BOOKMARK_AUDIT_NOT_WRITTEN Reason=Collection did not return inventory.'
        return
    }
    try {
        $null = Convert-ProfilePath 'C:\MME\CS'
        Write-BookmarkAudit $BookmarkLocalManifestPath $BookmarkRows
        $BookmarkStats.SourceWritten = $true
    } catch { Record-Issue 'BookmarkSourceAudit' $BookmarkLocalManifestPath $_.Exception.Message }
    try {
        Assert-PrivateAcl $DeviceRoot $true
        Write-BookmarkAudit $BookmarkRemoteManifestPath $BookmarkRows
        $BookmarkStats.DestinationWritten = $true
    } catch { Record-Issue 'BookmarkDestinationAudit' $BookmarkRemoteManifestPath $_.Exception.Message }
    if ($BookmarkStats.Status -eq 'COLLECTED' -and $BookmarkStats.Failed -eq 0 -and $BookmarkStats.Manual -eq 0 -and $BookmarkStats.Partial -eq 0 -and $BookmarkStats.Exported -eq $BookmarkExpected.Count -and $BookmarkExpected.Count -eq $BookmarkStats.Verified -and ($BookmarkStats.New + $BookmarkStats.Updated + $BookmarkStats.Unchanged) -eq $BookmarkStats.Verified -and $BookmarkStats.SourceWritten -and $BookmarkStats.DestinationWritten) {
        $BookmarkStats.Status = 'PASS'
    } else { $BookmarkStats.Status = 'ERROR' }
    Write-Log INFO "BOOKMARK_AUDIT Status=$($BookmarkStats.Status) Expected=$($BookmarkExpected.Count) Verified=$($BookmarkStats.Verified) SourceWritten=$($BookmarkStats.SourceWritten) DestinationWritten=$($BookmarkStats.DestinationWritten)"
}

function Clear-BookmarkWork {
    if (-not $BookmarkWorkOwned) { return }
    # Delete only this invocation's verified generated HTML, then only empty
    # ordinary directories. No recursive removal or old run cleanup.
    try {
        $null = Convert-ProfilePath 'C:\MME\CS'
        Assert-Normal (Get-FsItem $BookmarkWorkRoot) $true
        Assert-PrivateAcl $BookmarkWorkRoot $true
        foreach ($Row in $BookmarkRows) {
            if (-not $Row.HtmlPath) { continue }
            $Parent = Join-FsPath $BookmarkWorkRoot $Row.WindowsProfile
            $FileName = [IO.Path]::GetFileName($Row.HtmlPath)
            if ($Row.HtmlPath -ine (Join-FsPath $Parent $FileName) -or $FileName -notmatch '\.html$') { throw 'Unsafe bookmark cleanup target.' }
            $ParentItem = Get-ExistingItem $Parent
            if ($null -eq $ParentItem) { continue }
            Assert-Normal $ParentItem $true
            Assert-PrivateAcl $Parent $false
            Remove-StageFile $Row.HtmlPath
        }
        foreach ($Child in @(Get-FsChildren $BookmarkWorkRoot)) {
            if ($Child.InventoryError) { throw $Child.InventoryError }
            Assert-Normal $Child $true
            Assert-PrivateAcl $Child.FullName $false
            if (@(Get-FsChildren $Child.FullName).Count -ne 0) { throw 'Unrecognized or unverified bookmark artifact retained.' }
            Invoke-StageCleanupRetry { [IO.Directory]::Delete($Child.FullName,$false) } $Child.FullName
        }
        Remove-EmptyStageDirectory $BookmarkWorkRoot
        Write-Log INFO "BOOKMARK_WORK_CLEANUP_OK Path=$BookmarkWorkRoot"
    } catch {
        $BookmarkStats.CleanupFailed++
        $BookmarkStats.Status = 'ERROR'
        $Stats.CleanupFailed++
        $script:Warnings++
        Write-Log WARN "BOOKMARK_WORK_CLEANUP_FAILED Path=$BookmarkWorkRoot Reason=$($_.Exception.Message)"
    } finally { $script:BookmarkWorkOwned = $false }
}

# ============================================================================
# FINAL METADATA MANIFESTS (read-only inventory of source and repository)
# ============================================================================
function Add-ManifestIssue([string]$Side,[string]$Path,[string]$Reason) {
    $Manifest.Errors++
    Write-Log WARN "MANIFEST_ERROR Side=$Side Path=$Path Reason=$Reason"
}
function Get-ManifestTree([string]$Path,[string]$Relative,[bool]$IsSource,[bool]$InStage,[string]$FilePolicy='All',[bool]$Recurse=$true) {
    $Side = if ($IsSource) { 'Source' } else { 'Destination' }
    try {
        $Item = Get-ExistingItem $Path
        if ($null -eq $Item) {
            if ($IsSource) { Write-Log INFO "MANIFEST_SOURCE_MISSING Path=$Path" }
            else { Add-ManifestIssue $Side $Path 'Directory disappeared during inventory.' }
            return
        }
        if (Test-UnsafeSource $Item) {
            if ($IsSource) { Write-Log INFO "MANIFEST_SOURCE_SKIPPED Path=$Path Reason=ReparseOfflineOrEncrypted" }
            else { Add-ManifestIssue $Side $Path 'Unsafe destination directory; not traversed.' }
            return
        }
        Assert-Normal $Item $true
        if (-not $IsSource) { Assert-PrivateAcl $Path $true }
        if ($IsSource) { $SourceDirs[$Relative] = $true }
        else { $DestinationDirs[$Relative] = $true }
        $Children = @(Get-FsChildren $Path)
    } catch { Add-ManifestIssue $Side $Path $_.Exception.Message; return }
    foreach ($Child in $Children) {
        if (-not $IsSource -and -not $Relative -and $Child.Name -in @($DestinationManifestName,$BookmarkManifestName)) {
            try { if ($Child.InventoryError) { throw $Child.InventoryError }; Assert-Normal $Child $false; Assert-PrivateAcl $Child.FullName $false }
            catch { Add-ManifestIssue $Side $Child.FullName $_.Exception.Message }
            continue
        }
        $ChildRelative = if ($Relative) { Join-FsPath $Relative $Child.Name } else { $Child.Name }
        $ChildStage = $InStage
        if (-not $IsSource -and $Child.Name -match '^(?:\.MME-stage-[0-9a-f]{32}|\.s-(?:[0-9a-f]{16}|probe-[0-9a-f]{12}))$') {
            $ChildStage = $true
            if ($Child.PSIsContainer -or $Child.InventoryError) {
                $Manifest.StageDirs++
                Write-Log WARN "MANIFEST_STAGE_REMAINING Path=$($Child.FullName)"
            }
        }
        if ($Child.InventoryError) { Add-ManifestIssue $Side $Child.FullName $Child.InventoryError; continue }
        if ($IsSource -and $Child.PSIsContainer -and -not $Recurse) { continue }
        if ($IsSource -and -not $Child.PSIsContainer -and -not (Test-CollectionFile $Child.Name $FilePolicy)) { continue }
        if (Test-UnsafeSource $Child) {
            if ($IsSource) { Write-Log INFO "MANIFEST_SOURCE_SKIPPED Path=$($Child.FullName) Reason=ReparseOfflineOrEncrypted" }
            else { Add-ManifestIssue $Side $Child.FullName 'Unsafe destination item; not inventoried.' }
            continue
        }
        if ($Child.PSIsContainer) {
            Get-ManifestTree $Child.FullName $ChildRelative $IsSource $ChildStage $FilePolicy $Recurse
            continue
        }
        if ($IsSource -and $Child.Name -match '(?i)(password|credential|login.?data|logins)[^\\]*\.(csv|tsv|json|txt|xlsx?|zip)$') {
            Write-Log INFO "MANIFEST_SOURCE_SKIPPED Path=$($Child.FullName) Reason=RecognizableCredentialExportFilename"
            continue
        }
        try {
            if (-not $IsSource) { Assert-PrivateAcl $Child.FullName $false }
            $Parts = $ChildRelative.Split('\')
            $ProfileName = if ($Parts.Count -ge 2 -and -not $ChildStage) { $Parts[0] } else { '' }
            $Row = [pscustomobject][ordered]@{
                RunId=$RunId; Profile=$ProfileName; RelativePath=$ChildRelative
                Length=[long]$Child.Length; ModifiedUTC=$Child.LastWriteTimeUtc.ToString('o')
                IsStaging=[bool]$ChildStage
            }
            $Index = if ($IsSource) { $SourceIndex } else { $DestinationIndex }
            if ($Index.ContainsKey($ChildRelative)) { throw 'Duplicate case-insensitive manifest path.' }
            $Index.Add($ChildRelative,$Row)
            if ($ChildStage) { $Manifest.StageFiles++ }
        } catch { Add-ManifestIssue $Side $Child.FullName $_.Exception.Message }
    }
}
function Write-PrivateManifest([string]$Path,$Index) {
    # CSV filenames can contain sensitive information. Never publish them to an
    # inherited, unvalidated file ACL. No existing ACL is modified.
    $Stream = $null; $Writer = $null
    try {
        $Existing = Get-ExistingItem $Path
        if ($null -eq $Existing -and $RepositoryAclMode -eq 'RestrictedSMB' -and $Path.StartsWith('\\')) {
            Assert-PrivateAcl ($Path.Substring(0,$Path.LastIndexOf('\'))) $true
            # Create an empty file under the verified private parent, validate ACL
            # before publishing metadata. Close the handle for SMB ACL readback.
            $Empty = [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            $Empty.Dispose()
            Assert-PrivateAcl $Path $false
            $Stream = [IO.FileStream]::new($Path,[IO.FileMode]::Truncate,[IO.FileAccess]::Write,[IO.FileShare]::None)
        } elseif ($null -eq $Existing) {
            $Acl = New-Object Security.AccessControl.FileSecurity
            $Acl.SetAccessRuleProtection($true,$false)
            $Acl.SetOwner($AdminSid)
            foreach ($Sid in @($AdminSid,$SystemSid)) {
                $Rule = [Security.AccessControl.FileSystemAccessRule]::new($Sid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow)
                $Acl.AddAccessRule($Rule)
            }
            $Stream = [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$Acl)
        } else {
            Assert-Normal $Existing $false
            Assert-PrivateAcl $Path $false
            $Reader = [IO.StreamReader]::new($Path,[Text.Encoding]::UTF8,$true)
            try { $Header = $Reader.ReadLine() } finally { $Reader.Dispose() }
            if ($Header -ne '"RunId","Profile","RelativePath","Length","ModifiedUTC","IsStaging"') { throw 'Existing manifest does not have the expected schema; refusing overwrite.' }
            $Stream = [IO.FileStream]::new($Path,[IO.FileMode]::Truncate,[IO.FileAccess]::Write,[IO.FileShare]::None)
        }
        $Writer = [IO.StreamWriter]::new($Stream,[Text.UTF8Encoding]::new($true))
        if ($Index.Count -eq 0) { $Writer.WriteLine('"RunId","Profile","RelativePath","Length","ModifiedUTC","IsStaging"') }
        else {
            $Index.Values | Sort-Object RelativePath | ConvertTo-Csv -NoTypeInformation | ForEach-Object { $Writer.WriteLine($_) }
        }
        $Writer.Flush()
    } finally {
        if ($null -ne $Writer) { $Writer.Dispose() }
        elseif ($null -ne $Stream) { $Stream.Dispose() }
    }
    Assert-PrivateAcl $Path $false
    # Verify the published CSV has this run ID, expected rows and unchanged metadata.
    $ReadBack = @(Import-Csv -LiteralPath $Path -Encoding UTF8)
    if ($ReadBack.Count -ne $Index.Count) { throw 'Manifest readback row count mismatch.' }
    foreach ($Row in $ReadBack) {
        if ($Row.RunId -ne $RunId -or -not $Index.ContainsKey($Row.RelativePath)) { throw 'Manifest readback identity mismatch.' }
        $Expected = $Index[$Row.RelativePath]
        if ($Row.RelativePath -cne $Expected.RelativePath -or $Row.Profile -cne $Expected.Profile -or [long]$Row.Length -ne $Expected.Length -or $Row.ModifiedUTC -cne $Expected.ModifiedUTC -or $Row.IsStaging -cne [string]$Expected.IsStaging) { throw 'Manifest readback metadata mismatch.' }
    }
    Write-Log INFO "MANIFEST_WRITTEN Path=$Path Files=$($Index.Count) RunId=$RunId"
}
function Invoke-FinalManifestValidation {
    Write-Log INFO '---------- FINAL MANIFEST VALIDATION ----------'
    $Manifest.Status = 'ERROR'
    $SourceIndex = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $DestinationIndex = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $SourceDirs = @{}; $DestinationDirs = @{}
    foreach ($Profile in $CollectionProfiles) {
        try { $SafeProfile = Convert-ProfilePath $Profile.LocalPath }
        catch { Add-ManifestIssue 'Source' $Profile.LocalPath $_.Exception.Message; continue }
        foreach ($Spec in @(Get-CollectionSpecs $Profile)) {
            try {
                $Source = Get-CollectionSource $SafeProfile $Spec
                if ($null -eq $Source) { continue }
                Get-ManifestTree $Source (Join-FsPath $Profile.Name $Spec.Path) $true $false $Spec.FilePolicy $Spec.Recurse
            } catch { Add-ManifestIssue 'Source' (Join-FsPath $SafeProfile $Spec.Path) $_.Exception.Message }
        }
    }
    # Generated bookmark artifacts are explicit source entries, not raw browser
    # data. Inventory only the current verified HTML selected for publication.
    foreach ($Key in $BookmarkExpected.Keys) {
        $Entry = $BookmarkExpected[$Key]
        try {
            $Item = Get-FsItem $Entry.SourcePath
            Assert-Normal $Item $false
            if ((Test-UnsafeSource $Item) -or (Invoke-FileRetry { Get-FsHash $Entry.SourcePath }) -ne $Entry.HtmlSHA256) { throw 'Generated bookmark source hash changed.' }
            $SourceDirs[$Entry.Profile + '\Bookmarks'] = $true
            $SourceIndex.Add($Key,[pscustomobject][ordered]@{RunId=$RunId; Profile=$Entry.Profile; RelativePath=$Key; Length=[long]$Item.Length; ModifiedUTC=$Item.LastWriteTimeUtc.ToString('o'); IsStaging=$false})
        } catch { Add-ManifestIssue 'BookmarkSource' $Entry.SourcePath $_.Exception.Message }
    }
    # Include all files below the validated device repository, including extra
    # historical data and staging remnants. Never descend into reparse points.
    Get-ManifestTree $DeviceRoot '' $false $false
    $Manifest.SourceFiles = $SourceIndex.Count
    $Manifest.DestinationFiles = $DestinationIndex.Count
    $Stats.StageDirsRemaining = [Math]::Max($Stats.StageDirsRemaining,$Manifest.StageDirs)
    foreach ($Key in $SourceIndex.Keys) {
        $A = $SourceIndex[$Key]
        if (-not $DestinationIndex.ContainsKey($Key)) {
            $Manifest.Missing++
            Write-Log WARN "MANIFEST_MISSING Path=$Key"
            continue
        }
        $B = $DestinationIndex[$Key]
        if ($A.Length -ne $B.Length -or $A.ModifiedUTC -cne $B.ModifiedUTC -or $B.IsStaging) {
            $Manifest.Mismatched++
            Write-Log WARN "MANIFEST_MISMATCH Path=$Key SourceBytes=$($A.Length) DestinationBytes=$($B.Length) SourceUTC=$($A.ModifiedUTC) DestinationUTC=$($B.ModifiedUTC)"
        } elseif ($BookmarkExpected.ContainsKey($Key)) {
            $Entry = $BookmarkExpected[$Key]
            try {
                $Final = Join-FsPath $DeviceRoot $Key
                Assert-Normal (Get-FsItem $Final) $false
                Assert-PrivateAcl $Final $false
                $Entry.DestinationSHA256 = Invoke-FileRetry { Get-FsHash $Final }
                if ($Entry.DestinationSHA256 -ne $Entry.HtmlSHA256) { throw 'Bookmark destination SHA256 mismatch.' }
                $Entry.TransferStatus = 'VERIFIED'
                $BookmarkStats.Verified++
                $Manifest.Matched++
                Write-Log INFO "BOOKMARK_VERIFIED RelativePath=$Key SHA256=$($Entry.HtmlSHA256) Bookmarks=$($Entry.Bookmarks)"
            } catch {
                $Manifest.Mismatched++
                $Entry.TransferStatus = 'VERIFICATION_FAILED'
                Add-ManifestIssue 'BookmarkDestination' $Final $_.Exception.Message
            }
        } else { $Manifest.Matched++ }
    }
    foreach ($Key in $DestinationIndex.Keys) {
        if (-not $SourceIndex.ContainsKey($Key) -and -not $DestinationIndex[$Key].IsStaging) {
            $Manifest.DestinationOnly++
            Write-Log INFO "MANIFEST_DESTINATION_ONLY Path=$Key Reason=RetainedNonDestructiveCollection"
        }
    }
    foreach ($Key in $SourceDirs.Keys) {
        if (-not $DestinationDirs.ContainsKey($Key)) { $Manifest.MissingDirs++; Write-Log WARN "MANIFEST_DIRECTORY_MISSING Path=$Key" }
    }
    # Source CSV is local; destination CSV is published on storage in its device root.
    try {
        Assert-Normal (Get-FsItem 'C:\MME') $true
        $LocalDir = 'C:\MME\CS'
        if ($null -eq (Get-ExistingItem $LocalDir)) { New-PrivateDirectory $LocalDir }
        Assert-Normal (Get-FsItem $LocalDir) $true
        Write-PrivateManifest $SourceManifestPath $SourceIndex
        $Manifest.SourceWritten = $true
    } catch { Add-ManifestIssue 'SourceCSV' $SourceManifestPath $_.Exception.Message }
    try {
        Write-PrivateManifest $DestinationManifestPath $DestinationIndex
        $Manifest.DestinationWritten = $true
    } catch { Add-ManifestIssue 'DestinationCSV' $DestinationManifestPath $_.Exception.Message }
    $Manifest.Written = $Manifest.SourceWritten -and $Manifest.DestinationWritten
    if ($Manifest.Errors -eq 0 -and $Manifest.Missing -eq 0 -and $Manifest.Mismatched -eq 0 -and $Manifest.MissingDirs -eq 0 -and $Manifest.StageDirs -eq 0 -and $Manifest.StageFiles -eq 0 -and $Stats.StageDirsRemaining -eq 0 -and $Manifest.Written) { $Manifest.Status = 'PASS' }
    Write-Log INFO "MANIFEST_SUMMARY Status=$($Manifest.Status) SourceFiles=$($Manifest.SourceFiles) DestinationFiles=$($Manifest.DestinationFiles) Matched=$($Manifest.Matched) Missing=$($Manifest.Missing) Mismatched=$($Manifest.Mismatched) MissingDirs=$($Manifest.MissingDirs) DestinationOnly=$($Manifest.DestinationOnly) StageDirs=$($Manifest.StageDirs) StageFiles=$($Manifest.StageFiles) Errors=$($Manifest.Errors) Written=$($Manifest.Written) Verification=MetadataPlusBookmarkSHA256"
}

# Windows-only pilot: server discovery and selection are based on AD, not share names.
function Warn([string]$Message) { $script:Warnings++; Write-Log 'WARN' $Message }

try {
    New-Item -ItemType Directory -Path (Split-Path -Parent $LogPath) -Force | Out-Null
    $Mutex = [Threading.Mutex]::new($false,'Global\MME-Datamine-Endpoint-Push-Pilot')
    try { $OwnMutex = $Mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $OwnMutex = $true }
    if (-not $OwnMutex) { throw 'Another endpoint datamine collection is running.' }
    [AppContext]::SetSwitch('Switch.System.IO.UseLegacyPathHandling',$false)
    [AppContext]::SetSwitch('Switch.System.IO.BlockLongPaths',$false)
    Write-Log INFO "========== ENDPOINT PUSH SYNC START Build=$ScriptBuild =========="
    $Stage = 'ValidateExecution'
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion -lt [version]'5.1' -or -not [Environment]::Is64BitProcess) { throw '64-bit Windows PowerShell 5.1 is required.' }
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = [Security.Principal.WindowsPrincipal]::new($Identity)
    $Computer = Get-CimInstance Win32_ComputerSystem
    $OS = Get-CimInstance Win32_OperatingSystem
    Write-Log INFO "Device=$env:COMPUTERNAME Identity=$($Identity.Name) Domain=$($Computer.Domain) ProductType=$($OS.ProductType)"
    if ($OS.ProductType -ne 1) { $Token='NO_ACTION'; $StorageStatus='NotWorkstation'; throw 'Windows server is outside collection scope.' }
    if (-not $Computer.PartOfDomain) { $Token='NO_ACTION'; $StorageStatus='NotDomainJoined'; throw 'Non-domain and NAS-only sites are outside this Windows Server pilot.' }
    if ($Identity.User.Value -eq 'S-1-5-18' -or -not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $StorageStatus='InsufficientLocalPermissions'; throw 'Configure NinjaOne preferred admin credentials; elevated non-SYSTEM token required.' }
    if ($env:COMPUTERNAME -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$') { throw 'Invalid workstation name.' }
    $TrustedOwners += $Identity.User.Value
    if ($Identity.User.AccountDomainSid) { $TrustedOwners += ($Identity.User.AccountDomainSid.Value + '-512') }
    if (-not (Test-Path -LiteralPath $Robocopy -PathType Leaf)) { throw 'Robocopy unavailable.' }
    $Stage = 'DiscoverStorage'
    $DiscoveryMode = 'ADWindowsServers'
    Write-Log INFO '---------- DOMAIN SERVER DISCOVERY ----------'
    $AdServers = @{}
    $AdDcHosts = @{}
    $RootDse = $null; $Root = $null; $Searcher = $null; $Results = $null
    $StorageStatus = 'StorageNotDiscovered'
    try {
        $RootDse = [ADSI]'LDAP://RootDSE'
        $NamingContext = [string]$RootDse.defaultNamingContext.Value
        if (-not $NamingContext) { throw 'No default naming context returned.' }
        $Root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$NamingContext")
        $Searcher = New-Object System.DirectoryServices.DirectorySearcher($Root)
        $Searcher.Filter = '(&(objectCategory=computer)(operatingSystem=Windows Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
        $Searcher.PageSize = 100
        $Searcher.ServerTimeLimit = [TimeSpan]::FromSeconds(15)
        $Searcher.ClientTimeout = [TimeSpan]::FromSeconds(20)
        [void]$Searcher.PropertiesToLoad.Add('dnshostname')
        [void]$Searcher.PropertiesToLoad.Add('userAccountControl')
        $Results = $Searcher.FindAll()
        foreach ($Entry in $Results) {
            if (-not $Entry.Properties['dnshostname'].Count) { continue }
            $Name = ([string]$Entry.Properties['dnshostname'][0]).Trim().TrimEnd('.').ToLowerInvariant()
            if (-not $Name -or $Name.Length -gt 253 -or $Name -notmatch '^[a-z0-9][a-z0-9.-]+$' -or $Name -match '\.\.' -or $Name.Split('.')[0] -ieq $env:COMPUTERNAME) {
                throw 'Unexpected Windows server DNS name in AD.'
            }
            if (-not $Entry.Properties['useraccountcontrol'].Count) { throw "AD server role not readable. Host=$Name" }
            $Uac = [long]$Entry.Properties['useraccountcontrol'][0]
            $AdServers[$Name] = $true
            # SERVER_TRUST_ACCOUNT (8192) identifies a writable Windows DC.
            # PARTIAL_SECRETS_ACCOUNT (67108864) identifies read-only DCs.
            $IsDc = (($Uac -band 8192) -ne 0) -and (($Uac -band 67108864) -eq 0)
            if ($IsDc) { $AdDcHosts[$Name] = $true }
            Write-Log INFO "AD_SERVER Host=$Name WritableDC=$IsDc"
        }
    } finally {
        if ($Results) { $Results.Dispose() }
        if ($Searcher) { $Searcher.Dispose() }
        if ($Root) { $Root.Dispose() }
        if ($RootDse) { $RootDse.Dispose() }
    }
    $ADServerCount = $AdServers.Count
    $ADDCCount = $AdDcHosts.Count
    if (-not $ADServerCount) { throw 'No eligible Windows servers discovered in AD. Verify domain connectivity and preferred credentials.' }
    $Stage = 'ResolveStorageHost'
    if ($ADServerCount -eq 1) {
        $Target = @($AdServers.Keys)[0]
        $ServerSelection = 'SingleWindowsServer'
    } elseif ($ADDCCount -eq 1) {
        $Target = @($AdDcHosts.Keys)[0]
        $ServerSelection = 'DomainController'
    } elseif ($ADDCCount -gt 1) {
        # Do not direct data to an arbitrary DC in another physical office.
        # Prefer the one writable DC in the endpoint's AD site, if unique.
        $StorageStatus = 'AmbiguousRepository'
        $SiteObject = $null; $DomainObject = $null; $SiteControllers = $null
        $LocalDcHosts = @{}
        try {
            $SiteObject = [System.DirectoryServices.ActiveDirectory.ActiveDirectorySite]::GetComputerSite()
            $DomainObject = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
            $SiteControllers = $DomainObject.FindAllDomainControllers($SiteObject.Name)
            foreach ($Dc in $SiteControllers) {
                $DcName = ([string]$Dc.Name).TrimEnd('.').ToLowerInvariant()
                if ($AdDcHosts.ContainsKey($DcName)) { $LocalDcHosts[$DcName] = $true }
            }
            Write-Log INFO "AD_SITE_DC Site=$($SiteObject.Name) Candidates=$(@($LocalDcHosts.Keys | Sort-Object) -join ';')"
        } finally {
            if ($null -ne $SiteControllers) { foreach ($Dc in $SiteControllers) { if ($null -ne $Dc) { $Dc.Dispose() } } }
            if ($null -ne $DomainObject) { $DomainObject.Dispose() }
            if ($null -ne $SiteObject) { $SiteObject.Dispose() }
        }
        if ($LocalDcHosts.Count -ne 1) { throw 'Multiple writable domain controllers; no unique writable DC in the local AD site. No repository selected.' }
        $Target = @($LocalDcHosts.Keys)[0]
        $ServerSelection = 'LocalSiteDomainController'
    } else {
        $StorageStatus = 'AmbiguousRepository'
        throw 'Multiple Windows servers but no writable domain controller identified. No repository selected.'
    }
    Write-Log INFO "AD_SERVER_SELECTED Host=$Target Reason=$ServerSelection Servers=$ADServerCount WritableDCs=$ADDCCount"

    $Stage = 'ValidateRepository'
    $RepositoryMode = 'WindowsAdminShare'
    $StorageStatus = 'RepositoryNotVerified'
    $AdminRoot = "\\$Target\C$"
    $MMeRoot = Join-FsPath $AdminRoot 'MME'
    $Repository = Join-FsPath $MMeRoot 'Datamines'
    $ProbePath = $AdminRoot
    Write-Log INFO "WINDOWS_REPOSITORY_SELECTED Repository=$Repository Reason=$ServerSelection"
    $ProbeJob = $null
    try {
        $ProbeJob = Start-Job -ArgumentList $ProbePath -ScriptBlock {
            param($Path)
            try {
                # Validate read access to the existing C$ administrative share
                # by enumeration; bare SMB shares may not expose file attributes.
                $E = [IO.Directory]::EnumerateFileSystemEntries($Path).GetEnumerator()
                try { [void]$E.MoveNext() } finally { $E.Dispose() }
                [pscustomobject]@{Readable=$true; Code=0; Reason='Readable'}
            } catch {
                $E=$_.Exception
                while ($E.InnerException) { $E=$E.InnerException }
                [pscustomobject]@{Readable=$false; Code=($E.HResult -band 65535); Reason=$E.Message}
            }
        }
        if (-not (Wait-Job $ProbeJob -Timeout 20)) { $StorageStatus='StorageUnreachable'; throw "SMB repository probe timed out. Path=$ProbePath" }
        $RepoProbe = Receive-Job $ProbeJob -ErrorAction Stop
        if ($null -eq $RepoProbe -or $null -eq $RepoProbe.Readable -or $null -eq $RepoProbe.Code) { throw 'Unexpected repository probe response.' }
        Write-Log INFO "REPOSITORY_READ_PROBE Path=$ProbePath Code=$($RepoProbe.Code) Reason=$($RepoProbe.Reason)"
    } finally { if ($ProbeJob) { Remove-Job $ProbeJob -Force -ErrorAction SilentlyContinue } }
    if (-not $RepoProbe.Readable) {
        $StorageStatus = switch ($RepoProbe.Code) { {$_ -in @(86,1326,1330,1331,1909,1219)} {'AuthenticationFailed'} {$_ -in @(5,65)} {'RepositoryAccessDenied'} {$_ -in @(2,3,67)} {'RepositoryNotFound'} {$_ -in @(53,64,121,1231,1232)} {'StorageUnreachable'} default {'RepositoryNotVerified'} }
        throw "SMB repository validation failed. Verify share configuration and preferred credentials. Path=$ProbePath Win32=$($RepoProbe.Code) Reason=$($RepoProbe.Reason)"
    }
    $Stage = 'EnsureWindowsRepository'
    $StorageStatus = 'RepositoryParentNotVerified'
    # Existing C:\MME is never re-permissioned. Only missing directories
    # may be created, and only using the established restrictive ACL.
    $ParentItem = Get-ExistingItem $MMeRoot
    if ($null -eq $ParentItem) {
        $StorageStatus = 'RepositoryParentNotWritable'
        Ensure-PrivateDirectory $MMeRoot
        $RepositoryParentCreated = $true
        Write-Log INFO "REPOSITORY_PARENT_CREATED Path=$MMeRoot AclMode=$RepositoryAclMode"
        $ParentItem = Get-FsItem $MMeRoot
    }
    Assert-Normal $ParentItem $true
    if (Test-UnsafeSource $ParentItem) { throw 'Unsafe Windows repository parent.' }
    $StorageStatus = 'RepositoryNotWritable'
    $RepositoryItem = Get-ExistingItem $Repository
    if ($null -eq $RepositoryItem) {
        Ensure-PrivateDirectory $Repository
        $RepositoryCreated = $true
        Write-Log INFO "REPOSITORY_CREATED Path=$Repository AclMode=$RepositoryAclMode"
    } else {
        $StorageStatus = 'RepositoryAclNotVerified'
        Assert-Normal $RepositoryItem $true
        if (Test-UnsafeSource $RepositoryItem) { throw 'Unsafe Windows repository root.' }
        Assert-PrivateAcl $Repository $true
        Write-Log INFO "REPOSITORY_EXISTS Path=$Repository AclMode=$RepositoryAclMode"
    }
    $StorageStatus='RepositoryAclNotVerified'
    $RepositoryItem = Get-FsItem $Repository
    Assert-Normal $RepositoryItem $true
    if (Test-UnsafeSource $RepositoryItem) { throw 'Unsafe repository root.' }
    Assert-PrivateAcl $Repository $true
    # Repository selection/creation is complete. No share or existing ACL changes.
    if (-not ('MME.EndpointDiskSpace' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace MME {
    public static class EndpointDiskSpace {
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetDiskFreeSpaceExW(string path, out ulong available, out ulong total, out ulong totalFree);
    }
}
"@
    }
    $StorageStatus='RepositorySpaceNotVerified'
    $Free = Get-RepositoryFreeBytes
    if ($Free -lt 1GB) { throw 'Destination has less than 1 GiB free.' }
    Write-Log INFO "REPOSITORY_VALIDATED Path=$Repository FreeBytes=$Free"
    $DeviceRoot = Join-FsPath $Repository ($env:COMPUTERNAME.ToUpperInvariant())
    $DestinationManifestPath = Join-FsPath $DeviceRoot $DestinationManifestName
    $BookmarkRemoteManifestPath = Join-FsPath $DeviceRoot $BookmarkManifestName
    $StorageStatus='RepositoryNotWritable'
    Ensure-PrivateDirectory $DeviceRoot
    # Prove create/read/delete in a unique private staging directory before accessing user files.
    $Stage = 'ValidateWrite'
    $ProbeDir = Join-FsPath $DeviceRoot ('.s-probe-' + [guid]::NewGuid().ToString('N').Substring(0,12))
    $ProbeCreated = $false
    try {
        if ($null -ne (Get-ExistingItem $ProbeDir)) { throw 'Unexpected probe collision.' }
        New-PrivateDirectory $ProbeDir
        $ProbeCreated = $true
        Assert-PrivateAcl $ProbeDir $true
        $ProbeFile = Join-FsPath $ProbeDir 'probe.txt'
        [IO.File]::WriteAllText($ProbeFile,$RunId,$LogEncoding)
        if ([IO.File]::ReadAllText($ProbeFile,$LogEncoding) -ne $RunId) { throw 'Probe readback mismatch.' }
        Assert-PrivateAcl $ProbeFile $false
        $ProbeNew = Join-FsPath $ProbeDir 'new.txt'
        $ProbeBackup = Join-FsPath $ProbeDir 'previous.txt'
        [IO.File]::WriteAllText($ProbeNew,($RunId+'-updated'),$LogEncoding)
        Assert-PrivateAcl $ProbeNew $false
        [IO.File]::Replace($ProbeNew,$ProbeFile,$ProbeBackup)
        if ([IO.File]::ReadAllText($ProbeFile,$LogEncoding) -ne ($RunId+'-updated') -or [IO.File]::ReadAllText($ProbeBackup,$LogEncoding) -ne $RunId) { throw 'SMB replacement probe failed verification.' }
        Remove-StageFile $ProbeBackup
        Remove-StageFile $ProbeFile
        Remove-EmptyStageDirectory $ProbeDir
        $ProbeCreated = $false
        $StorageStatus='Verified'
        Write-Log INFO "WRITE_PROBE_OK Repository=$Repository ReplaceVerified=True AclMode=$RepositoryAclMode"
    } finally {
        if ($ProbeCreated) {
            try {
                Assert-Normal (Get-FsItem $ProbeDir) $true
                foreach ($ProbeName in @('probe.txt','new.txt','previous.txt')) { $ProbeFile = Join-FsPath $ProbeDir $ProbeName; if ($null -ne (Get-ExistingItem $ProbeFile)) { Remove-StageFile $ProbeFile } }
                Remove-EmptyStageDirectory $ProbeDir
            } catch { $Stats.CleanupFailed++; Write-Log WARN "PROBE_CLEANUP_FAILED Path=$ProbeDir Reason=$($_.Exception.Message)" }
        }
    }
    $Stage = 'InventoryProfiles'
    $Eligible = @()
    foreach ($Profile in @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop)) {
        $Sid = [string]$Profile.SID
        $LocalPath = [string]$Profile.LocalPath
        $Leaf = $LocalPath.TrimEnd('\').Split('\')[-1]
        if ($Profile.Special -or $Sid -match '-500$' -or $Sid -notmatch '^S-1-(5-21|12-1)-' -or $Leaf -match '^(Administrator|Default|Default User|DefaultUser0|Public|All Users|systemprofile|LocalService|NetworkService|WDAGUtilityAccount|TEMP)(\..*)?$') {
            Write-Log INFO "PROFILE_EXCLUDED Path=$LocalPath SID=$Sid Reason=SpecialAdministratorOrUnsupportedSID"; continue
        }
        if ([string]::IsNullOrWhiteSpace($Leaf) -or $Leaf -in @('.','..') -or $Leaf -match '[<>:"/\\|?*]') { Record-Issue 'ProfileInventory' $LocalPath 'Invalid profile path'; continue }
        try { $LocalPath = Convert-ProfilePath $LocalPath }
        catch { Record-Issue 'ProfileInventory' $LocalPath $_.Exception.Message; continue }
        if ($Leaf -in @($DestinationManifestName,$BookmarkManifestName)) { Record-Issue 'ProfileInventory' $LocalPath 'Reserved destination manifest name collision'; continue }
        $Eligible += [pscustomobject]@{Name=$Leaf; LocalPath=$LocalPath; SID=$Sid; IsPublic=$false}
        Write-Log INFO "PROFILE_INCLUDED Path=$LocalPath SID=$Sid DestinationName=$Leaf"
    }
    $Stats.Profiles = $Eligible.Count
    if (@($Eligible | Group-Object Name | Where-Object Count -gt 1).Count) { throw 'Duplicate destination profile names; no source files copied.' }
    if (-not $Eligible.Count) { throw 'No eligible registered local profiles.' }
    $CollectionProfiles = @($Eligible)
    try {
        if ([string]::IsNullOrWhiteSpace($env:PUBLIC)) { throw 'PUBLIC environment path unavailable.' }
        $PublicPath = [string]$env:PUBLIC
        if ($PublicPath -notmatch '^[A-Za-z]:\\[^:]+$' -or $PublicPath -match '(^|\\)\.\.?(\\|$)') { throw 'Unsupported or non-local Public path.' }
        if ($null -eq (Get-ExistingItem $PublicPath)) {
            Write-Log INFO "PUBLIC_NOT_PRESENT Path=$PublicPath"
        } else {
            $PublicPath = Convert-ProfilePath $PublicPath
            if (@($Eligible | Where-Object { $_.LocalPath -eq $PublicPath }).Count) { throw 'Public path overlaps an eligible user profile.' }
            $CollectionProfiles += [pscustomobject]@{Name='Public'; LocalPath=$PublicPath; SID='Shared'; IsPublic=$true}
            Write-Log INFO "PUBLIC_INCLUDED Path=$PublicPath DestinationName=Public"
        }
    } catch { Record-Issue 'PublicInventory' ([string]$env:PUBLIC) $_.Exception.Message }
    $Stage = 'IncrementalSync'
    Write-Log INFO 'Only approved default local target paths are considered. Optional absent folders are normal. Selected Office AppData files only; no Outlook profile registry, authentication or OST cache collection. Redirected known folders are out of scope. Bookmark-only browser collection follows folder sync; browser password exports are manual only.'
    foreach ($Profile in $CollectionProfiles) {
        Write-Log INFO "PROFILE_START Profile=$($Profile.Name) SID=$($Profile.SID) Path=$($Profile.LocalPath)"
        $BeforeProfile = $Stats.Clone()
        if (-not $Profile.IsPublic) {
            $ChromePath = Join-FsPath $Profile.LocalPath 'AppData\Local\Google\Chrome\User Data'
            try {
                # Metadata only: never read browser databases or export passwords.
                $ChromeItem = Get-ExistingItem $ChromePath
                if ($null -ne $ChromeItem -and $ChromeItem.PSIsContainer) { $ChromeProfiles++; Write-Log INFO "CHROME Profile=$($Profile.Name) ManualPasswordExportRequired=True" }
                else { Write-Log INFO "CHROME Profile=$($Profile.Name) StandardProfileDataNotDetected=True" }
            } catch { Warn "CHROME Profile=$($Profile.Name) DetectionNotVerified Reason=$($_.Exception.Message)" }
        }
        $UserRoot = Join-FsPath $DeviceRoot $Profile.Name
        $Specs = @(Get-CollectionSpecs $Profile)
        try { Ensure-PrivateDirectory $UserRoot }
        catch { foreach ($Spec in $Specs) { Record-Issue "$env:COMPUTERNAME\$($Profile.Name)\$($Spec.Path)" $UserRoot $_.Exception.Message }; Write-Log WARN "PROFILE_SUMMARY Profile=$($Profile.Name) SID=$($Profile.SID) Status=DestinationUnavailable Failed=$($Stats.Failed-$BeforeProfile.Failed)"; continue }
        foreach ($Spec in $Specs) {
            $Label = "$env:COMPUTERNAME\$($Profile.Name)\$($Spec.Path)"
            try {
                $Source = Get-CollectionSource $Profile.LocalPath $Spec
                if ($null -eq $Source) { Write-Log INFO "OPTIONAL_TARGET_NOT_PRESENT Target=$Label"; continue }
            } catch { Record-Issue $Label (Join-FsPath $Profile.LocalPath $Spec.Path) $_.Exception.Message; continue }
            $Destination = Join-FsPath $UserRoot $Spec.Path
            $Stats.Folders++
            $BeforeNew=$Stats.New; $BeforeUpdated=$Stats.Updated; $BeforeLocked=$Stats.Locked; $BeforeCopied=$Stats.Copied; $BeforeSkipped=$Stats.Skipped; $BeforeFailed=$Stats.Failed; $BeforeExcluded=$Stats.Excluded; $BeforeMissing=$Stats.Missing; $BeforeCleanup=$Stats.CleanupFailed
            Write-Log INFO "TARGET_START Target=$Label Source=$Source Destination=$Destination FilePolicy=$($Spec.FilePolicy)"
            try {
                Ensure-CollectionParents $UserRoot $Spec
                Sync-Directory $Source $Destination $Label $Spec.FilePolicy $Spec.Recurse
            } catch { Record-Issue $Label $Source $_.Exception.Message }
            Write-Log INFO "TARGET_SUMMARY Target=$Label Copied=$($Stats.Copied-$BeforeCopied) New=$($Stats.New-$BeforeNew) Updated=$($Stats.Updated-$BeforeUpdated) Locks=$($Stats.Locked-$BeforeLocked) Unchanged=$($Stats.Skipped-$BeforeSkipped) Failed=$($Stats.Failed-$BeforeFailed) Excluded=$($Stats.Excluded-$BeforeExcluded) Missing=$($Stats.Missing-$BeforeMissing) CleanupFailed=$($Stats.CleanupFailed-$BeforeCleanup)"
        }
        $ProfileStatus = if ($Stats.Failed -gt $BeforeProfile.Failed -or $Stats.CleanupFailed -gt $BeforeProfile.CleanupFailed -or $Stats.Excluded -gt $BeforeProfile.Excluded) { 'Partial' } elseif ($Stats.Missing -gt $BeforeProfile.Missing) { 'CompleteWithMissingFolders' } else { 'Complete' }
        Write-Log INFO "PROFILE_SUMMARY Profile=$($Profile.Name) SID=$($Profile.SID) Status=$ProfileStatus New=$($Stats.New-$BeforeProfile.New) Updated=$($Stats.Updated-$BeforeProfile.Updated) Unchanged=$($Stats.Skipped-$BeforeProfile.Skipped) Failed=$($Stats.Failed-$BeforeProfile.Failed) Locks=$($Stats.Locked-$BeforeProfile.Locked) MissingFolders=$($Stats.Missing-$BeforeProfile.Missing) Excluded=$($Stats.Excluded-$BeforeProfile.Excluded) CreatedDirs=$($Stats.Dirs-$BeforeProfile.Dirs) CleanupFailed=$($Stats.CleanupFailed-$BeforeProfile.CleanupFailed) Bytes=$($Stats.Bytes-$BeforeProfile.Bytes)"
    }
    $Stage = 'BookmarkCollection'
    try { Invoke-BookmarkSync }
    catch {
        $BookmarkStats.Status = 'ERROR'
        $BookmarkStats.Failed++
        Record-Issue 'Bookmarks' $BookmarkWorkRoot $_.Exception.Message
    }
    $Stage = 'StagingCleanup'
    Write-Log INFO '---------- STAGING CLEANUP ----------'
    Report-RemainingStages
    $Stage = 'FinalManifestValidation'
    Invoke-FinalManifestValidation
    $Stage = 'BookmarkAudit'
    Complete-BookmarkAudit
    $Stage = 'BookmarkCleanup'
    Clear-BookmarkWork
    $Stage = 'Summary'

    if ($Manifest.Status -ne 'PASS' -or $BookmarkStats.Status -ne 'PASS' -or $Stats.Failed -gt 0 -or $Stats.Excluded -gt 0 -or $Stats.CleanupFailed -gt 0 -or $Stats.StageDirsRemaining -gt 0) { $Token='ERROR'; $Summary='Status=PartialOrIncomplete; inspect affected targets in log.' }
    elseif ($Stats.Copied -gt 0 -or $Stats.Dirs -gt 0) { $Token='RESULT'; $Summary='Status=Verified; eligible local files synchronized.' }
    else { $Token='NO_ACTION'; $Summary='Status=AlreadySynchronized; no eligible file differences.' }
} catch {
    if ($StorageStatus -eq 'NotWorkstation') { $Token='NO_ACTION'; $Summary='Status=NotWorkstation' }
    elseif ($StorageStatus -eq 'NotDomainJoined') { $Token='NO_ACTION'; $Summary='Status=NonDomainOutOfScope; NAS deferred.' }
    else { $Token='ERROR'; $Summary="Stage=$Stage Reason=$($_.Exception.Message)" }
    try { if ($Token -eq 'NO_ACTION') { Write-Log INFO $Summary } else { Write-Log ERROR $Summary } } catch { }
}
if ($BookmarkWorkOwned) {
    Clear-BookmarkWork
    if ($BookmarkStats.CleanupFailed) { $Token='ERROR'; $Summary += ' BookmarkCleanupFailed=True' }
}
$Summary = "Endpoint Push Sync Device=$env:COMPUTERNAME Host=$Target Repository=$Repository StorageStatus=$StorageStatus DiscoveryMode=$DiscoveryMode ADServers=$ADServerCount ADDCs=$ADDCCount ServerSelection=$ServerSelection AclMode=$RepositoryAclMode RepositoryMode=$RepositoryMode RepositoryCreated=$RepositoryCreated RepositoryParentCreated=$RepositoryParentCreated Warnings=$Warnings Profiles=$($Stats.Profiles) Folders=$($Stats.Folders) CreatedDirs=$($Stats.Dirs) FilesCopied=$($Stats.Copied) FilesNew=$($Stats.New) FilesUpdated=$($Stats.Updated) FilesUnchanged=$($Stats.Skipped) FailedItems=$($Stats.Failed) CleanupFailed=$($Stats.CleanupFailed) StageDirsRemaining=$($Stats.StageDirsRemaining) SharingViolations=$($Stats.Locked) MissingFolders=$($Stats.Missing) ExcludedItems=$($Stats.Excluded) ExpectedLinkSkips=$($Stats.ExpectedSkips) BytesCopied=$($Stats.Bytes) AffectedFolders=$(@($Affected.Keys | Sort-Object) -join ';') ManifestStatus=$($Manifest.Status) ManifestsWritten=$($Manifest.Written) SourceManifestWritten=$($Manifest.SourceWritten) DestinationManifestWritten=$($Manifest.DestinationWritten) ManifestSourceFiles=$($Manifest.SourceFiles) ManifestDestinationFiles=$($Manifest.DestinationFiles) ManifestMatched=$($Manifest.Matched) ManifestMissing=$($Manifest.Missing) ManifestMismatched=$($Manifest.Mismatched) ManifestMissingDirs=$($Manifest.MissingDirs) ManifestDestinationOnly=$($Manifest.DestinationOnly) ManifestStageFiles=$($Manifest.StageFiles) ManifestErrors=$($Manifest.Errors) ManifestRunId=$RunId SourceManifest=$SourceManifestPath DestinationManifest=$DestinationManifestPath ChromeProfilesDetected=$ChromeProfiles ChromePasswords=MANUAL_EXPORT_IF_APPLICABLE BrowserPasswords=MANUAL_EXPORT_IF_APPLICABLE BookmarkStatus=$($BookmarkStats.Status) BookmarkBrowserProfiles=$($BookmarkStats.BrowserProfiles) BookmarkHTMLFiles=$($BookmarkStats.Exported) Bookmarks=$($BookmarkStats.Links) BookmarkNew=$($BookmarkStats.New) BookmarkUpdated=$($BookmarkStats.Updated) BookmarkUnchanged=$($BookmarkStats.Unchanged) BookmarkVerified=$($BookmarkStats.Verified) BookmarkMissingStores=$($BookmarkStats.NoFile) BookmarkManualExport=$($BookmarkStats.Manual) BookmarkPartial=$($BookmarkStats.Partial) BookmarkFailed=$($BookmarkStats.Failed) BookmarkWarnings=$($BookmarkStats.Warnings) BookmarkCleanupFailed=$($BookmarkStats.CleanupFailed) BookmarkSourceManifestWritten=$($BookmarkStats.SourceWritten) BookmarkDestinationManifestWritten=$($BookmarkStats.DestinationWritten) BookmarkSourceManifest=$BookmarkLocalManifestPath BookmarkDestinationManifest=$BookmarkRemoteManifestPath $Summary Log=$LogPath"
$Summary = ($Summary -replace '[\r\n|]+',' ').Trim()
try {
    Flush-Log -Force
    if ($LogRecovered) { $Summary += " LogWriteRetryErrors=$LogRecovered" }
    Write-Log INFO '---------- COLLECTION SUMMARY ----------'
    Write-Log INFO "$Token | $Summary"
    Write-Log INFO '========== ENDPOINT PUSH SYNC END =========='
    Flush-Log -Force
    if ($LogQueue.Count) {
        $Token = 'ERROR'
        $LogRecoveryPath = Join-Path (Split-Path -Parent $LogPath) ("Datamine_Sync_Recovery_$RunId.log")
        $Summary += " LoggingFailure=True RecoveryLog=$LogRecoveryPath"
        $LogQueue.Enqueue("$Token | $Summary")
        [IO.File]::WriteAllLines($LogRecoveryPath,$LogQueue.ToArray(),$LogEncoding)
        $LogQueue.Clear()
    }
} catch {
    $Token='ERROR'
    $Summary += ' LoggingFailure=True RecoveryWriteFailed=True'
} finally {
    if ($OwnMutex -and $null -ne $Mutex) { try { $Mutex.ReleaseMutex() } catch { $Token='ERROR'; $Summary += ' MutexReleaseFailed=True' } }
    if ($null -ne $Mutex) { $Mutex.Dispose() }
}
Write-Output "$Token | $Summary"
exit 0

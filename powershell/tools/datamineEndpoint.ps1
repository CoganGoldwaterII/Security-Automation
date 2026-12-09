# ============================================================================
# NAME: AUTOMATION - Datamine Endpoint Push Sync
# AUTHORED BY: Cogan Goldwater
# TYPE: Remediation / Scheduled Incremental Synchronization
# SCOPE: NinjaOne-selected Windows workstations; domain or workgroup; SMB storage
# VARIABLES: $AdditionalRepositoryAdminSids (optional approved storage admin SIDs)
# OUTPUT TOKENS: RESULT, NO_ACTION, ERROR
# CUSTOM FIELDS: None
# LOGGING PATH: C:\MME\AutoLogs\Datamine_Sync.log
# DESCRIPTION: Discover practice SMB storage from configured connections and
#              share names. Validate a unique restricted repository and write
#              access; collect approved local profile folders incrementally.
#              Retain v3 verified copy and cleanup behavior. No source changes,
#              credential extraction, network provisioning or scheduled tasks.
#              Write source CSV locally and destination CSV to the device's
#              remote repository. Report Chrome manual export requirement only.
#              Windows/NAS ACL and file operation compatibility must be verified.
#              Always exits 0; no NinjaOne custom fields.
# ============================================================================

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ScriptBuild = '2026.12.07-endpoint-v4'
$LogPath = 'C:\MME\AutoLogs\Datamine_Sync.log'
$RunId = [guid]::NewGuid().ToString('N')
# Optional explicitly approved remote administrator SIDs, never passwords.
# Leave empty for St. Clair; do not add broad principals (Everyone/Users).
$AdditionalRepositoryAdminSids = @()
$RepositoryAclMode = 'StrictWindows'
$RepositoryAllowedSids = @()
$StorageStatus = 'NotTested'
$ChromeProfiles = 0
$DestinationManifestName = 'Datamine_Destination_Manifest.csv'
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
$Targets = @('Desktop','Documents','Downloads','Pictures')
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
function Sync-Directory([string]$Source,[string]$Destination,[string]$Label) {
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
        if ($Item.PSIsContainer -and ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $Label.EndsWith('\Documents',[StringComparison]::OrdinalIgnoreCase) -and $Item.Name -in @('My Music','My Pictures','My Videos')) {
            $Stats.ExpectedSkips++
            Write-Log INFO "COMPATIBILITY_LINK_SKIPPED Target=$Label Path=$($Item.FullName)"
            continue
        }
        if (Test-UnsafeSource $Item) { Record-Excluded $Label $Item.FullName 'Reparse, offline or encrypted item'; continue }
        if ($Item.PSIsContainer) {
            Sync-Directory $Item.FullName (Join-FsPath $Destination $Item.Name) $Label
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
# FINAL METADATA MANIFESTS (read-only inventory of source and repository)
# ============================================================================
function Add-ManifestIssue([string]$Side,[string]$Path,[string]$Reason) {
    $Manifest.Errors++
    Write-Log WARN "MANIFEST_ERROR Side=$Side Path=$Path Reason=$Reason"
}
function Get-ManifestTree([string]$Path,[string]$Relative,[bool]$IsSource,[bool]$InStage) {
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
        if (-not $IsSource -and -not $Relative -and $Child.Name -ieq $DestinationManifestName) {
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
        if (Test-UnsafeSource $Child) {
            if ($IsSource) { Write-Log INFO "MANIFEST_SOURCE_SKIPPED Path=$($Child.FullName) Reason=ReparseOfflineOrEncrypted" }
            else { Add-ManifestIssue $Side $Child.FullName 'Unsafe destination item; not inventoried.' }
            continue
        }
        if ($Child.PSIsContainer) {
            Get-ManifestTree $Child.FullName $ChildRelative $IsSource $ChildStage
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
    foreach ($Profile in $Eligible) {
        try { $SafeProfile = Convert-ProfilePath $Profile.LocalPath }
        catch { Add-ManifestIssue 'Source' $Profile.LocalPath $_.Exception.Message; continue }
        foreach ($Folder in $Targets) {
            Get-ManifestTree (Join-FsPath $SafeProfile $Folder) (Join-FsPath $Profile.Name $Folder) $true $false
        }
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
    Write-Log INFO "MANIFEST_SUMMARY Status=$($Manifest.Status) SourceFiles=$($Manifest.SourceFiles) DestinationFiles=$($Manifest.DestinationFiles) Matched=$($Manifest.Matched) Missing=$($Manifest.Missing) Mismatched=$($Manifest.Mismatched) MissingDirs=$($Manifest.MissingDirs) DestinationOnly=$($Manifest.DestinationOnly) StageDirs=$($Manifest.StageDirs) StageFiles=$($Manifest.StageFiles) Errors=$($Manifest.Errors) Written=$($Manifest.Written) Verification=MetadataOnly"
}

$Pattern = '(?i)^(?:practice[\s_-]*doc(?:s|uments)?|p[\s_-]*docs)\$?$'
$HostsFound = @{}
$AdHosts = @{}
$ConnectionHosts = @{}
$NetViewCodes = @{}
$SharesFound = @{}
function Warn([string]$Message) { $script:Warnings++; Write-Log 'WARN' $Message }
function Add-Host([string]$Name, [string]$Via) {
    if ([string]::IsNullOrWhiteSpace($Name)) { return }
    $Name = $Name.Trim().TrimStart('\')
    if ($Name -in @('.', 'localhost', $env:COMPUTERNAME) -or $Name.Split('.')[0] -ieq $env:COMPUTERNAME -or $Name -match '[\s\\/<>|?*]') { return }
    if ($Via -eq 'AD-WindowsServer') { $AdHosts[$Name] = $true }
    elseif ($Via -ne 'NetView') { $ConnectionHosts[$Name] = $true }
    if (-not $HostsFound.ContainsKey($Name)) { $HostsFound[$Name] = $Via; Write-Log 'INFO' "Candidate=$Name Via=$Via" }
}
function Add-Share([string]$Path, [string]$Via) {
    if ($Path -notmatch '^\\\\([^\\]+)\\([^\\]+)') { return }
    $Server = $Matches[1]; $Share = $Matches[2]
    Add-Host $Server $Via
    if (-not $HostsFound.ContainsKey($Server)) { return }
    if ($Share -match $Pattern -or $Share -ieq 'Datamines') {
        $Root = "\\$Server\$Share"
        if (-not $SharesFound.ContainsKey($Root)) { $SharesFound[$Root] = $Via; Write-Log 'INFO' "ShareMatch=$Root Via=$Via" }
    }
}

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
    if ($Identity.User.Value -eq 'S-1-5-18' -or -not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $StorageStatus='InsufficientLocalPermissions'; throw 'Configure NinjaOne preferred admin credentials; elevated non-SYSTEM token required.' }
    if ($env:COMPUTERNAME -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$') { throw 'Invalid workstation name.' }
    $TrustedOwners += $Identity.User.Value
    if ($Identity.User.AccountDomainSid) { $TrustedOwners += ($Identity.User.AccountDomainSid.Value + '-512') }
    if (-not (Test-Path -LiteralPath $Robocopy -PathType Leaf)) { throw 'Robocopy unavailable.' }
    $Stage = 'DiscoverStorage'
    Write-Log 'INFO' '---------- SMB CONNECTIONS AND MAPPINGS ----------'
    try { Get-SmbConnection -ErrorAction Stop | ForEach-Object { Add-Share ('\\{0}\{1}' -f $_.ServerName,$_.ShareName) 'SMBConnection' } } catch { Warn "Get-SmbConnection: $($_.Exception.Message)" }
    try { Get-SmbMapping -ErrorAction Stop | ForEach-Object { Add-Share $_.RemotePath 'SMBMapping' } } catch { Warn "Get-SmbMapping: $($_.Exception.Message)" }
    Write-Log 'INFO' '---------- LOADED USER DRIVE MAPPINGS ----------'
    foreach ($Hive in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-(?:5-21-\d+-\d+-\d+-\d+|12-1-\d+-\d+-\d+-\d+)$' })) {
        $NetworkKey = "$($Hive.PSPath)\Network"
        try {
            if (Test-Path -LiteralPath $NetworkKey -ErrorAction Stop) {
                foreach ($Drive in @(Get-ChildItem -LiteralPath $NetworkKey -ErrorAction Stop)) {
                    $Remote = (Get-ItemProperty -LiteralPath $Drive.PSPath -Name RemotePath -ErrorAction Stop).RemotePath
                    Add-Share $Remote 'LoadedUserRegistry'
                }
            }
        } catch { Warn "User mapping enumeration SID=$($Hive.PSChildName): $($_.Exception.Message)" }
    }
    Write-Log 'INFO' '---------- DOMAIN SERVER DISCOVERY ----------'
    if ($Computer.PartOfDomain) {
        $Root = $null; $Searcher = $null; $Results = $null; $RootDse = $null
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
            $Results = $Searcher.FindAll()
            foreach ($Entry in $Results) { if ($Entry.Properties['dnshostname'].Count) { Add-Host ([string]$Entry.Properties['dnshostname'][0]) 'AD-WindowsServer' } }
        } catch { Warn "AD enumeration: $($_.Exception.Message)" }
        finally { if ($Results) { $Results.Dispose() }; if ($Searcher) { $Searcher.Dispose() }; if ($Root) { $Root.Dispose() }; if ($RootDse) { $RootDse.Dispose() } }
    } else { Write-Log 'INFO' 'Workgroup or non-AD endpoint; LDAP skipped.' }
    Write-Log 'INFO' '---------- CANDIDATE SHARE ENUMERATION ----------'
    if (-not $ConnectionHosts.Count) { $StorageStatus='StorageNotDiscovered'; throw 'No configured SMB connections or loaded user mappings. Configure practice network shares and NinjaOne preferred credentials.' }
    foreach ($Server in @($ConnectionHosts.Keys | Sort-Object)) {
        # Only observed connection/mapping hosts; never scan the network.
        $Job = $null
        try {
            $Job = Start-Job -ArgumentList $Server -ScriptBlock { param($Target) $ErrorActionPreference='Continue'; $Lines = @(& net.exe view "\\$Target" /all 2>&1 | ForEach-Object { $_.ToString() }); [pscustomobject]@{ Code=$LASTEXITCODE; Lines=$Lines } }
            if (-not (Wait-Job -Job $Job -Timeout 20)) { Warn "Share enumeration timeout Host=$Server"; continue }
            $View = Receive-Job -Job $Job -ErrorAction Stop
            $NetViewCodes[$Server] = $View.Code
            Write-Log 'INFO' "Host=$Server NetViewExit=$($View.Code)"
            foreach ($Line in $View.Lines) {
                Write-Log 'INFO' "NET VIEW $Server | $Line"
                if ($Line -match '^\s*(.+?)\s{2,}Disk(?:\s|$)') { Add-Share ("\\$Server\" + $Matches[1].Trim()) 'NetView' }
            }
            if ($View.Code -ne 0) { Warn "Share enumeration failed Host=$Server Exit=$($View.Code)" }
        } catch { Warn "Share enumeration Host=$Server : $($_.Exception.Message)" }
        finally { if ($Job) { Remove-Job -Job $Job -Force -ErrorAction SilentlyContinue } }
    }
    $Stage = 'ResolveStorageHost'
    Write-Log 'INFO' '---------- HOST ALIAS DEDUPLICATION ----------'
    $Canonical = @{}
    foreach ($Name in @($HostsFound.Keys | Sort-Object)) {
        $Canonical[$Name] = $Name.TrimEnd('.').ToLowerInvariant()
        # Only merge aliases when DNS resolves to the same canonical hostname.
        try {
            $DnsName = [Net.Dns]::GetHostEntry($Name).HostName.TrimEnd('.').ToLowerInvariant()
            if ($DnsName -and $DnsName.Split('.')[0] -ieq $Name.Split('.')[0] -and ($Name -notmatch '\.' -or $DnsName -ieq $Name.TrimEnd('.'))) { $Canonical[$Name] = $DnsName }
        } catch { Warn "DNS canonicalization Host=$Name Reason=$($_.Exception.Message)" }
        Write-Log 'INFO' "Alias=$Name Canonical=$($Canonical[$Name])"
    }
    $PracticeHosts = @{}
    $RepositoryHosts = @{}
    foreach ($Path in @($SharesFound.Keys | Sort-Object)) {
        if ($Path -notmatch '^\\\\([^\\]+)\\([^\\]+)$') { continue }
        $OriginalHost = $Matches[1]; $ShareName = $Matches[2]
        $CanonicalHost = $Canonical[$OriginalHost]
        if ($ShareName -ieq 'Datamines') { $RepositoryHosts[$CanonicalHost] = $true }
        elseif ($ShareName -match $Pattern) { $PracticeHosts[$CanonicalHost] = $true }
    }
    if ($PracticeHosts.Count -eq 0) { $StorageStatus='StorageNotDiscovered'; throw 'No Practice Documents, Practice Docs or PDocs share discovered on configured storage connections. Check network setup and preferred credentials.' }
    if ($PracticeHosts.Count -ne 1) { $StorageStatus='AmbiguousRepository'; throw 'Multiple practice storage hosts; no files copied.' }
    $Target = @($PracticeHosts.Keys)[0]
    if (@($RepositoryHosts.Keys | Where-Object { $_ -ne $Target }).Count) { $StorageStatus='AmbiguousRepository'; throw 'Practice and Datamines shares identify different storage hosts.' }
    $Stage = 'ValidateRepository'
    $Repository = "\\$Target\Datamines"
    $StorageStatus = 'RepositoryNotVerified'
    $ProbeJob = $null
    try {
        $ProbeJob = Start-Job -ArgumentList $Repository -ScriptBlock {
            param($Path)
            try {
                $Attr = [IO.File]::GetAttributes($Path)
                if (-not ($Attr -band [IO.FileAttributes]::Directory)) { throw 'Repository is not a directory.' }
                $E = [IO.Directory]::EnumerateFileSystemEntries($Path).GetEnumerator()
                try { [void]$E.MoveNext() } finally { $E.Dispose() }
                [pscustomobject]@{Readable=$true; Code=0; Reason='Readable'}
            } catch {
                $E=$_.Exception
                while ($E.InnerException) { $E=$E.InnerException }
                [pscustomobject]@{Readable=$false; Code=($E.HResult -band 65535); Reason=$E.Message}
            }
        }
        if (-not (Wait-Job $ProbeJob -Timeout 20)) { $StorageStatus='StorageUnreachable'; throw 'SMB repository probe timed out.' }
        $RepoProbe = Receive-Job $ProbeJob -ErrorAction Stop
        if ($null -eq $RepoProbe -or $null -eq $RepoProbe.Readable -or $null -eq $RepoProbe.Code) { throw 'Unexpected repository probe response.' }
        Write-Log INFO "REPOSITORY_READ_PROBE Path=$Repository Code=$($RepoProbe.Code) Reason=$($RepoProbe.Reason)"
    } finally { if ($ProbeJob) { Remove-Job $ProbeJob -Force -ErrorAction SilentlyContinue } }
    if (-not $RepoProbe.Readable) {
        # Preserve the proven St. Clair repository ONLY when the dedicated share
        # is absent (not when access is denied). No universal C$ fallback.
        $EnumeratedHost = @($NetViewCodes.Keys | Where-Object { $Canonical[$_] -eq $Target -and $NetViewCodes[$_] -eq 0 }).Count -gt 0
        $MissingDedicatedShare = ($RepoProbe.Code -in @(2,3,67)) -or ($RepoProbe.Code -eq 53 -and $EnumeratedHost)
        if ($MissingDedicatedShare -and -not $RepositoryHosts.ContainsKey($Target) -and $Computer.PartOfDomain -and $Computer.Domain -ieq 'StClairOrtho.local' -and $Target -in @('server','server.stclairortho.local')) {
            $Repository = "\\$Target\C$\MME\Datamines"
            $StorageStatus='LegacyRepositoryNotVerified'
            Assert-Normal (Get-FsItem ("\\$Target\C$\MME")) $true
            Write-Log INFO "APPROVED_STCLAIR_EXISTING_REPOSITORY Repository=$Repository"
        } else {
            $StorageStatus = switch ($RepoProbe.Code) { {$_ -in @(86,1326,1330,1331,1909,1219)} {'AuthenticationFailed'} {$_ -in @(5,65)} {'RepositoryAccessDenied'} {$_ -in @(2,3,67)} {'RepositoryNotFound'} {$_ -in @(53,64,121,1231,1232)} {'StorageUnreachable'} default {'RepositoryNotVerified'} }
            throw "SMB repository validation failed. Verify share configuration and preferred credentials. Win32=$($RepoProbe.Code) Reason=$($RepoProbe.Reason)"
        }
    } else {
        # Portable SMB mode uses a pre-provisioned restricted share. Explicitly
        # approved remote admin SIDs accommodate NAS/workgroup identity mapping.
        $RepositoryAclMode = 'RestrictedSMB'
        $RepositoryAllowedSids = @($AdminSid.Value,$SystemSid.Value,$Identity.User.Value)
        foreach ($ApprovedSid in $AdditionalRepositoryAdminSids) {
            $ParsedSid = [Security.Principal.SecurityIdentifier]::new($ApprovedSid)
            if ($ParsedSid.Value -notmatch '^S-1-5-21-(\d+-){3}\d+$' -or $ParsedSid.Value -match '-(513|514|515)$') { throw 'Invalid or broad additional repository admin SID.' }
            $RepositoryAllowedSids += $ParsedSid.Value
        }
    }
    $StorageStatus='RepositoryAclNotVerified'
    Assert-Normal (Get-FsItem $Repository) $true
    Assert-PrivateAcl $Repository $true
    # Read-only repository selection is complete. No share or existing ACL changes.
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
        if ($Leaf -ieq $DestinationManifestName) { Record-Issue 'ProfileInventory' $LocalPath 'Reserved destination manifest name collision'; continue }
        $Eligible += [pscustomobject]@{Name=$Leaf; LocalPath=$LocalPath; SID=$Sid}
        Write-Log INFO "PROFILE_INCLUDED Path=$LocalPath SID=$Sid DestinationName=$Leaf"
    }
    $Stats.Profiles = $Eligible.Count
    if (@($Eligible | Group-Object Name | Where-Object Count -gt 1).Count) { throw 'Duplicate destination profile names; no source files copied.' }
    if (-not $Eligible.Count) { throw 'No eligible registered local profiles.' }
    $Stage = 'IncrementalSync'
    Write-Log INFO 'Only default local target paths are considered. Redirected known folders and browser data are out of scope. Chrome password export is manual only.'
    foreach ($Profile in $Eligible) {
        Write-Log INFO "PROFILE_START Profile=$($Profile.Name) SID=$($Profile.SID) Path=$($Profile.LocalPath)"
        $BeforeProfile = $Stats.Clone()
        $ChromePath = Join-FsPath $Profile.LocalPath 'AppData\Local\Google\Chrome\User Data'
        try {
            # Metadata only: never read browser databases or export passwords.
            $ChromeItem = Get-ExistingItem $ChromePath
            if ($null -ne $ChromeItem -and $ChromeItem.PSIsContainer) { $ChromeProfiles++; Write-Log INFO "CHROME Profile=$($Profile.Name) ManualPasswordExportRequired=True" }
            else { Write-Log INFO "CHROME Profile=$($Profile.Name) StandardProfileDataNotDetected=True" }
        } catch { Warn "CHROME Profile=$($Profile.Name) DetectionNotVerified Reason=$($_.Exception.Message)" }
        $UserRoot = Join-FsPath $DeviceRoot $Profile.Name
        try { Ensure-PrivateDirectory $UserRoot }
        catch { foreach ($Folder in $Targets) { Record-Issue "$env:COMPUTERNAME\$($Profile.Name)\$Folder" $UserRoot $_.Exception.Message }; Write-Log WARN "PROFILE_SUMMARY Profile=$($Profile.Name) SID=$($Profile.SID) Status=DestinationUnavailable Failed=$($Stats.Failed-$BeforeProfile.Failed)"; continue }
        foreach ($Folder in $Targets) {
            $Label = "$env:COMPUTERNAME\$($Profile.Name)\$Folder"
            $Source = Join-FsPath $Profile.LocalPath $Folder
            $Destination = Join-FsPath $UserRoot $Folder
            $Stats.Folders++
            $BeforeNew=$Stats.New; $BeforeUpdated=$Stats.Updated; $BeforeLocked=$Stats.Locked; $BeforeCopied=$Stats.Copied; $BeforeSkipped=$Stats.Skipped; $BeforeFailed=$Stats.Failed; $BeforeExcluded=$Stats.Excluded; $BeforeMissing=$Stats.Missing; $BeforeCleanup=$Stats.CleanupFailed
            Write-Log INFO "TARGET_START Target=$Label Source=$Source Destination=$Destination"
            Sync-Directory $Source $Destination $Label
            Write-Log INFO "TARGET_SUMMARY Target=$Label Copied=$($Stats.Copied-$BeforeCopied) New=$($Stats.New-$BeforeNew) Updated=$($Stats.Updated-$BeforeUpdated) Locks=$($Stats.Locked-$BeforeLocked) Unchanged=$($Stats.Skipped-$BeforeSkipped) Failed=$($Stats.Failed-$BeforeFailed) Excluded=$($Stats.Excluded-$BeforeExcluded) Missing=$($Stats.Missing-$BeforeMissing) CleanupFailed=$($Stats.CleanupFailed-$BeforeCleanup)"
        }
        $ProfileStatus = if ($Stats.Failed -gt $BeforeProfile.Failed -or $Stats.CleanupFailed -gt $BeforeProfile.CleanupFailed -or $Stats.Excluded -gt $BeforeProfile.Excluded) { 'Partial' } elseif ($Stats.Missing -gt $BeforeProfile.Missing) { 'CompleteWithMissingFolders' } else { 'Complete' }
        Write-Log INFO "PROFILE_SUMMARY Profile=$($Profile.Name) SID=$($Profile.SID) Status=$ProfileStatus New=$($Stats.New-$BeforeProfile.New) Updated=$($Stats.Updated-$BeforeProfile.Updated) Unchanged=$($Stats.Skipped-$BeforeProfile.Skipped) Failed=$($Stats.Failed-$BeforeProfile.Failed) Locks=$($Stats.Locked-$BeforeProfile.Locked) MissingFolders=$($Stats.Missing-$BeforeProfile.Missing) Excluded=$($Stats.Excluded-$BeforeProfile.Excluded) CreatedDirs=$($Stats.Dirs-$BeforeProfile.Dirs) CleanupFailed=$($Stats.CleanupFailed-$BeforeProfile.CleanupFailed) Bytes=$($Stats.Bytes-$BeforeProfile.Bytes)"
    }
    $Stage = 'StagingCleanup'
    Write-Log INFO '---------- STAGING CLEANUP ----------'
    Report-RemainingStages
    $Stage = 'FinalManifestValidation'
    Invoke-FinalManifestValidation
    $Stage = 'Summary'
    if ($Manifest.Status -ne 'PASS' -or $Stats.Failed -gt 0 -or $Stats.Excluded -gt 0 -or $Stats.CleanupFailed -gt 0 -or $Stats.StageDirsRemaining -gt 0) { $Token='ERROR'; $Summary='Status=PartialOrIncomplete; inspect affected targets in log.' }
    elseif ($Stats.Copied -gt 0 -or $Stats.Dirs -gt 0) { $Token='RESULT'; $Summary='Status=Verified; eligible local files synchronized.' }
    else { $Token='NO_ACTION'; $Summary='Status=AlreadySynchronized; no eligible file differences.' }
} catch {
    if ($StorageStatus -eq 'NotWorkstation') { $Token='NO_ACTION'; $Summary='Status=NotWorkstation' }
    else { $Token='ERROR'; $Summary="Stage=$Stage Reason=$($_.Exception.Message)" }
    try { if ($Token -eq 'NO_ACTION') { Write-Log INFO $Summary } else { Write-Log ERROR $Summary } } catch { }
}
$Summary = "Endpoint Push Sync Device=$env:COMPUTERNAME Host=$Target Repository=$Repository StorageStatus=$StorageStatus AclMode=$RepositoryAclMode Warnings=$Warnings Profiles=$($Stats.Profiles) Folders=$($Stats.Folders) CreatedDirs=$($Stats.Dirs) FilesCopied=$($Stats.Copied) FilesNew=$($Stats.New) FilesUpdated=$($Stats.Updated) FilesUnchanged=$($Stats.Skipped) FailedItems=$($Stats.Failed) CleanupFailed=$($Stats.CleanupFailed) StageDirsRemaining=$($Stats.StageDirsRemaining) SharingViolations=$($Stats.Locked) MissingFolders=$($Stats.Missing) ExcludedItems=$($Stats.Excluded) ExpectedLinkSkips=$($Stats.ExpectedSkips) BytesCopied=$($Stats.Bytes) AffectedFolders=$(@($Affected.Keys | Sort-Object) -join ';') ManifestStatus=$($Manifest.Status) ManifestsWritten=$($Manifest.Written) SourceManifestWritten=$($Manifest.SourceWritten) DestinationManifestWritten=$($Manifest.DestinationWritten) ManifestSourceFiles=$($Manifest.SourceFiles) ManifestDestinationFiles=$($Manifest.DestinationFiles) ManifestMatched=$($Manifest.Matched) ManifestMissing=$($Manifest.Missing) ManifestMismatched=$($Manifest.Mismatched) ManifestMissingDirs=$($Manifest.MissingDirs) ManifestDestinationOnly=$($Manifest.DestinationOnly) ManifestStageFiles=$($Manifest.StageFiles) ManifestErrors=$($Manifest.Errors) ManifestRunId=$RunId SourceManifest=$SourceManifestPath DestinationManifest=$DestinationManifestPath ChromeProfilesDetected=$ChromeProfiles ChromePasswords=MANUAL_EXPORT_IF_APPLICABLE $Summary Log=$LogPath"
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

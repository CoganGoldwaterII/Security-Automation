# ============================================================================
# NAME: RDS Certificate Check
# AUTHORED BY: Cogan Goldwater
# TYPE: EVALUATION
# SCOPE: Windows Server | Windows PowerShell 5.1 (64-bit) | NinjaOne SYSTEM
# VARIABLES:
#   Required: $CertSourceFolder, $ExpectedDnsName, $LegacyThumbprints
#   Optional: $PfxPasswordFileName, $PfxPasswordPlain, $PfxPasswordEnvVar,
#             $LogRoot, $LogPath
# OUTPUT TOKENS:
#   TRIGGER   - Confirmed eligible legacy MME assignments need renewal.
#   NO_ACTION - No applicable roles or all required checks are resolved and
#               assignments are current or unrelated.
#   ERROR     - Required discovery, identity, eligibility or logging failed.
#               Takes precedence over actionable findings.
# CUSTOM FIELDS:
#   Reads: None
#   Writes: None
# LOGGING PATH: C:\MME\AutoLogs\RDSCertCheck.log
# DESCRIPTION:
#   Read-only pilot. Reads the staged PFX in C:\MME\CS without importing it.
#   Compares the replacement leaf thumbprint with deployment RD Gateway,
#   RD Web Access, Connection Broker (RDRedirector), Publishing (RDPublishing),
#   local Gateway provider and RD Web IIS HTTPS certificate assignments.
#   Supports HA and non-HA Broker deployments and custom HTTPS ports.
#   HTTP.sys bindings, including port 3392, are informational only.
#   Domain-joined Gateway/Web hosts without a local Broker and unrecognized
#   MME thumbprints are held for review. Existing standalone production
#   automation remains in place during the pilot.
#   Only writes are timestamped logs and creation of the log directory.
#   No certificate imports/deletions, binding changes, service restarts,
#   firewall changes, custom field writes or remediation actions.
#   Password candidates are used locally; password values are not logged.
#   Password references are cleared after use; any log failure blocks gating.
# ============================================================================

$CertSourceFolder = 'C:\MME\CS'
$ExpectedDnsName = '*.connectwithmme.com'
# Historical MME leaf thumbprints observed in the three discovery samples.
$LegacyThumbprints = @(
    '312A26B350051B6F0AC01350BA287FEA9FF2E267',
    'CFD2EE97651CEF430AD3746732901D9DD89857EF',
    '9586EE99AB58443758AFD572D102B1174E3A8E67'
)
$PfxPasswordFileName = 'PFX password.txt'
$PfxPasswordPlain = ''
$PfxPasswordEnvVar = 'MME_RDG_PFX_PASSWORD'
$LogRoot = 'C:\MME\AutoLogs'
$LogPath = Join-Path $LogRoot 'RDSCertCheck.log'
$RunID = [guid]::NewGuid().ToString('N')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:Issues = New-Object 'System.Collections.Generic.List[string]'
$script:Topology = 'Unknown'
$script:Broker = 'None'
$script:HA = 'Unknown'
$script:TargetThumb = 'Unknown'
$script:TargetCert = $null
$script:LocalCerts = @()
$script:LogFailed = $false

function Write-Log {
    param([string]$Message)
    try {
        $Line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $RunID, ($Message -replace '[\r\n]+',' ')
        Add-Content -LiteralPath $LogPath -Value $Line -Encoding UTF8 -ErrorAction Stop
    }
    catch {
        # A log failure is sticky and cannot be mistaken for a discovery failure.
        # Do not emit the exception or any additional Ninja output.
        $script:LogFailed = $true
    }
}
function Add-Issue {
    param([string]$Message)
    $script:Issues.Add($Message)
    Write-Log "[ERROR] $Message"
}
function Normalize-Thumbprint {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [byte[]]) { $Value = [BitConverter]::ToString($Value).Replace('-','') }
    $Clean = ([string]$Value -replace '[\s\u200e\u200f]','').ToUpperInvariant()
    if ($Clean -match '^[0-9A-F]{40}$') { return $Clean }
    return $null
}
function Test-MMEIdentity {
    param($Cert)
    if (-not $Cert) { return $false }
    $Names = @()
    foreach ($Name in @($Cert.DnsNameList)) {
        if ($Name.Unicode) { $Names += [string]$Name.Unicode }
        elseif ($Name) { $Names += [string]$Name }
    }
    if ($Cert.PSObject.Properties['SubjectAlternateName']) {
        $Names += @($Cert.SubjectAlternateName)
    }
    if ($Cert -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
        $Names += $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName,$false)
    }
    $ExactCN = '(?i)(?:^|,\s*)CN\s*=\s*' + [regex]::Escape($ExpectedDnsName) + '(?:\s*,|\s*$)'
    return (($Names -contains $ExpectedDnsName) -or ([string]$Cert.Subject -match $ExactCN))
}
function Get-TargetCertificate {
    Import-Module PKI -ErrorAction Stop
    $Files = @(Get-ChildItem -LiteralPath $CertSourceFolder -Filter '*.pfx' -File -ErrorAction Stop)
    if ($Files.Count -ne 1) { throw "Expected exactly one PFX; found $($Files.Count)." }
    # Keep existing password candidate order: blank, file, trimmed file,
    # script variable, environment. Never log password values.
    $Candidates = @()
    $Raw = $null
    $EnvPassword = $null
    $Candidate = $null
    $Char = $null
    $Data = $null
    try {
        $Candidates = @([pscustomobject]@{Mode='Blank'; Value=''})
        $PasswordPath = Join-Path $CertSourceFolder $PfxPasswordFileName
        if (Test-Path -LiteralPath $PasswordPath -PathType Leaf) {
            $Raw = (Get-Content -LiteralPath $PasswordPath -Raw -ErrorAction Stop) -replace '^\uFEFF',''
            $Raw = $Raw -replace '(\r?\n)+$',''
            if ($Raw) { $Candidates += [pscustomobject]@{Mode='PasswordFile'; Value=$Raw} }
            if ($Raw.Trim() -and $Raw.Trim() -cne $Raw) {
                $Candidates += [pscustomobject]@{Mode='PasswordFileTrimmed'; Value=$Raw.Trim()}
            }
        }
        if ($PfxPasswordPlain) { $Candidates += [pscustomobject]@{Mode='ScriptVariable'; Value=$PfxPasswordPlain} }
        $EnvPassword = [Environment]::GetEnvironmentVariable($PfxPasswordEnvVar,'Process')
        if ($EnvPassword) { $Candidates += [pscustomobject]@{Mode='EnvironmentVariable'; Value=$EnvPassword} }
        foreach ($Candidate in $Candidates) {
            $Secure = New-Object System.Security.SecureString
            try {
                foreach ($Char in $Candidate.Value.ToCharArray()) { $Secure.AppendChar($Char) }
                $Secure.MakeReadOnly()
                $Data = Get-PfxData -FilePath $Files[0].FullName -Password $Secure -ErrorAction Stop
                if ($Data) { Write-Log "[PFX] Read successful via $($Candidate.Mode)"; break }
            }
            catch { Write-Log "[PFX] Read attempt failed via $($Candidate.Mode)" }
            finally { $Secure.Dispose() }
        }
    }
    finally {
        # Clear references, not a claim of cryptographic memory erasure.
        foreach ($PasswordCandidate in $Candidates) {
            $PasswordCandidate.Value = $null
        }
        $PasswordCandidate = $null
        $Candidate = $null
        $Candidates = @()
        $Raw = $null
        $EnvPassword = $null
        $Char = $null
        $Secure = $null
        $script:PfxPasswordPlain = $null
    }
    if (-not $Data) { throw 'Unable to read staged PFX with available password candidates.' }
    $Leaves = @($Data.EndEntityCertificates | Where-Object { $_ })
    if ($Leaves.Count -ne 1) { throw "Expected one end-entity certificate in PFX; found $($Leaves.Count)." }
    $Cert = $Leaves[0]
    if (-not (Test-MMEIdentity $Cert)) { throw 'Staged PFX does not match expected MME wildcard identity.' }
    if ($Cert.NotBefore -gt (Get-Date) -or $Cert.NotAfter -le (Get-Date)) { throw 'Staged PFX certificate is not currently valid.' }
    $Thumb = Normalize-Thumbprint $Cert.Thumbprint
    if (-not $Thumb) { throw 'Staged PFX leaf thumbprint could not be validated.' }
    if ($LegacyThumbprints -contains $Thumb) { throw 'Staged PFX is a known historical certificate, not a replacement.' }
    Write-Log "[PFX] File=$($Files[0].Name) Thumbprint=$Thumb Subject=$($Cert.Subject) NotAfter=$($Cert.NotAfter.ToString('o')) HasPrivateKeyReported=$($Cert.HasPrivateKey)"
    # Get-PfxData is used for leaf identity, not proof of private-key usability.
    return $Cert
}
function Add-Assignment {
    param([string]$Name, $RawThumb, $Cert, [string]$Source)
    $Thumb = Normalize-Thumbprint $RawThumb
    $State = 'Unknown'
    $Expiry = 'Unknown'
    $Reason = ''
    if (-not $Thumb) {
        $Reason = 'Missing or invalid assigned thumbprint'
    }
    elseif ($Thumb -eq $script:TargetThumb) {
        if ($Source -in @('RDSProvider','IIS') -and (-not $Cert -or -not $Cert.HasPrivateKey)) {
            $Reason = 'Current local assignment lacks a resolvable certificate with private key'
        }
        else { $State = 'Current'; $Reason = 'Matches staged PFX' }
    }
    elseif ($LegacyThumbprints -contains $Thumb) {
        # Use the known thumbprint as identity; verify date and any available metadata.
        if (-not $Cert) { $Reason = 'Legacy certificate metadata unavailable' }
        elseif (-not (Test-MMEIdentity $Cert)) { $Reason = 'Legacy thumbprint and certificate identity disagree' }
        else {
            $Date = $null
            if ($Cert.PSObject.Properties['NotAfter']) { $Date = $Cert.NotAfter }
            elseif ($Cert.PSObject.Properties['ExpiresOn']) { $Date = $Cert.ExpiresOn }
            if (-not $Date) { $Reason = 'Legacy certificate expiration unavailable' }
            else {
                try {
                    $Expiry = ([datetime]$Date).ToString('o')
                    if ([datetime]$Date -ge $script:TargetCert.NotAfter) { $Reason = 'Replacement is not newer than assigned certificate' }
                    else { $State = 'NeedsRenewal'; $Reason = 'Confirmed older MME thumbprint' }
                }
                catch { $Reason = 'Unable to validate assigned certificate expiration' }
            }
        }
    }
    elseif (-not $Cert) { $Reason = 'Assigned certificate metadata unavailable' }
    elseif (Test-MMEIdentity $Cert) { $Reason = 'Unrecognized MME thumbprint; review before authorizing replacement' }
    else { $State = 'Unrelated'; $Reason = 'Not a recognized MME certificate' }
    $script:Findings.Add([pscustomobject]@{Name=$Name; State=$State; Thumbprint=$Thumb; Source=$Source})
    Write-Log "[ASSIGNMENT] Name=$Name Source=$Source State=$State Thumbprint=$Thumb Expires=$Expiry Reason=$Reason"
    if ($State -eq 'Unknown') { Add-Issue "$Name - $Reason" }
}
function Find-LocalCert {
    param($Thumb, [string]$Store = '')
    $Normalized = Normalize-Thumbprint $Thumb
    if (-not $Normalized) { return $null }
    return $script:LocalCerts | Where-Object {
        $_.Thumbprint -eq $Normalized -and (-not $Store -or $_.Store -eq $Store)
    } | Select-Object -First 1 | ForEach-Object { $_.Certificate }
}
function Complete-Evaluation {
    $Needed = @($script:Findings | Where-Object State -eq 'NeedsRenewal')
    $Current = @($script:Findings | Where-Object State -eq 'Current')
    $Unrelated = @($script:Findings | Where-Object State -eq 'Unrelated')
    $Names = if ($Needed.Count) { ($Needed.Name -join ',') } else { 'None' }
    $Token = if ($script:LogFailed -or $script:Issues.Count) { 'ERROR' } elseif ($Needed.Count) { 'TRIGGER' } else { 'NO_ACTION' }
    $Summary = "Topology=$script:Topology Broker=$script:Broker HA=$script:HA Target=$script:TargetThumb NeedsRenewal=$($Needed.Count) Current=$($Current.Count) Unrelated=$($Unrelated.Count) Issues=$($script:Issues.Count) LogFailed=$script:LogFailed Pending=$Names RunID=$RunID"
    # Ninja uses a substring gate; dynamic values must never supply its token.
    $Summary = $Summary -replace '[\r\n|\x00-\x1F]+',' '
    $Summary = $Summary -replace '(?i)TRIGGER','TRIG_GER'
    $Message = "$Token | $Summary"
    Write-Log $Message
    if ($script:LogFailed) { $Message = "ERROR | Unable to write evaluation log RunID=$RunID" }
    return $Message
}

function Invoke-Evaluation {
    New-Item -Path $LogRoot -ItemType Directory -Force -ErrorAction Stop | Out-Null
    Write-Log "[START] Build=2026.12.16-pilot4 Computer=$env:COMPUTERNAME Context=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) PS=$($PSVersionTable.PSVersion)"
    if (-not [Environment]::Is64BitProcess) { throw 'Native 64-bit PowerShell required.' }
    Import-Module ServerManager -ErrorAction Stop
    $Features = @(Get-WindowsFeature -Name RDS-Gateway,RDS-Web-Access,RDS-Connection-Broker -ErrorAction Stop)
    if ($Features.Count -ne 3) { throw 'Unable to enumerate all three required Windows features.' }
    $Installed = @($Features | Where-Object Installed | Select-Object -ExpandProperty Name)
    $Gateway = ($Installed -contains 'RDS-Gateway') -or [bool](Get-Service TSGateway -ErrorAction SilentlyContinue)
    $Web = $Installed -contains 'RDS-Web-Access'
    $BrokerLocal = ($Installed -contains 'RDS-Connection-Broker') -or [bool](Get-Service Tssdis -ErrorAction SilentlyContinue)
    Write-Log "[ROLES] Gateway=$Gateway Web=$Web Broker=$BrokerLocal"
    if (-not ($Gateway -or $Web -or $BrokerLocal)) {
        $script:Topology = 'NotApplicable'
        return
    }
    $Computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $OS = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    Write-Log "[HOST] Domain=$($Computer.Domain) DomainJoined=$($Computer.PartOfDomain) OS=$($OS.Caption) Build=$($OS.BuildNumber)"
    $script:TargetCert = Get-TargetCertificate
    $script:TargetThumb = Normalize-Thumbprint $script:TargetCert.Thumbprint
    foreach ($Store in @('My','WebHosting')) {
        $Path = "Cert:\LocalMachine\$Store"
        if (Test-Path $Path) {
            foreach ($Cert in Get-ChildItem $Path -ErrorAction Stop) {
                $script:LocalCerts += [pscustomobject]@{Store=$Store; Thumbprint=(Normalize-Thumbprint $Cert.Thumbprint); Certificate=$Cert}
            }
        }
    }
    $TargetInstalled = Find-LocalCert $script:TargetThumb 'My'
    Write-Log "[STORE] TargetInstalled=$([bool]$TargetInstalled) PrivateKeyReported=$($TargetInstalled.HasPrivateKey)"

    if ($BrokerLocal) {
        try {
            Import-Module RemoteDesktop -ErrorAction Stop
            if (-not $Computer.PartOfDomain) { throw 'Local Broker is not domain joined.' }
            $LocalFqdn = '{0}.{1}' -f $Computer.DNSHostName,$Computer.Domain
            $script:Broker = $LocalFqdn
            $Members = @(Get-RDServer -ConnectionBroker $LocalFqdn -ErrorAction Stop)
            $Brokers = @($Members | Where-Object { @($_.Roles) -contains 'RDS-CONNECTION-BROKER' })
            if (-not @($Brokers | Where-Object { $_.Server -eq $LocalFqdn }).Count) { throw 'Local Broker not confirmed in deployment membership.' }
            $script:Topology = 'BrokerManaged'
            foreach ($Member in $Members) { Write-Log "[MEMBER] Server=$($Member.Server) Roles=$($Member.Roles -join ',')" }
            # HA is optional. Remove null pipeline entries before counting results.
            # A populated but incomplete HA configuration remains a blocking error.
            $HAResult = @(Get-RDConnectionBrokerHighAvailability -ConnectionBroker $LocalFqdn -ErrorAction Stop |
                Where-Object { $null -ne $_ })
            $EmptyHA = $false
            Write-Log "[HA] ResponseCount=$($HAResult.Count) DeploymentBrokerCount=$($Brokers.Count)"
            if ($HAResult.Count -eq 1) {
                $HARow = $HAResult[0]
                $HAFields = @('ActiveManagementServer','ConnectionBroker','ClientAccessName',
                    'DatabaseConnectionString','DatabaseSecondaryConnectionString','DatabaseFilePath')
                $HasHAData = $false
                foreach ($Field in $HAFields) {
                    $Property = $HARow.PSObject.Properties[$Field]
                    if ($null -ne $Property) {
                        foreach ($Value in @($Property.Value)) {
                            if (-not [string]::IsNullOrWhiteSpace([string]$Value)) { $HasHAData = $true }
                        }
                    }
                }
                $Value = $null
                $Property = $null
                # Only a recognizable, entirely empty HA response qualifies as a placeholder.
                $KnownShape = ($null -ne $HARow.PSObject.Properties['ActiveManagementServer']) -and
                    ($null -ne $HARow.PSObject.Properties['ConnectionBroker']) -and
                    ($null -ne $HARow.PSObject.Properties['ClientAccessName'])
                $EmptyHA = $KnownShape -and (-not $HasHAData)
                # Never log SQL connection strings or raw HA objects.
                Write-Log "[HA] Type=$($HARow.GetType().FullName) KnownShape=$KnownShape HasHAData=$HasHAData EmptyPlaceholder=$EmptyHA ActiveManagementServer=$($HARow.ActiveManagementServer) Brokers=$($HARow.ConnectionBroker -join ',') ClientAccessName=$($HARow.ClientAccessName)"
            }
            if ($HAResult.Count -eq 0 -or $EmptyHA) {
                if ($Brokers.Count -ne 1) { throw 'Expected exactly one confirmed Broker when no HA configuration is returned.' }
                $script:HA = 'NotDetected'
                Write-Log "[HA] No populated HA configuration returned; using confirmed single Broker $script:Broker"
            }
            else {
                if ($HAResult.Count -ne 1 -or [string]::IsNullOrWhiteSpace([string]$HAResult[0].ActiveManagementServer)) { throw 'HA management server could not be established.' }
                $script:HA = 'Configured'
                $script:Broker = [string]$HAResult[0].ActiveManagementServer
                Write-Log "[HA] ActiveManagementServer=$script:Broker Brokers=$($HAResult[0].ConnectionBroker -join ',') ClientAccessName=$($HAResult[0].ClientAccessName)"
                if ($script:Broker -ne $LocalFqdn) { throw 'Pilot must run on active management Broker; no duplicate deployment trigger issued.' }
            }
            $HARow = $null
            $HAResult = $null
            $Assignments = @(Get-RDCertificate -ConnectionBroker $script:Broker -ErrorAction Stop)
            $RoleMap = [ordered]@{ RDGateway='RDS-GATEWAY'; RDWebAccess='RDS-WEB-ACCESS'; RDRedirector='RDS-CONNECTION-BROKER'; RDPublishing='RDS-CONNECTION-BROKER' }
            foreach ($Role in $RoleMap.Keys) {
                if (-not @($Members | Where-Object { @($_.Roles) -contains $RoleMap[$Role] }).Count) { Write-Log "[SKIP] Deployment.$Role not installed"; continue }
                $Rows = @($Assignments | Where-Object { [string]$_.Role -eq $Role })
                if ($Rows.Count -ne 1) { Add-Issue "Deployment.$Role expected one assignment; found $($Rows.Count)"; continue }
                Add-Assignment "Deployment.$Role" $Rows[0].Thumbprint $Rows[0] 'Get-RDCertificate'
            }
        }
        catch { Add-Issue "Broker discovery: $($_.Exception.Message)" }
    }
    elseif ($Computer.PartOfDomain) {
        $script:Topology = 'Undetermined'
        Add-Issue 'Domain-joined Gateway/Web host without local Broker; remote deployment membership not established by pilot.'
    }
    else {
        $script:Topology = 'StandaloneWorkgroup'
        $script:HA = 'NotApplicable'
    }

    if ($Gateway) {
        try {
            Import-Module RemoteDesktopServices -ErrorAction Stop
            $Item = Get-Item 'RDS:\GatewayServer\SSLCertificate\Thumbprint' -ErrorAction Stop
            $Thumb = Normalize-Thumbprint $Item.CurrentValue
            if (-not $Thumb) { $Thumb = Normalize-Thumbprint $Item.Value }
            if (-not $Thumb) { throw 'Gateway provider did not return a valid thumbprint.' }
            Add-Assignment 'Local.RDGateway' $Thumb (Find-LocalCert $Thumb 'My') 'RDSProvider'
        }
        catch { Add-Issue "Local Gateway provider: $($_.Exception.Message)" }
    }
    if ($Web) {
        try {
            Import-Module WebAdministration -ErrorAction Stop
            $WebSites = 0
            foreach ($Site in Get-Website -ErrorAction Stop) {
                $Apps = @(Get-WebApplication -Site $Site.Name -ErrorAction Stop)
                if (-not @($Apps | Where-Object Path -eq '/RDWeb').Count) { continue }
                $WebSites++
                $Bindings = @(Get-WebBinding -Name $Site.Name -Protocol https -ErrorAction Stop)
                if (-not $Bindings.Count) { Add-Issue "RDWeb site $($Site.Name) has no HTTPS binding"; continue }
                foreach ($Binding in $Bindings) {
                    $Name = "Local.RDWeb[$($Site.Name):$($Binding.bindingInformation)]"
                    $Store = [string]$Binding.certificateStoreName
                    $Flags = [int]$Binding.sslFlags
                    $Thumb = Normalize-Thumbprint $Binding.certificateHash
                    Write-Log "[IIS] Site=$($Site.Name) Binding=$($Binding.bindingInformation) Store=$Store SSLFlags=$Flags Thumbprint=$Thumb"
                    if (($Flags -band 2) -ne 0) { Add-Issue "$Name uses Central Certificate Store; review required"; continue }
                    # Binding is site-wide, so a legacy shared binding is not independently authorized.
                    $OtherApps = @($Apps | Where-Object { $_.Path -notmatch '^/(RDWeb|Rpc|RpcWithCert)(/|$)' })
                    if ($OtherApps.Count -and $Thumb -ne $script:TargetThumb -and $LegacyThumbprints -contains $Thumb) {
                        Add-Issue "$Name shares a legacy HTTPS binding with unrelated applications"; continue
                    }
                    Add-Assignment $Name $Thumb (Find-LocalCert $Thumb $Store) 'IIS'
                }
            }
            if (-not $WebSites) { Add-Issue 'RD Web role installed but /RDWeb application not found.' }
        }
        catch { Add-Issue "RD Web binding discovery: $($_.Exception.Message)" }
    }
    # Record HTTP.sys only. Never use port 3392 or other unowned bindings as a trigger.
    try {
        $Http = @(& netsh.exe http show sslcert 2>&1)
        if ($LASTEXITCODE -ne 0) { throw "netsh exit code $LASTEXITCODE" }
        foreach ($Line in $Http) { Write-Log "[HTTP.SYS INFO] $Line" }
    }
    catch { Write-Log "[INFO] HTTP.sys inventory unavailable: $($_.Exception.Message)" }
}

# One output line and one exit for all controlled evaluation paths.
try {
    Invoke-Evaluation 3>$null 4>$null 5>$null 6>$null | Out-Null
}
catch {
    try { Add-Issue $_.Exception.Message }
    catch {
        $script:Issues.Add('Evaluation error could not be recorded.')
    }
}
finally {
    # Also clear the optional script password if evaluation never reached PFX inspection.
    $script:PfxPasswordPlain = $null
}

try {
    $FinalMessage = Complete-Evaluation
}
catch {
    $FinalMessage = "ERROR | Evaluation finalization failed RunID=$RunID"
}
Write-Output $FinalMessage
exit 0

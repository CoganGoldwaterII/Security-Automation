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
#   Summary: renewals needed / confirmed MME assignments (current + renewal).
#   RemoteMembers, if present, lists deployment members only; their local
#   certificate assignments are not evaluated or included in the count.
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
#   Also checks published HTML5 Broker certificates and Session Host RDP
#   listeners on the local machine only. Remote deployment members are noted
#   without querying their local certificates or making remote changes.
#   Unresolved in-scope dependencies block the gate; Windows/policy-managed
#   listeners are preserved.
#   HTTP.sys bindings, including port 3392, are informational only.
#   Gateway-only hosts (domain or workgroup) use local certificate checks;
#   remote deployment membership is not established. Domain-joined Web hosts
#   without a local Broker and unrecognized MME thumbprints remain held.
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
$script:RemoteMembers = @()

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
    # Keep the complete diagnostic summary in the log, not Ninja stdout.
    Write-Log "$Token | $Summary"
    $Count = "$($Needed.Count)/$($Needed.Count + $Current.Count)"
    $Message = "$Token | $Count"
    if ($script:RemoteMembers.Count) {
        $Remote = (@($script:RemoteMembers | Sort-Object -Unique) -join ',')
        $Remote = $Remote -replace '[\r\n|\x00-\x1F]+',' '
        $Remote = $Remote -replace '(?i)TRIGGER','TRIG_GER'
        $Message += " | RemoteMembers=$Remote"
    }
    if ($script:LogFailed) { $Message = "ERROR | $Count" }
    return $Message
}

# Dependency checks are isolated from the validated Pilot4 discovery path.
# This script block runs locally only.
$script:DependencyProbe = {
    param([bool]$CheckWeb, [bool]$CheckListener)
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    function Convert-ProbeCert {
        param($Cert)
        if (-not $Cert) { return $null }
        [pscustomobject]@{
            Subject = [string]$Cert.Subject
            NotAfter = $Cert.NotAfter
            DnsNameList = @($Cert.DnsNameList | ForEach-Object { if ($_.Unicode) { [string]$_.Unicode } else { [string]$_ } }) + @($Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName,$false))
            HasPrivateKey = [bool]$Cert.HasPrivateKey
        }
    }
    function Resolve-WebPath {
        param($Mappings, [string]$VirtualPath)
        $Match = $Mappings.Keys | Where-Object { $VirtualPath -eq $_ -or $VirtualPath.StartsWith("$_/",[StringComparison]::OrdinalIgnoreCase) } | Sort-Object Length -Descending | Select-Object -First 1
        if (-not $Match) { throw 'No physical mapping for published web client path.' }
        $Root = [Environment]::ExpandEnvironmentVariables([string]$Mappings[$Match])
        if ([string]::IsNullOrWhiteSpace($Root)) { throw 'Published web client physical mapping is empty.' }
        $Tail = $VirtualPath.Substring($Match.Length).TrimStart('/').Replace('/','\')
        if ($Tail) { return (Join-Path $Root $Tail) }
        return $Root
    }
    if ($CheckWeb) {
        try {
            # Do not import RDWebClientManagement: even its Get functions can initialize configuration.
            Import-Module IISAdministration -ErrorAction Stop
            $Manager = Get-IISServerManager -ErrorAction Stop
            if (-not $Manager) { throw 'IIS ServerManager unavailable.' }
            try {
                $FoundRDWeb = $false
                $Published = 0
                foreach ($Site in $Manager.Sites) {
                    $Apps = @($Site.Applications | Where-Object { $_.Path -eq '/RDWeb' -or $_.Path -like '/RDWeb/*' })
                    if (-not @($Apps | Where-Object Path -eq '/RDWeb').Count) { continue }
                    $FoundRDWeb = $true
                    $Mappings = @{}
                    foreach ($App in $Apps) {
                        foreach ($Dir in $App.VirtualDirectories) {
                            $Virtual = ([string]$App.Path).TrimEnd('/') + ([string]$Dir.Path).TrimEnd('/')
                            if ($Mappings.ContainsKey($Virtual)) { throw 'Duplicate RDWeb virtual mapping.' }
                            $Mappings[$Virtual] = [string]$Dir.PhysicalPath
                        }
                    }
                    foreach ($Client in @('webclient','webclient-test')) {
                        $Root = "/RDWeb/$Client"
                        $Mapped = @($Mappings.Keys | Where-Object { $_ -eq $Root -or $_ -like "$Root/*" }).Count -gt 0
                        $Physical = Resolve-WebPath $Mappings $Root
                        if (-not $Mapped -and -not (Test-Path -LiteralPath $Physical -PathType Container -ErrorAction Stop)) { continue }
                        $Published++
                        $Label = "$($Site.Name)/$Client"
                        # Read the actual published config mapping, not a guessed certificate store.
                        $Config = Resolve-WebPath $Mappings "$Root/config"
                        $CertPath = Join-Path $Config 'brokercert.cer'
                        if (-not (Test-Path -LiteralPath $CertPath -PathType Leaf -ErrorAction Stop)) {
                            [pscustomobject]@{Kind='HTML5'; Label=$Label; Status='Error'; Reason='Published web client broker certificate file missing'; Path=$CertPath}
                            continue
                        }
                        # Reject PFX or other containers even if mislabeled .cer.
                        if ([System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($CertPath) -ne [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert) { throw 'Published Broker file is not a single public certificate.' }
                        $Cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $CertPath
                        try {
                            [pscustomobject]@{Kind='HTML5'; Label=$Label; Status='Found'; Thumbprint=$Cert.Thumbprint; Certificate=(Convert-ProbeCert $Cert); Path=$CertPath}
                        }
                        finally { $Cert.Dispose() }
                    }
                }
                if (-not $FoundRDWeb) { throw 'RDWeb application not found.' }
                if (-not $Published) { [pscustomobject]@{Kind='HTML5'; Status='Absent'; Reason='No production or test web client mapping or folder found'} }
            }
            finally { $Manager.Dispose() }
        }
        catch { [pscustomobject]@{Kind='HTML5'; Status='Error'; Reason='Unable to complete published web client inspection'} }
    }
    if ($CheckListener) {
        try {
            $Rows = @(Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -ErrorAction Stop)
            if ($Rows.Count -ne 1) { throw 'Expected exactly one RDP-Tcp listener.' }
            $Row = $Rows[0]
            $Hash = ([string]$Row.SSLCertificateSHA1Hash -replace '[\s\u200e\u200f]','').ToUpperInvariant()
            $HashType = [int]$Row.SSLCertificateSHA1HashType
            $Cert = $null
            if ($Hash -match '^[0-9A-F]{40}$') {
                foreach ($Store in @('My','Remote Desktop')) {
                    $Path = "Cert:\LocalMachine\$Store\$Hash"
                    if (Test-Path -LiteralPath $Path -ErrorAction Stop) { $Cert = Get-Item -LiteralPath $Path -ErrorAction Stop; break }
                }
            }
            [pscustomobject]@{Kind='Listener'; Label='RDP-Tcp'; Status='Found'; Thumbprint=$Hash; HashType=$HashType; Certificate=(Convert-ProbeCert $Cert)}
        }
        catch { [pscustomobject]@{Kind='Listener'; Status='Error'; Reason='Unable to query RDP-Tcp listener or assigned certificate'} }
    }
}
function Invoke-DependencyChecks {
    param($Members, $Computer, [bool]$Web)
    $LocalName = if ($Computer.PartOfDomain) { '{0}.{1}' -f $Computer.DNSHostName,$Computer.Domain } else { [string]$Computer.DNSHostName }
    $Targets = @{}
    $LocalSession = $false
    try {
        $Feature = Get-WindowsFeature -Name RDS-RD-Server -ErrorAction Stop
        if (-not $Feature) { throw 'Session Host feature query empty.' }
        $LocalSession = [bool]$Feature.Installed
    }
    catch { Add-Issue 'Dependency discovery: local Session Host role could not be established.' }
    if ($Web -or $LocalSession) { $Targets[$LocalName] = @{Web=$Web; Listener=$LocalSession; Local=$true} }
    foreach ($Member in @($Members | Where-Object { $_ })) {
        $MemberWeb = @($Member.Roles) -contains 'RDS-WEB-ACCESS'
        $MemberSession = @($Member.Roles) -contains 'RDS-RD-SERVER'
        $Server = [string]$Member.Server
        if ([string]::IsNullOrWhiteSpace($Server)) {
            if ($MemberWeb -or $MemberSession) { Add-Issue 'Dependency discovery: member server name missing.' }
            continue
        }
        $IsLocal = $Server -eq $LocalName -or $Server -eq [string]$Computer.DNSHostName
        if (-not $IsLocal) {
            $script:RemoteMembers += $Server
            Write-Log "[REMOTE MEMBER] Server=$Server Roles=$($Member.Roles -join ',') LocalCertificateState=NotEvaluated"
            continue
        }
        if (-not ($MemberWeb -or $MemberSession)) { continue }
        $Server = $LocalName
        if (-not $Targets.ContainsKey($Server)) { $Targets[$Server] = @{Web=$false; Listener=$false; Local=$IsLocal} }
        $Targets[$Server].Web = $Targets[$Server].Web -or $MemberWeb
        $Targets[$Server].Listener = $Targets[$Server].Listener -or $MemberSession
    }
    if (-not $Targets.Count) { Write-Log '[DEPENDENCY] No applicable RD Web or Session Host roles found.'; return }
    foreach ($Server in ($Targets.Keys | Sort-Object)) {
        $Target = $Targets[$Server]
        Write-Log "[DEPENDENCY] Server=$Server Local=$($Target.Local) HTML5=$($Target.Web) Listener=$($Target.Listener)"
        try {
            $Rows = @(& $script:DependencyProbe $Target.Web $Target.Listener)
        }
        catch { Add-Issue "Dependency discovery: unable to query local server $Server; Category=$($_.CategoryInfo.Category) ErrorId=$($_.FullyQualifiedErrorId)"; continue }
        foreach ($Kind in @('HTML5','Listener')) {
            if (($Kind -eq 'HTML5' -and -not $Target.Web) -or ($Kind -eq 'Listener' -and -not $Target.Listener)) { continue }
            $Items = @($Rows | Where-Object Kind -eq $Kind)
            if (-not $Items.Count) { Add-Issue "Dependency discovery: $Server $Kind returned no results."; continue }
            if ($Kind -eq 'Listener' -and $Items.Count -ne 1) { Add-Issue "Dependency discovery: $Server returned ambiguous listener results."; continue }
            foreach ($Item in $Items) {
                $Name = "${Kind}[$Server/$($Item.Label)]"
                if ($Item.Status -eq 'Error') { Add-Issue "$Name - $($Item.Reason)"; continue }
                if ($Item.Status -eq 'Absent' -and $Kind -eq 'HTML5') { Write-Log "[SKIP] $Server HTML5 not deployed: $($Item.Reason)"; continue }
                if ($Item.Status -ne 'Found') { Add-Issue "$Name - unrecognized discovery status"; continue }
                $Thumb = Normalize-Thumbprint $Item.Thumbprint
                if ($Kind -eq 'HTML5') {
                    Write-Log "[HTML5] Server=$Server Client=$($Item.Label) CertFile=$($Item.Path) Thumbprint=$Thumb"
                    Add-Assignment $Name $Thumb $Item.Certificate 'HTML5BrokerCert'
                    continue
                }
                $Type = [int]$Item.HashType
                Write-Log "[LISTENER] Server=$Server Terminal=$($Item.Label) HashType=$Type Thumbprint=$Thumb"
                if ($Type -notin @(1,2,3)) { Add-Issue "$Name - invalid or unknown certificate assignment type"; continue }
                if ($Type -eq 1 -and $Thumb -ne $script:TargetThumb -and $LegacyThumbprints -notcontains $Thumb -and -not (Test-MMEIdentity $Item.Certificate)) {
                    Write-Log "[SKIP] $Name default self-signed certificate; preserve Windows management"
                    continue
                }
                if ($Type -in @(1,2)) {
                    if ($Thumb -eq $script:TargetThumb -and $Item.Certificate -and $Item.Certificate.HasPrivateKey) { Add-Assignment $Name $Thumb $Item.Certificate 'ListenerManaged'; continue }
                    if ($LegacyThumbprints -contains $Thumb -or (Test-MMEIdentity $Item.Certificate)) { Add-Issue "$Name - MME certificate is Windows or policy managed; renewal requires management-owner review"; continue }
                    if (-not $Thumb -or -not $Item.Certificate) { Add-Issue "$Name - managed listener certificate identity could not be established"; continue }
                    Write-Log "[SKIP] $Name unrelated managed certificate; preserve existing management"
                    continue
                }
                if ($Thumb -eq $script:TargetThumb -and (-not $Item.Certificate -or -not $Item.Certificate.HasPrivateKey)) { Add-Issue "$Name - current listener certificate missing or private key unavailable"; continue }
                Add-Assignment $Name $Thumb $Item.Certificate 'RDPListener'
            }
        }
    }
}

function Invoke-Evaluation {
    New-Item -Path $LogRoot -ItemType Directory -Force -ErrorAction Stop | Out-Null
    Write-Log "[START] Build=2026.12.16-pilot7 Computer=$env:COMPUTERNAME Context=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) PS=$($PSVersionTable.PSVersion)"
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
    elseif ($Gateway -and -not $Web) {
        # Local Gateway renewal is valid without a local Broker or RD Web role.
        # A domain join alone neither proves nor disproves remote deployment membership.
        $script:Topology = 'LocalGatewayOnly'
        $script:HA = 'NotApplicable'
        Write-Log '[SCOPE] Gateway-only local checks; remote deployment membership not evaluated. No deployment certificate operations.'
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
    Invoke-DependencyChecks -Members $Members -Computer $Computer -Web $Web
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
    Write-Log 'ERROR | Evaluation finalization failed; count unavailable.'
    $FinalMessage = 'ERROR | ?/?'
}
Write-Output $FinalMessage
exit 0

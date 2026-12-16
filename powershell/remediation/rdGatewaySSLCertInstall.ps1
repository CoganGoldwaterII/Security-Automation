# ============================================================================
# NAME: RDS Certificate Renewal - Remediation Pilot
# AUTHORED BY:
# TYPE: REMEDIATION
# SCOPE: Windows Server 2019+ | Windows PowerShell 5.1 (64-bit) | NinjaOne SYSTEM
# VARIABLES:
#   Required: $CertSourceFolder, $ExpectedDnsName, $LegacyThumbprints
#   Optional: $PfxPasswordFileName, $PfxPasswordPlain, $PfxPasswordEnvVar,
#             $LogRoot, $LogPath
# OUTPUT TOKENS:
#   RESULT - Verified planned renewals / planned renewals; cleanup complete.
#            0/0 means verified cleanup-only run.
#   NO_ACTION - No eligible assignments and no staged cleanup performed.
#   ERROR - Failure or incomplete verification; count = verified / planned.
# CUSTOM FIELDS: None
# LOGGING PATH: C:\MME\AutoLogs\RDGatewayCertRemediation.log
# DESCRIPTION:
#   Consolidated Gateway/Web/Broker deployments with a single Broker (including
#   configured HA), and Gateway-only hosts without a local Web or Broker role.
#   Uses Pilot7 eligibility rules; includes eligible local Session Host listeners.
#   Gateway-only uses the local RDS provider, not deployment certificate cmdlets;
#   remote deployment membership is not evaluated. Split role deployments,
#   multi-Broker and deployed HTML5 remain held. Remote Session Hosts are
#   informational; native deployment operations may affect remote members.
#   May interrupt users. Uses native RDS certificate assignments, local Gateway
#   provider, existing IIS binding and custom local RDP listener where needed.
#   May grant NETWORK SERVICE read access to the replacement private key only.
#   Restarts TSGateway and, if changed, TermService; recovers prior running
#   affected services on failure. No automatic certificate rollback or reboot.
#   No direct HTTP.sys 3392 changes, firewall changes or old cert deletion.
#   Deletes only the validated staged PFX and named password file after complete
#   successful verification and disposal of certificate/password objects.
#   Retains staged inputs on configuration/verification failure. Logs no secrets.
#   Pilot2: bounded explicit service controls, exportability check in memory,
#   baseline TLS, HTTP.sys property integrity and verified cleanup-only retry.
#   A partial cleanup with no remaining PFX requires manual password-file review.
#   Pilot3: resolve legacy CSP containers exposed through CNG for listener ACLs.
#   Pilot4: use a fresh IIS ServerManager for each HTML5 inspection.
#   Pilot5: restore Gateway-only local binding with transport and TLS verification.
#   Pilot6: refresh the IISAdministration view before each HTML5 inspection.
#   Pilot7: one state-gated retry for native RDS connection failures; failure-only
#   diagnostics capture operation, deployment thumbprints, WinRM and RDS events.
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
$LogPath = Join-Path $LogRoot 'RDGatewayCertRemediation.log'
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
                if ($Data) { $script:ImportPassword = $Secure.Copy(); Write-Log "[PFX] Read successful via $($Candidate.Mode)"; break }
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
    $script:PfxObjects = @($Data.EndEntityCertificates) + @($Data.OtherCertificates)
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
            # Refresh the module-owned view for every pass; do not dispose it directly.
            Reset-IISServerManager -Confirm:$false -ErrorAction Stop | Out-Null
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
            finally { $Manager = $null }
        }
        catch {
            $BaseError = $_.Exception.GetBaseException()
            [pscustomobject]@{Kind='HTML5'; Status='Error'; Reason=('Unable to complete published web client inspection; Category={0}; Exception={1}; HResult={2}' -f $_.CategoryInfo.Category,$BaseError.GetType().FullName,$BaseError.HResult)}
        }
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
        finally { if ($Cert -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) { $Cert.Dispose() } }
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
                    $script:Html5Present = $true
                    Add-Assignment $Name $Thumb $Item.Certificate 'HTML5BrokerCert'
                    continue
                }
                $Type = [int]$Item.HashType
                $script:ListenerSnapshot = [pscustomobject]@{Type=$Type; Thumb=$Thumb}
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

function Read-LiveAssignments {
    $script:Findings.Clear()
    $script:Issues.Clear()
    $script:RemoteMembers = @()
    $script:Html5Present = $false
    $script:ListenerSnapshot = $null
    $script:BindingTargets = @{}
    $script:Members = @()
    $script:Topology = 'Unknown'
    $script:HA = 'Unknown'
    $script:Broker = 'None'
    foreach ($Row in $script:LocalCerts) { if ($Row.Certificate) { $Row.Certificate.Dispose() } }
    $script:LocalCerts = @()
    Import-Module ServerManager -ErrorAction Stop
    $Features = @(Get-WindowsFeature -Name RDS-Gateway,RDS-Web-Access,RDS-Connection-Broker -ErrorAction Stop)
    if ($Features.Count -ne 3) { throw 'Unable to enumerate all three required Windows features.' }
    $Installed = @($Features | Where-Object Installed | Select-Object -ExpandProperty Name)
    $Gateway = ($Installed -contains 'RDS-Gateway') -or [bool](Get-Service TSGateway -ErrorAction SilentlyContinue)
    $Web = $Installed -contains 'RDS-Web-Access'
    $BrokerLocal = ($Installed -contains 'RDS-Connection-Broker') -or [bool](Get-Service Tssdis -ErrorAction SilentlyContinue)
    $script:Gateway = $Gateway
    $script:Web = $Web
    $script:BrokerLocal = $BrokerLocal
    Write-Log "[ROLES] Gateway=$Gateway Web=$Web Broker=$BrokerLocal"
    if (-not ($Gateway -or $Web -or $BrokerLocal)) {
        $script:Topology = 'NotApplicable'
        return
    }
    $Computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $OS = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    Write-Log "[HOST] Domain=$($Computer.Domain) DomainJoined=$($Computer.PartOfDomain) OS=$($OS.Caption) Build=$($OS.BuildNumber)"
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
            $script:Members = $Members
            $Brokers = @($Members | Where-Object { @($_.Roles) -contains 'RDS-CONNECTION-BROKER' })
            if (-not @($Brokers | Where-Object { $_.Server -eq $LocalFqdn }).Count) { throw 'Local Broker not confirmed in deployment membership.' }
            $script:Topology = 'BrokerManaged'
            if ($Brokers.Count -ne 1) { throw 'Multi-Broker write pilot not authorized for untested topology.' }
            foreach ($Member in $Members) {
                if ($Member.Server -ne $LocalFqdn -and @($Member.Roles | Where-Object { $_ -in @('RDS-GATEWAY','RDS-WEB-ACCESS','RDS-CONNECTION-BROKER') }).Count) { throw 'Split deployment requires review before certificate writes.' }
            }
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
        catch { Add-Issue "Broker discovery: $($_.FullyQualifiedErrorId)" }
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
        catch { Add-Issue "Local Gateway provider: $($_.FullyQualifiedErrorId)" }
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
                    $script:BindingTargets[$Name] = [pscustomobject]@{Site=[string]$Site.Name; Binding=[string]$Binding.bindingInformation; Store=$Store; Flags=$Flags; OtherApps=$OtherApps.Count}
                    Add-Assignment $Name $Thumb (Find-LocalCert $Thumb $Store) 'IIS'
                }
            }
            if (-not $WebSites) { Add-Issue 'RD Web role installed but /RDWeb application not found.' }
        }
        catch { Add-Issue "RD Web binding discovery: $($_.FullyQualifiedErrorId)" }
    }
    Invoke-DependencyChecks -Members $Members -Computer $Computer -Web $Web
    # Record HTTP.sys only. Never use port 3392 or other unowned bindings as a trigger.
    try {
        $Http = @(& netsh.exe http show sslcert 2>&1)
        if ($LASTEXITCODE -ne 0) { throw "netsh exit code $LASTEXITCODE" }
        foreach ($Line in $Http) { Write-Log "[HTTP.SYS INFO] $Line" }
    }
    catch { Write-Log "[INFO] HTTP.sys inventory unavailable: $($_.FullyQualifiedErrorId)" }
}

# Remediation-only state. Never read or interpret Ninja evaluation stdout.
$script:ImportPassword = $null
$script:PfxObjects = @()
$script:Staged = @()
$script:ServiceBefore = @{}
$script:Planned = @()
$script:Verified = @{}
$script:MutationStarted = $false
$script:Completed = $false
$script:Failed = $false
$script:Mutex = $null
$script:OwnMutex = $false
$script:Stage = 'Initialization'
$script:CleanupOnly = $false
$script:CleanupRemoved = @()
$script:GatewayTransportBefore = @()
$script:GatewayHttpEndpoints = @()
$script:RdsWriteStarted = $null

function Assert-HealthyDiscovery {
    if ($script:Issues.Count -or $script:LogFailed) { throw 'Required live-state discovery or logging failed.' }
    if ($script:Topology -eq 'LocalGatewayOnly') {
        if (-not $script:Gateway -or $script:Web -or $script:BrokerLocal -or @($script:Findings | Where-Object Source -eq 'RDSProvider').Count -ne 1 -or @($script:Findings | Where-Object Source -eq 'Get-RDCertificate').Count) { throw 'Gateway-only scope is ambiguous.' }
    } elseif ($script:Topology -ne 'BrokerManaged' -or -not ($script:Gateway -and $script:Web -and $script:BrokerLocal)) { throw 'Unsupported topology; requires Gateway-only or consolidated Gateway/Web/Broker.' }
    if ($script:Html5Present) { throw 'Published HTML5 detected; hold before writes for dedicated validation of certificate publishing.' }
}
function Assert-Log { if ($script:LogFailed) { throw 'Logging unavailable; stop further writes.' } }
function Get-StagedInputs {
    $Files = @(Get-ChildItem -LiteralPath $CertSourceFolder -Filter '*.pfx' -File -ErrorAction Stop)
    if ($Files.Count -ne 1) {
        if ($Files.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $CertSourceFolder $PfxPasswordFileName) -PathType Leaf)) { Write-Log '[CLEANUP] Password file present without PFX; manual review required. No file deleted.' }
        throw 'Expected exactly one staged PFX.'
    }
    $Paths = @($Files[0].FullName)
    $PasswordPath = Join-Path $CertSourceFolder $PfxPasswordFileName
    if (Test-Path -LiteralPath $PasswordPath -PathType Leaf) { $Paths += $PasswordPath }
    foreach ($Path in $Paths) {
        $Item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Staged input is a reparse point.' }
        [pscustomobject]@{Path=$Item.FullName; Hash=(Get-FileHash -LiteralPath $Item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash}
    }
}
function Assert-StagedInputs {
    $Now = @(Get-StagedInputs)
    if ($Now.Count -ne $script:Staged.Count) { throw 'Staged input set changed.' }
    foreach ($File in $script:Staged) {
        if (-not @($Now | Where-Object { $_.Path -eq $File.Path -and $_.Hash -eq $File.Hash }).Count) { throw 'Staged input changed during execution.' }
    }
}
function Get-TargetInstalled {
    $Cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$script:TargetThumb" -ErrorAction Stop
    if (-not $Cert.HasPrivateKey) { $Cert.Dispose(); throw 'Replacement private key missing in LocalMachine My.' }
    return $Cert
}
function Test-ReplacementKey {
    param($Cert)
    # Verify SYSTEM can actually use the RSA key, not just HasPrivateKey.
    $Key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    if (-not $Key) { throw 'Pilot requires a usable RSA private key.' }
    try {
        $Bytes = [Text.Encoding]::UTF8.GetBytes($RunID)
        $Signature = $Key.SignData($Bytes,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if (-not $Key.VerifyData($Bytes,$Signature,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)) { throw 'Replacement RSA key verification failed.' }
    } finally { $Key.Dispose() }
}
function Assert-ReplacementExportable {
    param($Cert)
    # Actual password-protected PFX export in memory; no files, output or log payload.
    $Blob=$null; $EphemeralPassword=[guid]::NewGuid().ToString('N')
    try {
        $Blob=$Cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$EphemeralPassword)
        if (-not $Blob -or $Blob.Length -eq 0) { throw 'Replacement private key export returned no data.' }
        Write-Log '[CERT] Installed replacement PFX export succeeded in memory.'
    } catch { throw 'Replacement private key cannot be exported; hold before deployment writes.' }
    finally {
        if ($Blob) { [Array]::Clear($Blob,0,$Blob.Length) }
        $Blob=$null; $EphemeralPassword=$null
    }
}
function Grant-ListenerKeyRead {
    param($Cert)
    $Key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    $CspKey = $null
    try {
        if ($Key -is [Security.Cryptography.RSACng]) {
            if (-not $Key.Key.IsMachineKey -or $Key.Key.IsEphemeral) { throw 'Listener CNG key is not a persisted machine key.' }
            $Provider = $Key.Key.Provider.Provider
            if ($Provider -eq 'Microsoft Software Key Storage Provider') {
                $KeyRoot = "$env:ProgramData\Microsoft\Crypto\Keys"
                $ContainerName = $Key.Key.UniqueName
                Write-Log "[KEY] Provider=$Provider Storage=CNG"
            } else {
                # Windows can expose a legacy CryptoAPI key through a translated CNG handle.
                # Resolve the actual legacy container through the same certificate (PS 5.1).
                $CspKey = $Cert.PrivateKey
                if ($CspKey -isnot [Security.Cryptography.RSACryptoServiceProvider] -or $CspKey.CspKeyContainerInfo.ProviderName -ne $Provider) { throw 'Unsupported listener key provider; no matching legacy CSP container.' }
                Write-Log "[KEY] Provider=$Provider LegacyCspViaCng=True"
            }
        } elseif ($Key -is [Security.Cryptography.RSACryptoServiceProvider]) {
            $CspKey = $Key
        } else { throw 'Unsupported listener private key type.' }
        if ($CspKey) {
            $Info = $CspKey.CspKeyContainerInfo
            if (-not $Info.MachineKeyStore -or $Info.HardwareDevice) { throw 'Unsupported listener key container.' }
            $KeyRoot = "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys"
            $ContainerName = $Info.UniqueKeyContainerName
            Write-Log "[KEY] Provider=$($Info.ProviderName) Storage=LegacyCSP"
        }
        if ([string]::IsNullOrWhiteSpace($ContainerName) -or $ContainerName -in @('.','..') -or $ContainerName.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) { throw 'Invalid listener private key container name.' }
        $Path = Join-Path $KeyRoot $ContainerName
        $Item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($Item.PSIsContainer -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected private key file.' }
        $Sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-20')
        $Acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $Read = [Security.AccessControl.FileSystemRights]::Read
        $Rules = @($Acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $Sid })
        if (@($Rules | Where-Object { $_.AccessControlType -eq 'Deny' -and ($_.FileSystemRights -band $Read) }).Count) { throw 'Explicit NETWORK SERVICE deny on replacement key; manual review.' }
        if (-not @($Rules | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $Read) -eq $Read }).Count) {
            Assert-Log
            $Rule = [Security.AccessControl.FileSystemAccessRule]::new($Sid,$Read,[Security.AccessControl.AccessControlType]::Allow)
            $Acl.AddAccessRule($Rule)
            Set-Acl -LiteralPath $Path -AclObject $Acl -ErrorAction Stop
            Write-Log '[KEY] Granted NETWORK SERVICE read on replacement key only.'
        }
        $Check = Get-Acl -LiteralPath $Path -ErrorAction Stop
        if (-not @($Check.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $Sid -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $Read) -eq $Read }).Count) { throw 'Replacement listener key ACL verification failed.' }
        Write-Log '[KEY] NETWORK SERVICE read ACE verified; effective access tested by listener TLS check.'
    } finally {
        try {
            if ($CspKey -and -not [object]::ReferenceEquals($CspKey,$Key)) { $CspKey.Dispose() }
        } finally { if ($Key) { $Key.Dispose() } }
    }
}
function Save-ServiceTree {
    param([string]$Name)
    if ($script:ServiceBefore.ContainsKey($Name)) { return }
    $Svc = Get-Service -Name $Name -ErrorAction Stop
    if ($Svc.Status -notin @('Running','Stopped')) { throw 'Service in transitional state.' }
    $script:ServiceBefore[$Name] = [string]$Svc.Status
    Write-Log "[SERVICE BEFORE] $Name=$($Svc.Status)"
    foreach ($Child in $Svc.DependentServices) { Save-ServiceTree $Child.Name }
}
function Invoke-ServiceControl {
    param([string]$Name,[ValidateSet('start','stop')][string]$Verb,[datetime]$Deadline)
    if ($Name -match '["\r\n]' -or [string]::IsNullOrWhiteSpace($Name)) { throw 'Invalid service name.' }
    $Remaining=[int][Math]::Floor(($Deadline-[datetime]::UtcNow).TotalMilliseconds)
    if ($Remaining -le 0) { throw 'Service control deadline reached.' }
    $Info=New-Object Diagnostics.ProcessStartInfo
    $Info.FileName=Join-Path $env:SystemRoot 'System32\sc.exe'
    $Info.Arguments=('{0} "{1}"' -f $Verb,$Name)
    $Info.UseShellExecute=$false; $Info.CreateNoWindow=$true
    $Info.RedirectStandardOutput=$true; $Info.RedirectStandardError=$true
    $Process=[Diagnostics.Process]::Start($Info)
    try {
        $Out=$Process.StandardOutput.ReadToEndAsync(); $Err=$Process.StandardError.ReadToEndAsync()
        if (-not $Process.WaitForExit([Math]::Min(15000,$Remaining))) {
            # Kill only the hung sc.exe client, never the service process.
            try { $Process.Kill() } catch { }
            throw "Service control request timed out: $Name $Verb"
        }
        if ($Process.ExitCode -ne 0) { throw "Service control failed: $Name $Verb code=$($Process.ExitCode)" }
        Write-Log "[SERVICE CONTROL] $Name $Verb accepted"
    } finally { $Process.Dispose() }
}
function Wait-ServiceState {
    param([string]$Name,[string]$Desired,[datetime]$Deadline)
    do {
        $Status=[string](Get-Service -Name $Name -ErrorAction Stop).Status
        if ($Status -eq $Desired) { return }
        if ([datetime]::UtcNow -ge $Deadline) { throw "Service transition timed out: $Name desired=$Desired actual=$Status" }
        Start-Sleep -Milliseconds 500
    } while ($true)
}
function Stop-ServiceTreeBounded {
    param([string]$Name,[datetime]$Deadline)
    if (-not $script:ServiceBefore.ContainsKey($Name)) { throw "Unplanned dependent service: $Name" }
    $Svc=Get-Service -Name $Name -ErrorAction Stop
    foreach ($Child in $Svc.DependentServices) {
        if (-not $script:ServiceBefore.ContainsKey($Child.Name)) { throw "Unplanned dependent service: $($Child.Name)" }
        if ($Child.Status -ne 'Stopped') { Stop-ServiceTreeBounded $Child.Name $Deadline }
    }
    $Status=[string](Get-Service -Name $Name -ErrorAction Stop).Status
    if ($Status -eq 'Stopped') { return }
    if ($script:ServiceBefore[$Name] -ne 'Running') { throw "Unexpected running service: $Name" }
    if ($Status -eq 'StopPending') { Wait-ServiceState $Name 'Stopped' $Deadline; return }
    if ($Status -ne 'Running') { throw "Unexpected service state before stop: $Name $Status" }
    Invoke-ServiceControl $Name 'stop' $Deadline
    Wait-ServiceState $Name 'Stopped' $Deadline
    Write-Log "[SERVICE] $Name Stopped"
}
function Start-PreviouslyRunning {
    # Shared recovery budget; dependencies first. Never kill a service process or restore certificates.
    $Deadline=[datetime]::UtcNow.AddSeconds(180)
    $Attempts=@{}
    do {
        $Remaining=@()
        foreach ($Name in @($script:ServiceBefore.Keys | Sort-Object)) {
            if ($script:ServiceBefore[$Name] -ne 'Running') { continue }
            try {
                $Svc=Get-Service -Name $Name -ErrorAction Stop
                if ($Svc.Status -eq 'Running') { continue }
                $Remaining += $Name
                if ($Svc.Status -ne 'Stopped' -or [datetime]::UtcNow -ge $Deadline) { continue }
                if (@($Svc.ServicesDependedOn | Where-Object Status -ne 'Running').Count) { continue }
                if ([int]$Attempts[$Name] -ge 2) { continue }
                $Attempts[$Name]=[int]$Attempts[$Name]+1
                Invoke-ServiceControl $Name 'start' $Deadline
            } catch { Write-Log "[SERVICE RECOVERY WARNING] $Name $($_.FullyQualifiedErrorId)" }
        }
        if (-not $Remaining.Count) { break }
        if ([datetime]::UtcNow -lt $Deadline) { Start-Sleep -Milliseconds 500 }
    } while ([datetime]::UtcNow -lt $Deadline)
    Assert-ServiceHealth
}
function Assert-ServiceHealth {
    $Unhealthy=@()
    foreach ($Name in @($script:ServiceBefore.Keys | Sort-Object)) {
        try { $Status=[string](Get-Service -Name $Name -ErrorAction Stop).Status }
        catch { $Status='Unknown' }
        if ($Status -ne $script:ServiceBefore[$Name]) { $Unhealthy += $Name }
        Write-Log "[SERVICE VERIFIED] $Name Expected=$($script:ServiceBefore[$Name]) Actual=$Status"
    }
    if ($Unhealthy.Count) { throw "Service recovery incomplete: $($Unhealthy -join ',')" }
}
function Restart-AffectedService {
    param([string]$Name,[switch]$BindGateway)
    Assert-Log
    Write-Log "[SERVICE] Stopping $Name and recorded running dependents"
    try {
        Stop-ServiceTreeBounded $Name ([datetime]::UtcNow.AddSeconds(90))
        if ($BindGateway) {
            Assert-Log
            Set-Item -Path 'RDS:\GatewayServer\SSLCertificate\Thumbprint' -Value $script:TargetThumb -ErrorAction Stop | Out-Null
        }
    } finally {
        Write-Log "[SERVICE] Recovering $Name and previously running services"
        Start-PreviouslyRunning
    }
    Assert-ServiceHealth
}
function Get-HttpBindingKeys {
    # Capture each full binding block, including hashes, store, AppID and flags.
    $Lines=@(& netsh.exe http show sslcert 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'HTTP.sys binding inventory failed.' }
    $Block=$null
    foreach ($Line in $Lines) {
        $Text=([string]$Line).Trim()
        if ($Text -match '^(IP:port|Hostname:port|CCS port|Scoped CCS)\s*:\s*(.+?)\s*$') {
            if ($Block) { $Block }
            $Block=[pscustomobject]@{Kind=$Matches[1];Endpoint=$Matches[2];Thumb=$null;Properties=@()}
        } elseif ($Block -and $Text) {
            if ($Text -match '^Certificate Hash\s*:\s*(.+)$') { $Block.Thumb=Normalize-Thumbprint $Matches[1] }
            else { $Block.Properties += $Text }
        }
    }
    if ($Block) { $Block }
}
function Test-OwnedHttpBinding {
    param($Block)
    if ($script:OriginalTopology -eq 'LocalGatewayOnly' -and $Block.Kind -eq 'IP:port' -and $script:GatewayHttpEndpoints -contains $Block.Endpoint) { return $true }
    foreach ($B in $script:BindingTargets.Values) {
        if ($B.Binding -notmatch '^(.*):(\d+):([^:]*)$') { throw 'Unable to parse owned HTTPS binding.' }
        $IP=$Matches[1]; $Port=$Matches[2]; $HostName=$Matches[3]
        if (($B.Flags -band 1) -ne 0) {
            if ($HostName -and $Block.Kind -eq 'Hostname:port' -and $Block.Endpoint -eq "${HostName}:$Port") { return $true }
        } elseif ($Block.Kind -eq 'IP:port') {
            if ($IP -in @('*','0.0.0.0','')) {
                if ($Block.Endpoint -in @("0.0.0.0:$Port","[::]:$Port")) { return $true }
            } elseif ($Block.Endpoint -eq "${IP}:$Port") { return $true }
        }
    }
    return $false
}
function Assert-HttpBindingKeys {
    $After=@(Get-HttpBindingKeys | Where-Object Endpoint -notmatch '(^|:)3392$')
    if (-not $After.Count -or $After.Count -ne $script:HttpKeys.Count) { throw 'HTTP.sys endpoint inventory changed outside informational 3392.' }
    if (@($After | Where-Object { $_.Kind -in @('IP:port','Hostname:port') -and -not $_.Thumb }).Count) { throw 'HTTP.sys certificate hash unavailable.' }
    foreach ($Before in $script:HttpKeys) {
        $Rows=@($After | Where-Object { $_.Kind -eq $Before.Kind -and $_.Endpoint -eq $Before.Endpoint })
        if ($Rows.Count -ne 1) { throw "HTTP.sys endpoint missing or ambiguous: $($Before.Endpoint)" }
        $Current=$Rows[0]
        if (($Before.Properties -join "`n") -cne ($Current.Properties -join "`n")) { throw "HTTP.sys binding properties changed: $($Before.Endpoint)" }
        if ($Before.Thumb -ne $Current.Thumb) {
            if (-not (Test-OwnedHttpBinding $Before) -or $Current.Thumb -ne $script:TargetThumb -or $LegacyThumbprints -notcontains $Before.Thumb) { throw "Unexpected HTTP.sys certificate change: $($Before.Endpoint)" }
        }
    }
    Write-Log '[HTTP.SYS VERIFIED] Non-3392 endpoints and binding properties preserved; only approved certificate changes allowed.'
}
function Get-IisSnapshot {
    if ($script:OriginalTopology -eq 'LocalGatewayOnly') {
        $IisFeature = Get-WindowsFeature -Name Web-Server -ErrorAction Stop
        if (-not $IisFeature) { throw 'IIS feature state could not be established.' }
        if (-not $IisFeature.Installed) { return }
    }
    Import-Module WebAdministration -ErrorAction Stop
    foreach ($Site in Get-Website -ErrorAction Stop) {
        foreach ($Binding in Get-WebBinding -Name $Site.Name -ErrorAction Stop) {
            [pscustomobject]@{Key=('{0}|{1}|{2}' -f $Site.Name,$Binding.protocol,$Binding.bindingInformation); Thumb=(Normalize-Thumbprint $Binding.certificateHash); Store=[string]$Binding.certificateStoreName; Flags=[int]$Binding.sslFlags; Site=[string]$Site.Name; Protocol=[string]$Binding.protocol; Binding=[string]$Binding.bindingInformation}
        }
    }
}
function Assert-IisIntegrity {
    $After = @(Get-IisSnapshot)
    if ($After.Count -ne $script:IisBefore.Count) { throw 'IIS binding count changed.' }
    foreach ($Before in $script:IisBefore) {
        $Rows = @($After | Where-Object Key -eq $Before.Key)
        if ($Rows.Count -ne 1 -or $Rows[0].Store -ne $Before.Store -or $Rows[0].Flags -ne $Before.Flags) { throw 'IIS binding identity, store, port or flags changed.' }
        if ($Rows[0].Thumb -ne $Before.Thumb) {
            if ($script:AllowedIisKeys -notcontains $Before.Key -or $Rows[0].Thumb -ne $script:TargetThumb) { throw 'Unexpected IIS certificate change.' }
        }
    }
}
function Get-LocalGatewayTransports {
    $Settings=@(Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGatewayServerSettings -ErrorAction Stop)
    if ($Settings.Count -ne 1) { throw 'Gateway transport settings missing or ambiguous.' }
    # Microsoft WMI: transport 0 is RPC over HTTP, 1 is HTTP; UDP is not changed.
    foreach ($Transport in @(0,1)) {
        $Enabled=Invoke-CimMethod -InputObject $Settings[0] -MethodName IsTransportEnabled -Arguments @{TransportType=[uint16]$Transport} -ErrorAction Stop
        if ($null -eq $Enabled.ReturnValue -or $Enabled.ReturnValue -ne 0 -or $null -eq $Enabled.Enabled) { throw 'Unable to establish Gateway transport state.' }
        if (-not $Enabled.Enabled) { continue }
        $Data=Invoke-CimMethod -InputObject $Settings[0] -MethodName GetIPAndPort -Arguments @{TransportType=[uint16]$Transport} -ErrorAction Stop
        if ($null -eq $Data.ReturnValue -or $Data.ReturnValue -ne 0 -or [int]$Data.Port -lt 1 -or [int]$Data.Port -gt 65535 -or [int]$Data.Port -eq 3392) { throw 'Unable to establish Gateway HTTPS transport endpoint.' }
        $IP=$null
        if (-not [Net.IPAddress]::TryParse(([string]$Data.IPAddress).Trim('[',']'),[ref]$IP)) { throw 'Gateway transport IP address unavailable or ambiguous.' }
        $Address=$IP.ToString(); $Port=[int]$Data.Port
        $Endpoint=if ($IP.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { "[${Address}]:$Port" } else { "${Address}:$Port" }
        [pscustomobject]@{Transport=$Transport; Address=$Address; Port=$Port; Endpoint=$Endpoint}
    }
}
function Initialize-LocalGatewayBindings {
    $Gateway=@($script:Before | Where-Object Source -eq 'RDSProvider')
    if ($Gateway.Count -ne 1 -or $Gateway[0].State -notin @('Current','NeedsRenewal')) { throw 'Gateway binding is not a confirmed MME assignment.' }
    $Thumb=$Gateway[0].Thumbprint
    $script:GatewayTransportBefore=@(Get-LocalGatewayTransports)
    if (-not $script:GatewayTransportBefore.Count) { throw 'No enabled Gateway TCP transport identified.' }
    foreach ($T in $script:GatewayTransportBefore) {
        $Rows=@($script:HttpKeys | Where-Object { $_.Kind -eq 'IP:port' -and $_.Endpoint -eq $T.Endpoint })
        if ($Rows.Count -ne 1 -or $Rows[0].Thumb -ne $Thumb -or -not @($Rows[0].Properties | Where-Object { $_ -match '^Certificate Store Name\s*:\s*My$' }).Count) { throw "Gateway transport binding does not match provider certificate or store: $($T.Endpoint)" }
        $script:GatewayHttpEndpoints += $T.Endpoint
        Write-Log "[GATEWAY TRANSPORT] Type=$($T.Transport) Endpoint=$($T.Endpoint) Thumb=$Thumb"
    }
    $script:GatewayHttpEndpoints=@($script:GatewayHttpEndpoints | Sort-Object -Unique)
    # The native Gateway provider may affect its IIS HTTPS binding. Authorize
    # only an exact, confirmed Gateway RPC site; hold overlapping shared sites.
    foreach ($B in @($script:IisBefore | Where-Object Protocol -eq 'https')) {
        if ($B.Binding -notmatch '^(.*):(\d+):([^:]*)$') { throw 'Unable to parse IIS HTTPS binding.' }
        $Address=$Matches[1].Trim('[',']'); $Port=[int]$Matches[2]; $Name=$Matches[3]
        $Overlapping=@($script:GatewayTransportBefore | Where-Object { $_.Port -eq $Port -and ($Address -in @('*','','0.0.0.0','::') -or $_.Address -in @('0.0.0.0','::') -or $_.Address -eq $Address) })
        if (-not $Overlapping.Count) { continue }
        $Exact=@($Overlapping | Where-Object { $_.Address -eq $Address -or ($Address -in @('*','') -and $_.Address -in @('0.0.0.0','::')) })
        if (-not $Exact.Count -or $Name -or $B.Flags -ne 0 -or $B.Thumb -ne $Thumb -or $B.Store -ne 'My') { throw "Gateway HTTPS endpoint overlaps an ambiguous IIS binding: $($B.Key)" }
        $Apps=@(Get-WebApplication -Site $B.Site -ErrorAction Stop)
        if (-not @($Apps | Where-Object Path -match '^/(Rpc|RpcWithCert)(/|$)').Count -or @($Apps | Where-Object Path -notmatch '^/(Rpc|RpcWithCert)(/|$)').Count) { throw "Gateway HTTPS endpoint overlaps an unrelated or unconfirmed IIS site: $($B.Site)" }
        $script:AllowedIisKeys += $B.Key
        Write-Log "[GATEWAY IIS] Confirmed RPC binding=$($B.Key)"
    }
}
function Verify-LocalGatewayPresentation {
    param([switch]$Baseline)
    $After=@(Get-LocalGatewayTransports)
    if ($After.Count -ne $script:GatewayTransportBefore.Count -or @(Compare-Object -ReferenceObject $script:GatewayTransportBefore -DifferenceObject $After -Property Transport,Endpoint).Count) { throw 'Gateway transport address, port or enabled state changed.' }
    $Finding=@($script:Findings | Where-Object Source -eq 'RDSProvider')
    if ($Finding.Count -ne 1) { throw 'Gateway assignment missing from verification.' }
    $Expected=$Finding[0].Thumbprint
    if (-not $Baseline -and $Expected -ne $script:TargetThumb) { throw 'Gateway assignment is not current.' }
    $Http=@(Get-HttpBindingKeys)
    foreach ($T in $After) {
        $Rows=@($Http | Where-Object { $_.Kind -eq 'IP:port' -and $_.Endpoint -eq $T.Endpoint })
        if ($Rows.Count -ne 1 -or $Rows[0].Thumb -ne $Expected) { throw "Gateway HTTP.sys certificate differs from provider: $($T.Endpoint)" }
        $ConnectAddress=if ($T.Address -eq '0.0.0.0') { '127.0.0.1' } elseif ($T.Address -eq '::') { '::1' } else { $T.Address }
        Test-LiveTls $ConnectAddress $T.Port $env:COMPUTERNAME $Expected
    }
    $CurrentIis=@(Get-IisSnapshot)
    foreach ($Key in $script:AllowedIisKeys) {
        $Rows=@($CurrentIis | Where-Object Key -eq $Key)
        if ($Rows.Count -ne 1 -or $Rows[0].Thumb -ne $Expected) { throw "Gateway IIS certificate differs from provider: $Key" }
    }
    Write-Log '[GATEWAY VERIFIED] HTTPS transport configuration and TLS presentation match Gateway certificate.'
}
function Read-GatewayThumb {
    $Item = Get-Item 'RDS:\GatewayServer\SSLCertificate\Thumbprint' -ErrorAction Stop
    $Thumb = Normalize-Thumbprint $Item.CurrentValue
    if (-not $Thumb) { $Thumb = Normalize-Thumbprint $Item.Value }
    if (-not $Thumb) { throw 'Gateway thumbprint unavailable.' }
    return $Thumb
}
# Native thumbprint operations never receive the staged password. Still omit
# potentially sensitive exception/event payloads; never dump invocation objects.
function Format-RdsDiagnosticText {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '(none)' }
    if ($Value -match '(?i)password|passwd|\bpwd\b|secret|private\s*key|credential|access\s*token|bearer|authorization|connection\s*string|connectionstring|data\s*source\s*=|user\s*id\s*=|encodedcommand|BEGIN [A-Z ]*KEY|[A-Za-z0-9+/]{80,}={0,2}') { return '[omitted: potentially sensitive text]' }
    $Value = $Value -replace '[\x00-\x1f\x7f]+',' '
    if ($Value.Length -gt 1000) { $Value=$Value.Substring(0,1000)+' [truncated]' }
    return $Value
}
function Write-RdsNativeError {
    param([string]$Operation,[System.Management.Automation.ErrorRecord]$Record)
    $Ex=$Record.Exception
    $Base=$Ex.GetBaseException()
    Write-Log "[RDS NATIVE ERROR] Operation=$Operation Category=$($Record.CategoryInfo.Category) ErrorId=$(Format-RdsDiagnosticText $Record.FullyQualifiedErrorId) Exception=$($Ex.GetType().FullName) HResult=$($Ex.HResult) BaseException=$($Base.GetType().FullName) BaseHResult=$($Base.HResult)"
    Write-Log "[RDS NATIVE MESSAGE] Operation=$Operation Message=$(Format-RdsDiagnosticText $Ex.Message) BaseMessage=$(Format-RdsDiagnosticText $Base.Message)"
    if ($Record.ErrorDetails -and $Record.ErrorDetails.Message) { Write-Log "[RDS NATIVE DETAIL] Operation=$Operation Message=$(Format-RdsDiagnosticText $Record.ErrorDetails.Message)" }
}
function Test-RdsConnectionError {
    param([System.Management.Automation.ErrorRecord]$Record)
    return ([string]$Record.FullyQualifiedErrorId -match '^ConnectionAttemptFailed(?:,|$)')
}
function Read-RoleThumb {
    param([string]$Role)
    for ($Attempt=1; $Attempt -le 2; $Attempt++) {
        try {
            $Rows = @(Get-RDCertificate -Role $Role -ConnectionBroker $script:Broker -ErrorAction Stop)
            if ($Rows.Count -ne 1) { throw "Role certificate verification ambiguous: $Role" }
            return (Normalize-Thumbprint $Rows[0].Thumbprint)
        } catch {
            Write-RdsNativeError "Get-RDCertificate/$Role/Attempt$Attempt" $_
            if ($Attempt -ge 2 -or -not (Test-RdsConnectionError $_)) { throw }
            Write-Log "[RDS RETRY] Read-only role query $Role after connection failure."
            Start-Sleep -Seconds 5
        }
    }
}
function Assert-RdsRetryState {
    # A failed native write can be partially applied. Retry only if every role
    # is still in its previously known state, and topology and protections agree.
    Assert-Log
    Assert-StagedInputs
    Assert-ServiceHealth
    Assert-IisIntegrity
    Assert-HttpBindingKeys
    $MembersNow=@(Get-RDServer -ConnectionBroker $script:Broker -ErrorAction Stop | ForEach-Object { "$($_.Server)|$(@($_.Roles | Sort-Object) -join ',')" } | Sort-Object)
    if ($MembersNow.Count -ne $script:MemberBefore.Count -or @(Compare-Object -ReferenceObject $script:MemberBefore -DifferenceObject $MembersNow).Count) { throw 'Deployment membership changed; no retry.' }
    $Rows=@(Get-RDCertificate -ConnectionBroker $script:Broker -ErrorAction Stop)
    $ExpectedRoles=@($script:Before | Where-Object Source -eq 'Get-RDCertificate')
    if ($Rows.Count -ne $ExpectedRoles.Count) { throw 'Deployment assignment count changed; no retry.' }
    foreach ($Finding in $ExpectedRoles) {
        $Name=$Finding.Name.Substring('Deployment.'.Length)
        $Match=@($Rows | Where-Object { [string]$_.Role -eq $Name })
        $Expected=if ($script:Verified.ContainsKey($Finding.Name)) { $script:TargetThumb } else { $Finding.Thumbprint }
        if ($Match.Count -ne 1 -or (Normalize-Thumbprint $Match[0].Thumbprint) -ne $Expected) { throw "Deployment assignment changed after failed operation: $Name; no retry." }
    }
    Assert-Log
}
function Write-RdsFailureDiagnostics {
    # Best effort, read-only, only after a failed Broker-managed deployment stage.
    # All findings go to this run's log; no remote session or config changes.
    Write-Log "[RDS DIAGNOSTICS] Broker=$script:Broker Context=$([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
    try {
        $Cmd=Get-Command Set-RDCertificate -ErrorAction Stop
        Write-Log "[RDS MODULE] Source=$($Cmd.Source) Version=$($Cmd.Version)"
    } catch { Write-RdsNativeError 'Command metadata' $_ }
    try {
        foreach ($Row in @(Get-RDCertificate -ConnectionBroker $script:Broker -ErrorAction Stop)) {
            $Thumb=Normalize-Thumbprint $Row.Thumbprint
            Write-Log "[RDS AFTER FAILURE] Role=$($Row.Role) Thumbprint=$Thumb Target=$($Thumb -eq $script:TargetThumb)"
        }
    } catch { Write-RdsNativeError 'Get-RDCertificate/Failure snapshot' $_ }
    try { Write-Log "[RDS AFTER FAILURE] LocalGatewayThumb=$(Read-GatewayThumb)" } catch { Write-RdsNativeError 'Local Gateway/Failure snapshot' $_ }
    try {
        foreach ($B in @(Get-IisSnapshot | Where-Object Protocol -eq 'https')) { Write-Log "[RDS AFTER FAILURE] IIS=$($B.Key) Thumbprint=$($B.Thumb) Store=$($B.Store) Flags=$($B.Flags)" }
    } catch { Write-RdsNativeError 'IIS/Failure snapshot' $_ }
    foreach ($HostName in @(@($script:Broker)+@($script:Members | ForEach-Object { [string]$_.Server }) | Where-Object { $_ } | Sort-Object -Unique)) {
        try {
            Test-WSMan -ComputerName $HostName -Authentication Kerberos -ErrorAction Stop | Out-Null
            Write-Log "[RDS WINRM] Server=$HostName Kerberos=OK"
        } catch { Write-RdsNativeError "Test-WSMan/$HostName" $_ }
    }
    if ($script:RdsWriteStarted) {
        $Logs=@('Microsoft-Windows-WinRM/Operational','Microsoft-Windows-TerminalServices-SessionBroker/Operational','Microsoft-Windows-TerminalServices-SessionBroker/Admin','Microsoft-Windows-TerminalServices-Gateway/Operational','Microsoft-Windows-RemoteDesktopServices-RDManagement/Operational')
        foreach ($Channel in $Logs) {
            try {
                $Events=@(Get-WinEvent -FilterHashtable @{LogName=$Channel; StartTime=$script:RdsWriteStarted.AddSeconds(-5); Level=@(1,2,3)} -MaxEvents 8 -ErrorAction Stop)
                foreach ($Event in $Events) {
                    Write-Log "[RDS EVENT] Log=$Channel Time=$($Event.TimeCreated) Id=$($Event.Id) Provider=$($Event.ProviderName) Message=$(Format-RdsDiagnosticText $Event.Message)"
                }
            } catch { Write-Log "[RDS EVENT] Log=$Channel Query=$($_.FullyQualifiedErrorId)" }
        }
    }
}
function Read-Listener {
    $Rows = @(Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -ErrorAction Stop)
    if ($Rows.Count -ne 1) { throw 'RDP listener state ambiguous.' }
    return $Rows[0]
}
function Assert-EligibleThumb {
    param($Actual,$Finding)
    if ($Actual -ne $Finding.Thumbprint -and $Actual -ne $script:TargetThumb) { throw 'Assignment changed since preflight; stop.' }
}
function Test-LiveTls {
    param([string]$Address,[int]$Port,[string]$ServerName,[string]$ExpectedThumb,[switch]$Rdp)
    $Tcp = New-Object Net.Sockets.TcpClient
    $Ssl = $null
    try {
        $Connect = $Tcp.BeginConnect($Address,$Port,$null,$null)
        try { if (-not $Connect.AsyncWaitHandle.WaitOne(5000)) { throw 'TCP connect timeout.' }; $Tcp.EndConnect($Connect) } finally { $Connect.AsyncWaitHandle.Close() }
        $Stream = $Tcp.GetStream(); $Stream.ReadTimeout=10000; $Stream.WriteTimeout=10000
        if ($Rdp) {
            # X.224 connection request + RDP negotiation for TLS/CredSSP (no credentials).
            [byte[]]$Request = 3,0,0,19,14,224,0,0,0,0,0,1,0,8,0,3,0,0,0
            $Stream.Write($Request,0,$Request.Length)
            [byte[]]$Header = New-Object byte[] 4
            $Read=0; while ($Read -lt 4) { $N=$Stream.Read($Header,$Read,4-$Read); if ($N -le 0) { throw 'RDP negotiation closed.' }; $Read+=$N }
            $Length=256*[int]$Header[2]+[int]$Header[3]
            if ($Header[0] -ne 3 -or $Length -ne 19) { throw 'Unexpected RDP negotiation response.' }
            [byte[]]$Reply=New-Object byte[] ($Length-4)
            $Read=0; while ($Read -lt $Reply.Length) { $N=$Stream.Read($Reply,$Read,$Reply.Length-$Read); if ($N -le 0) { throw 'RDP negotiation closed.' }; $Read+=$N }
            if ($Reply[1] -ne 208 -or $Reply[7] -ne 2 -or [BitConverter]::ToUInt32($Reply,11) -notin @(1,2,8)) { throw 'RDP server did not negotiate TLS.' }
        }
        # Local presentation check only: explicit thumbprint comparison, no trust bypass in production settings.
        $Callback = [Net.Security.RemoteCertificateValidationCallback]{ param($Sender,$Certificate,$Chain,$Errors) return $true }
        $Ssl = [Net.Security.SslStream]::new($Stream,$false,$Callback)
        $Ssl.AuthenticateAsClient($ServerName,$null,[Security.Authentication.SslProtocols]::Tls12,$false)
        if (-not $Ssl.RemoteCertificate) { throw 'TLS peer supplied no certificate.' }
        $Peer = Normalize-Thumbprint ($Ssl.RemoteCertificate.GetCertHashString())
        Write-Log "[TLS] Address=$Address Port=$Port RDP=$Rdp Thumbprint=$Peer"
        if (-not $ExpectedThumb -or $Peer -ne $ExpectedThumb) { throw 'Live TLS certificate does not match expected assignment.' }
    } finally { if ($Ssl) { $Ssl.Dispose() }; $Tcp.Close() }
}
function Verify-LocalPresentation {
    param([switch]$Baseline)
    if ($script:OriginalTopology -eq 'LocalGatewayOnly') { Verify-LocalGatewayPresentation -Baseline:$Baseline }
    $States=if ($Baseline) { @('Current','NeedsRenewal') } else { @('Current') }
    foreach ($Finding in @($script:Findings | Where-Object { $_.Source -eq 'IIS' -and $_.State -in $States })) {
        $B=$script:BindingTargets[$Finding.Name]
        if ($B.Binding -notmatch '^(.*):(\d+):([^:]*)$') { throw 'Unable to parse HTTPS binding endpoint.' }
        $Address=$Matches[1]; $Port=[int]$Matches[2]; $ServerName=$Matches[3]
        if ($Address -in @('*','0.0.0.0','')) { $Address='127.0.0.1' }; if ($Address -in @('[::]','::')) { $Address='::1' }; $Address=$Address.Trim('[',']')
        if (-not $ServerName) { $ServerName=$script:Broker }
        Test-LiveTls $Address $Port $ServerName $Finding.Thumbprint
    }
    $Listeners=@($script:Findings | Where-Object { $_.Source -eq 'RDPListener' -and $_.State -in $States })
    if ($Listeners.Count) {
        if ($Listeners.Count -ne 1) { throw 'Ambiguous local listener presentation.' }
        $RdpPort=(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber -ErrorAction Stop).PortNumber
        $TlsName=if ($script:OriginalTopology -eq 'LocalGatewayOnly') { $env:COMPUTERNAME } else { $script:Broker }
        Test-LiveTls '127.0.0.1' ([int]$RdpPort) $TlsName $Listeners[0].Thumbprint -Rdp
    }
}
function Invoke-Remediation {
    $script:Stage='Preflight'
    New-Item -Path $LogRoot -ItemType Directory -Force -ErrorAction Stop | Out-Null
    Write-Log "[START] Build=2026.12.16-rem-pilot7 Computer=$env:COMPUTERNAME Context=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) PS=$($PSVersionTable.PSVersion)"
    Assert-Log
    if (-not [Environment]::Is64BitProcess -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Native 64-bit SYSTEM execution required.' }
    $script:Mutex = [Threading.Mutex]::new($false,'Global\MME-RDS-Certificate-Renewal')
    try { $script:OwnMutex=$script:Mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $script:OwnMutex=$true }
    if (-not $script:OwnMutex) { throw 'Another remediation is running locally.' }
    $script:Staged=@(Get-StagedInputs)
    $script:TargetCert=Get-TargetCertificate
    $script:TargetThumb=Normalize-Thumbprint $script:TargetCert.Thumbprint
    Assert-StagedInputs
    $Eku=@($script:TargetCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($Eku.Count -ne 1 -or -not @($Eku[0].EnhancedKeyUsages | Where-Object Value -eq '1.3.6.1.5.5.7.3.1').Count) { throw 'Replacement missing Server Authentication EKU.' }
    Read-LiveAssignments
    Assert-HealthyDiscovery
    $script:Before=@($script:Findings.ToArray())
    $script:Planned=@($script:Before | Where-Object State -eq 'NeedsRenewal')
    if (-not $script:Planned.Count) {
        if (-not @($script:Before | Where-Object State -eq 'Current').Count) { Write-Log '[NO ACTION] No confirmed current MME assignments; staged files retained.'; return }
        $script:CleanupOnly=$true
        Write-Log '[CLEANUP ONLY] No renewals pending; verify live state before staged cleanup.'
    }
    if (-not $script:CleanupOnly -and $script:Topology -eq 'BrokerManaged' -and -not (Get-Command Set-RDCertificate -ErrorAction Stop).Parameters.ContainsKey('Thumbprint')) { throw 'Installed RDS module lacks supported thumbprint parameter.' }
    if (@($script:Before | Where-Object { $_.Source -in @('Get-RDCertificate','RDSProvider','IIS') -and $_.State -eq 'Unrelated' }).Count) { throw 'Unrelated certificate on deployment/Gateway/RDWeb; native write side effects require review.' }
    $script:OriginalTopology=$script:Topology
    $script:OriginalBroker=$script:Broker
    $script:OriginalHA=$script:HA
    $script:MemberBefore=@($script:Members | ForEach-Object { "$($_.Server)|$(@($_.Roles | Sort-Object) -join ',')" } | Sort-Object)
    $script:ListenerBefore=$script:ListenerSnapshot
    $script:HttpKeys=@(Get-HttpBindingKeys | Where-Object Endpoint -notmatch '(^|:)3392$')
    if (-not $script:HttpKeys.Count) { throw 'No non-3392 HTTP.sys bindings identified.' }
    $script:IisBefore=@(Get-IisSnapshot)
    $script:AllowedIisKeys=@()
    foreach ($B in $script:BindingTargets.Values) {
        if ($B.OtherApps -gt 0) { throw 'Shared RDWeb site with unrelated applications; hold before native writes.' }
        if ($B.Store -ne 'My') { throw 'Non-My RDWeb certificate store requires review.' }
        $script:AllowedIisKeys += "$($B.Site)|https|$($B.Binding)"
    }
    if ($script:OriginalTopology -eq 'LocalGatewayOnly') { Initialize-LocalGatewayBindings }
    foreach ($B in $script:IisBefore) { Write-Log "[IIS BEFORE] $($B.Key) Thumb=$($B.Thumb) Store=$($B.Store) Flags=$($B.Flags)" }
    if ($script:OriginalTopology -eq 'LocalGatewayOnly') {
        $Required=@('TSGateway')
        if (@($script:Before | Where-Object Source -in @('RDPListener','ListenerManaged')).Count) { $Required += 'TermService' }
        foreach ($Name in $Required) { Save-ServiceTree $Name; if ($script:ServiceBefore[$Name] -ne 'Running') { throw "Required service not running: $Name" } }
        # Preserve any installed IIS/RDP services without requiring absent roles to exist.
        foreach ($Name in @('W3SVC','WAS','TermService')) {
            if (Get-Service -Name $Name -ErrorAction SilentlyContinue) { Save-ServiceTree $Name }
        }
    } else {
        foreach ($Name in @('TSGateway','Tssdis','RDMS','W3SVC','WAS','TermService')) { Save-ServiceTree $Name; if ($script:ServiceBefore[$Name] -ne 'Running') { throw "Required service not running: $Name" } }
    }
    try { $Connections=@(Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGatewayConnection -ErrorAction Stop); Write-Log "[CONNECTIONS] Gateway=$($Connections.Count)" } catch { Write-Log '[INFO] Gateway connection count unavailable; maintenance proceeds.' }
    try { $Sessions=@(& quser.exe 2>$null); if ($LASTEXITCODE -eq 0) { Write-Log "[CONNECTIONS] LocalSessions=$([Math]::Max(0,$Sessions.Count-1))" } else { Write-Log '[INFO] Local session count unavailable or no sessions.' } } catch { Write-Log '[INFO] Local session count unavailable.' }
    Write-Log "[PLAN] Count=$($script:Planned.Count) Names=$($script:Planned.Name -join ',')"
    Assert-Log
    $script:Stage='Pre-change TLS baseline'
    Verify-LocalPresentation -Baseline
    Write-Log '[BASELINE] Local TLS presentation matches existing assignments.'
    Assert-ServiceHealth
    Assert-IisIntegrity
    Assert-HttpBindingKeys
    Assert-Log
    $script:Stage='Certificate preparation'
    Assert-StagedInputs
    $Installed=Find-LocalCert $script:TargetThumb 'My'
    if (-not $script:CleanupOnly) { $script:MutationStarted=$true }
    if (-not $Installed -or -not $Installed.HasPrivateKey) {
        if ($script:CleanupOnly) { throw 'Cleanup-only cannot import a certificate; replacement private key missing.' }
        Import-PfxCertificate -FilePath $script:Staged[0].Path -CertStoreLocation 'Cert:\LocalMachine\My' -Password $script:ImportPassword -Exportable -ErrorAction Stop | ForEach-Object { if ($_ -is [Security.Cryptography.X509Certificates.X509Certificate2]) { $_.Dispose() } }
        Write-Log '[CERT] Imported replacement into LocalMachine My.'
    }
    $Cert=Get-TargetInstalled
    try {
        Test-ReplacementKey $Cert
        if (@($script:Planned | Where-Object Source -eq 'Get-RDCertificate').Count) { Assert-ReplacementExportable $Cert }
        $Chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $Chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
            if (-not $Chain.Build($Cert)) { throw 'Replacement certificate chain is not trusted locally.' }
            Write-Log '[CERT] Local chain trust verified (revocation not checked).'
        } finally { $Chain.Dispose() }
        if (@($script:Planned | Where-Object Source -eq 'RDPListener').Count) { Grant-ListenerKeyRead $Cert }
    } finally { $Cert.Dispose() }
    if (-not $script:CleanupOnly) {
    $script:Stage='Deployment assignments'
    $GatewayChanged=$false
    foreach ($F in @($script:Planned | Where-Object Source -eq 'Get-RDCertificate')) {
        Assert-Log
        $Role=$F.Name.Substring('Deployment.'.Length)
        Write-Log "[RDS READ BEFORE] Role=$Role"
        $Actual=Read-RoleThumb $Role; Assert-EligibleThumb $Actual $F
        if ($Actual -ne $script:TargetThumb) {
            if ($Role -eq 'RDGateway') { $GatewayChanged=$true }
            if (-not $script:RdsWriteStarted) { $script:RdsWriteStarted=Get-Date }
            for ($Attempt=1; $Attempt -le 2; $Attempt++) {
                Assert-Log
                Write-Log "[WRITE] Deployment.$Role Attempt=$Attempt"
                try {
                    Set-RDCertificate -Role $Role -Thumbprint $script:TargetThumb -ConnectionBroker $script:Broker -Force -ErrorAction Stop | Out-Null
                    Write-Log "[RDS WRITE RETURNED] Role=$Role Attempt=$Attempt"
                    break
                } catch {
                    Write-RdsNativeError "Set-RDCertificate/$Role/Attempt$Attempt" $_
                    if ($Attempt -ge 2 -or -not (Test-RdsConnectionError $_)) { throw }
                    Start-Sleep -Seconds 5
                    try { Assert-RdsRetryState } catch { Write-RdsNativeError "Retry safety check/$Role" $_; throw }
                    Write-Log "[RDS RETRY] Role=$Role same planned thumbprint; verified pre-write assignment state, membership, services and binding protections."
                }
            }
        }
        Write-Log "[RDS READ AFTER] Role=$Role"
        if ((Read-RoleThumb $Role) -ne $script:TargetThumb) { throw "Role verification failed: $Role" }
        Write-Log "[RDS VERIFIED] Role=$Role Thumbprint=$script:TargetThumb"
        $script:Verified[$F.Name]=$true
        Assert-IisIntegrity
        Assert-HttpBindingKeys
    }
    $script:Stage='Local Gateway and IIS'
    $F=@($script:Before | Where-Object Source -eq 'RDSProvider')[0]
    $Actual=Read-GatewayThumb; Assert-EligibleThumb $Actual $F
    if ($Actual -ne $script:TargetThumb) { Restart-AffectedService 'TSGateway' -BindGateway; $GatewayChanged=$false }
    if ($GatewayChanged) { Restart-AffectedService 'TSGateway' }
    if ((Read-GatewayThumb) -ne $script:TargetThumb) { throw 'Local Gateway verification failed.' }
    if ($F.State -eq 'NeedsRenewal') { $script:Verified[$F.Name]=$true }
    Assert-IisIntegrity
    foreach ($F in @($script:Before | Where-Object { $_.Source -eq 'IIS' -and $_.State -in @('Current','NeedsRenewal') })) {
        Assert-Log
        $B=$script:BindingTargets[$F.Name]
        $Rows=@(Get-WebBinding -Name $B.Site -Protocol https -ErrorAction Stop | Where-Object bindingInformation -eq $B.Binding)
        if ($Rows.Count -ne 1) { throw 'RDWeb binding missing or ambiguous.' }
        $Actual=Normalize-Thumbprint $Rows[0].certificateHash; Assert-EligibleThumb $Actual $F
        if ($Actual -ne $script:TargetThumb) { $Rows[0].AddSslCertificate($script:TargetThumb,$B.Store); Write-Log "[WRITE] $($F.Name)" }
        $Rows=@(Get-WebBinding -Name $B.Site -Protocol https -ErrorAction Stop | Where-Object bindingInformation -eq $B.Binding)
        if ($Rows.Count -ne 1 -or (Normalize-Thumbprint $Rows[0].certificateHash) -ne $script:TargetThumb) { throw 'RDWeb binding verification failed.' }
        if ($F.State -eq 'NeedsRenewal') { $script:Verified[$F.Name]=$true }
    }
    Assert-IisIntegrity
    $script:Stage='Local RDP listener'
    foreach ($F in @($script:Planned | Where-Object Source -eq 'RDPListener')) {
        Assert-Log
        $Cert=Get-TargetInstalled
        try { Grant-ListenerKeyRead $Cert } finally { $Cert.Dispose() }
        $Listener=Read-Listener
        if ([int]$Listener.SSLCertificateSHA1HashType -ne 3) { throw 'Listener no longer custom-managed.' }
        $Actual=Normalize-Thumbprint $Listener.SSLCertificateSHA1Hash; Assert-EligibleThumb $Actual $F
        if ($Actual -ne $script:TargetThumb) {
            Set-CimInstance -InputObject $Listener -Property @{SSLCertificateSHA1Hash=$script:TargetThumb} -ErrorAction Stop | Out-Null
            Write-Log '[WRITE] Local custom RDP-Tcp listener.'
            Restart-AffectedService 'TermService'
        }
        $Listener=Read-Listener
        if ([int]$Listener.SSLCertificateSHA1HashType -ne 3 -or (Normalize-Thumbprint $Listener.SSLCertificateSHA1Hash) -ne $script:TargetThumb) { throw 'Local listener verification failed.' }
        $script:Verified[$F.Name]=$true
    }
    } # End certificate/service write path. Cleanup-only uses the same final verification.
    $script:Stage='Final verification'
    if (-not $script:CleanupOnly) { Start-PreviouslyRunning }
    Assert-ServiceHealth
    Assert-IisIntegrity
    Read-LiveAssignments
    Assert-HealthyDiscovery
    if ($script:Topology -ne $script:OriginalTopology -or $script:Broker -ne $script:OriginalBroker -or $script:HA -ne $script:OriginalHA) { throw 'Broker or HA topology changed.' }
    $MemberAfter=@($script:Members | ForEach-Object { "$($_.Server)|$(@($_.Roles | Sort-Object) -join ',')" } | Sort-Object)
    if ($script:MemberBefore.Count -ne $MemberAfter.Count -or ($script:MemberBefore.Count -gt 0 -and @(Compare-Object -ReferenceObject $script:MemberBefore -DifferenceObject $MemberAfter).Count)) { throw 'Deployment membership changed.' }
    if ($script:ListenerBefore -and -not @($script:Planned | Where-Object Source -eq 'RDPListener').Count) {
        if (-not $script:ListenerSnapshot -or $script:ListenerSnapshot.Type -ne $script:ListenerBefore.Type -or $script:ListenerSnapshot.Thumb -ne $script:ListenerBefore.Thumb) { throw 'Unplanned local listener change.' }
    }
    Assert-HttpBindingKeys
    if (@($script:Findings | Where-Object State -eq 'NeedsRenewal').Count) { throw 'Remaining eligible assignments after remediation.' }
    foreach ($F in $script:Before) {
        $Rows=@($script:Findings | Where-Object Name -eq $F.Name)
        if ($Rows.Count -ne 1) { throw 'Assignment disappeared or became ambiguous.' }
        if ($F.State -in @('Current','NeedsRenewal') -and $Rows[0].State -ne 'Current') { throw 'Expected assignment is not current.' }
        if ($F.State -eq 'Unrelated' -and ($Rows[0].State -ne 'Unrelated' -or $Rows[0].Thumbprint -ne $F.Thumbprint)) { throw 'Unrelated assignment changed.' }
    }
    if ($script:Findings.Count -ne $script:Before.Count) { throw 'Assignment set changed.' }
    Verify-LocalPresentation
    if ($script:Verified.Count -ne $script:Planned.Count) { throw 'Verified renewal count does not match plan.' }
    Assert-ServiceHealth
    Assert-IisIntegrity
    Assert-Log
    Assert-StagedInputs
    $script:Completed=$true
}
# One finalization path. Cleanup is deliberately outside finally and only on success.
try { Invoke-Remediation 3>$null 4>$null 5>$null 6>$null | Out-Null }
catch {
    $script:Completed=$false
    # Our own fixed errors and safe error identifiers, never raw exception text.
    Write-Log "[ERROR] Stage=$script:Stage ErrorId=$($_.FullyQualifiedErrorId) Category=$($_.CategoryInfo.Category)"
    if ($script:MutationStarted) {
        try { Start-PreviouslyRunning 3>$null 4>$null 5>$null 6>$null | Out-Null } catch { Write-Log '[ERROR] Service recovery incomplete; inspect service verification entries.' }
        try { Assert-ServiceHealth } catch { Write-Log '[ERROR] Final service state differs from baseline.' }
    }
    if ($script:Stage -eq 'Deployment assignments' -and $script:Topology -eq 'BrokerManaged') {
        try { Write-RdsFailureDiagnostics 3>$null 4>$null 5>$null 6>$null | Out-Null } catch { Write-Log '[RDS DIAGNOSTICS] Collection incomplete.' }
    }
    $script:Failed=$true
}
finally {
    try {
        foreach ($Row in $script:LocalCerts) { if ($Row.Certificate) { $Row.Certificate.Dispose() } }
        foreach ($Cert in $script:PfxObjects) { if ($Cert) { $Cert.Dispose() } }
        if ($script:TargetCert) { $script:TargetCert.Dispose() }
        if ($script:ImportPassword) { $script:ImportPassword.Dispose() }
    } catch { $script:Completed=$false; $script:Failed=$true; Write-Log '[ERROR] Certificate object disposal failed.' }
    $script:LocalCerts=@(); $script:PfxObjects=@(); $script:TargetCert=$null; $script:ImportPassword=$null; $script:PfxPasswordPlain=$null
}
try {
    if ($script:Completed -and -not $script:LogFailed) {
        $script:Stage='Staged input cleanup'
        Assert-StagedInputs
        # Hold exclusive access to every staged file simultaneously, then release all handles.
        $Handles=@()
        try {
            foreach ($File in $script:Staged) { $Handles += [IO.File]::Open($File.Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None) }
        } finally { foreach ($Handle in $Handles) { $Handle.Dispose() }; $Handles=@() }
        Assert-StagedInputs
        Write-Log '[CLEANUP] Verification complete; removing staged inputs.'
        Assert-Log
        # PFX first: if the PFX cannot be deleted, retain its password for a verified retry.
        # Retry transient file locks only; do not force-unlock, rename or delete changed inputs.
        foreach ($File in $script:Staged) {
            Assert-Log
            for ($Attempt=1; $Attempt -le 3; $Attempt++) {
                if ((Get-FileHash -LiteralPath $File.Path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $File.Hash) { throw 'Staged input changed before deletion.' }
                try { Remove-Item -LiteralPath $File.Path -Force -ErrorAction Stop; break }
                catch { if ($Attempt -eq 3) { throw }; Start-Sleep -Seconds 1 }
            }
            if (Test-Path -LiteralPath $File.Path) { throw 'Staged input remains after cleanup.' }
            $script:CleanupRemoved += $File.Path
            Write-Log "[CLEANUP] Removed $([IO.Path]::GetFileName($File.Path))"
        }
    }
} catch {
    $script:Failed=$true
    Write-Log "[ERROR] Stage=$script:Stage ErrorId=$($_.FullyQualifiedErrorId); certificate changes retained."
    foreach ($File in $script:Staged) {
        try { $Present=Test-Path -LiteralPath $File.Path -ErrorAction Stop; Write-Log "[CLEANUP STATE] File=$([IO.Path]::GetFileName($File.Path)) Present=$Present" }
        catch { Write-Log '[CLEANUP STATE] Unable to confirm remaining file state.' }
    }
    if ($script:CleanupRemoved.Count) { Write-Log '[CLEANUP] Partial removal; if PFX is absent, manually review remaining password file. No deletion without validated staged identity.' }
}
finally {
    if ($script:Mutex) { try { if ($script:OwnMutex) { $script:Mutex.ReleaseMutex() }; $script:Mutex.Dispose() } catch { $script:Failed=$true } }
}
$Token=if ($script:Failed -or $script:LogFailed) { 'ERROR' } elseif ($script:Completed) { 'RESULT' } else { 'NO_ACTION' }
$Count="$($script:Verified.Count)/$($script:Planned.Count)"
if ($Token -eq 'NO_ACTION') { $Count="0/$(@($script:Findings | Where-Object State -eq 'Current').Count)" }
Write-Log "$Token | $Count | Stage=$script:Stage Target=$script:TargetThumb RunID=$RunID"
if ($script:LogFailed) { $Token='ERROR' }
Write-Output "$Token | $Count"
exit 0

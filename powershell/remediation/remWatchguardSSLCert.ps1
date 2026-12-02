<#
# ============================================================================
# NAME: AUTOMATION - WatchGuard Manifest-Driven Account Import and Firebox Alias
# AUTHORED BY: Cogan Goldwater
# TYPE: Remediation / NinjaOne on-demand manual one-time run
# SCOPE: Windows / NinjaOne broker 9800 / All non-delegated subscriber accounts and eligible manifest devices
# VARIABLES: Required secure custom field: opServiceAccountToken
# OUTPUT TOKENS: RESULT / NO_ACTION / ERROR, exit 0
# CUSTOM FIELDS: Reads opServiceAccountToken; Writes None
# LOGGING: C:\MME\AutoLogs\WatchGuard_Manifest_Driven_Certificate_Rotation.log
# SOURCE: 1Password / MME Automation / MME SSL Certificate
# PROVEN API METHOD: From successful 2026-11-16 Altera POC:
#   Account POST { name, pem [, pvt_key] } then device POST
#   { alias: ACCOUNT_ID/CERT_ID, device: MANIFEST_DEVICE_ID }.
# PROCEDURE:
#   1. Retrieve PFX and repackage legacy encryption to AES-256 using OpenSSL 4.0.1.
#   2. Extract PEM material in memory; remove temporary encrypted files.
#   3. DELETE every currently installed manifest account-level certificate by live ID.
#   4. Upload account PEM certificates through the proven November 16 API method.
#   5. Link account IDs to each eligible Firebox listed for that account in the manifest.
#   6. Verify results. No Web Server selection changes or deploy.
# IMPORTANT: Direct device PFX POST failed HTTP 400 after AES-256 repacking.
#            Reverted to November 16 working account upload / alias method.
# Manifest provides ALL target account/device IDs. No direct device PFX POST.
# 2026-12-02: Exclude LocallyManaged records from device validation and all
# device API operations; preserve their subscriber accounts for account work.
# All other device IDs must be numeric and unique within their account.
# Never writes credentials or raw private keys into logs or to disk.
# Protected temporary PFX deleted before certificate API writes.
# ============================================================================
#>

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$TargetAccountId = $null  # Populated from the manifest inside the account loop
$TargetDeviceId = $null  # Populated from the manifest inside the device loop
$VaultName = 'MME Automation'
$WatchGuardItemName = 'WatchGuard'
$CertItemName = 'MME SSL Certificate'
$LogRoot = 'C:\MME\AutoLogs'
$WorkRoot = 'C:\MME\CS'
$LogPath = Join-Path $LogRoot 'WatchGuard_Manifest_Driven_Certificate_Rotation.log'
$ManifestPath = Join-Path $WorkRoot 'WatchGuard_Certificate_Rotation_Global_ReadOnly_Audit_Manifest.json'
$TempPfxPath = Join-Path $WorkRoot ('MME_SSL_Rotation_{0}.pfx' -f [guid]::NewGuid().ToString('N'))
$TempProtectedPem = Join-Path $WorkRoot ('MME_SSL_Rotation_{0}.encrypted.pem' -f [guid]::NewGuid().ToString('N'))
$TempRepackedPfx = Join-Path $WorkRoot ('MME_SSL_Rotation_{0}.aes256.pfx' -f [guid]::NewGuid().ToString('N'))
$Stage = 'Initialize'
$FinalOutput = $null
$OpExe = $null
$SourcePackage = @()
$ItemsToCreate = @()
$Uploaded = 0
$DeviceLinked = 0
$Deleted = 0
$OpenSslExe = $null
$AccountAfterCount = 0
$DeviceAfterCount = 0
$DeviceState = 'Unknown'

function Write-Log {
    param([Parameter(Mandatory)][string]$Message)
    try {
        '{0} | {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message |
            Add-Content -LiteralPath $LogPath -Encoding UTF8
    } catch { }
}
function Safe {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return ([string]$Value -replace '[\r\n|]+',' ' -replace '\s{2,}',' ').Trim()
}
function Normalize-Fingerprint {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    return (($Value -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())
}
# The account-upload API request contains private-key material, so HTTP body
# diagnostics are strictly limited to DEVICE ALIAS POST failures. Read the
# response in memory; only allowlisted, bounded, sanitized error fields are logged.
function Safe-DeviceApiDiagnosticValue {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -isnot [string] -and $Value -isnot [ValueType]) { return '' }
    $Text = ([string]$Value -replace '[\r\n\t|]+', ' ' -replace '\s{2,}', ' ').Trim()
    if (-not $Text) { return '' }
    if ($Text.Length -gt 350 -or
        $Text -match '(?i)-----BEGIN|-----END|private.key|pvt_key|password|passphrase|bearer|authorization|access.token|api.key|secret|credential|pkcs12|\btoken\b|\bpem\b|[a-z0-9+/=]{70,}') {
        return '[REDACTED_OR_TOO_LONG]'
    }
    return $Text
}
function Get-DeviceAliasHttpDiagnostic {
    param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)
    $Body = ''
    $Response = $ErrorRecord.Exception.Response
    # Windows PowerShell 5.1: WebException / HttpWebResponse.
    try {
        if ($null -ne $Response -and $Response -is [System.Net.HttpWebResponse]) {
            $Stream = $Response.GetResponseStream()
            if ($null -ne $Stream) {
                $Reader = [System.IO.StreamReader]::new($Stream)
                try { $Body = $Reader.ReadToEnd() } finally { $Reader.Dispose() }
            }
        }
        # PowerShell 7: HttpResponseMessage.
        elseif ($null -ne $Response -and $null -ne $Response.Content) {
            $Body = $Response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        }
    } catch { }
    if ([string]::IsNullOrWhiteSpace($Body) -and $null -ne $ErrorRecord.ErrorDetails) {
        $Body = [string]$ErrorRecord.ErrorDetails.Message
    }
    if ([string]::IsNullOrWhiteSpace($Body)) { return 'ResponseBodyUnavailable' }

    $Pieces = [System.Collections.Generic.List[string]]::new()
    try {
        $Json = $Body | ConvertFrom-Json -ErrorAction Stop
        $Objects = @($Json)
        if ($null -ne $Json -and $Json.PSObject.Properties.Name -contains 'error') {
            $Objects += @($Json.error)
        }
        if ($null -ne $Json -and $Json.PSObject.Properties.Name -contains 'errors') {
            $Objects += @($Json.errors)
        }
        foreach ($Entry in $Objects) {
            if ($null -eq $Entry) { continue }
            foreach ($Field in @('code','error','error_code','errorCode','errorCodeName','status','statusCode','message','errorMessage','error_description','detail','details','reason','title','description','type')) {
                if ($Entry.PSObject.Properties.Name -notcontains $Field) { continue }
                $SafeValue = Safe-DeviceApiDiagnosticValue $Entry.$Field
                if ($SafeValue) { $Pieces.Add(('{0}={1}' -f $Field,$SafeValue)) | Out-Null }
            }
        }
    } catch {
        # Some provider/gateway errors are plain text rather than JSON.
        $SafeText = Safe-DeviceApiDiagnosticValue $Body
        if ($SafeText) { $Pieces.Add(('text={0}' -f $SafeText)) | Out-Null }
    }
    if ($Pieces.Count -eq 0) { return 'NoAllowlistedErrorFields' }
    return ((@($Pieces | Select-Object -Unique) -join '; ') -replace '[\r\n|]+', ' ')
}

function OnePasswordField {
    param([object]$Item,[string]$Name)
    $Field = $Item.fields | Where-Object { $_.label -eq $Name -or $_.id -eq $Name } | Select-Object -First 1
    if ($null -eq $Field -or [string]::IsNullOrWhiteSpace([string]$Field.value)) {
        throw "Required 1Password field missing: $Name"
    }
    return ([string]$Field.value).Trim()
}
function OnePasswordPfxAttachment {
    param([object]$Item)
    # Match the approved evaluator's attachment selection behavior.
    $Candidates = [System.Collections.Generic.List[object]]::new()
    foreach ($File in @($Item.files)) {
        if ($null -eq $File -or [string]::IsNullOrWhiteSpace([string]$File.name)) { continue }
        $Name = [string]$File.name
        $Ref = [string]$File.reference
        if ([string]::IsNullOrWhiteSpace($Ref)) { $Ref = "op://$VaultName/$CertItemName/$Name" }
        $Candidates.Add([PSCustomObject]@{ name=$Name; reference=$Ref }) | Out-Null
    }
    foreach ($Field in @($Item.fields)) {
        if ($null -eq $Field -or [string]$Field.type -notmatch '^FILE$' -or
            [string]::IsNullOrWhiteSpace([string]$Field.label)) { continue }
        $Name = [string]$Field.label
        $Ref = [string]$Field.reference
        if ([string]::IsNullOrWhiteSpace($Ref)) { $Ref = "op://$VaultName/$CertItemName/$Name" }
        $Candidates.Add([PSCustomObject]@{ name=$Name; reference=$Ref }) | Out-Null
    }
    $Unique = @($Candidates | Group-Object reference | ForEach-Object { $_.Group[0] })
    $Pfx = @($Unique | Where-Object { [string]$_.name -match '(?i)\.(pfx|p12)$' })
    if ($Pfx.Count -eq 1) { return $Pfx[0] }
    if ($Pfx.Count -gt 1) { throw 'Multiple PFX attachments found on certificate item.' }
    if ($Unique.Count -eq 1) { return $Unique[0] }
    throw 'Unable to uniquely identify PFX attachment on certificate item.'
}

# Playbook network retry: transient HTTP 408/429/5xx only, exponential backoff.
# Writes are never repeated unless a fresh live inventory confirms the initial
# request was NOT applied. Other failures return immediately.
function Test-WgTransientHttpError {
    param([object]$Failure)
    $Status = 0
    try { if ($Failure.Exception.Response) { $Status = [int]$Failure.Exception.Response.StatusCode } } catch { }
    return ($Status -in @(408,429,500,502,503,504))
}
function Invoke-WgReadRetry {
    param([string]$Method,[string]$Uri,[hashtable]$Headers,
          [AllowNull()][object]$Body,[AllowNull()][string]$ContentType,[int]$TimeoutSec=60)
    for ($Attempt=1; $Attempt -le 4; $Attempt++) {
        try {
            $Args = @{ Method=$Method; Uri=$Uri; Headers=$Headers; TimeoutSec=$TimeoutSec; ErrorAction='Stop' }
            if ($null -ne $Body) { $Args.Body = $Body }
            if (-not [string]::IsNullOrWhiteSpace($ContentType)) { $Args.ContentType = $ContentType }
            return Invoke-RestMethod @Args
        }
        catch {
            if ($Attempt -ge 4 -or -not (Test-WgTransientHttpError $_)) { throw }
            $Delay = [int][math]::Pow(2,$Attempt)
            Write-Log ('API_RETRY | Method={0} Attempt={1}/4 DelaySeconds={2} Stage={3}' -f $Method,$Attempt,$Delay,$Stage)
            Start-Sleep -Seconds $Delay
        }
    }
}
function Invoke-WgWriteRetry {
    param([string]$Method,[string]$Uri,[hashtable]$Headers,
          [AllowNull()][object]$Body,[scriptblock]$VerifyApplied,[int]$TimeoutSec=60)
    for ($Attempt=1; $Attempt -le 4; $Attempt++) {
        try {
            return Invoke-RestMethod -Method $Method -Uri $Uri -Headers $Headers -Body $Body -TimeoutSec $TimeoutSec -ErrorAction Stop
        }
        catch {
            if (-not (Test-WgTransientHttpError $_)) { throw }
            # A POST/DELETE can be committed even when its response fails.
            # A failed read-back must ABORT, not trigger a duplicate write.
            $IsApplied = & $VerifyApplied
            if ($IsApplied) {
                Write-Log ('API_WRITE_VERIFIED_AFTER_ERROR | Method={0} Stage={1}' -f $Method,$Stage)
                return $null
            }
            if ($Attempt -ge 4) { throw }
            $Delay = [int][math]::Pow(2,$Attempt)
            Write-Log ('API_RETRY | Method={0} Attempt={1}/4 DelaySeconds={2} Stage={3}' -f $Method,$Attempt,$Delay,$Stage)
            Start-Sleep -Seconds $Delay
        }
    }
}
function Get-WgToken {
    param([string]$Url,[string]$Id,[string]$Password,[AllowNull()][string]$Audience)
    $Basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes(('{0}:{1}' -f $Id,$Password)))
    $Headers = @{ Accept='application/json'; Authorization="Basic $Basic" }
    $Body = @{ grant_type='client_credentials'; scope='api-access' }
    if (-not [string]::IsNullOrWhiteSpace($Audience)) { $Body.audience = $Audience }
    $Response = Invoke-WgReadRetry -Method Post -Uri $Url -Headers $Headers `
        -ContentType 'application/x-www-form-urlencoded' -Body $Body -TimeoutSec 60
    if ([string]::IsNullOrWhiteSpace([string]$Response.access_token)) {
        throw 'WatchGuard OAuth returned no access_token.'
    }
    return [string]$Response.access_token
}
function Get-CertArray {
    param([AllowNull()][object]$Response)
    if ($null -eq $Response) { return @() }
    if ($Response -is [array]) { return @($Response) }
    foreach ($Name in @('certificates','items','data','results')) {
        if ($Response.PSObject.Properties.Name -contains $Name) { return @($Response.$Name) }
    }
    return @($Response)
}
function Get-AccountCertificates {
    param([string]$Uri,[hashtable]$Headers)
    $Response = Invoke-WgReadRetry -Method Get -Uri $Uri -Headers $Headers -TimeoutSec 60
    return @(
        Get-CertArray $Response | Where-Object {
            $null -ne $_ -and (
                $_.PSObject.Properties.Name -notcontains 'device' -or
                [string]::IsNullOrWhiteSpace([string]$_.device)
            )
        }
    )
}
function Get-DeviceCertificates {
    param([string]$Uri,[hashtable]$Headers)
    $Response = Invoke-WgReadRetry -Method Get -Uri ("$Uri`?device=$TargetDeviceId") -Headers $Headers -TimeoutSec 60
    return @(Get-CertArray $Response | Where-Object { $null -ne $_ })
}
function Get-WebServerMode {
    param([object[]]$Certs)
    $Referenced = @(
        $Certs | Where-Object {
            [string]$_.cert_type -ieq 'web_server' -and
            @($_.referencedby | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count -gt 0
        }
    )
    if ($Referenced.Count -gt 1) { return 'MultipleThirdParty' }
    if ($Referenced.Count -eq 1) { return 'ThirdParty' }
    return 'DefaultFirebox'
}

# The broker runs OpenSSL 4.0.1. Its compiled module path differs from the
# installed location of legacy.dll. Set OPENSSL_MODULES only in child processes.
function Resolve-OpenSsl {
    foreach ($Candidate in @(
        'C:\Program Files\OpenSSL-Win64\bin\openssl.exe',
        'C:\Program Files\OpenSSL-Win32\bin\openssl.exe',
        'C:\Program Files\Git\usr\bin\openssl.exe',
        'C:\Program Files\Git\mingw64\bin\openssl.exe'
    )) {
        if (Test-Path -LiteralPath $Candidate -PathType Leaf) { return $Candidate }
    }
    $Cmd = Get-Command openssl.exe -ErrorAction SilentlyContinue
    if ($Cmd) { return [string]$Cmd.Source }
    throw 'OpenSSL executable not found on broker 9800.'
}
function Resolve-OpenSslLegacyModules {
    param([Parameter(Mandatory)][string]$Executable)
    $InstallRoot = Split-Path (Split-Path $Executable -Parent) -Parent
    $Expected = Join-Path $InstallRoot 'lib\ossl-modules\legacy.dll'
    if (Test-Path -LiteralPath $Expected -PathType Leaf) {
        return (Split-Path $Expected -Parent)
    }
    $Match = Get-ChildItem -LiteralPath $InstallRoot -Filter legacy.dll -Recurse -File `
        -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $Match) { throw 'OpenSSL legacy.dll not found beside selected installation.' }
    return [string]$Match.DirectoryName
}
function Assert-OpenSslProvider {
    param([string]$Executable,[string]$ModulesPath)
    $Info = New-Object System.Diagnostics.ProcessStartInfo
    $Info.FileName = $Executable
    $Info.Arguments = 'list -providers -provider default -provider legacy'
    $Info.UseShellExecute = $false
    $Info.CreateNoWindow = $true
    $Info.RedirectStandardOutput = $true
    $Info.RedirectStandardError = $true
    $Info.EnvironmentVariables['OPENSSL_MODULES'] = $ModulesPath
    $Process = New-Object System.Diagnostics.Process
    try {
        $Process.StartInfo = $Info
        if (-not $Process.Start()) { throw 'OpenSSL could not start.' }
        $Text = $Process.StandardOutput.ReadToEnd()
        $null = $Process.StandardError.ReadToEnd()
        $Process.WaitForExit()
        if ($Process.ExitCode -ne 0 -or
            $Text -notmatch '(?m)^\s*default\s*$' -or
            $Text -notmatch '(?m)^\s*legacy\s*$') {
            throw 'OpenSSL default/legacy provider preflight failed.'
        }
        Write-Log ('OPENSSL_PROVIDER | Status=Active ModulesPath={0}' -f (Safe $ModulesPath))
    }
    finally {
        if (-not $Process.HasExited) { try { $Process.Kill() } catch {} }
        $Process.Dispose()
        $Info.EnvironmentVariables.Remove('OPENSSL_MODULES')
        $Text = $null
    }
}
function Get-PfxPrivateKeyPem {
    param([Parameter(Mandatory)][string]$Openssl,
          [Parameter(Mandatory)][string]$ModulesPath,
          [Parameter(Mandatory)][string]$Path,
          [Parameter(Mandatory)][string]$Password)
    $Info = New-Object System.Diagnostics.ProcessStartInfo
    $Info.FileName = $Openssl
    $Info.Arguments = ('pkcs12 -legacy -in "{0}" -nocerts -nodes -passin env:MME_WG_PFX_PASSWORD' -f $Path)
    $Info.UseShellExecute = $false
    $Info.CreateNoWindow = $true
    $Info.RedirectStandardOutput = $true
    $Info.RedirectStandardError = $true
    $Info.EnvironmentVariables['OPENSSL_MODULES'] = $ModulesPath
    $Info.EnvironmentVariables['MME_WG_PFX_PASSWORD'] = $Password
    $Process = New-Object System.Diagnostics.Process
    try {
        $Process.StartInfo = $Info
        if (-not $Process.Start()) { throw 'OpenSSL private-key extraction could not start.' }
        $RawText = $Process.StandardOutput.ReadToEnd()
        $null = $Process.StandardError.ReadToEnd()
        $Process.WaitForExit()
        if ($Process.ExitCode -ne 0) { throw 'OpenSSL private-key extraction failed; no API writes attempted.' }
        $Matches = [regex]::Matches($RawText,'(?s)-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----')
        if ($Matches.Count -ne 1) { throw 'OpenSSL produced an unexpected number of private keys.' }
        Write-Log 'PFX_KEY_EXTRACTION | Method=OpenSSL PrivateKeyBlocks=1'
        return ($Matches[0].Value.Trim() + "`n")
    }
    finally {
        if (-not $Process.HasExited) { try { $Process.Kill() } catch {} }
        $Process.Dispose()
        [void]$Info.EnvironmentVariables.Remove('OPENSSL_MODULES')
        [void]$Info.EnvironmentVariables.Remove('MME_WG_PFX_PASSWORD')
        $RawText = $null
    }
}
function Invoke-OpenSsl {
    param(
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$ModulesPath,
        [Parameter(Mandatory)][string]$Arguments,
        [AllowNull()][string]$Password
    )
    $Info = New-Object System.Diagnostics.ProcessStartInfo
    $Info.FileName = $Executable
    $Info.Arguments = $Arguments
    $Info.UseShellExecute = $false
    $Info.CreateNoWindow = $true
    $Info.RedirectStandardOutput = $true
    $Info.RedirectStandardError = $true
    $Info.EnvironmentVariables['OPENSSL_MODULES'] = $ModulesPath
    if ($null -ne $Password) {
        $Info.EnvironmentVariables['MME_WG_PFX_PASSWORD'] = $Password
    }
    $Process = New-Object System.Diagnostics.Process
    try {
        $Process.StartInfo = $Info
        if (-not $Process.Start()) { throw 'OpenSSL failed to start.' }
        $OutText = $Process.StandardOutput.ReadToEnd()
        $null = $Process.StandardError.ReadToEnd()
        $Process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = [int]$Process.ExitCode
            Output = [string]$OutText
        }
    }
    finally {
        if ($null -ne $Process) {
            try { if (-not $Process.HasExited) { $Process.Kill() } } catch { }
            $Process.Dispose()
        }
        [void]$Info.EnvironmentVariables.Remove('OPENSSL_MODULES')
        [void]$Info.EnvironmentVariables.Remove('MME_WG_PFX_PASSWORD')
        $OutText = $null
    }
}

function Convert-PfxEncryption {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$ProtectedPem,
        [Parameter(Mandatory)][string]$Destination,
        [Parameter(Mandatory)][string]$Password
    )
    $Exe = Resolve-OpenSsl
    $Modules = Resolve-OpenSslLegacyModules -Executable $Exe
    $Probe = Invoke-OpenSsl -Executable $Exe -ModulesPath $Modules `
        -Arguments 'list -providers -provider default -provider legacy' -Password $null
    if ($Probe.ExitCode -ne 0 -or
        $Probe.Output -notmatch '(?m)^\s*default\s*$' -or
        $Probe.Output -notmatch '(?m)^\s*legacy\s*$' -or
        [regex]::Matches($Probe.Output,'(?im)^\s*status:\s*active\s*$').Count -lt 2) {
        throw 'OpenSSL legacy/default provider load failed; no WatchGuard writes attempted.'
    }
    Write-Log ('OPENSSL_PROVIDER | Status=Active ModulesPath={0}' -f $Modules)

    # Extract every certificate and an ENCRYPTED private key. No -nodes or
    # -noenc: an unencrypted private key must never be written to disk.
    $ReadArgs = 'pkcs12 -legacy -in "{0}" -out "{1}" -passin env:MME_WG_PFX_PASSWORD -passout env:MME_WG_PFX_PASSWORD' -f `
        $Source,$ProtectedPem
    $Read = Invoke-OpenSsl -Executable $Exe -ModulesPath $Modules `
        -Arguments $ReadArgs -Password $Password
    if ($Read.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $ProtectedPem -PathType Leaf)) {
        throw ('OpenSSL legacy PFX extraction failed (exit code {0}); no WatchGuard writes attempted.' -f $Read.ExitCode)
    }
    $PemText = [IO.File]::ReadAllText($ProtectedPem)
    if ($PemText -notmatch '-----BEGIN ENCRYPTED PRIVATE KEY-----' -or
        $PemText -match '-----BEGIN (?:RSA )?PRIVATE KEY-----' -or
        $PemText -notmatch '-----BEGIN CERTIFICATE-----') {
        throw 'Intermediate PEM did not contain encrypted key and certificates; no WatchGuard writes attempted.'
    }
    $PemText = $null

    # Export a fresh PFX with modern PBES2/AES-256-CBC for both key and cert
    # bags, SHA-256 MAC, preserving the input certificate chain and key.
    $WriteArgs = 'pkcs12 -export -in "{0}" -out "{1}" -passin env:MME_WG_PFX_PASSWORD -passout env:MME_WG_PFX_PASSWORD -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg SHA256 -iter 2048' -f `
        $ProtectedPem,$Destination
    $Write = Invoke-OpenSsl -Executable $Exe -ModulesPath $Modules `
        -Arguments $WriteArgs -Password $Password
    if ($Write.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $Destination -PathType Leaf)) {
        throw ('OpenSSL AES-256 PFX export failed (exit code {0}); no WatchGuard writes attempted.' -f $Write.ExitCode)
    }
    $InfoArgs = 'pkcs12 -info -noout -in "{0}" -passin env:MME_WG_PFX_PASSWORD' -f $Destination
    $Readback = Invoke-OpenSsl -Executable $Exe -ModulesPath $Modules `
        -Arguments $InfoArgs -Password $Password
    if ($Readback.ExitCode -ne 0) {
        throw 'OpenSSL could not reopen the AES-256 PFX; no WatchGuard writes attempted.'
    }
    Write-Log 'PFX_REPACKED | OpenSSL=Success KeyPBE=AES-256-CBC CertPBE=AES-256-CBC MAC=SHA256'
}

function Convert-CertificateToPem {
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    $Encoded = [Convert]::ToBase64String($Certificate.RawData)
    $Lines = @()
    for ($Index = 0; $Index -lt $Encoded.Length; $Index += 64) {
        $Lines += $Encoded.Substring($Index,[Math]::Min(64,$Encoded.Length - $Index))
    }
    return ("-----BEGIN CERTIFICATE-----`n" + ($Lines -join "`n") + "`n-----END CERTIFICATE-----`n")
}

# The manifest owns the targets. No account or device IDs are embedded in this script.
$AccountsSucceeded = 0
$AccountsFailed = 0
$DevicesSucceeded = 0
$DevicesFailed = 0
$AccountsWithNoDevices = 0
$TotalDeleted = 0
$TotalUploaded = 0
$TotalAliases = 0
$ManifestAccountCount = 0
$ManifestDeviceCount = 0
$ManifestDeviceInventoryCount = 0
$LocallyManagedSkipped = 0
$DeviceTargetsByAccount = @{}
$DelegatedMarkedByEvaluator = 0
$CurrentAccountName = ''
$CurrentDeviceId = ''

try {
    foreach ($Dir in @($LogRoot,$WorkRoot)) {
        if (-not (Test-Path -LiteralPath $Dir -PathType Container)) {
            New-Item -ItemType Directory -Path $Dir -Force | Out-Null
        }
    }
    'WatchGuard Manifest-Driven Certificate Rotation - {0}' -f (Get-Date -Format s) |
        Set-Content -LiteralPath $LogPath -Encoding UTF8
    Write-Log 'START | Mode=ManualOneTime TargetSource=Manifest ImportMethod=ProvenAccountPemAndDeviceAlias'

    $Stage = 'ReadManifest'
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        throw 'Approved V6 rotation manifest was not found at the standard path.'
    }
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([int]$Manifest.schemaVersion -ne 6 -or
        [string]$Manifest.mode -ne 'READ_ONLY_GLOBAL_ROTATION_EVIDENCE_AUDIT' -or
        [string]::IsNullOrWhiteSpace([string]$Manifest.generatedUtc)) {
        throw 'Manifest version, mode, or generation timestamp is invalid.'
    }
    $ManifestAccounts = @($Manifest.accounts)
    if ($ManifestAccounts.Count -eq 0) { throw 'Manifest contains no account records.' }
    # The evaluator's single explicit delegated record is a non-subscriber
    # relationship (ACC-..., not WGC-1-...). It was already marked SkippedDelegated
    # by the established evaluation logic; this is not a new remediation filter.
    $DelegatedMarkedByEvaluator = @($ManifestAccounts | Where-Object {
        $_.delegated -eq $true -and $_.status -eq 'SkippedDelegated'
    }).Count
    $Targets = @($ManifestAccounts | Where-Object {
        -not ($_.delegated -eq $true -and $_.status -eq 'SkippedDelegated')
    })
    $BadTargets = @($Targets | Where-Object {
        [string]$_.accountId -notmatch '^WGC-1-[0-9a-fA-F]+$'
    })
    if ($BadTargets.Count -gt 0) { throw 'Manifest contains an eligible account without a valid subscriber account ID.' }
    if (@($Targets | Group-Object accountId | Where-Object { $_.Count -ne 1 }).Count -ne 0) {
        throw 'Manifest contains duplicate subscriber account IDs.'
    }
    $Stage = 'ValidateManifestDevices'
    $ManifestAccountCount = $Targets.Count
    $ManifestDeviceValidationFailed = $false
    foreach ($Entry in $Targets) {
        $EntryDevices = @($Entry.devices | Where-Object { $null -ne $_ })
        $ManifestDeviceInventoryCount += $EntryDevices.Count
        $EligibleDevices = @($EntryDevices | Where-Object { [string]$_.managementMode -ne 'LocallyManaged' })
        $DeviceTargetsByAccount[[string]$Entry.accountId] = $EligibleDevices
        $ManifestDeviceCount += $EligibleDevices.Count
        foreach ($EntryDevice in $EntryDevices) {
            if ([string]$EntryDevice.managementMode -eq 'LocallyManaged') {
                $LocallyManagedSkipped++
                Write-Log ('MANIFEST_DEVICE_SKIPPED | Account={0} DeviceId={1} ManagementMode={2} Reason=LocallyManaged' -f `
                    (Safe $Entry.accountId),(Safe $EntryDevice.deviceId),(Safe $EntryDevice.managementMode))
                continue
            }
            if ([string]$EntryDevice.deviceId -notmatch '^[0-9]+$') {
                Write-Log ('MANIFEST_DEVICE_UNRESOLVED | Account={0} DeviceId={1} ManagementMode={2}' -f `
                    (Safe $Entry.accountId),(Safe $EntryDevice.deviceId),(Safe $EntryDevice.managementMode))
                $ManifestDeviceValidationFailed = $true
            }
        }
        if (@($EligibleDevices | Group-Object { [string]$_.deviceId } | Where-Object { $_.Count -ne 1 }).Count -ne 0) {
            Write-Log ('MANIFEST_DEVICE_DUPLICATE | Account={0} Reason=DuplicateEligibleDeviceIds' -f (Safe $Entry.accountId))
            $ManifestDeviceValidationFailed = $true
        }
    }
    Write-Log ('MANIFEST | GeneratedUtc={0} Accounts={1} Devices={2} DelegatedAlreadySkippedByEvaluator={3} SourcePackageReferenceCount={4} InventoryDevices={5} LocallyManagedSkipped={6}' -f `
        $Manifest.generatedUtc,$ManifestAccountCount,$ManifestDeviceCount,$DelegatedMarkedByEvaluator,$Manifest.sourceCertificatePackage.certificateCount,$ManifestDeviceInventoryCount,$LocallyManagedSkipped)
    if ($ManifestDeviceValidationFailed) {
        throw 'Manifest contains unresolved or duplicate eligible device IDs; no WatchGuard writes attempted.'
    }
    # Evaluator's reference package has three deployable certs. The proven
    # remediation always imports the complete FOUR-cert PFX including G2.

    $Stage = 'OpenSslPreflight'
    $OpenSslExe = Resolve-OpenSsl
    $ModulesPath = Resolve-OpenSslLegacyModules -Executable $OpenSslExe
    Assert-OpenSslProvider -Executable $OpenSslExe -ModulesPath $ModulesPath
    Write-Log 'PREFLIGHT | OpenSSL=Available Provider=DefaultAndLegacy'

    $Stage = 'OnePasswordBootstrap'
    $ServiceToken = Ninja-Property-Get -Name 'opServiceAccountToken'
    if ([string]::IsNullOrWhiteSpace([string]$ServiceToken)) { throw 'Ninja secure field opServiceAccountToken is empty.' }
    $env:OP_SERVICE_ACCOUNT_TOKEN = ([string]$ServiceToken).Trim()
    $ServiceToken = $null
    foreach ($Candidate in @('C:\Program Files\1Password CLI\op.exe','C:\Program Files\1Password\op.exe')) {
        if (Test-Path -LiteralPath $Candidate) { $OpExe = $Candidate; break }
    }
    if (-not $OpExe) {
        $Cmd = Get-Command op.exe -ErrorAction SilentlyContinue
        if ($Cmd) { $OpExe = $Cmd.Source }
    }
    if (-not $OpExe) { throw '1Password CLI not found.' }
    $null = & $OpExe whoami --format json 2>&1
    if ($LASTEXITCODE -ne 0) { throw '1Password service-account authentication failed.' }

    $Stage = 'OnePasswordWatchGuardItem'
    $Raw = & $OpExe item get $WatchGuardItemName --vault $VaultName --format json 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Cannot retrieve WatchGuard API credential item.' }
    $Item = ($Raw -join "`n") | ConvertFrom-Json
    $ApiKey = OnePasswordField $Item 'credential'
    $AccessId = OnePasswordField $Item 'readWriteAccessId'
    $AccessPassword = OnePasswordField $Item 'readWritePassword'
    $AuthenticationUrl = (OnePasswordField $Item 'authenticationUrl').TrimEnd('/')
    $BaseApiUrl = (OnePasswordField $Item 'baseApiUrl').TrimEnd('/')
    $Item = $null; $Raw = $null

    $Stage = 'OnePasswordCertificateItem'
    $Raw = & $OpExe item get $CertItemName --vault $VaultName --format json 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Cannot retrieve MME SSL Certificate item.' }
    $Item = ($Raw -join "`n") | ConvertFrom-Json
    $PfxPassword = OnePasswordField $Item 'password'
    $PfxReference = (OnePasswordPfxAttachment $Item).reference
    $Item = $null; $Raw = $null

    $Stage = 'RetrievePfx'
    $null = & $OpExe read --out-file $TempPfxPath $PfxReference 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $TempPfxPath -PathType Leaf)) {
        throw 'Could not retrieve source PFX from 1Password.'
    }
    $env:OP_SERVICE_ACCOUNT_TOKEN = $null

    # Repackage first so all legacy cipher handling completes before any deletion.
    # The transient PEM file keeps the private key encrypted at rest.
    $Stage = 'RepackagePfxAES256'
    Convert-PfxEncryption -Source $TempPfxPath -ProtectedPem $TempProtectedPem `
        -Destination $TempRepackedPfx -Password $PfxPassword
    $Stage = 'PreparePemPackage'
    $Collection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    $Flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet -bor `
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    $Collection.Import($TempRepackedPfx,$PfxPassword,$Flags)
    $All = @($Collection | Where-Object { $null -ne $_ })
    if ($All.Count -ne 4) { throw ('Expected 4 certificates in current PFX, got {0}.' -f $All.Count) }
    $Leaves = @($All | Where-Object { $_.HasPrivateKey })
    if ($Leaves.Count -ne 1) { throw 'PFX must contain one leaf with its private key.' }
    $Leaf = $Leaves[0]
    $NonLeaf = @($All | Where-Object { -not $_.HasPrivateKey })
    # Derive chain from the package itself: G2 -> cross-signed R1 -> DV R1v1 -> leaf.
    $Intermediate = @($NonLeaf | Where-Object { [string]$_.Subject -ceq [string]$Leaf.Issuer })
    if ($Intermediate.Count -ne 1) { throw 'PFX intermediate issuer relationship is ambiguous.' }
    $CrossRoot = @($NonLeaf | Where-Object { [string]$_.Subject -ceq [string]$Intermediate[0].Issuer })
    if ($CrossRoot.Count -ne 1) { throw 'PFX cross-signed issuer relationship is ambiguous.' }
    $TrustRoot = @($NonLeaf | Where-Object { [string]$_.Subject -ceq [string]$CrossRoot[0].Issuer })
    if ($TrustRoot.Count -ne 1 -or [string]$TrustRoot[0].Subject -cne [string]$TrustRoot[0].Issuer) {
        throw 'PFX trust-anchor issuer relationship is ambiguous.'
    }
    $Stage = 'ExtractPrivateKeyPem'
    $PrivateKeyPem = Get-PfxPrivateKeyPem -Openssl $OpenSslExe -ModulesPath $ModulesPath `
        -Path $TempRepackedPfx -Password $PfxPassword
    # Distinct names avoid collisions with any pre-existing OLD wildcard
    # certificates. Do not delete or overwrite those objects in recovery.
    $SourcePackage = @(
        [PSCustomObject]@{ role='TrustRoot'; name='MME-GoDaddy-G2-CA-2026'; thumbprint=(Normalize-Fingerprint ([string]$TrustRoot[0].Thumbprint)); pem=(Convert-CertificateToPem $TrustRoot[0]); key=$null },
        [PSCustomObject]@{ role='CrossRoot'; name='MME-GoDaddy-TLS-R1-2026'; thumbprint=(Normalize-Fingerprint ([string]$CrossRoot[0].Thumbprint)); pem=(Convert-CertificateToPem $CrossRoot[0]); key=$null },
        [PSCustomObject]@{ role='Intermediate'; name='MME-GoDaddy-DV-R1v1-2026'; thumbprint=(Normalize-Fingerprint ([string]$Intermediate[0].Thumbprint)); pem=(Convert-CertificateToPem $Intermediate[0]); key=$null },
        [PSCustomObject]@{ role='Leaf'; name='MME-ConnectWithMME-2027'; thumbprint=(Normalize-Fingerprint ([string]$Leaf.Thumbprint)); pem=(Convert-CertificateToPem $Leaf); key=$PrivateKeyPem }
    )
    $ActualSet = @($SourcePackage | ForEach-Object { $_.thumbprint })
    if (@($ActualSet | Select-Object -Unique).Count -ne 4) { throw 'PFX certificate fingerprints are not unique.' }
    $PrivateKeyPem = $null
    $PfxPassword = $null
    $Stage = 'DeleteProtectedPfxBeforeWrites'
    foreach ($Discard in @($TempPfxPath,$TempProtectedPem,$TempRepackedPfx)) {
        Remove-Item -LiteralPath $Discard -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $Discard -PathType Leaf) {
            throw 'Encrypted certificate temporary file was not removed; no API writes attempted.'
        }
    }
    Write-Log ('SOURCE | Package=4 Repacked=AES256 Leaf={0} PrivateKeyHandling=MemoryOnly ProtectedPfxRemoved=True' -f `
        (Normalize-Fingerprint ([string]$Leaf.Thumbprint)))

    $Stage = 'ProviderAuth'
    $ProviderToken = Get-WgToken $AuthenticationUrl $AccessId $AccessPassword $null
    $ProviderTokenIssuedAt = Get-Date
    $AudienceHeaders = @{ Accept='application/json'; 'Content-Type'='application/json'; Authorization="Bearer $ProviderToken"; 'WatchGuard-API-Key'=$ApiKey }

    foreach ($AccountRecord in $Targets) {
        $TargetAccountId = [string]$AccountRecord.accountId
        $CurrentAccountName = Safe $AccountRecord.accountName
        $TargetDeviceId = $null
        $Stage = 'BeginManifestAccount'
        $Deleted = 0
        $Uploaded = 0
        $DeviceLinked = 0
        $AccountAfterCount = 0
        $ItemsToCreate = @()
        $AccountDevices = @($DeviceTargetsByAccount[$TargetAccountId])
        $DeviceModesBefore = @{}
        Write-Log ('ACCOUNT_BEGIN | Name={0} Account={1} EligibleDevices={2}' -f $CurrentAccountName,$TargetAccountId,$AccountDevices.Count)
        try {
            # Long manual global run: refresh the provider bearer token before
            # expiry; the established subscriber OAuth flow is unchanged.
            if ((Get-Date) -gt $ProviderTokenIssuedAt.AddMinutes(10)) {
                $Stage = 'RefreshProviderAuth'
                $ProviderToken = Get-WgToken $AuthenticationUrl $AccessId $AccessPassword $null
                $ProviderTokenIssuedAt = Get-Date
                $AudienceHeaders.Authorization = "Bearer $ProviderToken"
                Write-Log 'PROVIDER_TOKEN_REFRESH | Success'
            }
    $Stage = 'SubscriberAudience'
    $AudienceResponse = Invoke-WgReadRetry -Method Post -Uri "$BaseApiUrl/platform/authorization/v1/audiences" `
        -Headers $AudienceHeaders -Body (@{ accountId=$TargetAccountId } | ConvertTo-Json -Compress) -TimeoutSec 60
    $Audience = [string]$AudienceResponse.audience
    if ([string]::IsNullOrWhiteSpace($Audience)) { throw 'WatchGuard returned no subscriber audience.' }
    $Stage = 'SubscriberAuth'
    $SubscriberToken = Get-WgToken $AuthenticationUrl $AccessId $AccessPassword $Audience
    $Headers = @{ Accept='application/json'; 'Content-Type'='application/json'; Authorization="Bearer $SubscriberToken"; 'WatchGuard-API-Key'=$ApiKey }
    $Uri = "$BaseApiUrl/firebox/management/v1/configuration/$TargetAccountId/system/certificates"


            $Stage = 'ReadLiveAccountBefore'
            $Before = @(Get-AccountCertificates $Uri $Headers)
            # Check every eligible manifest device before account deletion. The original
            # single-device workflow checked its Web Server mode before deletion;
            # this stores that same check for each device in a multi-device account.
            foreach ($DeviceRecord in $AccountDevices) {
                $TargetDeviceId = [string]$DeviceRecord.deviceId
                if ($TargetDeviceId -notmatch '^[0-9]+$') { continue }
                $Stage = 'ReadLiveDeviceBefore'
                try {
                    $DeviceBefore = @(Get-DeviceCertificates $Uri $Headers)
                    $DeviceModesBefore[$TargetDeviceId] = Get-WebServerMode $DeviceBefore
                    Write-Log ('LIVE_BEFORE | Account={0} Device={1} AccountCerts={2} DeviceCerts={3} DeviceWebServer={4}' -f `
                        $TargetAccountId,$TargetDeviceId,$Before.Count,$DeviceBefore.Count,$DeviceModesBefore[$TargetDeviceId])
                }
                catch {
                    Write-Log ('DEVICE_READ_ERROR | Phase=Before Account={0} Device={1} Reason=ApiOrVerificationFailure' -f $TargetAccountId,$TargetDeviceId)
                }
            }
            $TargetDeviceId = $null
    # Operator-authorized delete-all is preserved. Only account-level IDs are deleted.
    # Device-native certificates and Web Server assignment are never modified.
    $Stage = 'DeleteAllAccountCertificates'
    Write-Log ('ACCOUNT_DELETE_PLAN | Count={0} Account={1}' -f $Before.Count,$TargetAccountId)
    foreach ($ExistingCert in $Before) {
        $CertId = [string]$ExistingCert.id
        if ($CertId -notmatch '^crt_[A-Za-z0-9_]+$') {
            throw 'Account certificate has an unexpected object ID; aborting deletion.'
        }
        $VerifyDeleteApplied = {
            $Live = @(Get-AccountCertificates $Uri $Headers)
            return (@($Live | Where-Object { [string]$_.id -ceq $CertId }).Count -eq 0)
        }
        $null = Invoke-WgWriteRetry -Method Delete -Uri ("$Uri/$CertId") -Headers $Headers `
            -Body $null -VerifyApplied $VerifyDeleteApplied -TimeoutSec 60
        $Deleted++
        Write-Log ('ACCOUNT_DELETE_ACCEPTED | CertId={0}' -f $CertId)
    }
    $Stage = 'VerifyAccountEmpty'
    $Before = @(Get-AccountCertificates $Uri $Headers)
    if ($Before.Count -ne 0) { throw ('Account deletion did not reach empty state; Remaining={0}' -f $Before.Count) }
    Write-Log ('ACCOUNT_EMPTY_VERIFIED | Deleted={0} Remaining=0' -f $Deleted)

            # Preserve the original no-Web-Server-change check on every device
            # successfully read before the delete-all operation.
            foreach ($DeviceRecord in $AccountDevices) {
                $TargetDeviceId = [string]$DeviceRecord.deviceId
                if ($TargetDeviceId -notmatch '^[0-9]+$') { continue }
                if ($DeviceModesBefore.ContainsKey($TargetDeviceId)) {
                    $Stage = 'VerifyDeviceAfterAccountDeletion'
                    $DeviceBefore = @(Get-DeviceCertificates $Uri $Headers)
                    $ModeBefore = [string]$DeviceModesBefore[$TargetDeviceId]
                    if ((Get-WebServerMode $DeviceBefore) -ne $ModeBefore) {
                        throw 'Firebox Web Server selection changed after account deletion; no import attempted.'
                    }
                }
            }
            $TargetDeviceId = $null
    # Proven 2026-11-16 account PEM upload followed by device alias creation.
    foreach ($Wanted in $SourcePackage) {
        $Matches = @($Before | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint })
        if ($Matches.Count -gt 1) { throw "Duplicate live certificates for expected $($Wanted.role) thumbprint; no upload attempted." }
        if ($Matches.Count -eq 0) {
            $NameClash = @($Before | Where-Object { [string]$_.name -ieq $Wanted.name })
            if ($NameClash.Count -gt 0) { throw "Certificate name already in use with different fingerprint: $($Wanted.name)" }
            $ItemsToCreate += $Wanted
        }
    }
    Write-Log ('UPLOAD_PLAN | Missing={0} Present={1} Account={2}' -f $ItemsToCreate.Count,(4-$ItemsToCreate.Count),$TargetAccountId)

    foreach ($Wanted in $ItemsToCreate) {
        $Stage = "Upload$($Wanted.role)"
        $Body = @{ name=$Wanted.name; pem=$Wanted.pem }
        if ($Wanted.role -eq 'Leaf') { $Body['pvt_key'] = $Wanted.key }
        Write-Log ('WRITE_BEGIN | Role={0} Name={1} Fingerprint={2} Account={3}' -f `
            $Wanted.role,$Wanted.name,$Wanted.thumbprint,$TargetAccountId)
        # Do not retry POST. If response is uncertain, stop and inspect live state.
        $VerifyUploadApplied = {
            $Live = @(Get-AccountCertificates $Uri $Headers)
            return (@($Live | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint }).Count -eq 1)
        }
        $null = Invoke-WgWriteRetry -Method Post -Uri $Uri -Headers $Headers `
            -Body ($Body | ConvertTo-Json -Compress -Depth 5) -VerifyApplied $VerifyUploadApplied -TimeoutSec 60
        $Body = $null
        $Uploaded++
        $Stage = "Verify$($Wanted.role)"
        $AfterOne = @(Get-AccountCertificates $Uri $Headers)
        $Matched = @($AfterOne | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint })
        if ($Matched.Count -ne 1) {
            throw "POST accepted but account read-back did not find exactly one $($Wanted.role) fingerprint. Partial import possible."
        }
        Write-Log ('WRITE_VERIFIED | Role={0} Fingerprint={1} CertId={2}' -f `
            $Wanted.role,$Wanted.thumbprint,(Safe $Matched[0].id))
    }

    $Stage = 'VerifyAllAccountCertificates'
    $After = @(Get-AccountCertificates $Uri $Headers)
    foreach ($Wanted in $SourcePackage) {
        $Matched = @($After | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint })
        if ($Matched.Count -ne 1) { throw "Final account read-back failed for $($Wanted.role) certificate." }
    }
    $AccountAfterCount = 4

            $AccountsSucceeded++
            $TotalDeleted += $Deleted
            $TotalUploaded += $Uploaded
            Write-Log ('ACCOUNT_RESULT | Account={0} Deleted={1} Uploaded={2} AccountSource=4/4' -f $TargetAccountId,$Deleted,$Uploaded)
        }
        catch {
            $AccountsFailed++
            $TotalDeleted += $Deleted
            $TotalUploaded += $Uploaded
            $Status = 'N/A'
            try { if ($_.Exception.Response) { $Status = [int]$_.Exception.Response.StatusCode } } catch { }
            $Reason = 'ApiOrVerificationFailure'
            if ($Stage -match '^Upload(TrustRoot|CrossRoot|Intermediate|Leaf)$' -and $Status -ne 'N/A') {
                $Diagnostic = Get-DeviceAliasHttpDiagnostic -ErrorRecord $_
                Write-Log ('CERTIFICATE_API_REJECTION | Account={0} Stage={1} HTTP={2} Response={3}' -f $TargetAccountId,$Stage,$Status,$Diagnostic)
                $Reason = 'CertificateApiRejected'
            }
            Write-Log ('ACCOUNT_ERROR | Account={0} Stage={1} HTTP={2} Deleted={3} Uploaded={4} Reason={5}' -f `
                $TargetAccountId,$Stage,$Status,$Deleted,$Uploaded,$Reason)
            # An unsuccessful account import cannot supply valid alias objects.
            # Continue processing the remaining manifest accounts without repeats.
            continue
        }

        if ($AccountDevices.Count -eq 0) {
            $AccountsWithNoDevices++
            Write-Log ('ACCOUNT_NO_DEVICES | Account={0} AccountSource=4/4 Reason=NoEligibleDeviceTargets' -f $TargetAccountId)
        }

        foreach ($DeviceRecord in $AccountDevices) {
            $TargetDeviceId = [string]$DeviceRecord.deviceId
            if ($TargetDeviceId -notmatch '^[0-9]+$') {
                $DevicesFailed++
                Write-Log ('DEVICE_ERROR | Account={0} DeviceId={1} Reason=ManifestDeviceIdUnavailable' -f `
                    $TargetAccountId,(Safe $TargetDeviceId))
                continue
            }
            $DeviceLinked = 0
            $DeviceAfterCount = 0
            $Stage = 'BeginManifestDevice'
            Write-Log ('DEVICE_BEGIN | Account={0} Device={1} ManagementModeFromManifest={2}' -f `
                $TargetAccountId,$TargetDeviceId,(Safe $DeviceRecord.managementMode))
            try {
                # If the initial read was unavailable, retry once through the
                # same proven GET method. Device targets were filtered during preflight.
                if ($DeviceModesBefore.ContainsKey($TargetDeviceId)) {
                    $ModeBefore = [string]$DeviceModesBefore[$TargetDeviceId]
                }
                else {
                    $Stage = 'ReadLiveDeviceBeforeAlias'
                    $DeviceBefore = @(Get-DeviceCertificates $Uri $Headers)
                    $ModeBefore = Get-WebServerMode $DeviceBefore
                }
    $Stage = 'PlanDeviceAliases'
    $DeviceBeforeAlias = @(Get-DeviceCertificates $Uri $Headers)
    if ((Get-WebServerMode $DeviceBeforeAlias) -ne $ModeBefore) {
        throw 'Firebox Web Server selection changed unexpectedly; no aliases attempted.'
    }
    $DeviceAliasesToCreate = @()
    foreach ($Wanted in $SourcePackage) {
        $AccountMatches = @($After | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint })
        if ($AccountMatches.Count -ne 1) { throw "Cannot resolve a unique account certificate for $($Wanted.role) device alias." }
        $AccountCert = $AccountMatches[0]
        $Existing = @($DeviceBeforeAlias | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint })
        if ($Existing.Count -gt 1) { throw "Duplicate device certificates match $($Wanted.role) fingerprint; no alias write attempted." }
        if ($Existing.Count -eq 1) {
            $ExpectedAlias = "$TargetAccountId/$($AccountCert.id)"
            if ([string]$Existing[0].alias -cne $ExpectedAlias) {
                throw "Device $($Wanted.role) fingerprint exists without the expected account alias; no overwrite authorized."
            }
            continue
        }
        $Clash = @($DeviceBeforeAlias | Where-Object { [string]$_.name -ieq [string]$AccountCert.name })
        if ($Clash.Count -gt 0) { throw "Device certificate name in use with a different fingerprint: $($AccountCert.name)" }
        $DeviceAliasesToCreate += [PSCustomObject]@{
            role=$Wanted.role; name=[string]$AccountCert.name
            thumbprint=$Wanted.thumbprint; alias="$TargetAccountId/$($AccountCert.id)"
        }
    }
    Write-Log ('DEVICE_ALIAS_PLAN | Missing={0} Present={1} Account={2} Device={3}' -f `
        $DeviceAliasesToCreate.Count,(4-$DeviceAliasesToCreate.Count),$TargetAccountId,$TargetDeviceId)

    foreach ($DeviceWanted in $DeviceAliasesToCreate) {
        $Stage = "DeviceAlias$($DeviceWanted.role)"
        Write-Log ('DEVICE_WRITE_BEGIN | Role={0} Name={1} Fingerprint={2} Account={3} Device={4}' -f `
            $DeviceWanted.role,$DeviceWanted.name,$DeviceWanted.thumbprint,$TargetAccountId,$TargetDeviceId)
        # Use the LIVE account certificate reference (November 16 proven method),
        # rather than the display name rejected by WatchGuard (HTTP 400/code 25017).
        # This attaches the account certificate to the Firebox's inventory; it
        # does NOT select it as the Web Server certificate or deploy a config.
        # Log the exact non-secret alias input and expected account relationship.
        Write-Log ('DEVICE_ALIAS_REQUEST | Role={0} AliasInput={1} ExpectedAccountRef={2} Device={3} Fields=alias,device' -f `
            $DeviceWanted.role,$DeviceWanted.alias,$DeviceWanted.alias,$TargetDeviceId)
        $AliasBody = @{ alias=$DeviceWanted.alias; device=$TargetDeviceId }
        $VerifyAliasApplied = {
            $Live = @(Get-DeviceCertificates $Uri $Headers)
            return (@($Live | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $DeviceWanted.thumbprint -and [string]$_.alias -ceq $DeviceWanted.alias }).Count -eq 1)
        }
        $null = Invoke-WgWriteRetry -Method Post -Uri $Uri -Headers $Headers `
            -Body ($AliasBody | ConvertTo-Json -Compress) -VerifyApplied $VerifyAliasApplied -TimeoutSec 60
        $AliasBody = $null
        $DeviceLinked++
        $Stage = "VerifyDeviceAlias$($DeviceWanted.role)"
        $DeviceReadBack = @(Get-DeviceCertificates $Uri $Headers)
        $DeviceMatches = @($DeviceReadBack | Where-Object {
            (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $DeviceWanted.thumbprint
        })
        if ($DeviceMatches.Count -ne 1 -or [string]$DeviceMatches[0].alias -cne $DeviceWanted.alias) {
            throw "Device alias POST accepted but exact reciprocal $($DeviceWanted.role) fingerprint/alias not confirmed. Partial import possible."
        }
        if ((Get-WebServerMode $DeviceReadBack) -ne $ModeBefore) {
            throw "Device Web Server changed after importing $($DeviceWanted.role) alias; review required."
        }
        Write-Log ('DEVICE_WRITE_VERIFIED | Role={0} Fingerprint={1} CertId={2} Alias=AccountLinked' -f `
            $DeviceWanted.role,$DeviceWanted.thumbprint,(Safe $DeviceMatches[0].id))
    }

    $Stage = 'VerifyFinalDevice'
    $DeviceAfter = @(Get-DeviceCertificates $Uri $Headers)
    $DeviceState = Get-WebServerMode $DeviceAfter
    foreach ($Wanted in $SourcePackage) {
        $AccountCertificate = @($After | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint })
        $DeviceCertificate = @($DeviceAfter | Where-Object { (Normalize-Fingerprint ([string]$_.cert_fingerprint)) -ceq $Wanted.thumbprint })
        if ($AccountCertificate.Count -ne 1 -or $DeviceCertificate.Count -ne 1 -or
            [string]$DeviceCertificate[0].alias -cne "$TargetAccountId/$($AccountCertificate[0].id)") {
            throw "Final device alias read-back failed for $($Wanted.role)."
        }
        $DeviceAfterCount++
    }
    if ($DeviceState -ne $ModeBefore) {
        throw "Firebox Web Server mode unexpectedly changed: Before=$ModeBefore After=$DeviceState."
    }
    Write-Log ('FINAL | AccountSourcePackage=4/4 DeviceLinkedSourcePackage={0}/4 DeviceWebServer={1} AccountCertsDeleted={2} AccountUploads={3} DeviceAliasesAdded={4}' -f `
        $DeviceAfterCount,$DeviceState,$Deleted,$Uploaded,$DeviceLinked)

                $DevicesSucceeded++
                $TotalAliases += $DeviceLinked
                Write-Log ('DEVICE_RESULT | Account={0} Device={1} DeviceSource=4/4 AliasesAdded={2} DeviceWebServer={3}' -f `
                    $TargetAccountId,$TargetDeviceId,$DeviceLinked,$DeviceState)
            }
            catch {
                $DevicesFailed++
                $TotalAliases += $DeviceLinked
                $Status = 'N/A'
                try { if ($_.Exception.Response) { $Status = [int]$_.Exception.Response.StatusCode } } catch { }
                $Reason = 'ApiOrVerificationFailure'
                if ($Stage -match '^DeviceAlias(TrustRoot|CrossRoot|Intermediate|Leaf)$' -and $Status -ne 'N/A') {
                    $Diagnostic = Get-DeviceAliasHttpDiagnostic -ErrorRecord $_
                    Write-Log ('CERTIFICATE_API_REJECTION | Account={0} Device={1} Stage={2} HTTP={3} Response={4}' -f `
                        $TargetAccountId,$TargetDeviceId,$Stage,$Status,$Diagnostic)
                    $Reason = 'CertificateApiRejected'
                }
                Write-Log ('DEVICE_ERROR | Account={0} Device={1} Stage={2} HTTP={3} AliasesAdded={4} Reason={5}' -f `
                    $TargetAccountId,$TargetDeviceId,$Stage,$Status,$DeviceLinked,$Reason)
            }
        }
        $TargetDeviceId = $null
    }
    $Stage = 'Complete'
    if ($AccountsFailed -gt 0 -or $DevicesFailed -gt 0) {
        $FinalOutput = 'ERROR | Accounts={0}/{1} Devices={2}/{3} AccountErrors={4} DeviceErrors={5} Deleted={6} Uploaded={7} AliasesAdded={8} Manifest={9} LocallyManagedSkipped={10} InventoryDevices={11}' -f `
            $AccountsSucceeded,$ManifestAccountCount,$DevicesSucceeded,$ManifestDeviceCount,$AccountsFailed,$DevicesFailed,$TotalDeleted,$TotalUploaded,$TotalAliases,$ManifestPath,$LocallyManagedSkipped,$ManifestDeviceInventoryCount
    }
    else {
        $FinalOutput = 'RESULT | Accounts={0}/{1} Devices={2}/{3} Deleted={4} Uploaded={5} AliasesAdded={6} AccountsWithoutDevices={7} Manifest={8} LocallyManagedSkipped={9} InventoryDevices={10}' -f `
            $AccountsSucceeded,$ManifestAccountCount,$DevicesSucceeded,$ManifestDeviceCount,$TotalDeleted,$TotalUploaded,$TotalAliases,$AccountsWithNoDevices,$ManifestPath,$LocallyManagedSkipped,$ManifestDeviceInventoryCount
    }
    Write-Log $FinalOutput
}
catch {
    $Status = 'N/A'
    try { if ($_.Exception.Response) { $Status = [int]$_.Exception.Response.StatusCode } } catch { }
    $FinalOutput = 'ERROR | Stage={0} HTTP={1} Accounts={2}/{3} Devices={4}/{5} Reason=GlobalPreflightOrProcessingFailure LocallyManagedSkipped={6} InventoryDevices={7}' -f `
        $Stage,$Status,$AccountsSucceeded,$ManifestAccountCount,$DevicesSucceeded,$ManifestDeviceCount,$LocallyManagedSkipped,$ManifestDeviceInventoryCount
    Write-Log $FinalOutput
}
finally {
    $env:OP_SERVICE_ACCOUNT_TOKEN = $null
    $env:MME_WG_PFX_PASSWORD = $null
    foreach ($TemporaryFile in @($TempPfxPath,$TempProtectedPem,$TempRepackedPfx)) {
        if (Test-Path -LiteralPath $TemporaryFile -PathType Leaf) {
            try { Remove-Item -LiteralPath $TemporaryFile -Force -ErrorAction Stop }
            catch {
                Write-Log 'CLEANUP_ERROR | Temporary protected certificate file deletion failed.'
                if ($FinalOutput -notmatch '^ERROR') {
                    $FinalOutput = 'ERROR | Stage=Cleanup Reason=TempCertificateCleanupFailed'
                }
            }
        }
    }
    $SourcePackage = $null; $ItemsToCreate = $null; $DeviceAliasesToCreate = $null; $Collection = $null
    $RawLines = $null; $RawText = $null; $PrivateKeyPem = $null
    $PfxPassword = $null; $ProviderToken = $null; $SubscriberToken = $null; $Audience = $null
    $AccessId = $null; $AccessPassword = $null; $ApiKey = $null
    $Headers = $null; $AudienceHeaders = $null; $ModulesPath = $null
}
Write-Output $FinalOutput
exit 0

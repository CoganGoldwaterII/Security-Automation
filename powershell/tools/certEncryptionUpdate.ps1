# ============================================================================
# NAME: AUTOMATION - MME SSL Certificate Repackage
# AUTHORED BY: Cogan Goldwater
# TYPE: Interactive Certificate Repackaging
# SCOPE: Windows PowerShell 5.1 / Interactive Technician Session
# VARIABLES: None (technician supplies PFX password interactively)
# OUTPUT TOKENS: RESULT | ERROR
# CUSTOM FIELDS: Reads: None; Writes: None
# LOGGING PATH: C:\MME\AutoLogs\MME_Certificate_Repackage.log
# DESCRIPTION:
#   Repackages the local MME PFX using the original production OpenSSL
#   provider discovery, legacy extraction and AES-256-CBC/SHA-256 export.
#   Preserves the original PFX, certificate chain and password.
#   Removes temporary encrypted files. No installation or API writes.
# ============================================================================

$ErrorActionPreference = 'Stop'
$Source = 'C:\MME\CS\_.connectwithmme.com.pfx'
$Destination = 'C:\MME\CS\_.connectwithmme.com.repackaged.pfx'
$LogRoot = 'C:\MME\AutoLogs'
$LogPath = Join-Path $LogRoot 'MME_Certificate_Repackage.log'
$RunId = [guid]::NewGuid().ToString('N')
$ProtectedPem = Join-Path 'C:\MME\CS' "MME_$RunId.encrypted.pem"
$TempPfx = Join-Path 'C:\MME\CS' "MME_$RunId.aes256.pfx"
$Stage = 'Initialize'
$Final = 'ERROR | Stage=Initialize'
$SecurePassword = $null
$Password = $null

function Write-Log {
    param([string]$Message)
    ('{0} | {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),$Message) |
        Add-Content -LiteralPath $LogPath -Encoding UTF8
}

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
    throw 'OpenSSL executable not found. Install OpenSSL 3.x or newer with the legacy provider.'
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
        throw 'OpenSSL legacy/default provider load failed.'
    }
    Write-Log ('OPENSSL_PROVIDER | Status=Active ModulesPath={0}' -f $Modules)

    # Extract every certificate and an ENCRYPTED private key. No -nodes or
    # -noenc: an unencrypted private key must never be written to disk.
    $ReadArgs = 'pkcs12 -legacy -in "{0}" -out "{1}" -passin env:MME_WG_PFX_PASSWORD -passout env:MME_WG_PFX_PASSWORD' -f `
        $Source,$ProtectedPem
    $Read = Invoke-OpenSsl -Executable $Exe -ModulesPath $Modules `
        -Arguments $ReadArgs -Password $Password
    if ($Read.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $ProtectedPem -PathType Leaf)) {
        throw ('OpenSSL legacy PFX extraction failed (exit code {0})' -f $Read.ExitCode)
    }
    $PemText = [IO.File]::ReadAllText($ProtectedPem)
    if ($PemText -notmatch '-----BEGIN ENCRYPTED PRIVATE KEY-----' -or
        $PemText -match '-----BEGIN (?:RSA )?PRIVATE KEY-----' -or
        $PemText -notmatch '-----BEGIN CERTIFICATE-----') {
        throw 'Intermediate PEM did not contain encrypted key and certificates'
    }
    $PemText = $null

    # Export a fresh PFX with modern PBES2/AES-256-CBC for both key and cert
    # bags, SHA-256 MAC, preserving the input certificate chain and key.
    $WriteArgs = 'pkcs12 -export -in "{0}" -out "{1}" -passin env:MME_WG_PFX_PASSWORD -passout env:MME_WG_PFX_PASSWORD -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg SHA256 -iter 2048' -f `
        $ProtectedPem,$Destination
    $Write = Invoke-OpenSsl -Executable $Exe -ModulesPath $Modules `
        -Arguments $WriteArgs -Password $Password
    if ($Write.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $Destination -PathType Leaf)) {
        throw ('OpenSSL AES-256 PFX export failed (exit code {0})' -f $Write.ExitCode)
    }
    $InfoArgs = 'pkcs12 -info -noout -in "{0}" -passin env:MME_WG_PFX_PASSWORD' -f $Destination
    $Readback = Invoke-OpenSsl -Executable $Exe -ModulesPath $Modules `
        -Arguments $InfoArgs -Password $Password
    if ($Readback.ExitCode -ne 0) {
        throw 'OpenSSL could not reopen the AES-256 PFX'
    }
    Write-Log 'PFX_REPACKED | OpenSSL=Success KeyPBE=AES-256-CBC CertPBE=AES-256-CBC MAC=SHA256'
}

try {
    New-Item -ItemType Directory -Path $LogRoot -Force | Out-Null
    Write-Log "START | Source=$Source Destination=$Destination"
    $Stage = 'SourcePreflight'
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw 'Source PFX not found.' }
    if (Test-Path -LiteralPath $Destination) { throw 'Output already exists; move it before retrying.' }

    $Stage = 'Password'
    $SecurePassword = Read-Host 'Enter the original PFX password' -AsSecureString
    $Password = ([pscredential]::new('PFX',$SecurePassword)).GetNetworkCredential().Password
    if ([string]::IsNullOrEmpty($Password)) { throw 'Password was empty.' }

    $Stage = 'Repackage'
    Convert-PfxEncryption -Source $Source -ProtectedPem $ProtectedPem -Destination $TempPfx -Password $Password
    $Stage = 'Publish'
    Move-Item -LiteralPath $TempPfx -Destination $Destination -ErrorAction Stop
    $Final = "RESULT | Output=$Destination"
}
catch {
    $Reason = ($_.Exception.Message -replace '[\r\n|]+',' ').Trim()
    if ($Password) { $Reason = $Reason.Replace($Password,'[REDACTED]') }
    $Final = "ERROR | Stage=$Stage Reason=$Reason"
}
finally {
    $Password = $null
    if ($SecurePassword) { $SecurePassword.Dispose() }
    foreach ($File in @($ProtectedPem,$TempPfx)) {
        if (Test-Path -LiteralPath $File) {
            try { Remove-Item -LiteralPath $File -Force -ErrorAction Stop }
            catch {
                try { Write-Log "CLEANUP_ERROR | File=$File" } catch {}
                $Final = 'ERROR | Stage=Cleanup Reason=Temporary encrypted file remains'
            }
        }
    }
}
try { Write-Log $Final } catch { $Final = 'ERROR | Stage=Logging' }
Write-Output $Final
exit 0

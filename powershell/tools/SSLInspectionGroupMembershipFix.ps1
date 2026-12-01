# ============================================================================
# NAME: AUTOMATION - AD SSL Inspection OU Discovery
# AUTHORED BY: Cogan Goldwater
# TYPE: Diagnostic - Read Only
# SCOPE: Active Directory - Domain Controller
# VARIABLES: None
# OUTPUT TOKENS: NO_ACTION, ERROR
# CUSTOM FIELDS: None
# LOGGING PATH: C:\MME\AutoLogs\AD_SSL_Inspection_OU_Discovery.log
# DESCRIPTION: Inventories AD organizational units and containers, identifies
#              default and custom Users locations, discovers the SSL Inspection
#              group and its parent, and reports user and Domain Users counts.
#              No Active Directory objects or memberships are modified.
# ============================================================================

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

$ScriptBuild = '2026.12.01-v1'
$LogDirectory = 'C:\MME\AutoLogs'
$LogPath = Join-Path $LogDirectory 'AD_SSL_Inspection_OU_Discovery.log'

$DomainName = 'Unknown'
$GroupName = 'SSL Inspection'

$ResultToken = 'ERROR'
$ResultMessage = 'Discovery did not complete.'

# ============================================================================
# LOGGING
# ============================================================================

function Write-Log {
    param([string]$Message)

    $Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $Message = ($Message -replace '[\r\n]+', ' ').Trim()

    Add-Content -LiteralPath $LogPath `
        -Value "$Timestamp | $Message" `
        -Encoding UTF8
}

# ============================================================================
# FINALIZATION
# ============================================================================

function Finish {
    param(
        [ValidateSet('NO_ACTION', 'ERROR')]
        [string]$Token,

        [string]$Message
    )

    $Message = ($Message -replace '[\r\n|]+', ' ').Trim()

    try {
        Write-Log "$Token | $Message"
    }
    catch {
        $Token = 'ERROR'
        $Message = "$Message LoggingFailure=True"
    }

    Write-Output "$Token | $Message"
}

# ============================================================================
# DISTINGUISHED NAME HELPER
# ============================================================================

function Get-ParentDN {
    param([string]$DistinguishedName)

    # Handle escaped characters, including commas in object names.
    if ($DistinguishedName -match '^(?:\\.|[^\\,])+,(.+)$') {
        return $Matches[1]
    }

    throw "Unable to determine parent DN: $DistinguishedName"
}

# ============================================================================
# MAIN
# ============================================================================

try {

    New-Item -Path $LogDirectory `
        -ItemType Directory -Force | Out-Null

    Write-Log "START | Build=$ScriptBuild Mode=READ_ONLY"

    Import-Module ActiveDirectory -ErrorAction Stop

    # ========================================================================
    # DISCOVER DOMAIN
    # ========================================================================

    $Domain = Get-ADDomain -Current LocalComputer
    $DomainName = $Domain.DNSRoot

    $DC = Get-ADDomainController `
        -Discover `
        -DomainName $DomainName `
        -Writable

    $Server = [string]$DC.HostName

    $Domain = Get-ADDomain `
        -Identity $DomainName `
        -Server $Server

    $DomainDN = $Domain.DistinguishedName

    $OriginalUsersDN = "CN=Users,$DomainDN"
    $ConfiguredUsersDN = $Domain.UsersContainer

    Write-Log "DOMAIN | $DomainName"
    Write-Log "DC | $Server"
    Write-Log "ORIGINAL_USERS | $OriginalUsersDN"
    Write-Log "CONFIGURED_USERS | $ConfiguredUsersDN"

    $Redirected = $OriginalUsersDN -ne $ConfiguredUsersDN

    Write-Log "DEFAULT_USERS_REDIRECTED | $Redirected"

    # ========================================================================
    # DISCOVER SSL INSPECTION GROUP
    # ========================================================================

    $SSLGroups = @(
        Get-ADGroup `
            -Filter { Name -eq $GroupName } `
            -SearchBase $DomainDN `
            -Server $Server
    )

    $GroupStatus = 'NOT_FOUND'
    $GroupParent = $null
    $AnchorStatus = 'UNAVAILABLE'

    if ($SSLGroups.Count -eq 1) {

        $GroupStatus = 'FOUND'

        $GroupParent = Get-ParentDN `
            $SSLGroups[0].DistinguishedName

        Write-Log "SSL_GROUP | $($SSLGroups[0].DistinguishedName)"
        Write-Log "SSL_GROUP_PARENT | $GroupParent"

        if ($GroupParent -eq $OriginalUsersDN) {
            $AnchorStatus = 'DEFAULT_CONTAINER'
        }
        elseif ($GroupParent -eq $DomainDN) {
            $AnchorStatus = 'DOMAIN_ROOT'
        }
        else {
            $AnchorStatus = 'CUSTOM_PARENT'
        }
    }
    elseif ($SSLGroups.Count -gt 1) {

        $GroupStatus = 'AMBIGUOUS'

        foreach ($Group in $SSLGroups) {
            Write-Log "WARN | Duplicate SSL group: $($Group.DistinguishedName)"
        }
    }
    else {

        Write-Log 'SSL_GROUP | NOT_FOUND'
    }

    Write-Log "ANCHOR_STATUS | $AnchorStatus"

    # ========================================================================
    # DISCOVER DOMAIN USERS
    # ========================================================================

    $DomainUsersSID = "$($Domain.DomainSID.Value)-513"

    $DomainUsersGroup = Get-ADGroup `
        -Identity $DomainUsersSID `
        -Server $Server

    $DomainUsers = @{}

    $ExplicitMembers = @(
        Get-ADGroupMember `
            -Identity $DomainUsersGroup.DistinguishedName `
            -Recursive `
            -Server $Server |
            Where-Object { $_.ObjectClass -eq 'user' }
    )

    foreach ($Member in $ExplicitMembers) {
        $DomainUsers[$Member.SID.Value] = $true
    }

    # ========================================================================
    # INVENTORY USER ACCOUNTS
    # ========================================================================

    $AllUsers = @(
        Get-ADUser `
            -Filter * `
            -Properties primaryGroupID `
            -SearchBase $DomainDN `
            -Server $Server
    )

    $UserCounts = @{}
    $DomainUserCounts = @{}

    foreach ($User in $AllUsers) {

        $Parent = Get-ParentDN $User.DistinguishedName

        if (-not $UserCounts.ContainsKey($Parent)) {
            $UserCounts[$Parent] = 0
        }

        $UserCounts[$Parent]++

        if ($User.primaryGroupID -eq 513) {
            $DomainUsers[$User.SID.Value] = $true
        }

        if ($DomainUsers.ContainsKey($User.SID.Value)) {

            if (-not $DomainUserCounts.ContainsKey($Parent)) {
                $DomainUserCounts[$Parent] = 0
            }

            $DomainUserCounts[$Parent]++
        }
    }

    Write-Log "TOTAL_USERS | $($AllUsers.Count)"

    # ========================================================================
    # INVENTORY ORGANIZATIONAL UNITS AND CONTAINERS
    # ========================================================================

    $Locations = @(
        Get-ADObject `
            -LDAPFilter '(|(objectClass=organizationalUnit)(objectClass=container))' `
            -SearchBase $DomainDN `
            -SearchScope Subtree `
            -Server $Server |
            Sort-Object DistinguishedName
    )

    $CustomUsersLocations = 0
    $AnchoredLocations = 0
    $CandidateDomainUsers = 0
    $OriginalUsersFound = $false
    $InventoriedLocations = @{}

    foreach ($Location in $Locations) {

        $DN = $Location.DistinguishedName
        $InventoriedLocations[$DN] = $true

        $Users = 0
        $Members = 0

        if ($UserCounts.ContainsKey($DN)) {
            $Users = $UserCounts[$DN]
        }

        if ($DomainUserCounts.ContainsKey($DN)) {
            $Members = $DomainUserCounts[$DN]
        }

        $Classification = 'OTHER_LOCATION'
        $WithinAnchor = $false

        if ($AnchorStatus -eq 'CUSTOM_PARENT') {

            $WithinAnchor = (
                $DN -eq $GroupParent -or
                $DN.EndsWith(
                    ",$GroupParent",
                    [System.StringComparison]::OrdinalIgnoreCase
                )
            )
        }

        if ($DN -eq $OriginalUsersDN) {

            $Classification = 'DEFAULT_USERS'
            $OriginalUsersFound = $true

        }
        elseif ($Location.Name -eq 'Users') {

            $Classification = 'CUSTOM_USERS_CANDIDATE'
            $CustomUsersLocations++
            $CandidateDomainUsers += $Members

            if ($WithinAnchor) {
                $AnchoredLocations++
            }
        }

        $IsConfiguredDefault = $DN -eq $ConfiguredUsersDN

        Write-Log (
            "LOCATION | Class=$($Location.ObjectClass) | " +
            "Classification=$Classification | " +
            "Users=$Users | DomainUsers=$Members | " +
            "WithinSSLGroupParent=$WithinAnchor | " +
            "ConfiguredDefault=$IsConfiguredDefault | DN=$DN"
        )
    }

    # Report user locations outside the OU/container inventory.

    foreach ($DN in ($UserCounts.Keys | Sort-Object)) {

        if (-not $InventoriedLocations.ContainsKey($DN)) {

            $Members = 0

            if ($DomainUserCounts.ContainsKey($DN)) {
                $Members = $DomainUserCounts[$DN]
            }

            Write-Log (
                "OTHER_USER_PARENT | Users=$($UserCounts[$DN]) | " +
                "DomainUsers=$Members | DN=$DN"
            )
        }
    }

    # ========================================================================
    # DETERMINE DISCOVERY RESULT
    # ========================================================================

    if ($CustomUsersLocations -eq 0) {

        if ($OriginalUsersFound) {

            $Discovery = 'DEFAULT_ONLY'

            Write-Log 'DISCOVERY | No custom Users OU or container found. Only the original default Users container was identified by name.'

        }
        else {

            $Discovery = 'NO_USERS_LOCATION_FOUND'

            Write-Log 'DISCOVERY | No Users OU or container found by name.'
        }

    }
    elseif ($AnchoredLocations -gt 0) {

        $Discovery = 'CUSTOM_USERS_ANCHORED'

        Write-Log 'DISCOVERY | Custom Users locations found within the SSL Inspection group parent structure.'

    }
    else {

        $Discovery = 'CUSTOM_USERS_UNANCHORED'

        Write-Log 'DISCOVERY | Custom Users locations found but not associated with an SSL Inspection group parent.'
    }

    $ResultToken = 'NO_ACTION'

    $ResultMessage = (
        "Discovery=$Discovery " +
        "Domain=$DomainName " +
        "SSLGroup=$GroupStatus " +
        "Anchor=$AnchorStatus " +
        "CustomUsersLocations=$CustomUsersLocations " +
        "AnchoredLocations=$AnchoredLocations " +
        "CandidateDomainUsers=$CandidateDomainUsers " +
        "Redirected=$Redirected " +
        "Mode=READ_ONLY"
    )

}
catch {

    $ResultToken = 'ERROR'

    $ErrorMessage = (
        $_.Exception.Message -replace '[\r\n|]+', ' '
    ).Trim()

    $ResultMessage = "Domain=$DomainName Error=$ErrorMessage"

}
finally {

    Finish -Token $ResultToken -Message $ResultMessage
}

exit 0

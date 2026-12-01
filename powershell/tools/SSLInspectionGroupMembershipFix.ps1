# ============================================================================
# NAME: AUTOMATION - AD SSL Inspection Group Membership
# AUTHORED BY: Cogan Goldwater
# TYPE: AUTOMATION
# SCOPE: Active Directory - Writable Domain Controller
# VARIABLES: None
# OUTPUT TOKENS: RESULT, NO_ACTION, ERROR
# CUSTOM FIELDS: remediationSummary (Read/Write), lastRemediationDate (Write)
# LOGGING PATH: C:\MME\AutoLogs\AD_SSL_Inspection.log
# DESCRIPTION: Adds missing Domain Users directly located in custom Users
#              OUs or containers within the existing SSL Inspection group parent
#              structure. Excludes the original domain-root CN=Users. Requires
#              an unambiguous group and qualifying location before any AD write.
#              Verifies membership and updates the ledger after verified changes.
#              No group creation, account removal, or service-account heuristics.
# ============================================================================

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

$ScriptBuild = '2026.12.01-v4'
$LogDirectory = 'C:\MME\AutoLogs'
$LogPath = Join-Path $LogDirectory 'AD_SSL_Inspection.log'
$GroupName = 'SSL Inspection'

$DomainName = 'Unknown'
$GroupCreated = $false
$UsersTotal = 0
$EligibleUsers = 0
$ExcludedUsers = 0
$CustomUsersLocations = 0
$AnchoredLocations = 0
$AlreadyMembers = 0
$Added = 0
$Failed = 0
$Missing = 0

$ResultToken = 'ERROR'
$ResultMessage = 'Automation did not complete.'
$LedgerMessage = ''

# ============================================================================
# LOGGING
# ============================================================================

function Write-Log {
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )

    $Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $Message = ($Message -replace '[\r\n]+', ' ').Trim()

    Add-Content -LiteralPath $LogPath `
        -Value "$Timestamp | $Level | $Message" `
        -Encoding UTF8
}

# ============================================================================
# REMEDIATION LEDGER
# ============================================================================

function Update-RemediationLedger {
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )

    $Now = Get-Date
    $Date = $Now.ToString('yyyy-MM-dd')
    $IsoTimestamp = $Now.ToUniversalTime().ToString('o')
    $Message = ($Message -replace '[\r\n|]+', ' ').Trim()
    $Entry = "$Date | $Message"

    $MaxLines = 60
    $MaxCharacters = 4000

    if ($Entry.Length -gt $MaxCharacters) {
        throw 'Remediation ledger entry exceeds character limit.'
    }

    $Existing = Ninja-Property-Get remediationSummary

    $Lines = @(
        [string]$Existing -split '\r\n|\n|\r' |
            ForEach-Object { $_.Trim() } |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace($_)
            }
    )

    # Preserve existing entries and append only when not already present.
    if ($Lines -notcontains $Entry) {
        $Lines += $Entry
    }

    # Enforce line limit.
    $Lines = @(
        $Lines | Select-Object -Last $MaxLines
    )

    # Enforce character limit without splitting entries.
    while (($Lines -join "`r`n").Length -gt $MaxCharacters) {
        $Lines = @(
            $Lines | Select-Object -Skip 1
        )
    }

    $UpdatedSummary = $Lines -join "`r`n"

    Ninja-Property-Set remediationSummary $UpdatedSummary |
        Out-Null

    Ninja-Property-Set lastRemediationDate $IsoTimestamp |
        Out-Null
}

# ============================================================================
# FINALIZATION HELPER
# ============================================================================

function Finish {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('RESULT', 'NO_ACTION', 'ERROR')]
        [string]$Token,

        [Parameter(Mandatory)]
        [string]$Message,

        [string]$LedgerMessage = ''
    )

    $Message = ($Message -replace '[\r\n|]+', ' ').Trim()

    # Only verified, actual remediation can update the ledger.
    if ($Token -eq 'RESULT') {
        try {
            Update-RemediationLedger -Message $LedgerMessage
            Write-Log 'Remediation ledger updated.'
        }
        catch {
            $Token = 'ERROR'
            $Message = "$Message LedgerUpdate=Failed"
            try {
                Write-Log "Remediation ledger update or logging failed: $($_.Exception.Message)" 'ERROR'
            }
            catch {}
        }
    }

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
# MAIN
# ============================================================================

try {

    New-Item -Path $LogDirectory `
        -ItemType Directory `
        -Force |
        Out-Null

    Write-Log "Automation started. Build=$ScriptBuild"
    Write-Log "Execution identity: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"

    # ========================================================================
    # DISCOVER ACTIVE DIRECTORY
    # ========================================================================

    Import-Module ActiveDirectory -ErrorAction Stop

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

    Write-Log "Domain discovered: $DomainName"
    Write-Log "Writable domain controller: $Server"
    Write-Log "Default Users container: $($Domain.UsersContainer)"

    # ========================================================================
    # IDENTIFY DOMAIN USERS
    # ========================================================================

    $DomainUsersSID = "$($Domain.DomainSID.Value)-513"

    $DomainUsersGroup = Get-ADGroup `
        -Identity $DomainUsersSID `
        -Server $Server

    Write-Log "Source group: $($DomainUsersGroup.DistinguishedName)"

    # ========================================================================
    # ENUMERATE DOMAIN USERS
    # ========================================================================

    $SourceMembers = @{}

    $PrimaryMembers = @(
        Get-ADUser `
            -LDAPFilter '(primaryGroupID=513)' `
            -SearchBase $Domain.DistinguishedName `
            -Server $Server
    )

    foreach ($User in $PrimaryMembers) {
        $SourceMembers[$User.SID.Value] = $User
    }

    Write-Log "Primary group members: $($PrimaryMembers.Count)"

    $ExplicitMembers = @(
        Get-ADGroupMember `
            -Identity $DomainUsersGroup.DistinguishedName `
            -Recursive `
            -Server $Server |
            Where-Object { $_.ObjectClass -eq 'user' }
    )

    foreach ($User in $ExplicitMembers) {
        $SourceMembers[$User.SID.Value] = $User
    }

    Write-Log "Explicit and nested members: $($ExplicitMembers.Count)"

    $UsersTotal = $SourceMembers.Count

    Write-Log "Unique Domain Users: $UsersTotal"

    # ========================================================================
    # DISCOVER SSL INSPECTION GROUP
    # ========================================================================

    $Groups = @(
        Get-ADGroup `
            -Filter { Name -eq $GroupName } `
            -SearchBase $Domain.DistinguishedName `
            -Server $Server
    )

    if ($Groups.Count -gt 1) {
        throw "Multiple groups named '$GroupName' exist. Destination is ambiguous."
    }

    # ========================================================================
    # RESOLVE CUSTOM USERS LOCATIONS BEFORE ANY AD WRITE
    # ========================================================================

    $DomainDN = $Domain.DistinguishedName
    $OriginalUsersDN = "CN=Users,$DomainDN"

    Write-Log "Original Windows Users container: $OriginalUsersDN"
    Write-Log "Configured default Users location: $($Domain.UsersContainer)"

    $UsersLocations = @(
        Get-ADObject `
            -LDAPFilter '(&(name=Users)(|(objectClass=organizationalUnit)(objectClass=container)))' `
            -SearchBase $DomainDN `
            -SearchScope Subtree `
            -Server $Server
    )

    $CustomLocations = @(
        $UsersLocations | Where-Object {
            $_.DistinguishedName -ne $OriginalUsersDN
        }
    )
    $CustomUsersLocations = $CustomLocations.Count

    foreach ($Location in $CustomLocations) {
        Write-Log "Custom Users candidate: $($Location.DistinguishedName)"
    }

    if ($CustomUsersLocations -eq 0) {
        if (@($UsersLocations | Where-Object { $_.DistinguishedName -eq $OriginalUsersDN }).Count -gt 0) {
            throw 'Discovery=DEFAULT_ONLY No custom Users OU or container found; only the original Windows Users container was found. No AD changes performed.'
        }
        throw 'Discovery=NO_USERS_LOCATION_FOUND No Users OU or container found by name. No AD changes performed.'
    }

    if ($Groups.Count -eq 0) {
        throw "Discovery=CUSTOM_USERS_UNANCHORED Required AD group '$GroupName' not found; client structure cannot be confirmed. No AD changes performed."
    }

    $SSLGroup = $Groups[0]
    Write-Log "Existing group found: $($SSLGroup.DistinguishedName)"

    # Extract parent DN, respecting escaped commas in the group name.
    if ($SSLGroup.DistinguishedName -notmatch '^(?:\\.|[^\\,])+,(.+)$') {
        throw 'Unable to determine SSL Inspection group parent DN.'
    }
    $GroupParent = $Matches[1]
    Write-Log "SSL Inspection group parent: $GroupParent"

    if ($GroupParent -eq $DomainDN -or
        $GroupParent -eq $OriginalUsersDN -or
        $GroupParent.EndsWith(",$OriginalUsersDN", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Discovery=CUSTOM_USERS_UNANCHORED SSL Inspection is in the domain root or original Windows Users structure. No AD changes performed.'
    }

    # Search the actual group parent subtree, rather than matching DN suffixes.
    $EligibleLocations = @(
        Get-ADObject `
            -LDAPFilter '(&(name=Users)(|(objectClass=organizationalUnit)(objectClass=container)))' `
            -SearchBase $GroupParent `
            -SearchScope Subtree `
            -Server $Server |
            Where-Object { $_.DistinguishedName -ne $OriginalUsersDN }
    )
    $AnchoredLocations = $EligibleLocations.Count

    if ($AnchoredLocations -eq 0) {
        throw 'Discovery=CUSTOM_USERS_UNANCHORED No custom Users OU or container found within the SSL Inspection group parent structure. No AD changes performed.'
    }

    # Intersect directly placed AD users with the established Domain Users set.
    $EligibleMembers = @{}
    foreach ($Location in $EligibleLocations) {
        Write-Log "Qualifying Users location: $($Location.DistinguishedName)"

        $LocationUsers = @(
            Get-ADUser -Filter * `
                -SearchBase $Location.DistinguishedName `
                -SearchScope OneLevel `
                -Server $Server
        )

        foreach ($User in $LocationUsers) {
            if ($SourceMembers.ContainsKey($User.SID.Value)) {
                $EligibleMembers[$User.SID.Value] = $User
            }
        }
    }

    $EligibleUsers = $EligibleMembers.Count
    $ExcludedUsers = $UsersTotal - $EligibleUsers
    Write-Log "OU eligibility: DomainUsers=$UsersTotal EligibleUsers=$EligibleUsers ExcludedUsers=$ExcludedUsers AnchoredLocations=$AnchoredLocations"

    foreach ($User in $SourceMembers.Values) {
        if (-not $EligibleMembers.ContainsKey($User.SID.Value)) {
            Write-Log "Excluded by location: $($User.SamAccountName) DN=$($User.DistinguishedName)"
        }
    }

    # ========================================================================
    # ENUMERATE EXISTING MEMBERSHIP
    # ========================================================================

    $ExistingMembers = @{}

    Get-ADGroupMember `
        -Identity $SSLGroup.DistinguishedName `
        -Server $Server |
        ForEach-Object {
            $ExistingMembers[$_.SID.Value] = $true
        }

    Write-Log "Existing destination members: $($ExistingMembers.Count)"

    # ========================================================================
    # ADD MISSING DOMAIN USERS
    # ========================================================================

    foreach ($User in $EligibleMembers.Values) {

        $UserSID = $User.SID.Value

        if ($ExistingMembers.ContainsKey($UserSID)) {

            $AlreadyMembers++
            continue
        }

        try {

            Add-ADGroupMember `
                -Identity $SSLGroup.DistinguishedName `
                -Members $User.DistinguishedName `
                -Server $Server `
                -Confirm:$false

            $Added++

            Write-Log "Added user: $($User.SamAccountName)"

        }
        catch {

            $Failed++

            Write-Log `
                "Failed to add user $($User.SamAccountName): $($_.Exception.Message)" `
                'ERROR'
        }
    }

    Write-Log "Membership additions completed. Added=$Added Failed=$Failed"

    # ========================================================================
    # VERIFY RESULTING MEMBERSHIP
    # ========================================================================

    $VerifiedMembers = @{}

    Get-ADGroupMember `
        -Identity $SSLGroup.DistinguishedName `
        -Server $Server |
        ForEach-Object {
            $VerifiedMembers[$_.SID.Value] = $true
        }

    foreach ($User in $EligibleMembers.Values) {

        if (-not $VerifiedMembers.ContainsKey($User.SID.Value)) {

            $Missing++

            Write-Log `
                "Membership verification failed: $($User.SamAccountName)" `
                'ERROR'
        }
    }

    Write-Log "Membership verification completed. Missing=$Missing"

    # ========================================================================
    # DETERMINE RESULT
    # ========================================================================

    $ResultMessage = (
        "Domain=$DomainName " +
        "GroupCreated=$GroupCreated " +
        "DomainUsers=$UsersTotal " +
        "EligibleUsers=$EligibleUsers ExcludedUsers=$ExcludedUsers " +
        "CustomUsersLocations=$CustomUsersLocations AnchoredLocations=$AnchoredLocations " +
        "AlreadyMembers=$AlreadyMembers " +
        "Added=$Added " +
        "Failed=$Failed " +
        "Missing=$Missing"
    )

    if ($Failed -gt 0 -or $Missing -gt 0) {

        $ResultToken = 'ERROR'

        Write-Log 'Remediation failed or could not be fully verified.' 'ERROR'

    }
    elseif ($GroupCreated -or $Added -gt 0) {

        Write-Log 'Remediation successfully verified.'

        $LedgerMessage = "SSL Inspection: Domain=$DomainName GroupCreated=$GroupCreated UsersAdded=$Added"

        $ResultToken = 'RESULT'

    }
    else {

        $ResultToken = 'NO_ACTION'

        Write-Log 'No missing eligible users found.'
    }

}
catch {

    $ResultToken = 'ERROR'

    $ErrorMessage = (
        $_.Exception.Message -replace '[\r\n|]+', ' '
    ).Trim()

    $ResultMessage = (
        "Domain=$DomainName " +
        "GroupCreated=$GroupCreated " +
        "DomainUsers=$UsersTotal " +
        "EligibleUsers=$EligibleUsers ExcludedUsers=$ExcludedUsers " +
        "CustomUsersLocations=$CustomUsersLocations AnchoredLocations=$AnchoredLocations " +
        "AlreadyMembers=$AlreadyMembers " +
        "Added=$Added " +
        "Failed=$Failed " +
        "Missing=$Missing " +
        "Error=$ErrorMessage"
    )

    try {
        Write-Log $ResultMessage 'ERROR'
    }
    catch {}
}

# ============================================================================
# FINALIZATION
# ============================================================================

finally {
    Finish -Token $ResultToken -Message $ResultMessage -LedgerMessage $LedgerMessage
}

exit 0

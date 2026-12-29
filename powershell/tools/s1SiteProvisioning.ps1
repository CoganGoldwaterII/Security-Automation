# ============================================================================
# NAME: AUTOMATION - SentinelOne API Site Provisioning
# AUTHORED BY: Cogan Goldwater
# TYPE: AUTOMATION
# SCOPE: Windows - Device 9800 - SYSTEM - PowerShell 5.1
# VARIABLES: None
# OUTPUT TOKENS: RESULT | NO_ACTION | ERROR
# CUSTOM FIELDS: Reads: opServiceAccountToken | Writes: None
# LOGGING PATH: C:\MME\AutoLogs\S1_Site_Provisioning.log
# DESCRIPTION: Provisions SentinelOne sites, dynamic and pinned groups,
# saved LAN filters, policy inheritance, protected configuration overrides,
# and server-first group ranking using approved JSON manifests.
# Home Devices alone uses a local policy with network quarantine disabled.
# Validates configuration through API readback and archives completed requests.
# Supports journal-based resumption of partially provisioned sites.
# Prevents duplicate active site creation. Deleted site records do not block
# provisioning. No automatic site deletion, reactivation, or adoption.
# Ninja organization mapping and agent deployment are deferred.
# Script build: 2026.12.29-v9
# ============================================================================
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# CONFIG
$AccountName = 'MME-NinjaOne Clients'
$Vault = 'MME Automation'
$OpField = 'opServiceAccountToken'
$ItemName = 'SentinelOne'
$ConsoleHost = 'usea1-mmeconsulting.sentinelone.net'
$Root = 'C:\MME\CS'
$Archive = Join-Path $Root 'S1_Site_Provisioning_Completed'
$Journal = Join-Path $Root 'S1_Site_Provisioning_State'
$LogFile = 'C:\MME\AutoLogs\S1_Site_Provisioning.log'
$Api = '/web/api/v2.1'
$script:Stage = 'Initialize'
$script:OpToken = $null; $script:ApiToken = $null; $script:Headers = $null
$script:BaseUrl = $null; $script:AccountId = $null
$script:LogFailed = $false
$script:FilterProof = @{}
$SourceDefinitions = @(
    [pscustomobject]@{Kind='TerminalServer';SiteName='About Faces and Braces (LehmanGrimes, Shawn)';GroupName='TerminalServers';OverrideName='MME-Termserver-Standards'},
    [pscustomobject]@{Kind='XRay';SiteName='XYZTestCompany';GroupName='Test-XRay';OverrideName='MME-XRay-Standards'}
)

# HELPERS
function Safe-Text {
    param([AllowNull()][object]$Value)
    $s = [string]$Value
    foreach ($secret in @($script:OpToken,$script:ApiToken)) {
        if (-not [string]::IsNullOrEmpty($secret)) { $s = $s.Replace($secret,'[REDACTED]') }
    }
    $s = $s -replace '[\x00-\x1f|]+',' ' -replace '\s{2,}',' '
    if ($s.Length -gt 900) { $s = $s.Substring(0,900) }
    return $s.Trim()
}
function Write-Log {
    param([string]$Message)
    try { Add-Content -LiteralPath $LogFile -Encoding UTF8 -Value ('{0} | {1}' -f [DateTime]::UtcNow.ToString('o'),(Safe-Text $Message)) -ErrorAction Stop }
    catch { $script:LogFailed = $true; throw 'Required provisioning log is not writable' }
}
function Set-Stage {
    param([string]$Name)
    $script:Stage = $Name
    Write-Log "STAGE | $Name"
}
function Require {
    param([bool]$Condition,[string]$Message)
    if (-not $Condition) { throw $Message }
}
function Get-1PField {
    param([object]$Item,[string]$Label)
    $matches = @($Item.fields | Where-Object { ([string]$_.label).Trim() -ceq $Label })
    if ($matches.Count -ne 1) { throw "Expected one 1Password field '$Label'; found $($matches.Count)" }
    $value = ([string]$matches[0].value).Trim()
    if (-not $value) { throw "1Password field '$Label' was empty" }
    return $value
}
function Connect-S1 {
    $script:OpToken = ([string](Ninja-Property-Get -Name $OpField)).Trim()
    if (-not $script:OpToken) { throw "Ninja secure field '$OpField' was empty" }
    $cmd = Get-Command 'op.exe' -ErrorAction SilentlyContinue
    $op = if ($cmd) { $cmd.Source } else {
        @('C:\Program Files\1Password CLI\op.exe','C:\Program Files\1Password\op.exe','C:\Windows\System32\op.exe') |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    if (-not $op) { throw 'op.exe was not found on Credential Broker' }
    try {
        $env:OP_SERVICE_ACCOUNT_TOKEN = $script:OpToken
        $who = & $op user get --me --format json 2>&1
        if ($LASTEXITCODE -ne 0) { throw '1Password service-account authentication failed' }
        $itemText = & $op item get $ItemName --vault $Vault --format json 2>&1
        if ($LASTEXITCODE -ne 0) { throw '1Password SentinelOne item lookup failed' }
        try { $item = $itemText | ConvertFrom-Json -ErrorAction Stop }
        catch { throw '1Password item JSON could not be parsed' }
        $script:ApiToken = Get-1PField -Item $item -Label 'credential'
        $script:BaseUrl = (Get-1PField -Item $item -Label 'consoleUrl').TrimEnd('/')
        $baseUri = [uri]$script:BaseUrl
        Require ($baseUri.Scheme -eq 'https' -and $baseUri.Host -ceq $ConsoleHost -and $baseUri.AbsolutePath -eq '/' -and $baseUri.IsDefaultPort -and -not $baseUri.UserInfo -and -not $baseUri.Query -and -not $baseUri.Fragment) 'Unexpected SentinelOne console origin'
        $script:Headers = @{Authorization="ApiToken $script:ApiToken";Accept='application/json'}
    } finally {
        $env:OP_SERVICE_ACCOUNT_TOKEN = $null
        $script:OpToken = $null; $item = $null; $itemText = $null; $who = $null
    }
    Write-Log "AUTH_OK | Host=$ConsoleHost"
}
function Get-ValidationSummary {
    param($Failure)
    try {
        $raw=[string]$Failure.ErrorDetails.Message
        if (-not $raw) {
            $stream=$Failure.Exception.Response.GetResponseStream()
            $reader=[IO.StreamReader]::new($stream)
            try { $raw=$reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        $payload=ConvertFrom-Json -InputObject $raw -ErrorAction Stop
        $parts=@(foreach ($entry in @($payload.errors)) {
            foreach ($field in @('code','title','detail','message','field','validationErrors')) {
                $v=$entry.$field
                if ($null -eq $v) { continue }
                if ($v -isnot [string]) { $v=ConvertTo-Json -InputObject $v -Compress -Depth 8 }
                if ($v -match '(?i)password|secret|token|authorization|bearer|api.?key|credential|private.key') { continue }
                $v=$v -replace '[A-Za-z0-9_+/=-]{40,}','[redacted]' -replace '[^\s]+@[^\s]+','[email]'
                "$field=$(Safe-Text $v)"
            }
        })
        if ($parts.Count) { return (Safe-Text ($parts -join ' ')) }
    } catch { return 'Unavailable' }
    return 'Unavailable'
}
function Invoke-S1 {
    param([ValidateSet('GET','POST','PUT')][string]$Method,[string]$Path,[AllowNull()][object]$Body=$null)
    Require ($Path.StartsWith($Api + '/')) 'Refusing non-v2.1 API path'
    if ($Method -ne 'GET') { Require (-not $script:LogFailed) 'Logging failure prevents further writes' }
    $request = @{Method=$Method;Uri="$script:BaseUrl$Path";Headers=$script:Headers;ContentType='application/json';ErrorAction='Stop';UseBasicParsing=$true;MaximumRedirection=0;TimeoutSec=90}
    if ($Method -ne 'GET') { $request.Body = ConvertTo-Json -InputObject $Body -Depth 80 -Compress }
    if ($Method -eq 'PUT' -and $Path -match '/groups/[0-9]+/policy$') {
        $request.ContentType='application/json; charset=utf-8'
        $request.Body=[Text.Encoding]::UTF8.GetBytes($request.Body)
    }
    $watch=[Diagnostics.Stopwatch]::StartNew()
    try { return Invoke-RestMethod @request }
    catch {
        # Do not emit arbitrary API body/headers: they may contain credentials.
        $status='Unavailable';$statusName='Unavailable';$requestId='Unavailable'
        $response=$_.Exception.Response
        if ($response) {
            $status=[int]$response.StatusCode;$statusName=[string]$response.StatusCode
            foreach ($header in @('X-Request-ID','X-Correlation-ID')) {
                $value=[string]$response.Headers[$header]
                if ($value -match '^[a-zA-Z0-9_-]{1,80}$') { $requestId=$value;break }
            }
        }
        $summary='Suppressed'
        if ($Method -eq 'PUT' -and $Path -match '/groups/[0-9]+/policy$') { $summary=Get-ValidationSummary $_ }
        throw "SentinelOne $Method $($Path.Split('?')[0]) HTTP=$status Status=$statusName ElapsedMs=$($watch.ElapsedMilliseconds) RequestId=$requestId Stage=$script:Stage Validation=$summary"
    }
}
function Get-S1Paged {
    param([string]$Path,[ValidateSet('accounts','sites','groups','filters','overrides')][string]$Kind)
    $items = New-Object 'System.Collections.Generic.List[object]'
    $seen = @{}; $cursor = $null
    do {
        $uri = $Path
        if ($cursor) { $uri += '&cursor=' + [uri]::EscapeDataString($cursor) }
        $response = Invoke-S1 -Method GET -Path $uri
        Require ($null -ne $response -and $null -ne $response.data) "$Kind response missing data"
        $page = if ($Kind -eq 'sites') { Require ($null -ne $response.data.sites) 'Sites response missing data.sites'; $response.data.sites } else { $response.data }
        foreach ($row in @($page)) { if ($null -ne $row) { $items.Add($row) } }
        $cursor = [string]$response.pagination.nextCursor
        if ($cursor) { Require (-not $seen.ContainsKey($cursor)) "$Kind pagination repeated cursor"; $seen[$cursor]=$true }
    } while ($cursor)
    return $items.ToArray()
}
function Get-ExactlyOne {
    param([object[]]$Items,[string]$Name)
    Require ($null -ne $Items -and $Items.Count -eq 1 -and $null -ne $Items[0]) "Expected one $Name; found $($Items.Count)"
    return $Items[0]
}
function Get-Site {
    param([string]$Id,[string]$Name)
    Require ($Id -match '^\d+$') 'Invalid site ID'
    $s = (Invoke-S1 GET "$Api/sites/$Id").data
    Require ([string]$s.id -ceq $Id -and [string]$s.accountId -ceq $script:AccountId -and [string]$s.name -ceq $Name) 'Site identity mismatch'
    return $s
}
function Get-SiteGroups {
    param([string]$Id)
    $rows = @(Get-S1Paged "$Api/groups?siteIds=$Id&limit=200" groups)
    $seen = @{}
    foreach ($g in $rows) {
        Require ([string]$g.id -match '^\d+$' -and [string]$g.siteId -ceq $Id -and -not $seen.ContainsKey([string]$g.id)) 'Group inventory scope/ID mismatch'
        $seen[[string]$g.id]=$true
    }
    return $rows
}
function Get-Group {
    param([string]$Id,[string]$SiteId,[string]$Name)
    Require ($Id -match '^\d+$') 'Invalid group ID'
    $g = (Invoke-S1 GET "$Api/groups/$Id").data
    Require ([string]$g.id -ceq $Id -and [string]$g.siteId -ceq $SiteId -and [string]$g.name -ceq $Name) 'Group identity mismatch'
    return $g
}
function Get-Inherits {
    param([object]$Record)
    if ($null -eq $Record) { return $null }
    if ($Record.PSObject.Properties.Name -contains 'inherits' -and $null -ne $Record.inherits) {
        if ($Record.inherits -is [bool]) { return [bool]$Record.inherits }
        if ([string]$Record.inherits -eq 'true') { return $true }
        if ([string]$Record.inherits -eq 'false') { return $false }
    }
    return $null
}
function Get-LiveInheritance {
    param([ValidateSet('sites','groups')][string]$Resource,[string]$Id,[object]$Record)
    $state=Get-Inherits $Record
    if ($null -ne $state) { return $state }
    # Group inventory is the authoritative readback used by the validated MME
    # inheritance automation. Group detail can omit inherits; policy can report
    # the effective ancestor rather than the immediate parent.
    if ($Resource -eq 'groups') {
        $sid=[string]$Record.siteId
        Require ($sid -match '^\d+$' -and [string]$Record.id -ceq $Id) 'Invalid group identity for inheritance readback'
        $listed=Get-ExactlyOne @((Get-SiteGroups $sid) | Where-Object { [string]$_.id -ceq $Id -and [string]$_.name -ceq [string]$Record.name }) 'group inheritance inventory record'
        $state=Get-Inherits $listed
        if ($null -ne $state) {
            Write-Log "INHERITANCE_READBACK | Resource=groups Id=$Id Source=GroupInventory Inherits=$state"
            return $state
        }
    }
    # Some detail responses omit inherits; retain the existing policy fallback.
    $policy=(Invoke-S1 GET "$Api/$Resource/$Id/policy").data
    Require ($null -ne $policy -and $policy.PSObject.Properties.Name -contains 'inheritedFrom') 'Policy inheritance readback is unavailable'
    $expected=if($Resource -eq 'sites'){'account'}else{'site'}
    if ([string]$policy.inheritedFrom -ieq $expected) { return $true }
    if ($null -eq $policy.inheritedFrom -or [string]$policy.inheritedFrom -eq '') { return $false }
    $observed=[string]$policy.inheritedFrom
    if ($observed -notmatch '^[A-Za-z0-9 _-]{1,80}$') { $observed='UNRECOGNIZED_FORMAT' }
    throw "Unexpected inheritedFrom value for $Resource/$Id Observed=$observed Expected=$expected"
}
function Ensure-Inheritance {
    param([ValidateSet('sites','groups')][string]$Resource,[string]$Id,[string]$SiteId,[string]$Name)
    $record = if ($Resource -eq 'sites') { Get-Site $Id $Name } else { Get-Group $Id $SiteId $Name }
    $state = Get-LiveInheritance $Resource $Id $record
    if ($state -eq $false) {
        $null = Invoke-S1 PUT "$Api/$Resource/$Id/revert-policy" @{data=@{id=$Id}}
        $record = if ($Resource -eq 'sites') { Get-Site $Id $Name } else { Get-Group $Id $SiteId $Name }
    }
    Require ((Get-LiveInheritance $Resource $Id $record) -eq $true) "Inheritance not verified: $Resource/$Id"
    Write-Log "INHERITANCE_VERIFIED | Resource=$Resource Id=$Id"
}
function Get-ProtectedSiteRule {
    param([string]$Name)
    if ($Name -match '(?i)(^|[^a-z0-9])(DC|MOS)($|[^a-z0-9])') { return $true }
    $compact = ($Name -replace '[^A-Za-z0-9]','').ToLowerInvariant()
    return ($compact -match 'dolphincloud|hosted')
}
function ConvertTo-CidrInfo {
    param([string]$Value)
    $m = [regex]::Match($Value,'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$')
    Require $m.Success "Invalid IPv4 CIDR: $Value"
    $octets=@([int]$m.Groups[1].Value,[int]$m.Groups[2].Value,[int]$m.Groups[3].Value,[int]$m.Groups[4].Value)
    $prefix=[int]$m.Groups[5].Value
    Require (@($octets | Where-Object { $_ -lt 0 -or $_ -gt 255 }).Count -eq 0 -and $prefix -ge 1 -and $prefix -le 32) "Invalid CIDR: $Value"
    $address=([uint64]$octets[0] -shl 24) -bor ([uint64]$octets[1] -shl 16) -bor ([uint64]$octets[2] -shl 8) -bor [uint64]$octets[3]
    $mask=([uint64]4294967295 -shl (32-$prefix)) -band [uint64]4294967295
    Require (($address -band $mask) -eq $address -and $Value -ceq ('{0}/{1}' -f ($octets -join '.'),$prefix)) "CIDR is not canonical network base: $Value"
    return [pscustomobject]@{First=$address;Last=($address -bor ([uint64]4294967295 -bxor $mask));Cidr=$Value}
}
function Assert-Request {
    param([object]$M)
    Require ($M.schema -ceq 'MME.S1.SiteProvisioningRequest.v7' -and $M.manifestType -ceq 'SentinelOneSiteProvisioningRequest') 'Unsupported manifest schema/type'
    $guid=[guid]::Empty
    Require ([guid]::TryParseExact([string]$M.requestId,'D',[ref]$guid) -and $guid -ne [guid]::Empty) 'Invalid request ID'
    Require ([string]$M.createdUtc -match 'Z$' -and [string]$M.expiresUtc -match 'Z$') 'UTC timestamp required'
    $created=[DateTimeOffset]::Parse([string]$M.createdUtc,[Globalization.CultureInfo]::InvariantCulture)
    $expires=[DateTimeOffset]::Parse([string]$M.expiresUtc,[Globalization.CultureInfo]::InvariantCulture)
    Require ($created -le [DateTimeOffset]::UtcNow -and $expires -gt [DateTimeOffset]::UtcNow -and ($expires-$created).TotalHours -eq 24) 'Manifest expired or timestamp invalid'
    Require (-not [string]::IsNullOrWhiteSpace([string]$M.createdBy) -and -not [string]::IsNullOrWhiteSpace([string]$M.source.computerName)) 'Missing source identity'
    $name=[string]$M.target.siteName
    Require (-not [string]::IsNullOrWhiteSpace($name) -and $name -ceq $name.Trim() -and $name -notmatch '[\x00-\x1f]' -and -not (Get-ProtectedSiteRule $name)) 'Invalid/protected target site name'
    Require ($M.target.parentAccount -ceq $AccountName -and $M.target.policyInheritance -ceq 'FromAccount' -and $M.defaultGroupPolicyInheritance -ceq 'Inherit') 'Invalid account or inheritance intent'
    Require ($M.target.licensing.licenseType -ceq 'Paid' -and $M.target.licensing.sku -ceq 'Endpoint Security - Complete' -and $M.target.licensing.totalAgents -ceq 'Unlimited') 'Invalid licensing intent'
    Require ($M.groupRanking.dynamicServersBeforeDynamicWorkstations -is [bool] -and $M.groupRanking.dynamicServersBeforeDynamicWorkstations) 'Invalid rank intent'
    Require ($M.ninja.organizationLookup -ceq 'ExactSiteName' -and $M.ninja.mappingRequired -ceq $true -and $M.ninja.deployment.enabled -ceq $true -and $M.ninja.deployment.frequency -ceq 'Daily' -and $M.ninja.deployment.time -ceq '10:00' -and $M.ninja.deployment.conflictAuditRequired -ceq $true) 'Invalid deferred Ninja intent'
    Require ($M.siteGroups -is [array] -and @($M.siteGroups).Count -ge 3) 'Missing site group collection'
    $names=@{}; $filters=@{}; $ranges=@{Workstation=@();Server=@()}; $roaming=0; $homeCount=0
    foreach ($g in $M.siteGroups) {
        $n=[string]$g.groupName
        Require (-not [string]::IsNullOrWhiteSpace($n) -and $n -ceq $n.Trim() -and $n -notmatch '[\x00-\x1f\\/:*?"<>|]' -and -not $names.ContainsKey($n) -and -not $filters.ContainsKey($n)) "Invalid/duplicate group name: $n"
        $names[$n]=$true
        if ($n -ceq 'Home Devices') {
            $homeCount++
            $expected=[ordered]@{groupName='Home Devices'; membership='Pinned'; assignmentMode='Manual'; policyInheritance='Custom'; automaticNetworkIsolation=$false}
            Require (@($g.PSObject.Properties).Count -eq $expected.Count) 'Unexpected Home Devices fields'
            foreach ($key in $expected.Keys) {
                Require ($null -ne $g.$key -and $g.$key.GetType() -eq $expected[$key].GetType() -and $g.$key -ceq $expected[$key]) "Invalid Home Devices field $key"
            }
            continue
        }
        Require ($g.policyInheritance -ceq 'Inherit') "Non-inherited group: $n"
        if ($n -ceq 'Roaming Devices') {
            $roaming++
            Require ($g.membership -ceq 'Pinned' -and $g.assignmentMode -ceq 'Manual' -and -not $g.overrideName -and -not $g.standard -and -not $g.savedFilterName -and -not $g.lanCidrs -and -not $g.deviceType) 'Invalid Roaming Devices definition'
            continue
        }
        Require ($n -cmatch '^(.+)-(Workstations|Servers|XRay|TerminalServers)$') "Unsupported group: $n"
        $location=$Matches[1]; $suffix=$Matches[2]
        Require ($location -ceq $location.Trim() -and $location -notmatch '\.$') 'Invalid location prefix'
        if ($suffix -in @('Workstations','Servers')) {
            $type=if($suffix -ceq 'Servers'){'Server'}else{'Workstation'}
            $filterName="$suffix-$location"
            Require ($g.membership -ceq 'Dynamic' -and $g.assignmentMode -ceq 'SavedFilter' -and $g.deviceType -ceq $type -and $g.savedFilterName -ceq $filterName -and -not $g.overrideName -and -not $g.standard -and -not $filters.ContainsKey($filterName) -and -not $names.ContainsKey($filterName)) "Invalid dynamic definition: $n"
            $filters[$filterName]=$true
            Require ($g.lanCidrs -is [array] -and @($g.lanCidrs).Count -gt 0) "Missing CIDRs: $n"
            foreach ($cidr in $g.lanCidrs) {
                $range=ConvertTo-CidrInfo ([string]$cidr)
                foreach($other in $ranges[$type]) { Require (-not ($range.First -le $other.Last -and $range.Last -ge $other.First)) "Overlapping $type CIDRs: $cidr and $($other.Cidr)" }
                $ranges[$type]+=$range
            }
        } else {
            $kind=if($suffix -ceq 'XRay'){'XRay'}else{'TerminalServer'}
            $def=Get-ExactlyOne @($SourceDefinitions|Where-Object Kind -ceq $kind) 'override definition'
            Require ($g.membership -ceq 'Pinned' -and $g.assignmentMode -ceq 'Manual' -and $g.standard -ceq $kind -and $g.overrideName -ceq $def.OverrideName -and -not $g.savedFilterName -and -not $g.lanCidrs -and -not $g.deviceType) "Invalid protected definition: $n"
        }
    }
    Require ($homeCount -eq 1) 'Exactly one Home Devices group is required'
    Require ($roaming -eq 1) 'Exactly one Roaming Devices group is required'
}
function Get-GroupOverrides {
    param([string]$GroupId)
    return @(Get-S1Paged "$Api/config-override?groupIds=$GroupId&limit=1000" overrides)
}
function Get-DirectOverrides {
    param([object[]]$Items,[string]$GroupId)
    return @($Items | Where-Object { [string]$_.scope -eq 'group' -and $null -ne $_.group -and [string]$_.group.id -eq $GroupId })
}
function Get-ConfigJson {
    param([object]$Config)
    if ($null -eq $Config) { throw 'Config value was null' }
    return (ConvertTo-Json -InputObject $Config -Depth 80 -Compress)
}
function Assert-Override {
    param([object]$Actual,[object]$Template,[string]$GroupId,[string]$SiteId)
    Require ([string]$Actual.name -ceq [string]$Template.name -and [string]$Actual.scope -ceq 'group' -and [string]$Actual.group.id -ceq $GroupId -and [string]$Actual.site.id -ceq $SiteId -and [string]$Actual.account.id -ceq $script:AccountId -and [string]$Actual.osType -ceq [string]$Template.osType -and [string]$Actual.versionOption -ceq [string]$Template.versionOption -and (Get-ConfigJson $Actual.config) -ceq (Get-ConfigJson $Template.config)) "Override mismatch for GroupId=$GroupId"
}
function Get-OverrideTemplates {
    param([object[]]$Sites,[string[]]$Kinds)
    $templates=@{}
    foreach ($def in $SourceDefinitions) {
        if ($def.Kind -notin $Kinds) { continue }
        $s=Get-ExactlyOne @($Sites|Where-Object { $_.name -ceq $def.SiteName -and [string]$_.accountId -ceq $script:AccountId }) 'source site'
        $null=Get-Site ([string]$s.id) $def.SiteName
        $g=Get-ExactlyOne @((Get-SiteGroups ([string]$s.id))|Where-Object name -ceq $def.GroupName) 'source group'
        $null=Get-Group ([string]$g.id) ([string]$s.id) $def.GroupName
        $all=@(Get-GroupOverrides ([string]$g.id)); $direct=@(Get-DirectOverrides $all ([string]$g.id))
        Require ($all.Count -eq 1 -and $direct.Count -eq 1) "Source override ambiguous: $($def.Kind)"
        $t=$direct[0]
        Require ($t.name -ceq $def.OverrideName -and -not [string]::IsNullOrWhiteSpace([string]$t.id) -and -not [string]::IsNullOrWhiteSpace([string]$t.osType) -and -not [string]::IsNullOrWhiteSpace([string]$t.versionOption)) 'Source override name/OS/version mismatch'
        if ($def.Kind -ceq 'TerminalServer') { Require ($t.osType -ceq 'windows' -and $t.versionOption -ceq 'ALL') 'TerminalServer source not Windows/ALL' }
        Assert-Override $t $t ([string]$g.id) ([string]$s.id)
        $templates[$def.Kind]=$t
        Write-Log "SOURCE_VERIFIED | Kind=$($def.Kind) GroupId=$($g.id) OverrideId=$($t.id)"
    }
    return $templates
}
function Get-CompleteBundle {
    param([object]$Site)
    $matches=@($Site.licenses.bundles|Where-Object { ([string]$_.displayName -replace '[^a-zA-Z0-9]','') -ieq 'EndpointSecurityComplete' })
    if ($matches.Count -eq 1) { return $matches[0] }
    return $null
}
function Get-BundlePayload {
    param([object]$Bundle)
    Require ($null -ne $Bundle -and -not [string]::IsNullOrWhiteSpace([string]$Bundle.name) -and $null -ne $Bundle.majorVersion -and @($Bundle.surfaces).Count -gt 0) 'Missing Complete bundle schema'
    $surfaces=@(foreach($surface in @($Bundle.surfaces|Sort-Object name)) {
        Require (-not [string]::IsNullOrWhiteSpace([string]$surface.name)) 'Missing licensing surface name'
        [ordered]@{name=[string]$surface.name;count=-1}
    })
    Require (@($surfaces|ForEach-Object { $_.name }|Select-Object -Unique).Count -eq $surfaces.Count) 'Duplicate bundle surfaces'
    return [ordered]@{name=[string]$Bundle.name;majorVersion=[int]$Bundle.majorVersion;surfaces=$surfaces}
}
function Get-LicenseTemplate {
    param([object[]]$Sites)
    # Resolve the internal bundle ID/version from actual paid unlimited Complete sites.
    # Do not copy another customer's add-ons, expiration, policy or account data.
    $candidates=@{}
    foreach($s in $Sites) {
        if ([string]$s.accountId -cne $script:AccountId -or $s.siteType -ine 'Paid' -or $s.unlimitedLicenses -ne $true -or (Get-ProtectedSiteRule ([string]$s.name))) { continue }
        $bundle=Get-CompleteBundle $s
        if ($null -eq $bundle) { continue }
        if (@($bundle.surfaces|Where-Object {$_.count -ne -1}).Count -ne 0 -or @($bundle.surfaces).Count -eq 0) { continue }
        $payload=Get-BundlePayload $bundle
        $key=ConvertTo-Json -InputObject $payload -Depth 10 -Compress
        if (-not $candidates.ContainsKey($key)) { $candidates[$key]=[pscustomobject]@{SiteId=[string]$s.id;SiteName=[string]$s.name;Payload=$payload} }
    }
    Require ($candidates.Count -eq 1) "Expected one unambiguous live Complete/unlimited licensing contract; found $($candidates.Count)"
    $candidate=@($candidates.Values)[0]
    $live=Get-Site $candidate.SiteId $candidate.SiteName
    $bundle=Get-CompleteBundle $live
    Require ($live.siteType -ieq 'Paid' -and $live.unlimitedLicenses -eq $true -and @($bundle.surfaces|Where-Object {$_.count -ne -1}).Count -eq 0 -and (ConvertTo-Json -InputObject (Get-BundlePayload $bundle) -Depth 10 -Compress) -ceq (ConvertTo-Json -InputObject $candidate.Payload -Depth 10 -Compress)) 'Live licensing template mismatch'
    Write-Log "LICENSE_TEMPLATE_VERIFIED | SiteId=$($candidate.SiteId) Bundle=$($candidate.Payload.name) Version=$($candidate.Payload.majorVersion)"
    return $candidate.Payload
}
function Assert-License {
    param([object]$Site,[object]$Payload)
    $bundle=Get-CompleteBundle $Site
    Require ($Site.siteType -ieq 'Paid' -and $Site.unlimitedLicenses -eq $true -and $Site.unlimitedExpiration -eq $true -and $null -ne $bundle -and @($Site.licenses.bundles).Count -eq 1 -and @($bundle.surfaces|Where-Object {$_.count -ne -1}).Count -eq 0) 'Site licensing verification failed'
    Require ((ConvertTo-Json -InputObject (Get-BundlePayload $bundle) -Depth 10 -Compress) -ceq (ConvertTo-Json -InputObject $Payload -Depth 10 -Compress)) 'Complete bundle readback mismatch'
}
function Get-SiteFilters {
    param([string]$SiteId)
    return @(Get-S1Paged "$Api/filters?siteIds=$SiteId&includeParents=false&includeChildren=false&limit=1000" filters)
}
# POST /filters: data.name, data.filterFields, filter.siteIds.
# GET /agents: machineTypes, networkInterfaceInet__contains, filterId.
# Vendor CIDR feature: https://www.sentinelone.com/blog/central-park-feature-glance-cidr-filtering/
function Get-FilterFields {
    param([object]$Group)
    $types=@(if($Group.deviceType -ceq 'Server'){'server'}else{'desktop';'laptop'})
    return [ordered]@{machineTypes=@($types);networkInterfaceInet__contains=@($Group.lanCidrs)}
}
function Get-AgentIPv4Numbers {
    param([object]$Agent)
    # The agents API reports local interface addresses in networkInterfaces[].inet.
    # Parse numerically, never infer network membership from a string prefix.
    foreach ($nic in @($Agent.networkInterfaces)) {
        foreach ($entry in @($nic.inet)) {
            $ip=([string]$entry).Trim()
            if ($ip -match '^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?:/[0-9]{1,2})?$') {
                $hostIp=$Matches[1]
                try { $info=ConvertTo-CidrInfo "$hostIp/32" } catch { continue }
                [uint64]$info.First
            }
        }
    }
}
function ConvertTo-ProbeCidr {
    param([uint64]$Base,[int]$Prefix)
    return ('{0}.{1}.{2}.{3}/{4}' -f (($Base -shr 24) -band 255),(($Base -shr 16) -band 255),(($Base -shr 8) -band 255),($Base -band 255),$Prefix)
}
function Get-ProbeNetworks {
    param([object]$Agent,[int]$Prefix)
    $ips=@(Get-AgentIPv4Numbers $Agent | Sort-Object -Unique)
    $mask=([uint64]4294967295 -shl (32-$Prefix)) -band [uint64]4294967295
    $positive=$null
    foreach ($ip in $ips) {
        # Prefer actual non-network-base, non-loopback, non-link-local host IPs.
        if ($ip -eq 0 -or ($ip -shr 24) -in @(127,255) -or ($ip -shr 16) -eq 43518) { continue }
        $base=$ip -band $mask
        if ($Prefix -lt 32 -and $base -eq $ip) { continue }
        $positive=$base;break
    }
    if ($null -eq $positive) { return $null }
    $negative=$null
    # Find a disjoint, same-length CIDR that contains none of the agent's local IPs.
    for ($bit=31;$bit -ge (32-$Prefix);$bit--) {
        $candidate=$positive -bxor ([uint64]1 -shl $bit)
        if (@($ips|Where-Object {($_ -band $mask) -eq $candidate}).Count -eq 0) { $negative=$candidate;break }
    }
    if ($null -eq $negative) { return $null }
    return [pscustomobject]@{Match=(ConvertTo-ProbeCidr $positive $Prefix);Miss=(ConvertTo-ProbeCidr $negative $Prefix);Snapshot=($ips -join ',')}
}
function Get-ProbeAgentRows {
    param([string]$SiteId,[string]$AgentId,[string[]]$Types,[string[]]$Cidrs)
    Require ($SiteId -match '^\d+$' -and $AgentId -match '^\d+$') 'Invalid LAN probe scope or agent identity'
    $path="$Api/agents?siteIds=$SiteId&ids=$AgentId&limit=2"
    if ($Types.Count -gt 0) { $path+='&machineTypes='+[uri]::EscapeDataString(($Types -join ',')) }
    if ($Cidrs.Count -gt 0) { $path+='&networkInterfaceInet__contains='+[uri]::EscapeDataString(($Cidrs -join ',')) }
    $r=Invoke-S1 GET $path
    Require ($null -ne $r -and $r.data -is [array] -and -not $r.pagination.nextCursor -and $r.data.Count -le 1) 'LAN probe returned ambiguous agent inventory'
    foreach ($a in $r.data) {
        Require ([string]$a.id -ceq $AgentId -and [string]$a.siteId -ceq $SiteId) 'LAN probe returned wrong agent or site'
        $a
    }
}
function Assert-ProbeResult {
    param([object[]]$Rows,[bool]$Expected,[string]$Label,[string]$AgentType,[string]$Snapshot)
    $count=if($Expected){1}else{0}
    Require (@($Rows).Count -eq $count) "LAN query control failed: $Label Expected=$count Observed=$(@($Rows).Count)"
    if ($Expected) {
        Require ([string]$Rows[0].machineType -ceq $AgentType -and (@(Get-AgentIPv4Numbers $Rows[0]|Sort-Object -Unique) -join ',') -ceq $Snapshot) "LAN probe agent changed during validation: $Label"
    }
}
function Confirm-FilterContract {
    param([object[]]$ActiveSites,[object[]]$Requests)
    # Use the documented agents query to test real subnet matching before any
    # site/filter/group writes. No temporary resources or production changes.
    $dynamic=@($Requests|ForEach-Object {$_.Manifest.siteGroups}|Where-Object membership -ceq 'Dynamic')
    if ($dynamic.Count -eq 0) { return }
    $requestedNames=@($Requests|ForEach-Object {[string]$_.Manifest.target.siteName})
    $eligible=@($ActiveSites|Where-Object {$_.name -notin $requestedNames -and -not (Get-ProtectedSiteRule ([string]$_.name)) -and [string]$_.accountId -ceq $script:AccountId -and [string]$_.id -match '^\d+$'}|Sort-Object totalAgents -Descending)
    foreach ($kind in @($dynamic|ForEach-Object deviceType|Select-Object -Unique)) {
        $types=@(if($kind -ceq 'Server'){'server'}else{'desktop';'laptop'})
        $wrongTypes=@(if($kind -ceq 'Server'){'desktop';'laptop'}else{'server'})
        $prefixes=@($dynamic|Where-Object deviceType -ceq $kind|ForEach-Object {$_.lanCidrs}|ForEach-Object {[int]($_.Split('/')[1])}|Sort-Object -Unique)
        foreach ($agentType in $types) {
            foreach ($prefix in $prefixes) {
                $key="$agentType/$prefix"
                if ($script:FilterProof.ContainsKey($key)) { continue }
                $sample=$null;$networks=$null;$sourceId=''
                foreach ($source in $eligible) {
                    $sourceId=[string]$source.id
                    $cursor='';$seen=@{}
                    do {
                        $path="$Api/agents?siteIds=$sourceId&machineTypes=$agentType&limit=100"
                        if ($cursor) { $path+='&cursor='+[uri]::EscapeDataString($cursor) }
                        $r=Invoke-S1 GET $path
                        Require ($null -ne $r -and $r.data -is [array]) 'LAN sample query missing agent data'
                        foreach ($a in $r.data) {
                            Require ([string]$a.siteId -ceq $sourceId -and [string]$a.machineType -ceq $agentType -and [string]$a.id -match '^\d+$') 'LAN sample query returned wrong scope or machine type'
                            $candidate=Get-ProbeNetworks $a $prefix
                            if ($null -ne $candidate) { $sample=$a;$networks=$candidate;break }
                        }
                        if ($null -ne $sample) { break }
                        $cursor=[string]$r.pagination.nextCursor
                        if ($cursor) { Require (-not $seen.ContainsKey($cursor)) 'LAN sample pagination repeated cursor';$seen[$cursor]=$true }
                    } while ($cursor)
                    if ($null -ne $sample) { break }
                }
                Require ($null -ne $sample) "No suitable existing $agentType endpoint to prove /$prefix LAN matching; no site created"
                $aid=[string]$sample.id;$snap=[string]$networks.Snapshot
                $yes=[string]$networks.Match;$no=[string]$networks.Miss
                Assert-ProbeResult @(Get-ProbeAgentRows $sourceId $aid @() @()) $true 'Baseline' $agentType $snap
                Assert-ProbeResult @(Get-ProbeAgentRows $sourceId $aid $types @($yes)) $true 'Matching subnet AND machine type' $agentType $snap
                Assert-ProbeResult @(Get-ProbeAgentRows $sourceId $aid $types @($no)) $false 'Nonmatching subnet' $agentType $snap
                Assert-ProbeResult @(Get-ProbeAgentRows $sourceId $aid $wrongTypes @($yes)) $false 'Nonmatching machine type' $agentType $snap
                Assert-ProbeResult @(Get-ProbeAgentRows $sourceId $aid $types @($no,$yes)) $true 'CIDR OR (miss,match)' $agentType $snap
                Assert-ProbeResult @(Get-ProbeAgentRows $sourceId $aid $types @($yes,$no)) $true 'CIDR OR (match,miss)' $agentType $snap
                Assert-ProbeResult @(Get-ProbeAgentRows $sourceId $aid $types @($yes)) $true 'Final positive control' $agentType $snap
                $script:FilterProof[$key]=[pscustomobject]@{SiteId=$sourceId;AgentId=$aid;MachineType=$agentType;Snapshot=$snap}
                Write-Log "LAN_QUERY_VERIFIED | DeviceType=$kind MachineType=$agentType Prefix=$prefix SiteId=$sourceId AgentId=$aid Controls=7 Field=networkInterfaceInet__contains"
            }
        }
        # Also submit each exact requested CIDR array, so invalid/unsupported
        # array lengths or values fail before creating a site. Compute the
        # expected result from the endpoint's independently parsed addresses.
        foreach ($spec in @($dynamic|Where-Object deviceType -ceq $kind)) {
            $firstPrefix=[int]($spec.lanCidrs[0].Split('/')[1])
            $probe=$script:FilterProof["$($types[0])/$firstPrefix"]
            Require ($null -ne $probe) 'Missing LAN query proof'
            $baseline=@(Get-ProbeAgentRows $probe.SiteId $probe.AgentId @() @())
            Assert-ProbeResult $baseline $true 'Requested filter baseline' $probe.MachineType $probe.Snapshot
            $ranges=@($spec.lanCidrs|ForEach-Object {ConvertTo-CidrInfo ([string]$_)})
            $expected=$false
            foreach ($ip in @(Get-AgentIPv4Numbers $baseline[0])) {
                if (@($ranges|Where-Object {$ip -ge $_.First -and $ip -le $_.Last}).Count -gt 0) { $expected=$true;break }
            }
            Assert-ProbeResult @(Get-ProbeAgentRows $probe.SiteId $probe.AgentId $types @($spec.lanCidrs)) $expected 'Exact requested LAN filter' $probe.MachineType $probe.Snapshot
            Assert-ProbeResult @(Get-ProbeAgentRows $probe.SiteId $probe.AgentId @() @()) $true 'Requested filter final baseline' $probe.MachineType $probe.Snapshot
            Write-Log "LAN_REQUEST_VERIFIED | Filter=$($spec.savedFilterName) CidrCount=$($spec.lanCidrs.Count) MachineType=$($probe.MachineType) ExpectedMatch=$expected"
        }
    }
}
function Assert-Filter {
    param([object]$Actual,[object]$Group,[string]$SiteId,[string]$FilterId)
    $expected=Get-FilterFields $Group
    Require ([string]$Actual.id -ceq $FilterId -and [string]$Actual.name -ceq [string]$Group.savedFilterName -and [string]$Actual.scopeLevel -ieq 'site' -and [string]$Actual.scopeId -ceq $SiteId) 'Saved filter identity/scope mismatch'
    Require ($null -ne $Actual.filterFields) "Saved filter criteria unavailable: FilterId=$FilterId"
    Require ((@($Actual.filterFields.machineTypes|Sort-Object) -join '|') -ceq (@($expected.machineTypes|Sort-Object) -join '|')) "Saved filter machine types mismatch: FilterId=$FilterId Expected=$(@($expected.machineTypes) -join ',') Observed=$(@($Actual.filterFields.machineTypes) -join ',')"
    Require ((@($Actual.filterFields.networkInterfaceInet__contains|Sort-Object) -join '|') -ceq (@($expected.networkInterfaceInet__contains|Sort-Object) -join '|')) "Saved filter CIDR mismatch: FilterId=$FilterId Expected=$(@($expected.networkInterfaceInet__contains) -join ',') ObservedCount=$(@($Actual.filterFields.networkInterfaceInet__contains|Where-Object {$null -ne $_}).Count)"
    $extra=@($Actual.filterFields.PSObject.Properties|Where-Object { $_.Name -notin @('machineTypes','networkInterfaceInet__contains') -and $null -ne $_.Value -and @($_.Value).Count -gt 0 })
    Require ($extra.Count -eq 0) "Unexpected criteria in saved filter readback: FilterId=$FilterId Fields=$(@($extra|ForEach-Object Name) -join ',')"
}
function Assert-Group {
    param([object]$Actual,[object]$Spec,[string]$FilterId)
    # Group detail can omit inherits; use the same scoped inventory used by
    # our validated restoration script and check the exact group identity.
    $gid=[string]$Actual.id; $sid=[string]$Actual.siteId
    Require ($gid -match '^\d+$' -and $sid -match '^\d+$' -and [string]$Actual.name -ceq [string]$Spec.groupName) 'Group verification identity mismatch'
    $listed=Get-ExactlyOne @((Get-SiteGroups $sid)|Where-Object { [string]$_.id -ceq $gid -and [string]$_.name -ceq [string]$Spec.groupName }) 'group verification inventory record'
    Require ($listed.type -ieq $Spec.membership -and $listed.isDefault -eq $false) "Group membership mismatch: GroupId=$gid Name=$($Spec.groupName) Expected=$($Spec.membership) Observed=$($listed.type)"
    if ($Spec.groupName -cne 'Home Devices') { Require ((Get-LiveInheritance groups $gid $listed) -eq $true) "Group inheritance mismatch: GroupId=$gid Name=$($Spec.groupName)" }
    $observedFilterId=if ($listed.PSObject.Properties.Name -contains 'filterId') { [string]$listed.filterId } else { [string]$Actual.filterId }
    if ($Spec.membership -ceq 'Dynamic') { Require ($observedFilterId -ceq $FilterId -and $FilterId -match '^\d+$') "Dynamic group filter ID mismatch: GroupId=$gid Expected=$FilterId Observed=$observedFilterId" }
    else { Require (-not $listed.filterId -and -not $Actual.filterId) "Pinned group unexpectedly has filter ID: GroupId=$gid" }
}
function Get-PolicyDifferences {
    param($Before,$After)
    $skip=@('id','createdAt','updatedAt','createdBy','updatedBy','inheritedFrom','networkQuarantineOn')
    $keys=@(@($Before.PSObject.Properties.Name)+@($After.PSObject.Properties.Name) | Sort-Object -Unique)
    foreach ($key in $keys) {
        if ($key -in $skip) { continue }
        if ($key -notin $Before.PSObject.Properties.Name -or $key -notin $After.PSObject.Properties.Name) { $key; continue }
        $left=ConvertTo-Json -InputObject $Before.$key -Depth 80 -Compress
        $right=ConvertTo-Json -InputObject $After.$key -Depth 80 -Compress
        if ($left -cne $right) { $key }
    }
}

function Get-HomeFingerprint {
    param($Policy)
    $settings=[ordered]@{}
    foreach ($key in @($Policy.PSObject.Properties.Name | Sort-Object)) {
        if ($key -notin @('id','createdAt','updatedAt','createdBy','updatedBy','inheritedFrom','networkQuarantineOn')) { $settings[$key]=$Policy.$key }
    }
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes((Get-ConfigJson $settings))))).Replace('-','') }
    finally { $sha.Dispose() }
}
function Confirm-HomePolicy {
    param([string]$sid,[string]$gid,$State,[string]$StatePath,[ValidateSet('Resume','Apply','Final')]$Mode)
    $ownedGroup=Get-ExactlyOne @($State.groups | Where-Object { $_.name -ceq 'Home Devices' -and [string]$_.id -ceq $gid }) 'journal Home Devices'
    Require ($sid -match '^\d+$' -and $gid -match '^\d+$' -and [string]$State.siteId -ceq $sid) 'Invalid Home policy scope'
    $null=Get-Group $gid $sid 'Home Devices'
    $listed=Get-ExactlyOne @((Get-SiteGroups $sid) | Where-Object { [string]$_.id -ceq $gid }) 'Home Devices inventory'
    Require ($listed.type -ieq 'pinned' -and $listed.isDefault -eq $false -and -not $listed.filterId) 'Invalid Home group'
    Require (@(Get-GroupOverrides $gid).Count -eq 0) 'Unexpected Home Devices override'
    $path="$Api/groups/$gid/policy"
    $inherits=Get-LiveInheritance groups $gid $listed
    $before=(Invoke-S1 GET $path).data
    Require ($before.networkQuarantineOn -is [bool] -and @($before.PSObject.Properties).Count -gt 5) 'Incomplete Home policy'
    $hash=Get-HomeFingerprint $before
    if ($State.homeHash) { Require ($hash -ceq $State.homeHash) 'Home policy differs from journal baseline' }
    if ($inherits -eq $false) {
        Require ($State.homeHash -and $before.PSObject.Properties.Name -contains 'inheritedFrom' -and [string]::IsNullOrEmpty([string]$before.inheritedFrom) -and -not $before.networkQuarantineOn) 'Unverified custom Home policy'
        Write-Log "HOME_VERIFIED Mode=$Mode GroupId=$gid Inherits=False NetworkQuarantineOn=False DirectOverrides=0 OtherSettingsChanged=0"
        return
    }
    Require ($Mode -ne 'Final' -and -not $State.homeVerified -and $inherits -eq $true -and $before.inheritedFrom -in @('site','account')) 'Unexpected Home policy inheritance'
    if ($Mode -eq 'Resume') { return }
    Set-Stage 'SubmitNativeHomePolicy'
    # Preserve the target policy, excluding identity and audit metadata.
    $local=[ordered]@{}
    foreach ($p in $before.PSObject.Properties) {
        if ($p.Name -in @('id','createdAt','updatedAt','createdBy','updatedBy','accountId','siteId','groupId')) { continue }
        $local[$p.Name]=$p.Value
    }
    $local['inheritedFrom']=$null
    $local['networkQuarantineOn']=$false
    $body=@{data=$local}
    $wire=ConvertTo-Json -InputObject $body -Depth 80 -Compress
    $check=(ConvertFrom-Json -InputObject $wire -ErrorAction Stop).data
    Require ($check.networkQuarantineOn -is [bool] -and -not $check.networkQuarantineOn -and $check.PSObject.Properties.Name -contains 'inheritedFrom' -and $null -eq $check.inheritedFrom) 'Invalid serialized policy intent'
    $delta=@(Get-PolicyDifferences $before $check | Where-Object { $_ -notin @('accountId','siteId','groupId') })
    Require ($delta.Count -eq 0) "Unexpected outbound policy changes: $($delta -join ',')"
    Write-Log "POLICY_REQUEST Build=v4 Fields=$($local.Count) InheritedFrom=null NetworkQuarantineOn=False"
    $State.homeHash=$hash
    $State.stage=$script:Stage
    Write-State $State $StatePath
    $agents=Invoke-S1 GET "$Api/agents?siteIds=$sid&groupIds=$gid&limit=1"
    Require ($agents.data -is [array] -and $agents.data.Count -eq 0 -and -not $agents.pagination.nextCursor) 'Home group not confirmed empty'
    $null=Invoke-S1 PUT $path $body
    Set-Stage 'VerifyNativeGroupPolicy'
    for ($i=0;$i -lt 6;$i++) {
        if ($i) { Start-Sleep -Seconds 2 }
        $post=(Invoke-S1 GET $path).data
        $listed=Get-ExactlyOne @((Get-SiteGroups $sid) | Where-Object { [string]$_.id -ceq $gid }) 'Home Devices group'
        $inherits=Get-LiveInheritance groups $gid $listed
        $ok=($inherits -eq $false -and $post.networkQuarantineOn -is [bool] -and -not $post.networkQuarantineOn -and $post.PSObject.Properties.Name -contains 'inheritedFrom' -and [string]::IsNullOrEmpty([string]$post.inheritedFrom))
        Write-Log "AFTER GroupId=$gid PolicyFlag=$($post.networkQuarantineOn) Inherits=$inherits InheritedFrom=$($post.inheritedFrom)"
        if ($ok) { break }
    }
    Require ($null -ne $post) 'Policy readback missing'
    $changed=@(Get-PolicyDifferences $before $post)
    if ($changed.Count) {
        foreach ($key in $changed) { Write-Log "REVIEW ChangedField=$key" }
        throw "Unexpected policy differences: $($changed -join ',')"
    }
    Require $ok 'Expected custom group policy with network quarantine disabled'
    Require ((Get-HomeFingerprint $post) -ceq $hash -and @(Get-GroupOverrides $gid).Count -eq 0) 'Home policy verification failed'
    Write-Log "HOME_APPLIED GroupId=$gid NetworkQuarantineOn=False OtherSettingsChanged=0"
}
function Write-State {
    param([object]$State,[string]$Path)
    $tmp="$Path.tmp"
    [IO.File]::WriteAllText($tmp,(ConvertTo-Json -InputObject $State -Depth 15),(New-Object Text.UTF8Encoding($false)))
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmp,$Path,"$Path.bak") } else { [IO.File]::Move($tmp,$Path) }
}
function Get-ResumeState {
    param([object]$Request,[string]$Path)
    # An interrupted replacement is ambiguous. Keep all evidence for review.
    Require (-not (Test-Path -LiteralPath "$Path.tmp")) 'Unresolved temporary journal; manual review required'
    if (-not (Test-Path -LiteralPath $Path)) {
        Require (-not (Test-Path -LiteralPath "$Path.bak")) 'Orphan backup journal; manual review required'
        return $null
    }
    $j=Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    Require ($j.requestId -ceq $Request.Manifest.requestId -and $j.siteName -ceq $Request.Manifest.target.siteName -and $j.sha256 -ceq $Request.Hash) 'Journal request identity or manifest hash mismatch'
    Require ($j.status -cin @('STARTED','FAILED_OR_PARTIAL','VERIFIED') -and [string]$j.siteId -match '^\d+$') 'Journal not resumable or site ID not recorded; manual review required'
    foreach($field in @('groups','filters','overrides')) {
        Require ($j.PSObject.Properties.Name -contains $field -and $j.$field -is [array]) "Invalid journal collection: $field"
    }
    return $j
}
function Assert-ResumeInventory {
    param([object]$Manifest,[object]$State,[string]$SiteId,[hashtable]$Templates)
    # Only the exact journal-owned site can reach here. Do not modify an enrolled site.
    $agents=Invoke-S1 GET "$Api/agents?siteIds=$SiteId&limit=1"
    Require ($null -ne $agents -and $agents.PSObject.Properties.Name -contains 'data' -and $agents.data -is [array] -and $agents.data.Count -eq 0 -and -not $agents.pagination.nextCursor) 'Resume requires verified empty agent inventory'
    $liveGroups=@(Get-SiteGroups $SiteId)
    $liveFilters=@(Get-SiteFilters $SiteId)
    $default=Get-ExactlyOne @($liveGroups|Where-Object {$_.isDefault -eq $true}) 'Default Group'
    $defaultDetail=Get-Group ([string]$default.id) $SiteId ([string]$default.name)
    Require ((Get-LiveInheritance groups ([string]$default.id) $defaultDetail) -eq $true -and @(Get-DirectOverrides @(Get-GroupOverrides ([string]$default.id)) ([string]$default.id)).Count -eq 0) 'Existing Default Group differs from approved state'
    Require ($liveGroups.Count -eq ($State.groups.Count+1) -and $liveFilters.Count -eq $State.filters.Count) 'Unjournaled or missing groups/filters; refusing automatic adoption'
    $seen=@{};$filterByName=@{};$groupById=@{}
    foreach($entry in $State.filters) {
        $fid=[string]$entry.id;$fn=[string]$entry.name
        Require ($fid -match '^\d+$' -and -not $seen.ContainsKey($fid) -and -not $filterByName.ContainsKey($fn)) 'Duplicate or invalid journal filter'
        $seen[$fid]=$true;$filterByName[$fn]=$fid
        $spec=Get-ExactlyOne @($Manifest.siteGroups|Where-Object {$_.membership -ceq 'Dynamic' -and $_.savedFilterName -ceq $fn}) 'journal filter manifest definition'
        $f=Get-ExactlyOne @($liveFilters|Where-Object id -ceq $fid) 'journal filter live record'
        Assert-Filter $f $spec $SiteId $fid
    }
    $seen=@{};$groupNames=@{}
    foreach($entry in $State.groups) {
        $gid=[string]$entry.id;$gn=[string]$entry.name
        Require ($gid -match '^\d+$' -and -not $seen.ContainsKey($gid) -and -not $groupNames.ContainsKey($gn)) 'Duplicate or invalid journal group'
        $seen[$gid]=$true;$groupNames[$gn]=$true
        $spec=Get-ExactlyOne @($Manifest.siteGroups|Where-Object groupName -ceq $gn) 'journal group manifest definition'
        $null=Get-ExactlyOne @($liveGroups|Where-Object id -ceq $gid) 'journal group live record'
        $g=Get-Group $gid $SiteId $gn
        $fid='';if($spec.membership -ceq 'Dynamic') {$fid=[string]$filterByName[[string]$spec.savedFilterName]}
        Assert-Group $g $spec $fid
        if ($gn -ceq 'Home Devices') { Confirm-HomePolicy $SiteId $gid $State '' Resume }
        $groupById[$gid]=$spec
        $all=@(Get-GroupOverrides $gid);$direct=@(Get-DirectOverrides $all $gid)
        $recorded=@($State.overrides|Where-Object groupId -ceq $gid)
        Require ($recorded.Count -le 1) 'Duplicate journal override'
        if ($spec.standard) {
            Require ($all.Count -eq 0 -or ($all.Count -eq 1 -and $direct.Count -eq 1)) 'Conflicting live protected override'
            if ($direct.Count -eq 1) { Assert-Override $direct[0] $Templates[[string]$spec.standard] $gid $SiteId }
            if ($recorded.Count -eq 1) { Require ($direct.Count -eq 1 -and [string]$direct[0].id -ceq [string]$recorded[0].id -and [string]$recorded[0].name -ceq [string]$spec.overrideName) 'Journal override missing or changed' }
        } else { Require ($direct.Count -eq 0 -and $recorded.Count -eq 0) 'Unexpected ordinary group override' }
    }
    foreach($entry in $State.overrides) { Require ($groupById.ContainsKey([string]$entry.groupId)) 'Journal override refers to unknown group' }
    Write-Log "RESUME_INVENTORY_VERIFIED | SiteId=$SiteId Groups=$($State.groups.Count) Filters=$($State.filters.Count) Overrides=$($State.overrides.Count) Agents=0"
}
function Invoke-Provision {
    param([object]$Request,[object[]]$Sites,[object]$License,[hashtable]$Templates)
    $m=$Request.Manifest; $name=[string]$m.target.siteName; $rid=[string]$m.requestId
    $statePath=Join-Path $Journal "$rid.json"
    $state=[ordered]@{requestId=$rid;siteName=$name;sha256=$Request.Hash;status='STARTED';homeHash='';homeVerified=$false;siteId=$null;groups=@();filters=@();overrides=@();stage='Preflight';updatedUtc=[DateTime]::UtcNow.ToString('o')}
    $owned=$false
    try {
        Set-Stage 'PreflightRequest'
        Assert-Request $m
        Require ((Get-FileHash -LiteralPath $Request.File.FullName -Algorithm SHA256).Hash -ceq $Request.Hash) 'Manifest changed since validation'
        $existing=@(Get-S1Paged "$Api/sites?accountIds=$script:AccountId&name=$([uri]::EscapeDataString($name))&states=active,deleted,expired&limit=1000" sites)
        Require (@($existing|Where-Object {[string]$_.accountId -cne $script:AccountId}).Count -eq 0) 'Site lookup returned out-of-account data'
        $siteMatches=@($existing|Where-Object {$_.name -ieq $name})
        foreach($match in $siteMatches) { Write-Log "SITE_FOUND | Site=$name SiteId=$($match.id) State=$($match.state)" }
        # Explicitly deleted records do not block creation or journal-owned resumption.
        # All other states remain blocking.
        $blocking=@($siteMatches|Where-Object {$_.state -cne 'deleted'})
        foreach ($g in $m.siteGroups) { if ($g.standard) { Require ($Templates.ContainsKey([string]$g.standard)) 'Required source override missing' } }
        $resume=Get-ResumeState $Request $statePath
        if ($null -ne $resume) {
            Set-Stage 'PreflightResume'
            $sid=[string]$resume.siteId
            Require ($blocking.Count -eq 1 -and [string]$blocking[0].id -ceq $sid -and $blocking[0].name -ceq $name -and $blocking[0].state -ceq 'active') 'Journal site is missing, not active, or conflicts with another existing site'
            Require (@($Sites|Where-Object {$_.name -ieq $name -and $_.state -cne 'deleted' -and [string]$_.id -cne $sid}).Count -eq 0) 'Account inventory contains another non-deleted site with this name'
            $site=Get-Site $sid $name; Assert-License $site $License
            Require ($site.state -ceq 'active' -and (Get-LiveInheritance sites $sid $site) -eq $true) 'Journal site state or inheritance mismatch'
            Set-Stage 'VerifyFilterContract'
            Confirm-FilterContract @($Sites|Where-Object state -ceq 'active') @($Request)
            Set-Stage 'PreflightResume'
            Assert-ResumeInventory $m $resume $sid $Templates
            $state=$resume;$owned=$true
            Write-Log "SITE_RESUMED | Site=$name SiteId=$sid RequestId=$rid"
        } else {
            Require ($blocking.Count -eq 0 -and @($Sites|Where-Object {$_.name -ieq $name -and $_.state -cne 'deleted'}).Count -eq 0) 'Target non-deleted site record already exists; creation prohibited'
            Set-Stage 'VerifyFilterContract'
            Confirm-FilterContract @($Sites|Where-Object state -ceq 'active') @($Request)
            # Recheck the entire account immediately before POST, independently
            # of the name query and the initial discovery snapshot.
            Set-Stage 'PreflightCreateSite'
            $fresh=@(Get-S1Paged "$Api/sites?accountIds=$script:AccountId&states=active,deleted,expired&limit=1000" sites)
            Require (@($fresh|Where-Object {[string]$_.accountId -cne $script:AccountId}).Count -eq 0) 'Pre-create inventory scope mismatch'
            Require (@($fresh|Where-Object {$_.name -ieq $name -and $_.state -cne 'deleted'}).Count -eq 0) 'Target non-deleted site record already exists; creation prohibited'
            Write-State $state $statePath; $owned=$true
            Set-Stage 'CreateSite'
            $body=@{data=@{name=$name;accountId=$script:AccountId;siteType='Paid';inherits=$true;unlimitedLicenses=$true;unlimitedExpiration=$true;licenses=@{bundles=@($License)}}}
            $r=Invoke-S1 POST "$Api/sites" $body
            $sid=[string]$r.data.id
            Require ($sid -match '^\d+$') 'Site creation response did not return valid ID; inspect console before retry'
            $state.siteId=$sid; $state.stage=$script:Stage; Write-State $state $statePath
            Write-Log "SITE_CREATED | Site=$name SiteId=$sid RequestId=$rid"
            $site=Get-Site $sid $name; Assert-License $site $License
            Require ($site.state -ceq 'active') 'Created site not active'
            Ensure-Inheritance sites $sid $sid $name
        }
        Set-Stage 'VerifyDefaultGroup'
        $initial=@(Get-SiteGroups $sid)
        $default=Get-ExactlyOne @($initial|Where-Object {$_.isDefault -eq $true}) 'Default Group'
        Require ($initial.Count -eq ($state.groups.Count+1)) 'Site contains unexpected groups'
        $defaultId=[string]$default.id; $defaultName=[string]$default.name
        $null=Get-Group $defaultId $sid $defaultName
        Ensure-Inheritance groups $defaultId $sid $defaultName
        Require (@(Get-DirectOverrides @(Get-GroupOverrides $defaultId) $defaultId).Count -eq 0) 'Default group has direct override'
        $ids=@{}; $filterIds=@{}
        foreach ($spec in $m.siteGroups) {
            $gn=[string]$spec.groupName; $fid=''
            if ($spec.membership -ceq 'Dynamic') {
                Set-Stage "CreateFilter:$gn"
                $recorded=@($state.filters|Where-Object name -ceq $spec.savedFilterName)
                $live=@((Get-SiteFilters $sid)|Where-Object name -ieq $spec.savedFilterName)
                if ($recorded.Count -eq 1) {
                    $fid=[string]$recorded[0].id
                    Require ($live.Count -eq 1 -and [string]$live[0].id -ceq $fid) 'Journal filter missing or conflicting'
                    Write-Log "FILTER_RESUMED | SiteId=$sid FilterId=$fid"
                } else {
                    Require ($recorded.Count -eq 0 -and $live.Count -eq 0) 'Saved filter already exists or journal is ambiguous'
                    $r=Invoke-S1 POST "$Api/filters" @{data=@{name=[string]$spec.savedFilterName;filterFields=(Get-FilterFields $spec)};filter=@{siteIds=@($sid)}}
                    $fid=[string]$r.data.id; Require ($fid -match '^\d+$') 'Missing filter ID in create response'
                    $state.filters+=@{id=$fid;name=[string]$spec.savedFilterName};$state.stage=$script:Stage;Write-State $state $statePath
                }
                $f=Get-ExactlyOne @((Get-SiteFilters $sid)|Where-Object id -ceq $fid) 'created saved filter'
                Assert-Filter $f $spec $sid $fid
                $filtered=Invoke-S1 GET "$Api/agents?siteIds=$sid&filterId=$fid&limit=1"
                Require ($null -ne $filtered -and $filtered.data -is [array] -and $filtered.data.Count -eq 0 -and -not $filtered.pagination.nextCursor) 'Saved-filter execution failed or target is no longer empty'
                $filterIds[$gn]=$fid
                Write-Log "FILTER_VERIFIED | SiteId=$sid FilterId=$fid Name=$($spec.savedFilterName)"
            }
            Set-Stage "CreateGroup:$gn"
            $null=Get-Site $sid $name
            $recorded=@($state.groups|Where-Object name -ceq $gn)
            $live=@((Get-SiteGroups $sid)|Where-Object name -ieq $gn)
            if ($recorded.Count -eq 1) {
                $gid=[string]$recorded[0].id
                Require ($live.Count -eq 1 -and [string]$live[0].id -ceq $gid) 'Journal group missing or conflicting'
                Write-Log "GROUP_RESUMED | SiteId=$sid GroupId=$gid"
            } else {
                Require ($recorded.Count -eq 0 -and $live.Count -eq 0) 'Group already exists or journal is ambiguous'
                $gd=@{name=$gn;siteId=$sid;inherits=$true;type=([string]$spec.membership).ToLowerInvariant()}
                if ($fid) { $gd.filterId=$fid }
                $r=Invoke-S1 POST "$Api/groups" @{data=$gd}
                $gid=[string]$r.data.id;Require ($gid -match '^\d+$') 'Missing group ID in create response'
                $state.groups+=@{id=$gid;name=$gn};$state.stage=$script:Stage;Write-State $state $statePath
                $null=Get-Group $gid $sid $gn
                Ensure-Inheritance groups $gid $sid $gn
            }
            Assert-Group (Get-Group $gid $sid $gn) $spec $fid
            if ($gn -ceq 'Home Devices') {
                Set-Stage 'PrepareHomePolicy'
                Confirm-HomePolicy $sid $gid $state $statePath Apply
                $state.homeVerified=$true
                Write-State $state $statePath
            }
            $ids[$gn]=$gid
            Write-Log "GROUP_VERIFIED | SiteId=$sid GroupId=$gid Name=$gn Type=$($spec.membership)"
            Set-Stage "VerifyOrCreateOverride:$gn"
            $all=@(Get-GroupOverrides $gid);$direct=@(Get-DirectOverrides $all $gid)
            if ($spec.standard) {
                $t=$Templates[[string]$spec.standard]
                Require ($all.Count -eq 0 -or ($all.Count -eq 1 -and $direct.Count -eq 1)) 'Conflicting existing override'
                if ($all.Count -eq 0) {
                    $body=[ordered]@{data=[ordered]@{config=$t.config;description=[string]$t.description;osType=[string]$t.osType;name=[string]$spec.overrideName;versionOption=[string]$t.versionOption;group=[ordered]@{id=$gid};scope='group'}}
                    $null=Invoke-S1 POST "$Api/config-override" $body
                }
                $after=@(Get-GroupOverrides $gid);$direct=@(Get-DirectOverrides $after $gid)
                Require ($after.Count -eq 1 -and $direct.Count -eq 1) 'Expected one direct group override'
                Assert-Override $direct[0] $t $gid $sid
                $recorded=@($state.overrides|Where-Object groupId -ceq $gid)
                if ($recorded.Count -eq 0) {
                    $state.overrides+=@{id=[string]$direct[0].id;groupId=$gid;name=[string]$direct[0].name};$state.stage=$script:Stage;Write-State $state $statePath
                } else { Require ($recorded.Count -eq 1 -and [string]$recorded[0].id -ceq [string]$direct[0].id) 'Journal override ID mismatch' }
                Write-Log "OVERRIDE_VERIFIED | GroupId=$gid OverrideId=$($direct[0].id)"
            } else { Require ($direct.Count -eq 0) 'Ordinary group unexpectedly has direct override' }
        }
        Set-Stage 'ApplyRanks'
        $dynamic=@($m.siteGroups|Where-Object membership -ceq 'Dynamic'|Sort-Object @{Expression={if($_.deviceType -ceq 'Server'){0}else{1}}},groupName)
        $ranks=@();$rank=0
        foreach($spec in $dynamic){$rank++;$ranks+=@{id=$ids[[string]$spec.groupName];rank=$rank}}
        if ($ranks.Count -gt 0) {
            # Documented v2.1 body: data.ranks[{id,rank}], filter.siteIds[].
            # Only dynamic IDs from this exact owned site may enter the request.
            $rankSite=Get-Site $sid $name
            Require ($rankSite.state -ceq 'active') 'Rank target is no longer active'
            $agents=Invoke-S1 GET "$Api/agents?siteIds=$sid&limit=1"
            Require ($null -ne $agents -and $agents.data -is [array] -and $agents.data.Count -eq 0 -and -not $agents.pagination.nextCursor) 'Rank target is no longer empty'
            $rankInventory=@(Get-SiteGroups $sid)
            Require ($rankInventory.Count -eq ($m.siteGroups.Count+1) -and @($rankInventory|Where-Object {$_.type -ieq 'dynamic' -and $_.isDefault -eq $false}).Count -eq $ranks.Count) 'Rank scope contains unexpected or missing groups'
            $rankChange=$false
            foreach ($spec in $dynamic) {
                $gn=[string]$spec.groupName;$gid=[string]$ids[$gn]
                $planned=Get-ExactlyOne @($ranks|Where-Object id -ceq $gid) 'planned rank'
                $live=Get-ExactlyOne @($rankInventory|Where-Object { [string]$_.id -ceq $gid -and [string]$_.name -ceq $gn -and $_.type -ieq 'dynamic' -and $_.isDefault -eq $false }) 'dynamic rank target'
                Require ($gid -match '^\d+$' -and [string]$live.filterId -ceq [string]$filterIds[$gn]) 'Rank target ID/filter mismatch'
                if ($null -eq $live.rank -or [string]$live.rank -notmatch '^\d+$' -or [int]$live.rank -ne [int]$planned.rank) { $rankChange=$true }
            }
            if ($rankChange) { $null=Invoke-S1 PUT "$Api/groups/ranks" @{data=@{ranks=$ranks};filter=@{siteIds=@($sid)}} }
            else { Write-Log "RANKS_ALREADY_CORRECT | SiteId=$sid" }
            $afterRanks=@(Get-SiteGroups $sid)
            foreach ($planned in $ranks) {
                $live=Get-ExactlyOne @($afterRanks|Where-Object { [string]$_.id -ceq [string]$planned.id -and $_.type -ieq 'dynamic' }) 'rank readback'
                Require ($null -ne $live.rank -and [int]$live.rank -eq [int]$planned.rank) "Rank readback mismatch: GroupId=$($planned.id) Expected=$($planned.rank) Observed=$($live.rank)"
            }
            Write-Log "RANKS_VERIFIED | SiteId=$sid DynamicGroups=$($ranks.Count) Changed=$rankChange"
        }
        Set-Stage 'FinalVerification'
        $site=Get-Site $sid $name;Assert-License $site $License
        Require ($site.state -ceq 'active') 'Final site state mismatch'
        Require ((Get-LiveInheritance sites $sid $site) -eq $true) 'Final site inheritance mismatch'
        $finalGroups=@(Get-SiteGroups $sid)
        Require ($finalGroups.Count -eq ($m.siteGroups.Count+1)) 'Final group count mismatch'
        $d=Get-Group $defaultId $sid $defaultName
        Require ($d.isDefault -eq $true -and (Get-LiveInheritance groups $defaultId $d) -eq $true -and @(Get-DirectOverrides @(Get-GroupOverrides $defaultId) $defaultId).Count -eq 0) 'Final Default Group mismatch'
        $finalFilters=@(Get-SiteFilters $sid)
        Require ($finalFilters.Count -eq $dynamic.Count) 'Final saved-filter count mismatch'
        foreach($spec in $m.siteGroups) {
            $gn=[string]$spec.groupName;$gid=$ids[$gn];$fid=[string]$filterIds[$gn]
            $g=Get-Group $gid $sid $gn;Assert-Group $g $spec $fid
            if ($gn -ceq 'Home Devices') { Confirm-HomePolicy $sid $gid $state $statePath Final }
            if ($fid) {
                $f=Get-ExactlyOne @($finalFilters|Where-Object id -ceq $fid) 'final filter'
                Assert-Filter $f $spec $sid $fid
                $planned=Get-ExactlyOne @($ranks|Where-Object id -ceq $gid) 'planned rank'
                $rankGroup=Get-ExactlyOne @($finalGroups|Where-Object { [string]$_.id -ceq $gid -and $_.name -ceq $gn -and $_.type -ieq 'dynamic' }) 'final dynamic rank inventory record'
                Require ($null -ne $rankGroup.rank -and [int]$rankGroup.rank -eq [int]$planned.rank) "Rank readback mismatch: GroupId=$gid Expected=$($planned.rank) Observed=$($rankGroup.rank)"
            }
            $all=@(Get-GroupOverrides $gid);$direct=@(Get-DirectOverrides $all $gid)
            if ($spec.standard) { Require ($all.Count -eq 1 -and $direct.Count -eq 1) 'Final protected override count mismatch';Assert-Override $direct[0] $Templates[[string]$spec.standard] $gid $sid }
            else { Require ($direct.Count -eq 0) 'Final ordinary group override mismatch' }
        }
        Require ((Get-FileHash -LiteralPath $Request.File.FullName -Algorithm SHA256).Hash -ceq $Request.Hash) 'Manifest changed during provisioning; not archiving'
        Set-Stage 'ArchiveVerifiedRequest'
        $destination=Join-Path $Archive ("${rid}_"+$Request.File.Name)
        Require (-not (Test-Path -LiteralPath $destination)) 'Archive collision'
        $state.status='VERIFIED';$state.stage=$script:Stage;$state.updatedUtc=[DateTime]::UtcNow.ToString('o');Write-State $state $statePath
        Write-Log "SITE_VERIFIED | SiteId=$sid Groups=$($finalGroups.Count) Filters=$($finalFilters.Count) Overrides=$($state.overrides.Count)"
        [IO.File]::Move($Request.File.FullName,$destination)
        $state.status='COMPLETE';$state.updatedUtc=[DateTime]::UtcNow.ToString('o');Write-State $state $statePath
        Write-Log "ARCHIVED | RequestId=$rid SiteId=$sid"
        return [pscustomobject]@{Groups=$finalGroups.Count;Filters=$finalFilters.Count;Overrides=$state.overrides.Count}
    } catch {
        if ($owned -and $state.status -notin @('VERIFIED','COMPLETE')) {
            $state.status='FAILED_OR_PARTIAL';$state.stage=$script:Stage;$state.updatedUtc=[DateTime]::UtcNow.ToString('o')
            try { Write-State $state $statePath } catch { }
        }
        throw
    }
}

# START
$final='ERROR | Stage=Initialize';$mutex=$null;$locked=$false
$found=0;$completed=0;$failed=0;$groups=0;$filters=0;$overrides=0
try {
    $null=New-Item -ItemType Directory -Path (Split-Path -Parent $LogFile) -Force
    Write-Log 'START | SentinelOne provisioning | ScriptBuild=2026.12.29-v9 | NinjaMapping=DEFERRED'
    Set-Stage 'VerifyExecutionContext'
    Require ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18') 'Must run as SYSTEM on Ninja device 9800'
    Require ($null -ne (Get-Command 'Ninja-Property-Get' -ErrorAction SilentlyContinue)) 'Ninja broker context is required'
    # The validated broker uses the device-scoped secure field; no undocumented
    # Ninja environment device-ID variable is used. Restrict execution in Ninja.
    $mutex=New-Object Threading.Mutex($false,'Global\MME_S1_Site_Provisioning')
    try { $locked=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
    Require $locked 'Another provisioning execution is active'
    $null=New-Item -ItemType Directory -Path $Root,$Archive,$Journal -Force
    $files=@(Get-ChildItem -LiteralPath $Root -Filter 'SentinelOne_Site_Provisioning_Request_*.json' -File|Sort-Object Name)
    $found=$files.Count
    if ($found -eq 0) { $final='NO_ACTION | Manifests=0' }
    else {
        Set-Stage 'ValidateManifests'
        $requests=@();$requestCounts=@{};$siteCounts=@{}
        foreach($file in $files) {
            try {
                $hash=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
                $m=Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8|ConvertFrom-Json -ErrorAction Stop
                Require ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ceq $hash) 'Manifest changed while being read'
                $rid=[string]$m.requestId;$name=[string]$m.target.siteName
                if ($rid) { $requestCounts[$rid]=1+[int]$requestCounts[$rid] }
                if ($name) { $siteCounts[$name]=1+[int]$siteCounts[$name] }
                Assert-Request $m
                $requests+= [pscustomobject]@{File=$file;Manifest=$m;Hash=$hash}
            } catch { $failed++;Write-Log "REQUEST_REJECTED | File=$($file.Name) Detail=$(Safe-Text $_.Exception.Message)" }
        }
        $valid=@()
        foreach($request in $requests) {
            $rid=[string]$request.Manifest.requestId;$name=[string]$request.Manifest.target.siteName
            if ($requestCounts[$rid] -ne 1 -or $siteCounts[$name] -ne 1 -or @(Get-ChildItem -LiteralPath $Archive -Filter "${rid}_*" -File).Count -gt 0) { $failed++;Write-Log "REQUEST_REJECTED | RequestId=$rid Site=$name DuplicateOrArchived=True" }
            else { $valid+=$request }
        }
        if ($valid.Count -gt 0) {
            Set-Stage 'BrokerAuthentication';Connect-S1
            Set-Stage 'AccountDiscovery'
            $account=Get-ExactlyOne @((Get-S1Paged "$Api/accounts?limit=1000" accounts)|Where-Object name -ceq $AccountName) 'target account'
            $script:AccountId=[string]$account.id;Require ($script:AccountId -match '^\d+$') 'Invalid account ID'
            $sites=@(Get-S1Paged "$Api/sites?accountIds=$script:AccountId&states=active,deleted,expired&limit=1000" sites)
            Require (@($sites|Where-Object {[string]$_.accountId -cne $script:AccountId}).Count -eq 0) 'Site inventory returned out-of-account data'
            # Source templates must be active; retain full inventory for duplicate protection.
            $activeSites=@($sites|Where-Object {$_.state -ceq 'active'})
            Set-Stage 'ResolveLicensing';$license=Get-LicenseTemplate $activeSites
            foreach($request in $valid) {
                try {
                    $kinds=@($request.Manifest.siteGroups|Where-Object {$_.standard}|ForEach-Object {$_.standard}|Select-Object -Unique)
                    Set-Stage 'ResolveOverrideTemplates';$templates=Get-OverrideTemplates $activeSites $kinds
                    $result=Invoke-Provision $request $sites $license $templates
                    $completed++;$groups+=$result.Groups;$filters+=$result.Filters;$overrides+=$result.Overrides
                }
                catch { $failed++;Write-Log "REQUEST_FAILED | Site=$($request.Manifest.target.siteName) RequestId=$($request.Manifest.requestId) Stage=$script:Stage Detail=$(Safe-Text $_.Exception.Message)" }
            }
        }
        $token=if($failed -gt 0){'ERROR'}elseif($completed -gt 0){'RESULT'}else{'NO_ACTION'}
        $final="$token | Manifests=$found Completed=$completed Failed=$failed VerifiedGroups=$groups VerifiedFilters=$filters VerifiedOverrides=$overrides NinjaMapping=DEFERRED"
    }
    Write-Log $final
} catch {
    $failed=[math]::Max($failed,($found-$completed))
    $final="ERROR | Stage=$script:Stage Manifests=$found Completed=$completed Failed=$failed Detail=$(Safe-Text $_.Exception.Message)"
    try {Write-Log $final} catch {$script:LogFailed=$true}
} finally {
    $env:OP_SERVICE_ACCOUNT_TOKEN=$null;$script:OpToken=$null;$script:ApiToken=$null;$script:Headers=$null
    if ($locked -and $mutex) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
}
if ($script:LogFailed) { $final='ERROR | LoggingFailure=True; consult existing log and state journal' }
# Retain the standardized delimiter, sanitize only the detail.
if ($final -match '^(RESULT|NO_ACTION|ERROR) \| (.*)$') { Write-Output ('{0} | {1}' -f $Matches[1],(Safe-Text $Matches[2])) }
else { Write-Output 'ERROR | Invalid final result' }
exit 0

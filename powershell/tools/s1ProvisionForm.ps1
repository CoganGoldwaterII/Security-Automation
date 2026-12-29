# ============================================================================
# NAME: AUTOMATION - SentinelOne Site Provisioning Form
# AUTHORED BY: Cogan Goldwater
# TYPE: Technician-Initiated Provisioning Request / Manifest Generation
# SCOPE: Windows PowerShell 5.1 / NinjaOne / Current Logged-On User (GUI)
# VARIABLES: None (technician supplies values in the interactive form)
# OUTPUT TOKENS: RESULT | NO_ACTION | ERROR
# CUSTOM FIELDS: Reads: None; Writes: None
# LOGGING PATH: C:\MME\AutoLogs\SentinelOne_Site_Provisioning_Form.log
# DESCRIPTION:
#   Runs interactively on the technician's own workstation. For each physical
#   location, gathers a name, selected groups, fixed membership types and required
#   dynamic LAN CIDRs. Locations are naming prefixes only; all groups are site-level.
#   Protected groups remain pinned. Records standard licensing,
#   site-wide Roaming Devices and Home Devices, inherited policies and Ninja mapping/deployment intent.
#   Home Devices uses a custom copy of the inherited policy with automatic isolation off.
#   Writes one site-named, validated JSON request to C:\MME\CS; may replace the
#   previous request for the same site ONLY after the user confirms. Does NOT modify SentinelOne,
#   retrieve credentials, change NinjaOne custom fields, or transfer the JSON
#   to Device 9800. The broker-side script must independently retrieve it.
#   Current Logged-On User is the explicitly approved exception for GUI access.
#   NinjaOne Device ID is intentionally NOT inferred from undocumented env vars;
#   the technician supplies it to the future broker script on Device 9800.
# ============================================================================
#Requires -Version 5.1

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$script:LogPath = 'C:\MME\AutoLogs\SentinelOne_Site_Provisioning_Form.log'
$script:ManifestFolder = 'C:\MME\CS'
$script:ManifestPath = $null
$script:Schema = 'MME.S1.SiteProvisioningRequest.v7'
$script:AccountName = 'MME-NinjaOne Clients'
$script:CurrentStage = 'Initialize'
$script:FormSaved = $false
$script:ManifestWritten = $false
$script:ManifestVerified = $false
$script:ManifestSummary = ''
$script:LogFailure = $null
$script:UnresolvedFailure = $false
$script:LastFailure = ''
$script:FinalToken = 'ERROR'
$script:FinalMessage = 'Stage=Initialize Detail=Execution did not reach completion'
$script:Cards = New-Object 'System.Collections.Generic.List[object]'

function Safe-Text {
    param([AllowNull()][object]$Value)
    $valueText = ([string]$Value) -replace '[\r\n|\x00-\x1f]+', ' '
    $valueText = $valueText -replace '\s{2,}', ' '
    if ($valueText.Length -gt 1400) { $valueText = $valueText.Substring(0,1400) }
    return $valueText.Trim()
}

function Write-PlaybookLog {
    param([Parameter(Mandatory=$true)][string]$Message)
    try {
        $folder = Split-Path -Parent $script:LogPath
        if (-not (Test-Path -LiteralPath $folder)) {
            New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop | Out-Null
        }
        $line = '{0} | {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),(Safe-Text $Message)
        Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 -ErrorAction Stop
    } catch {
        # Retain the first failure. Final stdout will be ERROR, not RESULT.
        if (-not $script:LogFailure) { $script:LogFailure = Safe-Text $_.Exception.Message }
    }
}

function Set-Stage {
    param([Parameter(Mandatory=$true)][string]$Name)
    $script:CurrentStage = $Name
    Write-PlaybookLog ("STAGE | Name=$Name")
}

function Assert-DisplayName {
    param([string]$Name,[string]$Description)
    if ([string]::IsNullOrWhiteSpace($Name)) { throw "$Description cannot be empty." }
    if ($Name -match '[\x00-\x1f]') { throw "$Description cannot contain control characters." }
}

function Assert-LocationName {
    param([string]$Name,[int]$Index)
    Assert-DisplayName -Name $Name -Description "Location $Index name"
    if ($Name -match '[\\/:*?"<>|]') {
        throw "Location $Index name contains characters unsuitable for generated group/filter names (\\ / : * ? `" < > |)."
    }
    if ($Name -match '[\s.]$') { throw "Location $Index name cannot end in whitespace or a period." }
}

function Get-ProtectedSiteRule {
    param([string]$Name)
    # Preserve the exclusion conventions from the prior approved global scripts.
    if ($Name -match '(?i)(^|[^a-z0-9])DC($|[^a-z0-9])') { return 'DC' }
    if ($Name -match '(?i)(^|[^a-z0-9])MOS($|[^a-z0-9])') { return 'MOS' }
    $compact = ($Name -replace '[^A-Za-z0-9]','').ToLowerInvariant()
    if ($compact -match 'dolphincloud') { return 'Dolphin Cloud' }
    if ($compact -match 'hosted') { return 'Hosted' }
    return $null
}

function ConvertTo-CidrInfo {
    param([string]$Value,[string]$Description)
    $inputValue = $Value.Trim()
    $m = [regex]::Match($inputValue,'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$')
    if (-not $m.Success) { throw "$Description has invalid CIDR '$inputValue'. Example: 10.10.10.0/24." }
    $octets = @([int]$m.Groups[1].Value,[int]$m.Groups[2].Value,[int]$m.Groups[3].Value,[int]$m.Groups[4].Value)
    $prefix = [int]$m.Groups[5].Value
    if (@($octets | Where-Object { $_ -lt 0 -or $_ -gt 255 }).Count -gt 0 -or $prefix -lt 1 -or $prefix -gt 32) {
        throw "$Description has an invalid IPv4 address or prefix in '$inputValue'."
    }
    $address = ([uint64]$octets[0] -shl 24) -bor ([uint64]$octets[1] -shl 16) -bor ([uint64]$octets[2] -shl 8) -bor ([uint64]$octets[3])
    $mask = ([uint64]4294967295 -shl (32 - $prefix)) -band [uint64]4294967295
    if (($address -band $mask) -ne $address) {
        throw "$Description CIDR '$inputValue' is not a network base address for /$prefix."
    }
    $last = $address -bor ([uint64]4294967295 -bxor $mask)
    return [pscustomobject]@{
        Cidr = '{0}/{1}' -f ($octets -join '.'),$prefix
        First = [uint64]$address
        Last = [uint64]$last
    }
}

function ConvertTo-CidrList {
    param([string]$Text,[string]$Description)
    if ([string]::IsNullOrWhiteSpace($Text)) { throw "$Description LAN/CIDR list is required." }
    $tokens = @([regex]::Split($Text,'[,;\r\n]+') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($tokens.Count -eq 0) { throw "$Description must contain at least one LAN/CIDR." }
    $output = New-Object 'System.Collections.Generic.List[object]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($token in $tokens) {
        $info = ConvertTo-CidrInfo -Value $token -Description $Description
        if (-not $seen.Add($info.Cidr)) { throw "$Description contains duplicate CIDR '$($info.Cidr)'." }
        foreach ($other in $output) {
            if ($info.First -le $other.Last -and $info.Last -ge $other.First) {
                throw "$Description has overlapping CIDRs '$($info.Cidr)' and '$($other.Cidr)'."
            }
        }
        $output.Add($info)
    }
    return $output.ToArray()
}

function Validate-LocationOverlap {
    param([object[]]$Selections)
    # Different endpoint types may deliberately use the SAME LAN; within one
    # endpoint type, overlapping locations would make dynamic matching ambiguous.
    foreach ($deviceType in @('Workstation','Server')) {
        $used = New-Object 'System.Collections.Generic.List[object]'
        foreach ($location in $Selections) {
            $cidrs = if ($deviceType -eq 'Workstation') { $location.WorkstationCidrInfos } else { $location.ServerCidrInfos }
            foreach ($info in $cidrs) {
                foreach ($existing in $used) {
                    if ($info.First -le $existing.Last -and $info.Last -ge $existing.First) {
                        throw "$deviceType LAN overlap: $($location.LocationName) [$($info.Cidr)] overlaps $($existing.LocationName) [$($existing.Cidr)]."
                    }
                }
                $used.Add([pscustomobject]@{
                    First = $info.First; Last = $info.Last
                    LocationName = $location.LocationName; Cidr = $info.Cidr
                })
            }
        }
    }
}

function Update-GroupPreview {
    $total = 2; $dynamic = 0 # Roaming Devices and Home Devices
    for ($i = 0; $i -lt [int]$script:LocationCount.Value -and $i -lt $script:Cards.Count; $i++) {
        $entry = $script:Cards[$i]
        $localTotal = 0; $localDynamic = 0
        foreach ($row in $entry.Rows) {
            $isDynamic = $row.Check.Checked -and -not $row.Protected
            $row.CidrBox.Enabled = $isDynamic
            if ($row.Check.Checked) { $localTotal++ }
            if ($isDynamic) { $localDynamic++ }
        }
        $entry.Panel.Text = "LOCATION $($i+1) | $localTotal groups + $localDynamic saved filters"
        $total += $localTotal; $dynamic += $localDynamic
    }
    $script:CountPreview.Text = "Creates $total groups (includes Roaming and Home) and $dynamic filters"
}

function New-LocationCard {
    param([int]$Index)
    $card = New-Object System.Windows.Forms.GroupBox
    $card.Height = 340
    $card.Width = [math]::Max(780,$script:LocationContainer.ClientSize.Width - 28)
    $nameLabel = New-Object System.Windows.Forms.Label
    $nameLabel.Text = 'Location name:'
    $nameLabel.SetBounds(16,28,105,25)
    $nameBox = New-Object System.Windows.Forms.TextBox
    $nameBox.SetBounds(125,26,600,27)
    $card.Controls.AddRange(@($nameLabel,$nameBox))
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $y = 65
    foreach ($name in @('Workstations','Servers','XRay','TerminalServers')) {
        $protected = $name -in @('XRay','TerminalServers')
        $check = New-Object System.Windows.Forms.CheckBox
        $check.Text = $name; $check.Checked = $true
        $check.SetBounds(16,$y,150,28)
        $type = New-Object System.Windows.Forms.Label
        $type.Text = if ($protected) { 'Pinned' } else { 'Dynamic' }
        $type.SetBounds(170,$y,125,28)
        $cidr = New-Object System.Windows.Forms.TextBox
        $cidr.Multiline = $true; $cidr.ScrollBars = 'Vertical'; $cidr.AcceptsReturn = $true
        $cidr.SetBounds(310,$y,420,48)
        $cidr.Enabled = -not $protected
        $card.Controls.AddRange(@($check,$type,$cidr))
        $rows.Add([pscustomobject]@{Name=$name; Protected=$protected; Check=$check; CidrBox=$cidr})
        $check.Add_CheckedChanged({ Update-GroupPreview })
        $y += 58
    }
    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = 'LAN CIDRs: dynamic groups only; separate with comma, semicolon or newline.'
    $hint.SetBounds(16,305,740,25)
    $card.Controls.Add($hint)
    return [pscustomobject]@{Panel=$card; NameBox=$nameBox; Rows=$rows.ToArray()}
}

function Resize-LocationCards {
    $width = [math]::Max(780,$script:LocationContainer.ClientSize.Width - 28)
    foreach ($entry in $script:Cards) {
        $entry.Panel.Width = $width
        $entry.NameBox.Width = $width - 145
        foreach ($row in $entry.Rows) { $row.CidrBox.Width = $width - 330 }
    }
}

function Sync-LocationCount {
    $desired = [int]$script:LocationCount.Value
    # Hidden cards retain input values when the count is temporarily decreased.
    while ($script:Cards.Count -lt $desired) {
        $next = $script:Cards.Count + 1
        $entry = New-LocationCard -Index $next
        $script:Cards.Add($entry)
        [void]$script:LocationContainer.Controls.Add($entry.Panel)
    }
    for ($i = 0; $i -lt $script:Cards.Count; $i++) {
        $script:Cards[$i].Panel.Visible = ($i -lt $desired)
    }
    Resize-LocationCards
    Update-GroupPreview
}

try {
    Write-PlaybookLog 'START | S1 location-based provisioning form | ManifestOnly=True | Schema=MME.S1.SiteProvisioningRequest.v7 | UserContext=CurrentLoggedOnUser'
    Write-PlaybookLog ("CONTEXT | Computer=$env:COMPUTERNAME User=$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)")
    if ($script:LogFailure) { throw "Logging directory is not writable: $script:LogFailure" }

    Set-Stage 'VerifyInteractiveSession'
    if ([System.Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
        throw 'Cannot display Windows Forms in Session 0. Run in NinjaOne as Current Logged-On User, not SYSTEM.'
    }
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
        throw 'Windows Forms requires an STA PowerShell thread. Use Windows PowerShell 5.1 in STA mode.'
    }
    # NinjaOne device ID is NOT assumed to exist in process environment.
    # The broker-side script will take an explicit NinjaOne Device ID variable.
    Write-PlaybookLog 'DEVICE_ID | DeferredToBroker=True | SourceComputerRecorded=True'

    Set-Stage 'BuildForm'
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'MME | SentinelOne Site Provisioning | LOCATION-BASED'
    $form.StartPosition = 'CenterScreen'
    $form.Size = New-Object System.Drawing.Size(1080,825)
    $form.MinimumSize = New-Object System.Drawing.Size(900,680)
    $form.Font = [System.Drawing.Font]::new('Segoe UI',9.0)
    $form.AutoScaleMode = 'Font'

    $layout = New-Object System.Windows.Forms.TableLayoutPanel
    $layout.Dock = 'Fill'
    $layout.Padding = [System.Windows.Forms.Padding]::new(16)
    $layout.ColumnCount = 1
    $layout.RowCount = 6
    [void]$layout.RowStyles.Add(([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute,76.0)))
    [void]$layout.RowStyles.Add(([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute,40.0)))
    [void]$layout.RowStyles.Add(([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute,47.0)))
    [void]$layout.RowStyles.Add(([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute,54.0)))
    [void]$layout.RowStyles.Add(([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent,100.0)))
    [void]$layout.RowStyles.Add(([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute,70.0)))
    $form.Controls.Add($layout)

    $header = New-Object System.Windows.Forms.Label
    $header.Dock = 'Fill'
    $header.Text = "SentinelOne | New site provisioning request`r`nLocation names are group prefixes only. Workstations and Servers are dynamic; XRay and TerminalServers are pinned. Manifest only."
    $header.Font = [System.Drawing.Font]::new('Segoe UI',11.0,[System.Drawing.FontStyle]::Bold)
    $header.ForeColor = [System.Drawing.Color]::FromArgb(25,53,78)
    $layout.Controls.Add($header,0,0)

    $sitePanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $sitePanel.Dock = 'Fill'
    $sitePanel.WrapContents = $false
    $sitePanel.FlowDirection = 'TopDown'
    $siteLabel = New-Object System.Windows.Forms.Label
    $siteLabel.Text = 'Site name:'
    $siteLabel.Width = 110
    $siteLabel.Height = 30
    $siteLabel.TextAlign = 'MiddleLeft'
    $siteInput = New-Object System.Windows.Forms.TextBox
    $siteInput.Width = 810
    $sitePanel.FlowDirection = 'LeftToRight'
    $siteLabel.Height = 25
    $siteInput.Width = 650
    $sitePanel.Controls.AddRange(@($siteLabel,$siteInput))
    $layout.Controls.Add($sitePanel,0,1)

    $counts = New-Object System.Windows.Forms.FlowLayoutPanel
    $counts.Dock = 'Fill'
    $counts.WrapContents = $false
    $locLabel = New-Object System.Windows.Forms.Label
    $locLabel.Text = 'Physical locations:'
    $locLabel.Width = 126
    $locLabel.Height = 30
    $locLabel.TextAlign = 'MiddleLeft'
    $script:LocationCount = New-Object System.Windows.Forms.NumericUpDown
    $script:LocationCount.Minimum = 1
    $script:LocationCount.Value = 1
    $script:LocationCount.Width = 70
    $script:CountPreview = New-Object System.Windows.Forms.Label
    $script:CountPreview.Margin = [System.Windows.Forms.Padding]::new(28,4,3,3)
    $script:CountPreview.Width = 690
    $script:CountPreview.Height = 27
    $script:CountPreview.TextAlign = 'MiddleLeft'
    $script:CountPreview.ForeColor = [System.Drawing.Color]::FromArgb(31,89,141)
    $counts.Controls.AddRange(@($locLabel,$script:LocationCount,$script:CountPreview))
    $layout.Controls.Add($counts,0,2)

    $script:LocationContainer = New-Object System.Windows.Forms.FlowLayoutPanel
    $script:LocationContainer.Dock = 'Fill'
    $script:LocationContainer.FlowDirection = 'TopDown'
    $script:LocationContainer.WrapContents = $false
    $script:LocationContainer.AutoScroll = $true
    $script:LocationContainer.BackColor = [System.Drawing.Color]::FromArgb(246,248,251)
    $script:LocationContainer.Padding = [System.Windows.Forms.Padding]::new(6)
    $standardLabel = New-Object System.Windows.Forms.Label
    $standardLabel.Dock = 'Fill'
    $standardLabel.Text = "Paid | Endpoint Security - Complete | Unlimited agents | Home Devices pinned, custom policy, auto-isolation off`r`nNinja mapping required | Deployment daily 10:00 | Conflict audit required before enablement"
    $layout.Controls.Add($standardLabel,0,3)
    $layout.Controls.Add($script:LocationContainer,0,4)

    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Fill'
    $buttons.FlowDirection = 'RightToLeft'
    $save = New-Object System.Windows.Forms.Button
    $save.Text = 'Validate + Save Manifest'
    $save.Width = 220
    $save.Height = 40
    $save.BackColor = [System.Drawing.Color]::FromArgb(43,100,162)
    $save.ForeColor = [System.Drawing.Color]::White
    $save.FlatStyle = 'Flat'
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = 'Cancel'
    $cancel.Width = 110
    $cancel.Height = 40
    $buttons.Controls.AddRange(@($save,$cancel))
    $layout.Controls.Add($buttons,0,5)

    Sync-LocationCount
    $script:LocationCount.Add_ValueChanged({ Sync-LocationCount })
    $script:LocationContainer.Add_Resize({ Resize-LocationCards })
    $form.Add_Shown({ [void]$siteInput.Focus() })
    $form.AcceptButton = $save
    $form.CancelButton = $cancel
    $cancel.Add_Click({ $form.Close() })

    $save.Add_Click({
        try {
            Set-Stage 'ValidateRequest'
            $siteName = $siteInput.Text.Trim()
            Assert-DisplayName -Name $siteName -Description 'Site name'
            $reservedRule = Get-ProtectedSiteRule -Name $siteName
            if ($reservedRule) { throw "Site '$siteName' matches protected site rule '$reservedRule'. Request needs separate review." }
            $locationNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $generatedNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $selections = New-Object 'System.Collections.Generic.List[object]'
            $locationCount = [int]$script:LocationCount.Value

            for ($index = 0; $index -lt $locationCount; $index++) {
                $card = $script:Cards[$index]
                $locationName = $card.NameBox.Text.Trim()
                $locationIndex = $index + 1
                Assert-LocationName -Name $locationName -Index $locationIndex
                if (-not $locationNames.Add($locationName)) { throw "Duplicate location name '$locationName'." }

                $workInfo = @(); $serverInfo = @()
                $dynamicGroups = New-Object 'System.Collections.Generic.List[object]'
                $pinnedGroups = New-Object 'System.Collections.Generic.List[object]'
                foreach ($row in $card.Rows) {
                    if (-not $row.Check.Checked) { continue }
                    $name = "$locationName-$($row.Name)"
                    Assert-DisplayName -Name $name -Description 'Generated group name'
                    if (-not $generatedNames.Add($name)) { throw "Duplicate generated name '$name'." }
                    $deviceType = if ($row.Name -eq 'Workstations') { 'Workstation' } else { 'Server' }
                    if ($row.Name -in @('Workstations','Servers')) {
                        $info = @(ConvertTo-CidrList -Text $row.CidrBox.Text -Description "Location '$locationName' $deviceType")
                        if ($deviceType -eq 'Workstation') { $workInfo = $info } else { $serverInfo = $info }
                        $filter = "$($row.Name)-$locationName"
                        if (-not $generatedNames.Add($filter)) { throw "Duplicate generated name '$filter'." }
                        $dynamicGroups.Add([ordered]@{groupName=$name; deviceType=$deviceType; lanCidrs=@($info | ForEach-Object { $_.Cidr }); savedFilterName=$filter; membership='Dynamic'; assignmentMode='SavedFilter'; policyInheritance='Inherit'})
                    } elseif ($row.Name -in @('XRay','TerminalServers')) {
                        $group = [ordered]@{groupName=$name; membership='Pinned'; assignmentMode='Manual'; policyInheritance='Inherit'}
                        switch ($row.Name) {
                            'XRay' { $group['standard']='XRay'; $group['overrideName']='MME-XRay-Standards' }
                            'TerminalServers' { $group['standard']='TerminalServer'; $group['overrideName']='MME-Termserver-Standards' }
                        }
                        $pinnedGroups.Add($group)
                    } else { throw "Unsupported group type for '$name'." }
                }
                if (($dynamicGroups.Count + $pinnedGroups.Count) -eq 0) { throw "Location '$locationName' requires at least one selected group." }
                $selections.Add([pscustomobject]@{LocationName=$locationName; WorkstationCidrInfos=$workInfo; ServerCidrInfos=$serverInfo; DynamicGroups=$dynamicGroups.ToArray(); PinnedGroups=$pinnedGroups.ToArray()})
            }
            Validate-LocationOverlap -Selections $selections.ToArray()
            $siteGroups = New-Object 'System.Collections.Generic.List[object]'
            $siteGroups.Add([ordered]@{groupName='Roaming Devices'; membership='Pinned'; assignmentMode='Manual'; policyInheritance='Inherit'})
            $siteGroups.Add([ordered]@{groupName='Home Devices'; membership='Pinned'; assignmentMode='Manual'; policyInheritance='Custom'; automaticNetworkIsolation=$false})
            $dynamicCount = 0; $pinnedCount = 2 # Roaming Devices and Home Devices
            foreach ($selection in $selections) {
                foreach ($group in $selection.DynamicGroups) { $siteGroups.Add($group) }
                foreach ($group in $selection.PinnedGroups) { $siteGroups.Add($group) }
                $dynamicCount += $selection.DynamicGroups.Count
                $pinnedCount += $selection.PinnedGroups.Count
            }
            Write-PlaybookLog "GROUP_SELECTION | Locations=$locationCount Dynamic=$dynamicCount Pinned=$pinnedCount Filters=$dynamicCount"

            Set-Stage 'SerializeRequest'
            $requestId = [guid]::NewGuid().ToString('D')
            $createdUtc = (Get-Date).ToUniversalTime()
            $manifest = [ordered]@{
                schema = $script:Schema
                manifestType = 'SentinelOneSiteProvisioningRequest'
                requestId = $requestId
                createdUtc = $createdUtc.ToString('o')
                expiresUtc = $createdUtc.AddHours(24).ToString('o')
                createdBy = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
                source = [ordered]@{
                    # The source Device ID will be supplied at 9800 execution.
                    ninjaDeviceId = $null
                    ninjaNodeId = $null
                    computerName = $env:COMPUTERNAME
                }
                target = [ordered]@{
                    parentAccount = $script:AccountName
                    siteName = $siteName
                    policyInheritance = 'FromAccount'
                    licensing = [ordered]@{licenseType='Paid'; sku='Endpoint Security - Complete'; totalAgents='Unlimited'}
                }
                siteGroups = @($siteGroups.ToArray())
                defaultGroupPolicyInheritance = 'Inherit'
                groupRanking = [ordered]@{dynamicServersBeforeDynamicWorkstations=$true}
                ninja = [ordered]@{
                    organizationLookup = 'ExactSiteName' 
                    mappingRequired = $true
                    deployment = [ordered]@{enabled=$true; frequency='Daily'; time='10:00'; conflictAuditRequired=$true}
                }
            }

            Set-Stage 'SaveManifest'
            # Encode invalid filename characters (and literal percent signs) reversibly.
            $fileSiteName = [regex]::Replace($siteName, '[%<>:"/\\|?*]', {
                param($match)
                return ('%{0:X2}' -f [int][char]$match.Value)
            })
            $script:ManifestPath = Join-Path $script:ManifestFolder ("SentinelOne_Site_Provisioning_Request_{0}.json" -f $fileSiteName)
            $folder = $script:ManifestFolder
            if (-not (Test-Path -LiteralPath $folder)) {
                New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop | Out-Null
            }
            if ([IO.File]::Exists($script:ManifestPath)) {
                $choice = [System.Windows.Forms.MessageBox]::Show(
                    "A previous provisioning request for this site already exists at:`r`n$script:ManifestPath`r`n`r`nReplace it with this request?",
                    'Replace Previous Request?','YesNo','Warning')
                if ($choice -ne [System.Windows.Forms.DialogResult]::Yes) {
                    Write-PlaybookLog 'SAVE_DECLINED | Technician declined to replace an existing manifest'
                    return
                }
            }
            $json = ConvertTo-Json -InputObject $manifest -Depth 15
            $tempPath = '{0}.{1}.tmp' -f $script:ManifestPath,$requestId
            try {
                [IO.File]::WriteAllText($tempPath,$json,(New-Object System.Text.UTF8Encoding($false)))
                if ([IO.File]::Exists($script:ManifestPath)) {
                    [IO.File]::Replace($tempPath,$script:ManifestPath,$null)
                } else {
                    [IO.File]::Move($tempPath,$script:ManifestPath)
                }
            } finally {
                if ([IO.File]::Exists($tempPath)) { [IO.File]::Delete($tempPath) }
            }
            $script:ManifestWritten = $true
            Set-Stage 'VerifyManifest'
            $savedJson = [IO.File]::ReadAllText($script:ManifestPath)
            if ($savedJson -cne $json) { throw 'Saved JSON differs from submitted request.' }
            $roundTrip = $savedJson | ConvertFrom-Json -ErrorAction Stop
            if ([string]$roundTrip.schema -cne $script:Schema -or
                [string]$roundTrip.requestId -cne $requestId -or
                [string]$roundTrip.target.siteName -cne $siteName -or
                [string]$roundTrip.ninja.organizationLookup -cne 'ExactSiteName' -or
                @($roundTrip.siteGroups | Where-Object { $_.groupName -ceq 'Home Devices' -and $_.policyInheritance -ceq 'Custom' -and -not $_.standard -and -not $_.overrideName -and $_.automaticNetworkIsolation -is [bool] -and -not $_.automaticNetworkIsolation }).Count -ne 1 -or
                @($roundTrip.siteGroups).Count -ne ($dynamicCount + $pinnedCount) -or
                @($roundTrip.siteGroups | Where-Object { $_.membership -eq 'Dynamic' }).Count -ne $dynamicCount -or
                @($roundTrip.siteGroups | Where-Object { $_.membership -eq 'Pinned' }).Count -ne $pinnedCount -or
                [string]$roundTrip.source.computerName -cne [string]$env:COMPUTERNAME) {
                throw 'Saved manifest readback did not match the submitted provisioning request.'
            }
            $hash = (Get-FileHash -LiteralPath $script:ManifestPath -Algorithm SHA256).Hash
            if ($hash -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Saved manifest SHA-256 verification failed.' }
            $script:ManifestVerified = $true
            Write-PlaybookLog "MANIFEST_VERIFIED | RequestId=$requestId SHA256=$hash Locations=$locationCount"
            $script:ManifestSummary = "Site='$siteName' Locations=$locationCount DynamicGroups=$dynamicCount PinnedGroups=$pinnedCount Filters=$dynamicCount RequestId=$requestId SHA256=$hash File=$script:ManifestPath"
            Write-PlaybookLog "MANIFEST_SAVED | $script:ManifestSummary"
            if ($script:LogFailure) { throw "Manifest created but logging failed: $script:LogFailure" }
            Set-Stage 'Complete'
            if ($script:LogFailure) { throw "Manifest verified but completion logging failed: $script:LogFailure" }
            $script:FormSaved = $true
            $script:UnresolvedFailure = $false
            $script:LastFailure = ''
            [void][System.Windows.Forms.MessageBox]::Show(
                "Manifest saved successfully.`r`n`r`nSite: $siteName`r`nNinja organization: exact site name match (broker preflight)`r`nLocations: $locationCount`r`nDynamic groups: $dynamicCount`r`nPinned groups: $pinnedCount`r`nHome Devices: custom policy, isolation off, no future inheritance.`r`nSaved filters requested: $dynamicCount`r`nSource Ninja Device ID: enter on 9800 script`r`n`r`n$script:ManifestPath`r`n`r`nNo SentinelOne changes or NinjaOne field uploads were made.",
                'Manifest Saved','OK','Information')
            $form.Close()
        } catch {
            $script:UnresolvedFailure = $true
            $script:LastFailure = Safe-Text $_.Exception.Message
            Write-PlaybookLog ('VALIDATION_OR_SAVE_FAILURE | Stage={0} Detail={1}' -f $script:CurrentStage,$script:LastFailure)
            [void][System.Windows.Forms.MessageBox]::Show($script:LastFailure,'Validation / Save Error','OK','Error')
        }
    })

    Set-Stage 'ShowForm'
    [void]$form.ShowDialog()
    if ($script:UnresolvedFailure) {
        $script:FinalToken = 'ERROR'
        $script:FinalMessage = "Stage=$script:CurrentStage Detail=$script:LastFailure; ManifestWritten=$script:ManifestWritten ManifestVerified=$script:ManifestVerified"
    }
    elseif ($script:FormSaved) {
        $script:FinalToken = 'RESULT'
        $script:FinalMessage = "Provisioning manifest created and verified; $script:ManifestSummary; TransferTo9800=NOT_IMPLEMENTED"
    }
    else {
        $script:FinalToken = 'NO_ACTION'
        $script:FinalMessage = 'Provisioning form closed without saving a new manifest; existing manifests were not modified'
    }
} catch {
    $script:FinalToken = 'ERROR'
    $script:FinalMessage = 'Stage={0} Detail={1}' -f $script:CurrentStage,(Safe-Text $_.Exception.Message)
    Write-PlaybookLog "ERROR | $script:FinalMessage"
} finally {
    if ($null -ne $form) {
        try { $form.Dispose() } catch { Write-PlaybookLog "CLEANUP_WARNING | $(Safe-Text $_.Exception.Message)" }
    }
    if ($script:LogFailure) {
        $script:FinalToken = 'ERROR'
        $script:FinalMessage = 'Stage=Logging Detail={0} PriorOutcome={1}' -f $script:LogFailure,(Safe-Text $script:FinalMessage)
    }
    $finalLine = '{0} | {1}' -f $script:FinalToken,(Safe-Text $script:FinalMessage)
    Write-PlaybookLog $finalLine
    # Final logging may itself fail. Never emit RESULT if it did.
    if ($script:LogFailure -and $script:FinalToken -ne 'ERROR') {
        $finalLine = 'ERROR | Stage=Logging Detail={0} PriorOutcome={1}' -f $script:LogFailure,(Safe-Text $script:FinalMessage)
    }
    Write-Output $finalLine
}
exit 0

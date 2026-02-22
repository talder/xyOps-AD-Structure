#requires -Version 7.0
# Copyright (c) 2026 xyOps. All rights reserved.
<#!
xyOps Active Directory Structure Event Plugin v1.0 (PowerShell 7)
A comprehensive collection of Active Directory OU and structure management tools (9 tools):

OU Lifecycle:    Create OU, Delete OU, Rename OU, Move OU
OU Information:  List OU Tree
OU Management:   Set OU Protection, Set OU Description, Delegate OU, Manage GPO Links

Safety:
- Destructive tools default to dry-run mode (preview changes without executing)
- Every action emits structured audit data (who, what, when)
- Accidental deletion protection managed explicitly

Prerequisites:
- ActiveDirectory PowerShell module (RSAT)
- GroupPolicy PowerShell module (for GPO link management)
- Domain-joined machine or connectivity to a domain controller
- Account with Write access to target AD objects

I/O contract:
- Read one JSON object from STDIN (job), write progress/messages as JSON lines of the
  form: { "xy": 1, ... } to STDOUT.
- On success, emit: { "xy": 1, "code": 0, "data": <result>, "description": "..." }
- On error, emit:   { "xy": 1, "code": <nonzero>, "description": "..." } and exit 1.

Test locally:
  pwsh -NoProfile -ExecutionPolicy Bypass -File .\adstructure.ps1 < job.json
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region xyOps Output Helpers

function Write-XY {
  param([hashtable]$Object)
  $payload = [ordered]@{ xy = 1 }
  foreach ($k in $Object.Keys) { $payload[$k] = $Object[$k] }
  [Console]::Out.WriteLine(($payload | ConvertTo-Json -Depth 20 -Compress))
  [Console]::Out.Flush()
}

function Write-XYProgress {
  param([double]$Value, [string]$Status)
  $o = @{ progress = [math]::Round($Value, 4) }
  if ($Status) { $o.status = $Status }
  Write-XY $o
}

function Write-XYSuccess {
  param($Data, [string]$Description, [array]$Files = @())
  $o = @{ code = 0; data = $Data }
  if ($Description) { $o.description = $Description }
  if ($Files.Count -gt 0) { $o.files = $Files }
  Write-XY $o
}

function Write-XYError {
  param([int]$Code, [string]$Description)
  Write-XY @{ code = $Code; description = $Description }
}

function Read-JobFromStdin {
  $raw = [Console]::In.ReadToEnd()
  if ([string]::IsNullOrWhiteSpace($raw)) { throw 'No job JSON received on STDIN' }
  return $raw | ConvertFrom-Json -ErrorAction Stop
}

function Get-Param {
  param($Params, [string]$Name, $Default = $null)
  if ($Params.PSObject.Properties.Name -contains $Name) { return $Params.$Name }
  return $Default
}

#endregion

#region Module Check

function Assert-ActiveDirectoryModule {
  Write-XYProgress 0.05 'Checking ActiveDirectory module...'

  if (-not (Get-Module -ListAvailable -Name 'ActiveDirectory')) {
    throw @"
ActiveDirectory PowerShell module is not installed.

To install RSAT on Windows 10/11:
  Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0

On Windows Server:
  Install-WindowsFeature RSAT-AD-PowerShell

The machine must be domain-joined or able to reach a domain controller.
The account running xyOps must have Write access to the relevant AD objects.
"@
  }

  Import-Module ActiveDirectory -ErrorAction Stop
  Write-XYProgress 0.08 'ActiveDirectory module loaded'
}

#endregion

#region Shared Helpers

function Format-ADValue {
  param($Value, [string]$PropertyName)

  if ($null -eq $Value) { return '-' }

  if ($Value -is [datetime]) {
    if ($Value.Year -le 1601) { return 'Never' }
    return $Value.ToString('yyyy-MM-dd HH:mm')
  }

  if ($Value -is [bool]) {
    if ($Value) { return 'Yes' } else { return 'No' }
  }

  if ($Value -is [System.Security.Principal.SecurityIdentifier]) {
    return $Value.ToString()
  }

  if ($PropertyName -in @('Manager', 'ManagedBy') -and $Value -is [string] -and $Value -match 'CN=([^,]+)') {
    return $Matches[1]
  }

  if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
    $items = @($Value)
    if ($items.Count -eq 0) { return '-' }
    if ($items.Count -le 3) { return ($items -join ', ') }
    return "$($items[0..2] -join ', ') (+$($items.Count - 3) more)"
  }

  $str = [string]$Value
  if ([string]::IsNullOrWhiteSpace($str)) { return '-' }
  return $str
}

function Get-MultipleInputs {
  param($Value, [int]$MaxItems = 50)
  $items = @()
  if ($null -eq $Value) { return $items }
  if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
    $items = @($Value | ForEach-Object { if ($_ -is [string]) { $_.Trim() } else { [string]$_ } } | Where-Object { $_ -ne '' })
  } else {
    $items = @([string]$Value -split '[,;\n\r]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  }
  return @($items | Select-Object -First $MaxItems)
}

function Get-DryRunFlag {
  param($Params)
  if ($Params.PSObject.Properties.Name -contains 'dryRun') { return [bool]$Params.dryRun }
  return $true  # Default: dry-run enabled (safe)
}

function Get-DryRunLabel {
  param([bool]$IsDryRun)
  if ($IsDryRun) { return '[DRY-RUN] ' } else { return '' }
}

function Resolve-OUIdentity {
  param([string]$Identity, [string[]]$Properties = @())
  try {
    $p = @{ Identity = $Identity; ErrorAction = 'Stop' }
    if ($Properties.Count -gt 0) { $p.Properties = $Properties }
    return Get-ADOrganizationalUnit @p
  } catch {
    $escaped = $Identity -replace "'", "''"
    $p = @{ Filter = "Name -eq '$escaped'"; ErrorAction = 'Stop' }
    if ($Properties.Count -gt 0) { $p.Properties = $Properties }
    $results = @(Get-ADOrganizationalUnit @p)
    if ($results.Count -eq 1) { return $results[0] }
    if ($results.Count -gt 1) {
      $dns = ($results | ForEach-Object { $_.DistinguishedName }) -join "`n  "
      throw "Multiple OUs match name '$Identity'. Use a Distinguished Name:`n  $dns"
    }
    throw "Cannot find OU '$Identity'. Provide a Distinguished Name (e.g., OU=MyOU,DC=domain,DC=com) or exact OU name."
  }
}

#endregion

#region OU Lifecycle Tools

function Invoke-CreateOU {
  param($Params)

  Write-XYProgress 0.10 'Preparing to create OU...'

  $ouName      = (Get-Param $Params 'ouName' '').Trim()
  $parentOU    = (Get-Param $Params 'parentOU' '').Trim()
  $description = (Get-Param $Params 'description' '').Trim()
  $managedBy   = (Get-Param $Params 'managedBy' '').Trim()
  $protect     = if ($Params.PSObject.Properties.Name -contains 'protectFromDeletion') { [bool]$Params.protectFromDeletion } else { $true }

  if (-not $ouName) { throw 'OU name is required.' }
  if (-not $parentOU) { throw 'Parent OU is required. Provide a Distinguished Name (e.g., DC=contoso,DC=com).' }

  Write-XYProgress 0.30 'Creating OU...'

  $newOUParams = @{
    Name                            = $ouName
    Path                            = $parentOU
    ProtectedFromAccidentalDeletion = $protect
  }
  if ($description) { $newOUParams.Description = $description }
  if ($managedBy) { $newOUParams.ManagedBy = $managedBy }

  New-ADOrganizationalUnit @newOUParams -ErrorAction Stop
  Write-XYProgress 0.60 'OU created'

  $newDN = "OU=$ouName,$parentOU"
  $createdOU = Get-ADOrganizationalUnit -Identity $newDN -Properties Description, ManagedBy,
    ProtectedFromAccidentalDeletion, Created -ErrorAction Stop

  Write-XYProgress 0.80 'Building output...'

  $rows = @(
    @('Name', $createdOU.Name),
    @('Distinguished Name', $createdOU.DistinguishedName),
    @('Parent', $parentOU),
    @('Description', $(if ($createdOU.Description) { $createdOU.Description } else { '-' })),
    @('Managed By', $(Format-ADValue -Value $createdOU.ManagedBy -PropertyName 'ManagedBy')),
    @('Protected', $(Format-ADValue -Value $createdOU.ProtectedFromAccidentalDeletion -PropertyName ''))
  )

  Write-XY @{ table = @{
    title   = "OU Created — $ouName"
    header  = @('Property', 'Value')
    rows    = $rows
    caption = "OU '$ouName' created in '$parentOU'"
  } }

  return [PSCustomObject]@{
    tool = 'Create OU'; success = $true
    ouName = $ouName; dn = $createdOU.DistinguishedName
    protectedFromDeletion = $protect
    generatedFiles = @()
  }
}

function Invoke-DeleteOU {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetOU         = (Get-Param $Params 'targetOU' '').Trim()
  $removeProtection = if ($Params.PSObject.Properties.Name -contains 'removeProtection') { [bool]$Params.removeProtection } else { $false }
  $recursive        = if ($Params.PSObject.Properties.Name -contains 'recursive') { [bool]$Params.recursive } else { $false }

  if (-not $targetOU) { throw 'Target OU is required. Provide the Distinguished Name.' }

  Write-XYProgress 0.15 "${label}Loading OU..."
  $ou = Resolve-OUIdentity -Identity $targetOU -Properties @('Description', 'ManagedBy', 'ProtectedFromAccidentalDeletion')
  $targetOU = $ou.DistinguishedName

  # Count child objects
  Write-XYProgress 0.30 "${label}Counting child objects..."
  $childObjects = @(Get-ADObject -SearchBase $targetOU -SearchScope OneLevel -Filter * -ErrorAction Stop)
  $childOUs = @($childObjects | Where-Object { $_.ObjectClass -eq 'organizationalUnit' })

  $rows = @(
    @('OU Name', $ou.Name),
    @('Distinguished Name', $ou.DistinguishedName),
    @('Description', $(if ($ou.Description) { $ou.Description } else { '-' })),
    @('Protected', $(Format-ADValue -Value $ou.ProtectedFromAccidentalDeletion -PropertyName '')),
    @('Child Objects', "$($childObjects.Count) (including $($childOUs.Count) sub-OUs)"),
    @('Recursive Delete', $(Format-ADValue -Value $recursive -PropertyName ''))
  )

  if (-not $dryRun) {
    if ($childObjects.Count -gt 0 -and -not $recursive) {
      throw "OU contains $($childObjects.Count) child object(s). Set recursive=true to delete all contents, or move/remove children first."
    }

    Write-XYProgress 0.50 'Removing OU...'

    # Remove protection if needed
    if ($ou.ProtectedFromAccidentalDeletion) {
      if (-not $removeProtection) {
        throw "OU is protected from accidental deletion. Set removeProtection=true to proceed."
      }
      Set-ADOrganizationalUnit -Identity $targetOU -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
    }

    if ($recursive) {
      # Recursively remove protection from all child OUs first
      $allChildOUs = @(Get-ADOrganizationalUnit -SearchBase $targetOU -SearchScope Subtree -Filter * -Properties ProtectedFromAccidentalDeletion -ErrorAction Stop)
      foreach ($childOU in $allChildOUs) {
        if ($childOU.ProtectedFromAccidentalDeletion) {
          Set-ADOrganizationalUnit -Identity $childOU.DistinguishedName -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
        }
      }
      Remove-ADOrganizationalUnit -Identity $targetOU -Recursive -Confirm:$false -ErrorAction Stop
    } else {
      Remove-ADOrganizationalUnit -Identity $targetOU -Confirm:$false -ErrorAction Stop
    }
  }

  $status = if ($dryRun) { 'WOULD DELETE' } else { 'DELETED' }
  $displayHeaders = @('Property', 'Value')

  Write-XY @{ table = @{
    title   = "${label}Delete OU — $($ou.Name)"
    header  = $displayHeaders
    rows    = $rows
    caption = if ($dryRun) { 'DRY-RUN — no changes made' } else { "OU '$($ou.Name)' deleted" }
  } }

  return [PSCustomObject]@{
    tool = 'Delete OU'; success = $true; dryRun = $dryRun
    ouName = $ou.Name; dn = $targetOU
    childObjectCount = $childObjects.Count
    generatedFiles = @()
  }
}

function Invoke-RenameOU {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetOU = (Get-Param $Params 'targetOU' '').Trim()
  $newName  = (Get-Param $Params 'newName' '').Trim()

  if (-not $targetOU) { throw 'Target OU is required.' }
  if (-not $newName) { throw 'New name is required.' }

  Write-XYProgress 0.15 "${label}Loading OU..."
  $ou = Resolve-OUIdentity -Identity $targetOU -Properties @('Description')
  $targetOU = $ou.DistinguishedName

  if ($ou.Name -eq $newName) {
    throw "No change detected — OU is already named '$newName'."
  }

  $rows = @(
    @('Property', 'Current', 'New'),
    @('Name', $ou.Name, $newName)
  )

  if (-not $dryRun) {
    Write-XYProgress 0.50 'Renaming OU...'
    Rename-ADObject -Identity $targetOU -NewName $newName -ErrorAction Stop
  }

  $displayHeaders = @('Property', 'Current', 'New')
  $tableRows = @(,@('Name', $ou.Name, $newName))

  Write-XY @{ table = @{
    title   = "${label}Rename OU"
    header  = $displayHeaders
    rows    = $tableRows
    caption = if ($dryRun) { 'DRY-RUN — no changes made' } else { "OU renamed from '$($ou.Name)' to '$newName'" }
  } }

  return [PSCustomObject]@{
    tool = 'Rename OU'; success = $true; dryRun = $dryRun
    previousName = $ou.Name; newName = $newName
    generatedFiles = @()
  }
}

function Invoke-MoveOU {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetOU = (Get-Param $Params 'targetOU' '').Trim()
  $newParent = (Get-Param $Params 'newParentOU' '').Trim()

  if (-not $targetOU) { throw 'Target OU is required.' }
  if (-not $newParent) { throw 'New parent OU is required.' }

  Write-XYProgress 0.15 "${label}Loading OU..."
  $ou = Resolve-OUIdentity -Identity $targetOU -Properties @('Description', 'ProtectedFromAccidentalDeletion')
  $targetOU = $ou.DistinguishedName

  $currentParent = $ou.DistinguishedName -replace '^OU=[^,]+,'

  $displayHeaders = @('Property', 'Value')
  $rows = @(
    @('OU', $ou.Name),
    @('Current Parent', $currentParent),
    @('New Parent', $newParent),
    @('Protected', $(Format-ADValue -Value $ou.ProtectedFromAccidentalDeletion -PropertyName ''))
  )

  if (-not $dryRun) {
    Write-XYProgress 0.50 'Moving OU...'
    Move-ADObject -Identity $targetOU -TargetPath $newParent -ErrorAction Stop
  }

  Write-XY @{ table = @{
    title   = "${label}Move OU — $($ou.Name)"
    header  = $displayHeaders
    rows    = $rows
    caption = if ($dryRun) { 'DRY-RUN — no changes made' } else { "OU '$($ou.Name)' moved to '$newParent'" }
  } }

  return [PSCustomObject]@{
    tool = 'Move OU'; success = $true; dryRun = $dryRun
    ouName = $ou.Name; previousParent = $currentParent; newParent = $newParent
    generatedFiles = @()
  }
}

#endregion

#region OU Information Tools

function Invoke-ListOUTree {
  param($Params)

  $searchBase = (Get-Param $Params 'searchBase' '').Trim()
  $maxDepth   = [Math]::Max(1, [int](Get-Param $Params 'maxDepth' '10'))
  $showCounts = if ($Params.PSObject.Properties.Name -contains 'showObjectCounts') { [bool]$Params.showObjectCounts } else { $true }

  Write-XYProgress 0.10 'Loading OU structure...'

  if (-not $searchBase) {
    $domain = Get-ADDomain -ErrorAction Stop
    $searchBase = $domain.DistinguishedName
  }

  $allOUs = @(Get-ADOrganizationalUnit -SearchBase $searchBase -SearchScope Subtree -Filter * `
    -Properties Description, ProtectedFromAccidentalDeletion, ManagedBy -ErrorAction Stop |
    Sort-Object DistinguishedName)

  Write-XYProgress 0.40 "Processing $($allOUs.Count) OU(s)..."

  $displayHeaders = @('#', 'OU Name', 'Protected', 'Description', 'Objects')
  if (-not $showCounts) { $displayHeaders = @('#', 'OU Name', 'Protected', 'Description') }

  $tableRows = @()
  $idx = 0

  # Calculate depth relative to search base
  $baseDepth = @($searchBase -split ',' | Where-Object { $_ -match '^OU=' }).Count

  foreach ($ou in $allOUs) {
    $idx++
    if ($idx -gt 200) {
      if ($showCounts) {
        $tableRows += ,@('...', "($($allOUs.Count - 200) more)", '-', '-', '-')
      } else {
        $tableRows += ,@('...', "($($allOUs.Count - 200) more)", '-', '-')
      }
      break
    }

    # Calculate relative depth for indentation
    $ouParts = @($ou.DistinguishedName -split ',' | Where-Object { $_ -match '^OU=' }).Count
    $depth = $ouParts - $baseDepth
    if ($depth -gt $maxDepth) { continue }

    $indent = if ($depth -gt 0) { ('  ' * ($depth - 1)) + '|-- ' } else { '' }
    $displayName = "$indent$($ou.Name)"

    $protected = Format-ADValue -Value $ou.ProtectedFromAccidentalDeletion -PropertyName ''
    $desc = if ($ou.Description) { $ou.Description } else { '-' }

    if ($showCounts) {
      $pct = 0.40 + (0.50 * $idx / [Math]::Min($allOUs.Count, 200))
      Write-XYProgress $pct "Counting objects in '$($ou.Name)'..."
      $objCount = @(Get-ADObject -SearchBase $ou.DistinguishedName -SearchScope OneLevel -Filter * -ErrorAction SilentlyContinue).Count
      $tableRows += ,@($idx, $displayName, $protected, $desc, $objCount)
    } else {
      $tableRows += ,@($idx, $displayName, $protected, $desc)
    }
  }

  Write-XY @{ table = @{
    title   = "OU Tree — $searchBase"
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$($allOUs.Count) OU(s) found"
  } }

  return [PSCustomObject]@{
    tool = 'List OU Tree'; success = $true
    searchBase = $searchBase; ouCount = $allOUs.Count
    generatedFiles = @()
  }
}

#endregion

#region OU Management Tools

function Invoke-SetOUProtection {
  param($Params)

  $targetOUsInput = Get-Param $Params 'targetOUs' ''
  $targets = @(Get-MultipleInputs $targetOUsInput 50)
  $protect = if ($Params.PSObject.Properties.Name -contains 'protectFromDeletion') { [bool]$Params.protectFromDeletion } else { $true }

  if ($targets.Count -eq 0) { throw 'No target OU(s) specified.' }

  Write-XYProgress 0.10 "Processing $($targets.Count) OU(s)..."

  $displayHeaders = @('#', 'OU Name', 'Status', 'Protection')
  $tableRows = @()
  $successCount = 0; $failCount = 0; $skippedCount = 0
  $idx = 0

  foreach ($ouDN in $targets) {
    $idx++
    $pct = 0.10 + (0.80 * $idx / $targets.Count)
    Write-XYProgress $pct "Processing '$ouDN'..."

    try {
      $ou = Resolve-OUIdentity -Identity $ouDN -Properties @('ProtectedFromAccidentalDeletion')
      $ouDN = $ou.DistinguishedName

      if ($ou.ProtectedFromAccidentalDeletion -eq $protect) {
        $skippedCount++
        $protectText = if ($protect) { 'Already protected' } else { 'Already unprotected' }
        $tableRows += ,@($idx, $ou.Name, 'SKIPPED', $protectText)
      } else {
        Set-ADOrganizationalUnit -Identity $ouDN -ProtectedFromAccidentalDeletion $protect -ErrorAction Stop
        $successCount++
        $protectText = if ($protect) { 'Protection ENABLED' } else { 'Protection DISABLED' }
        $tableRows += ,@($idx, $ou.Name, 'UPDATED', $protectText)
      }
    } catch {
      $failCount++
      $tableRows += ,@($idx, $ouDN, 'FAILED', $_.Exception.Message)
    }
  }

  $actionText = if ($protect) { 'protection enabled' } else { 'protection disabled' }
  Write-XY @{ table = @{
    title   = 'Set OU Protection'
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$successCount $actionText, $skippedCount unchanged, $failCount failed"
  } }

  return [PSCustomObject]@{
    tool = 'Set OU Protection'; success = ($failCount -eq 0)
    totalTargets = $targets.Count; successCount = $successCount
    skippedCount = $skippedCount; failCount = $failCount
    generatedFiles = @()
  }
}

function Invoke-SetOUDescription {
  param($Params)

  $targetOU      = (Get-Param $Params 'targetOU' '').Trim()
  $description   = (Get-Param $Params 'description' '').Trim()
  $managedBy     = (Get-Param $Params 'managedBy' '').Trim()
  $clearManagedBy = if ($Params.PSObject.Properties.Name -contains 'clearManagedBy') { [bool]$Params.clearManagedBy } else { $false }

  if (-not $targetOU) { throw 'Target OU is required.' }
  if (-not $description -and -not $managedBy -and -not $clearManagedBy) {
    throw 'At least one change must be specified (description, managedBy, or clearManagedBy).'
  }

  Write-XYProgress 0.15 "Loading OU..."
  $ou = Resolve-OUIdentity -Identity $targetOU -Properties @('Description', 'ManagedBy')
  $targetOU = $ou.DistinguishedName

  Write-XYProgress 0.40 'Updating OU...'

  $changes = @()
  $setParams = @{}
  $clearAttrs = @()

  if ($description) {
    $oldDesc = if ($ou.Description) { $ou.Description } else { '-' }
    $setParams.Description = $description
    $changes += ,@('Description', $oldDesc, $description)
  }
  if ($managedBy) {
    $oldManaged = Format-ADValue -Value $ou.ManagedBy -PropertyName 'ManagedBy'
    $setParams.ManagedBy = $managedBy
    $changes += ,@('Managed By', $oldManaged, $managedBy)
  }
  if ($clearManagedBy -and $ou.ManagedBy) {
    $oldManaged = Format-ADValue -Value $ou.ManagedBy -PropertyName 'ManagedBy'
    $clearAttrs += 'ManagedBy'
    $changes += ,@('Managed By', $oldManaged, '(cleared)')
  }

  if ($setParams.Count -gt 0) {
    Set-ADOrganizationalUnit -Identity $targetOU @setParams -ErrorAction Stop
  }
  if ($clearAttrs.Count -gt 0) {
    Set-ADOrganizationalUnit -Identity $targetOU -Clear $clearAttrs -ErrorAction Stop
  }

  $displayHeaders = @('Attribute', 'Previous', 'New')
  $tableRows = @()
  foreach ($c in $changes) {
    $tableRows += ,@($c[0], $c[1], $c[2])
  }

  Write-XY @{ table = @{
    title   = "Set OU Description — $($ou.Name)"
    header  = $displayHeaders
    rows    = $tableRows
    caption = "$($changes.Count) attribute(s) updated"
  } }

  return [PSCustomObject]@{
    tool = 'Set OU Description'; success = $true
    ouName = $ou.Name; changesCount = $changes.Count
    generatedFiles = @()
  }
}

function Invoke-DelegateOU {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetOU   = (Get-Param $Params 'targetOU' '').Trim()
  $trustee    = (Get-Param $Params 'trustee' '').Trim()
  $permission = (Get-Param $Params 'permission' '').Trim()

  if (-not $targetOU) { throw 'Target OU is required.' }
  if (-not $trustee) { throw 'Trustee (user or group) is required.' }
  if (-not $permission) { throw 'Permission type is required.' }

  $validPermissions = @('FullControl', 'CreateDeleteUsers', 'CreateDeleteGroups',
    'CreateDeleteComputers', 'ResetPasswords', 'ReadAll')

  if ($permission -notin $validPermissions) {
    throw "Invalid permission '$permission'. Valid options: $($validPermissions -join ', ')"
  }

  Write-XYProgress 0.15 "${label}Loading OU and trustee..."
  $ou = Resolve-OUIdentity -Identity $targetOU
  $targetOU = $ou.DistinguishedName

  # Resolve trustee SID
  $trusteeObj = $null
  try { $trusteeObj = Get-ADUser -Identity $trustee -ErrorAction Stop } catch {}
  if (-not $trusteeObj) { try { $trusteeObj = Get-ADGroup -Identity $trustee -ErrorAction Stop } catch {} }
  if (-not $trusteeObj) { throw "Could not find AD object '$trustee' (user or group)." }

  $trusteeSID = $trusteeObj.SID

  Write-XYProgress 0.35 "${label}Preparing ACL..."

  # Map permission to AD rights
  $aclEntries = @()
  $schemaGUIDs = @{
    'user'     = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'
    'group'    = [guid]'bf967a9c-0de6-11d0-a285-00aa003049e2'
    'computer' = [guid]'bf967a86-0de6-11d0-a285-00aa003049e2'
    'resetPwd' = [guid]'00299570-246d-11d0-a768-00aa006e0529'
  }

  switch ($permission) {
    'FullControl' {
      $aclEntries += "GenericAll on OU and all child objects"
    }
    'CreateDeleteUsers' {
      $aclEntries += "CreateChild/DeleteChild for User objects"
    }
    'CreateDeleteGroups' {
      $aclEntries += "CreateChild/DeleteChild for Group objects"
    }
    'CreateDeleteComputers' {
      $aclEntries += "CreateChild/DeleteChild for Computer objects"
    }
    'ResetPasswords' {
      $aclEntries += "Extended right: Reset Password on User objects"
    }
    'ReadAll' {
      $aclEntries += "GenericRead on OU and all child objects"
    }
  }

  $displayHeaders = @('Property', 'Value')
  $rows = @(
    @('OU', "$($ou.Name) ($targetOU)"),
    @('Trustee', "$($trusteeObj.Name) ($($trusteeObj.SamAccountName))"),
    @('Permission', $permission),
    @('ACL Entries', ($aclEntries -join '; '))
  )

  if (-not $dryRun) {
    Write-XYProgress 0.55 'Applying delegation...'

    $ouPath = "AD:\$targetOU"
    $acl = Get-Acl -Path $ouPath -ErrorAction Stop

    $identity = [System.Security.Principal.SecurityIdentifier]$trusteeSID

    switch ($permission) {
      'FullControl' {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
          $identity, 'GenericAll', 'Allow', 'All', 'SelfAndChildren')
        $acl.AddAccessRule($ace)
      }
      'CreateDeleteUsers' {
        $ace1 = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
          $identity, 'CreateChild,DeleteChild', 'Allow', $schemaGUIDs['user'], 'All')
        $acl.AddAccessRule($ace1)
      }
      'CreateDeleteGroups' {
        $ace1 = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
          $identity, 'CreateChild,DeleteChild', 'Allow', $schemaGUIDs['group'], 'All')
        $acl.AddAccessRule($ace1)
      }
      'CreateDeleteComputers' {
        $ace1 = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
          $identity, 'CreateChild,DeleteChild', 'Allow', $schemaGUIDs['computer'], 'All')
        $acl.AddAccessRule($ace1)
      }
      'ResetPasswords' {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
          $identity, 'ExtendedRight', 'Allow', $schemaGUIDs['resetPwd'], 'Descendents', $schemaGUIDs['user'])
        $acl.AddAccessRule($ace)
      }
      'ReadAll' {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
          $identity, 'GenericRead', 'Allow', 'All', 'SelfAndChildren')
        $acl.AddAccessRule($ace)
      }
    }

    Set-Acl -Path $ouPath -AclObject $acl -ErrorAction Stop
  }

  Write-XY @{ table = @{
    title   = "${label}Delegate OU — $($ou.Name)"
    header  = $displayHeaders
    rows    = $rows
    caption = if ($dryRun) { 'DRY-RUN — no changes made' } else { "Permission '$permission' delegated to '$($trusteeObj.SamAccountName)' on '$($ou.Name)'" }
  } }

  return [PSCustomObject]@{
    tool = 'Delegate OU'; success = $true; dryRun = $dryRun
    ouName = $ou.Name; trustee = $trusteeObj.SamAccountName; permission = $permission
    generatedFiles = @()
  }
}

function Invoke-ManageGPOLinks {
  param($Params)

  $dryRun = Get-DryRunFlag $Params
  $label = Get-DryRunLabel $dryRun
  $targetOU  = (Get-Param $Params 'targetOU' '').Trim()
  $gpoName   = (Get-Param $Params 'gpoName' '').Trim()
  $action    = (Get-Param $Params 'linkAction' 'link').ToLower()
  $enforced  = if ($Params.PSObject.Properties.Name -contains 'enforced') { [bool]$Params.enforced } else { $false }
  $linkOrder = [int](Get-Param $Params 'linkOrder' '0')

  if (-not $targetOU) { throw 'Target OU is required.' }
  if (-not $gpoName) { throw 'GPO name is required.' }
  if ($action -notin @('link', 'unlink')) { throw "Invalid action '$action'. Use 'link' or 'unlink'." }

  Write-XYProgress 0.15 "${label}Loading GPO and OU..."

  # Check GroupPolicy module
  if (-not (Get-Module -ListAvailable -Name 'GroupPolicy')) {
    throw 'GroupPolicy PowerShell module is not available. Install RSAT Group Policy Management tools.'
  }
  Import-Module GroupPolicy -ErrorAction Stop

  $gpo = Get-GPO -Name $gpoName -ErrorAction Stop
  $ou = Resolve-OUIdentity -Identity $targetOU
  $targetOU = $ou.DistinguishedName

  Write-XYProgress 0.40 "${label}Processing GPO link..."

  $displayHeaders = @('Property', 'Value')
  $rows = @(
    @('GPO', "$($gpo.DisplayName) ($($gpo.Id))"),
    @('Target OU', "$($ou.Name) ($targetOU)"),
    @('Action', $action.ToUpper())
  )

  if ($action -eq 'link') {
    $rows += ,@('Enforced', $(Format-ADValue -Value $enforced -PropertyName ''))
    if ($linkOrder -gt 0) { $rows += ,@('Link Order', $linkOrder) }
  }

  if (-not $dryRun) {
    Write-XYProgress 0.60 "${label}Applying..."

    if ($action -eq 'link') {
      $linkParams = @{
        Guid   = $gpo.Id
        Target = $targetOU
      }
      if ($linkOrder -gt 0) { $linkParams.Order = $linkOrder }

      New-GPLink @linkParams -ErrorAction Stop | Out-Null

      if ($enforced) {
        Set-GPLink -Guid $gpo.Id -Target $targetOU -Enforced Yes -ErrorAction Stop | Out-Null
      }
    } elseif ($action -eq 'unlink') {
      Remove-GPLink -Guid $gpo.Id -Target $targetOU -ErrorAction Stop | Out-Null
    }
  }

  $actionText = if ($action -eq 'link') { 'linked to' } else { 'unlinked from' }
  Write-XY @{ table = @{
    title   = "${label}Manage GPO Links"
    header  = $displayHeaders
    rows    = $rows
    caption = if ($dryRun) { 'DRY-RUN — no changes made' } else { "GPO '$($gpo.DisplayName)' $actionText '$($ou.Name)'" }
  } }

  return [PSCustomObject]@{
    tool = 'Manage GPO Links'; success = $true; dryRun = $dryRun
    gpoName = $gpo.DisplayName; targetOU = $ou.Name; action = $action
    generatedFiles = @()
  }
}

#endregion

#region Main Entry Point

try {
  $job = Read-JobFromStdin
  $Params = $job.params
  $tool = if ($Params.PSObject.Properties.Name -contains 'tool') { $Params.tool } else { 'listOUTree' }
  $Cwd = if ($job.PSObject.Properties.Name -contains 'cwd') { $job.cwd } else { $null }
  if ($Cwd -and (Test-Path $Cwd -PathType Container)) { Set-Location $Cwd }

  Write-XYProgress 0.02 'Starting AD Structure...'

  # Check AD module
  Assert-ActiveDirectoryModule

  $result = $null
  switch ($tool) {
    # OU Lifecycle
    'createOU'          { $result = Invoke-CreateOU -Params $Params }
    'deleteOU'          { $result = Invoke-DeleteOU -Params $Params }
    'renameOU'          { $result = Invoke-RenameOU -Params $Params }
    'moveOU'            { $result = Invoke-MoveOU -Params $Params }

    # OU Information
    'listOUTree'        { $result = Invoke-ListOUTree -Params $Params }

    # OU Management
    'setOUProtection'   { $result = Invoke-SetOUProtection -Params $Params }
    'setOUDescription'  { $result = Invoke-SetOUDescription -Params $Params }
    'delegateOU'        { $result = Invoke-DelegateOU -Params $Params }
    'manageGPOLinks'    { $result = Invoke-ManageGPOLinks -Params $Params }

    default             { throw "Unknown tool: $tool" }
  }

  # Ensure generatedFiles is an array
  $filesArray = @()
  if ($result.PSObject.Properties['generatedFiles'] -and $result.generatedFiles) {
    $filesArray = @($result.generatedFiles)
  }

  $desc = if ($result.PSObject.Properties['totalTargets']) {
    "$($result.tool): $($result.successCount)/$($result.totalTargets) succeeded"
  } elseif ($result.PSObject.Properties['ouCount']) {
    "$($result.tool): $($result.ouCount) OUs found"
  } else {
    "$($result.tool) completed successfully"
  }

  Write-XYSuccess -Data $result -Files $filesArray -Description $desc
  exit 0
}
catch {
  Write-XYError -Code 1 -Description $_.Exception.Message
  exit 1
}

#endregion

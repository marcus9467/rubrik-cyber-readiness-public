<#
.SYNOPSIS
    Rubrik Cyber Readiness collector for PowerShell. Customer-side half of the assessment.

.DESCRIPTION
    Read-only. Issues GraphQL queries against Rubrik Security Cloud (RSC) with a service account and writes
    bundle.json (raw), plus bundle.redacted.json and redaction-map.json when -Redact is set.
    This is the supported collector. The Python collector (collect.py, preflight.py) is deprecated. The assessor
    renders the report from the bundle with python3 -m readiness.cli.

    Runs on Windows PowerShell 5.1 and PowerShell 7+. No modules to install.

.PARAMETER ScopingTemplate
    Write the scoping CSV (scope and workload rows only) to this path and exit. No service account needed.
.PARAMETER From
    With -ScopingTemplate: a completed scoping CSV whose answers are carried into the new template.
.PARAMETER ServiceAccount
    Path to the service account JSON downloaded from RSC (client_id, client_secret, access_token_uri).

.PARAMETER Customer
    Short label used for the output folder and the report. Required unless -Preflight.

.PARAMETER Out
    Output directory. Default: ~/CyberReadiness

.PARAMETER Redact
    Also write bundle.redacted.json (safe to send) and redaction-map.json (keep, do not send).

.PARAMETER Preflight
    Check the role can read what the collection needs. Runs every collector query once with one record per page,
    so it takes minutes on any tenant size. Writes nothing. Exit code 0 if everything was readable, 1 otherwise.

.PARAMETER Full
    With -Preflight: walk every object, as a real collection does. As slow as a collection; also surfaces
    data-dependent errors such as an archive target RSC cannot read.

.EXAMPLE
    ./Invoke-CyberReadiness.ps1 -ServiceAccount ~/.rubrik/assessment.json -Preflight

.EXAMPLE
    ./Invoke-CyberReadiness.ps1 -ServiceAccount ~/.rubrik/assessment.json -Customer ACME -Redact
#>
[CmdletBinding(DefaultParameterSetName = 'Collect')]
param(
    [Parameter(Position = 0)][Alias('Sa')][string]$ServiceAccount,
    [Parameter(ParameterSetName = 'Collect', Mandatory)][string]$Customer,
    [Parameter(ParameterSetName = 'Collect')][string]$Out = (Join-Path $HOME 'CyberReadiness'),
    [Parameter(ParameterSetName = 'Collect')][switch]$Redact,
    [Parameter(ParameterSetName = 'Scoping', Mandatory)][string]$ScopingTemplate,
    [Parameter(ParameterSetName = 'Scoping')][string]$From,
    [Parameter(ParameterSetName = 'Preflight', Mandatory)][switch]$Preflight,
    [Parameter(ParameterSetName = 'Preflight')][switch]$Full,
    # Dot-source with -Load to get the functions without a mandatory parameter prompt (the tests do this).
    [Parameter(ParameterSetName = 'Load', Mandatory)][switch]$Load
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

# ---------------------------------------------------------------------------------------------------------------
# Small helpers. The bundle mixes API objects (PSCustomObject) and our own ordered dictionaries, so property
# access goes through these.
# ---------------------------------------------------------------------------------------------------------------

function Get-Prop($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $null }
    # Plain assignments, not `$v = if {...}`: an if-expression unrolls a one-element array into its element.
    # Redaction relies on `-is [Array]` to find service accounts, IdPs and roles, and a customer with a single
    # one of them would otherwise be left unredacted.
    if ($Obj -is [System.Collections.IDictionary]) { $v = $Obj[$Name] } else { $v = $Obj.$Name }
    # Same for the return: function output is unrolled, so wrap arrays to hand them back intact.
    if ($v -is [System.Array]) { return , $v }
    return $v
}

function Test-Prop($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $false }
    if ($Obj -is [System.Collections.IDictionary]) { return $Obj.Contains($Name) }
    return [bool]($Obj.PSObject.Properties.Name -contains $Name)
}

function Set-Prop($Obj, [string]$Name, $Value) {
    if ($Obj -is [System.Collections.IDictionary]) { $Obj[$Name] = $Value }
    else { Add-Member -InputObject $Obj -NotePropertyName $Name -NotePropertyValue $Value -Force }
}

function Remove-Prop($Obj, [string]$Name) {
    if ($Obj -is [System.Collections.IDictionary]) { $Obj.Remove($Name) }
    else { [void]$Obj.PSObject.Properties.Remove($Name) }
}

function Get-PropNames($Obj) {
    if ($Obj -is [System.Collections.IDictionary]) { return @($Obj.Keys) }
    return @($Obj.PSObject.Properties.Name)
}

function Test-IsMap($Obj) {
    return ($Obj -is [System.Collections.IDictionary]) -or ($Obj -is [System.Management.Automation.PSCustomObject])
}

# Python truthiness for a list: null and empty are false.
function Test-Any($List) { return ($null -ne $List) -and (@($List).Count -gt 0) }

# Python `value is True` / `is False`: a real boolean only. null (unknown) matches neither.
function Test-Is($Value, [bool]$Want) { return ($Value -is [bool]) -and ($Value -eq $Want) }

function Get-List($Value) { if ($null -eq $Value) { return @() } else { return @($Value) } }

function Get-Str($Value) { if ($null -eq $Value) { return '' } else { return [string]$Value } }

# {key, count} rows, most common first, ties in first-seen order (Python Counter.most_common).
function Get-Tally($Keys, [int]$Top = 0) {
    $counts = [ordered]@{}
    foreach ($k in $Keys) {
        $ks = if ($null -eq $k) { '' } else { [string]$k }
        $counts[$ks] = 1 + [int]$counts[$ks]
    }
    $i = 0
    $rows = foreach ($k in $counts.Keys) { [pscustomobject]@{ key = $k; count = $counts[$k]; i = $i++ } }
    $sorted = @($rows | Sort-Object -Property @{ Expression = 'count'; Descending = $true }, @{ Expression = 'i' })
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $sorted) {
        if ($Top -gt 0 -and $out.Count -ge $Top) { break }
        $out.Add([ordered]@{ key = $r.key; count = $r.count })
    }
    return , $out.ToArray()
}

function Get-SortedOrdinal($Items) {
    $arr = [string[]]@($Items | Where-Object { $null -ne $_ } | Select-Object -Unique)
    [Array]::Sort($arr, [StringComparer]::Ordinal)
    return , $arr
}

function Get-Sum($Items) {
    $t = 0
    foreach ($i in $Items) { if ($null -ne $i) { $t += $i } }
    return $t
}

function Get-IsoUtc([datetime]$When) {
    return $When.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'.000Z'", [Globalization.CultureInfo]::InvariantCulture)
}

# Windows PowerShell and PowerShell 7 both turn ISO timestamps into DateTime objects when parsing JSON, which then
# re-serialize in a different shape. Prefix them with a marker on the way in and strip it on the way out so every
# timestamp stays the exact string RSC returned.
$script:DateMark = '~~'
$script:IsoDateRe = [regex]'"(\d{4}-\d{2}-\d{2}T[0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)"'

# Windows PowerShell 5.1 escapes the apostrophe as '; put it back so the JSON matches the Python bundle.
# Any ConvertTo-Json output that is later embedded in the bundle must go through this first. An error string
# serialized on its own and then nested gets its backslash doubled, and stripping only ' from that leaves an
# invalid \' escape (customer bundle, 2026-12-03).
function Repair-Apostrophe([string]$Text) {
    $escaped = [string][char]92 + 'u0027'
    return $Text.Replace($escaped, [string][char]39)
}

function ConvertTo-BundleJson($Object) {
    return Repair-Apostrophe (ConvertTo-Json -InputObject $Object -Depth 100)
}

function Remove-DateMark([string]$Text) { return $Text.Replace('"' + $script:DateMark, '"') }

function Write-Utf8([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

function Resolve-UserPath([string]$Path) {
    if ($Path -eq '~') { return $HOME }
    if ($Path.StartsWith('~/') -or $Path.StartsWith('~\')) { return Join-Path $HOME $Path.Substring(2) }
    return $Path
}

# ---------------------------------------------------------------------------------------------------------------
# RSC client: service account auth, retries, auto-pagination. GraphQL queries only. There are no mutations here.
# ---------------------------------------------------------------------------------------------------------------

function Send-Http([string]$Uri, $Body, [string]$ContentType, [hashtable]$Headers) {
    $params = @{ Uri = $Uri; Method = 'POST'; UseBasicParsing = $true; TimeoutSec = 120 }
    if ($ContentType) { $params.ContentType = $ContentType }
    if ($Headers) { $params.Headers = $Headers }
    if ($null -ne $Body) { $params.Body = $Body }
    try {
        $r = Invoke-WebRequest @params
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Text = [string]$r.Content }
    }
    catch {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw }
        $text = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $text = $_.ErrorDetails.Message }
        elseif ($resp.GetResponseStream) {
            try { $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd() } catch { }
        }
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; Text = $text }
    }
}

function Connect-Rsc([string]$SaPath) {
    $sa = Get-Content -Raw -LiteralPath (Resolve-UserPath $SaPath) | ConvertFrom-Json
    $client = @{
        ClientId = $sa.client_id; ClientSecret = $sa.client_secret; TokenUrl = $sa.access_token_uri
        GqlUrl   = ([string]$sa.access_token_uri).Replace('/api/client_token', '/api/graphql')
        Token    = $null; Expiry = [datetime]::MinValue; Probe = $false
    }
    Update-RscToken $client
    return $client
}

function Update-RscToken($Client) {
    $form = 'grant_type=client_credentials&client_id={0}&client_secret={1}' -f
        [uri]::EscapeDataString($Client.ClientId), [uri]::EscapeDataString($Client.ClientSecret)
    $r = Send-Http $Client.TokenUrl $form 'application/x-www-form-urlencoded' $null
    if ($r.Status -ne 200) {
        $snippet = $r.Text.Substring(0, [Math]::Min(200, $r.Text.Length))
        throw "Auth failed ($($r.Status)): $snippet"
    }
    $body = $r.Text | ConvertFrom-Json
    $ttl = if ($body.expires_in) { [int]$body.expires_in } else { 3600 }
    $Client.Token = $body.access_token
    $Client.Expiry = (Get-Date).AddSeconds($ttl - 60)
}

$script:FirstArgRe = [regex]'\bfirst:\s*\d+'

# 2, 4, 8, 16 seconds, capped at 30. A slow page on a large tenant needs room to recover.
function Get-Backoff([int]$Attempt) { return [Math]::Min([Math]::Pow(2, $Attempt + 1), 30) }

# By default partial data wins over field errors. -Strict (preflight) throws on any error, so a denied nested field is
# named instead of coming back as null.
function Invoke-RscQuery($Client, [string]$Gql, $Variables = @{}, [int]$Retries = 5, [switch]$Strict) {
    if ((Get-Date) -gt $Client.Expiry) { Update-RscToken $Client }
    if ($Client.Probe) {
        # Preflight asks the same question with one record per page: a denied field fails the same way.
        $Gql = $script:FirstArgRe.Replace($Gql, 'first: 1')
        if ($Variables -is [System.Collections.IDictionary] -and $Variables.Contains('first')) {
            $v = @{}; foreach ($k in $Variables.Keys) { $v[$k] = $Variables[$k] }; $v['first'] = 1; $Variables = $v
        }
    }
    $payload = ConvertTo-Json -InputObject ([ordered]@{ query = $Gql; variables = $Variables }) -Depth 20
    $bytes = [Text.Encoding]::UTF8.GetBytes($payload)
    $headers = @{ Authorization = "Bearer $($Client.Token)" }
    for ($attempt = 0; $attempt -lt $Retries; $attempt++) {
        # Timeouts and connection errors have no response, so Send-Http throws. Retry them like 429 and 5xx.
        try { $r = Send-Http $Client.GqlUrl $bytes 'application/json' $headers }
        catch {
            if ($attempt -lt $Retries - 1) { Start-Sleep -Seconds (Get-Backoff $attempt); continue }
            throw "request failed after $Retries attempts: $($_.Exception.Message)"
        }
        if (@(429, 502, 503, 504) -contains $r.Status -and $attempt -lt $Retries - 1) {
            Start-Sleep -Seconds (Get-Backoff $attempt); continue
        }
        if ($r.Status -ne 200) {
            throw "HTTP $($r.Status): $($r.Text.Substring(0, [Math]::Min(300, $r.Text.Length)))"
        }
        $marked = $script:IsoDateRe.Replace($r.Text, '"' + $script:DateMark + '$1"')
        $body = $marked | ConvertFrom-Json
        if ($body.errors -and ($Strict -or -not $body.data)) {
            $e = Repair-Apostrophe (ConvertTo-Json -InputObject $body.errors -Depth 20 -Compress)
            throw $e.Substring(0, [Math]::Min(500, $e.Length))
        }
        if ($null -eq $body.data) { return [pscustomobject]@{} }
        return $body.data
    }
    throw 'retries exhausted'
}

# Walks a connection. $Gql must declare $after and select pageInfo. $Path is the dotted route, e.g. 'slaDomains'.
function Invoke-RscPaginate($Client, [string]$Gql, [string]$Path, $Variables = @{}) {
    $nodes = New-Object System.Collections.Generic.List[object]
    $after = $null
    $pages = 0
    while ($true) {
        $vars = @{}
        foreach ($k in $Variables.Keys) { $vars[$k] = $Variables[$k] }
        $vars['after'] = $after
        $conn = Invoke-RscQuery $Client $Gql $vars
        foreach ($key in $Path.Split('.')) { $conn = $conn.$key }
        if ($null -eq $conn) { throw "no connection at '$Path' in the response" }
        foreach ($n in @($conn.nodes)) { if ($null -ne $n) { $nodes.Add($n) } }
        $pages++
        if ($pages % 10 -eq 0) {
            $of = if ($conn.count) { " of $($conn.count)" } else { '' }
            Write-Host "  ${Path}: $($nodes.Count)$of records, $pages pages"
        }
        if ($Client.Probe -or -not $conn.pageInfo.hasNextPage) { return , $nodes.ToArray() }
        $after = $conn.pageInfo.endCursor
    }
}

# ---------------------------------------------------------------------------------------------------------------
# RBAC permission summary (port of rbac.summarize_permissions).
# ---------------------------------------------------------------------------------------------------------------

function Get-PermissionSummary($Perms) {
    $ops = New-Object System.Collections.Generic.HashSet[string]
    $global = $false
    foreach ($p in (Get-List $Perms)) {
        if ($null -ne $p.operation) { [void]$ops.Add([string]$p.operation) }
        foreach ($h in (Get-List $p.objectsForHierarchyTypes)) {
            foreach ($oid in (Get-List $h.objectIds)) {
                if ($oid -eq 'GlobalResource' -or ([string]$oid).EndsWith('_ROOT')) { $global = $true }
            }
        }
    }
    return @{ operations = (Get-SortedOrdinal $ops); globalScope = $global }
}

# ---------------------------------------------------------------------------------------------------------------
# Collectors. Each takes the client and returns the section for bundle.data.<name>.
# ---------------------------------------------------------------------------------------------------------------

function Get-RcIdentity($Client) {
    $q = @'
query Users($after: String) {
  usersInCurrentAndDescendantOrganization(
    after: $after
    filter: {emailFilter: "", lockoutStateFilter: ALL, hiddenStateFilter: NOT_HIDDEN}
    shouldIncludeUserWithoutRole: true
  ) {
    count
    nodes {
      id email domain status isAccountOwner lastLogin
      totpStatus { isEnabled isEnforced isEnforcedUserLevel isSupported mfaStatus }
      roles { id name isReadOnly isOrgAdmin }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    return [ordered]@{ users = (Invoke-RscPaginate $Client $q 'usersInCurrentAndDescendantOrganization') }
}

function Get-RcMfa($Client) {
    $q = @'
query Mfa {
  mfaSetting {
    isTotpEnforcedGlobal isTotpGlobalEnforceLocked isTotpMandatory
    mandatoryTotpEnforcementDate mfaRememberHours totpReminderHours
  }
}
'@
    return (Invoke-RscQuery $Client $q).mfaSetting
}

function Get-RcQuorum($Client) {
    $orgsQ = 'query { currentUser { allOrgs { id name } } }'
    $cfgQ = @'
query Tpr($orgId: String!) {
  tprConfiguration(orgId: $orgId) {
    isTprEnabled staticQuorumRequirement requestTimeoutHours
    executionMaxTimeoutHours reminderHours
  }
}
'@
    $polQ = @'
query Policies($after: String) {
  customTprPolicies(after: $after) {
    count
    nodes {
      policyId policyName orgId orgName quorumRequirement
      numberOfObjectTypes numberOfProtectableObjects
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    # A service account can return an empty allOrgs, so also take org ids from the policies.
    $orgs = [ordered]@{}
    foreach ($o in (Get-List (Invoke-RscQuery $Client $orgsQ).currentUser.allOrgs)) { $orgs[[string]$o.id] = $o.name }
    $policies = Invoke-RscPaginate $Client $polQ 'customTprPolicies'
    foreach ($p in $policies) { if (-not $orgs.Contains([string]$p.orgId)) { $orgs[[string]$p.orgId] = $p.orgName } }
    $config = [ordered]@{}
    foreach ($oid in @($orgs.Keys)) {
        $config[$oid] = (Invoke-RscQuery $Client $cfgQ @{ orgId = $oid }).tprConfiguration
    }
    return [ordered]@{ orgs = $orgs; config = $config; policies = $policies }
}

function Get-RcSla($Client) {
    $q = @'
query Slas($after: String) {
  slaDomains(after: $after, first: 200, shouldShowProtectedObjectCount: true) {
    count
    nodes {
      id name
      ... on GlobalSlaReply {
        isRetentionLockedSla retentionLockMode protectedObjectCount objectTypes
        isDefault isArchived
        archivalSpecs { isComplianceImmutabilityEnabled threshold thresholdUnit }
        replicationSpecsV2 { retentionDuration { duration unit } }
        baseFrequency { duration unit }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    # Invoke-RscPaginate returns its array with the unary comma; a List keeps later additions flat.
    $slas = [System.Collections.Generic.List[object]]::new()
    foreach ($s in (Invoke-RscPaginate $Client $q 'slaDomains')) { $slas.Add($s) }
    # NAS Cloud Direct, as in collectors/sla.py: ask for NCD SLAs by type, then by id for any a share still points
    # at. An id RSC refuses to show (not authorized) or cannot find is named, never dropped silently.
    $known = @{}; foreach ($s in $slas) { if ($s.id) { $known[[string]$s.id] = $true } }
    $errs = [System.Collections.Generic.List[string]]::new()
    $ncdQ = $q.Replace('query Slas($after: String)', 'query NcdSlas($after: String)').Replace(
        'shouldShowProtectedObjectCount: true)',
        'shouldShowProtectedObjectCount: true, filter: [{field: OBJECT_TYPE, objectTypeList: [NCD_OBJECT_TYPE]}])')
    try {
        foreach ($s in (Invoke-RscPaginate $Client $ncdQ 'slaDomains')) {
            if ($s.id -and -not $known.ContainsKey([string]$s.id)) { $known[[string]$s.id] = $true; $slas.Add($s) }
        }
    } catch { $errs.Add("ncd slas: $(([string]$_.Exception.Message).Substring(0, [Math]::Min(150, ([string]$_.Exception.Message).Length)))") }
    $shareQ = @'
query NcdShareSlas($after: String) {
  cloudDirectNasShares(after: $after, first: 500) {
    count
    nodes { effectiveSlaDomain { id name } ncdPolicyName policyName }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $pseudo = @('UNPROTECTED', 'DO_NOT_PROTECT', 'INHERIT')
    $referenced = [ordered]@{}; $policies = [System.Collections.Generic.SortedSet[string]]::new()
    try {
        foreach ($n in (Invoke-RscPaginate $Client $shareQ 'cloudDirectNasShares')) {
            $e = $n.effectiveSlaDomain
            if ($e -and $e.id -and ($pseudo -notcontains [string]$e.id)) { $referenced[[string]$e.id] = $e.name }
            foreach ($p in @($n.ncdPolicyName, $n.policyName)) {
                if ($p -and ($pseudo -notcontains [string]$p)) { [void]$policies.Add([string]$p) }
            }
        }
    } catch { $errs.Add("ncd shares: $(([string]$_.Exception.Message).Substring(0, [Math]::Min(150, ([string]$_.Exception.Message).Length)))") }
    $fields = $q.Substring($q.IndexOf('      id name'), $q.IndexOf('    pageInfo') - $q.IndexOf('      id name')).TrimEnd()
    $fields = $fields.Substring(0, $fields.LastIndexOf('}')).TrimEnd()
    $byIdQ = "query SlaById(`$id: UUID!) {`n  slaDomain(id: `$id) {`n$fields`n  }`n}"
    $unreadable = [System.Collections.Generic.List[string]]::new()
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($sid in @($referenced.Keys)) {
        if ($known.ContainsKey($sid)) { continue }
        $nm = $referenced[$sid]; if (-not $nm) { $nm = $sid }
        $s = $null
        try { $s = (Invoke-RscQuery $Client $byIdQ @{ id = $sid } -Strict).slaDomain }
        catch {
            # Not authorized even for an admin role on a lab tenant: the SLA exists, its settings are unknown.
            if ("$($_.Exception.Message)" -match 'authoriz') { $unreadable.Add([string]$nm) } else { $missing.Add([string]$nm) }
            continue
        }
        if ($s -and $s.id) { $known[[string]$s.id] = $true; $slas.Add($s) } else { $missing.Add([string]$nm) }
    }
    $ncd = [ordered]@{
        referenced  = $referenced.Count
        resolved    = $referenced.Count - $unreadable.Count - $missing.Count
        unreadable  = @($unreadable | Sort-Object)
        notFound    = @($missing | Sort-Object)
        policyNames = @($policies)
    }
    # Skip the pseudo-SLAs RSC returns for unprotected / do-not-protect, they have no config.
    $real = @($slas | Where-Object { (Test-Prop $_ 'isRetentionLockedSla') -and -not $_.isArchived })
    $locked = @($real | Where-Object { $_.isRetentionLockedSla })
    $inUse = @($real | Where-Object { $_.protectedObjectCount -gt 0 })
    $out = [ordered]@{
        total                = $real.Count
        retentionLocked      = $locked.Count
        inUse                = $inUse.Count
        inUseLocked          = @($inUse | Where-Object { $_.isRetentionLockedSla }).Count
        objectsOnLockedSlas  = Get-Sum ($locked | ForEach-Object { $_.protectedObjectCount })
        objectsOnAnySla      = Get-Sum ($real | ForEach-Object { $_.protectedObjectCount })
        withArchival         = @($real | Where-Object { Test-Any $_.archivalSpecs }).Count
        withImmutableArchival = @($real | Where-Object {
                @(Get-List $_.archivalSpecs | Where-Object { $_.isComplianceImmutabilityEnabled }).Count -gt 0
            }).Count
        withReplication      = @($real | Where-Object { Test-Any $_.replicationSpecsV2 }).Count
        lockModes            = Get-Tally ($real | ForEach-Object { $_.retentionLockMode })
        slas                 = $real
        ncd                  = $ncd
    }
    if ($errs.Count) { $out['errors'] = @($errs) }
    return $out
}

function Get-RcAccess($Client) {
    $queries = [ordered]@{
        ipAllowlist       = @('query { ipWhitelist { enabled mode ipCidrs } }', 'ipWhitelist')
        lockout           = @(@'
query { lockoutConfig {
  isBruteForceLockoutEnabled loginAttemptsLimit isAutoUnlockFeatureEnabled
  accountAutoUnlockDurationInMins
  inactiveLockoutConfig { isInactiveLockoutEnabled inactivityDaysLimit }
} }
'@, 'lockoutConfig')
        session           = @(@'
query { userSessionManagementConfig { config {
  isInactivityTimeoutEnabled inactivityTimeoutInSeconds sessionTimeoutInSeconds
  isConcurrentSessionLimitationEnabled maxConcurrentSessions isGlobalPolicyEnforced
} } }
'@, 'userSessionManagementConfig.config')
        passwordPolicy    = @(@'
query { passwordComplexityPolicy {
  lengthPolicy { defaultValue isActive minValue }
  uppercasePolicy { defaultValue isActive }
  lowercasePolicy { defaultValue isActive }
  numericPolicy { defaultValue isActive }
  specialCharsPolicy { defaultValue isActive }
  passwordExpirationPolicy { defaultValue isActive }
  passwordReusePolicy { defaultValue isActive }
  leakedDetectionPolicy { isActive }
} }
'@, 'passwordComplexityPolicy')
        # A boolean, not allCurrentOrgIdentityProviders: the full provider record includes fields that need the
        # "Manage LDAP and SSO" permission (MANAGE_AUTH_DOMAIN), and rule A-3 only asks whether any exists.
        hasIdp            = @('query { hasIdpConfigured }', 'hasIdpConfigured')
        serviceAccounts   = @('query { serviceAccounts { nodes { name clientId lastLogin roles { name } } } }',
            'serviceAccounts.nodes')
    }
    $rolesQ = @'
query Roles($after: String) {
  getAllRolesInOrgConnection(after: $after, first: 200) {
    count
    nodes { id name description isReadOnly isOrgAdmin }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    # Same query plus each role's effective permissions (operation + object scope).
    $rolesPermsQ = @'
query Roles($after: String) {
  getAllRolesInOrgConnection(after: $after, first: 200) {
    count
    nodes {
      id name description isReadOnly isOrgAdmin
      effectivePermissions { operation objectsForHierarchyTypes { snappableType objectIds } }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $groupsQ = @'
query Groups($after: String) {
  groupsInCurrentAndDescendantOrganization(after: $after, first: 100, shouldIncludeGroupsWithoutRole: true) {
    count
    nodes { groupId groupName domainName roles { id name } users { id domain } }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $out = [ordered]@{}
    foreach ($key in $queries.Keys) {
        try {
            $node = Invoke-RscQuery $Client $queries[$key][0]
            foreach ($seg in $queries[$key][1].Split('.')) { $node = $node.$seg }
            $out[$key] = $node
        }
        catch { $out[$key] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    }
    try {
        $roles = Invoke-RscPaginate $Client $rolesPermsQ 'getAllRolesInOrgConnection'
        $out['roles'] = @(foreach ($r in $roles) {
                $rec = [ordered]@{}
                foreach ($n in (Get-PropNames $r)) { if ($n -ne 'effectivePermissions') { $rec[$n] = $r.$n } }
                $sum = Get-PermissionSummary $r.effectivePermissions
                $rec['operations'] = $sum.operations
                $rec['globalScope'] = $sum.globalScope
                $rec
            })
    }
    catch {
        # Permissions unreadable: fall back to names only (scoring then uses the built-in name floor).
        $permErr = Get-Short $_.Exception.Message
        try { $out['roles'] = Invoke-RscPaginate $Client $rolesQ 'getAllRolesInOrgConnection' }
        catch { $out['roles'] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
        $out['rolePermissions'] = [ordered]@{ error = $permErr }
    }
    try {
        $groups = Invoke-RscPaginate $Client $groupsQ 'groupsInCurrentAndDescendantOrganization'
        $out['ssoGroups'] = @(foreach ($g in $groups) {
                [ordered]@{
                    groupId    = $g.groupId; groupName = $g.groupName; domainName = $g.domainName
                    roles      = @(foreach ($r in (Get-List $g.roles)) { [ordered]@{ id = $r.id; name = $r.name } })
                    userCount  = (Get-List $g.users).Count
                }
            })
    }
    catch { $out['ssoGroups'] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    return $out
}

function Get-RcClusters($Client) {
    $q = @'
query Clusters($after: String) {
  clusterConnection(after: $after, first: 200) {
    count
    nodes {
      id name version type productType status isHealthy
      encryptionEnabled isAirGapped isTprEnabled isClusterRemovalTprEnabled
      isTunnelEnabled eosStatus eosDate estimatedRunway cyberEventLockdownMode
      lastConnectionTime
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $nodes = Invoke-RscPaginate $Client $q 'clusterConnection'
    $flag = { param($key, $want) @($nodes | Where-Object { Test-Is $_.$key $want }).Count }
    $unknown = { param($key) @($nodes | Where-Object { $null -eq $_.$key }).Count }
    return [ordered]@{
        total                    = $nodes.Count
        connected                = @($nodes | Where-Object { $_.status -eq 'Connected' }).Count
        unhealthy                = & $flag 'isHealthy' $false
        encryptionOff            = & $flag 'encryptionEnabled' $false
        airGapped                = & $flag 'isAirGapped' $true
        # null means RSC did not report it (unknown), which is not the same as off.
        tprOff                   = & $flag 'isTprEnabled' $false
        tprUnknown               = & $unknown 'isTprEnabled'
        clusterRemovalTprOff     = & $flag 'isClusterRemovalTprEnabled' $false
        clusterRemovalTprUnknown = & $unknown 'isClusterRemovalTprEnabled'
        supportTunnelOpen        = & $flag 'isTunnelEnabled' $true
        versions                 = Get-SortedOrdinal ($nodes | ForEach-Object { $_.version } | Where-Object { $_ })
        clusters                 = $nodes
    }
}

function Get-RcThreat($Client) {
    $rootTypes = 'CDM_CLUSTER', 'AWS_NATIVE_ACCOUNT', 'AZURE_NATIVE_SUBSCRIPTION',
    'GCP_NATIVE_PROJECT', 'M365_SUBSCRIPTION', 'CLOUD_DIRECT_CLUSTER'
    # allEnablementItems requires a root object type; query each one separately.
    $enableQ = @'
query Enablement($type: ThreatHuntRootObjectType!) {
  threatAnalyticsEnablement {
    allEnablementItems(type: $type) {
      id name isHealthy threatMonitoringEnabled dataThreatAnalyticsEnabled isYaraProcessingEnabled
    }
  }
}
'@
    $statsQ = @'
query Stats($begin: DateTime!) {
  threatMonitoringObjectEnablementStats(beginTime: $begin) { enabledObjects supportedObjects }
}
'@
    # allEnablementItems(type: CDM_CLUSTER) always returns []. The per-cluster flag is Cluster.lambdaConfig, which is
    # null for a cluster RSC cannot reach. Keep in step with collectors/threat.py cdm_root.
    $cdmQ = @'
query CdmThreat($after: String) {
  clusterConnection(after: $after, first: 200) {
    nodes {
      id name status isHealthy productType
      lambdaConfig {
        isThreatMonitoringEnabled isThreatMonitoringEnabledForActiveDirectory
        isSmartScanningEnabled enableThreatMonitoringFullScan orionYaraRemoteProcessingEnabled
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $out = [ordered]@{ roots = [ordered]@{} }
    foreach ($t in $rootTypes) {
        if ($t -eq 'CDM_CLUSTER') {
            try {
                # Do not pipe Invoke-RscPaginate: it returns the array wrapped, so a pipe sees one item.
                $all = Invoke-RscPaginate $Client $cdmQ 'clusterConnection'
                $nodes = @($all | Where-Object { $_.productType -eq 'CDM' })
                $items = @(); $notAssessed = @()
                foreach ($c in $nodes) {
                    $cfg = $c.lambdaConfig
                    if ($null -eq $cfg) {
                        $notAssessed += [ordered]@{ id = $c.id; name = $c.name; status = $c.status }
                        continue
                    }
                    $items += [ordered]@{
                        id = $c.id; name = $c.name; isHealthy = [bool]$c.isHealthy
                        threatMonitoringEnabled    = [bool]$cfg.isThreatMonitoringEnabled
                        # $null = not observable for CDM: GetLambdaConfigReply has no Data Threat Analytics flag.
                        dataThreatAnalyticsEnabled = $null
                        isYaraProcessingEnabled    = [bool]$cfg.orionYaraRemoteProcessingEnabled
                        activeDirectoryEnabled     = [bool]$cfg.isThreatMonitoringEnabledForActiveDirectory
                        smartScanningEnabled       = [bool]$cfg.isSmartScanningEnabled
                        fullScanEnabled            = [bool]$cfg.enableThreatMonitoringFullScan
                    }
                }
                $out.roots[$t] = [ordered]@{
                    total                      = $items.Count
                    threatMonitoringEnabled    = @($items | Where-Object { $_.threatMonitoringEnabled }).Count
                    dataThreatAnalyticsEnabled = $null
                    unhealthy                 = @($items | Where-Object { -not $_.isHealthy }).Count
                    activeDirectoryEnabled     = @($items | Where-Object { $_.activeDirectoryEnabled }).Count
                    smartScanningEnabled       = @($items | Where-Object { $_.smartScanningEnabled }).Count
                    notAssessed                = $notAssessed
                    items                      = $items
                }
            }
            catch { $out.roots[$t] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
            continue
        }
        try {
            $items = @(Get-List (Invoke-RscQuery $Client $enableQ @{ type = $t }).threatAnalyticsEnablement.allEnablementItems)
            $out.roots[$t] = [ordered]@{
                total                      = $items.Count
                threatMonitoringEnabled    = @($items | Where-Object { $_.threatMonitoringEnabled }).Count
                dataThreatAnalyticsEnabled = @($items | Where-Object { $_.dataThreatAnalyticsEnabled }).Count
                unhealthy                  = @($items | Where-Object { -not $_.isHealthy }).Count
                items                      = $items
            }
        }
        catch { $out.roots[$t] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    }
    try {
        $begin = Get-IsoUtc ((Get-Date).AddDays(-30))
        $out['objects'] = (Invoke-RscQuery $Client $statsQ @{ begin = $begin }).threatMonitoringObjectEnablementStats
    }
    catch { $out['objects'] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    # Objects Threat Monitoring has scanned. The buckets sum to the whole object universe, so unscanned is part of it.
    try {
        $scanQ = 'query ThreatScan($b: DateTime!) { threatMonitoringObjects(beginTime: $b) { objectsWithThreats objectsWithoutThreats unscannedObjects } }'
        $begin = Get-IsoUtc ((Get-Date).AddDays(-30))
        $s = (Invoke-RscQuery $Client $scanQ @{ b = $begin }).threatMonitoringObjects
        $out['scan'] = [ordered]@{
            withThreats    = [long]$s.objectsWithThreats
            withoutThreats = [long]$s.objectsWithoutThreats
            unscanned      = [long]$s.unscannedObjects
            windowDays     = 30
        }
    }
    catch { $out['scan'] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    return $out
}

function Get-Short([string]$Text) { return $Text.Substring(0, [Math]::Min(300, $Text.Length)) }

# Keep in step with capabilities.HUNT_WINDOW_DAYS.
$script:HuntWindowDays = 90

# threatHunts ignores `first` and a hunt that has not started has a null startTime. So ask for counts only where
# rows are not needed, and take the latest start as the max of the non-null values instead of trusting the order.
function Get-RcHunts($Client, [datetime]$Now = (Get-Date)) {
    $totalQ = 'query { threatHunts { count } }'
    $rowsQ = 'query($begin: DateTime) { threatHunts(beginTime: $begin) { count nodes { startTime } } }'
    $begin = Get-IsoUtc ($Now.AddDays(-$script:HuntWindowDays))
    if ($Client.Probe) {
        # The all-time count is 90s on a tenant with ~5k hunts (RSC counts them all; first: is ignored). The windowed
        # query reads the same type and fields in about 2s, so the probe asks only that.
        $recent = (Invoke-RscQuery $Client $rowsQ @{ begin = $begin }).threatHunts
        return [ordered]@{ total = $null; last90 = $recent.count; latest = $null }
    }
    $total = (Invoke-RscQuery $Client $totalQ).threatHunts.count
    if (-not $total) { return [ordered]@{ total = 0; last90 = 0; latest = $null } }
    $recent = (Invoke-RscQuery $Client $rowsQ @{ begin = $begin }).threatHunts
    $starts = @(Get-List $recent.nodes | ForEach-Object { $_.startTime } | Where-Object { $_ })
    if ($starts.Count) {
        return [ordered]@{ total = $total; last90 = $recent.count; latest = (Get-MaxOrdinal $starts) }
    }
    # Nothing recent. Only now fetch every row, to date the last hunt that did run.
    $all = (Invoke-RscQuery $Client $rowsQ @{ begin = $null }).threatHunts.nodes
    $starts = @(Get-List $all | ForEach-Object { $_.startTime } | Where-Object { $_ })
    $latest = if ($starts.Count) { Get-MaxOrdinal $starts } else { $null }
    return [ordered]@{ total = $total; last90 = 0; latest = $latest }
}

function Get-MaxOrdinal($Strings) {
    $best = $null
    foreach ($s in $Strings) { if ($null -eq $best -or [string]::CompareOrdinal($s, $best) -gt 0) { $best = $s } }
    return $best
}

# The lab returns lastFailedErrorInfo {statusCode: 0} for a webhook with no error, so require a real code or message.
function Test-WebhookFailed($Hook) {
    $e = $Hook.lastFailedErrorInfo
    if ($null -eq $e) { return $false }
    return [bool]$e.errorMessage -or ([int]$e.statusCode -gt 0)
}

function Get-RcWebhookRouting($Client) {
    $q = @'
query {
  allWebhooksV2 {
    status
    subscriptionType {
      eventSubscription {
        isSubscribedToAllEvents eventTypes severities
        templateInfo { templateId customTemplate }
      }
    }
  }
}
'@
    $tplQ = 'query($t: TemplateRecordType!) { allWebhookMessageTemplates(input: {recordType: $t}) { id msgType templateData } }'
    $hooks = Get-List (Invoke-RscQuery $Client $q).allWebhooksV2
    $templates = @{}
    foreach ($kind in 'DEFAULT', 'CUSTOM') {
        try {
            foreach ($t in (Get-List (Invoke-RscQuery $Client $tplQ @{ t = $kind }).allWebhookMessageTemplates)) {
                $templates[[string]$t.id] = if ($t.templateData) { [string]$t.templateData } else { '' }
            }
        }
        catch { }  # templates unreadable: webhooks that point at them are counted as unknown below
    }
    $event = @()
    foreach ($h in $hooks) {
        if ((Get-Str $h.status).ToUpper() -ne 'ENABLED') { continue }
        $es = $h.subscriptionType.eventSubscription
        if ($null -ne $es -and ($es.isSubscribedToAllEvents -or (Test-Any $es.eventTypes))) { $event += , $es }
    }
    $out = [ordered]@{ eventWebhooks = $event.Count; criticalOnly = 0; templateChecked = 0; withoutEventInfo = 0
        templateUnknown = 0
    }
    foreach ($es in $event) {
        $sev = @(Get-List $es.severities)
        if ($sev.Count -and @($sev | Select-Object -Unique).Count -eq 1 -and $sev[0] -eq 'SEVERITY_CRITICAL') {
            $out.criticalOnly++
        }
        $ti = $es.templateInfo
        $text = $null
        if ($ti -and $ti.customTemplate) { $text = [string]$ti.customTemplate }
        elseif ($ti -and $null -ne $ti.templateId) { $text = $templates[[string]$ti.templateId] }
        if ($null -eq $text) { $out.templateUnknown++; continue }
        $out.templateChecked++
        if (-not $text.ToLower().Contains('eventinfo')) { $out.withoutEventInfo++ }
    }
    return $out
}

function Get-RcEmail($Client) {
    $q = @'
query Email($after: String) {
  usersInCurrentAndDescendantOrganization(after: $after, first: 200) {
    count
    nodes { isEmailEnabled emailConfig { digestId } }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $users = Invoke-RscPaginate $Client $q 'usersInCurrentAndDescendantOrganization'
    return [ordered]@{
        users        = $users.Count
        emailEnabled = @($users | Where-Object { Test-Is $_.isEmailEnabled $true }).Count
        # emailConfig is a list on a real tenant: an empty list means no digest, so test for content, not null.
        withDigest   = @($users | Where-Object { Test-Any $_.emailConfig }).Count
    }
}

function Get-RcCdmNotifications($Client) {
    $cdmQ = @'
query Cdm($after: String) {
  clusterConnection(after: $after, first: 200) { nodes { id productType status } pageInfo { hasNextPage endCursor } }
}
'@
    $syslogQ = 'query($c: String!) { syslogExportRules(input: {clusterUuid: $c}) { total } }'
    # communityString is a credential, so it is never requested. Only whether SNMP and trap receivers exist.
    $snmpQ = 'query($c: String!) { snmpConfigurations(input: {clusterUuid: $c, id: "me"}) { isEnabled trapReceiverConfigs { port } } }'
    $nodes = Invoke-RscPaginate $Client $cdmQ 'clusterConnection'
    $cdm = @($nodes | Where-Object { $_.productType -eq 'CDM' -and $_.status -eq 'Connected' })
    $out = [ordered]@{ cdmClusters = $cdm.Count; checked = 0; unreadable = 0; noSyslog = 0; noTrapReceiver = 0; neither = 0 }
    foreach ($c in $cdm) {
        try {
            $syslog = [int](Invoke-RscQuery $Client $syslogQ @{ c = $c.id }).syslogExportRules.total
            $snmp = (Invoke-RscQuery $Client $snmpQ @{ c = $c.id }).snmpConfigurations
            $traps = if ($snmp.isEnabled) { (Get-List $snmp.trapReceiverConfigs).Count } else { 0 }
        }
        catch { $out.unreadable++; continue }
        $out.checked++
        if ($syslog -eq 0) { $out.noSyslog++ }
        if ($traps -eq 0) { $out.noTrapReceiver++ }
        if ($syslog -eq 0 -and $traps -eq 0) { $out.neither++ }
    }
    return $out
}

# Ransomware Monitoring (Anomaly Detection) enablement for roots that Cluster.lambdaConfig does not cover. Only
# booleans are requested, so account and subscription names never enter the bundle. A root RSC returns as null is
# left out (unknown), never counted as zero.
function Get-RcRansomwareEnablement($Client) {
    $q = @'
query {
  ransomwareInvestigationEnablement {
    awsAccounts { enabled isHealthy }
    azureSubscriptions { enabled isHealthy }
    gcpProjects { enabled isHealthy }
    microsoft365Subscriptions { enabled }
    rubrikCloudVaultLocations { enabled }
    cloudDirectClusters { enabled }
  }
}
'@
    $reply = (Invoke-RscQuery $Client $q).ransomwareInvestigationEnablement
    $roots = [ordered]@{}
    foreach ($key in 'awsAccounts', 'azureSubscriptions', 'gcpProjects', 'microsoft365Subscriptions',
                     'rubrikCloudVaultLocations', 'cloudDirectClusters') {
        if ($null -eq $reply.$key) { continue }
        $items = @(Get-List $reply.$key)
        $roots[$key] = [ordered]@{
            total   = $items.Count
            enabled = @($items | Where-Object { $_.enabled -eq $true }).Count
        }
    }
    return [ordered]@{ roots = $roots }
}

# Anomaly Detection as scanned objects, not as a setting. The four buckets sum to enabledObjects, so enabledObjects is
# the whole object universe and unscannedObjects is part of it.
function Get-RcAnomalyScan($Client) {
    $q = @'
query AnomalyScan($b: DateTime!) {
  anomalyDetectionObjectEnablementStats(beginTime: $b) { enabledObjects }
  anomaliesObjects(beginTime: $b) {
    objectsWithAnomalies objectsWithResolvedAnomalies objectsWithoutAnomalies unscannedObjects
  }
}
'@
    $r = Invoke-RscQuery $Client $q @{ b = (Get-IsoUtc ((Get-Date).AddDays(-30))) }
    $o = $r.anomaliesObjects
    return [ordered]@{
        enabled          = [long]$r.anomalyDetectionObjectEnablementStats.enabledObjects
        withAnomalies    = [long]$o.objectsWithAnomalies
        resolved         = [long]$o.objectsWithResolvedAnomalies
        withoutAnomalies = [long]$o.objectsWithoutAnomalies
        unscanned        = [long]$o.unscannedObjects
        windowDays       = 30
    }
}

# Objects with a Data Discovery policy. Policies must be configured to run, so zero assigned means not turned on. It
# says nothing about the license.
function Get-RcDataDiscovery($Client) {
    $q = 'query { dataDiscoveryObjectsCount { dataDiscoveryAssignedCount dataDiscoveryNotAssignedCount dataDiscoveryNotSupportedCount } }'
    $c = (Invoke-RscQuery $Client $q).dataDiscoveryObjectsCount
    return [ordered]@{
        assigned     = [long]$c.dataDiscoveryAssignedCount
        notAssigned  = [long]$c.dataDiscoveryNotAssignedCount
        notSupported = [long]$c.dataDiscoveryNotSupportedCount
    }
}

function Get-RcDetection($Client) {
    $settingsQ ='query { lambdaSettings { anomalyThreshold ransomwareThreshold isAnomalyAlertEnabled } }'
    $hooksQ = @'
query {
  allWebhooksV2 {
    id name status providerType
    lastFailedErrorInfo { statusCode errorMessage }
    subscriptionType {
      auditSubscription { isSubscribedToAllAudits auditTypes }
      eventSubscription { isSubscribedToAllEvents eventTypes }
    }
  }
}
'@
    $out = [ordered]@{}
    try { $out['settings'] = (Invoke-RscQuery $Client $settingsQ).lambdaSettings }
    catch { $out['settings'] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    try { $out['hunts'] = Get-RcHunts $Client }
    catch { $out['hunts'] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    try {
        $hooks = @(Get-List (Invoke-RscQuery $Client $hooksQ).allWebhooksV2)
        $enabled = @($hooks | Where-Object { (Get-Str $_.status).ToUpper() -eq 'ENABLED' })
        # A subscription object can exist and still select nothing, so look at what it subscribes to.
        $feeds = {
            param($h, $key, $allFlag, $typesKey)
            $s = $h.subscriptionType.$key
            [bool]($null -ne $s -and ($s.$allFlag -or (Test-Any $s.$typesKey)))
        }
        $out['webhooks'] = [ordered]@{
            total         = $hooks.Count
            enabled       = $enabled.Count
            withAuditFeed = @($enabled | Where-Object { & $feeds $_ 'auditSubscription' 'isSubscribedToAllAudits' 'auditTypes' }).Count
            withEventFeed = @($enabled | Where-Object { & $feeds $_ 'eventSubscription' 'isSubscribedToAllEvents' 'eventTypes' }).Count
            failing       = @($enabled | Where-Object { Test-WebhookFailed $_ }).Count
        }
    }
    catch { $out['webhooks'] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    # Each block below is isolated: a denied field here must never take down the sections above.
    # Only aggregates are stored. Names, URLs, recipients and hostnames never enter the bundle.
    $blocks = [ordered]@{
        webhookRouting   = { Get-RcWebhookRouting $Client }
        email            = { Get-RcEmail $Client }
        cdmNotifications = { Get-RcCdmNotifications $Client }
        ransomwareEnablement = { Get-RcRansomwareEnablement $Client }
        dataDiscovery    = { Get-RcDataDiscovery $Client }
        anomalyScan      = { Get-RcAnomalyScan $Client }
    }
    foreach ($key in $blocks.Keys) {
        try { $out[$key] = & $blocks[$key] }
        catch { $out[$key] = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    }
    return $out
}

function Get-RcDhrc($Client) {
    $q = @'
query Dhrc {
  allDhrcScores(timespan: WEEK) {
    category value calculatedAt date earliestMetric
    context { metrics { metric value maxValue weight impact version } }
  }
}
'@
    $rows = @(Get-List (Invoke-RscQuery $Client $q).allDhrcScores)
    $latest = [ordered]@{}
    foreach ($r in $rows) {
        $cur = $latest[[string]$r.category]
        if ($null -eq $cur -or [string]::CompareOrdinal((Get-Str $r.date), (Get-Str $cur.date)) -gt 0) {
            $latest[[string]$r.category] = $r
        }
    }
    $scores = [ordered]@{}
    foreach ($cat in $latest.Keys) {
        $r = $latest[$cat]
        $scores[$cat] = [ordered]@{
            value   = [Math]::Round([double]$r.value, 1)
            date    = $r.date
            metrics = @(foreach ($m in (Get-List $r.context.metrics)) {
                    [ordered]@{ metric = $m.metric; value = $m.value; maxValue = $m.maxValue; weight = $m.weight; impact = $m.impact }
                })
        }
    }
    return [ordered]@{
        scores  = $scores
        history = @(foreach ($r in $rows) {
                [ordered]@{ category = $r.category; date = $r.date; value = [Math]::Round([double]$r.value, 1) }
            })
    }
}

$script:QRecoveryPlans = @'
query Plans($after: String) {
  recoveryPlansBasicInfo(after: $after, first: 100) {
    count
    nodes {
      id name isArchived recoveryPlanStatus recoveryPlanType workloadType numChildren
      latestRecovery { endTime recoveryOutcome isAdhocRecovery recoveryType }
      recoverySchedule { nextRunTime }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@

function Get-RcRecovery($Client) {
    $q = $script:QRecoveryPlans
    try { $nodes = Invoke-RscPaginate $Client $q 'recoveryPlansBasicInfo' }
    catch {
        # "Not entitled to access this resource" means the assessment account's role cannot read recovery plans. It is a
        # permission gap on that account, not a finding about the customer, so name it as such.
        if ($_.Exception.Message -match '(?i)not entitled') {
            throw "NOT_ENTITLED: the assessment account's role cannot read recovery plans. $(Get-Short $_.Exception.Message)"
        }
        throw
    }
    $plans = @($nodes | Where-Object { -not $_.isArchived })
    # G6: coverage[] from workloadType + numChildren, runKind from latestRecovery.recoveryType (TEST_FAILOVER and CYBER
    # are simulation evidence; FAILOVER and INPLACE are real; anything else unknown). Keep in step with collectors/recovery.py.
    foreach ($p in $plans) {
        $wt = Get-Prop $p 'workloadType'; $nc = Get-Prop $p 'numChildren'
        $cov = @()
        if ($wt -and (($nc -is [int]) -or ($nc -is [long])) -and $nc -gt 0) {
            $cov = @([ordered]@{ objectType = $wt; count = $nc })
        }
        $rt = Get-Prop (Get-Prop $p 'latestRecovery') 'recoveryType'
        $kind = 'unknown'
        if (@('TEST_FAILOVER', 'CYBER') -contains $rt) { $kind = 'test' }
        elseif (@('FAILOVER', 'INPLACE') -contains $rt) { $kind = 'real' }
        Set-Prop $p 'coverage' $cov
        Set-Prop $p 'runKind' $kind
    }
    $ran =@($plans | Where-Object { $_.latestRecovery })
    return [ordered]@{
        total          = $plans.Count
        configured     = @($plans | Where-Object { $_.recoveryPlanStatus -eq 'CONFIGURED' }).Count
        neverRun       = @($plans | Where-Object { -not $_.latestRecovery }).Count
        lastRunFailed  = @($ran | Where-Object { $_.latestRecovery.recoveryOutcome -eq 'FAILED' }).Count
        scheduled      = @($plans | Where-Object { $_.recoverySchedule.nextRunTime }).Count
        cyberRecovery  = @($plans | Where-Object { $_.recoveryPlanType -eq 'CYBER_RECOVERY' }).Count
        plans          = $plans
    }
}

function Get-RcArchive($Client) {
    # Archive targets (bytes stored per location) and the RCV entitlement. The two queries fail separately.
    $targetsQ = @'
query Targets($after: String) {
  targets(after: $after, first: 200) {
    count
    nodes { id name targetType consumedBytes status }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $entQ = @'
query {
  rcvAccountEntitlement {
    entitlements {
      usedCapacity
      entitlement { capacity tier isReplaced expirationDate }
    }
  }
}
'@
    try {
        $nodes = Invoke-RscPaginate $Client $targetsQ 'targets'
        $targets = @(foreach ($n in $nodes) {
                [ordered]@{ id = $n.id; name = $n.name; type = $n.targetType; bytes = $n.consumedBytes
                            status = $n.status; readOnly = ($n.status -eq 'READ_ONLY') }
            })
    }
    catch { $targets = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    try {
        $rows = (Invoke-RscQuery $Client $entQ).rcvAccountEntitlement.entitlements
        $ent = @(foreach ($r in (Get-List $rows)) {
                [ordered]@{ tier = $r.entitlement.tier; capacityTb = $r.entitlement.capacity; usedTb = $r.usedCapacity
                            replaced = [bool]$r.entitlement.isReplaced; expires = $r.entitlement.expirationDate }
            })
    }
    catch { $ent = [ordered]@{ error = (Get-Short $_.Exception.Message) } }
    return [ordered]@{ targets = $targets; entitlements = $ent }
}

function Get-RcOffsite($Client) {
    $q = @'
query Offsite($after: String) {
  slaDomains(after: $after, first: 200, shouldShowProtectedObjectCount: true) {
    count
    nodes {
      id name
      ... on GlobalSlaReply {
        protectedObjectCount isArchived
        baseFrequency { duration unit }
        archivalSpecs {
          isComplianceImmutabilityEnabled
          archivalLocationToClusterMapping { cluster { id } location { name targetType } }
        }
        replicationSpecsV2 { cluster { name } targetMapping { targetType } }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $slas = Invoke-RscPaginate $Client $q 'slaDomains'
    # Pseudo-SLAs (unprotected, do not protect) carry no protectedObjectCount field.
    $real = @($slas | Where-Object { (Test-Prop $_ 'protectedObjectCount') -and -not $_.isArchived })
    # True / False only when RSC returned the spec list; $null means unknown and is never a gap.
    $flag = { param($specs) if ($null -eq $specs) { $null } else { [bool](Test-Any $specs) } }
    $per = New-Object System.Collections.Generic.List[object]
    $fallback = 0
    $countQ = 'query($f: SnappableFilterInput){snappableConnection(first:1, filter:$f){count}}'
    foreach ($s in $real) {
        $records = $s.protectedObjectCount
        if (-not $records) { continue }
        # Active, protected objects only. protectedObjectCount also counts relic and archived records.
        try {
            $f = @{ slaDomain = @{ id = @([string]$s.id) }; objectState = @('ACTIVE'); protectionStatus = @('Protected') }
            $n = (Invoke-RscQuery $Client $countQ @{ f = $f }).snappableConnection.count
        }
        catch { $n = $records; $fallback++ }
        if (-not $n) { continue }
        $archive = @(foreach ($a in (Get-List $s.archivalSpecs)) {
                foreach ($m in (Get-List $a.archivalLocationToClusterMapping)) {
                    [ordered]@{ name = $m.location.name; type = $m.location.targetType
                        clusterId = $m.cluster.id
                        immutable = [bool]$a.isComplianceImmutabilityEnabled
                    }
                }
            })
        $repl = @(foreach ($r in (Get-List $s.replicationSpecsV2)) {
                [ordered]@{ cluster = $r.cluster.name; type = $r.targetMapping.targetType }
            })
        $per.Add([ordered]@{
                name = $s.name; objects = $n; recordCount = $records
                replication = (& $flag $s.replicationSpecsV2); archival = (& $flag $s.archivalSpecs)
                replicationTargets = $repl; archiveTargets = $archive; frequency = $s.baseFrequency
            })
    }
    $objs = { param($pred) Get-Sum ($per | Where-Object { & $pred $_ } | ForEach-Object { $_['objects'] }) }
    return [ordered]@{
        basis                   = 'active-protected'
        fallbackSlas            = $fallback
        recordCount             = Get-Sum ($per | ForEach-Object { $_['recordCount'] })
        slasInUse               = $per.Count
        objects                 = & $objs { $true }
        objectsReplicationKnown = & $objs { param($p) $null -ne $p['replication'] }
        objectsArchivalKnown    = & $objs { param($p) $null -ne $p['archival'] }
        objectsBothKnown        = & $objs { param($p) $null -ne $p['replication'] -and $null -ne $p['archival'] }
        noReplication           = & $objs { param($p) Test-Is $p['replication'] $false }
        noArchival              = & $objs { param($p) Test-Is $p['archival'] $false }
        singleCopy              = & $objs { param($p) (Test-Is $p['replication'] $false) -and (Test-Is $p['archival'] $false) }
        withReplication         = & $objs { param($p) Test-Is $p['replication'] $true }
        withArchival            = & $objs { param($p) Test-Is $p['archival'] $true }
        slas                    = $per.ToArray()
    }
}

# Name/location tokens that suggest non-production. Heuristic only; the report labels it as such.
$script:NonProdRe = [regex]::new('(?<![a-z])(dev|test|tst|qa|uat|stg|stage|staging|sandbox|lab|poc|demo)(?![a-z])',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase)
# Folder names that are structural, never evidence of environment.
$script:StructuralFolders = @('vm', 'templates', 'datacenters', 'datacenter')
$script:UnprotectedSlaIds = @('UNPROTECTED', 'DO_NOT_PROTECT')

function Get-VmSignals($Vm) {
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($p in (Get-List $Vm.logicalPath)) {
        if ($p.objectType -eq 'VSphereFolder' -and $script:StructuralFolders -notcontains ([string]$p.name).ToLower()) {
            if ($script:NonProdRe.IsMatch([string]$p.name)) { $hits.Add(@('folder', [string]$p.name)) }
        }
    }
    foreach ($p in (Get-List $Vm.vsphereTagPath)) {
        if (@('VSphereTag', 'VSphereTagCategory') -contains $p.objectType -and $script:NonProdRe.IsMatch([string]$p.name)) {
            $hits.Add(@('vsphereTag', [string]$p.name))
        }
    }
    foreach ($t in (Get-List $Vm.allTags)) {
        if ($script:NonProdRe.IsMatch("$($t.key) $($t.value)")) {
            $hits.Add(@('rscTag', "$($t.key)=$($t.value)".Trim('=')))
        }
    }
    if ($script:NonProdRe.IsMatch([string]$Vm.name)) { $hits.Add(@('vmName', [string]$Vm.name)) }
    return , $hits.ToArray()
}

function Get-VmEnvironment($Client) {
    # 100 per page, not 500: Windows PowerShell 5.1 ConvertFrom-Json fails on responses over 2 MB.
    $q = @'
query Vms($after: String) {
  vSphereVmNewConnection(after: $after, first: 100) {
    count
    nodes {
      name isRelic templateType
      effectiveSlaDomain { id name }
      logicalPath { name objectType }
      vsphereTagPath { name objectType }
      allTags { key value }
      cluster { name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $pages = Invoke-RscPaginate $Client $q 'vSphereVmNewConnection'
    $all = @($pages | Where-Object { -not $_.isRelic })
    $templates = @($all | Where-Object { $_.templateType -ne 'VM' })
    $entries = @($all | Where-Object { $_.templateType -eq 'VM' })

    # The same VM appears once per cluster that sees its vCenter, each with its own SLA.
    # Collapse to one record per (vCenter, folder path, name); protected if ANY cluster protects it.
    $groups = [ordered]@{}
    foreach ($v in $entries) {
        $vcenter = '?'
        foreach ($p in (Get-List $v.logicalPath)) { if ($p.objectType -eq 'VSphereVCenter') { $vcenter = $p.name; break } }
        $folders = @(Get-List $v.logicalPath | Where-Object { $_.objectType -eq 'VSphereFolder' } | ForEach-Object { $_.name })
        $key = (@($vcenter) + $folders + @($v.name)) -join [char]1
        if (-not $groups.Contains($key)) { $groups[$key] = New-Object System.Collections.Generic.List[object] }
        $groups[$key].Add($v)
    }
    $vms = New-Object System.Collections.Generic.List[object]
    foreach ($key in $groups.Keys) {
        $grp = $groups[$key]
        $first = $grp[0]
        $prot = @($grp | Where-Object { $script:UnprotectedSlaIds -notcontains $_.effectiveSlaDomain.id })
        $vms.Add([pscustomobject]@{
                name = $first.name; cluster = $first.cluster.name
                protected = ($prot.Count -gt 0); clusterEntries = $grp.Count; clustersProtecting = $prot.Count
                signals = (Get-VmSignals $first)
            })
    }
    $nonprod = @($vms | Where-Object { $_.signals.Count -gt 0 })
    $prodlike = @($vms | Where-Object { $_.signals.Count -eq 0 })
    $folderOnly = @($nonprod | Where-Object { @($_.signals | Where-Object { @('folder', 'vsphereTag', 'rscTag') -contains $_[0] }).Count })
    $slaTop = Get-Tally ($entries | ForEach-Object { $_.effectiveSlaDomain.id }) -Top 8
    $matched = Get-Tally ($nonprod | ForEach-Object { $_.signals | ForEach-Object { $_[1] } }) -Top 30
    return [ordered]@{
        activeVmEntries    = $entries.Count
        templatesExcluded  = $templates.Count
        activeVms          = $vms.Count
        partiallyProtected = @($vms | Where-Object { 0 -lt $_.clustersProtecting -and $_.clustersProtecting -lt $_.clusterEntries }).Count
        slaIdCounts        = $slaTop
        slaIdNote          = '00000000-0000-0000-0000-000000000002 is the built-in Bronze SLA (protected).'
        nonProd            = [ordered]@{
            total = $nonprod.Count
            protected = @($nonprod | Where-Object { $_.protected }).Count
            unprotected = @($nonprod | Where-Object { -not $_.protected }).Count
            structuralSignalTotal = $folderOnly.Count
        }
        prodLike           = [ordered]@{
            total = $prodlike.Count
            protected = @($prodlike | Where-Object { $_.protected }).Count
            unprotected = @($prodlike | Where-Object { -not $_.protected }).Count
        }
        signalSources      = Get-Tally ($nonprod | ForEach-Object { @($_.signals | ForEach-Object { $_[0] } | Select-Object -Unique) })
        matchedText        = $matched
        unprotectedNonProd = @(foreach ($v in ($nonprod | Where-Object { -not $_.protected })) {
                [ordered]@{ name = $v.name; cluster = $v.cluster; signals = $v.signals }
            })
    }
}

function Get-BackupHealth($Client) {
    # Mirrors collectors/inventory.py _backup_health. Explicit window: the default is the whole protection lifetime.
    $q = 'query($f: SnappableFilterInput){snappableConnection(first:1, filter:$f){count}}'
    $n = {
        param($status)
        $f = @{ objectState = @('ACTIVE'); protectionStatus = @('Protected'); slaTimeRange = 'PAST_7_DAYS'
            complianceStatus = @($status)
        }
        (Invoke-RscQuery $Client $q @{ f = $f }).snappableConnection.count
    }
    return [ordered]@{
        window          = 'PAST_7_DAYS'
        inCompliance    = & $n 'IN_COMPLIANCE'
        outOfCompliance = & $n 'OUT_OF_COMPLIANCE'
        notAvailable    = & $n 'NOT_AVAILABLE'
        empty           = & $n 'EMPTY'
    }
}

function Get-Reconciliation($Client, $Summary) {
    $q = 'query($f: SnappableFilterInput){snappableConnection(first:1, filter:$f){count}}'
    $n = { param($f) (Invoke-RscQuery $Client $q @{ f = $f }).snappableConnection.count }
    $active = @{ objectState = @('ACTIVE') }
    return [ordered]@{
        snappables      = [ordered]@{
            active             = & $n $active
            relic              = & $n @{ objectState = @('RELIC') }
            archived           = & $n @{ objectState = @('ARCHIVED') }
            activeProtected    = & $n @{ objectState = @('ACTIVE'); protectionStatus = @('Protected') }
            activeNoSla        = & $n @{ objectState = @('ACTIVE'); protectionStatus = @('NoSla') }
            activeDoNotProtect = & $n @{ objectState = @('ACTIVE'); protectionStatus = @('DoNotProtect') }
        }
        coverageSummary = [ordered]@{
            supported = $Summary.overallProtectionCoverage.supportedObjectsCount
            protected = $Summary.overallProtectionCoverage.protectedObjectsCount
        }
        note            = 'Counts are object records, not distinct workloads. Do not dedupe by name: Azure DevOps ' +
        'repos repeat a name across projects (verified: same name, different project and URL, ' +
        'each a separate repository), and the row location shows only the organization. A few ' +
        'objects (VMs, databases, domain controllers) appear once per replicating cluster under ' +
        'the same id, so the unprotected list is deduped by id and VM statements use ' +
        'vmEnvironment. The RSC cockpit PROTECTED_OBJECTS metric (see dhrc) is close to ' +
        'active plus protected-relic objects but is computed daily and does not match exactly. ' +
        'dataProtectionCoverageSummary uses a different, smaller object universe that we could ' +
        'not reproduce from snappable data. Reports quote object records and cite the cockpit ' +
        'figure alongside.'
    }
}

function Get-RcInventory($Client) {
    $coverageQ = @'
query Coverage($days: Int!) {
  dataProtectionCoverageSummary(historicalDeltaDays: $days) {
    overallProtectionCoverage {
      platformCategory protectedObjectsCount supportedObjectsCount
      protectionPercentCoverage violatedSensitiveObjects
    }
    platformCoverage {
      platformCategory protectedObjectsCount supportedObjectsCount
      protectionPercentCoverage violatedSensitiveObjects
    }
  }
}
'@
    $unprotQ = @'
query Unprotected($after: String) {
  snappableConnection(
    after: $after
    first: 500
    filter: {protectionStatus: [NoSla, DoNotProtect], objectState: [ACTIVE]}
  ) {
    count
    nodes {
      id name objectType location protectionStatus complianceStatus
      logicalBytes cluster { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $s = (Invoke-RscQuery $Client $coverageQ @{ days = 30 }).dataProtectionCoverageSummary
    $cover = @(Get-List $s.platformCoverage)
    if ($s.overallProtectionCoverage) { $cover += $s.overallProtectionCoverage }
    foreach ($p in $cover) {
        Set-Prop $p 'unprotectedObjectsCount' ($p.supportedObjectsCount - $p.protectedObjectsCount)
    }

    # The same object is listed once per replicating cluster: keep the first row per id.
    $seen = New-Object System.Collections.Generic.HashSet[string]
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in (Invoke-RscPaginate $Client $unprotQ 'snappableConnection')) {
        if (-not $seen.Add([string]$r.id)) { continue }
        $cluster = if ($r.cluster -and $r.cluster.name) { $r.cluster.name } else { 'unknown' }
        $row = [ordered]@{}
        foreach ($n in (Get-PropNames $r)) { if ($n -ne 'cluster') { $row[$n] = $r.$n } }
        $row['clusterName'] = $cluster
        $row['likelyNonProd'] = $script:NonProdRe.IsMatch("$($r.name) $($r.location)")
        $rows.Add($row)
    }
    $nonprod = @($rows | Where-Object { $_['likelyNonProd'] })
    $loc = { param($r) $first = ([string]$r['location']).Split('/')[0]; if ($first) { $first } else { 'unknown' } }
    Set-Prop $s 'unprotected' ([ordered]@{
            total         = $rows.Count
            noSla         = @($rows | Where-Object { $_['protectionStatus'] -eq 'NoSla' }).Count
            doNotProtect  = @($rows | Where-Object { $_['protectionStatus'] -eq 'DoNotProtect' }).Count
            likelyNonProd = $nonprod.Count
            logicalBytes  = Get-Sum ($rows | ForEach-Object { $_['logicalBytes'] })
            byType        = Get-Tally ($rows | ForEach-Object { $_['objectType'] })
            byCluster     = Get-Tally ($rows | ForEach-Object { $_['clusterName'] })
            byLocation    = Get-Tally ($rows | ForEach-Object { & $loc $_ }) -Top 25
            nonProdByType = Get-Tally ($nonprod | ForEach-Object { $_['objectType'] })
            rows          = $rows.ToArray()
        })
    Set-Prop $s 'vmEnvironment' (Get-VmEnvironment $Client)
    Set-Prop $s 'backupHealth' (Get-BackupHealth $Client)
    Set-Prop $s 'reconciliation' (Get-Reconciliation $Client $s)
    return $s
}

# ---------------------------------------------------------------------------------------------------------------
# Restart estate and proof collectors (ports of collectors/_estate_common.py, protected.py, directory.py, saas.py,
# licensing.py and restores.py). Queries only. Keep GraphQL strings, caps and output keys in step with the Python.
# A failed section becomes { error, notAssessed: true } and never stops the run.
# ---------------------------------------------------------------------------------------------------------------

function Get-RcNotAssessed($Message) {
    $text = Get-Str $Message
    if ($text.ToLower().Contains('not entitled')) {
        $text = "NOT_ENTITLED: the assessment account's role cannot read this resource"
    }
    else { $text = $text.Substring(0, [Math]::Min(200, $text.Length)) }
    return [ordered]@{ error = $text; notAssessed = $true }
}

function Test-RcNotAssessed($Node) { return (Test-IsMap $Node) -and [bool](Get-Prop $Node 'notAssessed') }

function Test-ProtectedSla($Sla) {
    if (-not $Sla) { return $false }
    $id = Get-Prop $Sla 'id'
    return [bool]($id -and (@('UNPROTECTED', 'DO_NOT_PROTECT') -notcontains $id))
}

function Get-SnappableCount($Client, $Filter) {
    $q = 'query($f: SnappableFilterInput){snappableConnection(first:1, filter:$f){count}}'
    return (Invoke-RscQuery $Client $q @{ f = $Filter }).snappableConnection.count
}

# Walks a connection but stops once $Cap nodes are held. Returns Nodes, Count (server total), Truncated.
function Invoke-RscPaginateCapped($Client, [string]$Gql, [string]$Path, [int]$Cap, $Variables = @{}) {
    $nodes = New-Object System.Collections.Generic.List[object]
    $after = $null
    $count = $null
    $haveCount = $false
    while ($true) {
        $vars = @{}
        foreach ($k in $Variables.Keys) { $vars[$k] = $Variables[$k] }
        $vars['after'] = $after
        $conn = Invoke-RscQuery $Client $Gql $vars
        foreach ($key in $Path.Split('.')) { $conn = $conn.$key }
        if ($null -eq $conn) { throw "no connection at '$Path' in the response" }
        if (-not $haveCount) { $haveCount = $true; if (Test-Prop $conn 'count') { $count = $conn.count } }
        foreach ($n in @($conn.nodes)) { if ($null -ne $n) { $nodes.Add($n) } }
        if ($Client.Probe -or -not $conn.pageInfo.hasNextPage) {
            # A probe stops at one page; Truncated stays honest so the per-type count query is still exercised.
            return [pscustomobject]@{ Nodes = $nodes.ToArray(); Count = $count; Truncated = [bool]($Client.Probe -and $conn.pageInfo.hasNextPage) }
        }
        if ($nodes.Count -ge $Cap) {
            return [pscustomobject]@{ Nodes = $nodes.GetRange(0, $Cap).ToArray(); Count = $count; Truncated = $true }
        }
        $after = $conn.pageInfo.endCursor
    }
}

# Rows ordered by the string form of one key, ordinal (Python sorted by str key).
function Sort-ByOrdinalKey($Items, [string]$Prop) {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($i in $Items) { $list.Add($i) }
    $p = $Prop
    $list.Sort([Comparison[object]] { param($a, $b) [string]::CompareOrdinal((Get-Str $a[$p]), (Get-Str $b[$p])) })
    return , $list.ToArray()
}

$script:QProtected = @'
query Protected($after: String) {
  snappableConnection(
    after: $after
    first: 500
    filter: {protectionStatus: [Protected], objectState: [ACTIVE]}
  ) {
    count
    nodes {
      id fid name objectType complianceStatus lastSnapshot protectedOn
      slaDomain { name }
      cluster { name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@

function Get-RcProtected($Client, [int]$Cap = 5000) {
    $protQ = $script:QProtected
    try {
        $page = Invoke-RscPaginateCapped $Client $protQ 'snappableConnection' $Cap
        $seen = New-Object System.Collections.Generic.HashSet[string]
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($n in $page.Nodes) {
            $fid = $n.fid; if (-not $fid) { $fid = $n.id }
            # The same object is listed once per replicating cluster under one id. Keep the first.
            if (-not $seen.Add([string]$fid)) { continue }
            $cluster = 'unknown'
            if ($n.cluster -and $n.cluster.name) { $cluster = $n.cluster.name }
            $sla = $null
            if ($n.slaDomain) { $sla = $n.slaDomain.name }
            $rows.Add([ordered]@{
                    fid              = $fid
                    name             = $n.name
                    objectType       = $n.objectType
                    clusterName      = $cluster
                    slaName          = $sla
                    lastSnapshot     = $n.lastSnapshot
                    complianceStatus = $n.complianceStatus
                    protectedOn      = $n.protectedOn
                })
        }
        $groups = [ordered]@{}
        foreach ($r in $rows) {
            $gk = Get-Str $r['objectType']
            if (-not $groups.Contains($gk)) {
                $groups[$gk] = [ordered]@{ key = $r['objectType']; count = 0; lastSnapshotOldest = $null; lastSnapshotNewest = $null }
            }
            $g = $groups[$gk]
            $g['count'] = $g['count'] + 1
            $ls = $r['lastSnapshot']
            if ($ls) {
                if ($null -eq $g['lastSnapshotOldest'] -or [string]::CompareOrdinal([string]$ls, [string]$g['lastSnapshotOldest']) -lt 0) { $g['lastSnapshotOldest'] = $ls }
                if ($null -eq $g['lastSnapshotNewest'] -or [string]::CompareOrdinal([string]$ls, [string]$g['lastSnapshotNewest']) -gt 0) { $g['lastSnapshotNewest'] = $ls }
            }
        }
        $glist = New-Object System.Collections.Generic.List[object]
        foreach ($g in $groups.Values) { $glist.Add($g) }
        $glist.Sort([Comparison[object]] {
                param($a, $b)
                if ($a['count'] -ne $b['count']) { return [int]($b['count'] - $a['count']) }
                $ka = 'None'; if ($null -ne $a['key']) { $ka = [string]$a['key'] }
                $kb = 'None'; if ($null -ne $b['key']) { $kb = [string]$b['key'] }
                return [string]::CompareOrdinal($ka, $kb)
            })
        $note = 'byType is computed over the returned rows.'
        if ($page.Truncated) {
            # Exact per-type counts, one count-only query per type seen.
            try {
                foreach ($g in $glist) {
                    $g['count'] = Get-SnappableCount $Client @{ objectState = @('ACTIVE'); protectionStatus = @('Protected'); objectType = @($g['key']) }
                }
                $note = 'Truncated: byType count is exact per type seen in the returned rows; lastSnapshotOldest and lastSnapshotNewest cover the returned rows only; types absent from them are not listed.'
            }
            catch { $note = 'Truncated: byType is over the returned rows only, counts are not exact.' }
        }
        return [ordered]@{
            count      = $page.Count
            returned   = $rows.Count
            truncated  = $page.Truncated
            cap        = $Cap
            rows       = $rows.ToArray()
            byType     = $glist.ToArray()
            byTypeNote = $note
        }
    }
    catch { return (Get-RcNotAssessed $_.Exception.Message) }
}

$script:QPlacementSlas = @'
query PlacementSlas($after: String) {
  slaDomains(after: $after, first: 200) {
    count
    nodes {
      id
      ... on GlobalSlaReply {
        archivalSpecs {
          archivalLocationToClusterMapping { cluster { id } location { name targetType } }
        }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@

$script:QPlacement = @'
query Placement($after: String) {
  snappableConnection(
    after: $after
    first: 500
    filter: {protectionStatus: [Protected], objectState: [ACTIVE]}
  ) {
    count
    nodes {
      id fid name objectType location lastSnapshot logicalBytes
      localSnapshots localStorage replicaSnapshots replicaStorage
      archiveSnapshots archiveStorage latestArchivalSnapshot archivalComplianceStatus
      slaDomain { id name }
      cluster { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@

$script:QPlacementCloudNative = @'
query PlacementCloudNative($after: String) {
  allArchivalPerObjectInfo(after: $after, first: 500, useCase: CLOUD_NATIVE, activeOnly: true) {
    count
    nodes { workloadFid archivalLocationName locationType isRcv storageTier storageUsage numActiveSnapshots latestArchivedSnapshotDate }
    pageInfo { hasNextPage endCursor }
  }
}
'@

$script:QPlacementTargets = @'
query PlacementTargets($after: String) {
  targets(after: $after, first: 200) { count nodes { id name targetType } pageInfo { hasNextPage endCursor } }
}
'@

$script:QPlacementPerTarget = @'
query PlacementPerTarget($input: UUID!, $after: String) {
  archivalPerObjectInfo(input: $input, after: $after, first: 500) {
    count
    nodes { workloadFid archivalLocationName locationType isRcv storageTier storageUsage numActiveSnapshots latestArchivedSnapshotDate }
    pageInfo { hasNextPage endCursor }
  }
}
'@

$script:QPlacementNcd = @'
query PlacementNcd($after: String) {
  cloudDirectNasShares(after: $after, first: 200) {
    count
    nodes {
      id name exportPath isRelic isArchived
      effectiveSlaDomain { id name }
      cloudDirectNasSystem { name }
      targets { targets { name provider region tier archivalLocationId } }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@

# Cloud Direct reports its own provider codes. rcvazs is RCV on Azure; s3 and azs are the customer's own AWS and Azure.
$script:PlacementNcdProviders = @{ rcvazs = @('RCS_AZURE', $true); rcvs3 = @('RCV_AWS', $true); s3 = @('AWS', $false); azs = @('AZURE', $false); gcs = @('GOOGLE', $false) }

# Same sets as collectors/placement.py. RSC reports RCV on Azure as RCS_AZURE.
$script:PlacementRcvTypes = @('RCS_AZURE', 'RCV_AWS', 'RCV_GCP')
$script:PlacementCloudTypes = @('AWS', 'AZURE', 'GOOGLE', 'GLACIER', 'AWS_SECRET_REGION_DCA', 'AWS_SECRET_REGION_LCK')

function Get-PlacementClass($TargetType) {
    if ($script:PlacementRcvTypes -contains [string]$TargetType) { return 'rcv' }
    if ($script:PlacementCloudTypes -contains [string]$TargetType) { return 'cloud' }
    return 'other'
}

function New-PlacementEntry($N, $Target) {
    # archivalPerObjectInfo (per target) leaves the location fields empty, so the target being read supplies them.
    $ltype = $N.locationType; if (-not $ltype -and $Target) { $ltype = $Target.targetType }
    $name = $N.archivalLocationName; if (-not $name -and $Target) { $name = $Target.name }
    $class = if ($N.isRcv -or ($script:PlacementRcvTypes -contains [string]$ltype)) { 'rcv' } else { Get-PlacementClass $ltype }
    return [ordered]@{ name = $name; type = $ltype; class = $class; tier = $N.storageTier; bytes = $N.storageUsage
        snapshots = $N.numActiveSnapshots; latest = $N.latestArchivedSnapshotDate }
}

function Add-PlacementActual($Actual, $Fid, $Entry) {
    if (-not $Fid) { return }
    $k = [string]$Fid
    if (-not $Actual.ContainsKey($k)) { $Actual[$k] = New-Object System.Collections.Generic.List[object] }
    $Actual[$k].Add($Entry)
}

function New-PlacementNcdEntry($T) {
    $code = $T.provider; $rcv = $false
    $key = ([string]$T.provider).ToLowerInvariant()
    if ($script:PlacementNcdProviders.ContainsKey($key)) { $code = $script:PlacementNcdProviders[$key][0]; $rcv = $script:PlacementNcdProviders[$key][1] }
    $class = if ($rcv) { 'rcv' } else { Get-PlacementClass $code }
    return [ordered]@{ name = $T.name; type = $code; class = $class; tier = $T.tier; bytes = $null; snapshots = $null; latest = $null; region = $T.region }
}

function Get-PlacementDestination($Entries) {
    $hasRcv = @($Entries | Where-Object { $_.class -eq 'rcv' }).Count -gt 0
    $hasOwn = @($Entries | Where-Object { $_.class -ne 'rcv' }).Count -gt 0
    if ($hasRcv -and $hasOwn) { return 'both' }
    if ($hasRcv) { return 'rcv' }
    if ($hasOwn) { return 'self-hosted' }
    return 'none'
}

function Set-PlacementActual($Row, $Entries, [bool]$Unreadable) {
    $list = @(); if ($Entries) { $list = @($Entries) }
    $Row['actual'] = $list
    if ($list.Count -gt 0) {
        $Row['actualDestination'] = Get-PlacementDestination $list
        $Row['archive'] = $Row['actualDestination']
    }
    elseif ($Unreadable) {
        $Row['actualDestination'] = 'unknown'
        $Row['archive'] = 'unknown (archive report could not be read)'
    }
    else {
        $Row['actualDestination'] = 'none'
        $Row['archive'] = if ($Row['archiveDestination'] -ne 'none') { 'configured, none archived' } else { 'none configured' }
    }
}

# Where the data really landed. Three sources fail separately; a failure is recorded, never read as "none".
function Read-PlacementActual($Client) {
    $actual = @{}; $shares = New-Object System.Collections.Generic.List[object]; $errors = [ordered]@{}
    try { foreach ($n in (Invoke-RscPaginate $Client $script:QPlacementCloudNative 'allArchivalPerObjectInfo')) { Add-PlacementActual $actual $n.workloadFid (New-PlacementEntry $n $null) } }
    catch { $errors['cloudNative'] = [ordered]@{ error = ([string]$_.Exception.Message).Substring(0, [Math]::Min(200, ([string]$_.Exception.Message).Length)) } }
    try {
        $failed = New-Object System.Collections.Generic.List[object]
        foreach ($t in (Invoke-RscPaginate $Client $script:QPlacementTargets 'targets')) {
            $target = [ordered]@{ id = $t.id; name = $t.name; targetType = $t.targetType }
            try { foreach ($n in (Invoke-RscPaginate $Client $script:QPlacementPerTarget 'archivalPerObjectInfo' @{ input = $t.id })) { Add-PlacementActual $actual $n.workloadFid (New-PlacementEntry $n $target) } }
            catch { $failed.Add([ordered]@{ name = $target.name; type = $target.targetType; error = ([string]$_.Exception.Message).Substring(0, [Math]::Min(120, ([string]$_.Exception.Message).Length)) }) }
        }
        if ($failed.Count -gt 0) { $errors['dataCenter'] = [ordered]@{ partial = $true; unread = $failed.ToArray() } }
    }
    catch { $errors['dataCenter'] = [ordered]@{ error = ([string]$_.Exception.Message).Substring(0, [Math]::Min(200, ([string]$_.Exception.Message).Length)) } }
    try {
        foreach ($n in (Invoke-RscPaginate $Client $script:QPlacementNcd 'cloudDirectNasShares')) {
            if ($n.isRelic -or $n.isArchived) { continue }
            $sla = $null; if ($n.effectiveSlaDomain) { $sla = $n.effectiveSlaDomain.name }
            $sys = $null; if ($n.cloudDirectNasSystem) { $sys = $n.cloudDirectNasSystem.name }
            $ts = @(); if ($n.targets -and $n.targets.targets) { $ts = @($n.targets.targets | ForEach-Object { New-PlacementNcdEntry $_ }) }
            $shares.Add([ordered]@{ fid = $n.id; name = $n.name; objectType = 'NAS_CLOUD_DIRECT_SHARE'; location = $n.exportPath
                    clusterName = $sys; slaName = $sla; actual = $ts })
        }
    }
    catch { $errors['nasCloudDirect'] = [ordered]@{ error = ([string]$_.Exception.Message).Substring(0, [Math]::Min(200, ([string]$_.Exception.Message).Length)) } }
    return @{ Actual = $actual; Shares = $shares; Errors = $errors }
}

# Per-object placement: which brik holds each object, and whether its archive goes to RCV or to self-hosted storage.
# Keep in step with collectors/placement.py.
function Get-RcPlacement($Client, [int]$Cap = 50000) {
    try {
        $slaTargets = @{}
        foreach ($s in (Invoke-RscPaginate $Client $script:QPlacementSlas 'slaDomains')) {
            $list = New-Object System.Collections.Generic.List[object]
            foreach ($a in @($s.archivalSpecs)) {
                foreach ($m in @($a.archivalLocationToClusterMapping)) {
                    if ($null -eq $m) { continue }
                    $cid = $null; if ($m.cluster) { $cid = $m.cluster.id }
                    $nm = $null; $tt = $null; if ($m.location) { $nm = $m.location.name; $tt = $m.location.targetType }
                    $list.Add([ordered]@{ clusterId = $cid; name = $nm; type = $tt; class = (Get-PlacementClass $tt) })
                }
            }
            $slaTargets[[string]$s.id] = $list.ToArray()
        }
        $page = Invoke-RscPaginateCapped $Client $script:QPlacement 'snappableConnection' $Cap
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($n in $page.Nodes) {
            $cid = $null; $cname = 'unknown'
            if ($n.cluster) { $cid = $n.cluster.id; if ($n.cluster.name) { $cname = $n.cluster.name } }
            $sid = $null; $sname = $null
            if ($n.slaDomain) { $sid = $n.slaDomain.id; $sname = $n.slaDomain.name }
            # Targets mapped to another cluster do not apply to this copy. An unmapped cluster id counts as applicable.
            $targets = @()
            if ($null -ne $sid -and $slaTargets.ContainsKey([string]$sid)) {
                $targets = @($slaTargets[[string]$sid] | Where-Object { $null -eq $_.clusterId -or $_.clusterId -eq $cid })
            }
            $hasRcv = @($targets | Where-Object { $_.class -eq 'rcv' }).Count -gt 0
            $hasOwn = @($targets | Where-Object { $_.class -ne 'rcv' }).Count -gt 0
            $dest = 'none'
            if ($hasRcv -and $hasOwn) { $dest = 'both' } elseif ($hasRcv) { $dest = 'rcv' } elseif ($hasOwn) { $dest = 'self-hosted' }
            $archived = ($n.archiveSnapshots -gt 0)
            if ($dest -eq 'none') { $state = if ($archived) { 'none configured, archived' } else { 'none configured' } }
            else { $state = if ($archived) { $dest } else { 'configured, none archived' } }
            $fid = $n.fid; if (-not $fid) { $fid = $n.id }
            $rows.Add([ordered]@{
                    fid                    = $fid
                    name                   = $n.name
                    objectType             = $n.objectType
                    location               = $n.location
                    clusterName            = $cname
                    slaName                = $sname
                    localSnapshots         = $n.localSnapshots
                    localBytes             = $n.localStorage
                    replicaSnapshots       = $n.replicaSnapshots
                    replicaBytes           = $n.replicaStorage
                    archiveDestination     = $dest
                    archiveTargets         = @($targets | ForEach-Object { [ordered]@{ name = $_.name; type = $_.type; class = $_.class } })
                    archiveSnapshots       = $n.archiveSnapshots
                    archiveBytes           = $n.archiveStorage
                    latestArchivalSnapshot = $n.latestArchivalSnapshot
                    archivalCompliance     = $n.archivalComplianceStatus
                    archive                = $state
                    lastSnapshot           = $n.lastSnapshot
                    logicalBytes           = $n.logicalBytes
                })
        }
        $read = Read-PlacementActual $Client
        $unreadable = [bool]($read.Errors.Contains('cloudNative') -or $read.Errors.Contains('dataCenter'))
        $byShare = @{}; foreach ($sh in $read.Shares) { $byShare[[string]$sh['fid']] = $sh }
        $rowFids = New-Object System.Collections.Generic.HashSet[string]
        foreach ($r in $rows) {
            $fk = [string]$r['fid']; [void]$rowFids.Add($fk)
            # A Cloud Direct export is both a snappable and a share. The share carries its targets, so it answers for the row.
            if ($byShare.ContainsKey($fk) -and @($byShare[$fk]['actual']).Count -gt 0) {
                foreach ($e in $byShare[$fk]['actual']) { Add-PlacementActual $read.Actual $fk $e }
            }
            $entries = $null; if ($read.Actual.ContainsKey($fk)) { $entries = $read.Actual[$fk].ToArray() }
            Set-PlacementActual $r $entries ($unreadable -and ([long]$r['archiveSnapshots'] -gt 0))
        }
        $shareRows = New-Object System.Collections.Generic.List[object]
        foreach ($sh in $read.Shares) {
            if ($rowFids.Contains([string]$sh['fid'])) { continue }
            $sh['archiveDestination'] = 'none'
            Set-PlacementActual $sh $sh['actual'] ([bool]$read.Errors.Contains('nasCloudDirect'))
            $shareRows.Add($sh)
        }
        $byState = [ordered]@{}; $byBrik = [ordered]@{}
        foreach ($r in $rows) {
            $k = [string]$r['archive']
            if (-not $byState.Contains($k)) { $byState[$k] = [ordered]@{ key = $k; objects = 0; archiveBytes = 0 } }
            $byState[$k]['objects'] += 1; $byState[$k]['archiveBytes'] += [long]($r['archiveBytes'])
            $b = [string]$r['clusterName']
            if (-not $byBrik.Contains($b)) { $byBrik[$b] = [ordered]@{ key = $b; objects = 0; localBytes = 0 } }
            $byBrik[$b]['objects'] += 1; $byBrik[$b]['localBytes'] += [long]($r['localBytes'])
        }
        $order = { param($a, $b) if ($a['objects'] -ne $b['objects']) { return [int]($b['objects'] - $a['objects']) }; return [string]::CompareOrdinal([string]$a['key'], [string]$b['key']) }
        $sl = New-Object System.Collections.Generic.List[object]; foreach ($g in $byState.Values) { $sl.Add($g) }; $sl.Sort([Comparison[object]]$order)
        $bl = New-Object System.Collections.Generic.List[object]; foreach ($g in $byBrik.Values) { $bl.Add($g) }; $bl.Sort([Comparison[object]]$order)
        return [ordered]@{
            count     = $page.Count
            returned  = $rows.Count
            truncated = $page.Truncated
            cap       = $Cap
            rows      = $rows.ToArray()
            byArchive = $sl.ToArray()
            byBrik    = $bl.ToArray()
            ncdShares = $shareRows.ToArray()
            actualErrors = $read.Errors
            note      = 'Summaries cover the returned snappable rows. One row per object per reporting cluster. ncdShares are NAS Cloud Direct shares, which are not snappables.'
        }
    }
    catch { return (Get-RcNotAssessed $_.Exception.Message) }
}

$script:QAdDomains = @'
query AdDomains($after: String) {
  activeDirectoryDomains(after: $after, first: 500) {
    count
    nodes { id domainName isArchived effectiveSlaDomain { id name } }
    pageInfo { hasNextPage endCursor }
  }
}
'@
$script:QAdDomainControllers = @'
query AdDomainControllers($after: String) {
  activeDirectoryDomainControllers(after: $after, first: 500) {
    count
    nodes { id hostname isRelic effectiveSlaDomain { id name } newestSnapshot { date } }
    pageInfo { hasNextPage endCursor }
  }
}
'@
$script:QEntraDirectories = @'
query EntraDirectories($after: String) {
  azureAdDirectories(after: $after, first: 500) {
    count
    nodes { id domainName isRelic isIntuneEnabled effectiveSlaDomain { id name } latestSnapshotTime }
    pageInfo { hasNextPage endCursor }
  }
}
'@

function Get-RcDirectory($Client) {
    $domainsQ = $script:QAdDomains
    $dcsQ = $script:QAdDomainControllers
    $entraQ = $script:QEntraDirectories
    $oktaQ = @'
query OktaTenants($after: String) {
  snappableConnection(
    after: $after
    first: 100
    filter: {objectType: [OKTA_TENANT], objectState: [ACTIVE]}
  ) {
    count
    nodes { id fid name protectionStatus lastSnapshot slaDomain { name } }
    pageInfo { hasNextPage endCursor }
  }
}
'@
    $cap = 5000
    $slaNameOf = { param($n) $s = $n.effectiveSlaDomain; if ($s) { $s.name } else { $null } }

    # One identity source failing must not hide the others.
    $out = [ordered]@{}
    try {
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($n in (Invoke-RscPaginateCapped $Client $domainsQ 'activeDirectoryDomains' $cap).Nodes) {
            if ($n.isArchived) { continue }
            $rows.Add([ordered]@{ id = $n.id; name = $n.domainName; protected = (Test-ProtectedSla $n.effectiveSlaDomain)
                    slaName = (& $slaNameOf $n); lastSnapshot = $null })
        }
        $out['domains'] = $rows.ToArray()
    }
    catch { $out['domains'] = Get-RcNotAssessed $_.Exception.Message }
    try {
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($n in (Invoke-RscPaginateCapped $Client $dcsQ 'activeDirectoryDomainControllers' $cap).Nodes) {
            if ($n.isRelic) { continue }
            $snap = $null
            if ($n.newestSnapshot) { $snap = $n.newestSnapshot.date }
            $rows.Add([ordered]@{ id = $n.id; name = $n.hostname; protected = (Test-ProtectedSla $n.effectiveSlaDomain)
                    slaName = (& $slaNameOf $n); lastSnapshot = $snap })
        }
        $out['domainControllers'] = $rows.ToArray()
    }
    catch { $out['domainControllers'] = Get-RcNotAssessed $_.Exception.Message }
    if ((Test-IsMap $out['domains']) -and (Test-IsMap $out['domainControllers'])) {
        $ad = Get-RcNotAssessed 'both AD queries failed'
    }
    else { $ad = $out }

    try {
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($n in (Invoke-RscPaginateCapped $Client $entraQ 'azureAdDirectories' $cap).Nodes) {
            if ($n.isRelic) { continue }
            $rows.Add([ordered]@{ id = $n.id; name = $n.domainName; protected = (Test-ProtectedSla $n.effectiveSlaDomain)
                    slaName = (& $slaNameOf $n); lastSnapshot = $n.latestSnapshotTime; intuneEnabled = [bool]$n.isIntuneEnabled })
        }
        $entra = [ordered]@{ directories = $rows.ToArray() }
    }
    catch { $entra = Get-RcNotAssessed $_.Exception.Message }

    try {
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($n in (Invoke-RscPaginateCapped $Client $oktaQ 'snappableConnection' $cap).Nodes) {
            $id = $n.fid; if (-not $id) { $id = $n.id }
            $sn = $null
            if ($n.slaDomain) { $sn = $n.slaDomain.name }
            $rows.Add([ordered]@{ id = $id; name = $n.name; protected = ($n.protectionStatus -eq 'Protected')
                    slaName = $sn; lastSnapshot = $n.lastSnapshot })
        }
        $okta = [ordered]@{ tenants = $rows.ToArray() }
    }
    catch { $okta = Get-RcNotAssessed $_.Exception.Message }

    $parts = [ordered]@{ ad = $ad; entra = $entra; okta = $okta }
    $allBad = $true
    foreach ($p in $parts.Values) { if (-not (Test-RcNotAssessed $p)) { $allBad = $false } }
    if ($allBad) {
        $msgs = @($parts.Values | ForEach-Object { $_['error'] })
        return (Get-RcNotAssessed ('every directory query failed: ' + ($msgs -join '; ')))
    }
    return $parts
}

$script:QM365Orgs = @'
query M365Orgs($after: String) {
  o365Orgs(after: $after, first: 100) {
    count
    nodes {
      id name unprotectedUsersCount
      effectiveSlaDomain { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
'@
$script:QM365Mvc = @'
query Mvc($orgId: UUID!) {
  m365Mvc(orgId: $orgId, first: 1) { count }
}
'@
$script:QDevOpsSummary = @'
query DevOpsSummary($t: ManagedObjectType!) {
  devOpsProtectedObjectCountSummary(objectType: $t) { protectedCount totalCount }
}
'@

function Get-RcSaas($Client) {
    $orgsQ = $script:QM365Orgs
    $mvcQ = $script:QM365Mvc
    $devopsQ = $script:QDevOpsSummary
    $m365Types = 'O365Mailbox', 'O365Onedrive', 'O365SharePointDrive', 'O365SharePointList', 'O365Site', 'O365Teams',
    'O365Calendar'
    $gwsTypes = 'GOOGLE_WORKSPACE_USER_MAILBOX', 'GOOGLE_WORKSPACE_USER_DRIVE', 'GOOGLE_WORKSPACE_SHARED_DRIVE',
    'GOOGLE_WORKSPACE_GROUPS_METADATA'

    # One SaaS source failing must not hide the others.
    try {
        $orgs = New-Object System.Collections.Generic.List[object]
        $mvc = 0; $mvcOk = $true
        foreach ($n in (Invoke-RscPaginateCapped $Client $orgsQ 'o365Orgs' 1000).Nodes) {
            $slaOk = Test-ProtectedSla $n.effectiveSlaDomain
            $orgs.Add([ordered]@{ id = $n.id; name = $n.name; protected = $slaOk; unprotectedUsers = $n.unprotectedUsersCount })
            try { $mvc += (Invoke-RscQuery $Client $mvcQ @{ orgId = $n.id }).m365Mvc.count }
            catch { $mvcOk = $false }
        }
        # O365Org.workloadSummary needs a required workloadTypes argument and failed live (2026-11-11 pilot), so the
        # per-workload split comes from snappable counts. Keep in step with collectors/saas.py.
        $wlRows = New-Object System.Collections.Generic.List[object]
        if ($orgs.Count -gt 0) {
            foreach ($t in $m365Types) {
                $tn = Get-SnappableCount $Client @{ objectState = @('ACTIVE'); objectType = @($t) }
                $tp = Get-SnappableCount $Client @{ objectState = @('ACTIVE'); objectType = @($t); protectionStatus = @('Protected') }
                if ($tn) { $wlRows.Add([ordered]@{ key = $t; protected = $tp; unprotected = [Math]::Max($tn - $tp, 0) }) }
            }
        }
        $mvcOut = $null
        if ($mvcOk) { $mvcOut = $mvc }
        $m365 = [ordered]@{ orgs = $orgs.ToArray(); byWorkload = $wlRows.ToArray(); mvcProfiles = $mvcOut }
        if (-not $mvcOk) { $m365['mvcNote'] = 'm365Mvc failed for at least one org; count not reported' }
    }
    catch { $m365 = Get-RcNotAssessed $_.Exception.Message }

    try {
        $byType = New-Object System.Collections.Generic.List[object]
        $total = 0; $prot = 0
        foreach ($t in $gwsTypes) {
            $n = Get-SnappableCount $Client @{ objectState = @('ACTIVE'); objectType = @($t) }
            $p = Get-SnappableCount $Client @{ objectState = @('ACTIVE'); objectType = @($t); protectionStatus = @('Protected') }
            $byType.Add([ordered]@{ key = $t; objects = $n; protected = $p })
            $total += $n; $prot += $p
        }
        $gws = [ordered]@{ objects = $total; protected = $prot; byType = $byType.ToArray() }
    }
    catch { $gws = Get-RcNotAssessed $_.Exception.Message }

    $devops = {
        param($otype)
        try {
            $s = (Invoke-RscQuery $Client $devopsQ @{ t = $otype }).devOpsProtectedObjectCountSummary
            return [ordered]@{ repos = $s.totalCount; protected = $s.protectedCount; source = 'devOpsProtectedObjectCountSummary' }
        }
        catch {
            $flt = @{ objectState = @('ACTIVE'); objectType = @($otype) }
            $pf = @{ objectState = @('ACTIVE'); objectType = @($otype); protectionStatus = @('Protected') }
            $all = Get-SnappableCount $Client $flt
            return [ordered]@{ repos = $all; protected = (Get-SnappableCount $Client $pf); source = 'snappableConnection' }
        }
    }
    try { $github = & $devops 'GITHUB_REPOSITORY' } catch { $github = Get-RcNotAssessed $_.Exception.Message }
    try { $ado = & $devops 'AZURE_DEVOPS_REPOSITORY' } catch { $ado = Get-RcNotAssessed $_.Exception.Message }

    $parts = [ordered]@{ m365 = $m365; gws = $gws; github = $github; ado = $ado }
    $allBad = $true
    foreach ($p in $parts.Values) { if (-not (Test-RcNotAssessed $p)) { $allBad = $false } }
    if ($allBad) {
        $msgs = @($parts.Values | ForEach-Object { $_['error'] })
        return (Get-RcNotAssessed ('every SaaS query failed: ' + ($msgs -join '; ')))
    }
    return $parts
}

function New-LicCap([string]$Entitled = 'unknown', [string]$Source = 'no_licence_record') {
    return [ordered]@{ entitled = $Entitled; source = $Source }
}

$script:QM365License = @'
query {
  m365LicenseEntitlement { usersEntitled capacityEntitledInBytes }
}
'@
$script:QRcvEntitlements = @'
query {
  allRcvAccountEntitlements {
    entitlements { orderNumber entitlement { tier capacity isReplaced expirationDate } }
  }
}
'@

function Get-RcLicensing($Client) {
    $licensedQ = @'
query {
  allLicensedProducts {
    clusterProducts { product numClusters purchasedCapacityBytes registeredCapacityBytes nextExpiringTime }
  }
}
'@
    $m365Q = $script:QM365License
    $rcvQ = $script:QRcvEntitlements
    $caps = 'identity_recovery', 'orchestrated_recovery', 'anomaly', 'monitoring', 'hunting', 'sdd', 'm365', 'devops', 'rcv'
    $tierOrder = 'ARCHIVE', 'BACKUP', 'RECOVERY'  # lowest to highest

    $capMap = [ordered]@{}
    foreach ($c in $caps) { $capMap[$c] = New-LicCap }
    $out = [ordered]@{ capabilities = $capMap; rcvTier = $null }
    $errors = New-Object System.Collections.Generic.List[string]

    try {
        $rows = Get-List (Invoke-RscQuery $Client $rcvQ).allRcvAccountEntitlements.entitlements
        $live = @($rows | Where-Object { $_.entitlement -and -not $_.entitlement.isReplaced } | ForEach-Object { $_.entitlement })
        $best = -1
        foreach ($e in $live) { $i = [array]::IndexOf($tierOrder, [string]$e.tier); if ($i -gt $best) { $best = $i } }
        if ($live.Count -gt 0) { $capMap['rcv'] = New-LicCap 'yes' 'allRcvAccountEntitlements' }
        else { $capMap['rcv'] = New-LicCap 'unknown' 'allRcvAccountEntitlements:empty' }
        if ($best -ge 0) { $out['rcvTier'] = $tierOrder[$best] }
    }
    catch { $t = Get-Str $_.Exception.Message; $errors.Add('rcv: ' + $t.Substring(0, [Math]::Min(150, $t.Length))) }
    try {
        $r = (Invoke-RscQuery $Client $m365Q).m365LicenseEntitlement
        $users = $null; $bytes = $null
        if ($r) { $users = $r.usersEntitled; $bytes = $r.capacityEntitledInBytes }
        if (($null -ne $users -and $users -gt 0) -or ($null -ne $bytes -and $bytes -gt 0)) { $capMap['m365'] = New-LicCap 'yes' 'm365LicenseEntitlement' }
        else { $capMap['m365'] = New-LicCap 'unknown' 'm365LicenseEntitlement:zero_or_null' }
    }
    catch { $t = Get-Str $_.Exception.Message; $errors.Add('m365: ' + $t.Substring(0, [Math]::Min(150, $t.Length))) }
    try {
        $rows = Get-List (Invoke-RscQuery $Client $licensedQ).allLicensedProducts.clusterProducts
        $prods = New-Object System.Collections.Generic.List[object]
        foreach ($r in $rows) {
            $prods.Add([ordered]@{ product = $r.product; numClusters = $r.numClusters
                    purchasedBytes = $r.purchasedCapacityBytes; expires = $r.nextExpiringTime })
        }
        $out['products'] = $prods.ToArray()
    }
    catch { $t = Get-Str $_.Exception.Message; $errors.Add('products: ' + $t.Substring(0, [Math]::Min(150, $t.Length))) }
    if ($errors.Count -gt 0) {
        $out['errors'] = $errors.ToArray()
        if ($errors.Count -eq 3) {
            $msg = $errors -join '; '
            return [ordered]@{ error = $msg.Substring(0, [Math]::Min(300, $msg.Length)); notAssessed = $true }
        }
    }
    return $out
}

# Python datetime.isoformat() for a UTC value: microseconds only when non-zero, +00:00 suffix.
function Format-IsoPy([datetime]$T) {
    $u = $T.ToUniversalTime()
    $s = $u.ToString("yyyy-MM-dd'T'HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)
    $us = [int](($u.Ticks % 10000000) / 10)
    if ($us -ne 0) { $s += '.' + $us.ToString('000000') }
    return $s + '+00:00'
}

function ConvertTo-PyDate($Text) {
    if ($null -eq $Text) { return $null }
    $s = [string]$Text
    if ($s.StartsWith($script:DateMark)) { $s = $s.Substring($script:DateMark.Length) }
    $d = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $d }
    return $null
}

$script:RecoveryEventTypes = @('RECOVERY', 'LOCAL_RECOVERY', 'ISOLATED_RECOVERY', 'BULK_RECOVERY', 'SCHEDULE_RECOVERY', 'FAILOVER', 'TEST_FAILOVER')
$script:QRestoreSeries = @'
query Restores($after: String, $first: Int, $types: [EventType!], $since: DateTime) {
  activitySeriesConnection(after: $after, first: $first, sortBy: START_TIME, sortOrder: DESC,
                           filters: {lastActivityType: $types, startTimeGt: $since}) {
    count
    nodes { fid objectType lastActivityType lastActivityStatus startTime lastUpdated }
    pageInfo { hasNextPage endCursor }
  }
}
'@

function Get-RcRestores($Client) {
    $windowDays = 365
    $pageSize = 200
    $maxPages = 50  # 10,000 series; truncated is reported when the cap is hit
    $recoveryTypes = $script:RecoveryEventTypes
    $success = @('Success', 'TaskSuccess')
    $failure = @('Failure', 'TaskFailure')
    $seriesQ = $script:QRestoreSeries
    try {
        $now = [datetime]::UtcNow
        $since = Get-IsoUtc ($now.AddDays(-$windowDays))
        $nodes = New-Object System.Collections.Generic.List[object]
        $after = $null; $truncated = $false
        for ($page = 0; $page -lt $maxPages; $page++) {
            $conn = (Invoke-RscQuery $Client $seriesQ @{ after = $after; first = $pageSize; types = $recoveryTypes; since = $since }).activitySeriesConnection
            foreach ($n in @($conn.nodes)) { if ($null -ne $n) { $nodes.Add($n) } }
            if ($Client.Probe -or -not $conn.pageInfo.hasNextPage) { break }
            $after = $conn.pageInfo.endCursor
            if ($page -eq $maxPages - 1) { $truncated = $true }
        }
        $d30 = $now.AddDays(-30); $d90 = $now.AddDays(-90); $d365 = $now.AddDays(-365)
        $c30 = 0; $c90 = 0; $c365 = 0
        $byType = @{}; $byObj = @{}
        foreach ($n in $nodes) {
            $t = ConvertTo-PyDate $n.startTime
            if ($null -eq $t) { $t = ConvertTo-PyDate $n.lastUpdated }
            if ($null -eq $t) { continue }
            if ($t -ge $d30) { $c30++ }
            if ($t -ge $d90) { $c90++ }
            if ($t -ge $d365) { $c365++ }
            $ot = $n.objectType; if (-not $ot) { $ot = 'UNKNOWN' }
            if (-not $byType.ContainsKey($ot)) { $byType[$ot] = @{ lastSuccess = $null; lastFailure = $null } }
            $row = $byType[$ot]
            $iso = Format-IsoPy $t
            $st = $n.lastActivityStatus
            if ($success -contains $st) {
                if (-not $row.lastSuccess -or [string]::CompareOrdinal($iso, $row.lastSuccess) -gt 0) { $row.lastSuccess = $iso }
                $fid = $n.fid
                if ($fid -and (-not $byObj.ContainsKey($fid) -or [string]::CompareOrdinal($iso, $byObj[$fid]) -gt 0)) { $byObj[$fid] = $iso }
            }
            elseif ($failure -contains $st) {
                if (-not $row.lastFailure -or [string]::CompareOrdinal($iso, $row.lastFailure) -gt 0) { $row.lastFailure = $iso }
            }
        }
        $typeRows = New-Object System.Collections.Generic.List[object]
        foreach ($k in (Get-SortedOrdinal @($byType.Keys))) {
            $typeRows.Add([ordered]@{ key = $k; lastSuccess = $byType[$k].lastSuccess; lastFailure = $byType[$k].lastFailure })
        }
        $objRows = New-Object System.Collections.Generic.List[object]
        foreach ($k in (Get-SortedOrdinal @($byObj.Keys))) { $objRows.Add([ordered]@{ fid = $k; lastSuccess = $byObj[$k] }) }
        return [ordered]@{
            window_days = $windowDays
            counts      = [ordered]@{ d30 = $c30; d90 = $c90; d365 = $c365 }
            byType      = $typeRows.ToArray()
            byObject    = $objRows.ToArray()
            truncated   = $truncated
        }
    }
    catch {
        $m = Get-Str $_.Exception.Message
        return [ordered]@{ error = $m.Substring(0, [Math]::Min(300, $m.Length)); notAssessed = $true }
    }
}

$script:Collectors = [ordered]@{
    identity  = { param($c) Get-RcIdentity $c }
    mfa       = { param($c) Get-RcMfa $c }
    quorum    = { param($c) Get-RcQuorum $c }
    inventory = { param($c) Get-RcInventory $c }
    dhrc      = { param($c) Get-RcDhrc $c }
    sla       = { param($c) Get-RcSla $c }
    access    = { param($c) Get-RcAccess $c }
    clusters  = { param($c) Get-RcClusters $c }
    threat    = { param($c) Get-RcThreat $c }
    detection = { param($c) Get-RcDetection $c }
    recovery  = { param($c) Get-RcRecovery $c }
    offsite   = { param($c) Get-RcOffsite $c }
    archive   = { param($c) Get-RcArchive $c }
    placement = { param($c) Get-RcPlacement $c }
    protected = { param($c) Get-RcProtected $c }
    directory = { param($c) Get-RcDirectory $c }
    saas      = { param($c) Get-RcSaas $c }
    licensing = { param($c) Get-RcLicensing $c }
    restores  = { param($c) Get-RcRestores $c }
}

# ---------------------------------------------------------------------------------------------------------------
# Redaction (port of redact.py). Pseudonyms are <kind>-<8 hex> from a random per-run salt. The bundle is changed in
# place: the raw bundle is written to disk before this runs.
# ---------------------------------------------------------------------------------------------------------------

$script:BuiltinRoles = @('Administrator', 'Owner', 'Read-only Administrator', 'QAuth Admin', 'QAuth Approver')
$script:EmailRe = [regex]"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"

function New-Pseudonymizer {
    $saltBytes = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($saltBytes); $rng.Dispose()
    return @{
        Salt = ([BitConverter]::ToString($saltBytes) -replace '-', '').ToLower()
        Map  = [ordered]@{}
        Sha  = [Security.Cryptography.SHA256]::Create()
    }
}

function Get-Pseudonym($Ps, [string]$Kind, $Value) {
    if ($null -eq $Value -or "$Value" -eq '') { return $Value }
    $key = "${Kind}:$Value"
    if (-not $Ps.Map.Contains($key)) {
        $hash = $Ps.Sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$($Ps.Salt)|$key"))
        $hex = ([BitConverter]::ToString($hash) -replace '-', '').ToLower().Substring(0, 8)
        $Ps.Map[$key] = "$Kind-$hex"
    }
    return $Ps.Map[$key]
}

function Protect-Role($Ps, $Role) {
    if (-not (Test-IsMap $Role)) { return }
    if ((Test-Prop $Role 'name') -and $script:BuiltinRoles -notcontains (Get-Prop $Role 'name')) {
        Set-Prop $Role 'name' (Get-Pseudonym $Ps 'role' (Get-Prop $Role 'name'))
    }
    if (Get-Prop $Role 'description') { Set-Prop $Role 'description' 'withheld by redaction' }
    if (Test-Prop $Role 'id') { Set-Prop $Role 'id' (Get-Pseudonym $Ps 'role' (Get-Prop $Role 'id')) }
}

function Protect-Field($Ps, $Obj, [string]$Name, [string]$Kind) {
    Set-Prop $Obj $Name (Get-Pseudonym $Ps $Kind (Get-Prop $Obj $Name))
}

function Hide-ErrorText($Node) {
    if ($Node -is [System.Array]) { foreach ($v in $Node) { Hide-ErrorText $v }; return }
    if (-not (Test-IsMap $Node)) { return }
    if (Test-Prop $Node 'error') { Set-Prop $Node 'error' 'withheld by redaction' }
    $messages = Get-Prop $Node 'errors'
    if ($messages -is [Array]) {
        Set-Prop $Node 'errors' @($messages | ForEach-Object { 'withheld by redaction' })
    }
    foreach ($n in (Get-PropNames $Node)) { Hide-ErrorText (Get-Prop $Node $n) }
}

function Protect-Bundle($Bundle) {
    $ps = New-Pseudonymizer
    $d = $Bundle.data
    $sect = { param($name) $v = Get-Prop $d $name; if ($null -eq $v) { [ordered]@{} } else { $v } }

    # Identity
    foreach ($u in (Get-List (Get-Prop (& $sect 'identity') 'users'))) {
        Protect-Field $ps $u 'id' 'user'
        Protect-Field $ps $u 'email' 'email'
        if (Test-Prop $u 'username') { Protect-Field $ps $u 'username' 'user' }
        foreach ($r in (Get-List (Get-Prop $u 'roles'))) { Protect-Role $ps $r }
    }

    # Access
    $a = & $sect 'access'
    $svc = Get-Prop $a 'serviceAccounts'
    if ($svc -is [System.Array]) {
        foreach ($s in $svc) {
            Protect-Field $ps $s 'name' 'svc'
            Protect-Field $ps $s 'clientId' 'client'
            foreach ($r in (Get-List (Get-Prop $s 'roles'))) { Protect-Role $ps $r }
        }
    }
    if ((Get-Prop $a 'roles') -is [System.Array]) { foreach ($r in (Get-Prop $a 'roles')) { Protect-Role $ps $r } }
    if ((Get-Prop $a 'ssoGroups') -is [System.Array]) {
        foreach ($g in (Get-Prop $a 'ssoGroups')) {
            Protect-Field $ps $g 'groupId' 'group'
            Protect-Field $ps $g 'groupName' 'group'
            Protect-Field $ps $g 'domainName' 'idp'
            foreach ($r in (Get-List (Get-Prop $g 'roles'))) { Protect-Role $ps $r }
        }
    }
    $ip = Get-Prop $a 'ipAllowlist'
    if ((Test-IsMap $ip) -and (Get-Prop $ip 'ipCidrs') -is [System.Array]) {
        Set-Prop $ip 'ipCidrs' @(foreach ($c in (Get-Prop $ip 'ipCidrs')) { Get-Pseudonym $ps 'ip' $c })
    }
    if ((Get-Prop $a 'identityProviders') -is [System.Array]) {
        foreach ($p in (Get-Prop $a 'identityProviders')) { Protect-Field $ps $p 'name' 'idp' }
    }

    # Quorum
    $q = & $sect 'quorum'
    $orgs = Get-Prop $q 'orgs'
    if (Test-IsMap $orgs) {
        $new = [ordered]@{}
        foreach ($k in (Get-PropNames $orgs)) { $new[(Get-Pseudonym $ps 'org' $k)] = Get-Pseudonym $ps 'org' (Get-Prop $orgs $k) }
        Set-Prop $q 'orgs' $new
    }
    $cfg = Get-Prop $q 'config'
    if (Test-IsMap $cfg) {
        $new = [ordered]@{}
        foreach ($k in (Get-PropNames $cfg)) { $new[(Get-Pseudonym $ps 'org' $k)] = Get-Prop $cfg $k }
        Set-Prop $q 'config' $new
    }
    foreach ($p in (Get-List (Get-Prop $q 'policies'))) {
        Protect-Field $ps $p 'policyId' 'policy'
        Protect-Field $ps $p 'policyName' 'policy'
        Protect-Field $ps $p 'orgId' 'org'
        Protect-Field $ps $p 'orgName' 'org'
    }

    # SLAs: names identify business units
    foreach ($s in (Get-List (Get-Prop (& $sect 'sla') 'slas'))) {
        Protect-Field $ps $s 'id' 'sla'
        Protect-Field $ps $s 'name' 'sla'
    }
    # NAS Cloud Direct policy names are SLA names too; same kind so one name keeps one pseudonym.
    $ncd = Get-Prop (& $sect 'sla') 'ncd'
    if (Test-IsMap $ncd) {
        foreach ($k in @('unreadable', 'notFound', 'policyNames')) {
            if (Test-Prop $ncd $k) { Set-Prop $ncd $k @(Get-List (Get-Prop $ncd $k) | ForEach-Object { Get-Pseudonym $ps 'sla' $_ }) }
        }
    }

    # Offsite: SLA, archive location and replication cluster names. Scoring reads only the counts.
    foreach ($s in (Get-List (Get-Prop (& $sect 'offsite') 'slas'))) {
        Protect-Field $ps $s 'name' 'sla'
        foreach ($t in (Get-List (Get-Prop $s 'archiveTargets'))) {
            Protect-Field $ps $t 'name' 'archive'
            # Same pseudonym as the clusters section, so the report can still join a cluster to its archive.
            if (Test-Prop $t 'clusterId') { Protect-Field $ps $t 'clusterId' 'cluster' }
        }
        foreach ($t in (Get-List (Get-Prop $s 'replicationTargets'))) { Protect-Field $ps $t 'cluster' 'cluster' }
    }

    # Archive targets: location names identify sites and business units. Totals are computed from bytes and type.
    $archTargets = Get-Prop (& $sect 'archive') 'targets'
    if ($archTargets -is [array]) {
        foreach ($t in $archTargets) {
            Protect-Field $ps $t 'id' 'archive'
            Protect-Field $ps $t 'name' 'archive'
        }
    }

    # Recovery plans: names identify applications and business units.
    # Plan ids are RSC object ids; nothing joins on them outside this section, so they take the plan kind too.
    foreach ($p in (Get-List (Get-Prop (& $sect 'recovery') 'plans'))) {
        Protect-Field $ps $p 'name' 'plan'
        if (Test-Prop $p 'id') { Protect-Field $ps $p 'id' 'plan' }
    }

    # Clusters
    foreach ($c in (Get-List (Get-Prop (& $sect 'clusters') 'clusters'))) {
        Protect-Field $ps $c 'id' 'cluster'
        Protect-Field $ps $c 'name' 'cluster'
    }

    # Inventory
    $inv = & $sect 'inventory'
    $un = Get-Prop $inv 'unprotected'; if ($null -eq $un) { $un = [ordered]@{} }
    foreach ($r in (Get-List (Get-Prop $un 'rows'))) {
        Protect-Field $ps $r 'id' 'obj'
        Protect-Field $ps $r 'name' 'obj'
        Protect-Field $ps $r 'location' 'loc'
        Protect-Field $ps $r 'clusterName' 'cluster'
    }
    foreach ($pair in @(@('byCluster', 'cluster'), @('byLocation', 'loc'))) {
        foreach ($t in (Get-List (Get-Prop $un $pair[0]))) { Protect-Field $ps $t 'key' $pair[1] }
    }
    $env = Get-Prop $inv 'vmEnvironment'; if ($null -eq $env) { $env = [ordered]@{} }
    # SLA ids: same kind as sla.slas[].id so one SLA keeps one pseudonym.
    foreach ($t in (Get-List (Get-Prop $env 'slaIdCounts'))) { Protect-Field $ps $t 'key' 'sla' }
    foreach ($t in (Get-List (Get-Prop $env 'matchedText'))) { Protect-Field $ps $t 'key' 'obj' }
    foreach ($v in (Get-List (Get-Prop $env 'unprotectedNonProd'))) {
        Protect-Field $ps $v 'name' 'obj'
        Protect-Field $ps $v 'cluster' 'cluster'
        $pairs = New-Object System.Collections.Generic.List[object]
        foreach ($sig in (Get-Prop $v 'signals')) { $pairs.Add(@($sig[0], (Get-Pseudonym $ps 'obj' $sig[1]))) }
        Set-Prop $v 'signals' $pairs.ToArray()
    }

    # Threat monitoring roots (cloud account / subscription names and ids).
    # CDM_CLUSTER items are clusters, so they share pseudonyms with the clusters section. Clusters RSC could not
    # read (notAssessed) carry the same names and ids. Keep in step with redact.py.
    $roots = Get-Prop (& $sect 'threat') 'roots'
    if (Test-IsMap $roots) {
        foreach ($rn in (Get-PropNames $roots)) {
            $root = Get-Prop $roots $rn
            if (-not (Test-IsMap $root)) { continue }
            $kind = if ($rn -eq 'CDM_CLUSTER') { 'cluster' } else { 'acct' }
            # Two loops, not one concatenated list: a function that returns one dictionary unrolls it, and
            # adding two dictionaries merges them instead of building a list.
            foreach ($key in 'items', 'notAssessed') {
                foreach ($i in (Get-List (Get-Prop $root $key))) {
                    Protect-Field $ps $i 'id' $kind
                    Protect-Field $ps $i 'name' $kind
                }
            }
        }
    }

    # Alerting. Drop raw webhook records from bundles collected by older versions; no rule reads them.
    $wh = Get-Prop (& $sect 'detection') 'webhooks'
    if (Test-IsMap $wh) { Remove-Prop $wh 'items' }

    # Restart estate sections (protected, directory, saas). Same kinds as the sections above so one real name keeps
    # one pseudonym everywhere. Keep in step with redact.py _redact_estate.
    foreach ($r in (Get-List (Get-Prop (& $sect 'protected') 'rows'))) {
        Protect-Field $ps $r 'fid' 'obj'
        Protect-Field $ps $r 'name' 'obj'
        Protect-Field $ps $r 'clusterName' 'cluster'
        Protect-Field $ps $r 'slaName' 'sla'
    }
    # Per-object placement: same kinds as protected.rows so a row keeps its join once redacted. Locations are inventory
    # paths. Keep in step with redact.py _redact_estate.
    foreach ($r in (Get-List (Get-Prop (& $sect 'placement') 'rows'))) {
        Protect-Field $ps $r 'fid' 'obj'
        Protect-Field $ps $r 'name' 'obj'
        Protect-Field $ps $r 'location' 'loc'
        Protect-Field $ps $r 'clusterName' 'cluster'
        Protect-Field $ps $r 'slaName' 'sla'
        # Two separate loops, not one over a joined array: @a + @b can put a null in the pipeline, and Protect-Field
        # cannot take one.
        foreach ($listName in @('archiveTargets', 'actual')) {
            foreach ($t in (Get-List (Get-Prop $r $listName))) {
                if ($null -eq $t) { continue }
                Protect-Field $ps $t 'name' 'archive'
                if (Get-Prop $t 'region') { Protect-Field $ps $t 'region' 'region' }
            }
        }
    }
    foreach ($g in (Get-List (Get-Prop (& $sect 'placement') 'byBrik'))) { Protect-Field $ps $g 'key' 'cluster' }
    # Cloud Direct shares: names, export paths and the NAS system are customer data.
    foreach ($r in (Get-List (Get-Prop (& $sect 'placement') 'ncdShares'))) {
        Protect-Field $ps $r 'fid' 'obj'
        Protect-Field $ps $r 'name' 'obj'
        Protect-Field $ps $r 'location' 'loc'
        Protect-Field $ps $r 'clusterName' 'cluster'
        Protect-Field $ps $r 'slaName' 'sla'
        foreach ($t in (Get-List (Get-Prop $r 'actual'))) {
            Protect-Field $ps $t 'name' 'archive'
            if (Get-Prop $t 'region') { Protect-Field $ps $t 'region' 'region' }
        }
    }
    # A target RSC could not read is named in actualErrors. Those names identify locations.
    $ae = Get-Prop (& $sect 'placement') 'actualErrors'
    if (Test-IsMap $ae) {
        foreach ($k in @($ae.Keys)) {
            foreach ($u in (Get-List (Get-Prop $ae[$k] 'unread'))) {
                Protect-Field $ps $u 'name' 'archive'
                Set-Prop $u 'error' 'withheld by redaction'
            }
        }
    }
    # Per-object restores: same object id as protected.rows[].fid, so the same kind keeps the join. Keep in step with
    # redact.py _redact_estate.
    foreach ($r in (Get-List (Get-Prop (& $sect 'restores') 'byObject'))) { Protect-Field $ps $r 'fid' 'obj' }
    $protectItems = {
        param($lst, [string]$kind)
        if ($lst -is [array]) {
            foreach ($i in $lst) {
                Protect-Field $ps $i 'id' $kind
                Protect-Field $ps $i 'name' $kind
                if (Get-Prop $i 'slaName') { Protect-Field $ps $i 'slaName' 'sla' }
            }
        }
    }
    $dirSec = & $sect 'directory'
    $adSec = Get-Prop $dirSec 'ad'
    & $protectItems (Get-Prop $adSec 'domains') 'dir'
    & $protectItems (Get-Prop $adSec 'domainControllers') 'obj'
    & $protectItems (Get-Prop (Get-Prop $dirSec 'entra') 'directories') 'dir'
    & $protectItems (Get-Prop (Get-Prop $dirSec 'okta') 'tenants') 'dir'
    & $protectItems (Get-Prop (Get-Prop (& $sect 'saas') 'm365') 'orgs') 'org'

    # Error stubs can echo ids or hostnames from the API; keep the shape, drop the text.
    foreach ($name in (Get-PropNames $Bundle.status)) {
        if ((Get-Prop $Bundle.status $name) -notin @('ok', 'partial')) { Set-Prop $Bundle.status $name 'error (detail withheld by redaction)' }
    }
    Hide-ErrorText $d
    Set-Prop $Bundle 'redacted' $true

    # Last line of defense: any email still present anywhere is pseudonymized. Done on the serialized text so the
    # bundle is never re-parsed (Windows PowerShell 5.1 cannot parse JSON over 2 MB).
    $text = ConvertTo-BundleJson $Bundle
    $text = $script:EmailRe.Replace($text, [Text.RegularExpressions.MatchEvaluator] { param($m) Get-Pseudonym $ps 'email' $m.Value })
    return [pscustomobject]@{
        Json = (Remove-DateMark $text)
        Map  = [ordered]@{ salt_note = 'keep this file; it reverses the pseudonyms'; map = $ps.Map }
    }
}

# ---------------------------------------------------------------------------------------------------------------
# Restart readiness interview (port of interview/schema.py). The question bank is the shared interview/questions.json,
# never duplicated here. Error text never echoes free-text cells: only ids, statuses and row numbers.
# ---------------------------------------------------------------------------------------------------------------

$script:InterviewColumns = @('service_id', 'service', 'condition_no', 'question', 'status', 'tested_rto_hours',
    'last_tested', 'owner_role', 'evidence_note', 'not_applicable', 'runs', 'critical', 'independent_copy', 'last_restore')
$script:DeclaredFields = @('runs', 'critical', 'independent_copy', 'last_restore')
# Old status -> declared answers (D6). in_scope reads as runs plus critical. Keep in step with interview/schema.py.
$script:StatusToDeclared = @{ in_scope = @('yes', 'yes'); out_of_scope = @('yes', 'no'); not_applicable = @('no', 'unknown'); not_discussed = @('unknown', 'unknown') }
$script:ScopeStatuses = @('in_scope', 'out_of_scope', 'not_discussed')
$script:WorkloadStatuses = @('in_scope', 'out_of_scope', 'not_applicable', 'not_discussed')

function Get-InterviewBank {
    $path = Join-Path $PSScriptRoot 'interview/questions.json'
    return ((Get-Content -LiteralPath $path -Raw -Encoding UTF8) | ConvertFrom-Json)
}

# The workload catalog is the single source for W rows (interview/workloads.json). Ids must be unique and must not
# collide with any bank id once prefixed with W.
function Get-WorkloadCatalog($Bank = $null) {
    $path = Join-Path $PSScriptRoot 'interview/workloads.json'
    $cat = ((Get-Content -LiteralPath $path -Raw -Encoding UTF8) | ConvertFrom-Json)
    if ($null -ne $Bank) {
        $taken = New-Object System.Collections.Generic.HashSet[string]
        foreach ($x in @($Bank.scope)) {
            if ($null -ne $x) { [void]$taken.Add([string]$x.id) }
        }
        $seen = New-Object System.Collections.Generic.HashSet[string]
        foreach ($w in @($cat.workloads)) {
            $wid = [string]$w.id
            if (-not $wid.Trim() -or $wid -ne $wid.Trim()) { throw "workload id is empty or has stray whitespace" }
            if (-not $seen.Add($wid)) { throw "duplicate workload id $wid" }
            if ($taken.Contains('W.' + $wid)) { throw "workload id $wid collides with another item" }
        }
    }
    return $cat
}

function ConvertTo-CsvField([string]$Value) {
    if ($Value -match '[",\r\n]') { return '"' + $Value.Replace('"', '""') + '"' }
    return $Value
}

# One template row: the ten original cells, then runs, critical, independent_copy, last_restore.
function Get-TemplateRowLine([string]$Id, [string]$Service, [string]$Question, $Carry) {
    $c = @{ status = ''; owner_role = ''; evidence_note = ''; runs = ''; critical = ''; independent_copy = ''; last_restore = '' }
    if ($null -ne $Carry -and $Carry.ContainsKey($Id)) { foreach ($k in @($Carry[$Id].Keys)) { $c[$k] = $Carry[$Id][$k] } }
    $cells = @((ConvertTo-CsvField $Id), (ConvertTo-CsvField $Service), '1', (ConvertTo-CsvField $Question),
        (ConvertTo-CsvField $c.status), '', '', (ConvertTo-CsvField $c.owner_role), (ConvertTo-CsvField $c.evidence_note), '',
        (ConvertTo-CsvField $c.runs), (ConvertTo-CsvField $c.critical), (ConvertTo-CsvField $c.independent_copy),
        (ConvertTo-CsvField $c.last_restore))
    return ($cells -join ',')
}

function Add-WorkloadTemplateRows($Lines, $Catalog, $Carry) {
    foreach ($w in @($Catalog.workloads)) {
        $name = [string]$w.name
        $q = "Do you run ${name}? If so, is it critical to restart, is it protected independently of production, and when did you last restore it?"
        $Lines.Add((Get-TemplateRowLine ('W.' + [string]$w.id) ('Workload: ' + $name) $q $Carry))
    }
}

function Write-CsvLines($Lines, [string]$Path) {
    # UTF-8 with BOM and CRLF line ends, as Python's csv writer does, so Excel opens it cleanly.
    $crlf = [string][char]13 + [string][char]10
    [IO.File]::WriteAllText($Path, (($Lines -join $crlf) + $crlf), (New-Object Text.UTF8Encoding($true)))
}

# Scope and workload answers from a scoping CSV, validated, keyed by service_id. Errors name rows and ids only.
function Read-ScopingCarry([string]$CsvPath, $Bank, $Catalog) {
    $scopeIds = New-Object System.Collections.Generic.HashSet[string]
    foreach ($sc in @($Bank.scope)) { if ($null -ne $sc) { [void]$scopeIds.Add([string]$sc.id) } }
    $wlIds = New-Object System.Collections.Generic.HashSet[string]
    foreach ($w in @($Catalog.workloads)) { [void]$wlIds.Add('W.' + [string]$w.id) }
    $carry = @{}
    $rownum = 1
    foreach ($row in @(Import-Csv -LiteralPath $CsvPath -Encoding UTF8)) {
        $rownum++
        $sid = (Get-Str $row.service_id).Trim()
        if ($scopeIds.Contains($sid)) { [void](Get-ScopeStatus $row.status $rownum) }
        elseif ($wlIds.Contains($sid)) { [void](Get-WorkloadStatus $row.status $rownum) }
        elseif ($sid.StartsWith('W.')) { throw "row ${rownum}: unknown workload id $sid" }
        else { continue }
        $declared = Get-DeclaredAnswers $row $rownum
        $status = (Get-Str $row.status).Trim()
        if (-not $status -and ((Get-Str $row.runs).Trim() -or (Get-Str $row.critical).Trim())) { $status = Get-StatusFromDeclared $declared }
        $carry[$sid] = @{ status = $status; owner_role = (Get-Str $row.owner_role).Trim()
                          evidence_note = (Get-Str $row.evidence_note).Trim()
                          runs = (Get-Str $row.runs).Trim(); critical = (Get-Str $row.critical).Trim()
                          independent_copy = (Get-Str $row.independent_copy).Trim(); last_restore = (Get-Str $row.last_restore).Trim() }
    }
    return $carry
}

function Get-YesNoUnknown($Raw, [string]$Field, [int]$RowNum) {
    $v = (Get-Str $Raw).Trim().ToLowerInvariant()
    if (-not $v) { return 'unknown' }
    if (@('yes', 'no', 'unknown') -notcontains $v) { throw "row ${RowNum}: invalid $Field answer (must be one of yes, no, unknown)" }
    return $v
}

function Get-LastRestore($Raw, [int]$RowNum) {
    $v = (Get-Str $Raw).Trim().ToLowerInvariant()
    if (-not $v) { return 'unknown' }
    if (@('never', 'unknown') -contains $v) { return $v }
    if ($v -match '^[0-9]{4}-[0-9]{2}$' -and [int]$v.Substring(5) -ge 1 -and [int]$v.Substring(5) -le 12) { return $v }
    throw "row ${RowNum}: invalid last_restore answer (must be YYYY-MM, never or unknown)"
}

# One CSV row -> runs, critical, independent_copy, last_restore. Explicit columns win; an old status maps per D6.
function Get-DeclaredAnswers($Row, [int]$RowNum) {
    $out = [ordered]@{ runs = (Get-YesNoUnknown $Row.runs 'runs' $RowNum); critical = (Get-YesNoUnknown $Row.critical 'critical' $RowNum)
        independent_copy = (Get-YesNoUnknown $Row.independent_copy 'independent_copy' $RowNum); last_restore = (Get-LastRestore $Row.last_restore $RowNum) }
    $raw = (Get-Str $Row.status).Trim()
    if ($raw) {
        $m = $script:StatusToDeclared[(Get-WorkloadStatus $raw $RowNum)]
        if ($out.runs -eq 'unknown') { $out.runs = $m[0] }
        if ($out.critical -eq 'unknown') { $out.critical = $m[1] }
    }
    return $out
}

function Get-StatusFromDeclared($D) {
    if ($D.runs -eq 'no') { return 'not_applicable' }
    if ($D.runs -eq 'yes' -and $D.critical -eq 'yes') { return 'in_scope' }
    if ($D.runs -eq 'yes' -and $D.critical -eq 'no') { return 'out_of_scope' }
    return 'not_discussed'
}

function Write-ScopingTemplate([string]$Path, [string]$FromCsv = '') {
    $bank = Get-InterviewBank
    $catalog = Get-WorkloadCatalog $bank
    $carry = $null
    if ($FromCsv) { $carry = Read-ScopingCarry $FromCsv $bank $catalog }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add(($script:InterviewColumns -join ','))
    foreach ($sc in @($bank.scope)) {
        $id = [string]$sc.id
        $lines.Add((Get-TemplateRowLine $id ('Scope: ' + (Get-Str $sc.group)) (Get-Str $sc.question) $carry))
    }
    Add-WorkloadTemplateRows $lines $catalog $carry
    Write-CsvLines $lines $Path
}

# A blank scope answer is not_discussed, never in_scope: silence must not read as a decision.
function Get-ScopeStatus($Raw, [int]$RowNum) {
    $v = (Get-Str $Raw).Trim().ToLowerInvariant().Replace(' ', '_').Replace('-', '_')
    if (-not $v) { return 'not_discussed' }
    if ($script:ScopeStatuses -notcontains $v) {
        throw "row ${RowNum}: invalid scope answer (must be one of $($script:ScopeStatuses -join ', '))"
    }
    return $v
}

# A blank workload answer is not_discussed, never in_scope. not_applicable here means "we do not have this".
function Get-WorkloadStatus($Raw, [int]$RowNum) {
    $v = (Get-Str $Raw).Trim().ToLowerInvariant().Replace(' ', '_').Replace('-', '_')
    if (-not $v) { return 'not_discussed' }
    if ($script:WorkloadStatuses -notcontains $v) {
        throw "row ${RowNum}: invalid workload answer (must be one of $($script:WorkloadStatuses -join ', '))"
    }
    return $v
}

# ---------------------------------------------------------------------------------------------------------------
# Preflight and main
# ---------------------------------------------------------------------------------------------------------------

function Get-Failures($Node, [string]$Path = '') {
    if ($Node -is [Array]) {
        for ($i = 0; $i -lt $Node.Length; $i++) { Get-Failures ($Node[$i]) "${Path}[$i]" }
        return
    }
    if (-not (Test-IsMap $Node)) { return }
    if (Test-Prop $Node 'error') {
        [pscustomobject]@{ Path = $(if ($Path) { $Path } else { '(root)' }); Message = [string](Get-Prop $Node 'error') }
        return
    }
    foreach ($n in (Get-PropNames $Node)) {
        $v = Get-Prop $Node $n
        # Some collectors (licensing) keep an "errors" list beside partial data. Mirrors preflight.py failures().
        if ($n -eq 'errors' -and $v -is [System.Collections.IEnumerable] -and $v -isnot [string] -and -not (Test-IsMap $v)) {
            foreach ($m in $v) {
                [pscustomobject]@{ Path = $(if ($Path) { "$Path.errors" } else { 'errors' }); Message = [string]$m }
            }
            continue
        }
        Get-Failures $v $(if ($Path) { "$Path.$n" } else { $n })
    }
}

# Permissions whose absence is silent: an empty answer, not a denial. Mirrors preflight.py SILENT_PERMS.
$script:SilentPerms = [ordered]@{
    VIEW_TPR_POLICY        = 'quorum policies read as none'
    VIEW_TPR_CONFIGURATION = 'quorum settings read as none'
    VIEW_ORGANIZATION      = 'quorum organisations read as none'
    VIEW_CLUSTER_LICENSES  = 'cluster licence products read as unknown'
}
$script:QOwnRoles = 'query { currentUser { roles { id name } } }'
$script:QRolePerms = 'query R($ids: [String!]!) { getRolesByIds(roleIds: $ids) { name effectivePermissions { operation } } }'

# Returns @{ Missing = ordered map or $null; Reason = string or $null }. Mirrors preflight.py silent_gaps().
function Get-SilentGaps($Client) {
    try {
        $roles = @((Invoke-RscQuery $Client $script:QOwnRoles @{} -Strict).currentUser.roles | Where-Object { $_ })
        if (-not $roles.Count) { return @{ Missing = $null; Reason = 'the account reports no roles' } }
        $got = @((Invoke-RscQuery $Client $script:QRolePerms @{ ids = @($roles | ForEach-Object { $_.id }) } -Strict).getRolesByIds)
    }
    catch { return @{ Missing = $null; Reason = (Get-Str $_.Exception.Message) } }
    $ops = @{}
    foreach ($r in $got) { foreach ($p in @($r.effectivePermissions)) { if ($p) { $ops[$p.operation] = $true } } }
    $missing = [ordered]@{}
    foreach ($k in $script:SilentPerms.Keys) { if (-not $ops.ContainsKey($k)) { $missing[$k] = $script:SilentPerms[$k] } }
    return @{ Missing = $missing; Reason = $null }
}

# Probes each restart query on its own, strictly. Several restart collectors fall back quietly when a query is denied
# (m365Mvc, devOpsProtectedObjectCountSummary, the licence queries), and a denied nested field comes back null with
# partial data, so the collector pass alone can print ok. Same query strings as the collectors. Mirrors preflight.py.
function Get-RestartProbes($Client) {
    $since = Get-IsoUtc ([datetime]::UtcNow.AddDays(-365))
    $probes = @(
        @('snappableConnection (protected filter)', $script:QProtected, @{ after = $null }),
        @('activeDirectoryDomains', $script:QAdDomains, @{ after = $null }),
        @('activeDirectoryDomainControllers', $script:QAdDomainControllers, @{ after = $null }),
        @('azureAdDirectories', $script:QEntraDirectories, @{ after = $null }),
        @('o365Orgs', $script:QM365Orgs, @{ after = $null }),
        @('m365Mvc', $script:QM365Mvc, 'mvc'),
        @('devOpsProtectedObjectCountSummary', $script:QDevOpsSummary, @{ t = 'GITHUB_REPOSITORY' }),
        @('m365LicenseEntitlement', $script:QM365License, @{}),
        @('allRcvAccountEntitlements', $script:QRcvEntitlements, @{}),
        @('activitySeriesConnection', $script:QRestoreSeries, @{ after = $null; first = 1; types = $script:RecoveryEventTypes; since = $since }),
        @('recoveryPlansBasicInfo.latestRecovery.recoveryType', $script:QRecoveryPlans, @{ after = $null })
    )
    foreach ($p in $probes) {
        $err = $null
        try {
            $vars = $p[2]
            if ($vars -is [string]) {
                # m365Mvc needs a real orgId; with no M365 org there is nothing to probe.
                $orgs = @((Invoke-RscQuery $Client $script:QM365Orgs @{ after = $null } -Strict).o365Orgs.nodes)
                if (-not $orgs.Count -or $null -eq $orgs[0]) {
                    [pscustomobject]@{ Name = $p[0]; Error = 'skip: nothing to test against (no M365 org on this tenant)' }
                    continue
                }
                $vars = @{ orgId = $orgs[0].id }
            }
            $null = Invoke-RscQuery $Client $p[1] $vars -Strict
        }
        catch {
            $err = Get-Str $_.Exception.Message
            # RSC's answer when a tenant feature is off. No permission fixes it, so it is not a role problem.
            if ($err.Contains('appropriate features enabled')) {
                $err = 'n/a: feature not enabled on this tenant (not a permission; reported as unknown)'
            }
        }
        [pscustomobject]@{ Name = $p[0]; Error = $err }
    }
}

# Default: every collector runs in probe mode, one record per page and one page per connection, so each query is
# asked once and a denied field is named. That answers "can this role read it" in minutes on any tenant size.
# -Full runs every collector to completion (as long as a real collection) and also surfaces data-dependent errors
# such as an archive target RSC cannot read.
function Invoke-Preflight($Client, [bool]$Full = $false) {
    Write-Host "authenticated to $($Client.GqlUrl.Split('/api')[0])"
    $Client.Probe = -not $Full
    Write-Host $(if ($Full) { 'mode: full (every object, as long as a collection)' } else { 'mode: probe (one record per query; -Full to walk every object)' })
    $bad = 0
    $started = Get-Date
    foreach ($name in $script:Collectors.Keys) {
        $t0 = Get-Date
        try { $data = & $script:Collectors[$name] $Client }
        catch {
            $bad++
            Write-Host ("FAIL  {0}: {1}" -f $name, (Get-Str $_.Exception.Message).Substring(0, [Math]::Min(140, (Get-Str $_.Exception.Message).Length)))
            continue
        }
        $secs = '{0,5:N1}s' -f ((Get-Date) - $t0).TotalSeconds
        $sub = @(Get-Failures $data)
        if ($sub.Count) {
            $bad += $sub.Count
            foreach ($f in $sub) { Write-Host ("FAIL  {0}.{1}: {2}" -f $name, $f.Path, $f.Message.Substring(0, [Math]::Min(140, $f.Message.Length))) }
        }
        else { Write-Host "ok    $name  $secs" }
    }
    Write-Host 'restart query probes:'
    foreach ($p in (Get-RestartProbes $Client)) {
        if ($null -eq $p.Error) { Write-Host "ok    $($p.Name)" }
        elseif ($p.Error.StartsWith('skip:')) { Write-Host "skip  $($p.Name): $($p.Error.Substring(6))" }
        elseif ($p.Error.StartsWith('n/a:')) { Write-Host "n/a   $($p.Name): $($p.Error.Substring(5))" }
        else {
            $bad++
            Write-Host ("FAIL  {0}: {1}" -f $p.Name, $p.Error.Substring(0, [Math]::Min(140, $p.Error.Length)))
        }
    }
    Write-Host 'silent-gap permissions (an empty answer, not a denial, if missing):'
    $gaps = Get-SilentGaps $Client
    if ($null -eq $gaps.Missing) {
        $bad++
        Write-Host ("FAIL  could not read this account's role permissions, so these are unverified: {0}" -f $gaps.Reason.Substring(0, [Math]::Min(120, $gaps.Reason.Length)))
        Write-Host ("      check the role holds {0}" -f ($script:SilentPerms.Keys -join ', '))
    }
    elseif ($gaps.Missing.Count) {
        foreach ($k in $gaps.Missing.Keys) { $bad++; Write-Host "FAIL  $k not granted: $($gaps.Missing[$k])" }
    }
    else { Write-Host 'ok    all granted' }
    if ($bad) {
        Write-Host "$bad problem(s): grant the missing view permissions or expect those areas to be reported as not assessed"
    }
    else { Write-Host 'all collectors can read' }
    $Client.Probe = $false
    Write-Host ('preflight took {0:N0}s' -f ((Get-Date) - $started).TotalSeconds)
    return $(if ($bad) { 1 } else { 0 })
}

function Get-CollectorVersion {
    $self = $PSCommandPath
    try {
        $v = & git -C (Split-Path -Parent $self) describe --tags --always --dirty 2>$null
        if ($LASTEXITCODE -eq 0 -and $v) { return ([string]$v).Trim() }
    } catch { }
    $sha = [Security.Cryptography.SHA256]::Create()
    $hex = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($self))) -replace '-', ''
    return $hex.ToLower().Substring(0, 12)
}

function Set-BundleProvenance($Bundle) {
    $bad = @($Bundle.status.Keys | Where-Object { $Bundle.status[$_] -ne 'ok' })
    $Bundle['complete'] = ($bad.Count -eq 0)
    $Bundle['incomplete_sections'] = $bad
}

function Invoke-Collect($Client, [string]$Customer, [string]$OutDir, [bool]$DoRedact) {
    $bundle = [ordered]@{
        customer     = $Customer
        collected_at = (Get-Date).ToUniversalTime().ToString('o')
        status       = [ordered]@{}
        data         = [ordered]@{}
        schema_version = '5.0'
        collector    = [ordered]@{ name = 'rubrik-cyber-readiness'; version = (Get-CollectorVersion); runtime = 'powershell' }
        run_id       = [guid]::NewGuid().ToString()
        section_times = [ordered]@{}
    }
    foreach ($name in $script:Collectors.Keys) {
        try {
            $bundle.data[$name] = & $script:Collectors[$name] $Client
            $section = $bundle.data[$name]
            if ((Test-IsMap $section) -and (Test-Prop $section 'error')) { $bundle.status[$name] = 'error' }
            elseif (Get-Failures $section | Select-Object -First 1) { $bundle.status[$name] = 'partial' }
            else { $bundle.status[$name] = 'ok' }
        }
        catch { $bundle.status[$name] = 'error: ' + (Get-Short (Get-Str $_.Exception.Message)) }  # record and continue
        $bundle.section_times[$name] = (Get-Date).ToUniversalTime().ToString('o')
        Write-Host "${name}: $($bundle.status[$name])"
    }
    Set-BundleProvenance $bundle
    $dir = Join-Path (Resolve-UserPath $OutDir) $Customer
    [void](New-Item -ItemType Directory -Force -Path $dir)
    $path = Join-Path $dir 'bundle.json'
    Write-Utf8 $path (Remove-DateMark (ConvertTo-BundleJson $bundle))
    Write-Host "wrote $path"
    if ($DoRedact) {
        $red = Protect-Bundle $bundle
        $rp = Join-Path $dir 'bundle.redacted.json'
        $mp = Join-Path $dir 'redaction-map.json'
        Write-Utf8 $rp $red.Json
        Write-Utf8 $mp (ConvertTo-Json -InputObject $red.Map -Depth 10)
        Write-Host "wrote $rp (send this one)"
        Write-Host "wrote $mp (keep this one, do not send)"
    }
}

# Dot-sourcing (the tests do this) loads the functions without running anything.
if ($MyInvocation.InvocationName -ne '.') {
    if ($ScopingTemplate) {
        $fromPath = ''
        if ($From) { $fromPath = Resolve-UserPath $From }
        try { Write-ScopingTemplate (Resolve-UserPath $ScopingTemplate) $fromPath }
        catch { Write-Host ('-From: ' + (Get-Short (Get-Str $_.Exception.Message))); exit 2 }
        Write-Host "wrote $ScopingTemplate"
        exit 0
    }
    if (-not $ServiceAccount) { throw 'ServiceAccount is required (-ServiceAccount <path to service account JSON>)' }
    $client = Connect-Rsc $ServiceAccount
    if ($Preflight) { exit (Invoke-Preflight $client $Full.IsPresent) }
    Invoke-Collect $client $Customer $Out $Redact.IsPresent
}

#requires -Version 5.1
<#
.SYNOPSIS
Interactive Microsoft Graph directory administration console.

.DESCRIPTION
Accepts a Microsoft Graph JWT access token, validates that its audience is
Microsoft Graph for the selected cloud, and presents menus for users,
groups, applications, service principals, directory roles, administrative
units, deleted items, and arbitrary Microsoft Graph REST requests.

The script uses Invoke-WebRequest directly. The Microsoft.Graph PowerShell SDK
is not required. The token still needs every delegated or application
permission required by the action being performed. In delegated scenarios,
the signed-in user might also need an appropriate Microsoft Entra role.

.PARAMETER AccessToken
Microsoft Graph access token. A leading "Bearer " prefix is accepted.

.PARAMETER ApiVersion
Default Graph API version. The custom request menu can still call a path that
explicitly begins with v1.0/ or beta/.

.PARAMETER Cloud
Microsoft Graph national cloud.

.EXAMPLE
.\GraphDirectoryConsole.ps1 -AccessToken $token

.EXAMPLE
.\GraphDirectoryConsole.ps1 $token -Cloud Global -ApiVersion v1.0

.NOTES
JWT claims are decoded locally only to show useful diagnostics. Decoding does
not validate the token signature. The access token is never written to disk by
this script.
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$AccessToken,

    [ValidateSet('v1.0', 'beta')]
    [string]$ApiVersion = 'v1.0',

    [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
    [string]$Cloud = 'Global',

    [Alias('h')]
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:ScriptVersion = '2026.07.02.1'

$cloudHosts = @{
    Global   = 'https://graph.microsoft.com'
    USGov    = 'https://graph.microsoft.us'
    USGovDoD = 'https://dod-graph.microsoft.us'
    China    = 'https://microsoftgraph.chinacloudapi.cn'
}

function Show-GdcHelp {
    Write-Host 'Microsoft Graph Directory Console' -ForegroundColor Cyan
    Write-Host "Version: $($script:ScriptVersion)"
    Write-Host ''
    Write-Host 'Usage:'
    Write-Host '  .\GraphDirectoryConsole.ps1 <GRAPH_ACCESS_TOKEN> [-Cloud Global] [-ApiVersion v1.0]'
    Write-Host '  .\GraphDirectoryConsole.ps1 -AccessToken <GRAPH_ACCESS_TOKEN> [-Cloud Global] [-ApiVersion v1.0]'
    Write-Host '  .\GraphDirectoryConsole.ps1 -h'
    Write-Host '  .\GraphDirectoryConsole.ps1 --help'
    Write-Host ''
    Write-Host 'Arguments:'
    Write-Host '  AccessToken   Microsoft Graph JWT access token. A leading Bearer prefix is accepted.'
    Write-Host '  Cloud         Global, USGov, USGovDoD, or China. Default: Global.'
    Write-Host '  ApiVersion    v1.0 or beta. Default: v1.0.'
    Write-Host ''
    Write-Host 'Token requirements:'
    Write-Host '  - aud must be Microsoft Graph for the selected cloud.'
    Write-Host '  - Delegated tokens need scp permissions.'
    Write-Host '  - App-only tokens need Graph application roles in the roles claim.'
    Write-Host '  - The signed-in user or service principal still needs the required Entra role.'
    Write-Host ''
    Write-Host 'Main menus:'
    Write-Host '  1  Users'
    Write-Host '  2  Groups'
    Write-Host '  3  Application registrations'
    Write-Host '  4  Service principals / enterprise applications'
    Write-Host '  5  Directory roles and role assignments'
    Write-Host '  6  Administrative units'
    Write-Host '  7  Deleted directory items'
    Write-Host '  8  Custom Microsoft Graph request'
    Write-Host '  9  Show decoded JWT claims'
    Write-Host '  10 Refresh current-token relationship data'
    Write-Host ''
    Write-Host 'Examples:'
    Write-Host '  .\GraphDirectoryConsole.ps1 $token'
    Write-Host '  .\GraphDirectoryConsole.ps1 -AccessToken $token -Cloud Global -ApiVersion v1.0'
    Write-Host ''
    Write-Host 'Notes:'
    Write-Host '  The script decodes JWT claims locally for diagnostics, but Microsoft Graph validates the signature on request.'
    Write-Host '  The token is never written to disk by this script.'
}

if ($Help -or [string]::IsNullOrWhiteSpace($AccessToken) -or $AccessToken -in @('-h', '--help', 'help', '/?')) {
    Show-GdcHelp
    return
}

$AccessToken = $AccessToken.Trim()
if ($AccessToken.StartsWith('Bearer ', [System.StringComparison]::OrdinalIgnoreCase)) {
    $AccessToken = $AccessToken.Substring(7).Trim()
}

$script:GraphHost = $cloudHosts[$Cloud]
$script:GraphRoot = "$($script:GraphHost)/$ApiVersion"
$script:GraphHostName = ([uri]$script:GraphHost).Host
$script:Headers = @{
    Authorization    = "Bearer $AccessToken"
    Accept           = 'application/json'
    ConsistencyLevel = 'eventual'
}

function ConvertFrom-Base64Url {
    param([Parameter(Mandatory = $true)][string]$Value)

    $normalized = $Value.Replace('-', '+').Replace('_', '/')
    switch ($normalized.Length % 4) {
        2 { $normalized += '==' }
        3 { $normalized += '=' }
    }

    [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($normalized))
}

function Get-JwtClaims {
    param([Parameter(Mandatory = $true)][string]$Token)

    $parts = $Token.Split('.')
    if ($parts.Count -ne 3) {
        return $null
    }

    try {
        (ConvertFrom-Base64Url -Value $parts[1]) | ConvertFrom-Json
    }
    catch {
        return $null
    }
}

function Assert-GdcGraphAccessToken {
    param(
        [Parameter(Mandatory = $true)]$Claims,
        [Parameter(Mandatory = $true)][string]$CloudName,
        [Parameter(Mandatory = $true)][string]$GraphEndpoint
    )

    if ($null -eq $Claims) {
        throw 'Access token rejected: expected a decodable Microsoft Graph JWT access token.'
    }

    $audience = [string](Get-ObjectPropertyValue -InputObject $Claims -Name 'aud')
    if ([string]::IsNullOrWhiteSpace($audience)) {
        throw 'Access token rejected: the JWT has no aud claim, so its Microsoft Graph audience cannot be verified.'
    }

    $normalizedAudience = $audience.Trim().TrimEnd('/').ToLowerInvariant()
    $normalizedEndpoint = $GraphEndpoint.Trim().TrimEnd('/').ToLowerInvariant()
    $microsoftGraphApplicationId = '00000003-0000-0000-c000-000000000000'
    if ($normalizedAudience -notin @($microsoftGraphApplicationId, $normalizedEndpoint)) {
        throw "Access token rejected: audience '$audience' is not Microsoft Graph for cloud '$CloudName'. Expected '$microsoftGraphApplicationId' or '$GraphEndpoint'."
    }

    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $expiresAt = Get-ObjectPropertyValue -InputObject $Claims -Name 'exp'
    if ($null -eq $expiresAt) {
        throw 'Access token rejected: the JWT has no exp claim.'
    }
    try {
        if ([long]$expiresAt -le $now) {
            throw 'Access token rejected: the Microsoft Graph access token is expired.'
        }
    }
    catch {
        if ($_.Exception.Message -like 'Access token rejected:*') {
            throw
        }
        throw 'Access token rejected: the JWT exp claim is invalid.'
    }

    $notBefore = Get-ObjectPropertyValue -InputObject $Claims -Name 'nbf'
    if ($null -ne $notBefore) {
        try {
            if ([long]$notBefore -gt $now) {
                throw 'Access token rejected: the Microsoft Graph access token is not valid yet.'
            }
        }
        catch {
            if ($_.Exception.Message -like 'Access token rejected:*') {
                throw
            }
            throw 'Access token rejected: the JWT nbf claim is invalid.'
        }
    }

    $scopes = Get-ObjectPropertyValue -InputObject $Claims -Name 'scp'
    $roles = Get-ObjectPropertyValue -InputObject $Claims -Name 'roles'
    $hasScopes = -not [string]::IsNullOrWhiteSpace([string]$scopes)
    $hasRoles = @($roles | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count -gt 0
    if (-not $hasScopes -and -not $hasRoles) {
        throw 'Access token rejected: the JWT contains neither delegated Microsoft Graph scopes nor application roles.'
    }
}

function Get-ObjectPropertyValue {
    param(
        $InputObject,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($null -eq $InputObject) {
        return $null
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) {
            if ([string]$key -ieq $Name) {
                return $InputObject[$key]
            }
        }
        return $null
    }

    foreach ($property in $InputObject.PSObject.Properties) {
        if ($property.Name -ieq $Name) {
            return $property.Value
        }
    }
    $null
}

function Test-ObjectProperty {
    param(
        $InputObject,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($null -eq $InputObject) {
        return $false
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) {
            if ([string]$key -ieq $Name) {
                return $true
            }
        }
        return $false
    }
    foreach ($property in $InputObject.PSObject.Properties) {
        if ($property.Name -ieq $Name) {
            return $true
        }
    }
    $false
}

function Get-JwtClaimValue {
    param(
        $Claims,
        [Parameter(Mandatory = $true)][string[]]$Names
    )

    foreach ($name in $Names) {
        $value = Get-ObjectPropertyValue -InputObject $Claims -Name $name
        if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) {
            return $value
        }
    }
    $null
}

function Get-GdcGrantedPermissions {
    $permissions = New-Object System.Collections.ArrayList
    $scopes = Get-JwtClaimValue -Claims $script:JwtClaims -Names @('scp')
    if ($scopes) {
        foreach ($scope in ([string]$scopes -split ' ')) {
            if ($scope -and $permissions -notcontains $scope) {
                [void]$permissions.Add($scope)
            }
        }
    }

    $roles = Get-JwtClaimValue -Claims $script:JwtClaims -Names @('roles')
    foreach ($role in @($roles)) {
        if ($role -and $permissions -notcontains [string]$role) {
            [void]$permissions.Add([string]$role)
        }
    }
    return $permissions.ToArray()
}

function Show-AuthenticationMethodPermissionGuidance {
    Write-Host 'Required Graph permission: UserAuthenticationMethod.Read.All or UserAuthenticationMethod.ReadWrite.All.' -ForegroundColor Yellow
    if (Get-JwtClaimValue -Claims $script:JwtClaims -Names @('scp')) {
        Write-Host 'Delegated access also requires Global Reader, Authentication Administrator, Privileged Authentication Administrator, or an equivalent custom role.' -ForegroundColor Yellow
    }
}

function Show-TokenSummary {
    param($Claims)

    Write-Host ''
    Write-Host 'Microsoft Graph Directory Console' -ForegroundColor Cyan
    Write-Host "Version:  $($script:ScriptVersion)"
    Write-Host "Endpoint: $($script:GraphRoot)"

    if ($null -eq $Claims) {
        Write-Warning 'The token does not look like a decodable JWT. Requests can still be attempted.'
        return
    }

    if ($Claims.PSObject.Properties.Name -contains 'tid') {
        Write-Host "Tenant:   $($Claims.tid)"
    }

    if ($Claims.PSObject.Properties.Name -contains 'aud') {
        Write-Host "Audience: $($Claims.aud)"
    }

    $principalId = Get-JwtClaimValue -Claims $Claims -Names @('oid')
    $identityName = Get-JwtClaimValue -Claims $Claims -Names @('name', 'preferred_username', 'upn', 'app_displayname')
    $clientAppId = Get-JwtClaimValue -Claims $Claims -Names @('azp', 'appid')
    $isDelegated = $null -ne (Get-JwtClaimValue -Claims $Claims -Names @('scp'))

    if ($identityName) {
        Write-Host "Identity:  $identityName"
    }
    if ($principalId) {
        $identityType = if ($isDelegated) { 'delegated user' } else { 'service principal/application' }
        Write-Host "Object ID: $principalId ($identityType)"
    }
    if ($clientAppId) {
        Write-Host "Client ID: $clientAppId"
    }

    if ($Claims.PSObject.Properties.Name -contains 'exp') {
        $expires = [DateTimeOffset]::FromUnixTimeSeconds([long]$Claims.exp)
        Write-Host "Expires:  $($expires.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz'))"
        if ($expires -le [DateTimeOffset]::Now) {
            Write-Warning 'This access token is expired.'
        }
        elseif ($expires -le [DateTimeOffset]::Now.AddMinutes(10)) {
            Write-Warning 'This access token expires in less than 10 minutes.'
        }
    }

    $permissions = @()
    if ($Claims.PSObject.Properties.Name -contains 'scp' -and $Claims.scp) {
        $permissions += ([string]$Claims.scp -split ' ')
    }
    if ($Claims.PSObject.Properties.Name -contains 'roles' -and $Claims.roles) {
        $permissions += @($Claims.roles)
    }

    if ($permissions.Count -gt 0) {
        Write-Host "Permissions: $($permissions -join ', ')"
    }
}

function Resolve-GdcGraphUri {
    param([Parameter(Mandatory = $true)][string]$Path)

    $candidate = $Path.Trim()
    if ([string]::IsNullOrWhiteSpace($candidate)) {
        throw 'A Microsoft Graph path is required.'
    }

    if ($candidate -match '^https://') {
        $uri = [uri]$candidate
        if ($uri.Host -ne $script:GraphHostName) {
            throw "Refusing to send the access token to '$($uri.Host)'. Expected '$($script:GraphHostName)'."
        }
        return $uri.AbsoluteUri
    }

    $candidate = $candidate.TrimStart('/')
    if ($candidate -match '^(v1\.0|beta)(/|$)') {
        return "$($script:GraphHost)/$candidate"
    }

    "$($script:GraphRoot)/$candidate"
}

function Get-GdcGraphErrorBody {
    param([Parameter(Mandatory = $true)]$ErrorRecord)

    $response = $ErrorRecord.Exception.Response
    if ($null -eq $response) {
        return $ErrorRecord.Exception.Message
    }

    try {
        if ($response.Content -and $response.Content -isnot [string]) {
            return $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        }
        if ($response.Content -is [string]) {
            return $response.Content
        }
    }
    catch {
        # Windows PowerShell uses HttpWebResponse instead of HttpResponseMessage.
    }

    try {
        $stream = $response.GetResponseStream()
        if ($null -ne $stream) {
            $reader = New-Object System.IO.StreamReader($stream)
            try {
                return $reader.ReadToEnd()
            }
            finally {
                $reader.Dispose()
                $stream.Dispose()
            }
        }
    }
    catch {
        # Fall back to the original exception below.
    }

    $ErrorRecord.Exception.Message
}

function Invoke-GdcGraphRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('GET', 'POST', 'PATCH', 'PUT', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory = $true, Position = 1)]
        [Alias('Path', 'Uri')]
        [string]$RequestTarget,

        $Body,

        [hashtable]$AdditionalHeaders,

        [switch]$PreserveIdentityCache
    )

    $uri = Resolve-GdcGraphUri -Path $RequestTarget
    $requestHeaders = @{}
    foreach ($key in $script:Headers.Keys) {
        $requestHeaders[$key] = $script:Headers[$key]
    }
    if ($null -ne $AdditionalHeaders) {
        foreach ($key in $AdditionalHeaders.Keys) {
            if ($key -ieq 'Authorization') {
                throw 'The Authorization header is managed by the script and cannot be overridden.'
            }
            $requestHeaders[$key] = [string]$AdditionalHeaders[$key]
        }
    }

    $request = @{
        Uri             = $uri
        Method          = $Method
        Headers         = $requestHeaders
        ErrorAction     = 'Stop'
        UseBasicParsing = $true
    }

    if ($null -ne $Body) {
        $payload = if ($Body -is [string]) {
            $Body
        }
        else {
            $Body | ConvertTo-Json -Depth 50 -Compress
        }
        $request.ContentType = 'application/json; charset=utf-8'
        $request.Body = [System.Text.Encoding]::UTF8.GetBytes($payload)
    }

    try {
        $response = Invoke-WebRequest @request
    }
    catch {
        $requestError = $_
        $details = Get-GdcGraphErrorBody -ErrorRecord $requestError
        $message = $details
        try {
            $parsed = $details | ConvertFrom-Json
            if ($parsed.error.message) {
                $message = $parsed.error.message
            }
            if ($parsed.error.code) {
                $message = "$($parsed.error.code): $message"
            }
        }
        catch {
            # Keep the raw response text.
        }

        $status = ''
        try {
            $status = "HTTP $([int]$requestError.Exception.Response.StatusCode) "
        }
        catch {
            # Some connection failures have no HTTP status code.
        }
        throw "$status$Method $uri failed. $message"
    }

    $statusCode = [int]$response.StatusCode
    if ($Method -ne 'GET' -and -not $PreserveIdentityCache) {
        Reset-IdentityRelationshipCache
    }

    if ([string]::IsNullOrWhiteSpace([string]$response.Content)) {
        return [pscustomobject]@{
            statusCode = $statusCode
            status     = 'Success (no response body)'
            requestUri = $uri
        }
    }

    try {
        return $response.Content | ConvertFrom-Json
    }
    catch {
        return [pscustomobject]@{
            statusCode = $statusCode
            content    = [string]$response.Content
            requestUri = $uri
        }
    }
}

function Get-GdcGraphCollection {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [int]$MaximumPages = 0
    )

    $items = New-Object System.Collections.ArrayList
    $next = $Path
    $pageCount = 0

    while ($next) {
        $page = Invoke-GdcGraphRequest -Method GET -RequestTarget $next
        $pageCount++

        if ($page.PSObject.Properties.Name -contains 'value') {
            foreach ($item in @($page.value)) {
                [void]$items.Add($item)
            }
        }
        else {
            [void]$items.Add($page)
        }

        $next = $null
        if ($page.PSObject.Properties.Name -contains '@odata.nextLink') {
            $next = $page.'@odata.nextLink'
        }
        if ($MaximumPages -gt 0 -and $pageCount -ge $MaximumPages) {
            $next = $null
        }
    }

    return ,$items.ToArray()
}

function New-IdentityContext {
    param($Claims)

    $principalId = Get-JwtClaimValue -Claims $Claims -Names @('oid')
    $isDelegated = $null -ne (Get-JwtClaimValue -Claims $Claims -Names @('scp'))
    $principalType = if ($isDelegated) { 'User' } else { 'ServicePrincipal' }
    $displayName = Get-JwtClaimValue -Claims $Claims -Names @('name', 'preferred_username', 'upn', 'app_displayname')

    [ordered]@{
        Initialized                = $false
        StatusAnnounced            = $false
        PrincipalId                = [string]$principalId
        PrincipalType              = $principalType
        DisplayName                = [string]$displayName
        UserPrincipalName          = [string](Get-JwtClaimValue -Claims $Claims -Names @('preferred_username', 'upn'))
        ClientAppId                = [string](Get-JwtClaimValue -Claims $Claims -Names @('azp', 'appid'))
        ClientServicePrincipalId   = ''
        DirectMemberships          = @{}
        TransitiveMemberships      = @{}
        OwnedObjects               = @{}
        DirectRoleDefinitionIds    = @{}
        DirectRoleAssignmentIds    = @{}
        DirectRoleTemplateIds      = @{}
        TransitiveRoleTemplateIds  = @{}
        ScopedAdministrativeUnitRoleIds = @{}
        ScopedAdministrativeUnitChecks  = @{}
        ScopedAdministrativeUnitErrors  = @{}
        ExactMembershipChecks      = @{}
        ExactMembershipMatches     = @{}
        AppRoleResourceIds         = @{}
        AppRoleAssignmentIds       = @{}
        ManagerId                  = ''
        DirectReports              = @{}
        ProbeStatus                = @{}
        ProbeErrors                = @{}
    }
}

function Reset-IdentityRelationshipCache {
    $contextVariable = Get-Variable -Name IdentityContext -Scope Script -ErrorAction SilentlyContinue
    if ($null -eq $contextVariable -or $null -eq $contextVariable.Value) {
        return
    }

    $context = $contextVariable.Value
    $context.Initialized = $false
    $context.DirectMemberships = @{}
    $context.TransitiveMemberships = @{}
    $context.OwnedObjects = @{}
    $context.DirectRoleDefinitionIds = @{}
    $context.DirectRoleAssignmentIds = @{}
    $context.DirectRoleTemplateIds = @{}
    $context.TransitiveRoleTemplateIds = @{}
    $context.ScopedAdministrativeUnitRoleIds = @{}
    $context.ScopedAdministrativeUnitChecks = @{}
    $context.ScopedAdministrativeUnitErrors = @{}
    $context.ExactMembershipChecks = @{}
    $context.ExactMembershipMatches = @{}
    $context.AppRoleResourceIds = @{}
    $context.AppRoleAssignmentIds = @{}
    $context.ManagerId = ''
    $context.DirectReports = @{}
    $context.ProbeStatus = @{}
    $context.ProbeErrors = @{}
}

function Invoke-IdentityProbe {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Action,
        [switch]$IgnoreNotFound
    )

    try {
        $value = & $Action
        $script:IdentityContext.ProbeStatus[$Name] = $true
        return [pscustomobject]@{
            Succeeded = $true
            Value     = $value
        }
    }
    catch {
        if ($IgnoreNotFound -and $_.Exception.Message -match '^HTTP 404 ') {
            $script:IdentityContext.ProbeStatus[$Name] = $true
            return [pscustomobject]@{
                Succeeded = $true
                Value     = $null
            }
        }

        $script:IdentityContext.ProbeStatus[$Name] = $false
        $script:IdentityContext.ProbeErrors[$Name] = $_.Exception.Message
        return [pscustomobject]@{
            Succeeded = $false
            Value     = $null
        }
    }
}

function Add-IdentityObjectsToMap {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Map,
        [AllowNull()][object[]]$Items
    )

    foreach ($item in @($Items)) {
        $id = [string](Get-ObjectPropertyValue -InputObject $item -Name 'id')
        if ($id) {
            $Map[$id] = $item
        }
    }
}

function Add-RoleTemplatesFromMemberships {
    param(
        [Parameter(Mandatory = $true)][hashtable]$TargetMap,
        [Parameter(Mandatory = $true)][hashtable]$MembershipMap
    )

    foreach ($item in $MembershipMap.Values) {
        if ((Get-DirectoryObjectKind -InputObject $item) -ne 'directory role') {
            continue
        }
        $roleTemplateId = [string](Get-ObjectPropertyValue -InputObject $item -Name 'roleTemplateId')
        if ($roleTemplateId) {
            $TargetMap[$roleTemplateId] = $true
        }
    }
}

function Add-UniqueMapValue {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Map,
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter(Mandatory = $true)][string]$Value
    )

    if (-not $Map.ContainsKey($Key)) {
        $Map[$Key] = New-Object System.Collections.ArrayList
    }
    if ($Map[$Key] -notcontains $Value) {
        [void]$Map[$Key].Add($Value)
    }
}

function Initialize-IdentityContext {
    $contextVariable = Get-Variable -Name IdentityContext -Scope Script -ErrorAction SilentlyContinue
    if ($null -eq $contextVariable -or $null -eq $contextVariable.Value) {
        return
    }

    $context = $script:IdentityContext
    if ($context.Initialized) {
        return
    }

    $context.Initialized = $true
    if (-not $context.PrincipalId) {
        $context.ProbeErrors['token identity'] = 'The JWT has no oid claim.'
        if (-not $context.StatusAnnounced) {
            Write-Warning 'Current-token relationship annotations are unavailable because the JWT has no oid claim.'
            $context.StatusAnnounced = $true
        }
        return
    }

    Write-Host 'Loading current-token identity relationships...' -ForegroundColor DarkCyan

    $principalId = ConvertTo-PathId -Id $context.PrincipalId
    $principalCollection = if ($context.PrincipalType -eq 'User') { 'users' } else { 'servicePrincipals' }
    $profileSelect = if ($context.PrincipalType -eq 'User') {
        'id,displayName,userPrincipalName,mail'
    }
    else {
        'id,appId,displayName,servicePrincipalType'
    }

    $profileProbe = Invoke-IdentityProbe -Name 'identity profile' -Action {
        Invoke-GdcGraphRequest -Method GET -Path "$principalCollection/${principalId}?`$select=$profileSelect"
    }
    if ($profileProbe.Succeeded -and $null -ne $profileProbe.Value) {
        $profileName = Get-ObjectPropertyValue -InputObject $profileProbe.Value -Name 'displayName'
        $profileUpn = Get-ObjectPropertyValue -InputObject $profileProbe.Value -Name 'userPrincipalName'
        if ($profileName) { $context.DisplayName = [string]$profileName }
        if ($profileUpn) { $context.UserPrincipalName = [string]$profileUpn }
    }

    $directProbe = Invoke-IdentityProbe -Name 'direct memberships' -Action {
        Get-GdcGraphCollection -Path "$principalCollection/$principalId/memberOf"
    }
    if ($directProbe.Succeeded) {
        Add-IdentityObjectsToMap -Map $context.DirectMemberships -Items @($directProbe.Value)
        Add-RoleTemplatesFromMemberships -TargetMap $context.DirectRoleTemplateIds -MembershipMap $context.DirectMemberships
    }

    $transitiveProbe = Invoke-IdentityProbe -Name 'transitive memberships' -Action {
        Get-GdcGraphCollection -Path "$principalCollection/$principalId/transitiveMemberOf"
    }
    if ($transitiveProbe.Succeeded) {
        Add-IdentityObjectsToMap -Map $context.TransitiveMemberships -Items @($transitiveProbe.Value)
        Add-RoleTemplatesFromMemberships -TargetMap $context.TransitiveRoleTemplateIds -MembershipMap $context.TransitiveMemberships
    }

    $ownedProbe = Invoke-IdentityProbe -Name 'owned objects' -Action {
        Get-GdcGraphCollection -Path "$principalCollection/$principalId/ownedObjects"
    }
    if ($ownedProbe.Succeeded) {
        Add-IdentityObjectsToMap -Map $context.OwnedObjects -Items @($ownedProbe.Value)
    }

    $roleFilter = [uri]::EscapeDataString("principalId eq '$($context.PrincipalId)'")
    $roleProbe = Invoke-IdentityProbe -Name 'directory role assignments' -Action {
        Get-GdcGraphCollection -Path "roleManagement/directory/roleAssignments?`$filter=$roleFilter"
    }
    if ($roleProbe.Succeeded) {
        foreach ($assignment in @($roleProbe.Value)) {
            $assignmentId = [string](Get-ObjectPropertyValue -InputObject $assignment -Name 'id')
            $roleDefinitionId = [string](Get-ObjectPropertyValue -InputObject $assignment -Name 'roleDefinitionId')
            $directoryScopeId = [string](Get-ObjectPropertyValue -InputObject $assignment -Name 'directoryScopeId')
            if ($assignmentId) { $context.DirectRoleAssignmentIds[$assignmentId] = $true }
            if ($roleDefinitionId) { $context.DirectRoleDefinitionIds[$roleDefinitionId] = $true }
            if ($directoryScopeId -match '^/administrativeUnits/([^/]+)$') {
                $scopeAdministrativeUnitId = $Matches[1]
                $roleIdentifier = if ($roleDefinitionId) { $roleDefinitionId } else { $assignmentId }
                if ($roleIdentifier) {
                    Add-UniqueMapValue -Map $context.ScopedAdministrativeUnitRoleIds -Key $scopeAdministrativeUnitId -Value $roleIdentifier
                    $context.ScopedAdministrativeUnitChecks[$scopeAdministrativeUnitId] = $true
                }
            }
        }
    }

    $appRoleProbe = Invoke-IdentityProbe -Name 'application role assignments' -Action {
        Get-GdcGraphCollection -Path "$principalCollection/$principalId/appRoleAssignments?`$count=true"
    }
    if ($appRoleProbe.Succeeded) {
        foreach ($assignment in @($appRoleProbe.Value)) {
            $assignmentId = [string](Get-ObjectPropertyValue -InputObject $assignment -Name 'id')
            $resourceId = [string](Get-ObjectPropertyValue -InputObject $assignment -Name 'resourceId')
            if ($assignmentId) { $context.AppRoleAssignmentIds[$assignmentId] = $true }
            if ($resourceId) { $context.AppRoleResourceIds[$resourceId] = $true }
        }
    }

    if ($context.ClientAppId) {
        $escapedAppId = $context.ClientAppId.Replace("'", "''")
        $clientFilter = [uri]::EscapeDataString("appId eq '$escapedAppId'")
        $clientProbe = Invoke-IdentityProbe -Name 'token client service principal' -Action {
            Get-GdcGraphCollection -Path "servicePrincipals?`$filter=$clientFilter&`$select=id,appId,displayName"
        }
        if ($clientProbe.Succeeded -and @($clientProbe.Value).Count -gt 0) {
            $context.ClientServicePrincipalId = [string](Get-ObjectPropertyValue -InputObject @($clientProbe.Value)[0] -Name 'id')
        }
    }

    if ($context.PrincipalType -eq 'User') {
        $managerProbe = Invoke-IdentityProbe -Name 'manager' -IgnoreNotFound -Action {
            Invoke-GdcGraphRequest -Method GET -Path "users/$principalId/manager?`$select=id,displayName,userPrincipalName"
        }
        if ($managerProbe.Succeeded -and $null -ne $managerProbe.Value) {
            $context.ManagerId = [string](Get-ObjectPropertyValue -InputObject $managerProbe.Value -Name 'id')
        }

        $reportsProbe = Invoke-IdentityProbe -Name 'direct reports' -Action {
            Get-GdcGraphCollection -Path "users/$principalId/directReports?`$select=id,displayName,userPrincipalName"
        }
        if ($reportsProbe.Succeeded) {
            Add-IdentityObjectsToMap -Map $context.DirectReports -Items @($reportsProbe.Value)
        }
    }

    if (-not $context.StatusAnnounced) {
        $identityLabel = if ($context.DisplayName) { $context.DisplayName } else { $context.PrincipalId }
        Write-Host "Current token identity: $identityLabel [$($context.PrincipalType)]" -ForegroundColor DarkCyan
        if ($context.ProbeErrors.Count -gt 0) {
            Write-Warning "Some relationship annotations are unavailable with this token: $($context.ProbeErrors.Keys -join ', '). Positive notes from successful checks will still be shown."
        }
        $context.StatusAnnounced = $true
    }
}

function Get-DirectoryObjectKind {
    param($InputObject)

    $odataType = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name '@odata.type')
    switch -Regex ($odataType) {
        'group$' { return 'group' }
        'directoryRole$' { return 'directory role' }
        'administrativeUnit$' { return 'administrative unit' }
        'application$' { return 'application' }
        'servicePrincipal$' { return 'service principal' }
        'user$' { return 'user' }
        'unifiedRoleDefinition$' { return 'role definition' }
    }

    if (Test-ObjectProperty -InputObject $InputObject -Name 'userPrincipalName') { return 'user' }
    if (Test-ObjectProperty -InputObject $InputObject -Name 'servicePrincipalType') { return 'service principal' }
    if (Test-ObjectProperty -InputObject $InputObject -Name 'signInAudience') { return 'application' }
    if (Test-ObjectProperty -InputObject $InputObject -Name 'roleTemplateId') { return 'directory role' }
    if (Test-ObjectProperty -InputObject $InputObject -Name 'rolePermissions') { return 'role definition' }
    if (Test-ObjectProperty -InputObject $InputObject -Name 'isMemberManagementRestricted') { return 'administrative unit' }
    if (Test-ObjectProperty -InputObject $InputObject -Name 'groupTypes') { return 'group' }
    'object'
}

function Update-AdministrativeUnitScopedRoleMatches {
    param([AllowNull()][object[]]$Items)

    $context = $script:IdentityContext
    if (-not $context.PrincipalId) {
        return
    }

    foreach ($item in @($Items)) {
        if ((Get-DirectoryObjectKind -InputObject $item) -ne 'administrative unit') {
            continue
        }

        $administrativeUnitId = [string](Get-ObjectPropertyValue -InputObject $item -Name 'id')
        if (-not $administrativeUnitId -or $context.ScopedAdministrativeUnitChecks.ContainsKey($administrativeUnitId)) {
            continue
        }

        try {
            $escapedAdministrativeUnitId = ConvertTo-PathId -Id $administrativeUnitId
            $memberships = Get-GdcGraphCollection -Path "directory/administrativeUnits/$escapedAdministrativeUnitId/scopedRoleMembers"
            foreach ($membership in @($memberships)) {
                $roleMemberInfo = Get-ObjectPropertyValue -InputObject $membership -Name 'roleMemberInfo'
                $roleMemberId = [string](Get-ObjectPropertyValue -InputObject $roleMemberInfo -Name 'id')
                if ($roleMemberId -and $roleMemberId -ieq $context.PrincipalId) {
                    $roleId = [string](Get-ObjectPropertyValue -InputObject $membership -Name 'roleId')
                    if (-not $roleId) {
                        $roleId = [string](Get-ObjectPropertyValue -InputObject $membership -Name 'id')
                    }
                    if ($roleId) {
                        Add-UniqueMapValue -Map $context.ScopedAdministrativeUnitRoleIds -Key $administrativeUnitId -Value $roleId
                    }
                }
            }
            $context.ScopedAdministrativeUnitChecks[$administrativeUnitId] = $true
            [void]$context.ScopedAdministrativeUnitErrors.Remove($administrativeUnitId)
        }
        catch {
            $context.ScopedAdministrativeUnitErrors[$administrativeUnitId] = $_.Exception.Message
        }
    }
}

function Update-ExactMembershipMatches {
    param([AllowNull()][object[]]$Items)

    Initialize-IdentityContext
    $context = $script:IdentityContext
    if (-not $context.PrincipalId) {
        return
    }
    $pendingIds = New-Object System.Collections.ArrayList
    foreach ($item in @($Items)) {
        $kind = Get-DirectoryObjectKind -InputObject $item
        $candidateIds = New-Object System.Collections.ArrayList
        $objectId = [string](Get-ObjectPropertyValue -InputObject $item -Name 'id')
        $roleTemplateId = [string](Get-ObjectPropertyValue -InputObject $item -Name 'roleTemplateId')
        $templateId = [string](Get-ObjectPropertyValue -InputObject $item -Name 'templateId')

        if ($objectId -and $kind -in @('group', 'directory role', 'administrative unit')) {
            [void]$candidateIds.Add($objectId)
        }
        if ($roleTemplateId) {
            [void]$candidateIds.Add($roleTemplateId)
        }
        if ($templateId -and $kind -eq 'role definition') {
            [void]$candidateIds.Add($templateId)
        }

        foreach ($candidateId in $candidateIds) {
            if (-not $context.ExactMembershipChecks.ContainsKey($candidateId) -and $pendingIds -notcontains $candidateId) {
                [void]$pendingIds.Add($candidateId)
            }
        }
    }

    Update-AdministrativeUnitScopedRoleMatches -Items $Items

    if ($pendingIds.Count -eq 0) {
        return
    }

    $checkPath = if ($context.PrincipalType -eq 'User') {
        'me/checkMemberObjects'
    }
    else {
        "servicePrincipals/$($context.PrincipalId)/checkMemberObjects"
    }

    for ($offset = 0; $offset -lt $pendingIds.Count; $offset += 20) {
        $lastIndex = [Math]::Min($offset + 19, $pendingIds.Count - 1)
        $chunk = @($pendingIds[$offset..$lastIndex])
        try {
            $response = Invoke-GdcGraphRequest -Method POST -Path $checkPath -Body @{ ids = $chunk } -PreserveIdentityCache
            $context.ProbeStatus['exact membership check'] = $true
            [void]$context.ProbeErrors.Remove('exact membership check')
            foreach ($candidateId in $chunk) {
                $context.ExactMembershipChecks[$candidateId] = $true
            }
            foreach ($matchedId in @((Get-ObjectPropertyValue -InputObject $response -Name 'value'))) {
                if ($matchedId) {
                    $context.ExactMembershipMatches[[string]$matchedId] = $true
                }
            }
        }
        catch {
            $context.ProbeStatus['exact membership check'] = $false
            $context.ProbeErrors['exact membership check'] = $_.Exception.Message
            if ($context.StatusAnnounced) {
                Write-Warning 'Exact group, administrative-unit, and directory-role membership checks are unavailable with this token.'
            }
            return
        }
    }
}

function Get-MembershipKind {
    param(
        [Parameter(Mandatory = $true)][string]$ObjectId,
        [Parameter(Mandatory = $true)][hashtable]$Map
    )

    if (-not $Map.ContainsKey($ObjectId)) {
        return 'object'
    }
    Get-DirectoryObjectKind -InputObject $Map[$ObjectId]
}

function Add-IdentityNote {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.ArrayList]$Notes,
        [Parameter(Mandatory = $true)][string]$Text
    )

    if ($Notes -notcontains $Text) {
        [void]$Notes.Add($Text)
    }
}

function Get-CurrentIdentityNotes {
    param($InputObject)

    Initialize-IdentityContext
    $notes = New-Object System.Collections.ArrayList
    $context = $script:IdentityContext
    if (-not $context.PrincipalId) {
        return $notes.ToArray()
    }

    $objectId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'id')
    $objectAppId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'appId')
    $objectKind = Get-DirectoryObjectKind -InputObject $InputObject
    $isUser = $context.PrincipalType -eq 'User'
    $subject = if ($isUser) { 'You are' } else { "The token's service principal is" }
    $possessive = if ($isUser) { 'You own' } else { "The token's service principal owns" }

    if ($objectId -and $objectId -ieq $context.PrincipalId) {
        $text = if ($isUser) { 'This is you, the signed-in user.' } else { 'This is the service principal using the current token.' }
        Add-IdentityNote -Notes $notes -Text $text
    }

    if ($objectAppId -and $context.ClientAppId -and $objectAppId -ieq $context.ClientAppId) {
        Add-IdentityNote -Notes $notes -Text 'This application or service principal is the client used to obtain the current token.'
    }

    if ($objectId -and $context.DirectMemberships.ContainsKey($objectId)) {
        $kind = Get-MembershipKind -ObjectId $objectId -Map $context.DirectMemberships
        switch ($kind) {
            'group' { Add-IdentityNote -Notes $notes -Text "$subject a direct member of this group." }
            'directory role' { Add-IdentityNote -Notes $notes -Text "$subject directly assigned to this directory role." }
            'administrative unit' { Add-IdentityNote -Notes $notes -Text "$subject a direct member of this administrative unit." }
            default { Add-IdentityNote -Notes $notes -Text "$subject a direct member of this object." }
        }
    }
    elseif ($objectId -and $context.TransitiveMemberships.ContainsKey($objectId)) {
        $kind = Get-MembershipKind -ObjectId $objectId -Map $context.TransitiveMemberships
        $directCheckSucceeded = $context.ProbeStatus.ContainsKey('direct memberships') -and $context.ProbeStatus['direct memberships']
        if (-not $directCheckSucceeded) {
            switch ($kind) {
                'group' { Add-IdentityNote -Notes $notes -Text "$subject a member of this group, either directly or through nested membership." }
                'directory role' { Add-IdentityNote -Notes $notes -Text "$subject assigned to this directory role, either directly or through group membership." }
                'administrative unit' { Add-IdentityNote -Notes $notes -Text "$subject a member of this administrative unit." }
                default { Add-IdentityNote -Notes $notes -Text "$subject a direct or transitive member of this object." }
            }
        }
        else {
            switch ($kind) {
                'group' { Add-IdentityNote -Notes $notes -Text "$subject a member of this group through nested membership." }
                'directory role' { Add-IdentityNote -Notes $notes -Text "$subject assigned to this directory role through group membership." }
                'administrative unit' { Add-IdentityNote -Notes $notes -Text "$subject a member of this administrative unit." }
                default { Add-IdentityNote -Notes $notes -Text "$subject a transitive member of this object." }
            }
        }
    }

    if ($objectId -and $context.OwnedObjects.ContainsKey($objectId)) {
        Add-IdentityNote -Notes $notes -Text "$possessive this $objectKind."
    }

    if ($objectId -and $context.ManagerId -and $objectId -ieq $context.ManagerId) {
        Add-IdentityNote -Notes $notes -Text 'This user is your manager.'
    }
    if ($objectId -and $context.DirectReports.ContainsKey($objectId)) {
        Add-IdentityNote -Notes $notes -Text 'This user is your direct report.'
    }

    if ($objectId -and $context.DirectRoleDefinitionIds.ContainsKey($objectId)) {
        Add-IdentityNote -Notes $notes -Text "$subject directly assigned this role definition."
    }
    else {
        $templateId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'templateId')
        $roleTemplateId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'roleTemplateId')
        $effectiveTemplateId = if ($roleTemplateId) { $roleTemplateId } else { $templateId }
        if ($effectiveTemplateId -and $context.DirectRoleDefinitionIds.ContainsKey($effectiveTemplateId)) {
            Add-IdentityNote -Notes $notes -Text "$subject directly assigned this built-in role."
        }
        elseif ($effectiveTemplateId -and $context.DirectRoleTemplateIds.ContainsKey($effectiveTemplateId)) {
            Add-IdentityNote -Notes $notes -Text "$subject directly assigned this built-in role."
        }
        elseif ($effectiveTemplateId -and $context.TransitiveRoleTemplateIds.ContainsKey($effectiveTemplateId)) {
            Add-IdentityNote -Notes $notes -Text "$subject assigned this built-in role through group membership."
        }
    }

    $roleTemplateId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'roleTemplateId')
    $templateId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'templateId')
    $matchedMembershipId = if ($objectId -and $context.ExactMembershipMatches.ContainsKey($objectId)) {
        $objectId
    }
    elseif ($roleTemplateId -and $context.ExactMembershipMatches.ContainsKey($roleTemplateId)) {
        $roleTemplateId
    }
    elseif ($templateId -and $context.ExactMembershipMatches.ContainsKey($templateId)) {
        $templateId
    }
    else {
        ''
    }
    if ($matchedMembershipId) {
        switch ($objectKind) {
            'group' { Add-IdentityNote -Notes $notes -Text "$subject a member of this group, directly or through nested membership." }
            'directory role' { Add-IdentityNote -Notes $notes -Text "$subject assigned to this directory role, directly or through group membership." }
            'administrative unit' { Add-IdentityNote -Notes $notes -Text "$subject a member of this administrative unit." }
            'role definition' { Add-IdentityNote -Notes $notes -Text "$subject assigned this built-in role, directly or through group membership." }
        }
    }
    if ($objectId -and $objectKind -eq 'administrative unit' -and $context.ScopedAdministrativeUnitRoleIds.ContainsKey($objectId)) {
        $roleIdentifiers = @($context.ScopedAdministrativeUnitRoleIds[$objectId])
        $roleSuffix = if ($roleIdentifiers.Count -gt 0) {
            " Role identifier(s): $($roleIdentifiers -join ', ')."
        }
        else {
            ''
        }
        Add-IdentityNote -Notes $notes -Text "$subject assigned a scoped directory role over this administrative unit; this is administrative scope, not unit membership.$roleSuffix"
    }
    if ($objectId -and $context.DirectRoleAssignmentIds.ContainsKey($objectId)) {
        Add-IdentityNote -Notes $notes -Text 'This directory role assignment applies directly to the current token identity.'
    }
    if ($objectId -and $context.AppRoleResourceIds.ContainsKey($objectId)) {
        Add-IdentityNote -Notes $notes -Text "$subject assigned an application role on this enterprise application."
    }
    if ($objectId -and $context.AppRoleAssignmentIds.ContainsKey($objectId)) {
        Add-IdentityNote -Notes $notes -Text 'This application role assignment applies to the current token identity or one of its direct groups.'
    }

    $principalId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'principalId')
    if ($principalId) {
        if ($principalId -ieq $context.PrincipalId) {
            Add-IdentityNote -Notes $notes -Text 'This assignment targets the current token identity directly.'
        }
        elseif ($context.DirectMemberships.ContainsKey($principalId) -or $context.TransitiveMemberships.ContainsKey($principalId)) {
            Add-IdentityNote -Notes $notes -Text 'This assignment targets a group that the current token identity belongs to.'
        }
    }

    $roleMemberInfo = Get-ObjectPropertyValue -InputObject $InputObject -Name 'roleMemberInfo'
    $roleMemberId = [string](Get-ObjectPropertyValue -InputObject $roleMemberInfo -Name 'id')
    if ($roleMemberId -and $roleMemberId -ieq $context.PrincipalId) {
        Add-IdentityNote -Notes $notes -Text 'This scoped role membership targets the current token identity.'
    }

    $clientId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'clientId')
    if ($clientId -and $context.ClientServicePrincipalId -and $clientId -ieq $context.ClientServicePrincipalId) {
        Add-IdentityNote -Notes $notes -Text 'This delegated permission grant belongs to the client used by the current token.'
    }

    $directoryScopeId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'directoryScopeId')
    if ($directoryScopeId -match '^/administrativeUnits/([^/]+)$') {
        $scopeAdministrativeUnitId = $Matches[1]
        if ($context.DirectMemberships.ContainsKey($scopeAdministrativeUnitId) -or $context.TransitiveMemberships.ContainsKey($scopeAdministrativeUnitId)) {
            Add-IdentityNote -Notes $notes -Text 'This assignment is scoped to an administrative unit that the current token identity belongs to.'
        }
    }

    return $notes.ToArray()
}

function Show-CurrentIdentityNotes {
    param($InputObject)

    $notes = @(Get-CurrentIdentityNotes -InputObject $InputObject)
    if ($notes.Count -gt 0) {
        Write-Host 'Current token relationship:' -ForegroundColor Red
        foreach ($note in $notes) {
            Write-Host "  NOTE: $note" -ForegroundColor Red
        }
        return
    }

    $objectId = [string](Get-ObjectPropertyValue -InputObject $InputObject -Name 'id')
    if (-not $objectId) {
        return
    }

    $context = $script:IdentityContext
    $objectKind = Get-DirectoryObjectKind -InputObject $InputObject
    Write-Host 'Current token relationship:' -ForegroundColor DarkCyan

    if (-not $context.PrincipalId) {
        Write-Host '  CHECK UNAVAILABLE: The current identity could not be determined from the supplied token.' -ForegroundColor Yellow
        return
    }

    if (
        $objectKind -in @('group', 'directory role', 'administrative unit', 'role definition') -and
        $context.ProbeStatus.ContainsKey('exact membership check') -and
        -not $context.ProbeStatus['exact membership check']
    ) {
        $reason = [string]$context.ProbeErrors['exact membership check']
        if ([string]::IsNullOrWhiteSpace($reason)) {
            $reason = 'Microsoft Graph did not allow the membership check.'
        }
        Write-Host "  CHECK UNAVAILABLE: $reason" -ForegroundColor Yellow
        return
    }

    if ($objectKind -eq 'administrative unit' -and $context.ScopedAdministrativeUnitErrors.ContainsKey($objectId)) {
        $reason = [string]$context.ScopedAdministrativeUnitErrors[$objectId]
        Write-Host "  CHECK INCOMPLETE: Scoped role assignments could not be checked. $reason" -ForegroundColor Yellow
        return
    }

    Write-Host "  No membership, ownership, assignment, or identity relationship was detected for this $objectKind." -ForegroundColor DarkYellow
}

function Show-GraphList {
    param([AllowNull()][object[]]$Items)

    $rows = @($Items)
    if ($rows.Count -eq 0) {
        Write-Host 'No objects returned.' -ForegroundColor DarkYellow
        return
    }

    Initialize-IdentityContext
    Update-ExactMembershipMatches -Items $rows
    Write-Host "Returned $($rows.Count) object(s)." -ForegroundColor Green
    for ($index = 0; $index -lt $rows.Count; $index++) {
        Write-Host ''
        Write-Host "Object $($index + 1)" -ForegroundColor Cyan
        Write-Host ('-' * 72)
        Show-CurrentIdentityNotes -InputObject $rows[$index]
        Write-GraphObject -InputObject $rows[$index]
    }
}

function Test-SimpleGraphValue {
    param($Value)

    $null -eq $Value -or
    $Value -is [string] -or
    $Value -is [char] -or
    $Value -is [bool] -or
    $Value -is [ValueType]
}

function Write-GraphValue {
    param(
        [string]$Name,
        $Value,
        [int]$Indent = 0
    )

    $padding = ' ' * $Indent
    $label = if ([string]::IsNullOrWhiteSpace($Name)) { '' } else { "$Name : " }

    if ($null -eq $Value) {
        Write-Host "$padding$label<null>"
        return
    }

    if (Test-SimpleGraphValue -Value $Value) {
        Write-Host "$padding$label$Value"
        return
    }

    if ($Value -is [System.Collections.IDictionary]) {
        if ($label) {
            Write-Host "$padding$($label.TrimEnd())"
        }
        foreach ($key in $Value.Keys) {
            Write-GraphValue -Name ([string]$key) -Value $Value[$key] -Indent ($Indent + 2)
        }
        return
    }

    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @($Value)
        if ($label) {
            Write-Host "$padding$($label.TrimEnd())"
        }
        if ($items.Count -eq 0) {
            Write-Host "$padding  <empty>"
            return
        }
        for ($index = 0; $index -lt $items.Count; $index++) {
            $item = $items[$index]
            if (Test-SimpleGraphValue -Value $item) {
                Write-Host "$padding  [$index] $item"
            }
            else {
                Write-Host "$padding  [$index]"
                Write-GraphObject -InputObject $item -Indent ($Indent + 4)
            }
        }
        return
    }

    if ($label) {
        Write-Host "$padding$($label.TrimEnd())"
    }
    Write-GraphObject -InputObject $Value -Indent ($Indent + 2)
}

function Write-GraphObject {
    param(
        [Parameter(Mandatory = $true)]$InputObject,
        [int]$Indent = 0
    )

    if (Test-SimpleGraphValue -Value $InputObject) {
        Write-GraphValue -Name '' -Value $InputObject -Indent $Indent
        return
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.Keys) {
            Write-GraphValue -Name ([string]$key) -Value $InputObject[$key] -Indent $Indent
        }
        return
    }

    $properties = @($InputObject.PSObject.Properties)
    if ($properties.Count -eq 0) {
        Write-GraphValue -Name '' -Value $InputObject -Indent $Indent
        return
    }

    foreach ($property in $properties) {
        Write-GraphValue -Name $property.Name -Value $property.Value -Indent $Indent
    }
}

function Show-GraphResult {
    param($Result)

    if ($null -eq $Result) {
        Write-Host 'Request completed successfully.' -ForegroundColor Green
        return
    }

    if ($Result -is [System.Array]) {
        Show-GraphList -Items $Result
        return
    }

    if ($Result.PSObject.Properties.Name -contains 'value') {
        Show-GraphList -Items @($Result.value)
        if ($Result.PSObject.Properties.Name -contains '@odata.nextLink') {
            Write-Host 'More pages are available. Use a list action with automatic paging to retrieve them.' -ForegroundColor DarkYellow
        }
        return
    }

    Initialize-IdentityContext
    Update-ExactMembershipMatches -Items @($Result)
    Show-CurrentIdentityNotes -InputObject $Result
    Write-GraphObject -InputObject $Result
}

function Read-Required {
    param([Parameter(Mandatory = $true)][string]$Prompt)

    while ($true) {
        $answer = Read-Host $Prompt
        if (-not [string]::IsNullOrWhiteSpace($answer)) {
            return $answer.Trim()
        }
        Write-Host 'A value is required.' -ForegroundColor Yellow
    }
}

function Read-YesNo {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [bool]$Default = $false
    )

    $suffix = if ($Default) { '[Y/n]' } else { '[y/N]' }
    while ($true) {
        $answer = (Read-Host "$Prompt $suffix").Trim()
        if ([string]::IsNullOrWhiteSpace($answer)) {
            return $Default
        }
        if ($answer -match '^(y|yes)$') {
            return $true
        }
        if ($answer -match '^(n|no)$') {
            return $false
        }
        Write-Host 'Enter Y or N.' -ForegroundColor Yellow
    }
}

function Read-RequiredStringList {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [int]$MaximumCount = 0
    )

    while ($true) {
        $values = @(
            (Read-Host $Prompt) -split ',' |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ } |
                Select-Object -Unique
        )
        if ($values.Count -eq 0) {
            Write-Host 'Enter at least one value.' -ForegroundColor Yellow
            continue
        }
        if ($MaximumCount -gt 0 -and $values.Count -gt $MaximumCount) {
            Write-Host "Enter no more than $MaximumCount values." -ForegroundColor Yellow
            continue
        }
        return ,$values
    }
}

function Read-PlainTextSecret {
    param([Parameter(Mandatory = $true)][string]$Prompt)

    $secure = Read-Host $Prompt -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function Read-OptionalBoolean {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        [switch]$Required
    )

    while ($true) {
        $suffix = if ($Required) { '[y/n]' } else { '[y/n/Enter to skip]' }
        $answer = (Read-Host "$Prompt $suffix").Trim()
        if ([string]::IsNullOrWhiteSpace($answer)) {
            if (-not $Required) {
                return [pscustomobject]@{ HasValue = $false; Value = $null }
            }
            Write-Host 'Enter Y or N.' -ForegroundColor Yellow
            continue
        }
        if ($answer -match '^(y|yes)$') {
            return [pscustomobject]@{ HasValue = $true; Value = $true }
        }
        if ($answer -match '^(n|no)$') {
            return [pscustomobject]@{ HasValue = $true; Value = $false }
        }
        Write-Host 'Enter Y or N.' -ForegroundColor Yellow
    }
}

function Set-BodyPathValue {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Body,
        [Parameter(Mandatory = $true)][string]$Path,
        $Value
    )

    $parts = @($Path -split '\.')
    $current = $Body
    for ($index = 0; $index -lt $parts.Count - 1; $index++) {
        $part = $parts[$index]
        if (-not $current.Contains($part)) {
            $current[$part] = [ordered]@{}
        }
        $current = $current[$part]
    }
    $current[$parts[-1]] = $Value
}

function Read-GuidedBody {
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][object[]]$Fields,
        [switch]$RequireAtLeastOne
    )

    Write-Host ''
    Write-Host $Title -ForegroundColor Cyan
    Write-Host 'Press Enter to skip an optional field. For clearable text, enter NULL to clear it.'
    $body = [ordered]@{}

    foreach ($field in $Fields) {
        $required = $field.ContainsKey('Required') -and [bool]$field.Required
        $type = if ($field.ContainsKey('Type')) { [string]$field.Type } else { 'Text' }
        $label = [string]$field.Label
        $path = [string]$field.Path
        $value = $null
        $hasValue = $false

        switch ($type) {
            'Boolean' {
                $answer = Read-OptionalBoolean -Prompt $label -Required:$required
                $hasValue = $answer.HasValue
                $value = $answer.Value
            }
            'StringList' {
                do {
                    $answer = (Read-Host "$label (comma-separated; Enter to skip; NONE to clear)").Trim()
                    if ($answer) {
                        $hasValue = $true
                        $value = if ($answer -ieq 'NONE') {
                            @()
                        }
                        else {
                            @($answer -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                        }
                    }
                    elseif ($required) {
                        Write-Host 'A value is required.' -ForegroundColor Yellow
                    }
                } while ($required -and -not $hasValue)
            }
            'Integer' {
                do {
                    $answer = (Read-Host "$label$(if ($required) { '' } else { ' (Enter to skip)' })").Trim()
                    if ($answer) {
                        $parsed = 0
                        if ([int]::TryParse($answer, [ref]$parsed)) {
                            $hasValue = $true
                            $value = $parsed
                        }
                        else {
                            Write-Host 'Enter a whole number.' -ForegroundColor Yellow
                        }
                    }
                    elseif ($required) {
                        Write-Host 'A value is required.' -ForegroundColor Yellow
                    }
                } while ($required -and -not $hasValue)
            }
            'Secret' {
                $secure = Read-Host "$label (Enter to skip)" -AsSecureString
                $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
                try {
                    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
                    if ($plain) {
                        $hasValue = $true
                        $value = $plain
                    }
                }
                finally {
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
                }
            }
            default {
                do {
                    $answer = (Read-Host "$label$(if ($required) { '' } else { ' (Enter to skip)' })").Trim()
                    if ($answer) {
                        $hasValue = $true
                        $allowClear = $field.ContainsKey('AllowClear') -and [bool]$field.AllowClear
                        $value = if ($allowClear -and $answer -ieq 'NULL') { $null } else { $answer }
                    }
                    elseif ($required) {
                        Write-Host 'A value is required.' -ForegroundColor Yellow
                    }
                } while ($required -and -not $hasValue)
            }
        }

        if ($hasValue) {
            Set-BodyPathValue -Body $body -Path $path -Value $value
        }
    }

    if ($RequireAtLeastOne -and $body.Count -eq 0) {
        throw 'No fields were selected, so no request was sent.'
    }
    $body
}

function Read-CustomBody {
    Write-Host ''
    Write-Host 'Add request fields one at a time. Use dotted names for nested fields, such as passwordProfile.password.'
    Write-Host 'Available types: 1 Text, 2 True/False, 3 Number, 4 Text list, 5 Empty value'
    $body = [ordered]@{}

    while ($true) {
        $path = (Read-Host 'Field name, or Enter when finished').Trim()
        if (-not $path) {
            break
        }

        $type = Read-Host 'Value type'
        switch ($type) {
            '1' { $value = Read-Host 'Value' }
            '2' { $value = (Read-OptionalBoolean -Prompt 'Value' -Required).Value }
            '3' {
                $numberText = Read-Required 'Number'
                $number = 0.0
                if (-not [double]::TryParse($numberText, [ref]$number)) {
                    Write-Host 'Invalid number. Field was not added.' -ForegroundColor Yellow
                    continue
                }
                $value = $number
            }
            '4' {
                $value = @((Read-Host 'Values, comma-separated') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            }
            '5' { $value = $null }
            default {
                Write-Host 'Invalid value type. Field was not added.' -ForegroundColor Yellow
                continue
            }
        }
        Set-BodyPathValue -Body $body -Path $path -Value $value
    }

    if ($body.Count -eq 0) { return $null }
    $body
}

function Read-AdditionalHeaders {
    $headers = @{}
    while ($true) {
        $name = (Read-Host 'Extra header name, or Enter when finished').Trim()
        if (-not $name) { break }
        if ($name -ieq 'Authorization') {
            Write-Host 'The Authorization header is managed by the script.' -ForegroundColor Yellow
            continue
        }
        $headers[$name] = Read-Host 'Header value'
    }
    $headers
}

function Read-ObjectTypePath {
    param(
        [string]$Prompt = 'Object type: 1 User, 2 Group, 3 Service principal, 4 Device'
    )

    switch (Read-Host $Prompt) {
        '1' { return 'users' }
        '2' { return 'groups' }
        '3' { return 'servicePrincipals' }
        '4' { return 'devices' }
        default { throw 'Invalid object type choice.' }
    }
}

function New-ReferenceBody {
    param(
        [Parameter(Mandatory = $true)][string]$ResourcePath,
        [Parameter(Mandatory = $true)][string]$ObjectId
    )

    @{
        '@odata.id' = "$($script:GraphRoot)/$ResourcePath/$ObjectId"
    }
}

function ConvertTo-PathId {
    param([Parameter(Mandatory = $true)][string]$Id)
    [uri]::EscapeDataString($Id.Trim())
}

function ConvertTo-ODataStringValue {
    param([Parameter(Mandatory = $true)][string]$Value)
    [uri]::EscapeDataString($Value.Trim().Replace("'", "''"))
}

function Confirm-DestructiveAction {
    param([Parameter(Mandatory = $true)][string]$Description)

    Write-Host $Description -ForegroundColor Red
    (Read-Host 'Type DELETE to continue') -ceq 'DELETE'
}

function Wait-ForMenu {
    [void](Read-Host 'Press Enter to continue')
}

function Clear-MenuHost {
    try {
        Clear-Host
    }
    catch {
        # Redirected and constrained hosts might not expose a valid cursor.
    }
}

function Invoke-MenuAction {
    param([Parameter(Mandatory = $true)][scriptblock]$Action)

    try {
        & $Action
    }
    catch {
        Write-Host ''
        Write-Host $_.Exception.Message -ForegroundColor Red
        if ($_.ScriptStackTrace) {
            $firstStackLine = @($_.ScriptStackTrace -split '\r?\n')[0].Trim()
            Write-Host "Location: $firstStackLine" -ForegroundColor DarkRed
        }
    }
    Write-Host ''
    Wait-ForMenu
}

function Invoke-ListAction {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$DefaultQuery
    )

    Write-Host 'Optional examples: $filter=..., $search="name", $select=id,displayName, $top=25'
    $query = (Read-Host 'OData query, or Enter for the default').Trim().TrimStart('?')
    if ([string]::IsNullOrWhiteSpace($query)) {
        $query = $DefaultQuery
    }

    $requestPath = $Path
    if (-not [string]::IsNullOrWhiteSpace($query)) {
        $requestPath = "${Path}?$query"
    }

    if (Read-YesNo -Prompt 'Fetch all result pages?' -Default $true) {
        Show-GraphList -Items (Get-GdcGraphCollection -Path $requestPath)
    }
    else {
        Show-GraphResult -Result (Invoke-GdcGraphRequest -Method GET -Path $requestPath)
    }
}

function Invoke-ObjectDelete {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Description
    )

    if (-not (Confirm-DestructiveAction -Description $Description)) {
        Write-Host 'Cancelled.' -ForegroundColor Yellow
        return
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path $Path)
}

function New-GuidedUser {
    $displayName = Read-Required 'Display name'
    $upn = Read-Required 'User principal name (user@tenant-domain)'
    $defaultAlias = ($upn -split '@')[0]
    $mailNickname = (Read-Host "Mail nickname [$defaultAlias]").Trim()
    if ([string]::IsNullOrWhiteSpace($mailNickname)) {
        $mailNickname = $defaultAlias
    }

    $generated = Read-YesNo -Prompt 'Generate a temporary password?' -Default $true
    if ($generated) {
        $password = "Aa1!$([guid]::NewGuid().ToString('N'))"
    }
    else {
        $password = Read-PlainTextSecret 'Temporary password'
    }

    $body = [ordered]@{
        accountEnabled    = Read-YesNo -Prompt 'Enable the account?' -Default $true
        displayName       = $displayName
        mailNickname      = $mailNickname
        userPrincipalName = $upn
        passwordProfile   = @{
            forceChangePasswordNextSignIn = Read-YesNo -Prompt 'Force password change at next sign-in?' -Default $true
            password                      = $password
        }
    }

    $result = Invoke-GdcGraphRequest -Method POST -Path 'users' -Body $body
    Show-GraphResult $result
    if ($generated) {
        Write-Host ''
        Write-Warning "Temporary password (shown once by this script): $password"
    }
}

function Update-GuidedUser {
    $userId = ConvertTo-PathId (Read-Required 'User ID or UPN')
    $fields = @(
        @{ Path = 'displayName'; Label = 'Display name'; AllowClear = $false },
        @{ Path = 'givenName'; Label = 'Given name'; AllowClear = $true },
        @{ Path = 'surname'; Label = 'Surname'; AllowClear = $true },
        @{ Path = 'userPrincipalName'; Label = 'User principal name'; AllowClear = $false },
        @{ Path = 'mailNickname'; Label = 'Mail nickname'; AllowClear = $false },
        @{ Path = 'jobTitle'; Label = 'Job title'; AllowClear = $true },
        @{ Path = 'department'; Label = 'Department'; AllowClear = $true },
        @{ Path = 'companyName'; Label = 'Company name'; AllowClear = $true },
        @{ Path = 'employeeId'; Label = 'Employee ID'; AllowClear = $true },
        @{ Path = 'officeLocation'; Label = 'Office location'; AllowClear = $true },
        @{ Path = 'businessPhones'; Label = 'Business phone numbers'; Type = 'StringList' },
        @{ Path = 'mobilePhone'; Label = 'Mobile phone'; AllowClear = $true },
        @{ Path = 'streetAddress'; Label = 'Street address'; AllowClear = $true },
        @{ Path = 'city'; Label = 'City'; AllowClear = $true },
        @{ Path = 'state'; Label = 'State or province'; AllowClear = $true },
        @{ Path = 'postalCode'; Label = 'Postal code'; AllowClear = $true },
        @{ Path = 'country'; Label = 'Country or region'; AllowClear = $true },
        @{ Path = 'usageLocation'; Label = 'Usage location, such as US or EG'; AllowClear = $true },
        @{ Path = 'preferredLanguage'; Label = 'Preferred language, such as en-US'; AllowClear = $true },
        @{ Path = 'accountEnabled'; Label = 'Account enabled'; Type = 'Boolean' },
        @{ Path = 'passwordProfile.password'; Label = 'New password'; Type = 'Secret' },
        @{ Path = 'passwordProfile.forceChangePasswordNextSignIn'; Label = 'Force password change at next sign-in'; Type = 'Boolean' }
    )
    $body = Read-GuidedBody -Title 'Update user fields' -Fields $fields -RequireAtLeastOne
    Show-GraphResult (Invoke-GdcGraphRequest -Method PATCH -Path "users/$userId" -Body $body)
}

function Set-UserLicenses {
    $userId = ConvertTo-PathId (Read-Required 'User ID or UPN')
    $addText = (Read-Host 'SKU IDs to add, comma-separated, or Enter').Trim()
    $removeText = (Read-Host 'SKU IDs to remove, comma-separated, or Enter').Trim()

    $addLicenses = @()
    if ($addText) {
        foreach ($sku in ($addText -split ',')) {
            if ($sku.Trim()) {
                $addLicenses += @{
                    skuId         = $sku.Trim()
                    disabledPlans = @()
                }
            }
        }
    }

    $removeLicenses = @()
    if ($removeText) {
        $removeLicenses = @($removeText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }

    $body = @{
        addLicenses    = $addLicenses
        removeLicenses = $removeLicenses
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "users/$userId/assignLicense" -Body $body)
}

function Show-AllUserAuthenticationMethods {
    $grantedPermissions = @(Get-GdcGrantedPermissions)
    $acceptedPermissions = @(
        'UserAuthenticationMethod.Read.All',
        'UserAuthenticationMethod.ReadWrite.All'
    )
    if (@($grantedPermissions | Where-Object { $_ -in $acceptedPermissions }).Count -eq 0) {
        Write-Host 'Authentication-method inventory cannot start because the token lacks a permission that can read other users.' -ForegroundColor Red
        Show-AuthenticationMethodPermissionGuidance
        $grantedLabel = if ($grantedPermissions.Count -gt 0) { $grantedPermissions -join ', ' } else { '<none>' }
        Write-Host "Token permissions: $grantedLabel" -ForegroundColor DarkYellow
        return
    }

    Write-Warning 'This requests authentication methods separately for every user and can take time in a large tenant.'
    if (-not (Read-YesNo -Prompt 'Continue with all users?' -Default $false)) {
        Write-Host 'Cancelled.' -ForegroundColor Yellow
        return
    }

    $delayText = (Read-Host 'Delay between users in milliseconds [250]').Trim()
    $delayMilliseconds = 250
    if ($delayText) {
        if (-not [int]::TryParse($delayText, [ref]$delayMilliseconds) -or $delayMilliseconds -lt 0) {
            throw 'Delay must be a non-negative whole number.'
        }
    }

    $next = 'users?$select=id,displayName,userPrincipalName&$top=100'
    $processed = 0
    $succeeded = 0
    $failed = 0
    $methodCount = 0
    $stopRequested = $false
    $forbiddenGuidanceShown = $false

    while ($next) {
        $page = Invoke-GdcGraphRequest -Method GET -Path $next
        foreach ($user in @($page.value)) {
            $processed++
            $userId = [string](Get-ObjectPropertyValue -InputObject $user -Name 'id')
            $displayName = [string](Get-ObjectPropertyValue -InputObject $user -Name 'displayName')
            $userPrincipalName = [string](Get-ObjectPropertyValue -InputObject $user -Name 'userPrincipalName')
            $label = if ($userPrincipalName) { $userPrincipalName } elseif ($displayName) { $displayName } else { $userId }

            Write-Host ''
            Write-Host "User $processed : $label" -ForegroundColor Cyan
            Write-Host ('-' * 72)
            Write-Host "Object ID : $userId"
            Write-Host "Display name : $displayName"
            Write-Host "User principal name : $userPrincipalName"

            if (-not $userId) {
                $failed++
                Write-Host 'Authentication methods unavailable: user object has no id.' -ForegroundColor Yellow
                continue
            }

            try {
                $encodedUserId = ConvertTo-PathId -Id $userId
                $methods = @(Get-GdcGraphCollection -Path "users/$encodedUserId/authentication/methods")
                $succeeded++
                if ($methods.Count -eq 0) {
                    Write-Host 'No authentication methods returned.' -ForegroundColor DarkYellow
                }
                else {
                    $methodCount += $methods.Count
                    Write-Host "Returned $($methods.Count) authentication method(s)." -ForegroundColor Green
                    for ($index = 0; $index -lt $methods.Count; $index++) {
                        Write-Host ''
                        Write-Host "Authentication method $($index + 1)" -ForegroundColor DarkCyan
                        Write-GraphObject -InputObject $methods[$index]
                    }
                }
            }
            catch {
                $failed++
                Write-Host "Authentication methods unavailable: $($_.Exception.Message)" -ForegroundColor Yellow
                if ($_.Exception.Message -match '^HTTP 403 ') {
                    if (-not $forbiddenGuidanceShown) {
                        $forbiddenGuidanceShown = $true
                        Show-AuthenticationMethodPermissionGuidance
                        if (-not (Read-YesNo -Prompt 'Continue scanning other users after this forbidden response?' -Default $false)) {
                            $stopRequested = $true
                        }
                    }
                }
            }

            if ($stopRequested) {
                break
            }
            if ($delayMilliseconds -gt 0) {
                Start-Sleep -Milliseconds $delayMilliseconds
            }
        }

        if ($stopRequested) {
            break
        }
        $next = $null
        if ($page.PSObject.Properties.Name -contains '@odata.nextLink') {
            $next = $page.'@odata.nextLink'
        }
    }

    Write-Host ''
    Write-Host "Authentication-method inventory complete: users=$processed, successful=$succeeded, failed=$failed, methods=$methodCount." -ForegroundColor Green
}

function Show-UsersMenu {
    while ($true) {
        Clear-MenuHost
        Write-Host 'Users' -ForegroundColor Cyan
        Write-Host @'
1  List or search users
2  Get user
3  Create user (guided)
4  Create user (guided)
5  Update user (guided fields)
6  Delete user
7  List group/directory memberships
8  List transitive memberships
9  Get, set, or remove manager
10 List direct reports
11 List license details
12 Assign or remove licenses
13 Revoke sign-in sessions
14 List owned objects
15 List authentication methods
16 List authentication methods for all users
0  Back
'@
        $choice = Read-Host 'Choose'
        if ($choice -eq '0') { return }

        Invoke-MenuAction {
            switch ($choice) {
                '1' {
                    Invoke-ListAction -Path 'users' -DefaultQuery '$select=id,displayName,userPrincipalName,mail,accountEnabled'
                }
                '2' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "users/$id")
                }
                '3' { New-GuidedUser }
                '4' { New-GuidedUser }
                '5' { Update-GuidedUser }
                '6' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Invoke-ObjectDelete -Path "users/$id" -Description "Delete user '$id'?"
                }
                '7' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphList (Get-GdcGraphCollection -Path "users/$id/memberOf")
                }
                '8' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphList (Get-GdcGraphCollection -Path "users/$id/transitiveMemberOf")
                }
                '9' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Write-Host '1 Get manager, 2 Set manager, 3 Remove manager'
                    switch (Read-Host 'Choose') {
                        '1' { Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "users/$id/manager") }
                        '2' {
                            $managerId = ConvertTo-PathId (Read-Required 'Manager user ID or UPN')
                            $body = New-ReferenceBody -ResourcePath 'users' -ObjectId $managerId
                            Show-GraphResult (Invoke-GdcGraphRequest -Method PUT -Path "users/$id/manager/`$ref" -Body $body)
                        }
                        '3' {
                            Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path "users/$id/manager/`$ref")
                        }
                        default { throw 'Invalid manager action.' }
                    }
                }
                '10' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphList (Get-GdcGraphCollection -Path "users/$id/directReports")
                }
                '11' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphList (Get-GdcGraphCollection -Path "users/$id/licenseDetails")
                }
                '12' { Set-UserLicenses }
                '13' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "users/$id/revokeSignInSessions")
                }
                '14' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphList (Get-GdcGraphCollection -Path "users/$id/ownedObjects")
                }
                '15' {
                    $id = ConvertTo-PathId (Read-Required 'User ID or UPN')
                    Show-GraphList (Get-GdcGraphCollection -Path "users/$id/authentication/methods")
                }
                '16' { Show-AllUserAuthenticationMethods }
                default { throw 'Invalid menu choice.' }
            }
        }
    }
}

function New-GuidedGroup {
    $displayName = Read-Required 'Display name'
    $suggestedAlias = ($displayName -replace '[^A-Za-z0-9]', '')
    $mailNickname = (Read-Host "Mail nickname [$suggestedAlias]").Trim()
    if (-not $mailNickname) {
        $mailNickname = $suggestedAlias
    }
    if (-not $mailNickname) {
        $mailNickname = Read-Required 'Mail nickname'
    }

    Write-Host '1 Security group, 2 Microsoft 365 group'
    $type = Read-Host 'Group type'
    $body = [ordered]@{
        displayName     = $displayName
        mailNickname    = $mailNickname
        mailEnabled     = $false
        securityEnabled = $true
        groupTypes      = @()
    }

    if ($type -eq '2') {
        $body.mailEnabled = $true
        $body.securityEnabled = $false
        $body.groupTypes = @('Unified')
        $body.visibility = if (Read-YesNo -Prompt 'Public group?' -Default $false) { 'Public' } else { 'Private' }
    }
    elseif ($type -eq '1') {
        if (Read-YesNo -Prompt 'Make this group assignable to Microsoft Entra roles?' -Default $false) {
            $body.isAssignableToRole = $true
        }
    }
    else {
        throw 'Invalid group type.'
    }

    $description = (Read-Host 'Description, or Enter').Trim()
    if ($description) {
        $body.description = $description
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'groups' -Body $body)
}

function Update-GuidedGroup {
    $groupId = ConvertTo-PathId (Read-Required 'Group object ID')
    $fields = @(
        @{ Path = 'displayName'; Label = 'Display name'; AllowClear = $false },
        @{ Path = 'description'; Label = 'Description'; AllowClear = $true },
        @{ Path = 'mailNickname'; Label = 'Mail nickname'; AllowClear = $false },
        @{ Path = 'visibility'; Label = 'Visibility: Public, Private, or HiddenMembership'; AllowClear = $false },
        @{ Path = 'allowExternalSenders'; Label = 'Allow external senders'; Type = 'Boolean' },
        @{ Path = 'autoSubscribeNewMembers'; Label = 'Automatically subscribe new members'; Type = 'Boolean' },
        @{ Path = 'hideFromAddressLists'; Label = 'Hide from address lists'; Type = 'Boolean' },
        @{ Path = 'hideFromOutlookClients'; Label = 'Hide from Outlook clients'; Type = 'Boolean' },
        @{ Path = 'preferredDataLocation'; Label = 'Preferred data location'; AllowClear = $true },
        @{ Path = 'theme'; Label = 'Theme'; AllowClear = $true }
    )
    $body = Read-GuidedBody -Title 'Update group fields' -Fields $fields -RequireAtLeastOne
    Show-GraphResult (Invoke-GdcGraphRequest -Method PATCH -Path "groups/$groupId" -Body $body)
}

function Manage-GroupRelationship {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('members', 'owners')][string]$Relationship
    )

    $groupId = ConvertTo-PathId (Read-Required 'Group object ID')
    Write-Host "1 List $Relationship, 2 Add, 3 Remove"
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "groups/$groupId/$Relationship")
        }
        '2' {
            if ($Relationship -eq 'members') {
                $resourcePath = Read-ObjectTypePath
            }
            else {
                Write-Host 'Owner type: 1 User, 2 Service principal'
                $resourcePath = switch (Read-Host 'Choose') {
                    '1' { 'users' }
                    '2' { 'servicePrincipals' }
                    default { throw 'Invalid owner type.' }
                }
            }
            $objectId = ConvertTo-PathId (Read-Required 'Object ID')
            $body = New-ReferenceBody -ResourcePath $resourcePath -ObjectId $objectId
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "groups/$groupId/$Relationship/`$ref" -Body $body)
        }
        '3' {
            $objectId = ConvertTo-PathId (Read-Required 'Object ID')
            Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path "groups/$groupId/$Relationship/$objectId/`$ref")
        }
        default { throw 'Invalid relationship action.' }
    }
}

function Invoke-GroupMembershipFunction {
    $groupId = ConvertTo-PathId (Read-Required 'Group object ID')
    Write-Host '1 Check membership against supplied object IDs'
    Write-Host '2 Get all transitive member object IDs'
    Write-Host '3 Get all transitive group IDs'
    switch (Read-Host 'Choose') {
        '1' {
            $ids = Read-RequiredStringList -Prompt 'Group, administrative unit, directory role, or role-template IDs (comma-separated; maximum 20)' -MaximumCount 20
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "groups/$groupId/checkMemberObjects" -Body @{ ids = $ids })
        }
        '2' {
            $securityOnly = Read-YesNo -Prompt 'Return security groups only?' -Default $false
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "groups/$groupId/getMemberObjects" -Body @{ securityEnabledOnly = $securityOnly })
        }
        '3' {
            $securityOnly = Read-YesNo -Prompt 'Return security groups only?' -Default $false
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "groups/$groupId/getMemberGroups" -Body @{ securityEnabledOnly = $securityOnly })
        }
        default { throw 'Invalid group membership-function action.' }
    }
}

function Manage-GroupAppRoleAssignments {
    $groupId = ConvertTo-PathId (Read-Required 'Security group object ID')
    Write-Host '1 List assignments, 2 Create assignment, 3 Delete assignment'
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "groups/$groupId/appRoleAssignments")
        }
        '2' {
            $resourceId = Read-Required 'Resource service principal object ID'
            $appRoleId = Read-Required 'App role ID'
            $body = @{
                principalId = $groupId
                resourceId  = $resourceId
                appRoleId   = $appRoleId
            }
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "groups/$groupId/appRoleAssignments" -Body $body)
        }
        '3' {
            $assignmentId = ConvertTo-PathId (Read-Required 'App role assignment ID')
            Invoke-ObjectDelete -Path "groups/$groupId/appRoleAssignments/$assignmentId" -Description "Delete app role assignment '$assignmentId' from group '$groupId'?"
        }
        default { throw 'Invalid group app-role assignment action.' }
    }
}

function Show-GroupsMenu {
    while ($true) {
        Clear-MenuHost
        Write-Host 'Groups' -ForegroundColor Cyan
        Write-Host @'
1  List or search groups
2  Get group
3  Create group (guided)
4  Create group (guided)
5  Update group (guided fields)
6  Delete group
7  Manage members
8  List transitive members
9  Manage owners
10 List direct memberships
11 List transitive memberships
12 Renew Microsoft 365 group
13 Membership functions: checkMemberObjects/getMemberObjects/getMemberGroups
14 Manage app role assignments
0  Back
'@
        $choice = Read-Host 'Choose'
        if ($choice -eq '0') { return }

        Invoke-MenuAction {
            switch ($choice) {
                '1' {
                    Invoke-ListAction -Path 'groups' -DefaultQuery '$select=id,displayName,description,mail,mailEnabled,securityEnabled,groupTypes'
                }
                '2' {
                    $id = ConvertTo-PathId (Read-Required 'Group object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "groups/$id")
                }
                '3' { New-GuidedGroup }
                '4' { New-GuidedGroup }
                '5' { Update-GuidedGroup }
                '6' {
                    $id = ConvertTo-PathId (Read-Required 'Group object ID')
                    Invoke-ObjectDelete -Path "groups/$id" -Description "Delete group '$id'?"
                }
                '7' { Manage-GroupRelationship -Relationship members }
                '8' {
                    $id = ConvertTo-PathId (Read-Required 'Group object ID')
                    Show-GraphList (Get-GdcGraphCollection -Path "groups/$id/transitiveMembers")
                }
                '9' { Manage-GroupRelationship -Relationship owners }
                '10' {
                    $id = ConvertTo-PathId (Read-Required 'Group object ID')
                    Show-GraphList (Get-GdcGraphCollection -Path "groups/$id/memberOf")
                }
                '11' {
                    $id = ConvertTo-PathId (Read-Required 'Group object ID')
                    Show-GraphList (Get-GdcGraphCollection -Path "groups/$id/transitiveMemberOf")
                }
                '12' {
                    $id = ConvertTo-PathId (Read-Required 'Microsoft 365 group object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "groups/$id/renew")
                }
                '13' { Invoke-GroupMembershipFunction }
                '14' { Manage-GroupAppRoleAssignments }
                default { throw 'Invalid menu choice.' }
            }
        }
    }
}

function Manage-ObjectOwners {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('applications', 'servicePrincipals')][string]$Collection
    )

    $objectId = ConvertTo-PathId (Read-Required 'Object ID')
    Write-Host '1 List owners, 2 Add owner, 3 Remove owner'
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "$Collection/$objectId/owners")
        }
        '2' {
            Write-Host 'Owner type: 1 User, 2 Service principal'
            $resourcePath = switch (Read-Host 'Choose') {
                '1' { 'users' }
                '2' { 'servicePrincipals' }
                default { throw 'Invalid owner type.' }
            }
            $ownerId = ConvertTo-PathId (Read-Required 'Owner object ID')
            $body = New-ReferenceBody -ResourcePath $resourcePath -ObjectId $ownerId
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "$Collection/$objectId/owners/`$ref" -Body $body)
        }
        '3' {
            $ownerId = ConvertTo-PathId (Read-Required 'Owner object ID')
            Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path "$Collection/$objectId/owners/$ownerId/`$ref")
        }
        default { throw 'Invalid owner action.' }
    }
}

function Add-ObjectPassword {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('applications', 'servicePrincipals')][string]$Collection
    )

    $objectId = ConvertTo-PathId (Read-Required 'Object ID')
    $displayName = Read-Required 'Credential display name'
    $credential = @{ displayName = $displayName }
    $end = (Read-Host 'End date/time in ISO 8601, or Enter for Graph default').Trim()
    if ($end) {
        $credential.endDateTime = $end
    }
    $body = @{ passwordCredential = $credential }
    Write-Warning 'The returned secretText is only available in this response. Store it securely.'
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "$Collection/$objectId/addPassword" -Body $body)
}

function Remove-ObjectPassword {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('applications', 'servicePrincipals')][string]$Collection
    )

    $objectId = ConvertTo-PathId (Read-Required 'Object ID')
    $keyId = Read-Required 'Password credential keyId'
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "$Collection/$objectId/removePassword" -Body @{ keyId = $keyId })
}

function New-GuidedApplication {
    $fields = @(
        @{ Path = 'displayName'; Label = 'Display name'; Required = $true },
        @{ Path = 'signInAudience'; Label = 'Sign-in audience (AzureADMyOrg, AzureADMultipleOrgs, AzureADandPersonalMicrosoftAccount, or PersonalMicrosoftAccount)' },
        @{ Path = 'description'; Label = 'Description'; AllowClear = $true },
        @{ Path = 'notes'; Label = 'Notes'; AllowClear = $true },
        @{ Path = 'identifierUris'; Label = 'Identifier URIs'; Type = 'StringList' },
        @{ Path = 'web.homePageUrl'; Label = 'Web home page URL'; AllowClear = $true },
        @{ Path = 'web.logoutUrl'; Label = 'Web logout URL'; AllowClear = $true },
        @{ Path = 'web.redirectUris'; Label = 'Web redirect URIs'; Type = 'StringList' },
        @{ Path = 'spa.redirectUris'; Label = 'Single-page application redirect URIs'; Type = 'StringList' },
        @{ Path = 'publicClient.redirectUris'; Label = 'Public client redirect URIs'; Type = 'StringList' },
        @{ Path = 'isFallbackPublicClient'; Label = 'Fallback public client'; Type = 'Boolean' }
    )
    $body = Read-GuidedBody -Title 'Create application registration' -Fields $fields
    if (-not $body.Contains('signInAudience')) {
        $body.signInAudience = 'AzureADMyOrg'
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'applications' -Body $body)
}

function Update-GuidedApplication {
    $applicationId = ConvertTo-PathId (Read-Required 'Application object ID')
    $fields = @(
        @{ Path = 'displayName'; Label = 'Display name'; AllowClear = $false },
        @{ Path = 'signInAudience'; Label = 'Sign-in audience'; AllowClear = $false },
        @{ Path = 'description'; Label = 'Description'; AllowClear = $true },
        @{ Path = 'notes'; Label = 'Notes'; AllowClear = $true },
        @{ Path = 'tags'; Label = 'Tags'; Type = 'StringList' },
        @{ Path = 'identifierUris'; Label = 'Identifier URIs'; Type = 'StringList' },
        @{ Path = 'web.homePageUrl'; Label = 'Web home page URL'; AllowClear = $true },
        @{ Path = 'web.logoutUrl'; Label = 'Web logout URL'; AllowClear = $true },
        @{ Path = 'web.redirectUris'; Label = 'Web redirect URIs'; Type = 'StringList' },
        @{ Path = 'spa.redirectUris'; Label = 'Single-page application redirect URIs'; Type = 'StringList' },
        @{ Path = 'publicClient.redirectUris'; Label = 'Public client redirect URIs'; Type = 'StringList' },
        @{ Path = 'isFallbackPublicClient'; Label = 'Fallback public client'; Type = 'Boolean' }
    )
    $body = Read-GuidedBody -Title 'Update application registration fields' -Fields $fields -RequireAtLeastOne
    Show-GraphResult (Invoke-GdcGraphRequest -Method PATCH -Path "applications/$applicationId" -Body $body)
}

function Add-ApplicationKey {
    $applicationId = ConvertTo-PathId (Read-Required 'Application object ID')
    $displayName = Read-Required 'Credential display name'
    $certificate = Read-Required 'Base64-encoded public certificate'
    $type = (Read-Host 'Key type [AsymmetricX509Cert]').Trim()
    if (-not $type) { $type = 'AsymmetricX509Cert' }
    $usage = (Read-Host 'Key usage [Verify]').Trim()
    if (-not $usage) { $usage = 'Verify' }

    $keyCredential = [ordered]@{
        displayName = $displayName
        key          = $certificate
        type         = $type
        usage        = $usage
    }
    $startDateTime = (Read-Host 'Start date/time in ISO 8601, or Enter').Trim()
    if ($startDateTime) { $keyCredential.startDateTime = $startDateTime }
    $endDateTime = (Read-Host 'End date/time in ISO 8601, or Enter').Trim()
    if ($endDateTime) { $keyCredential.endDateTime = $endDateTime }

    $proof = Read-PlainTextSecret 'Proof JWT'
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "applications/$applicationId/addKey" -Body @{
        keyCredential = $keyCredential
        proof         = $proof
    })
}

function Manage-FederatedIdentityCredentials {
    $applicationId = ConvertTo-PathId (Read-Required 'Application object ID')
    Write-Host '1 List, 2 Get, 3 Create with guided fields, 4 Update/upsert by name, 5 Delete'
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "applications/$applicationId/federatedIdentityCredentials")
        }
        '2' {
            $credentialId = ConvertTo-PathId (Read-Required 'Federated identity credential ID')
            Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "applications/$applicationId/federatedIdentityCredentials/$credentialId")
        }
        '3' {
            $fields = @(
                @{ Path = 'name'; Label = 'Credential name'; Required = $true },
                @{ Path = 'issuer'; Label = 'Issuer URL'; Required = $true },
                @{ Path = 'subject'; Label = 'Subject'; Required = $true },
                @{ Path = 'audiences'; Label = 'Audiences'; Type = 'StringList'; Required = $true },
                @{ Path = 'description'; Label = 'Description'; AllowClear = $true }
            )
            $body = Read-GuidedBody -Title 'Create federated identity credential' -Fields $fields
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "applications/$applicationId/federatedIdentityCredentials" -Body $body)
        }
        '4' {
            $name = Read-Required 'Federated identity credential name'
            $encodedName = ConvertTo-ODataStringValue -Value $name
            $fields = @(
                @{ Path = 'issuer'; Label = 'Issuer URL'; Required = $true },
                @{ Path = 'subject'; Label = 'Subject'; Required = $true },
                @{ Path = 'audiences'; Label = 'Audiences'; Type = 'StringList'; Required = $true },
                @{ Path = 'description'; Label = 'Description'; AllowClear = $true }
            )
            $body = Read-GuidedBody -Title 'Update or create federated identity credential' -Fields $fields
            Show-GraphResult (Invoke-GdcGraphRequest `
                -Method PATCH `
                -Path "applications/$applicationId/federatedIdentityCredentials(name='$encodedName')" `
                -Body $body `
                -AdditionalHeaders @{ Prefer = 'create-if-missing' })
        }
        '5' {
            $credentialId = ConvertTo-PathId (Read-Required 'Federated identity credential ID')
            Invoke-ObjectDelete -Path "applications/$applicationId/federatedIdentityCredentials/$credentialId" -Description "Delete federated identity credential '$credentialId'?"
        }
        default { throw 'Invalid federated identity credential action.' }
    }
}

function Manage-ApplicationVerifiedPublisher {
    $applicationId = ConvertTo-PathId (Read-Required 'Application object ID')
    Write-Host '1 Set verified publisher, 2 Unset verified publisher'
    switch (Read-Host 'Choose') {
        '1' {
            $publisherId = Read-Required 'Microsoft Partner Network verified publisher ID'
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "applications/$applicationId/setVerifiedPublisher" -Body @{
                verifiedPublisherId = $publisherId
            })
        }
        '2' {
            if (-not (Confirm-DestructiveAction -Description "Unset the verified publisher on application '$applicationId'?")) {
                Write-Host 'Cancelled.' -ForegroundColor Yellow
                return
            }
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "applications/$applicationId/unsetVerifiedPublisher")
        }
        default { throw 'Invalid verified-publisher action.' }
    }
}

function Show-ApplicationsMenu {
    while ($true) {
        Clear-MenuHost
        Write-Host 'Application Registrations' -ForegroundColor Cyan
        Write-Host @'
1  List or search applications
2  Get application
3  Create application (guided)
4  Create application (guided)
5  Update application (guided fields)
6  Delete application
7  Manage owners
8  Add password credential
9  Remove password credential
10 Add key credential (guided fields)
11 Remove key credential
12 Manage federated identity credentials
13 Set or unset verified publisher
0  Back
'@
        $choice = Read-Host 'Choose'
        if ($choice -eq '0') { return }

        Invoke-MenuAction {
            switch ($choice) {
                '1' {
                    Invoke-ListAction -Path 'applications' -DefaultQuery '$select=id,appId,displayName,signInAudience,createdDateTime'
                }
                '2' {
                    $id = ConvertTo-PathId (Read-Required 'Application object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "applications/$id")
                }
                '3' { New-GuidedApplication }
                '4' { New-GuidedApplication }
                '5' { Update-GuidedApplication }
                '6' {
                    $id = ConvertTo-PathId (Read-Required 'Application object ID')
                    Invoke-ObjectDelete -Path "applications/$id" -Description "Delete application registration '$id'?"
                }
                '7' { Manage-ObjectOwners -Collection applications }
                '8' { Add-ObjectPassword -Collection applications }
                '9' { Remove-ObjectPassword -Collection applications }
                '10' { Add-ApplicationKey }
                '11' {
                    $id = ConvertTo-PathId (Read-Required 'Application object ID')
                    $keyId = Read-Required 'Key credential keyId'
                    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "applications/$id/removeKey" -Body @{ keyId = $keyId })
                }
                '12' { Manage-FederatedIdentityCredentials }
                '13' { Manage-ApplicationVerifiedPublisher }
                default { throw 'Invalid menu choice.' }
            }
        }
    }
}

function Manage-ServicePrincipalAppRoleAssignments {
    $servicePrincipalId = ConvertTo-PathId (Read-Required 'Client service principal object ID')
    Write-Host '1 List assignments, 2 Create assignment, 3 Delete assignment'
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "servicePrincipals/$servicePrincipalId/appRoleAssignments")
        }
        '2' {
            $resourceId = Read-Required 'Resource service principal object ID'
            $appRoleId = Read-Required 'App role ID'
            $body = @{
                principalId = $servicePrincipalId
                resourceId  = $resourceId
                appRoleId   = $appRoleId
            }
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "servicePrincipals/$servicePrincipalId/appRoleAssignments" -Body $body)
        }
        '3' {
            $assignmentId = ConvertTo-PathId (Read-Required 'App role assignment ID')
            Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path "servicePrincipals/$servicePrincipalId/appRoleAssignments/$assignmentId")
        }
        default { throw 'Invalid app role assignment action.' }
    }
}

function New-GuidedServicePrincipal {
    $fields = @(
        @{ Path = 'appId'; Label = 'Application (client) appId'; Required = $true },
        @{ Path = 'accountEnabled'; Label = 'Account enabled'; Type = 'Boolean' },
        @{ Path = 'appRoleAssignmentRequired'; Label = 'Require app-role assignment'; Type = 'Boolean' },
        @{ Path = 'tags'; Label = 'Tags'; Type = 'StringList' }
    )
    $body = Read-GuidedBody -Title 'Create service principal' -Fields $fields
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'servicePrincipals' -Body $body)
}

function Update-GuidedServicePrincipal {
    $servicePrincipalId = ConvertTo-PathId (Read-Required 'Service principal object ID')
    $fields = @(
        @{ Path = 'displayName'; Label = 'Display name'; AllowClear = $false },
        @{ Path = 'accountEnabled'; Label = 'Account enabled'; Type = 'Boolean' },
        @{ Path = 'appRoleAssignmentRequired'; Label = 'Require app-role assignment'; Type = 'Boolean' },
        @{ Path = 'description'; Label = 'Description'; AllowClear = $true },
        @{ Path = 'notes'; Label = 'Notes'; AllowClear = $true },
        @{ Path = 'tags'; Label = 'Tags'; Type = 'StringList' },
        @{ Path = 'preferredSingleSignOnMode'; Label = 'Preferred single sign-on mode'; AllowClear = $true },
        @{ Path = 'notificationEmailAddresses'; Label = 'Notification email addresses'; Type = 'StringList' },
        @{ Path = 'loginUrl'; Label = 'Login URL'; AllowClear = $true },
        @{ Path = 'logoutUrl'; Label = 'Logout URL'; AllowClear = $true }
    )
    $body = Read-GuidedBody -Title 'Update service principal fields' -Fields $fields -RequireAtLeastOne
    Show-GraphResult (Invoke-GdcGraphRequest -Method PATCH -Path "servicePrincipals/$servicePrincipalId" -Body $body)
}

function Show-ServicePrincipalRelationships {
    $servicePrincipalId = ConvertTo-PathId (Read-Required 'Service principal object ID')
    Write-Host '1 List direct memberships'
    Write-Host '2 List transitive memberships'
    Write-Host '3 List created objects'
    Write-Host '4 List owned objects'
    switch (Read-Host 'Choose') {
        '1' { Show-GraphList (Get-GdcGraphCollection -Path "servicePrincipals/$servicePrincipalId/memberOf") }
        '2' { Show-GraphList (Get-GdcGraphCollection -Path "servicePrincipals/$servicePrincipalId/transitiveMemberOf") }
        '3' { Show-GraphList (Get-GdcGraphCollection -Path "servicePrincipals/$servicePrincipalId/createdObjects") }
        '4' { Show-GraphList (Get-GdcGraphCollection -Path "servicePrincipals/$servicePrincipalId/ownedObjects") }
        default { throw 'Invalid service-principal relationship action.' }
    }
}

function Add-ServicePrincipalKey {
    $servicePrincipalId = ConvertTo-PathId (Read-Required 'Service principal object ID')
    Write-Host 'Key type: 1 AsymmetricX509Cert/Verify, 2 X509CertAndPassword/Sign'
    $keyChoice = Read-Host 'Choose'
    $certificate = Read-Required 'Base64-encoded public certificate'
    $keyCredential = [ordered]@{
        key = $certificate
    }
    $passwordCredential = $null

    switch ($keyChoice) {
        '1' {
            $keyCredential.type = 'AsymmetricX509Cert'
            $keyCredential.usage = 'Verify'
        }
        '2' {
            $keyCredential.type = 'X509CertAndPassword'
            $keyCredential.usage = 'Sign'
            $passwordCredential = @{
                secretText = Read-PlainTextSecret 'Password associated with the certificate'
            }
        }
        default { throw 'Invalid service-principal key type.' }
    }

    $displayName = (Read-Host 'Credential display name, or Enter').Trim()
    if ($displayName) {
        $keyCredential.displayName = $displayName
    }
    $proof = Read-PlainTextSecret 'Proof-of-possession JWT'
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "servicePrincipals/$servicePrincipalId/addKey" -Body @{
        keyCredential      = $keyCredential
        passwordCredential = $passwordCredential
        proof              = $proof
    })
}

function Remove-ServicePrincipalKey {
    $servicePrincipalId = ConvertTo-PathId (Read-Required 'Service principal object ID')
    $keyId = Read-Required 'Key credential keyId'
    if (-not (Confirm-DestructiveAction -Description "Remove key credential '$keyId' from service principal '$servicePrincipalId'?")) {
        Write-Host 'Cancelled.' -ForegroundColor Yellow
        return
    }
    $proof = Read-PlainTextSecret 'Proof-of-possession JWT'
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "servicePrincipals/$servicePrincipalId/removeKey" -Body @{
        keyId = $keyId
        proof = $proof
    })
}

function Add-ServicePrincipalTokenSigningCertificate {
    $servicePrincipalId = ConvertTo-PathId (Read-Required 'Service principal object ID')
    $displayName = Read-Required 'Certificate subject/display name beginning with CN='
    if (-not $displayName.StartsWith('CN=', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'The certificate display name must begin with CN=.'
    }

    $body = @{
        displayName = $displayName
    }
    $endDateTime = (Read-Host 'End date/time in ISO 8601, or Enter for Graph default').Trim()
    if ($endDateTime) {
        $body.endDateTime = $endDateTime
    }

    Write-Warning 'The response can contain a private key and password. Treat the output as sensitive and store it securely.'
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "servicePrincipals/$servicePrincipalId/addTokenSigningCertificate" -Body $body)
}

function Show-ServicePrincipalsMenu {
    while ($true) {
        Clear-MenuHost
        Write-Host 'Service Principals / Enterprise Applications' -ForegroundColor Cyan
        Write-Host @'
1  List or search service principals
2  Get service principal
3  Create from application appId
4  Create service principal (guided fields)
5  Update service principal (guided fields)
6  Delete service principal
7  Manage owners
8  Add password credential
9  Remove password credential
10 Manage app role assignments granted to this client
11 List principals assigned to this resource's app roles
12 List OAuth2 permission grants for this client
13 List memberOf/transitiveMemberOf/createdObjects/ownedObjects
14 Add key credential with proof of possession
15 Remove key credential with proof of possession
16 Add token-signing certificate
0  Back
'@
        $choice = Read-Host 'Choose'
        if ($choice -eq '0') { return }

        Invoke-MenuAction {
            switch ($choice) {
                '1' {
                    Invoke-ListAction -Path 'servicePrincipals' -DefaultQuery '$select=id,appId,displayName,servicePrincipalType,accountEnabled'
                }
                '2' {
                    $id = ConvertTo-PathId (Read-Required 'Service principal object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "servicePrincipals/$id")
                }
                '3' {
                    $appId = Read-Required 'Application (client) appId'
                    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'servicePrincipals' -Body @{ appId = $appId })
                }
                '4' { New-GuidedServicePrincipal }
                '5' { Update-GuidedServicePrincipal }
                '6' {
                    $id = ConvertTo-PathId (Read-Required 'Service principal object ID')
                    Invoke-ObjectDelete -Path "servicePrincipals/$id" -Description "Delete service principal '$id'?"
                }
                '7' { Manage-ObjectOwners -Collection servicePrincipals }
                '8' { Add-ObjectPassword -Collection servicePrincipals }
                '9' { Remove-ObjectPassword -Collection servicePrincipals }
                '10' { Manage-ServicePrincipalAppRoleAssignments }
                '11' {
                    $id = ConvertTo-PathId (Read-Required 'Resource service principal object ID')
                    Show-GraphList (Get-GdcGraphCollection -Path "servicePrincipals/$id/appRoleAssignedTo")
                }
                '12' {
                    $id = Read-Required 'Client service principal object ID'
                    $filter = [uri]::EscapeDataString("clientId eq '$id'")
                    Show-GraphList (Get-GdcGraphCollection -Path "oauth2PermissionGrants?`$filter=$filter")
                }
                '13' { Show-ServicePrincipalRelationships }
                '14' { Add-ServicePrincipalKey }
                '15' { Remove-ServicePrincipalKey }
                '16' { Add-ServicePrincipalTokenSigningCertificate }
                default { throw 'Invalid menu choice.' }
            }
        }
    }
}

function Manage-DirectoryRoleMembers {
    $roleId = ConvertTo-PathId (Read-Required 'Active directory role object ID')
    Write-Host '1 List members, 2 Add member, 3 Remove member'
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "directoryRoles/$roleId/members")
        }
        '2' {
            $memberId = ConvertTo-PathId (Read-Required 'Directory object ID')
            $body = New-ReferenceBody -ResourcePath 'directoryObjects' -ObjectId $memberId
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "directoryRoles/$roleId/members/`$ref" -Body $body)
        }
        '3' {
            $memberId = ConvertTo-PathId (Read-Required 'Directory object ID')
            Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path "directoryRoles/$roleId/members/$memberId/`$ref")
        }
        default { throw 'Invalid role member action.' }
    }
}

function New-GuidedRoleAssignment {
    param([string]$DefaultScope = '/')

    $principalId = Read-Required 'Principal object ID'
    $roleDefinitionId = Read-Required 'Unified role definition ID'
    $scope = (Read-Host "Directory scope ID [$DefaultScope]").Trim()
    if (-not $scope) { $scope = $DefaultScope }

    $body = @{
        '@odata.type'    = '#microsoft.graph.unifiedRoleAssignment'
        principalId      = $principalId
        roleDefinitionId = $roleDefinitionId
        directoryScopeId = $scope
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'roleManagement/directory/roleAssignments' -Body $body)
}

function New-GuidedRoleDefinition {
    $displayName = Read-Required 'Role display name'
    $description = Read-Required 'Role description'
    $enabled = (Read-OptionalBoolean -Prompt 'Enable this role' -Required).Value
    $actionsText = Read-Required 'Allowed resource actions, comma-separated'
    $actions = @($actionsText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

    $body = @{
        displayName     = $displayName
        description     = $description
        isEnabled       = $enabled
        rolePermissions = @(
            @{
                allowedResourceActions = $actions
            }
        )
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'roleManagement/directory/roleDefinitions' -Body $body)
}

function Update-GuidedRoleDefinition {
    $roleDefinitionId = ConvertTo-PathId (Read-Required 'Custom role definition ID')
    $fields = @(
        @{ Path = 'displayName'; Label = 'Role display name'; AllowClear = $false },
        @{ Path = 'description'; Label = 'Role description'; AllowClear = $false },
        @{ Path = 'isEnabled'; Label = 'Role enabled'; Type = 'Boolean' }
    )
    $body = Read-GuidedBody -Title 'Update custom role definition' -Fields $fields
    $actionsText = (Read-Host 'Allowed resource actions, comma-separated (Enter to leave unchanged)').Trim()
    if ($actionsText) {
        $body.rolePermissions = @(
            @{
                allowedResourceActions = @($actionsText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            }
        )
    }
    if ($body.Count -eq 0) {
        throw 'No fields were selected, so no request was sent.'
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method PATCH -Path "roleManagement/directory/roleDefinitions/$roleDefinitionId" -Body $body)
}

function Show-RolesMenu {
    while ($true) {
        Clear-MenuHost
        Write-Host 'Directory Roles and Role Management' -ForegroundColor Cyan
        Write-Host @'
1  List active directory roles
2  Get active directory role
3  List directory role templates
4  Activate directory role from template
5  Manage active directory role members
6  List unified role definitions
7  Get unified role definition
8  Create custom role definition (guided fields)
9  Update custom role definition (guided fields)
10 Delete custom role definition
11 List unified role assignments
12 Get unified role assignment
13 Create unified role assignment
14 Delete unified role assignment
15 Custom role-management request
0  Back
'@
        $choice = Read-Host 'Choose'
        if ($choice -eq '0') { return }

        Invoke-MenuAction {
            switch ($choice) {
                '1' { Invoke-ListAction -Path 'directoryRoles' -DefaultQuery '$select=id,displayName,description,roleTemplateId' }
                '2' {
                    $id = ConvertTo-PathId (Read-Required 'Active directory role object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "directoryRoles/$id")
                }
                '3' { Invoke-ListAction -Path 'directoryRoleTemplates' -DefaultQuery '$select=id,displayName,description' }
                '4' {
                    $templateId = Read-Required 'Directory role template ID'
                    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'directoryRoles' -Body @{ roleTemplateId = $templateId })
                }
                '5' { Manage-DirectoryRoleMembers }
                '6' { Invoke-ListAction -Path 'roleManagement/directory/roleDefinitions' -DefaultQuery '$select=id,displayName,description,isBuiltIn,isEnabled,templateId,version' }
                '7' {
                    $id = ConvertTo-PathId (Read-Required 'Unified role definition ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "roleManagement/directory/roleDefinitions/$id")
                }
                '8' { New-GuidedRoleDefinition }
                '9' { Update-GuidedRoleDefinition }
                '10' {
                    $id = ConvertTo-PathId (Read-Required 'Custom role definition ID')
                    Invoke-ObjectDelete -Path "roleManagement/directory/roleDefinitions/$id" -Description "Delete custom role definition '$id'?"
                }
                '11' { Invoke-ListAction -Path 'roleManagement/directory/roleAssignments' -DefaultQuery '$expand=principal,roleDefinition' }
                '12' {
                    $id = ConvertTo-PathId (Read-Required 'Unified role assignment ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "roleManagement/directory/roleAssignments/$id")
                }
                '13' { New-GuidedRoleAssignment }
                '14' {
                    $id = ConvertTo-PathId (Read-Required 'Unified role assignment ID')
                    Invoke-ObjectDelete -Path "roleManagement/directory/roleAssignments/$id" -Description "Delete unified role assignment '$id'?"
                }
                '15' {
                    Invoke-CustomRequest -SuggestedPath 'roleManagement/directory/'
                }
                default { throw 'Invalid menu choice.' }
            }
        }
    }
}

function New-GuidedAdministrativeUnit {
    $body = [ordered]@{
        displayName = Read-Required 'Display name'
    }
    $description = (Read-Host 'Description, or Enter').Trim()
    if ($description) { $body.description = $description }
    if (Read-YesNo -Prompt 'Restrict member management?' -Default $false) {
        $body.isMemberManagementRestricted = $true
    }
    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path 'directory/administrativeUnits' -Body $body)
}

function Update-GuidedAdministrativeUnit {
    $administrativeUnitId = ConvertTo-PathId (Read-Required 'Administrative unit object ID')
    $fields = @(
        @{ Path = 'displayName'; Label = 'Display name'; AllowClear = $false },
        @{ Path = 'description'; Label = 'Description'; AllowClear = $true },
        @{ Path = 'isMemberManagementRestricted'; Label = 'Restrict member management'; Type = 'Boolean' },
        @{ Path = 'visibility'; Label = 'Visibility'; AllowClear = $true }
    )
    $body = Read-GuidedBody -Title 'Update administrative unit fields' -Fields $fields -RequireAtLeastOne
    Show-GraphResult (Invoke-GdcGraphRequest -Method PATCH -Path "directory/administrativeUnits/$administrativeUnitId" -Body $body)
}

function Manage-AdministrativeUnitMembers {
    $auId = ConvertTo-PathId (Read-Required 'Administrative unit object ID')
    Write-Host '1 List members, 2 Add member, 3 Remove member'
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "directory/administrativeUnits/$auId/members")
        }
        '2' {
            $resourcePath = Read-ObjectTypePath
            $memberId = ConvertTo-PathId (Read-Required 'Member object ID')
            $body = New-ReferenceBody -ResourcePath $resourcePath -ObjectId $memberId
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "directory/administrativeUnits/$auId/members/`$ref" -Body $body)
        }
        '3' {
            $memberId = ConvertTo-PathId (Read-Required 'Member object ID')
            Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path "directory/administrativeUnits/$auId/members/$memberId/`$ref")
        }
        default { throw 'Invalid administrative unit member action.' }
    }
}

function Manage-ScopedRoleMembers {
    $auId = ConvertTo-PathId (Read-Required 'Administrative unit object ID')
    Write-Host '1 List scoped role members, 2 Add scoped role member, 3 Delete scoped role membership'
    switch (Read-Host 'Choose') {
        '1' {
            Show-GraphList (Get-GdcGraphCollection -Path "directory/administrativeUnits/$auId/scopedRoleMembers")
        }
        '2' {
            $roleId = Read-Required 'Active directory role object ID'
            $memberId = Read-Required 'Role member object ID'
            $body = @{
                roleId         = $roleId
                roleMemberInfo = @{ id = $memberId }
            }
            Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "directory/administrativeUnits/$auId/scopedRoleMembers" -Body $body)
        }
        '3' {
            $membershipId = ConvertTo-PathId (Read-Required 'Scoped role membership ID')
            Show-GraphResult (Invoke-GdcGraphRequest -Method DELETE -Path "directory/administrativeUnits/$auId/scopedRoleMembers/$membershipId")
        }
        default { throw 'Invalid scoped role action.' }
    }
}

function Show-AdministrativeUnitsMenu {
    while ($true) {
        Clear-MenuHost
        Write-Host 'Administrative Units' -ForegroundColor Cyan
        Write-Host @'
1  List or search administrative units
2  Get administrative unit
3  Create administrative unit (guided)
4  Create administrative unit (guided)
5  Update administrative unit (guided fields)
6  Delete administrative unit
7  Manage members
8  Manage scoped role members (legacy API)
9  List unified role assignments scoped to an administrative unit
10 Create unified role assignment scoped to an administrative unit
11 List administrative unit members of a specific object type
0  Back
'@
        $choice = Read-Host 'Choose'
        if ($choice -eq '0') { return }

        Invoke-MenuAction {
            switch ($choice) {
                '1' {
                    Invoke-ListAction -Path 'directory/administrativeUnits' -DefaultQuery '$select=id,displayName,description,isMemberManagementRestricted,membershipType'
                }
                '2' {
                    $id = ConvertTo-PathId (Read-Required 'Administrative unit object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "directory/administrativeUnits/$id")
                }
                '3' { New-GuidedAdministrativeUnit }
                '4' { New-GuidedAdministrativeUnit }
                '5' { Update-GuidedAdministrativeUnit }
                '6' {
                    $id = ConvertTo-PathId (Read-Required 'Administrative unit object ID')
                    Invoke-ObjectDelete -Path "directory/administrativeUnits/$id" -Description "Delete administrative unit '$id'?"
                }
                '7' { Manage-AdministrativeUnitMembers }
                '8' { Manage-ScopedRoleMembers }
                '9' {
                    $id = Read-Required 'Administrative unit object ID'
                    $filter = [uri]::EscapeDataString("directoryScopeId eq '/administrativeUnits/$id'")
                    Show-GraphList (Get-GdcGraphCollection -Path "roleManagement/directory/roleAssignments?`$filter=$filter&`$expand=principal,roleDefinition")
                }
                '10' {
                    $id = Read-Required 'Administrative unit object ID'
                    New-GuidedRoleAssignment -DefaultScope "/administrativeUnits/$id"
                }
                '11' {
                    $id = ConvertTo-PathId (Read-Required 'Administrative unit object ID')
                    Write-Host '1 Users, 2 Groups, 3 Devices'
                    $cast = switch (Read-Host 'Choose') {
                        '1' { 'microsoft.graph.user' }
                        '2' { 'microsoft.graph.group' }
                        '3' { 'microsoft.graph.device' }
                        default { throw 'Invalid object type.' }
                    }
                    Show-GraphList (Get-GdcGraphCollection -Path "directory/administrativeUnits/$id/members/$cast")
                }
                default { throw 'Invalid menu choice.' }
            }
        }
    }
}

function Get-DeletedTypeCast {
    Write-Host '1 User, 2 Group, 3 Application, 4 Service principal, 5 Administrative unit, 6 All types'
    switch (Read-Host 'Choose') {
        '1' { return 'microsoft.graph.user' }
        '2' { return 'microsoft.graph.group' }
        '3' { return 'microsoft.graph.application' }
        '4' { return 'microsoft.graph.servicePrincipal' }
        '5' { return 'microsoft.graph.administrativeUnit' }
        '6' { return 'ALL' }
        default { throw 'Invalid deleted item type.' }
    }
}

function Show-DeletedItemsMenu {
    while ($true) {
        Clear-MenuHost
        Write-Host 'Deleted Directory Items' -ForegroundColor Cyan
        Write-Host @'
1  List deleted items
2  Get deleted item
3  Restore deleted item
4  Permanently delete item
0  Back
'@
        $choice = Read-Host 'Choose'
        if ($choice -eq '0') { return }

        Invoke-MenuAction {
            switch ($choice) {
                '1' {
                    $cast = Get-DeletedTypeCast
                    if ($cast -eq 'ALL') {
                        $items = New-Object System.Collections.ArrayList
                        foreach ($itemType in @(
                            'microsoft.graph.user',
                            'microsoft.graph.group',
                            'microsoft.graph.application',
                            'microsoft.graph.servicePrincipal',
                            'microsoft.graph.administrativeUnit'
                        )) {
                            foreach ($item in @(Get-GdcGraphCollection -Path "directory/deletedItems/${itemType}?`$select=id,displayName,deletedDateTime")) {
                                [void]$items.Add($item)
                            }
                        }
                        Show-GraphList -Items $items.ToArray()
                    }
                    else {
                        Invoke-ListAction -Path "directory/deletedItems/$cast" -DefaultQuery '$select=id,displayName,deletedDateTime'
                    }
                }
                '2' {
                    $id = ConvertTo-PathId (Read-Required 'Deleted object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method GET -Path "directory/deletedItems/$id")
                }
                '3' {
                    $id = ConvertTo-PathId (Read-Required 'Deleted object ID')
                    Show-GraphResult (Invoke-GdcGraphRequest -Method POST -Path "directory/deletedItems/$id/restore")
                }
                '4' {
                    $id = ConvertTo-PathId (Read-Required 'Deleted object ID')
                    Invoke-ObjectDelete -Path "directory/deletedItems/$id" -Description "Permanently delete '$id'? This cannot be undone."
                }
                default { throw 'Invalid menu choice.' }
            }
        }
    }
}

function Invoke-CustomRequest {
    param([string]$SuggestedPath)

    Write-Host 'Methods: GET, POST, PATCH, PUT, DELETE'
    $method = (Read-Required 'HTTP method').ToUpperInvariant()
    if ($method -notin @('GET', 'POST', 'PATCH', 'PUT', 'DELETE')) {
        throw 'Unsupported HTTP method.'
    }

    $prompt = if ($SuggestedPath) { "Graph path [$SuggestedPath]" } else { 'Graph path, such as users?$top=5 or beta/roleManagement/directory/...' }
    $path = (Read-Host $prompt).Trim()
    if (-not $path) { $path = $SuggestedPath }
    if (-not $path) { throw 'A Graph path is required.' }

    $body = $null
    if ($method -ne 'GET' -and $method -ne 'DELETE') {
        $body = Read-CustomBody
    }
    $headers = Read-AdditionalHeaders

    if ($method -eq 'GET' -and (Read-YesNo -Prompt 'Automatically follow @odata.nextLink pages?' -Default $false)) {
        Show-GraphList (Get-GdcGraphCollection -Path $path)
        return
    }

    Show-GraphResult (Invoke-GdcGraphRequest -Method $method -Path $path -Body $body -AdditionalHeaders $headers)
}

$script:JwtClaims = Get-JwtClaims -Token $AccessToken
Assert-GdcGraphAccessToken -Claims $script:JwtClaims -CloudName $Cloud -GraphEndpoint $script:GraphHost
$script:IdentityContext = New-IdentityContext -Claims $script:JwtClaims
Show-TokenSummary -Claims $script:JwtClaims
Write-Host ''
Write-Host 'The token controls what succeeds. A menu option does not bypass Graph permissions or Entra role requirements.' -ForegroundColor DarkYellow
Write-Host 'Current-token relationship notes are added automatically to returned objects when the token allows the required checks.' -ForegroundColor DarkYellow
Wait-ForMenu

while ($true) {
    Clear-MenuHost
    Write-Host 'Microsoft Graph Directory Console' -ForegroundColor Cyan
    Write-Host "Version: $($script:ScriptVersion)    Cloud: $Cloud    Default API: $ApiVersion"
    Write-Host @'

1  Users
2  Groups
3  Application registrations
4  Service principals / enterprise applications
5  Directory roles and role assignments
6  Administrative units
7  Deleted directory items
8  Custom Microsoft Graph request
9  Show decoded JWT claims
10 Refresh current-token relationship data
0  Exit
'@

    $mainChoice = Read-Host 'Choose'
    switch ($mainChoice) {
        '1' { Show-UsersMenu }
        '2' { Show-GroupsMenu }
        '3' { Show-ApplicationsMenu }
        '4' { Show-ServicePrincipalsMenu }
        '5' { Show-RolesMenu }
        '6' { Show-AdministrativeUnitsMenu }
        '7' { Show-DeletedItemsMenu }
        '8' { Invoke-MenuAction { Invoke-CustomRequest } }
        '9' {
            Invoke-MenuAction {
                if ($null -eq $script:JwtClaims) {
                    Write-Host 'No decodable JWT claims are available.' -ForegroundColor Yellow
                }
                else {
                    Write-GraphObject -InputObject $script:JwtClaims
                }
            }
        }
        '10' {
            Invoke-MenuAction {
                $script:IdentityContext.StatusAnnounced = $false
                Reset-IdentityRelationshipCache
                Initialize-IdentityContext
                Write-Host 'Current-token relationship data refreshed.' -ForegroundColor Green
            }
        }
        '0' {
            Write-Host 'Goodbye.'
            break
        }
        default {
            Write-Host 'Invalid menu choice.' -ForegroundColor Yellow
            Start-Sleep -Seconds 1
        }
    }

    if ($mainChoice -eq '0') {
        break
    }
}

<#
.SYNOPSIS
    Audit Windows à distance (CIM/WMI) : SERVICES et/ou TÂCHES PLANIFIÉES.

.DESCRIPTION
    Identifie les services (Win32_Service) et les tâches planifiées
    (Get-ScheduledTask) s'exécutant sous un compte de DOMAINE ou un compte LOCAL
    (hors comptes système / groupes intégrés), et qualifie le privilège du compte :
        - admin local de la machine          -> croix      (✗)
        - admin de domaine (récursif via AD)  -> grosse croix (✘)

    Par défaut, les DEUX sont audités. Restreindre avec -ServiceOnly ou -TaskOnly.

    Sortie : console + CSV (optionnel) + rapport HTML INTERACTIF (optionnel)
    (filtres Tout / Services / Tâches, recherche live, « privilégiés uniquement »).

    Aucune dépendance externe : CIM (DCOM ou WSMan) + System.DirectoryServices.
    Détection des groupes privilégiés par SID/RID bien connu (indépendante de la
    langue de l'AD : FR/EN), avec repli par nom.

.EXAMPLE
    .\winaudit.ps1 -Username USER -Password PASS -Domain corp.local -List servers.txt -Html rapport.html

.EXAMPLE
    .\winaudit.ps1 -Username USER -Password PASS -Domain corp.local -Target srv01 -TaskOnly

.EXAMPLE
    .\winaudit.ps1 -Domain corp.local -FromDomain -ServersOnly -Html rapport.html

.NOTES
    Modes de ciblage mutuellement exclusifs : -Target, -List, -FromDomain.
    Portées mutuellement exclusives (défaut = les deux) : -ServiceOnly, -TaskOnly.
    Traitement séquentiel (un CIM par hôte).
#>

#requires -version 5.1
[CmdletBinding(DefaultParameterSetName = 'Target')]
param(
    [string]$Username,
    [string]$Password,
    [string]$Domain = "",
    [string]$DcIp,

    [Parameter(ParameterSetName = 'Target', Mandatory = $true)]
    [string]$Target,

    [Parameter(ParameterSetName = 'List', Mandatory = $true)]
    [string]$List,

    [Parameter(ParameterSetName = 'FromDomain', Mandatory = $true)]
    [switch]$FromDomain,

    [switch]$ServiceOnly,
    [switch]$TaskOnly,

    [switch]$ServersOnly,
    [switch]$IncludeDisabled,

    [string]$Output,
    [Alias('Html')][string]$HtmlOut,
    [switch]$NoLdap,
    [ValidateSet('Dcom', 'Wsman')][string]$Protocol = 'Dcom',
    [int]$TimeoutSec = 10
)

$ErrorActionPreference = 'Stop'

if ($ServiceOnly -and $TaskOnly) {
    Write-Host "[!] -ServiceOnly et -TaskOnly sont mutuellement exclusifs."
    exit 1
}
$doServices = -not $TaskOnly
$doTasks = -not $ServiceOnly
$scopeLabel = if ($ServiceOnly) { 'services uniquement' }
elseif ($TaskOnly) { 'tâches uniquement' }
else { 'services + tâches' }

# --------------------------------------------------------------------------- #
#  Constantes
# --------------------------------------------------------------------------- #

$script:SystemAccounts = @(
    '', 'localsystem', '.\localsystem',
    'nt authority\system', 'nt authority\localservice', 'nt authority\networkservice',
    'nt authority\local service', 'nt authority\network service'
)
$script:SystemPrefixes = @('nt service\', 'nt authority\', 'nt virtual machine\')

$script:IgnoreNames = @(
    'system', 'local service', 'network service',
    'users', 'administrators', 'authenticated users', 'everyone',
    'interactive', 'service', 'batch', 'this organization',
    'builtin\users', 'builtin\administrators'
)
$script:IgnoreSids = @(
    'S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-11', 'S-1-1-0',
    'S-1-5-2', 'S-1-5-3', 'S-1-5-4', 'S-1-5-6', 'S-1-5-7', 'S-1-5-9'
)
$script:WellKnownSids = @{
    'S-1-5-18' = 'NT AUTHORITY\SYSTEM'
    'S-1-5-19' = 'NT AUTHORITY\LOCAL SERVICE'
    'S-1-5-20' = 'NT AUTHORITY\NETWORK SERVICE'
}

$script:PrivilegedRids = @(512, 519, 518)   # Domain / Enterprise / Schema Admins
$script:BuiltinAdminsSid = 'S-1-5-32-544'   # Administrators (builtin)

# --------------------------------------------------------------------------- #
#  Classification des comptes
# --------------------------------------------------------------------------- #

function Test-SystemAccount {
    param([string]$Account)
    if (-not $Account) { return $true }
    $acc = $Account.Trim().ToLower()
    if ($script:SystemAccounts -contains $acc) { return $true }
    foreach ($p in $script:SystemPrefixes) { if ($acc.StartsWith($p)) { return $true } }
    return $false
}

function Test-IsSid { param([string]$Value) return ($Value -and $Value.Trim().ToUpper().StartsWith('S-1-')) }

function Test-IgnoredSid {
    param([string]$Value)
    $s = $Value.Trim().ToUpper()
    return ($script:IgnoreSids -contains $s -or $s.StartsWith('S-1-5-32-'))
}

function Test-IgnoredPrincipal {
    param([string]$Account)
    if (-not $Account) { return $true }
    if (Test-SystemAccount $Account) { return $true }
    if ($script:IgnoreNames -contains $Account.Trim().ToLower()) { return $true }
    if ((Test-IsSid $Account) -and (Test-IgnoredSid $Account)) { return $true }
    return $false
}

function Resolve-Principal {
    param([string]$Account)
    if (-not $Account) { return $Account }
    if (Test-IsSid $Account) {
        $up = $Account.Trim().ToUpper()
        if ($script:WellKnownSids.ContainsKey($up)) { return $script:WellKnownSids[$up] }
        try {
            return (New-Object System.Security.Principal.SecurityIdentifier($Account)).Translate(
                [System.Security.Principal.NTAccount]).Value
        }
        catch { return $Account }
    }
    return $Account
}

function Get-AccountType {
    param([string]$Account, [string]$Computer)
    if (Test-SystemAccount $Account) { return 'system' }
    $low = $Account.Trim().ToLower()
    $hostShort = $Computer.Split('.')[0].ToLower()
    if ($low.Contains('\')) {
        $domainPart = $low.Split([char]'\')[0]
        if ($domainPart -in @('.', $hostShort, 'builtin')) { return 'local' }
        return 'domain'
    }
    if ($low.Contains('@')) { return 'domain' }
    return 'local'
}

# --------------------------------------------------------------------------- #
#  CIM : services + tâches + admins locaux
# --------------------------------------------------------------------------- #

function New-HostCimSession {
    param([string]$Computer)
    $opt = New-CimSessionOption -Protocol $Protocol
    $params = @{
        ComputerName        = $Computer
        SessionOption       = $opt
        OperationTimeoutSec = $TimeoutSec
        ErrorAction         = 'Stop'
    }
    if ($script:Credential) { $params.Credential = $script:Credential }
    return (New-CimSession @params)
}

function Get-ServiceEnum {
    param($Cim)
    return (Get-CimInstance -CimSession $Cim -ClassName Win32_Service -ErrorAction Stop |
        ForEach-Object {
            [pscustomobject]@{
                service = $_.Name
                display = $_.DisplayName
                state   = $_.State
                account = [string]$_.StartName
                path    = [string]$_.PathName
            }
        })
}

function Get-TaskEnum {
    param($Cim)
    return (Get-ScheduledTask -CimSession $Cim -ErrorAction Stop | ForEach-Object {
            $p = $_.Principal
            $acc = if ($p -and $p.UserId) { [string]$p.UserId }
            elseif ($p -and $p.GroupId) { [string]$p.GroupId }
            else { '' }
            $logon = if ($p) { [string]$p.LogonType } else { '' }
            $rl = if ($p) { [string]$p.RunLevel } else { '' }
            $act = (@($_.Actions | ForEach-Object {
                        if ($_.Execute) { ("{0} {1}" -f $_.Execute, $_.Arguments).Trim() }
                    }) | Where-Object { $_ }) -join ' ; '
            [pscustomobject]@{
                folder     = [string]$_.TaskPath
                name       = [string]$_.TaskName
                task       = ("{0}{1}" -f $_.TaskPath, $_.TaskName)
                state      = [string]$_.State
                account    = $acc
                logon_type = $logon
                run_level  = $rl
                action     = $act
            }
        })
}

function Get-LocalAdmins {
    param($Cim)
    $grp = Get-CimInstance -CimSession $Cim -ClassName Win32_Group `
        -Filter "LocalAccount=true AND SID='$($script:BuiltinAdminsSid)'" -ErrorAction Stop
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $hasDA = $false
    if ($grp) {
        $members = Get-CimAssociatedInstance -CimSession $Cim -InputObject $grp `
            -ResultClassName Win32_Account -ErrorAction Stop
        foreach ($m in $members) {
            $name = ("{0}\{1}" -f $m.Domain, $m.Name).ToLower()
            [void]$set.Add($name)
            if ($m.SID -and $m.SID.EndsWith('-512')) { $hasDA = $true }
        }
    }
    return @{ members = $set; hasDA = $hasDA }
}

# --------------------------------------------------------------------------- #
#  Machines du domaine (LDAP)
# --------------------------------------------------------------------------- #

function Get-DomainComputers {
    param(
        [string]$Domain, [string]$Dc, [pscredential]$Cred,
        [bool]$EnabledOnly = $true, [bool]$ServersOnly = $false
    )
    if (-not $Domain) { throw "domaine non fourni (-Domain requis avec -FromDomain)" }
    $server = if ($Dc) { $Dc } else { $Domain }
    $baseDN = ($Domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
    $url = "LDAP://$server/$baseDN"

    if ($Cred) {
        $root = New-Object System.DirectoryServices.DirectoryEntry($url, $Cred.UserName, $Cred.GetNetworkCredential().Password)
    }
    else {
        $root = New-Object System.DirectoryServices.DirectoryEntry($url)
    }

    $parts = @('(objectCategory=computer)')
    if ($EnabledOnly) { $parts += '(!(userAccountControl:1.2.840.113556.1.4.803:=2))' }
    if ($ServersOnly) { $parts += '(operatingSystem=*server*)' }
    $filter = '(&{0})' -f ($parts -join '')

    $ds = New-Object System.DirectoryServices.DirectorySearcher($root)
    $ds.Filter = $filter
    $ds.PageSize = 1000
    [void]$ds.PropertiesToLoad.Add('dNSHostName')
    [void]$ds.PropertiesToLoad.Add('name')

    $hosts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($r in $ds.FindAll()) {
        $dns = if ($r.Properties['dnshostname'].Count) { [string]$r.Properties['dnshostname'][0] } else { '' }
        $nm = if ($r.Properties['name'].Count) { [string]$r.Properties['name'][0] } else { '' }
        $h = if ($dns) { $dns } else { $nm }
        if ($h) { $hosts.Add($h.Trim()) }
    }
    return ($hosts | Sort-Object -Unique)
}

# --------------------------------------------------------------------------- #
#  Admins de domaine (LDAP récursif)
# --------------------------------------------------------------------------- #

class DomainAdminResolver {
    [bool]$Ok = $false
    [string]$ErrorMsg = $null
    [hashtable]$Cache = @{}
    [System.Collections.Generic.List[string]]$PrivDns
    [string]$BaseDN
    hidden [object]$Root

    static [string[]]$PrivilegedNames = @(
        'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
        "Admins du domaine", "Administrateurs de l'entreprise",
        [char]0x41 + 'dministrateurs de l' + [char]0x2019 + 'entreprise',
        "Administrateurs du sch" + [char]0xE9 + "ma", 'Administrateurs'
    )

    DomainAdminResolver([string]$domain, [string]$dc, [pscredential]$cred) {
        $this.PrivDns = New-Object 'System.Collections.Generic.List[string]'
        if (-not $domain) { $this.ErrorMsg = "domaine non fourni (-Domain)"; return }
        $server = if ($dc) { $dc } else { $domain }
        $this.BaseDN = ($domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
        $url = "LDAP://$server/$($this.BaseDN)"
        try {
            if ($cred) {
                $this.Root = New-Object System.DirectoryServices.DirectoryEntry(
                    $url, $cred.UserName, $cred.GetNetworkCredential().Password)
            }
            else {
                $this.Root = New-Object System.DirectoryServices.DirectoryEntry($url)
            }
            $null = $this.Root.NativeObject
            $this.LoadPrivilegedDns()
            if ($this.PrivDns.Count -gt 0) { $this.Ok = $true }
            else { $this.ErrorMsg = "aucun groupe privilégié trouvé dans l'AD" }
        }
        catch { $this.ErrorMsg = $_.Exception.Message }
    }

    static [string] LdapEscape([string]$value) {
        $sb = New-Object System.Text.StringBuilder
        foreach ($c in $value.ToCharArray()) {
            if (('\', '*', '(', ')') -contains $c -or [int][char]$c -eq 0) {
                [void]$sb.AppendFormat('\{0:x2}', [int][char]$c)
            }
            else { [void]$sb.Append($c) }
        }
        return $sb.ToString()
    }

    static [string] SidFilter([string]$sidStr) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidStr)
        $b = New-Object byte[] $sid.BinaryLength
        $sid.GetBinaryForm($b, 0)
        return (($b | ForEach-Object { '\{0:x2}' -f $_ }) -join '')
    }

    static [string] GetSam([string]$account) {
        $a = $account.Trim()
        if ($a.Contains('\')) { return ($a -split '\\', 2)[1] }
        if ($a.Contains('@')) { return ($a -split '@', 2)[0] }
        return $a
    }

    hidden [object] NewSearcher([string]$filter, [string[]]$props) {
        $ds = New-Object System.DirectoryServices.DirectorySearcher($this.Root)
        $ds.Filter = $filter
        $ds.PageSize = 1000
        foreach ($p in $props) { [void]$ds.PropertiesToLoad.Add($p) }
        return $ds
    }

    hidden [string] DomainSid() {
        try {
            $ds = $this.NewSearcher('(objectClass=domainDNS)', @('objectSid'))
            $r = $ds.FindOne()
            if ($r -and $r.Properties['objectsid'].Count) {
                $bytes = $r.Properties['objectsid'][0]
                return (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
            }
        }
        catch {}
        return $null
    }

    hidden [string] DnBySid([string]$sidStr) {
        try {
            $flt = "(objectSid=$([DomainAdminResolver]::SidFilter($sidStr)))"
            $ds = $this.NewSearcher($flt, @('distinguishedName'))
            $r = $ds.FindOne()
            if ($r -and $r.Properties['distinguishedname'].Count) {
                return [string]$r.Properties['distinguishedname'][0]
            }
        }
        catch {}
        return $null
    }

    hidden [void] LoadPrivilegedDns() {
        $seen = @{}
        $sids = New-Object 'System.Collections.Generic.List[string]'
        $dsid = $this.DomainSid()
        if ($dsid) { foreach ($rid in $script:PrivilegedRids) { $sids.Add("$dsid-$rid") } }
        $sids.Add($script:BuiltinAdminsSid)
        foreach ($s in $sids) {
            $dn = $this.DnBySid($s)
            if ($dn -and -not $seen.ContainsKey($dn.ToLower())) {
                $seen[$dn.ToLower()] = $true
                $this.PrivDns.Add($dn)
            }
        }
        if ($this.PrivDns.Count -eq 0) {
            foreach ($name in [DomainAdminResolver]::PrivilegedNames) {
                try {
                    $flt = "(&(objectClass=group)(sAMAccountName=$([DomainAdminResolver]::LdapEscape($name))))"
                    $ds = $this.NewSearcher($flt, @('distinguishedName'))
                    $r = $ds.FindOne()
                    if ($r -and $r.Properties['distinguishedname'].Count) {
                        $dn = [string]$r.Properties['distinguishedname'][0]
                        if ($dn -and -not $seen.ContainsKey($dn.ToLower())) {
                            $seen[$dn.ToLower()] = $true
                            $this.PrivDns.Add($dn)
                        }
                    }
                }
                catch {}
            }
        }
    }

    [object] IsDomainAdmin([string]$account) {
        if (-not $this.Ok) { return $null }
        $sam = [DomainAdminResolver]::GetSam($account)
        $key = $sam.ToLower()
        if ($this.Cache.ContainsKey($key)) { return $this.Cache[$key] }
        $chain = ($this.PrivDns | ForEach-Object {
                "(memberOf:1.2.840.113556.1.4.1941:=$([DomainAdminResolver]::LdapEscape($_)))"
            }) -join ''
        $filter = "(&(sAMAccountName=$([DomainAdminResolver]::LdapEscape($sam)))(|$chain))"
        $result = $null
        try {
            $ds = $this.NewSearcher($filter, @('sAMAccountName'))
            $found = $ds.FindOne()
            $result = [bool]$found
        }
        catch { $result = $null }
        $this.Cache[$key] = $result
        return $result
    }
}

# --------------------------------------------------------------------------- #
#  Génération HTML (interactif)
# --------------------------------------------------------------------------- #

# Colonnes embarquées dans le rapport : celles du CSV sans "path", les textes puis les
# deux indicateurs (1 / 0 / null).
$script:HtmlTextCols = @('kind', 'host', 'name', 'label', 'state', 'account', 'account_type',
    'logon_type', 'run_level', 'detail')
$script:HtmlFlagCols = @('local_admin', 'domain_admin')
$script:DataOpen = '<script id="winaudit-data" type="application/json">'

# Modèle du rapport : copie À L'IDENTIQUE de winaudit-viewer.html (aussi embarquée dans
# winaudit.py). Un rapport = ce modèle + les résultats en JSON dans le bloc
# "winaudit-data" ; pagination, filtres et import CSV sont faits par le navigateur.
$script:Template = @'
<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Audit Windows — services &amp; tâches planifiées</title>
<style id="winaudit-css">
  body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1b1f23; background:#f6f8fa; }
  [hidden] { display:none !important; }
  h1 { font-size: 20px; }
  .top { display:flex; align-items:center; gap:12px; flex-wrap:wrap; }
  .top h1 { margin-right:auto; }
  .actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .abtn { border:1px solid #d0d7de; background:#fff; border-radius:8px; padding:7px 12px; font-size:13px; cursor:pointer; color:#24292e; }
  .abtn:hover { background:#f3f4f6; }
  #status { font-size:12px; color:#1a7f37; }
  #status.err { color:#cf222e; }
  .drop { background:#fff; border:2px dashed #d0d7de; border-radius:8px; padding:36px 24px; margin-top:16px; text-align:center; font-size:14px; color:#444; }
  .drop .hint { font-size:12px; color:#777; }
  .meta { color:#555; font-size: 13px; margin-bottom: 16px; }
  .cards { display:flex; gap:12px; flex-wrap:wrap; margin: 12px 0 16px; }
  .card { background:#fff; border:1px solid #e1e4e8; border-radius:8px; padding:10px 16px; }
  .card .n { font-size:22px; font-weight:700; }
  .card .l { font-size:12px; color:#666; }
  .controls { display:flex; gap:14px; align-items:center; flex-wrap:wrap; margin:8px 0 14px; }
  .btns { display:inline-flex; border:1px solid #d0d7de; border-radius:8px; overflow:hidden; }
  .fbtn { border:0; background:#fff; padding:7px 14px; font-size:13px; cursor:pointer; color:#24292e; border-right:1px solid #d0d7de; }
  .fbtn:last-child { border-right:0; }
  .fbtn.active { background:#0969da; color:#fff; }
  .controls input[type=text] { padding:7px 10px; font-size:13px; border:1px solid #d0d7de; border-radius:8px; min-width:340px; }
  .controls select { padding:6px 8px; font-size:13px; border:1px solid #d0d7de; border-radius:8px; background:#fff; color:#24292e; }
  .controls label { font-size:13px; color:#444; cursor:pointer; }
  .controls .shown { font-size:12px; color:#666; margin-left:auto; }
  .facets { display:flex; align-items:center; gap:6px 16px; flex-wrap:wrap; margin:-4px 0 14px; font-size:12px; color:#666; }
  #kw, #facets { display:contents; }
  .fgroup { display:inline-flex; align-items:center; gap:5px; flex-wrap:wrap; }
  .ftitle { color:#444; font-weight:600; }
  .fhint { margin-left:auto; color:#888; }
  .chip { border:1px solid #d0d7de; background:#fff; border-radius:12px; padding:3px 9px; font-size:12px; cursor:pointer; color:#24292e; }
  .chip:hover { background:#f3f4f6; }
  .chip .cnt { color:#888; font-size:11px; }
  .chip.inc { background:#dafbe1; border-color:#4ac26b; color:#116329; }
  .chip.inc::before { content:"✓ "; }
  .chip.exc { background:#ffebe9; border-color:#ff8182; color:#a40e26; }
  .chip.exc::before { content:"✕ "; }
  .chip.inc .cnt, .chip.exc .cnt { color:inherit; }
  .pager { display:flex; align-items:center; gap:6px; margin:10px 0; font-size:12px; color:#666; }
  .pager .range { margin-right:auto; }
  .pager button { border:1px solid #d0d7de; background:#fff; border-radius:6px; padding:3px 9px; font-size:13px; cursor:pointer; color:#24292e; }
  .pager button:disabled { color:#bbb; cursor:default; }
  .pager select { border:1px solid #d0d7de; background:#fff; border-radius:6px; padding:3px 6px; font-size:12px; margin-left:8px; }
  table { border-collapse: collapse; width:100%; background:#fff; border:1px solid #e1e4e8; border-radius:8px; overflow:hidden; }
  th, td { padding:8px 10px; text-align:left; border-bottom:1px solid #eee; font-size:13px; vertical-align:top; }
  th { background:#24292e; color:#fff; position:sticky; top:0; cursor:default; }
  td.ctr { text-align:center; }
  .svc { font-weight:600; }
  .disp { color:#777; font-size:11px; }
  .mono { font-family: Consolas, monospace; word-break:break-all; }
  .acc { font-family: Consolas, monospace; }
  .badge { font-size:10px; padding:1px 6px; border-radius:10px; background:#eee; color:#555; }
  .k-svc { background:#e7e9ec; color:#444; }
  .k-task { background:#efe2ff; color:#6e40c9; }
  .t-domain { background:#ddf4ff; color:#0969da; }
  .t-local  { background:#eee; color:#555; }
  .rl-high { background:#ffe1c2; color:#bc4c00; }
  .rl-low  { background:#eee; color:#777; }
  .cross { color:#bf8700; font-weight:700; font-size:16px; }
  .cross-big { color:#cf222e; font-weight:900; font-size:24px; }
  .unknown { color:#999; }
  .row-la { background:#fff8e6; }
  .row-da { background:#ffe9e6; }
  .errors li { color:#cf222e; font-size:13px; }
  .legend { margin-top:18px; font-size:12px; color:#444; }
</style></head>
<body>
<div id="app">
  <div class="top">
    <h1>Audit Windows — services &amp; tâches sous compte de domaine ou local</h1>
    <div class="actions">
      <span id="status"></span>
      <button type="button" class="abtn" id="btn-import" title="Charge le CSV produit par winaudit (remplace les données affichées)">Importer un CSV…</button>
      <button type="button" class="abtn" id="btn-save" title="Enregistre un rapport HTML autonome contenant toutes les lignes chargées" hidden>Enregistrer en HTML</button>
      <button type="button" class="abtn" id="btn-save-view" title="Enregistre un rapport HTML autonome limité aux lignes qui passent les filtres actuels" hidden></button>
      <input type="file" id="file" accept=".csv,.txt,text/csv" hidden>
    </div>
  </div>
  <div class="drop" id="drop" hidden>
    <p><b>Aucun résultat intégré à ce fichier.</b></p>
    <p>Chargez le CSV produit par winaudit (<code>-o</code> / <code>-Output</code>), ou déposez-le n'importe où sur la page.</p>
    <p><button type="button" class="abtn" id="btn-pick">Choisir un fichier CSV…</button></p>
    <p class="hint">Le fichier est lu localement par le navigateur : rien n'est envoyé sur le réseau.</p>
  </div>
  <div id="report" hidden>
    <div class="meta" id="meta"></div>
    <div class="cards">
      <div class="card"><div class="n" id="c-service">0</div><div class="l">services retenus</div></div>
      <div class="card"><div class="n" id="c-task" style="color:#6e40c9">0</div><div class="l">tâches retenues</div></div>
      <div class="card"><div class="n" id="c-domain">0</div><div class="l">comptes de domaine</div></div>
      <div class="card"><div class="n" id="c-local">0</div><div class="l">comptes locaux</div></div>
      <div class="card"><div class="n" id="c-high" style="color:#bc4c00">0</div><div class="l">RunLevel élevé</div></div>
      <div class="card"><div class="n" id="c-la" style="color:#bf8700">0</div><div class="l">admin local ✗</div></div>
      <div class="card"><div class="n" id="c-da" style="color:#cf222e">0</div><div class="l">admin domaine ✘</div></div>
    </div>
    <div class="controls">
      <div class="btns">
        <button type="button" class="fbtn active" data-kind="all">Tout (<span id="n-all">0</span>)</button>
        <button type="button" class="fbtn" data-kind="service">Services (<span id="n-service">0</span>)</button>
        <button type="button" class="fbtn" data-kind="task">Tâches (<span id="n-task">0</span>)</button>
      </div>
      <input type="text" id="search" placeholder="mot-clé puis Entrée — !mot pour exclure"
             title="Recherche dans la machine, le nom, le compte, l'action… Entrée ajoute le ou les mots saisis aux mots-clés (séparés par un espace ou une virgule). Un mot précédé de « ! » exclut les lignes qui le contiennent. &quot;Entre guillemets&quot; : expression contenant des espaces.">
      <select id="kwmode" title="Avec plusieurs mots-clés à afficher : garder les lignes qui en contiennent au moins un, ou seulement celles qui les contiennent tous">
        <option value="any">au moins un mot</option>
        <option value="all">tous les mots</option>
      </select>
      <label><input type="checkbox" id="privonly"> privilégiés uniquement (✗/✘)</label>
      <span class="shown"><b id="shown">0</b> ligne(s)<span id="shown-of"></span></span>
    </div>
    <div class="facets" id="facet-row" hidden>
      <span id="kw"></span>
      <span id="facets"></span>
      <button type="button" class="chip" id="btn-reset" hidden>Réinitialiser les filtres</button>
      <span class="fhint">clic : afficher uniquement · 2<sup>e</sup> clic : exclure · 3<sup>e</sup> clic : retirer</span>
    </div>
    <div class="pager" id="pager-top" hidden></div>
    <table id="tbl">
      <thead><tr>
        <th>Type</th><th>Machine</th><th>Nom</th><th>État</th><th>Compte</th>
        <th>Exécution</th><th>Détail</th><th>Admin local</th><th>Admin domaine</th>
      </tr></thead>
      <tbody id="rows"></tbody>
    </table>
    <div class="pager" id="pager-bottom" hidden></div>
    <div id="issues"></div>
    <div class="legend">
      <p><span class="cross">✗</span> = membre direct du groupe <i>Administrateurs</i> local
         &nbsp;&middot;&nbsp;
         <span class="cross-big">✗</span> = admin de domaine (appartenance récursive)
         &nbsp;&middot;&nbsp;
         <span class="badge rl-high">élevé</span> = tâche au RunLevel le plus élevé
         &nbsp;&middot;&nbsp;
         <span class="unknown">?</span> = indéterminé (AD/groupe local non interrogeable).</p>
      <p>Astuce : une tâche dont l'« Exécution » indique <i>Password</i> stocke un mot de passe côté LSA secrets
         (récupérable par un admin local) — combiné à un compte privilégié, c'est un vecteur d'élévation classique.</p>
    </div>
  </div>
</div>
<script id="winaudit-data" type="application/json">null</script>
<script id="winaudit-js">
(function () {
  'use strict';

  // Modèle de rapport winaudit. Ce fichier est embarqué À L'IDENTIQUE dans winaudit.py
  // (_TEMPLATE) et winaudit.ps1 ($script:Template), qui ne font que remplacer le bloc
  // "winaudit-data" ci-dessus : toute modification doit être reportée dans les trois.
  //
  // Les lignes restent en mémoire (tableau JS) ; seule la page courante est dans le DOM,
  // ce qui garde le rapport fluide même avec des dizaines de milliers de lignes.

  // Colonnes du CSV sans "path" : les textes, puis les deux indicateurs (1 / 0 / null).
  var COLS = ['kind', 'host', 'name', 'label', 'state', 'account', 'account_type',
              'logon_type', 'run_level', 'detail', 'local_admin', 'domain_admin'];
  var K = 0, H = 1, N = 2, L = 3, S = 4, A = 5, AT = 6, LT = 7, RL = 8, D = 9, LA = 10, DA = 11;
  var PAGE_SIZES = [100, 200, 500, 1000];
  var MAX_VALUES = 12;               // pastilles de filtre par colonne (les valeurs les plus fréquentes)

  function el(id) { return document.getElementById(id); }

  var SHELL = el('app').innerHTML;   // squelette vierge, réutilisé par « Enregistrer en HTML »
  var ROWS = [];                     // lignes normalisées (ordre de COLS), triées
  var HAY = [];                      // texte de recherche en minuscules, aligné sur ROWS
  var VIEW = [];                     // index des lignes qui passent les filtres
  var FACETS = [];                   // filtres par valeur : [{ title, items: [{ label, count, test, mode }] }]
  var KW = [];                       // mots-clés validés : [{ text, count, mode }], mode 1 = afficher, -1 = exclure
  var META = {};
  var UI = { kind: 'all', page: 0, size: 200 };

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function fmt(n) { return n.toLocaleString('fr-FR'); }
  function status(msg, isError) {
    el('status').textContent = msg;
    el('status').className = isError ? 'err' : '';
  }
  function now() {
    var d = new Date();
    function p(n) { return (n < 10 ? '0' : '') + n; }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
           p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }

  // ---- Normalisation des données (JSON intégré ou CSV) ----------------------

  // true / false / null (indéterminé). Tolère ce qu'Excel réécrit (VRAI / FAUX).
  function tri(v) {
    if (v === true || v === 1) return true;
    if (v === false || v === 0) return false;
    v = String(v == null ? '' : v).trim().toLowerCase();
    if (/^(true|vrai|1|yes|oui|x)$/.test(v)) return true;
    if (/^(false|faux|0|no|non)$/.test(v)) return false;
    return null;
  }
  function kindOf(v) {
    v = String(v == null ? '' : v).trim().toLowerCase();
    if (v === 'service') return 'service';
    if (v === 'task' || v === 'tâche' || v === 'tache') return 'task';
    return null;
  }
  // Repli si account_type est absent du CSV (même règle que les scripts).
  function guessType(account, host) {
    var a = account.trim().toLowerCase(), p = a.indexOf('\\'), dom;
    if (p >= 0) {
      dom = a.slice(0, p);
      return (dom === '.' || dom === 'builtin' || dom === host.split('.')[0].toLowerCase()) ? 'local' : 'domain';
    }
    return a.indexOf('@') >= 0 ? 'domain' : 'local';
  }

  // data = { cols: [...], rows: [[...], ...] } -> lignes dans l'ordre de COLS, triées
  // comme le rapport d'origine (type, machine, chemin). Les lignes sans type valide
  // sont comptées dans "skipped".
  function prepare(data) {
    var src = data.cols || COLS;
    var idx = COLS.map(function (c) { return src.indexOf(c); });
    var deco = [], skipped = 0;
    (data.rows || []).forEach(function (raw) {
      var r = idx.map(function (i) { return i < 0 || raw[i] == null ? '' : raw[i]; });
      var kind = kindOf(r[K]), i, type, path;
      if (!kind) { skipped++; return; }
      for (i = 0; i < r.length; i++) if (i !== LA && i !== DA) r[i] = String(r[i]);
      r[K] = kind;
      type = r[AT].trim().toLowerCase();
      r[AT] = type.indexOf('dom') === 0 ? 'domain' : type.indexOf('loc') === 0 ? 'local' : guessType(r[A], r[H]);
      r[LA] = tri(r[LA]);
      r[DA] = tri(r[DA]);
      path = kind !== 'task' ? r[N] : r[L] + (r[L].slice(-1) === '\\' ? '' : '\\') + r[N];
      deco.push({ k: kind + '\u0000' + r[H].toLowerCase() + '\u0000' + path.toLowerCase(), r: r });
    });
    deco.sort(function (a, b) { return a.k < b.k ? -1 : a.k > b.k ? 1 : 0; });
    return { rows: deco.map(function (d) { return d.r; }), skipped: skipped };
  }

  // ---- Affichage ------------------------------------------------------------

  function show(prepared, meta) {
    ROWS = prepared.rows;
    META = meta || {};
    HAY = ROWS.map(function (r) {
      return [r[K], r[H], r[N], r[L], r[A], r[D], r[LT], r[RL], r[S]].join(' ').toLowerCase();
    });

    var n = { service: 0, task: 0, domain: 0, local: 0, high: 0, la: 0, da: 0 };
    var hosts = Object.create(null), nbHosts = 0;
    ROWS.forEach(function (r) {
      n[r[K]]++;
      n[r[AT]]++;
      if (isHigh(r)) n.high++;
      if (r[LA] === true) n.la++;
      if (r[DA] === true) n.da++;
      if (!hosts[r[H]]) { hosts[r[H]] = 1; nbHosts++; }
    });
    Object.keys(n).forEach(function (k) { el('c-' + k).textContent = fmt(n[k]); });
    el('n-all').textContent = fmt(ROWS.length);
    el('n-service').textContent = fmt(n.service);
    el('n-task').textContent = fmt(n.task);

    var parts = [];
    if (META.source) parts.push('Importé de ' + META.source + (META.date ? ' le ' + META.date : ''));
    else if (META.date) parts.push('Généré le ' + META.date);
    if (META.hosts_ok != null) parts.push(fmt(META.hosts_ok) + ' hôte(s) OK / ' + fmt(META.hosts_err || 0) + ' en erreur');
    else parts.push(fmt(nbHosts) + ' hôte(s)');
    if (META.note) parts.push(META.note);
    el('meta').textContent = parts.join(' · ');

    el('issues').innerHTML = issueList('Avertissements', META.warnings) + issueList('Hôtes en erreur', META.errors);

    buildFacets();
    UI.kind = 'all';
    UI.page = 0;
    el('search').value = '';
    KW = [];
    drawKeywords();
    el('privonly').checked = false;
    setActiveKind();
    el('drop').hidden = true;
    el('report').hidden = false;
    el('btn-save').hidden = false;
    refresh();
  }

  function issueList(title, pairs) {
    if (!pairs || !pairs.length) return '';
    return '<h2>' + title + ' (' + fmt(pairs.length) + ')</h2><ul class="errors">' +
      pairs.map(function (p) { return '<li><b>' + esc(p[0]) + '</b> : ' + esc(p[1]) + '</li>'; }).join('') + '</ul>';
  }

  function setActiveKind() {
    Array.prototype.forEach.call(document.querySelectorAll('.fbtn'), function (b) {
      b.className = b.getAttribute('data-kind') === UI.kind ? 'fbtn active' : 'fbtn';
    });
  }

  function isFiltered() { return VIEW.length !== ROWS.length; }
  function isHigh(r) { return r[K] === 'task' && /^high/i.test(r[RL]); }

  // ---- Filtres par valeur (afficher / exclure) -------------------------------

  // Une pastille par valeur ; mode 0 = neutre, 1 = afficher uniquement, -1 = exclure.
  // Dans un groupe, les valeurs « afficher » se cumulent (OU) ; les groupes, la recherche
  // et les autres filtres se combinent (ET).
  function buildFacets() {
    function flag(label, test) {
      return { label: label, mode: 0, count: ROWS.filter(test).length, test: test };
    }
    function values(col) {
      var counts = Object.create(null);
      ROWS.forEach(function (r) { if (r[col]) counts[r[col]] = (counts[r[col]] || 0) + 1; });
      return Object.keys(counts)
        .sort(function (a, b) { return counts[b] - counts[a] || (a < b ? -1 : 1); })
        .slice(0, MAX_VALUES)
        .map(function (v) {
          return { label: v, mode: 0, count: counts[v], test: function (r) { return r[col] === v; } };
        });
    }
    FACETS = [
      { title: 'Compte', items: [
        flag('domaine', function (r) { return r[AT] === 'domain'; }),
        flag('local', function (r) { return r[AT] === 'local'; })] },
      { title: 'Privilège', items: [
        flag('admin local ✗', function (r) { return r[LA] === true; }),
        flag('admin domaine ✘', function (r) { return r[DA] === true; })] },
      { title: 'État', items: values(S) },
      { title: 'Exécution', items: values(LT) },
      { title: 'Niveau', items: [
        flag('élevé', isHigh),
        flag('limité', function (r) { return r[K] === 'task' && !!r[RL] && !isHigh(r); })] }
    ];
    FACETS.forEach(function (g) { g.items = g.items.filter(function (it) { return it.count; }); });
    FACETS = FACETS.filter(function (g) { return g.items.length; });

    el('facets').innerHTML = FACETS.map(function (g, gi) {
      return '<span class="fgroup"><span class="ftitle">' + g.title + '</span>' + g.items.map(function (it, ii) {
        return '<button type="button" class="chip" data-f="' + gi + ':' + ii + '" title="' + esc(chipTitle(it)) + '">' +
          esc(it.label) + ' <span class="cnt">' + fmt(it.count) + '</span></button>';
      }).join('') + '</span>';
    }).join('');
    el('facet-row').hidden = !FACETS.length;
  }

  function chipTitle(it) {
    return it.mode === 1 ? 'Seules les lignes « ' + it.label + ' » sont affichées — clic : les exclure'
         : it.mode === -1 ? 'Les lignes « ' + it.label + ' » sont exclues — clic : retirer ce filtre'
         : 'Clic : afficher uniquement les lignes « ' + it.label + ' »';
  }

  // Groupes ayant au moins une pastille active, prêts pour passFacets().
  function activeFacets() {
    var active = [];
    FACETS.forEach(function (g) {
      var inc = g.items.filter(function (it) { return it.mode === 1; });
      var exc = g.items.filter(function (it) { return it.mode === -1; });
      if (inc.length || exc.length) active.push({ inc: inc, exc: exc });
    });
    return active;
  }

  function passFacets(r, active) {
    var i, j, a, any;
    for (i = 0; i < active.length; i++) {
      a = active[i];
      for (j = 0; j < a.exc.length; j++) if (a.exc[j].test(r)) return false;
      if (a.inc.length) {
        any = false;
        for (j = 0; !any && j < a.inc.length; j++) any = a.inc[j].test(r);
        if (!any) return false;
      }
    }
    return true;
  }

  // ---- Mots-clés (afficher / exclure) ----------------------------------------

  // Découpe une saisie en mots-clés : séparés par espace, virgule ou point-virgule ;
  // "entre guillemets" pour garder les espaces ; « ! » devant pour exclure.
  function parseKeywords(text) {
    var out = [], re = /(!?)"([^"]*)"?|[^\s,;]+/g, m, t, neg;
    while ((m = re.exec(text))) {
      if (m[2] != null) { t = m[2]; neg = !!m[1]; }
      else { t = m[0]; neg = t.charAt(0) === '!'; if (neg) t = t.slice(1); }
      t = t.trim().toLowerCase();
      if (t) out.push({ text: t, mode: neg ? -1 : 1 });
    }
    return out;
  }

  // Mots-clés effectifs : les pastilles, plus la saisie en cours (pas encore validée par
  // Entrée). Les mots à afficher se cumulent (OU) ou sont tous exigés (ET) selon "kwmode" ;
  // un mot exclu écarte toujours la ligne.
  function keywords() {
    var inc = [], exc = [];
    KW.concat(parseKeywords(el('search').value)).forEach(function (k) {
      var list = k.mode === 1 ? inc : exc;
      if (list.indexOf(k.text) < 0) list.push(k.text);
    });
    return { inc: inc, exc: exc, all: el('kwmode').value === 'all' };
  }

  function kwTitle(k) {
    return k.mode === 1 ? 'Les lignes contenant « ' + k.text + ' » sont affichées — clic : les exclure'
                        : 'Les lignes contenant « ' + k.text + ' » sont exclues — clic : retirer ce mot-clé';
  }

  function drawKeywords() {
    el('kw').innerHTML = !KW.length ? '' : '<span class="fgroup"><span class="ftitle">Mots-clés</span>' +
      KW.map(function (k, i) {
        return '<button type="button" class="chip ' + (k.mode === 1 ? 'inc' : 'exc') + '" data-k="' + i +
          '" title="' + esc(kwTitle(k)) + '">' + esc(k.text) + ' <span class="cnt">' + fmt(k.count) + '</span></button>';
      }).join('') + '</span>';
    el('facet-row').hidden = !FACETS.length && !KW.length;
  }

  // Entrée : chaque mot saisi devient une pastille (ou change le mode de celle qui existe déjà).
  function commitSearch() {
    parseKeywords(el('search').value).forEach(function (k) {
      var same = KW.filter(function (o) { return o.text === k.text; })[0];
      if (same) { same.mode = k.mode; return; }
      k.count = HAY.filter(function (h) { return h.indexOf(k.text) >= 0; }).length;
      KW.push(k);
    });
    el('search').value = '';
    drawKeywords();
    refresh();
  }

  // Résumé des filtres actifs, repris dans les rapports « vue filtrée ».
  function describeFilters() {
    var parts = [], kw = keywords();
    function quoted(list) { return list.map(function (t) { return '« ' + t + ' »'; }); }
    if (UI.kind !== 'all') parts.push(UI.kind === 'task' ? 'tâches' : 'services');
    if (el('privonly').checked) parts.push('privilégiés');
    FACETS.forEach(function (g) {
      g.items.forEach(function (it) {
        if (it.mode) parts.push((it.mode === 1 ? '' : 'sauf ') + g.title.toLowerCase() + ' ' + it.label);
      });
    });
    if (kw.inc.length) parts.push('contient ' + quoted(kw.inc).join(kw.all ? ' et ' : ' ou '));
    if (kw.exc.length) parts.push('sans ' + quoted(kw.exc).join(' ni '));
    return parts.join(', ');
  }

  // Recalcule VIEW à partir des filtres puis réaffiche la première page.
  function refresh() {
    var kw = keywords(), inc = kw.inc, exc = kw.exc;
    var priv = el('privonly').checked, kind = UI.kind, facets = activeFacets(), view = [], i, j, r, h, ok;
    el('btn-reset').hidden = !(facets.length || inc.length || exc.length || priv || kind !== 'all');
    for (i = 0; i < ROWS.length; i++) {
      r = ROWS[i];
      if (kind !== 'all' && r[K] !== kind) continue;
      if (priv && r[LA] !== true && r[DA] !== true) continue;
      if (facets.length && !passFacets(r, facets)) continue;
      h = HAY[i];
      ok = true;
      for (j = 0; ok && j < exc.length; j++) ok = h.indexOf(exc[j]) < 0;
      if (ok && inc.length) {
        // « tous les mots » : arrêt au premier mot absent ; « au moins un » : au premier présent.
        for (j = 0, ok = kw.all; ok === kw.all && j < inc.length; j++) ok = h.indexOf(inc[j]) >= 0;
      }
      if (ok) view.push(i);
    }
    VIEW = view;
    UI.page = 0;
    draw();
  }

  function pageCount() { return Math.max(1, Math.ceil(VIEW.length / UI.size)); }

  function mark(v, big) {
    if (v === null) return '<span class="unknown" title="indéterminé">?</span>';
    if (!v) return '';
    return big ? '<span class="cross-big" title="Admin de domaine">✗</span>'
               : '<span class="cross" title="Admin local">✗</span>';
  }

  function rowHtml(r) {
    var task = r[K] === 'task', exec = '';
    if (task) {
      if (r[LT]) exec = '<span class="badge">' + esc(r[LT]) + '</span> ';
      if (/^high/i.test(r[RL])) exec += '<span class="badge rl-high" title="Exécution élevée">élevé</span>';
      else if (r[RL]) exec += '<span class="badge rl-low">limité</span>';
    }
    return '<tr' + (r[DA] === true ? ' class="row-da"' : r[LA] === true ? ' class="row-la"' : '') + '>' +
      '<td><span class="badge ' + (task ? 'k-task">tâche' : 'k-svc">service') + '</span></td>' +
      '<td>' + esc(r[H]) + '</td>' +
      '<td><span class="svc">' + esc(r[N]) + '</span><br><span class="disp">' + esc(r[L]) + '</span></td>' +
      '<td>' + esc(r[S]) + '</td>' +
      '<td><span class="acc">' + esc(r[A]) + '</span> <span class="badge ' +
        (r[AT] === 'domain' ? 't-domain">domaine' : 't-local">local') + '</span></td>' +
      '<td>' + (exec || '<span class="disp">—</span>') + '</td>' +
      '<td><span class="disp mono">' + esc(r[D]) + '</span></td>' +
      '<td class="ctr">' + mark(r[LA], false) + '</td>' +
      '<td class="ctr">' + mark(r[DA], true) + '</td></tr>';
  }

  // N'écrit dans le DOM que la page courante.
  function draw() {
    var total = VIEW.length, pages = pageCount(), html = [], i, from, to, pager, off;
    if (UI.page >= pages) UI.page = pages - 1;
    from = UI.page * UI.size;
    to = Math.min(total, from + UI.size);
    for (i = from; i < to; i++) html.push(rowHtml(ROWS[VIEW[i]]));
    if (!total) {
      html.push('<tr><td colspan="9">' + (ROWS.length ? 'Aucune ligne ne correspond aux filtres.'
                                                      : 'Aucune ligne sous compte de domaine/local.') + '</td></tr>');
    }
    el('rows').innerHTML = html.join('');

    el('shown').textContent = fmt(total);
    el('shown-of').textContent = isFiltered() ? ' sur ' + fmt(ROWS.length) : '';
    el('btn-save-view').hidden = !isFiltered() || !total;
    el('btn-save-view').textContent = 'Enregistrer la vue filtrée (' + fmt(total) + ')';

    off = ' disabled';
    pager = '<span class="range">Lignes ' + fmt(from + 1) + '–' + fmt(to) + ' sur ' + fmt(total) + '</span>' +
      '<button type="button" data-go="first" title="Première page"' + (UI.page ? '' : off) + '>«</button>' +
      '<button type="button" data-go="prev" title="Page précédente"' + (UI.page ? '' : off) + '>‹</button>' +
      '<span>Page ' + fmt(UI.page + 1) + ' / ' + fmt(pages) + '</span>' +
      '<button type="button" data-go="next" title="Page suivante"' + (UI.page < pages - 1 ? '' : off) + '>›</button>' +
      '<button type="button" data-go="last" title="Dernière page"' + (UI.page < pages - 1 ? '' : off) + '>»</button>' +
      '<select title="Lignes par page">' + PAGE_SIZES.map(function (s) {
        return '<option value="' + s + '"' + (s === UI.size ? ' selected' : '') + '>' + s + ' / page</option>';
      }).join('') + '</select>';
    ['pager-top', 'pager-bottom'].forEach(function (id) {
      el(id).innerHTML = pager;
      el(id).hidden = total <= PAGE_SIZES[0];
    });
  }

  // ---- Import CSV -----------------------------------------------------------

  // Excel réenregistre selon les cas en UTF-8, UTF-16 ou ANSI (Windows-1252).
  function decode(buf) {
    var b = new Uint8Array(buf);
    if (b[0] === 0xFF && b[1] === 0xFE) return new TextDecoder('utf-16le').decode(buf);
    if (b[0] === 0xFE && b[1] === 0xFF) return new TextDecoder('utf-16be').decode(buf);
    try { return new TextDecoder('utf-8', { fatal: true }).decode(buf); }
    catch (e) { return new TextDecoder('windows-1252').decode(buf); }
  }

  // Séparateur le plus fréquent de la 1re ligne (Excel FR écrit des « ; »).
  function sniffDelimiter(text) {
    var end = text.search(/[\r\n]/), head = end < 0 ? text : text.slice(0, end), best = ',', max = 0;
    [',', ';', '\t'].forEach(function (d) {
      var c = head.split(d).length - 1;
      if (c > max) { max = c; best = d; }
    });
    return best;
  }

  // CSV RFC 4180 : champs entre guillemets, "" pour un guillemet, sauts de ligne inclus.
  function parseCsv(text) {
    var delim = sniffDelimiter(text), rows = [], row = [], i = 0, n = text.length, f, j, c;
    while (i < n) {
      if (text.charAt(i) === '"') {
        f = '';
        i++;
        while (i < n) {
          j = text.indexOf('"', i);
          if (j < 0) { f += text.slice(i); i = n; break; }
          f += text.slice(i, j);
          if (text.charAt(j + 1) === '"') { f += '"'; i = j + 2; }
          else { i = j + 1; break; }
        }
      } else {
        f = '';
      }
      j = i;
      while (j < n && (c = text.charAt(j)) !== delim && c !== '\n' && c !== '\r') j++;
      row.push(f + text.slice(i, j));
      i = j;
      if (i >= n) break;
      if (text.charAt(i) === delim) {
        i++;
        if (i >= n) row.push('');
        continue;
      }
      i += (text.charAt(i) === '\r' && text.charAt(i + 1) === '\n') ? 2 : 1;
      rows.push(row);
      row = [];
    }
    if (row.length) rows.push(row);
    return rows;
  }

  function importCsv(text, name) {
    var table = parseCsv(text).filter(function (r) { return r.length > 1 || r[0].trim(); });
    if (!table.length) throw new Error('fichier vide');
    var cols = table.shift().map(function (h) { return h.trim().toLowerCase(); });
    var missing = ['kind', 'host', 'name', 'account'].filter(function (c) { return cols.indexOf(c) < 0; });
    if (missing.length) {
      throw new Error('colonne(s) absente(s) : ' + missing.join(', ') + ' — le CSV attendu est celui produit par winaudit');
    }
    var prepared = prepare({ cols: cols, rows: table });
    if (!prepared.rows.length) throw new Error('aucune ligne exploitable (colonne kind : « service » ou « task »)');
    show(prepared, { source: name, date: now() });
    status(fmt(prepared.rows.length) + ' ligne(s) importée(s)' +
           (prepared.skipped ? ', ' + fmt(prepared.skipped) + ' ignorée(s) (kind invalide)' : ''));
  }

  function importFile(file) {
    var reader = new FileReader();
    reader.onerror = function () { status('Lecture de ' + file.name + ' impossible', true); };
    reader.onload = function () {
      try { importCsv(decode(reader.result), file.name); }
      catch (e) { status(file.name + ' : ' + e.message, true); }
    };
    reader.readAsArrayBuffer(file);
  }

  // ---- Enregistrement en HTML autonome --------------------------------------

  // Reconstruit ce même fichier avec les lignes voulues dans le bloc "winaudit-data".
  function buildHtml(indices) {
    var rows = indices.map(function (i) {
      var r = ROWS[i].slice();
      r[LA] = r[LA] === null ? null : +r[LA];
      r[DA] = r[DA] === null ? null : +r[DA];
      return r;
    });
    var meta = JSON.parse(JSON.stringify(META));
    if (rows.length !== ROWS.length) {
      meta.note = 'extrait filtré (' + describeFilters() + ') : ' +
                  fmt(rows.length) + ' ligne(s) sur ' + fmt(ROWS.length);
    }
    // Une ligne de résultat par ligne de texte ; '<' échappé pour ne pas fermer la balise.
    var json = ('{"v":1,"meta":' + JSON.stringify(meta) + ',"cols":' + JSON.stringify(COLS) + ',"rows":[\n' +
      rows.map(function (r) { return JSON.stringify(r); }).join(',\n') + '\n]}').replace(/</g, '\\u003c');
    return'<!DOCTYPE html>\n<html lang="fr"><head><meta charset="utf-8">\n' +
      '<title>' + esc(document.title) + '</title>\n' +
      '<style id="winaudit-css">' + el('winaudit-css').textContent + '</style></head>\n' +
      '<body>\n<div id="app">' + SHELL + '</div>\n' +
      '<script id="winaudit-data" type="application/json">' + json + '<\/script>\n' +
      '<script id="winaudit-js">' + el('winaudit-js').textContent + '<\/script>\n' +
      '</body></html>\n';
  }

  function save(indices, suffix) {
    var name = (META.source || 'winaudit').replace(/\.[^.]*$/, '') + suffix + '.html';
    var url = URL.createObjectURL(new Blob([buildHtml(indices)], { type: 'text/html;charset=utf-8' }));
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
    status(fmt(indices.length) + ' ligne(s) enregistrée(s) dans ' + name);
  }

  // ---- Événements -----------------------------------------------------------

  var searchTimer;
  el('search').addEventListener('input', function () {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(refresh, 150);
  });
  el('search').addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    clearTimeout(searchTimer);
    commitSearch();
  });
  el('kwmode').addEventListener('change', refresh);
  // Pastille de mot-clé : afficher -> exclure -> retirée.
  el('kw').addEventListener('click', function (e) {
    var chip = e.target.closest('.chip'), i;
    if (!chip) return;
    i = +chip.getAttribute('data-k');
    if (KW[i].mode === 1) KW[i].mode = -1;
    else KW.splice(i, 1);
    drawKeywords();
    refresh();
  });
  el('privonly').addEventListener('change', refresh);
  Array.prototype.forEach.call(document.querySelectorAll('.fbtn'), function (b) {
    b.addEventListener('click', function () {
      UI.kind = b.getAttribute('data-kind');
      setActiveKind();
      refresh();
    });
  });
  function chipItem(chip) {
    var ids = chip.getAttribute('data-f').split(':');
    return FACETS[ids[0]].items[ids[1]];
  }
  function setChip(chip, mode) {
    var it = chipItem(chip);
    it.mode = mode;
    chip.className = 'chip' + (mode === 1 ? ' inc' : mode === -1 ? ' exc' : '');
    chip.title = chipTitle(it);
  }
  // Pastille : neutre -> afficher -> exclure -> neutre.
  el('facets').addEventListener('click', function (e) {
    var chip = e.target.closest('.chip'), mode;
    if (!chip) return;
    mode = chipItem(chip).mode;
    setChip(chip, mode === 1 ? -1 : mode === -1 ? 0 : 1);
    refresh();
  });
  el('btn-reset').addEventListener('click', function () {
    Array.prototype.forEach.call(el('facets').querySelectorAll('.chip'), function (chip) { setChip(chip, 0); });
    UI.kind = 'all';
    setActiveKind();
    el('search').value = '';
    KW = [];
    drawKeywords();
    el('privonly').checked = false;
    refresh();
  });
  ['pager-top', 'pager-bottom'].forEach(function (id) {
    el(id).addEventListener('click', function (e) {
      var go = e.target.getAttribute('data-go'), last = pageCount() - 1;
      if (!go) return;
      UI.page = go === 'first' ? 0 : go === 'last' ? last : UI.page + (go === 'next' ? 1 : -1);
      UI.page = Math.max(0, Math.min(last, UI.page));
      draw();
      if (id === 'pager-bottom') el('tbl').scrollIntoView();
    });
    el(id).addEventListener('change', function (e) {
      var first = UI.page * UI.size;
      UI.size = +e.target.value;
      UI.page = Math.floor(first / UI.size);
      draw();
    });
  });

  function pickFile() { el('file').click(); }
  el('btn-import').addEventListener('click', pickFile);
  el('btn-pick').addEventListener('click', pickFile);
  el('file').addEventListener('change', function () {
    if (this.files[0]) importFile(this.files[0]);
    this.value = '';
  });
  // Dépôt d'un fichier n'importe où sur la page (les glisser-déposer de texte sont laissés tels quels).
  function dragsFile(e) {
    return !!e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types, 'Files') >= 0;
  }
  document.addEventListener('dragover', function (e) { if (dragsFile(e)) e.preventDefault(); });
  document.addEventListener('drop', function (e) {
    if (!dragsFile(e)) return;
    e.preventDefault();
    if (e.dataTransfer.files[0]) importFile(e.dataTransfer.files[0]);
  });
  el('btn-save').addEventListener('click', function () {
    save(ROWS.map(function (r, i) { return i; }), '');
  });
  el('btn-save-view').addEventListener('click', function () { save(VIEW, '-filtre'); });

  // ---- Démarrage ------------------------------------------------------------

  var embedded = null;
  try { embedded = JSON.parse(el('winaudit-data').textContent); }
  catch (e) { status('Données intégrées illisibles : ' + e.message, true); }
  el('winaudit-data').textContent = '';   // libère la copie texte des données
  if (embedded) show(prepare(embedded), embedded.meta);
  else el('drop').hidden = false;
})();
</script>
</body></html>
'@

$script:JsonUnsafe = New-Object System.Text.RegularExpressions.Regex '[^\x20-\x7e]'
$script:JsonEscape = [System.Text.RegularExpressions.MatchEvaluator] {
    param($m) '\u{0:x4}' -f [int][char]$m.Value
}

function ConvertTo-JsonText {
    # Une chaîne JSON par valeur, en ASCII pur et '<' échappé : elle ne peut ni fermer la
    # balise <script> ni dépendre de l'encodage du fichier. Prend un lot de chaînes pour
    # ne coûter qu'un appel par ligne de résultat (les appels de fonction sont lents).
    param([string[]]$Values)
    foreach ($v in $Values) {
        $s = $v.Replace('\', '\\').Replace('"', '\"').Replace('<', '\u003c')
        '"' + $script:JsonUnsafe.Replace($s, $script:JsonEscape) + '"'
    }
}

function ConvertTo-JsonPairs {
    # Table hôte -> message  =>  [["hôte","message"],...]
    param([hashtable]$Table)
    $items = foreach ($k in ($Table.Keys | Sort-Object)) {
        '[' + ((ConvertTo-JsonText ([string]$k), ([string]$Table[$k])) -join ',') + ']'
    }
    return '[' + ($items -join ',') + ']'
}

function Build-Html {
    # Injecte les résultats (JSON) dans le modèle de rapport.
    param($Results, $Meta)

    $rows = foreach ($s in $Results) {
        $texts = foreach ($c in $script:HtmlTextCols) { [string]$s.$c }
        $flags = foreach ($c in $script:HtmlFlagCols) {
            if ($null -eq $s.$c) { 'null' } elseif ($s.$c) { '1' } else { '0' }
        }
        '[' + ((@(ConvertTo-JsonText $texts) + $flags) -join ',') + ']'
    }
    $cols = (ConvertTo-JsonText ($script:HtmlTextCols + $script:HtmlFlagCols)) -join ','

    # Une ligne de résultat par ligne de texte : le fichier reste lisible / greppable.
    $json = '{"v":1,"meta":{"date":' + (ConvertTo-JsonText ([string]$Meta.date)) +
        ',"hosts_ok":' + [int]$Meta.hosts_ok +
        ',"hosts_err":' + [int]$Meta.hosts_err +
        ',"errors":' + (ConvertTo-JsonPairs $Meta.errors) +
        ',"warnings":' + (ConvertTo-JsonPairs $Meta.warnings) +
        '},"cols":[' + $cols + '],"rows":[' + "`n" + ($rows -join ",`n") + "`n" + ']}'
    return $script:Template.Replace($script:DataOpen + 'null', $script:DataOpen + $json)
}

# --------------------------------------------------------------------------- #
#  Main
# --------------------------------------------------------------------------- #

$script:Credential = $null
if ($Username) {
    if ($Password) {
        $sec = ConvertTo-SecureString $Password -AsPlainText -Force
        $user = if ($Domain) { "$Domain\$Username" } else { $Username }
        $script:Credential = New-Object System.Management.Automation.PSCredential($user, $sec)
    }
    else {
        $script:Credential = Get-Credential -UserName $Username -Message "Mot de passe pour $Username"
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Target' { $targets = @($Target.Trim()) }
    'List' {
        $targets = Get-Content -LiteralPath $List |
            Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') } |
            ForEach-Object { $_.Trim() }
    }
    'FromDomain' {
        Write-Host "[*] Récupération des machines du domaine via LDAP..."
        try {
            $targets = Get-DomainComputers -Domain $Domain -Dc $DcIp -Cred $script:Credential `
                -EnabledOnly (-not $IncludeDisabled) -ServersOnly:$ServersOnly.IsPresent
        }
        catch {
            Write-Host "[!] Impossible de lister les machines du domaine : $($_.Exception.Message)"
            exit 1
        }
        if (-not $targets) { Write-Host "[!] Aucune machine trouvée dans le domaine."; exit 1 }
        Write-Host "[*] $($targets.Count) machine(s) récupérée(s) depuis le domaine"
    }
}
$targets = @($targets)

Write-Host "[*] Portée : $scopeLabel"
Write-Host "[*] $($targets.Count) hôte(s) à scanner`n"

$allResults = New-Object System.Collections.ArrayList
$errors = @{}
$warnings = @{}
$hostHasDaGroup = @{}

foreach ($h in $targets) {
    $cim = $null
    try { $cim = New-HostCimSession $h }
    catch { $errors[$h] = $_.Exception.Message; Write-Host "[!] $h : $($_.Exception.Message)"; continue }

    # --- Énumération services et/ou tâches ---
    $raw = New-Object System.Collections.ArrayList
    $tried = 0
    $failed = New-Object System.Collections.ArrayList
    if ($doServices) {
        $tried++
        try {
            foreach ($s in (Get-ServiceEnum $cim)) {
                [void]$raw.Add([pscustomobject]@{
                        kind = 'service'; host = $h; path = $s.service; name = $s.service
                        label = $s.display; state = $s.state; account = [string]$s.account
                        detail = [string]$s.path; logon_type = ''; run_level = ''
                    })
            }
        }
        catch { [void]$failed.Add("services: $($_.Exception.Message)") }
    }
    if ($doTasks) {
        $tried++
        try {
            foreach ($t in (Get-TaskEnum $cim)) {
                [void]$raw.Add([pscustomobject]@{
                        kind = 'task'; host = $h; path = $t.task; name = $t.name
                        label = $t.folder; state = $t.state; account = [string]$t.account
                        detail = $t.action; logon_type = $t.logon_type; run_level = $t.run_level
                    })
            }
        }
        catch { [void]$failed.Add("tâches: $($_.Exception.Message)") }
    }

    if ($failed.Count -ge 1 -and $failed.Count -eq $tried) {
        $msg = ($failed -join ' ; ')
        $errors[$h] = $msg
        Write-Host "[!] $h : $msg"
        Remove-CimSession $cim -ErrorAction SilentlyContinue
        continue
    }

    # --- Filtrage des comptes pertinents ---
    $relevant = New-Object System.Collections.ArrayList
    foreach ($r in $raw) {
        $acc = [string]$r.account
        if ($r.kind -eq 'task') {
            $acc = Resolve-Principal $acc
            if (Test-IgnoredPrincipal $acc) { continue }
        }
        elseif (Test-SystemAccount $acc) { continue }
        $kind = Get-AccountType $acc $h
        if ($kind -eq 'system') { continue }
        [void]$relevant.Add([pscustomobject]@{
                kind               = $r.kind
                host               = $h
                path               = $r.path
                name               = $r.name
                label              = $r.label
                state              = $r.state
                account            = $acc
                account_type       = $kind
                logon_type         = $r.logon_type
                run_level          = $r.run_level
                detail             = $r.detail
                local_admin_direct = $false
                samr_ok            = $true
                local_admin        = $null
                domain_admin       = $null
            })
    }

    # --- Admins locaux (best-effort) ---
    $samrErr = $null
    $localAdmins = $null
    $hasDaGroup = $false
    if ($relevant.Count) {
        try {
            $la = Get-LocalAdmins $cim
            $localAdmins = $la.members
            $hasDaGroup = $la.hasDA
        }
        catch { $samrErr = $_.Exception.Message }
    }

    foreach ($s in $relevant) {
        if ($samrErr) { $s.samr_ok = $false }
        else { $s.local_admin_direct = $localAdmins.Contains($s.account.Trim().ToLower()) }
    }

    $hostHasDaGroup[$h] = $hasDaGroup
    foreach ($s in $relevant) { [void]$allResults.Add($s) }

    if ($failed.Count) { $warnings[$h] = ($failed -join ' ; ') }

    $nbS = @($relevant | Where-Object { $_.kind -eq 'service' }).Count
    $nbT = @($relevant | Where-Object { $_.kind -eq 'task' }).Count
    Write-Host "[+] $h : $nbS service(s) + $nbT tâche(s) sous compte domaine/local"
    foreach ($s in $relevant) {
        $tag = if ($s.kind -eq 'service') { 'svc ' } else { 'task' }
        $extra = if ($s.kind -eq 'task') { "  ($($s.logon_type)/$($s.run_level))" } else { '' }
        Write-Host ("    -> [{0}] {1,-28} [{2,-8}] {3}{4}" -f $tag, $s.name, $s.state, $s.account, $extra)
    }
    if ($warnings[$h]) { Write-Host "    [!] énumération partielle -> $($warnings[$h])" }
    if ($samrErr) {
        Write-Host "    [!] admin local indéterminé (?) : lecture du groupe Administrateurs refusée -> $samrErr"
    }

    Remove-CimSession $cim -ErrorAction SilentlyContinue
}

# --- Détection admin de domaine (LDAP) ---
$resolver = $null
if (-not $NoLdap) {
    $resolver = [DomainAdminResolver]::new($Domain, $DcIp, $script:Credential)
    if (-not $resolver.Ok) {
        Write-Host "`n[!] Détection admin de domaine indisponible : $($resolver.ErrorMsg)"
    }
}

foreach ($s in $allResults) {
    if ($s.account_type -eq 'domain' -and $resolver -and $resolver.Ok) {
        $s.domain_admin = $resolver.IsDomainAdmin($s.account)
    }
    elseif ($s.account_type -eq 'local') { $s.domain_admin = $false }
    else { $s.domain_admin = $null }

    $localAdmin = [bool]$s.local_admin_direct
    if ($s.domain_admin -eq $true -and $hostHasDaGroup[$s.host]) { $localAdmin = $true }
    if (-not $s.samr_ok -and -not $localAdmin) { $s.local_admin = $null }
    else { $s.local_admin = $localAdmin }
}

# --- Export CSV ---
if ($Output -and $allResults.Count) {
    $allResults |
        Select-Object kind, host, path, name, label, state, account, account_type, logon_type, run_level, local_admin, domain_admin, detail |
        Export-Csv -LiteralPath $Output -NoTypeInformation -Encoding UTF8
    Write-Host "`n[*] CSV écrit dans $Output"
}

# --- Export HTML ---
if ($HtmlOut) {
    # Les compteurs du rapport sont recalculés par le navigateur à partir des lignes.
    $meta = @{
        date      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        hosts_ok  = $targets.Count - $errors.Count
        hosts_err = $errors.Count
        errors    = $errors
        warnings  = $warnings
    }
    (Build-Html $allResults $meta) | Out-File -LiteralPath $HtmlOut -Encoding UTF8
    Write-Host "[*] HTML écrit dans $HtmlOut"
}

# --- Récap ---
$nbHigh = @($allResults | Where-Object { $_.kind -eq 'task' -and $_.run_level -like 'High*' }).Count
Write-Host "`n=== Récapitulatif ==="
Write-Host "  Hôtes OK     : $($targets.Count - $errors.Count)"
Write-Host "  Hôtes en err : $($errors.Count)"
Write-Host "  Services retenus : $(@($allResults | Where-Object { $_.kind -eq 'service' }).Count)"
Write-Host "  Tâches retenues  : $(@($allResults | Where-Object { $_.kind -eq 'task' }).Count)"
Write-Host "  RunLevel élevé      : $nbHigh"
Write-Host "  Admins locaux  : $(@($allResults | Where-Object { $_.local_admin -eq $true }).Count)"
Write-Host "  Admins domaine : $(@($allResults | Where-Object { $_.domain_admin -eq $true }).Count)"

<#
.SYNOPSIS
    Audit Windows à distance (CIM/WMI) : SERVICES et/ou TÂCHES PLANIFIÉES.
    Fusion PowerShell de svcenum.ps1 + taskenum.ps1.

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

function ConvertTo-HtmlText {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    return ($s -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;' -replace '"', '&quot;')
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

$script:Css = @'
  body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1b1f23; background:#f6f8fa; }
  h1 { font-size: 20px; }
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
  .controls input[type=text] { padding:7px 10px; font-size:13px; border:1px solid #d0d7de; border-radius:8px; min-width:260px; }
  .controls label { font-size:13px; color:#444; cursor:pointer; }
  .controls .shown { font-size:12px; color:#666; margin-left:auto; }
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
'@

$script:Js = @'
  var STATE = { kind: 'all' };
  function qsa(s){ return Array.prototype.slice.call(document.querySelectorAll(s)); }
  function apply(){
    var q = document.getElementById('search').value.toLowerCase().trim();
    var privOnly = document.getElementById('privonly').checked;
    var shown = 0;
    qsa('#tbl tbody tr.data').forEach(function(r){
      var ok = true;
      if (STATE.kind !== 'all' && r.getAttribute('data-kind') !== STATE.kind) ok = false;
      if (ok && privOnly && r.getAttribute('data-priv') !== '1') ok = false;
      if (ok && q && r.getAttribute('data-text').indexOf(q) < 0) ok = false;
      r.style.display = ok ? '' : 'none';
      if (ok) shown++;
    });
    var sh = document.getElementById('shown'); if (sh) sh.textContent = shown;
    var empty = document.getElementById('emptyrow'); if (empty) empty.style.display = shown ? 'none' : '';
  }
  function setKind(k, btn){
    STATE.kind = k;
    qsa('.fbtn').forEach(function(b){ b.classList.remove('active'); });
    if (btn) btn.classList.add('active');
    apply();
  }
  document.addEventListener('DOMContentLoaded', function(){
    qsa('.fbtn').forEach(function(b){
      b.addEventListener('click', function(){ setKind(b.getAttribute('data-kind'), b); });
    });
    document.getElementById('search').addEventListener('input', apply);
    document.getElementById('privonly').addEventListener('change', apply);
    apply();
  });
'@

function Get-Mark {
    param([object]$Value, [bool]$Big)
    if ($null -eq $Value) { return '<span class="unknown" title="indéterminé">?</span>' }
    if (-not $Value) { return '<span class="no"></span>' }
    $cls = if ($Big) { 'cross-big' } else { 'cross' }
    $title = if ($Big) { 'Admin de domaine' } else { 'Admin local' }
    return "<span class=""$cls"" title=""$title"">$([char]0x2717)</span>"
}

function Build-Html {
    param($Results, $Meta)

    $sorted = $Results | Sort-Object `
        @{ Expression = { $_.kind } }, `
        @{ Expression = { $_.host.ToLower() } }, `
        @{ Expression = { $_.path.ToLower() } }

    $rows = foreach ($s in $sorted) {
        $rowCls = 'data'
        if ($s.domain_admin -eq $true) { $rowCls += ' row-da' }
        elseif ($s.local_admin -eq $true) { $rowCls += ' row-la' }
        $priv = if ($s.local_admin -eq $true -or $s.domain_admin -eq $true) { '1' } else { '0' }
        $tcls = if ($s.account_type -eq 'domain') { 't-domain' } else { 't-local' }
        $tlabel = if ($s.account_type -eq 'domain') { 'domaine' } else { 'local' }
        $kbadge = if ($s.kind -eq 'service') {
            '<span class="badge k-svc">service</span>'
        }
        else { '<span class="badge k-task">tâche</span>' }

        if ($s.kind -eq 'task') {
            $logonBadge = if ($s.logon_type) { "<span class=""badge"">$(ConvertTo-HtmlText $s.logon_type)</span>" } else { '' }
            $rlBadge = if ($s.run_level -like 'High*') {
                '<span class="badge rl-high" title="Exécution élevée">élevé</span>'
            }
            elseif ($s.run_level) { '<span class="badge rl-low">limité</span>' } else { '' }
            $execc = ("$logonBadge $rlBadge").Trim()
            if (-not $execc) { $execc = '<span class="disp">&mdash;</span>' }
        }
        else { $execc = '<span class="disp">&mdash;</span>' }

        $la = Get-Mark $s.local_admin $false
        $da = Get-Mark $s.domain_admin $true
        $textRaw = ("{0} {1} {2} {3} {4} {5} {6} {7} {8}" -f `
                $s.kind, $s.host, $s.name, $s.label, $s.account, $s.detail, $s.logon_type, $s.run_level, $s.state).ToLower()
        $text = ConvertTo-HtmlText $textRaw
        @"
<tr class="$rowCls" data-kind="$($s.kind)" data-priv="$priv" data-text="$text">
<td>$kbadge</td>
<td>$(ConvertTo-HtmlText $s.host)</td>
<td><span class="svc">$(ConvertTo-HtmlText $s.name)</span><br><span class="disp">$(ConvertTo-HtmlText $s.label)</span></td>
<td>$(ConvertTo-HtmlText $s.state)</td>
<td><span class="acc">$(ConvertTo-HtmlText $s.account)</span> <span class="badge $tcls">$tlabel</span></td>
<td>$execc</td>
<td><span class="disp mono">$(ConvertTo-HtmlText $s.detail)</span></td>
<td class="ctr">$la</td>
<td class="ctr">$da</td>
</tr>
"@
    }
    if ($rows) {
        $rowsHtml = $rows -join "`n"
        $emptyHtml = '<tr id="emptyrow" style="display:none"><td colspan="9"></td></tr>'
    }
    else {
        $rowsHtml = ''
        $emptyHtml = '<tr id="emptyrow"><td colspan="9">Aucune ligne sous compte de domaine/local.</td></tr>'
    }

    $errHtml = ''
    if ($Meta.errors.Count) {
        $items = ($Meta.errors.GetEnumerator() | ForEach-Object {
                "<li><b>$(ConvertTo-HtmlText $_.Key)</b> : $(ConvertTo-HtmlText $_.Value)</li>"
            }) -join ''
        $errHtml = "<h2>Hôtes en erreur ($($Meta.errors.Count))</h2><ul class=""errors"">$items</ul>"
    }
    $warnHtml = ''
    if ($Meta.warnings.Count) {
        $items = ($Meta.warnings.GetEnumerator() | ForEach-Object {
                "<li><b>$(ConvertTo-HtmlText $_.Key)</b> : $(ConvertTo-HtmlText $_.Value)</li>"
            }) -join ''
        $warnHtml = "<h2>Avertissements ($($Meta.warnings.Count))</h2><ul class=""errors"">$items</ul>"
    }

    $cross = [char]0x2717
    $css = $script:Css
    $js = $script:Js
    return @"
<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Audit Windows — services &amp; tâches planifiées</title>
<style>$css</style></head>
<body>
  <h1>Audit Windows — services &amp; tâches sous compte de domaine ou local</h1>
  <div class="meta">Généré le $(ConvertTo-HtmlText $Meta.date) &middot; $($Meta.nb_hosts_ok) hôte(s) OK / $($Meta.nb_hosts_err) en erreur</div>
  <div class="cards">
    <div class="card"><div class="n">$($Meta.nb_services)</div><div class="l">services retenus</div></div>
    <div class="card"><div class="n" style="color:#6e40c9">$($Meta.nb_tasks)</div><div class="l">tâches retenues</div></div>
    <div class="card"><div class="n">$($Meta.nb_domain)</div><div class="l">comptes de domaine</div></div>
    <div class="card"><div class="n">$($Meta.nb_local)</div><div class="l">comptes locaux</div></div>
    <div class="card"><div class="n" style="color:#bc4c00">$($Meta.nb_high)</div><div class="l">RunLevel élevé</div></div>
    <div class="card"><div class="n" style="color:#bf8700">$($Meta.nb_la)</div><div class="l">admin local $cross</div></div>
    <div class="card"><div class="n" style="color:#cf222e">$($Meta.nb_da)</div><div class="l">admin domaine $cross</div></div>
  </div>
  <div class="controls">
    <div class="btns">
      <button class="fbtn active" data-kind="all">Tout ($($Meta.nb_rows))</button>
      <button class="fbtn" data-kind="service">Services ($($Meta.nb_services))</button>
      <button class="fbtn" data-kind="task">Tâches ($($Meta.nb_tasks))</button>
    </div>
    <input type="text" id="search" placeholder="filtrer (machine, compte, action, chemin…)">
    <label><input type="checkbox" id="privonly"> privilégiés uniquement ($cross)</label>
    <span class="shown"><b id="shown">$($Meta.nb_rows)</b> ligne(s) affichée(s)</span>
  </div>
  <table id="tbl">
    <thead><tr>
      <th>Type</th><th>Machine</th><th>Nom</th><th>État</th><th>Compte</th>
      <th>Exécution</th><th>Détail</th><th>Admin local</th><th>Admin domaine</th>
    </tr></thead>
    <tbody>
      $rowsHtml
      $emptyHtml
    </tbody>
  </table>
  $warnHtml
  $errHtml
  <div class="legend">
    <p><span class="cross">$cross</span> = membre direct du groupe <i>Administrateurs</i> local
       &nbsp;&middot;&nbsp;
       <span class="cross-big">$cross</span> = admin de domaine (appartenance récursive)
       &nbsp;&middot;&nbsp;
       <span class="badge rl-high">élevé</span> = tâche RunLevel=Highest
       &nbsp;&middot;&nbsp;
       <span class="unknown">?</span> = indéterminé.</p>
    <p>Astuce : une tâche dont l'« Exécution » indique <i>Password</i> stocke un mot de passe côté LSA secrets ;
       combiné à un compte privilégié, c'est un vecteur d'élévation classique.</p>
  </div>
  <script>$js</script>
</body></html>
"@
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
    $meta = @{
        date         = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        errors       = $errors
        warnings     = $warnings
        nb_hosts_ok  = $targets.Count - $errors.Count
        nb_hosts_err = $errors.Count
        nb_rows      = $allResults.Count
        nb_services  = @($allResults | Where-Object { $_.kind -eq 'service' }).Count
        nb_tasks     = @($allResults | Where-Object { $_.kind -eq 'task' }).Count
        nb_domain    = @($allResults | Where-Object { $_.account_type -eq 'domain' }).Count
        nb_local     = @($allResults | Where-Object { $_.account_type -eq 'local' }).Count
        nb_high      = @($allResults | Where-Object { $_.kind -eq 'task' -and $_.run_level -like 'High*' }).Count
        nb_la        = @($allResults | Where-Object { $_.local_admin -eq $true }).Count
        nb_da        = @($allResults | Where-Object { $_.domain_admin -eq $true }).Count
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

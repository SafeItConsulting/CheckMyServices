<#
.SYNOPSIS
    Énumération des TÂCHES PLANIFIÉES Windows à distance (CIM/Get-ScheduledTask).
    Équivalent PowerShell de taskenum.py.

.DESCRIPTION
    Identifie les tâches planifiées s'exécutant sous un compte de DOMAINE ou un
    compte LOCAL (hors comptes système / groupes intégrés), et qualifie le
    privilège du compte :
        - admin local de la machine          -> croix      (✗)
        - admin de domaine (récursif via AD)  -> grosse croix (✘)

    Particulièrement utile pour repérer les tâches avec LogonType=Password (mot de
    passe stocké) et/ou RunLevel=Highest, sous un compte privilégié.

    Sortie : console + CSV (optionnel) + rapport HTML (optionnel).

    Aucune dépendance externe : Get-ScheduledTask (CIM) + System.DirectoryServices.

.EXAMPLE
    .\taskenum.ps1 -Username USER -Password PASS -Domain corp.local -List servers.txt -Html rapport.html

.EXAMPLE
    .\taskenum.ps1 -Username USER -Password PASS -Domain corp.local -FromDomain -ServersOnly -Html rapport.html

.NOTES
    Trois modes de ciblage mutuellement exclusifs : -Target, -List, -FromDomain.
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

    [switch]$ServersOnly,
    [switch]$IncludeDisabled,

    [string]$Output,
    [Alias('Html')][string]$HtmlOut,
    [switch]$NoLdap,
    [ValidateSet('Dcom', 'Wsman')][string]$Protocol = 'Dcom',
    [int]$TimeoutSec = 10
)

$ErrorActionPreference = 'Stop'

# --------------------------------------------------------------------------- #
#  Constantes
# --------------------------------------------------------------------------- #

$script:SystemAccounts = @(
    '', 'localsystem', '.\localsystem',
    'nt authority\system', 'nt authority\localservice', 'nt authority\networkservice',
    'nt authority\local service', 'nt authority\network service'
)
$script:SystemPrefixes = @('nt service\', 'nt authority\', 'nt virtual machine\')

# Principaux supplémentaires à ignorer pour les tâches (noms nus + groupes intégrés).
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

# Groupes privilégiés identifiés par RID bien connu (indépendant de la langue).
$script:PrivilegedRids = @(512, 519, 518)
$script:BuiltinAdminsSid = 'S-1-5-32-544'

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
#  CIM : tâches planifiées + admins locaux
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
#  Génération HTML
# --------------------------------------------------------------------------- #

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

    $sorted = $Results | Sort-Object @{ Expression = { $_.host.ToLower() } }, @{ Expression = { $_.task.ToLower() } }
    $rows = foreach ($s in $sorted) {
        $rowCls = if ($s.domain_admin -eq $true) { 'row-da' } elseif ($s.local_admin -eq $true) { 'row-la' } else { '' }
        $tcls = if ($s.account_type -eq 'domain') { 't-domain' } else { 't-local' }
        $tlabel = if ($s.account_type -eq 'domain') { 'domaine' } else { 'local' }
        $logonBadge = if ($s.logon_type) { "<span class=""badge"">$(ConvertTo-HtmlText $s.logon_type)</span>" } else { '' }
        $rlBadge = if ($s.run_level -like 'High*') {
            '<span class="badge rl-high" title="Exécution élevée">élevé</span>'
        }
        elseif ($s.run_level) { '<span class="badge rl-low">limité</span>' } else { '' }
        $la = Get-Mark $s.local_admin $false
        $da = Get-Mark $s.domain_admin $true
        @"
<tr class="$rowCls">
<td>$(ConvertTo-HtmlText $s.host)</td>
<td><span class="svc">$(ConvertTo-HtmlText $s.name)</span><br><span class="disp">$(ConvertTo-HtmlText $s.folder)</span></td>
<td>$(ConvertTo-HtmlText $s.state)</td>
<td><span class="acc">$(ConvertTo-HtmlText $s.account)</span> <span class="badge $tcls">$tlabel</span></td>
<td>$logonBadge $rlBadge</td>
<td><span class="disp mono">$(ConvertTo-HtmlText $s.action)</span></td>
<td class="ctr">$la</td>
<td class="ctr">$da</td>
</tr>
"@
    }
    $rowsHtml = if ($rows) { $rows -join "`n" } else { '<tr><td colspan="8">Aucune tâche sous compte de domaine/local trouvée.</td></tr>' }

    $errHtml = ''
    if ($Meta.errors.Count) {
        $items = ($Meta.errors.GetEnumerator() | ForEach-Object {
                "<li><b>$(ConvertTo-HtmlText $_.Key)</b> : $(ConvertTo-HtmlText $_.Value)</li>"
            }) -join ''
        $errHtml = "<h2>Hôtes en erreur ($($Meta.errors.Count))</h2><ul class=""errors"">$items</ul>"
    }

    $cross = [char]0x2717
    return @"
<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Audit tâches planifiées — comptes d'exécution</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1b1f23; background:#f6f8fa; }
  h1 { font-size: 20px; }
  .meta { color:#555; font-size: 13px; margin-bottom: 16px; }
  .cards { display:flex; gap:12px; flex-wrap:wrap; margin: 12px 0 20px; }
  .card { background:#fff; border:1px solid #e1e4e8; border-radius:8px; padding:10px 16px; }
  .card .n { font-size:22px; font-weight:700; }
  .card .l { font-size:12px; color:#666; }
  table { border-collapse: collapse; width:100%; background:#fff; border:1px solid #e1e4e8; border-radius:8px; overflow:hidden; }
  th, td { padding:8px 10px; text-align:left; border-bottom:1px solid #eee; font-size:13px; vertical-align:top; }
  th { background:#24292e; color:#fff; position:sticky; top:0; }
  td.ctr { text-align:center; }
  .svc { font-weight:600; }
  .disp { color:#777; font-size:11px; }
  .mono { font-family: Consolas, monospace; }
  .acc { font-family: Consolas, monospace; }
  .badge { font-size:10px; padding:1px 6px; border-radius:10px; background:#eee; color:#555; }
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
  <h1>Audit des tâches planifiées — tâches exécutées par un compte de domaine ou local</h1>
  <div class="meta">Généré le $(ConvertTo-HtmlText $Meta.date) &middot; $($Meta.nb_hosts_ok) hôte(s) OK / $($Meta.nb_hosts_err) en erreur</div>
  <div class="cards">
    <div class="card"><div class="n">$($Meta.nb_rows)</div><div class="l">tâches retenues</div></div>
    <div class="card"><div class="n">$($Meta.nb_domain)</div><div class="l">comptes de domaine</div></div>
    <div class="card"><div class="n">$($Meta.nb_local)</div><div class="l">comptes locaux</div></div>
    <div class="card"><div class="n" style="color:#bc4c00">$($Meta.nb_high)</div><div class="l">RunLevel élevé</div></div>
    <div class="card"><div class="n" style="color:#bf8700">$($Meta.nb_la)</div><div class="l">admin local $cross</div></div>
    <div class="card"><div class="n" style="color:#cf222e">$($Meta.nb_da)</div><div class="l">admin domaine $cross</div></div>
  </div>
  <table>
    <thead><tr>
      <th>Machine</th><th>Tâche</th><th>État</th><th>Compte</th>
      <th>Exécution</th><th>Action</th><th>Admin local</th><th>Admin domaine</th>
    </tr></thead>
    <tbody>
      $rowsHtml
    </tbody>
  </table>
  $errHtml
  <div class="legend">
    <p><span class="cross">$cross</span> = membre direct du groupe <i>Administrateurs</i> local
       &nbsp;&middot;&nbsp;
       <span class="cross-big">$cross</span> = admin de domaine (appartenance récursive)
       &nbsp;&middot;&nbsp;
       <span class="badge rl-high">élevé</span> = RunLevel=Highest
       &nbsp;&middot;&nbsp;
       <span class="unknown">?</span> = indéterminé.</p>
    <p>Astuce : une tâche dont l'« Exécution » indique <i>Password</i> stocke un mot de passe en clair côté LSA secrets ;
       combiné à un compte privilégié, c'est un vecteur d'élévation classique.</p>
  </div>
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

Write-Host "[*] $($targets.Count) hôte(s) à scanner`n"

$allResults = New-Object System.Collections.ArrayList
$errors = @{}
$hostHasDaGroup = @{}

foreach ($h in $targets) {
    $cim = $null
    try { $cim = New-HostCimSession $h }
    catch { $errors[$h] = $_.Exception.Message; Write-Host "[!] $h : $($_.Exception.Message)"; continue }

    try {
        $tasks = Get-TaskEnum $cim
    }
    catch {
        $errors[$h] = $_.Exception.Message
        Write-Host "[!] $h : $($_.Exception.Message)"
        Remove-CimSession $cim -ErrorAction SilentlyContinue
        continue
    }

    $relevant = New-Object System.Collections.ArrayList
    foreach ($t in $tasks) {
        $acc = Resolve-Principal $t.account
        if (Test-IgnoredPrincipal $acc) { continue }
        $kind = Get-AccountType $acc $h
        if ($kind -eq 'system') { continue }
        [void]$relevant.Add([pscustomobject]@{
                host               = $h
                task               = $t.task
                folder             = $t.folder
                name               = $t.name
                state              = $t.state
                account            = $acc
                account_type       = $kind
                logon_type         = $t.logon_type
                run_level          = $t.run_level
                action             = $t.action
                local_admin_direct = $false
                samr_ok            = $true
                local_admin        = $null
                domain_admin       = $null
            })
    }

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

    Write-Host "[+] $h : $($relevant.Count) tâche(s) sous compte domaine/local"
    foreach ($s in $relevant) {
        Write-Host ("    -> {0,-30} [{1,-8}] {2}  ({3}/{4})" -f $s.name, $s.state, $s.account, $s.logon_type, $s.run_level)
    }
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
        Select-Object host, task, name, state, account, account_type, logon_type, run_level, local_admin, domain_admin, action |
        Export-Csv -LiteralPath $Output -NoTypeInformation -Encoding UTF8
    Write-Host "`n[*] CSV écrit dans $Output"
}

# --- Export HTML ---
if ($HtmlOut) {
    $meta = @{
        date         = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        errors       = $errors
        nb_hosts_ok  = $targets.Count - $errors.Count
        nb_hosts_err = $errors.Count
        nb_rows      = $allResults.Count
        nb_domain    = @($allResults | Where-Object { $_.account_type -eq 'domain' }).Count
        nb_local     = @($allResults | Where-Object { $_.account_type -eq 'local' }).Count
        nb_high      = @($allResults | Where-Object { $_.run_level -like 'High*' }).Count
        nb_la        = @($allResults | Where-Object { $_.local_admin -eq $true }).Count
        nb_da        = @($allResults | Where-Object { $_.domain_admin -eq $true }).Count
    }
    (Build-Html $allResults $meta) | Out-File -LiteralPath $HtmlOut -Encoding UTF8
    Write-Host "[*] HTML écrit dans $HtmlOut"
}

# --- Récap ---
Write-Host "`n=== Récapitulatif ==="
Write-Host "  Hôtes OK     : $($targets.Count - $errors.Count)"
Write-Host "  Hôtes en err : $($errors.Count)"
Write-Host "  Tâches retenues (domaine/local) : $($allResults.Count)"
Write-Host "  RunLevel élevé      : $(@($allResults | Where-Object { $_.run_level -like 'High*' }).Count)"
Write-Host "  Admins locaux  : $(@($allResults | Where-Object { $_.local_admin -eq $true }).Count)"
Write-Host "  Admins domaine : $(@($allResults | Where-Object { $_.domain_admin -eq $true }).Count)"

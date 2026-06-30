#!/usr/bin/env python3
"""
Énumération des services Windows via RPC (SMB/MS-SCMR) sur une liste de serveurs.
Identifie les services tournant sous un compte de DOMAINE ou un compte LOCAL
(hors comptes système par défaut), et qualifie le privilège du compte :
    - admin local   de la machine        -> croix      (✗)
    - admin de domaine (récursif via AD)  -> grosse croix (✘)

Sortie : console + CSV (optionnel) + rapport HTML (optionnel).

Dépendance : impacket
    pip install impacket

Usage :
    python rpcenum.py -u USER -p PASS -d corp.local -L servers.txt --html rapport.html
    python rpcenum.py -u USER -H :NTHASH -d corp.local -t srv01.corp.local --html rapport.html
    python rpcenum.py -u USER -p PASS -d corp.local -L servers.txt --dc-ip 10.0.0.1 -o out.csv
    python rpcenum.py -u USER -p PASS -d corp.local --from-domain --html rapport.html
    python rpcenum.py -u USER -p PASS -d corp.local --from-domain --servers-only --dc-ip 10.0.0.1

Trois modes de ciblage (mutuellement exclusifs) :
    -t / --target       : un seul hôte
    -L / --list         : un fichier hostname/IP par ligne
    --from-domain       : énumère automatiquement les machines via LDAP (nécessite -d)

Notes / limites :
    - La détection "admin local" repose sur l'appartenance DIRECTE au groupe
      Administrateurs local (alias builtin RID 544) lue en SAMR. Les groupes de
      domaine imbriqués dans ce groupe ne sont pas dépliés côté local, SAUF le cas
      classique où "Domain Admins" est membre du groupe : dans ce cas tout compte
      détecté admin de domaine est aussi marqué admin local.
    - La détection "admin de domaine" interroge un DC en LDAP avec la règle
      d'appartenance récursive (LDAP_MATCHING_RULE_IN_CHAIN) sur Domain Admins,
      Enterprise Admins, Schema Admins et Administrators (builtin). Si l'AD n'est
      pas joignable, la colonne affiche "?" (inconnu).
"""

import argparse
import csv
import struct
import sys
import socket
import html
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from impacket.dcerpc.v5 import transport, scmr, samr, lsat, lsad
    from impacket.dcerpc.v5.dtypes import NULL, MAXIMUM_ALLOWED
    from impacket.dcerpc.v5.rpcrt import DCERPCException
except ImportError:
    print("[!] impacket est requis : pip install impacket", file=sys.stderr)
    sys.exit(1)


# --------------------------------------------------------------------------- #
#  Constantes
# --------------------------------------------------------------------------- #

# Comptes "système" par défaut à toujours exclure (ni domaine, ni local "réel").
SYSTEM_ACCOUNTS = {
    "",
    "localsystem",
    ".\\localsystem",
    "nt authority\\system",
    "nt authority\\localservice",
    "nt authority\\networkservice",
    "nt authority\\local service",
    "nt authority\\network service",
}
# Préfixes de comptes virtuels / managés à exclure.
SYSTEM_PREFIXES = ("nt service\\", "nt authority\\", "nt virtual machine\\")

# Constantes MS-SCMR (winsvc.h)
SERVICE_WIN32_OWN_PROCESS   = 0x00000010
SERVICE_WIN32_SHARE_PROCESS = 0x00000020
SERVICE_WIN32               = SERVICE_WIN32_OWN_PROCESS | SERVICE_WIN32_SHARE_PROCESS
SERVICE_STATE_ALL           = 0x00000003
SERVICE_QUERY_CONFIG        = 0x00000001
SC_MANAGER_CONNECT          = 0x00000001
SC_MANAGER_ENUMERATE_SERVICE = 0x00000004

SERVICE_STATE = {
    1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING", 4: "RUNNING",
    5: "CONTINUE_PENDING", 6: "PAUSE_PENDING", 7: "PAUSED",
}

# RID du groupe local "Administrators" (alias builtin)
DOMAIN_ALIAS_RID_ADMINS = 0x00000220  # 544

# Groupes privilégiés du domaine, identifiés par RID bien connu (indépendant de la
# langue de l'AD). Domain Admins=512, Enterprise Admins=519, Schema Admins=518.
PRIVILEGED_RIDS = [512, 519, 518]
# Groupe "Administrators" builtin : SID absolu (S-1-5-32-544).
BUILTIN_ADMINS_SID = "S-1-5-32-544"

# Repli par nom (sAMAccountName) si la résolution par SID échoue. FR + EN, avec les
# deux variantes d'apostrophe pour « entreprise ».
PRIVILEGED_GROUP_NAMES = [
    "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
    "Admins du domaine", "Administrateurs de l'entreprise",
    "Administrateurs de l’entreprise", "Administrateurs du schéma",
    "Administrateurs",
]


# --------------------------------------------------------------------------- #
#  Classification des comptes
# --------------------------------------------------------------------------- #

def is_system_account(account: str) -> bool:
    if not account:
        return True
    acc = account.strip().lower()
    if acc in SYSTEM_ACCOUNTS:
        return True
    return acc.startswith(SYSTEM_PREFIXES)


def classify_account(account: str, host: str) -> str:
    """
    Retourne 'system', 'local' ou 'domain'.
    Heuristique : un compte est 'local' si son préfixe vaut '.', le nom court de la
    machine, ou s'il n'y a pas de domaine indiqué. Sinon 'domain'.
    """
    if is_system_account(account):
        return "system"
    acc = account.strip()
    low = acc.lower()
    host_short = host.split(".")[0].lower()
    if "\\" in low:
        domain_part = low.split("\\", 1)[0]
        if domain_part in (".", host_short, "builtin"):
            return "local"
        return "domain"
    if "@" in low:
        return "domain"
    # Nom nu sans domaine -> on considère local
    return "local"


def sam_account_name(account: str) -> str:
    """Extrait le sAMAccountName depuis DOMAIN\\user ou user@domain."""
    acc = account.strip()
    if "\\" in acc:
        return acc.split("\\", 1)[1]
    if "@" in acc:
        return acc.split("@", 1)[0]
    return acc


# --------------------------------------------------------------------------- #
#  Énumération des services (svcctl)
# --------------------------------------------------------------------------- #

def _make_transport(target, creds, pipe, timeout):
    string_binding = rf"ncacn_np:{target}[\pipe\{pipe}]"
    rpctransport = transport.DCERPCTransportFactory(string_binding)
    rpctransport.set_connect_timeout(timeout)
    if hasattr(rpctransport, "set_credentials"):
        rpctransport.set_credentials(
            creds["username"], creds["password"], creds["domain"],
            creds["lmhash"], creds["nthash"], creds["aeskey"],
        )
    if creds["kerberos"]:
        rpctransport.set_kerberos(True, creds.get("dc_ip") or None)
    return rpctransport


def enum_services(target, creds, timeout=10):
    """Se connecte à \\target\pipe\svcctl et énumère les services Win32."""
    results = []
    rpctransport = _make_transport(target, creds, "svcctl", timeout)
    dce = rpctransport.get_dce_rpc()
    dce.connect()
    dce.bind(scmr.MSRPC_UUID_SCMR)

    desired_access = SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE
    resp = scmr.hROpenSCManagerW(dce, NULL, NULL, desired_access)
    sc_handle = resp["lpScHandle"]

    try:
        resp = scmr.hREnumServicesStatusW(dce, sc_handle, SERVICE_WIN32, SERVICE_STATE_ALL)
        for svc in resp:
            svc_name = svc["lpServiceName"][:-1]
            display = svc["lpDisplayName"][:-1]
            state = SERVICE_STATE.get(svc["ServiceStatus"]["dwCurrentState"], "UNKNOWN")

            account = ""
            binary_path = ""
            try:
                h_svc = scmr.hROpenServiceW(
                    dce, sc_handle, svc_name + "\x00", SERVICE_QUERY_CONFIG
                )["lpServiceHandle"]
                cfg = scmr.hRQueryServiceConfigW(dce, h_svc)
                account = cfg["lpServiceConfig"]["lpServiceStartName"][:-1]
                binary_path = cfg["lpServiceConfig"]["lpBinaryPathName"][:-1]
                scmr.hRCloseServiceHandle(dce, h_svc)
            except DCERPCException:
                pass

            results.append({
                "host": target,
                "service": svc_name,
                "display_name": display,
                "state": state,
                "account": account,
                "binary_path": binary_path,
            })
    finally:
        scmr.hRCloseServiceHandle(dce, sc_handle)
        dce.disconnect()
    return results


# --------------------------------------------------------------------------- #
#  Admins locaux (SAMR + résolution LSA)
# --------------------------------------------------------------------------- #

def get_local_admins(target, creds, timeout=10):
    """
    Lit les membres directs du groupe Administrateurs local (alias builtin 544).
    Retourne (member_names_lower, has_domain_admins_group).
        member_names_lower : set de "domaine\\compte" en minuscules.
        has_domain_admins_group : True si "Domain Admins" est membre du groupe.
    Lève une exception si la lecture SAMR échoue.
    """
    # 1) SAMR : récupère les SID membres de l'alias 544.
    rpctransport = _make_transport(target, creds, "samr", timeout)
    dce = rpctransport.get_dce_rpc()
    dce.connect()
    dce.bind(samr.MSRPC_UUID_SAMR)

    member_sids = []
    try:
        server_handle = samr.hSamrConnect(dce)["ServerHandle"]
        builtin_sid = samr.hSamrLookupDomainInSamServer(dce, server_handle, "Builtin")["DomainId"]
        domain_handle = samr.hSamrOpenDomain(
            dce, server_handle, MAXIMUM_ALLOWED, builtin_sid
        )["DomainHandle"]
        alias_handle = samr.hSamrOpenAlias(
            dce, domain_handle, MAXIMUM_ALLOWED, DOMAIN_ALIAS_RID_ADMINS
        )["AliasHandle"]
        resp = samr.hSamrGetMembersInAlias(dce, alias_handle)
        for sid in resp["Members"]["Sids"]:
            member_sids.append(sid["SidPointer"].formatCanonical())
    finally:
        dce.disconnect()

    if not member_sids:
        return set(), False

    # 2) LSA : résout les SID en "domaine\\compte".
    names = lsa_lookup_sids(target, creds, member_sids, timeout)

    member_names = set()
    has_da = False
    for n in names:
        if not n:
            continue
        low = n.lower()
        member_names.add(low)
        if low.endswith("\\domain admins"):
            has_da = True
    return member_names, has_da


def lsa_lookup_sids(target, creds, sids, timeout=10):
    """Résout une liste de SID (canoniques) en 'DOMAINE\\compte' via LSARPC."""
    rpctransport = _make_transport(target, creds, "lsarpc", timeout)
    dce = rpctransport.get_dce_rpc()
    dce.connect()
    dce.bind(lsat.MSRPC_UUID_LSAT)

    names = []
    try:
        policy_handle = lsad.hLsarOpenPolicy2(dce, MAXIMUM_ALLOWED)["PolicyHandle"]
        try:
            resp = lsat.hLsarLookupSids(
                dce, policy_handle, sids, lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta
            )
        except DCERPCException as e:
            # STATUS_SOME_NOT_MAPPED : on récupère quand même le paquet partiel.
            if "STATUS_SOME_NOT_MAPPED" not in str(e) and "STATUS_NONE_MAPPED" not in str(e):
                raise
            resp = e.get_packet() if hasattr(e, "get_packet") else None
            if resp is None:
                return []

        domains = [d["Name"] for d in resp["ReferencedDomains"]["Domains"]]
        for entry in resp["TranslatedNames"]["Names"]:
            name = entry["Name"]
            idx = entry["DomainIndex"]
            if idx >= 0 and idx < len(domains) and domains[idx]:
                names.append(f"{domains[idx]}\\{name}")
            else:
                names.append(name)
    finally:
        dce.disconnect()
    return names


# --------------------------------------------------------------------------- #
#  Admins de domaine (LDAP récursif)
# --------------------------------------------------------------------------- #

class DomainAdminResolver:
    """Détermine si un sAMAccountName est admin de domaine (appartenance récursive)."""

    def __init__(self, creds):
        self.ok = False
        self.error = None
        self.cache = {}
        self.priv_dns = []
        dc = creds.get("dc_ip") or creds.get("domain")
        domain = creds.get("domain") or ""
        if not dc or not domain:
            self.error = "domaine/DC non fourni (-d / --dc-ip)"
            return
        self.base_dn = ",".join("DC=%s" % p for p in domain.split("."))
        try:
            from impacket.ldap import ldap as impacket_ldap, ldapasn1
            self._ldapasn1 = ldapasn1
            url = "ldap://%s" % dc
            self.conn = impacket_ldap.LDAPConnection(url, self.base_dn, dc)
            if creds["kerberos"]:
                self.conn.kerberosLogin(
                    creds["username"], creds["password"], creds["domain"],
                    creds["lmhash"], creds["nthash"], creds["aeskey"], kdcHost=dc,
                )
            else:
                self.conn.login(
                    creds["username"], creds["password"], creds["domain"],
                    creds["lmhash"], creds["nthash"],
                )
            self._load_privileged_dns()
            if self.priv_dns:
                self.ok = True
            else:
                self.error = "aucun groupe privilégié trouvé dans l'AD"
        except Exception as e:  # noqa: BLE001
            self.error = str(e)

    @staticmethod
    def _ldap_escape(value: str) -> str:
        out = []
        for ch in value:
            if ch in "\\*()\x00":
                out.append("\\%02x" % ord(ch))
            else:
                out.append(ch)
        return "".join(out)

    def _entries(self, resp):
        for item in resp:
            if isinstance(item, self._ldapasn1.SearchResultEntry):
                yield item

    @staticmethod
    def _sid_to_ldap_filter(sid_str: str) -> str:
        """Convertit un SID 'S-1-5-...' en valeur binaire échappée pour un filtre LDAP."""
        parts = sid_str.split("-")
        revision = int(parts[1])
        authority = int(parts[2])
        subauths = [int(p) for p in parts[3:]]
        data = struct.pack("B", revision) + struct.pack("B", len(subauths))
        data += struct.pack(">Q", authority)[2:]          # 6 octets big-endian
        for sa in subauths:
            data += struct.pack("<I", sa)                 # 4 octets little-endian
        return "".join("\\%02x" % b for b in data)

    @staticmethod
    def _raw_value(attr):
        v = attr["vals"][0]
        return v.asOctets() if hasattr(v, "asOctets") else bytes(v)

    def _domain_sid(self):
        """Récupère le SID du domaine (objet domainDNS)."""
        try:
            resp = self.conn.search(
                searchBase=self.base_dn, searchFilter="(objectClass=domainDNS)",
                attributes=["objectSid"],
            )
        except Exception:  # noqa: BLE001
            return None
        from impacket.ldap.ldaptypes import LDAP_SID
        for entry in self._entries(resp):
            for attr in entry["attributes"]:
                if str(attr["type"]).lower() == "objectsid":
                    return LDAP_SID(data=self._raw_value(attr)).formatCanonical()
        return None

    def _dn_by_sid(self, sid_str: str):
        flt = "(objectSid=%s)" % self._sid_to_ldap_filter(sid_str)
        try:
            resp = self.conn.search(
                searchBase=self.base_dn, searchFilter=flt, attributes=["distinguishedName"]
            )
        except Exception:  # noqa: BLE001
            return None
        for entry in self._entries(resp):
            dn = str(entry["objectName"])
            if dn:
                return dn
        return None

    def _load_privileged_dns(self):
        seen = set()

        def _add(dn):
            if dn and dn.lower() not in seen:
                seen.add(dn.lower())
                self.priv_dns.append(dn)

        # 1) Résolution par SID/RID (indépendante de la langue de l'AD).
        domain_sid = self._domain_sid()
        sids = []
        if domain_sid:
            sids += ["%s-%d" % (domain_sid, rid) for rid in PRIVILEGED_RIDS]
        sids.append(BUILTIN_ADMINS_SID)
        for sid in sids:
            _add(self._dn_by_sid(sid))

        # 2) Repli par nom (FR + EN) si rien n'a été trouvé par SID.
        if not self.priv_dns:
            for group in PRIVILEGED_GROUP_NAMES:
                flt = "(&(objectClass=group)(sAMAccountName=%s))" % self._ldap_escape(group)
                try:
                    resp = self.conn.search(
                        searchBase=self.base_dn, searchFilter=flt,
                        attributes=["distinguishedName"],
                    )
                except Exception:  # noqa: BLE001
                    continue
                for entry in self._entries(resp):
                    _add(str(entry["objectName"]))

    def is_domain_admin(self, account: str):
        """Retourne True / False, ou None si la résolution AD est indisponible."""
        if not self.ok:
            return None
        sam = sam_account_name(account)
        key = sam.lower()
        if key in self.cache:
            return self.cache[key]

        chain = "".join(
            "(memberOf:1.2.840.113556.1.4.1941:=%s)" % self._ldap_escape(dn)
            for dn in self.priv_dns
        )
        flt = "(&(sAMAccountName=%s)(|%s))" % (self._ldap_escape(sam), chain)
        try:
            resp = self.conn.search(
                searchBase=self.base_dn, searchFilter=flt, attributes=["sAMAccountName"]
            )
            result = any(True for _ in self._entries(resp))
        except Exception:  # noqa: BLE001
            result = None
        self.cache[key] = result
        return result


# --------------------------------------------------------------------------- #
#  Récupération des machines du domaine (LDAP)
# --------------------------------------------------------------------------- #

def get_domain_computers(creds, enabled_only=True, servers_only=False):
    """
    Liste les objets 'computer' du domaine via LDAP et retourne leurs noms.
    Préfère le dNSHostName (FQDN), retombe sur le nom court sinon.
    Retourne (hostnames, error). error est None si OK.
    """
    dc = creds.get("dc_ip") or creds.get("domain")
    domain = creds.get("domain") or ""
    if not dc or not domain:
        return [], "domaine/DC non fourni (-d requis, --dc-ip optionnel)"
    base_dn = ",".join("DC=%s" % p for p in domain.split("."))
    try:
        from impacket.ldap import ldap as impacket_ldap, ldapasn1
        conn = impacket_ldap.LDAPConnection("ldap://%s" % dc, base_dn, dc)
        if creds["kerberos"]:
            conn.kerberosLogin(
                creds["username"], creds["password"], creds["domain"],
                creds["lmhash"], creds["nthash"], creds["aeskey"], kdcHost=dc,
            )
        else:
            conn.login(
                creds["username"], creds["password"], creds["domain"],
                creds["lmhash"], creds["nthash"],
            )
    except Exception as e:  # noqa: BLE001
        return [], str(e)

    # Filtre LDAP : objets machine, désactivés exclus par défaut, OS serveur optionnel.
    parts = ["(objectCategory=computer)"]
    if enabled_only:
        # exclut ACCOUNTDISABLE (bit 0x2 de userAccountControl)
        parts.append("(!(userAccountControl:1.2.840.113556.1.4.803:=2))")
    if servers_only:
        parts.append("(operatingSystem=*server*)")
    flt = "(&%s)" % "".join(parts)

    hosts = []
    try:
        resp = conn.search(
            searchBase=base_dn, searchFilter=flt,
            attributes=["dNSHostName", "name"],
        )
        for item in resp:
            if not isinstance(item, ldapasn1.SearchResultEntry):
                continue
            dnsname, shortname = "", ""
            for attr in item["attributes"]:
                t = str(attr["type"])
                if not attr["vals"]:
                    continue
                if t == "dNSHostName":
                    dnsname = str(attr["vals"][0])
                elif t == "name":
                    shortname = str(attr["vals"][0])
            host = (dnsname or shortname).strip()
            if host:
                hosts.append(host)
    except Exception as e:  # noqa: BLE001
        return [], str(e)
    return sorted(set(hosts), key=str.lower), None


# --------------------------------------------------------------------------- #
#  Traitement par hôte
# --------------------------------------------------------------------------- #

def process_host(host, creds, timeout):
    """Énumère les services + admins locaux d'un hôte. Filtre les comptes pertinents."""
    socket.setdefaulttimeout(timeout)
    try:
        services = enum_services(host, creds, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return host, [], None, False, str(e), None

    # Ne garde que les services sous compte de domaine ou local (hors système).
    relevant = []
    for s in services:
        kind = classify_account(s["account"], host)
        if kind == "system":
            continue
        s["account_type"] = kind
        relevant.append(s)

    # Admins locaux (best-effort).
    local_admins, has_da_group, samr_err = set(), False, None
    if relevant:
        try:
            local_admins, has_da_group = get_local_admins(host, creds, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            samr_err = str(e)

    for s in relevant:
        s["local_admin_direct"] = s["account"].strip().lower() in local_admins
        s["samr_ok"] = samr_err is None

    return host, relevant, local_admins, has_da_group, None, samr_err


# --------------------------------------------------------------------------- #
#  Génération HTML
# --------------------------------------------------------------------------- #

def build_html(results, meta):
    e = html.escape

    def yes_no(val, big=False):
        if val is None:
            return '<span class="unknown" title="indéterminé">?</span>'
        if not val:
            return '<span class="no"></span>'
        cls = "cross-big" if big else "cross"
        title = "Admin de domaine" if big else "Admin local"
        return f'<span class="{cls}" title="{title}">✗</span>'

    rows = []
    for s in sorted(results, key=lambda r: (r["host"].lower(), r["service"].lower())):
        row_cls = []
        if s.get("domain_admin"):
            row_cls.append("row-da")
        elif s.get("local_admin"):
            row_cls.append("row-la")
        rows.append(
            '<tr class="{cls}">'
            '<td>{host}</td>'
            '<td><span class="svc">{svc}</span><br><span class="disp">{disp}</span></td>'
            '<td>{state}</td>'
            '<td><span class="acc">{acc}</span> <span class="badge {tcls}">{tlabel}</span></td>'
            '<td class="ctr">{la}</td>'
            '<td class="ctr">{da}</td>'
            '</tr>'.format(
                cls=" ".join(row_cls),
                host=e(s["host"]),
                svc=e(s["service"]),
                disp=e(s.get("display_name", "")),
                state=e(s.get("state", "")),
                acc=e(s["account"]),
                tcls="t-domain" if s["account_type"] == "domain" else "t-local",
                tlabel="domaine" if s["account_type"] == "domain" else "local",
                la=yes_no(s.get("local_admin")),
                da=yes_no(s.get("domain_admin"), big=True),
            )
        )

    err_html = ""
    if meta["errors"]:
        items = "".join(f"<li><b>{e(h)}</b> : {e(msg)}</li>" for h, msg in meta["errors"].items())
        err_html = f'<h2>Hôtes en erreur ({len(meta["errors"])})</h2><ul class="errors">{items}</ul>'

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>Audit services — comptes de service</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1b1f23; background:#f6f8fa; }}
  h1 {{ font-size: 20px; }}
  .meta {{ color:#555; font-size: 13px; margin-bottom: 16px; }}
  .cards {{ display:flex; gap:12px; flex-wrap:wrap; margin: 12px 0 20px; }}
  .card {{ background:#fff; border:1px solid #e1e4e8; border-radius:8px; padding:10px 16px; }}
  .card .n {{ font-size:22px; font-weight:700; }}
  .card .l {{ font-size:12px; color:#666; }}
  table {{ border-collapse: collapse; width:100%; background:#fff; border:1px solid #e1e4e8; border-radius:8px; overflow:hidden; }}
  th, td {{ padding:8px 10px; text-align:left; border-bottom:1px solid #eee; font-size:13px; vertical-align:top; }}
  th {{ background:#24292e; color:#fff; position:sticky; top:0; }}
  td.ctr {{ text-align:center; }}
  .svc {{ font-weight:600; }}
  .disp {{ color:#777; font-size:11px; }}
  .acc {{ font-family: Consolas, monospace; }}
  .badge {{ font-size:10px; padding:1px 6px; border-radius:10px; }}
  .t-domain {{ background:#ddf4ff; color:#0969da; }}
  .t-local  {{ background:#eee; color:#555; }}
  .cross {{ color:#bf8700; font-weight:700; font-size:16px; }}
  .cross-big {{ color:#cf222e; font-weight:900; font-size:24px; }}
  .unknown {{ color:#999; }}
  .row-la {{ background:#fff8e6; }}
  .row-da {{ background:#ffe9e6; }}
  .errors li {{ color:#cf222e; font-size:13px; }}
  .legend {{ margin-top:18px; font-size:12px; color:#444; }}
</style></head>
<body>
  <h1>Audit des comptes de service — services lancés par un compte de domaine ou local</h1>
  <div class="meta">Généré le {e(meta['date'])} &middot; {meta['nb_hosts_ok']} hôte(s) OK / {meta['nb_hosts_err']} en erreur</div>
  <div class="cards">
    <div class="card"><div class="n">{meta['nb_rows']}</div><div class="l">services retenus</div></div>
    <div class="card"><div class="n">{meta['nb_domain']}</div><div class="l">comptes de domaine</div></div>
    <div class="card"><div class="n">{meta['nb_local']}</div><div class="l">comptes locaux</div></div>
    <div class="card"><div class="n" style="color:#bf8700">{meta['nb_la']}</div><div class="l">admin local ✗</div></div>
    <div class="card"><div class="n" style="color:#cf222e">{meta['nb_da']}</div><div class="l">admin domaine ✘</div></div>
  </div>
  <table>
    <thead><tr>
      <th>Machine</th><th>Service</th><th>État</th><th>Compte</th>
      <th>Admin local</th><th>Admin domaine</th>
    </tr></thead>
    <tbody>
      {''.join(rows) if rows else '<tr><td colspan="6">Aucun service sous compte de domaine/local trouvé.</td></tr>'}
    </tbody>
  </table>
  {err_html}
  <div class="legend">
    <p><span class="cross">✗</span> = membre direct du groupe <i>Administrateurs</i> local de la machine
       &nbsp;&middot;&nbsp;
       <span class="cross-big">✗</span> = admin de domaine (appartenance récursive à Domain/Enterprise/Schema Admins ou Administrators)
       &nbsp;&middot;&nbsp;
       <span class="unknown">?</span> = indéterminé (AD/SAMR non interrogeable).</p>
    <p>Limite : les groupes de domaine imbriqués dans le groupe Administrateurs local ne sont pas dépliés,
       hormis « Domain Admins » (promotion automatique des admins de domaine en admins locaux quand ce groupe est présent).</p>
  </div>
</body></html>"""


# --------------------------------------------------------------------------- #
#  Main
# --------------------------------------------------------------------------- #

def main():
    parser = argparse.ArgumentParser(
        description="Énumère les services Windows via RPC et qualifie le privilège du compte de service."
    )
    parser.add_argument("-u", "--username", required=True, help="Nom d'utilisateur")
    parser.add_argument("-p", "--password", help="Mot de passe")
    parser.add_argument("-d", "--domain", default="", help="Domaine (ex: corp.local)")
    parser.add_argument("-H", "--hashes", help="Hash NTLM au format LM:NT ou :NT")
    parser.add_argument("--aes-key", help="Clé AES Kerberos (128/256)")
    parser.add_argument("-k", "--kerberos", action="store_true", help="Utiliser Kerberos")
    parser.add_argument("--dc-ip", help="IP/host d'un DC pour les requêtes LDAP (défaut: le domaine)")

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-t", "--target", help="Un seul hôte (hostname ou IP)")
    group.add_argument("-L", "--list", help="Fichier avec un hôte par ligne")
    group.add_argument("--from-domain", action="store_true",
                       help="Liste automatiquement les machines du domaine via LDAP (nécessite -d)")

    parser.add_argument("--servers-only", action="store_true",
                        help="Avec --from-domain : ne garder que les OS de type serveur")
    parser.add_argument("--include-disabled", action="store_true",
                        help="Avec --from-domain : inclure les comptes machine désactivés")

    parser.add_argument("-o", "--output", help="Fichier CSV de sortie")
    parser.add_argument("--html", dest="html_out", help="Fichier HTML de sortie")
    parser.add_argument("--no-ldap", action="store_true",
                        help="Désactive la détection admin de domaine (LDAP)")
    parser.add_argument("--threads", type=int, default=10, help="Nombre de threads (défaut 10)")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout réseau en secondes")

    args = parser.parse_args()

    lmhash, nthash = "", ""
    if args.hashes:
        if ":" in args.hashes:
            lmhash, nthash = args.hashes.split(":", 1)
        else:
            nthash = args.hashes

    creds = {
        "username": args.username,
        "password": args.password or "",
        "domain": args.domain or "",
        "lmhash": lmhash,
        "nthash": nthash,
        "aeskey": args.aes_key or "",
        "kerberos": args.kerberos,
        "dc_ip": args.dc_ip or "",
    }

    if args.target:
        targets = [args.target.strip()]
    elif args.list:
        with open(args.list, "r", encoding="utf-8") as f:
            targets = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    else:  # --from-domain
        print("[*] Récupération des machines du domaine via LDAP...")
        targets, derr = get_domain_computers(
            creds,
            enabled_only=not args.include_disabled,
            servers_only=args.servers_only,
        )
        if derr:
            print(f"[!] Impossible de lister les machines du domaine : {derr}", file=sys.stderr)
            sys.exit(1)
        if not targets:
            print("[!] Aucune machine trouvée dans le domaine.", file=sys.stderr)
            sys.exit(1)
        print(f"[*] {len(targets)} machine(s) récupérée(s) depuis le domaine")

    print(f"[*] {len(targets)} hôte(s) à scanner avec {args.threads} thread(s)\n")

    all_results = []
    errors = {}
    host_has_da_group = {}

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {pool.submit(process_host, h, creds, args.timeout): h for h in targets}
        for fut in as_completed(futures):
            host, services, _admins, has_da_group, err, samr_err = fut.result()
            if err:
                errors[host] = err
                print(f"[!] {host} : {err}")
                continue
            host_has_da_group[host] = has_da_group
            all_results.extend(services)
            print(f"[+] {host} : {len(services)} service(s) sous compte domaine/local")
            if samr_err:
                print(f"    [!] admin local indéterminé (?) : lecture SAMR/LSA refusée -> {samr_err}")
            for s in services:
                print(f"    -> {s['service']:30s} [{s['state']:8s}] {s['account']}")

    # --- Détection admin de domaine (LDAP, une seule connexion, avec cache) ---
    resolver = None
    if not args.no_ldap:
        resolver = DomainAdminResolver(creds)
        if not resolver.ok:
            print(f"\n[!] Détection admin de domaine indisponible : {resolver.error}")

    for s in all_results:
        # Admin de domaine
        if s["account_type"] == "domain" and resolver and resolver.ok:
            s["domain_admin"] = resolver.is_domain_admin(s["account"])
        else:
            s["domain_admin"] = False if s["account_type"] == "local" else None
        # Admin local : direct, OU admin de domaine si Domain Admins ∈ Administrateurs local
        la = s.get("local_admin_direct", False)
        if s.get("domain_admin") and host_has_da_group.get(s["host"]):
            la = True
        if not s.get("samr_ok", True) and not la:
            la = None  # SAMR indisponible -> indéterminé
        s["local_admin"] = la

    # --- Export CSV ---
    if args.output and all_results:
        fields = ["host", "service", "display_name", "state", "account", "account_type",
                  "local_admin", "domain_admin", "binary_path"]
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(all_results)
        print(f"\n[*] CSV écrit dans {args.output}")

    # --- Export HTML ---
    if args.html_out:
        meta = {
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "errors": errors,
            "nb_hosts_ok": len(targets) - len(errors),
            "nb_hosts_err": len(errors),
            "nb_rows": len(all_results),
            "nb_domain": sum(1 for s in all_results if s["account_type"] == "domain"),
            "nb_local": sum(1 for s in all_results if s["account_type"] == "local"),
            "nb_la": sum(1 for s in all_results if s.get("local_admin")),
            "nb_da": sum(1 for s in all_results if s.get("domain_admin")),
        }
        with open(args.html_out, "w", encoding="utf-8") as f:
            f.write(build_html(all_results, meta))
        print(f"[*] HTML écrit dans {args.html_out}")

    # --- Récap ---
    print("\n=== Récapitulatif ===")
    print(f"  Hôtes OK     : {len(targets) - len(errors)}")
    print(f"  Hôtes en err : {len(errors)}")
    print(f"  Services retenus (domaine/local) : {len(all_results)}")
    print(f"  Admins locaux  (✗)  : {sum(1 for s in all_results if s.get('local_admin'))}")
    print(f"  Admins domaine (✘)  : {sum(1 for s in all_results if s.get('domain_admin'))}")


if __name__ == "__main__":
    main()

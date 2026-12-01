#!/usr/bin/env python3
"""
Audit Windows à distance via RPC : SERVICES (MS-SCMR) et/ou TÂCHES PLANIFIÉES
(MS-TSCH) sur une liste de serveurs.

Identifie les services / tâches s'exécutant sous un compte de DOMAINE ou un compte
LOCAL (hors comptes système / groupes intégrés), et qualifie le privilège du compte :
    - admin local   de la machine        -> croix        (✗)
    - admin de domaine (récursif via AD)  -> grosse croix (✘)

Par défaut, les DEUX sont audités. Restreindre avec --service-only ou --task-only.

Sortie : console + CSV (optionnel) + rapport HTML INTERACTIF (optionnel)
         (filtres Tout / Services / Tâches, recherche live, « privilégiés uniquement »).

Dépendance : impacket
    pip install impacket

Usage :
    python winaudit.py -u USER -p PASS -d corp.local -L servers.txt --html rapport.html
    python winaudit.py -u USER -H :NTHASH -d corp.local -t srv01.corp.local --task-only
    python winaudit.py -u USER -p PASS -d corp.local --from-domain --servers-only -o out.csv

Trois modes de ciblage (mutuellement exclusifs) :
    -t / --target       : un seul hôte
    -L / --list         : un fichier hostname/IP par ligne
    --from-domain       : énumère automatiquement les machines via LDAP (nécessite -d)

Deux portées (mutuellement exclusives, défaut = les deux) :
    --service-only      : n'auditer que les services
    --task-only         : n'auditer que les tâches planifiées
"""

import argparse
import csv
import json
import struct
import sys
import socket
import xml.etree.ElementTree as ET
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from impacket.dcerpc.v5 import transport, scmr, tsch, samr, lsat, lsad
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
    "", "localsystem", ".\\localsystem",
    "nt authority\\system", "nt authority\\localservice", "nt authority\\networkservice",
    "nt authority\\local service", "nt authority\\network service",
}
SYSTEM_PREFIXES = ("nt service\\", "nt authority\\", "nt virtual machine\\")

# Principaux supplémentaires à ignorer pour les tâches (noms nus + groupes intégrés).
IGNORE_NAMES = {
    "system", "local service", "network service",
    "users", "administrators", "authenticated users", "everyone",
    "interactive", "service", "batch", "this organization",
    "builtin\\users", "builtin\\administrators",
}
# SID bien connus à ignorer (système / groupes globaux).
IGNORE_SIDS = {
    "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-11", "S-1-1-0",
    "S-1-5-2", "S-1-5-3", "S-1-5-4", "S-1-5-6", "S-1-5-7", "S-1-5-9",
}
WELLKNOWN_SIDS = {
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
}

# MS-SCMR (winsvc.h)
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

# MS-TSCH
TASK_ENUM_HIDDEN = 1
TASK_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"
TASK_STATE = {0: "UNKNOWN", 1: "DISABLED", 2: "QUEUED", 3: "READY", 4: "RUNNING"}

# RID du groupe local "Administrators" (alias builtin)
DOMAIN_ALIAS_RID_ADMINS = 0x00000220  # 544

# Groupes privilégiés identifiés par RID bien connu (indépendant de la langue).
PRIVILEGED_RIDS = [512, 519, 518]   # Domain / Enterprise / Schema Admins
BUILTIN_ADMINS_SID = "S-1-5-32-544"  # Administrators (builtin)
PRIVILEGED_GROUP_NAMES = [
    "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
    "Admins du domaine", "Administrateurs de l'entreprise",
    "Administrateurs de l’entreprise", "Administrateurs du schéma",
    "Administrateurs",
]


# --------------------------------------------------------------------------- #
#  Classification des comptes
# --------------------------------------------------------------------------- #

def _is_sid(value: str) -> bool:
    return bool(value) and value.strip().upper().startswith("S-1-")


def _ignored_sid(value: str) -> bool:
    s = value.strip().upper()
    return s in IGNORE_SIDS or s.startswith("S-1-5-32-")


def is_system_account(account: str) -> bool:
    if not account:
        return True
    acc = account.strip().lower()
    if acc in SYSTEM_ACCOUNTS:
        return True
    return acc.startswith(SYSTEM_PREFIXES)


def is_ignored_principal(account: str) -> bool:
    """Comptes/groupes système ou intégrés sans intérêt pour l'audit."""
    if not account:
        return True
    if is_system_account(account):
        return True
    if account.strip().lower() in IGNORE_NAMES:
        return True
    if _is_sid(account) and _ignored_sid(account):
        return True
    return False


def classify_account(account: str, host: str) -> str:
    """Retourne 'system', 'local' ou 'domain'."""
    if is_system_account(account):
        return "system"
    low = account.strip().lower()
    host_short = host.split(".")[0].lower()
    if "\\" in low:
        domain_part = low.split("\\", 1)[0]
        if domain_part in (".", host_short, "builtin"):
            return "local"
        return "domain"
    if "@" in low:
        return "domain"
    return "local"


def sam_account_name(account: str) -> str:
    acc = account.strip()
    if "\\" in acc:
        return acc.split("\\", 1)[1]
    if "@" in acc:
        return acc.split("@", 1)[0]
    return acc


# --------------------------------------------------------------------------- #
#  Transport RPC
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


# --------------------------------------------------------------------------- #
#  Énumération des SERVICES (MS-SCMR / svcctl)
# --------------------------------------------------------------------------- #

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
            account, binary_path = "", ""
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
                "kind": "service",
                "host": target,
                "path": svc_name,
                "name": svc_name,
                "label": display,
                "state": state,
                "account": account,
                "detail": binary_path,
                "logon_type": "",
                "run_level": "",
            })
    finally:
        scmr.hRCloseServiceHandle(dce, sc_handle)
        dce.disconnect()
    return results


# --------------------------------------------------------------------------- #
#  Énumération des TÂCHES PLANIFIÉES (MS-TSCH / atsvc)
# --------------------------------------------------------------------------- #

def _join_path(folder, name):
    if folder.endswith("\\"):
        return folder + name
    return folder + "\\" + name


def _list_all_tasks(dce, folder):
    """Parcourt récursivement les dossiers et retourne tous les chemins de tâches."""
    out = []
    try:
        resp = tsch.hSchRpcEnumTasks(dce, folder, flags=TASK_ENUM_HIDDEN)
        for n in resp["pNames"]:
            name = n["Data"]
            if name:
                out.append(_join_path(folder, name))
    except DCERPCException:
        pass
    try:
        resp = tsch.hSchRpcEnumFolders(dce, folder, flags=TASK_ENUM_HIDDEN)
        for n in resp["pNames"]:
            sub = n["Data"]
            if sub:
                out.extend(_list_all_tasks(dce, _join_path(folder, sub)))
    except DCERPCException:
        pass
    return out


def _parse_task_xml(xml_text):
    """Extrait (account, logon_type, run_level, enabled, action) du XML d'une tâche."""
    account, logon, runlevel, action = "", "", "", ""
    enabled = True
    if not xml_text:
        return account, logon, runlevel, enabled, action
    # Le XML des tâches est renvoyé en UTF-16 avec une déclaration <?xml ...?> :
    # ElementTree refuse une str contenant une déclaration d'encodage, on la retire.
    text = xml_text.replace("\x00", "").lstrip("﻿").strip()
    if text.startswith("<?xml"):
        end = text.find("?>")
        if end != -1:
            text = text[end + 2:].lstrip()
    try:
        root = ET.fromstring(text)
    except Exception:  # noqa: BLE001
        return account, logon, runlevel, enabled, action

    def tag(el):
        return el.tag.split("}", 1)[-1]

    cmd, args = "", ""
    for el in root.iter():
        t = tag(el)
        if t == "UserId" and not account:
            account = (el.text or "").strip()
        elif t == "GroupId" and not account:
            account = (el.text or "").strip()
        elif t == "LogonType" and not logon:
            logon = (el.text or "").strip()
        elif t == "RunLevel" and not runlevel:
            runlevel = (el.text or "").strip()
        elif t == "Command" and not cmd:
            cmd = (el.text or "").strip()
        elif t == "Arguments" and not args:
            args = (el.text or "").strip()

    for el in root:
        if tag(el) == "Settings":
            for c in el:
                if tag(c) == "Enabled":
                    if (c.text or "").strip().lower() in ("false", "0"):
                        enabled = False
                    break
            break

    action = (cmd + (" " + args if args else "")).strip()
    return account, logon, runlevel, enabled, action


def _task_state(dce, path):
    fn = getattr(tsch, "hSchRpcGetTaskInfo", None)
    if not fn:
        return None
    try:
        resp = fn(dce, path, 1)  # SCH_FLAG_STATE
        return TASK_STATE.get(resp["pState"], None)
    except Exception:  # noqa: BLE001
        return None


def enum_tasks(target, creds, timeout=10):
    """Se connecte à \\target\pipe\atsvc et énumère toutes les tâches planifiées."""
    results = []
    rpctransport = _make_transport(target, creds, "atsvc", timeout)
    dce = rpctransport.get_dce_rpc()
    dce.connect()
    dce.bind(tsch.MSRPC_UUID_TSCHS)
    try:
        for tpath in _list_all_tasks(dce, "\\"):
            account, logon, runlevel, enabled, action = "", "", "", True, ""
            try:
                xml = tsch.hSchRpcRetrieveTask(dce, tpath)["pXml"]
                account, logon, runlevel, enabled, action = _parse_task_xml(xml)
            except DCERPCException:
                pass
            state = _task_state(dce, tpath)
            if state is None:
                state = "READY" if enabled else "DISABLED"
            folder = tpath.rsplit("\\", 1)[0] or "\\"
            name = tpath.rsplit("\\", 1)[-1]
            results.append({
                "kind": "task",
                "host": target,
                "path": tpath,
                "name": name,
                "label": folder,
                "state": state,
                "account": account,
                "detail": action,
                "logon_type": logon,
                "run_level": runlevel,
            })
    finally:
        dce.disconnect()
    return results


# --------------------------------------------------------------------------- #
#  Admins locaux (SAMR + résolution LSA)
# --------------------------------------------------------------------------- #

def get_local_admins(target, creds, timeout=10):
    """Membres directs du groupe Administrateurs local (alias builtin 544).
    Retourne (member_names_lower, has_domain_admins_group)."""
    rpctransport = _make_transport(target, creds, "samr", timeout)
    dce = rpctransport.get_dce_rpc()
    dce.connect()
    dce.bind(samr.MSRPC_UUID_SAMR)

    member_sids = []
    try:
        server_handle = samr.hSamrConnect(dce)["ServerHandle"]
        builtin_sid = samr.hSamrLookupDomainInSamServer(dce, server_handle, "Builtin")["DomainId"]
        domain_handle = samr.hSamrOpenDomain(dce, server_handle, MAXIMUM_ALLOWED, builtin_sid)["DomainHandle"]
        alias_handle = samr.hSamrOpenAlias(dce, domain_handle, MAXIMUM_ALLOWED, DOMAIN_ALIAS_RID_ADMINS)["AliasHandle"]
        resp = samr.hSamrGetMembersInAlias(dce, alias_handle)
        for sid in resp["Members"]["Sids"]:
            member_sids.append(sid["SidPointer"].formatCanonical())
    finally:
        dce.disconnect()

    if not member_sids:
        return set(), False

    names = lsa_lookup_sids(target, creds, member_sids, timeout)
    member_names, has_da = set(), False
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
            if "STATUS_SOME_NOT_MAPPED" not in str(e) and "STATUS_NONE_MAPPED" not in str(e):
                raise
            resp = e.get_packet() if hasattr(e, "get_packet") else None
            if resp is None:
                return [None] * len(sids)

        domains = [d["Name"] for d in resp["ReferencedDomains"]["Domains"]]
        for entry in resp["TranslatedNames"]["Names"]:
            name = entry["Name"]
            idx = entry["DomainIndex"]
            if not name:
                names.append(None)
            elif 0 <= idx < len(domains) and domains[idx]:
                names.append(f"{domains[idx]}\\{name}")
            else:
                names.append(name)
    finally:
        dce.disconnect()
    return names


# --------------------------------------------------------------------------- #
#  Récupération des machines du domaine (LDAP)
# --------------------------------------------------------------------------- #

def get_domain_computers(creds, enabled_only=True, servers_only=False):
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

    parts = ["(objectCategory=computer)"]
    if enabled_only:
        parts.append("(!(userAccountControl:1.2.840.113556.1.4.803:=2))")
    if servers_only:
        parts.append("(operatingSystem=*server*)")
    flt = "(&%s)" % "".join(parts)

    hosts = []
    try:
        resp = conn.search(searchBase=base_dn, searchFilter=flt, attributes=["dNSHostName", "name"])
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
            self.conn = impacket_ldap.LDAPConnection("ldap://%s" % dc, self.base_dn, dc)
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

    @staticmethod
    def _sid_to_ldap_filter(sid_str: str) -> str:
        parts = sid_str.split("-")
        revision = int(parts[1])
        authority = int(parts[2])
        subauths = [int(p) for p in parts[3:]]
        data = struct.pack("B", revision) + struct.pack("B", len(subauths))
        data += struct.pack(">Q", authority)[2:]
        for sa in subauths:
            data += struct.pack("<I", sa)
        return "".join("\\%02x" % b for b in data)

    @staticmethod
    def _raw_value(attr):
        v = attr["vals"][0]
        return v.asOctets() if hasattr(v, "asOctets") else bytes(v)

    def _entries(self, resp):
        for item in resp:
            if isinstance(item, self._ldapasn1.SearchResultEntry):
                yield item

    def _domain_sid(self):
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

        domain_sid = self._domain_sid()
        sids = []
        if domain_sid:
            sids += ["%s-%d" % (domain_sid, rid) for rid in PRIVILEGED_RIDS]
        sids.append(BUILTIN_ADMINS_SID)
        for sid in sids:
            _add(self._dn_by_sid(sid))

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
#  Traitement par hôte
# --------------------------------------------------------------------------- #

def process_host(host, creds, timeout, do_services, do_tasks):
    """Énumère services et/ou tâches d'un hôte, filtre les comptes pertinents."""
    socket.setdefaulttimeout(timeout)

    raw, tried, failed = [], 0, []
    if do_services:
        tried += 1
        try:
            raw.extend(enum_services(host, creds, timeout=timeout))
        except Exception as e:  # noqa: BLE001
            failed.append(("services", str(e)))
    if do_tasks:
        tried += 1
        try:
            raw.extend(enum_tasks(host, creds, timeout=timeout))
        except Exception as e:  # noqa: BLE001
            failed.append(("tâches", str(e)))

    # Toutes les sources demandées ont échoué -> hôte en erreur.
    if failed and len(failed) == tried:
        msg = " ; ".join(f"{src}: {m}" for src, m in failed)
        return host, [], False, msg, None, None

    # Résolution batch des SID (tâches) -> noms via LSA.
    sids = sorted({r["account"] for r in raw
                   if r["kind"] == "task" and _is_sid(r["account"]) and not _ignored_sid(r["account"])})
    sid_map = {}
    if sids:
        try:
            names = lsa_lookup_sids(host, creds, sids, timeout)
            for s, n in zip(sids, names):
                if n:
                    sid_map[s] = n
        except Exception:  # noqa: BLE001
            pass

    relevant = []
    for r in raw:
        acc = r["account"]
        if _is_sid(acc):
            acc = WELLKNOWN_SIDS.get(acc.strip().upper(), sid_map.get(acc, acc))
        r["account"] = acc
        if r["kind"] == "task":
            if is_ignored_principal(acc):
                continue
        elif is_system_account(acc):
            continue
        kind = classify_account(acc, host)
        if kind == "system":
            continue
        r["account_type"] = kind
        relevant.append(r)

    local_admins, has_da_group, samr_err = set(), False, None
    if relevant:
        try:
            local_admins, has_da_group = get_local_admins(host, creds, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            samr_err = str(e)

    for r in relevant:
        r["local_admin_direct"] = r["account"].strip().lower() in local_admins
        r["samr_ok"] = samr_err is None

    warn = " ; ".join(f"{src}: {m}" for src, m in failed) or None
    return host, relevant, has_da_group, None, samr_err, warn


# --------------------------------------------------------------------------- #
#  Génération HTML (interactif)
# --------------------------------------------------------------------------- #

# Colonnes embarquées dans le rapport : celles du CSV sans "path", les textes puis les
# deux indicateurs (1 / 0 / null).
HTML_COLS = ["kind", "host", "name", "label", "state", "account", "account_type",
             "logon_type", "run_level", "detail", "local_admin", "domain_admin"]
_DATA_OPEN = '<script id="winaudit-data" type="application/json">'

# Modèle du rapport : copie À L'IDENTIQUE de winaudit-viewer.html (aussi embarquée dans
# winaudit.ps1). Un rapport = ce modèle + les résultats en JSON dans le bloc
# "winaudit-data" ; pagination, filtres et import CSV sont faits par le navigateur.
_TEMPLATE = r"""<!DOCTYPE html>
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
"""


def build_html(results, meta):
    """Injecte les résultats (JSON) dans le modèle de rapport."""
    def dumps(obj):
        # ASCII pur et '<' échappé : le JSON ne peut ni fermer la balise <script>
        # ni dépendre de l'encodage du fichier.
        return json.dumps(obj, separators=(",", ":")).replace("<", "\\u003c")

    def cell(row, col):
        val = row.get(col)
        if col in ("local_admin", "domain_admin"):
            return None if val is None else int(bool(val))
        return val or ""

    # Une ligne de résultat par ligne de texte : le fichier reste lisible / greppable.
    rows = ",\n".join(dumps([cell(r, c) for c in HTML_COLS]) for r in results)
    blob = '{"v":1,"meta":%s,"cols":%s,"rows":[\n%s\n]}' % (dumps(meta), dumps(HTML_COLS), rows)
    return _TEMPLATE.replace(_DATA_OPEN + "null", _DATA_OPEN + blob, 1)


# --------------------------------------------------------------------------- #
#  Main
# --------------------------------------------------------------------------- #

def main():
    parser = argparse.ArgumentParser(
        description="Audite les services et/ou tâches planifiées Windows via RPC et "
                    "qualifie le privilège du compte d'exécution."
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

    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--service-only", action="store_true", help="N'auditer que les services")
    scope.add_argument("--task-only", action="store_true", help="N'auditer que les tâches planifiées")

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

    do_services = not args.task_only
    do_tasks = not args.service_only
    scope_label = "services + tâches"
    if args.service_only:
        scope_label = "services uniquement"
    elif args.task_only:
        scope_label = "tâches uniquement"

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
            creds, enabled_only=not args.include_disabled, servers_only=args.servers_only
        )
        if derr:
            print(f"[!] Impossible de lister les machines du domaine : {derr}", file=sys.stderr)
            sys.exit(1)
        if not targets:
            print("[!] Aucune machine trouvée dans le domaine.", file=sys.stderr)
            sys.exit(1)
        print(f"[*] {len(targets)} machine(s) récupérée(s) depuis le domaine")

    print(f"[*] Portée : {scope_label}")
    print(f"[*] {len(targets)} hôte(s) à scanner avec {args.threads} thread(s)\n")

    all_results = []
    errors = {}
    warnings = {}
    host_has_da_group = {}

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {
            pool.submit(process_host, h, creds, args.timeout, do_services, do_tasks): h
            for h in targets
        }
        for fut in as_completed(futures):
            host, items, has_da_group, err, samr_err, warn = fut.result()
            if err:
                errors[host] = err
                print(f"[!] {host} : {err}")
                continue
            host_has_da_group[host] = has_da_group
            all_results.extend(items)
            nb_s = sum(1 for r in items if r["kind"] == "service")
            nb_t = sum(1 for r in items if r["kind"] == "task")
            print(f"[+] {host} : {nb_s} service(s) + {nb_t} tâche(s) sous compte domaine/local")
            for r in items:
                tag = "svc " if r["kind"] == "service" else "task"
                extra = f"  ({r['logon_type']}/{r['run_level']})" if r["kind"] == "task" else ""
                print(f"    -> [{tag}] {r['name']:28s} [{r['state']:8s}] {r['account']}{extra}")
            if warn:
                warnings[host] = warn
                print(f"    [!] énumération partielle -> {warn}")
            if samr_err:
                print(f"    [!] admin local indéterminé (?) : lecture SAMR/LSA refusée -> {samr_err}")

    # --- Détection admin de domaine (LDAP) ---
    resolver = None
    if not args.no_ldap:
        resolver = DomainAdminResolver(creds)
        if not resolver.ok:
            print(f"\n[!] Détection admin de domaine indisponible : {resolver.error}")

    for s in all_results:
        if s["account_type"] == "domain" and resolver and resolver.ok:
            s["domain_admin"] = resolver.is_domain_admin(s["account"])
        else:
            s["domain_admin"] = False if s["account_type"] == "local" else None
        la = s.get("local_admin_direct", False)
        if s.get("domain_admin") and host_has_da_group.get(s["host"]):
            la = True
        if not s.get("samr_ok", True) and not la:
            la = None
        s["local_admin"] = la

    # --- Export CSV ---
    if args.output and all_results:
        fields = ["kind", "host", "path", "name", "label", "state", "account", "account_type",
                  "logon_type", "run_level", "local_admin", "domain_admin", "detail"]
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(all_results)
        print(f"\n[*] CSV écrit dans {args.output}")

    # --- Export HTML ---
    if args.html_out:
        # Les compteurs du rapport sont recalculés par le navigateur à partir des lignes.
        meta = {
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "hosts_ok": len(targets) - len(errors),
            "hosts_err": len(errors),
            "errors": list(errors.items()),
            "warnings": list(warnings.items()),
        }
        with open(args.html_out, "w", encoding="utf-8") as f:
            f.write(build_html(all_results, meta))
        print(f"[*] HTML écrit dans {args.html_out}")

    # --- Récap ---
    nb_high = sum(1 for s in all_results
                  if s["kind"] == "task" and s.get("run_level", "").lower().startswith("high"))
    print("\n=== Récapitulatif ===")
    print(f"  Hôtes OK     : {len(targets) - len(errors)}")
    print(f"  Hôtes en err : {len(errors)}")
    print(f"  Services retenus : {sum(1 for s in all_results if s['kind'] == 'service')}")
    print(f"  Tâches retenues  : {sum(1 for s in all_results if s['kind'] == 'task')}")
    print(f"  RunLevel élevé      : {nb_high}")
    print(f"  Admins locaux  (✗)  : {sum(1 for s in all_results if s.get('local_admin'))}")
    print(f"  Admins domaine (✘)  : {sum(1 for s in all_results if s.get('domain_admin'))}")


if __name__ == "__main__":
    main()

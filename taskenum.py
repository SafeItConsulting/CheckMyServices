#!/usr/bin/env python3
"""
Énumération des TÂCHES PLANIFIÉES Windows via RPC (MS-TSCH) sur une liste de serveurs.
Identifie les tâches s'exécutant sous un compte de DOMAINE ou un compte LOCAL
(hors comptes système / groupes intégrés), et qualifie le privilège du compte :
    - admin local   de la machine        -> croix      (✗)
    - admin de domaine (récursif via AD)  -> grosse croix (✘)

Cible particulièrement utile : les tâches dont le LogonType vaut "Password"
(mot de passe stocké sur la machine) et/ou dont le RunLevel vaut "HighestAvailable".

Sortie : console + CSV (optionnel) + rapport HTML (optionnel).

Dépendance : impacket
    pip install impacket

Usage :
    python taskenum.py -u USER -p PASS -d corp.local -L servers.txt --html rapport.html
    python taskenum.py -u USER -H :NTHASH -d corp.local -t srv01.corp.local --html rapport.html
    python taskenum.py -u USER -p PASS -d corp.local --from-domain --servers-only -o out.csv

Trois modes de ciblage (mutuellement exclusifs) :
    -t / --target       : un seul hôte
    -L / --list         : un fichier hostname/IP par ligne
    --from-domain       : énumère automatiquement les machines via LDAP (nécessite -d)
"""

import argparse
import csv
import struct
import sys
import socket
import html
import xml.etree.ElementTree as ET
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from impacket.dcerpc.v5 import transport, tsch, samr, lsat, lsad
    from impacket.dcerpc.v5.dtypes import NULL, MAXIMUM_ALLOWED
    from impacket.dcerpc.v5.rpcrt import DCERPCException
except ImportError:
    print("[!] impacket est requis : pip install impacket", file=sys.stderr)
    sys.exit(1)


# --------------------------------------------------------------------------- #
#  Constantes
# --------------------------------------------------------------------------- #

# Comptes "système" par défaut à toujours exclure.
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
# Résolution lisible de quelques SID système.
WELLKNOWN_SIDS = {
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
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
#  Énumération des tâches planifiées (MS-TSCH)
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

    # Enabled : uniquement l'élément direct sous <Settings>.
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
                "host": target,
                "task": tpath,
                "folder": folder,
                "name": name,
                "state": state,
                "account": account,
                "logon_type": logon,
                "run_level": runlevel,
                "action": action,
            })
    finally:
        dce.disconnect()
    return results


# --------------------------------------------------------------------------- #
#  Admins locaux (SAMR + résolution LSA)
# --------------------------------------------------------------------------- #

def get_local_admins(target, creds, timeout=10):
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

def process_host(host, creds, timeout):
    socket.setdefaulttimeout(timeout)
    try:
        raw = enum_tasks(host, creds, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return host, [], False, str(e), None

    # Résolution batch des SID -> noms via LSA.
    sids = sorted({t["account"] for t in raw if _is_sid(t["account"]) and not _ignored_sid(t["account"])})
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
    for t in raw:
        acc = t["account"]
        if _is_sid(acc):
            acc = WELLKNOWN_SIDS.get(acc.strip().upper(), sid_map.get(acc, acc))
        t["account"] = acc
        if is_ignored_principal(acc):
            continue
        kind = classify_account(acc, host)
        if kind == "system":
            continue
        t["account_type"] = kind
        relevant.append(t)

    local_admins, has_da_group, samr_err = set(), False, None
    if relevant:
        try:
            local_admins, has_da_group = get_local_admins(host, creds, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            samr_err = str(e)

    for t in relevant:
        t["local_admin_direct"] = t["account"].strip().lower() in local_admins
        t["samr_ok"] = samr_err is None

    return host, relevant, has_da_group, None, samr_err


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

    def runlevel_badge(rl):
        if not rl:
            return ""
        if rl.lower() == "highestavailable":
            return '<span class="badge rl-high" title="Exécution élevée">élevé</span>'
        return '<span class="badge rl-low">limité</span>'

    rows = []
    for s in sorted(results, key=lambda r: (r["host"].lower(), r["task"].lower())):
        row_cls = []
        if s.get("domain_admin"):
            row_cls.append("row-da")
        elif s.get("local_admin"):
            row_cls.append("row-la")
        logon = e(s.get("logon_type", ""))
        logon_badge = f'<span class="badge">{logon}</span>' if logon else ""
        rows.append(
            '<tr class="{cls}">'
            '<td>{host}</td>'
            '<td><span class="svc">{name}</span><br><span class="disp">{folder}</span></td>'
            '<td>{state}</td>'
            '<td><span class="acc">{acc}</span> <span class="badge {tcls}">{tlabel}</span></td>'
            '<td>{logon} {rl}</td>'
            '<td><span class="disp mono">{action}</span></td>'
            '<td class="ctr">{la}</td>'
            '<td class="ctr">{da}</td>'
            '</tr>'.format(
                cls=" ".join(row_cls),
                host=e(s["host"]),
                name=e(s["name"]),
                folder=e(s["folder"]),
                state=e(s.get("state", "")),
                acc=e(s["account"]),
                tcls="t-domain" if s["account_type"] == "domain" else "t-local",
                tlabel="domaine" if s["account_type"] == "domain" else "local",
                logon=logon_badge,
                rl=runlevel_badge(s.get("run_level", "")),
                action=e(s.get("action", "")),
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
<title>Audit tâches planifiées — comptes d'exécution</title>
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
  .mono {{ font-family: Consolas, monospace; }}
  .acc {{ font-family: Consolas, monospace; }}
  .badge {{ font-size:10px; padding:1px 6px; border-radius:10px; background:#eee; color:#555; }}
  .t-domain {{ background:#ddf4ff; color:#0969da; }}
  .t-local  {{ background:#eee; color:#555; }}
  .rl-high {{ background:#ffe1c2; color:#bc4c00; }}
  .rl-low  {{ background:#eee; color:#777; }}
  .cross {{ color:#bf8700; font-weight:700; font-size:16px; }}
  .cross-big {{ color:#cf222e; font-weight:900; font-size:24px; }}
  .unknown {{ color:#999; }}
  .row-la {{ background:#fff8e6; }}
  .row-da {{ background:#ffe9e6; }}
  .errors li {{ color:#cf222e; font-size:13px; }}
  .legend {{ margin-top:18px; font-size:12px; color:#444; }}
</style></head>
<body>
  <h1>Audit des tâches planifiées — tâches exécutées par un compte de domaine ou local</h1>
  <div class="meta">Généré le {e(meta['date'])} &middot; {meta['nb_hosts_ok']} hôte(s) OK / {meta['nb_hosts_err']} en erreur</div>
  <div class="cards">
    <div class="card"><div class="n">{meta['nb_rows']}</div><div class="l">tâches retenues</div></div>
    <div class="card"><div class="n">{meta['nb_domain']}</div><div class="l">comptes de domaine</div></div>
    <div class="card"><div class="n">{meta['nb_local']}</div><div class="l">comptes locaux</div></div>
    <div class="card"><div class="n" style="color:#bc4c00">{meta['nb_high']}</div><div class="l">RunLevel élevé</div></div>
    <div class="card"><div class="n" style="color:#bf8700">{meta['nb_la']}</div><div class="l">admin local ✗</div></div>
    <div class="card"><div class="n" style="color:#cf222e">{meta['nb_da']}</div><div class="l">admin domaine ✘</div></div>
  </div>
  <table>
    <thead><tr>
      <th>Machine</th><th>Tâche</th><th>État</th><th>Compte</th>
      <th>Exécution</th><th>Action</th><th>Admin local</th><th>Admin domaine</th>
    </tr></thead>
    <tbody>
      {''.join(rows) if rows else '<tr><td colspan="8">Aucune tâche sous compte de domaine/local trouvée.</td></tr>'}
    </tbody>
  </table>
  {err_html}
  <div class="legend">
    <p><span class="cross">✗</span> = membre direct du groupe <i>Administrateurs</i> local
       &nbsp;&middot;&nbsp;
       <span class="cross-big">✗</span> = admin de domaine (appartenance récursive)
       &nbsp;&middot;&nbsp;
       <span class="badge rl-high">élevé</span> = la tâche s'exécute avec le jeton le plus élevé (RunLevel=HighestAvailable)
       &nbsp;&middot;&nbsp;
       <span class="unknown">?</span> = indéterminé.</p>
    <p>Astuce : une tâche dont l'« Exécution » indique <i>Password</i> stocke un mot de passe en clair côté LSA secrets
       (récupérable par un admin local) — combiné à un compte privilégié, c'est un vecteur d'élévation classique.</p>
  </div>
</body></html>"""


# --------------------------------------------------------------------------- #
#  Main
# --------------------------------------------------------------------------- #

def main():
    parser = argparse.ArgumentParser(
        description="Énumère les tâches planifiées Windows via RPC et qualifie le privilège du compte d'exécution."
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
            creds, enabled_only=not args.include_disabled, servers_only=args.servers_only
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
            host, tasks, has_da_group, err, samr_err = fut.result()
            if err:
                errors[host] = err
                print(f"[!] {host} : {err}")
                continue
            host_has_da_group[host] = has_da_group
            all_results.extend(tasks)
            print(f"[+] {host} : {len(tasks)} tâche(s) sous compte domaine/local")
            for t in tasks:
                print(f"    -> {t['name']:30s} [{t['state']:8s}] {t['account']}  ({t['logon_type']}/{t['run_level']})")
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
        fields = ["host", "task", "name", "state", "account", "account_type",
                  "logon_type", "run_level", "local_admin", "domain_admin", "action"]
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
            "nb_high": sum(1 for s in all_results if (s.get("run_level", "").lower() == "highestavailable")),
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
    print(f"  Tâches retenues (domaine/local) : {len(all_results)}")
    print(f"  RunLevel élevé      : {sum(1 for s in all_results if s.get('run_level', '').lower() == 'highestavailable')}")
    print(f"  Admins locaux  (✗)  : {sum(1 for s in all_results if s.get('local_admin'))}")
    print(f"  Admins domaine (✘)  : {sum(1 for s in all_results if s.get('domain_admin'))}")


if __name__ == "__main__":
    main()

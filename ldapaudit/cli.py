"""LDAPAudit — domain controller LDAP configuration: anonymous access, LDAP signing, LDAPS channel binding,
cleartext simple binds, LDAPS availability and functional levels.

Signing, simple-bind and channel-binding checks also work without an account: the DC's answer to a bind with a
random username shows which policy it enforces (the same technique as LdapRelayScan)."""
from __future__ import annotations

import functools

from . import __version__
from . import _core as core
from . import _ldap as L
from ._ldapsec import _bogus, check_channel_binding, check_signing, check_simple, ldaps_info  # noqa: F401

LEVELS = {0: "2000", 1: "2003 interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2", 7: "2016", 10: "2025"}


def audit_dc(host: str, args) -> dict | None:
    creds = L.creds_from_args(args)
    row = {"host": host, "dc": "", "domain": "", "domain_level": "", "forest_level": "", "anonymous_search": None,
           "signing": "", "simple_bind": "", "ldaps": "", "channel_binding": "", "evidence": {}}
    try:
        with L.LDAP(host, 389, False, args.timeout) as c:
            c.bind_anonymous()
            root = c.rootdse()
            if not root.get("defaultNamingContext") and not root.get("namingContexts"):
                return None
            row["dc"] = root.get("dnsHostName")
            base = root.get("defaultNamingContext")
            row["domain"] = L.dn_to_domain(base)
            row["base"] = base
            row["config"] = root.get("configurationNamingContext")
            row["domain_level"] = LEVELS.get(root.int("domainFunctionality", -1), root.get("domainFunctionality"))
            row["forest_level"] = LEVELS.get(root.int("forestFunctionality", -1), root.get("forestFunctionality"))
            row["dc_level"] = LEVELS.get(root.int("domainControllerFunctionality", -1), root.get("domainControllerFunctionality"))
            row["is_gc"] = root.get("isGlobalCatalogReady").upper() == "TRUE"
            row["product"] = "Samba" if any("samba" in v.lower() for v in root.all("vendorName")) else "Active Directory"
            try:
                users = c.search(base, "(objectClass=user)", ["sAMAccountName"], size_limit=5, page_size=5)
                row["anonymous_search"] = bool(users)
                row["evidence"]["anonymous_sample"] = [u.get("sAMAccountName") for u in users][:5]
            except L.LDAPError as e:
                row["anonymous_search"] = False
                row["evidence"]["anonymous_search"] = e.message.strip()[:120]
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: rootDSE: %s" % (host, e))
        return None
    if not creds.domain and row["domain"]:
        creds.domain = row["domain"].split(".")[0].upper()
    row["simple_bind"], row["evidence"]["simple_bind"] = check_simple(host, creds, args.timeout)
    if creds.anonymous:
        # Without an account an unsigned NTLM bind fails on the credentials first, so it says nothing. A DC that
        # requires signing rejects *any* simple bind without TLS before checking credentials, which does tell.
        row["signing"] = {"blocked": "required", "allowed": "not required"}.get(row["simple_bind"], "unknown")
        row["evidence"]["signing"] = "inferred from the simple-bind answer: " + row["evidence"]["simple_bind"]
    else:
        row["signing"], row["evidence"]["signing"] = check_signing(host, creds, args.timeout)
    tls = ldaps_info(host, args.timeout)
    row["ldaps"] = tls["tls_version"] if tls["ldaps"] else "no"
    if tls["ldaps"]:
        row["channel_binding"], row["evidence"]["channel_binding"] = check_channel_binding(host, creds, args.timeout)
    if not creds.anonymous:
        try:
            with L.connect(host, creds, args.timeout) as c:
                ds = c.search("CN=Directory Service,CN=Windows NT,CN=Services," + row["config"], "(objectClass=*)", ["dSHeuristics"], L.BASE, 0)
                row["dsheuristics"] = ds[0].get("dSHeuristics") if ds else ""
                row["authenticated_as"] = c.bound_as
        except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
            row["evidence"]["authenticated"] = str(e)[:160]
    row["credentialed"] = not creds.anonymous
    return row


def findings_for(r: dict) -> list[core.Finding]:
    h = r["host"]
    out = []
    note = "" if r["credentialed"] else " (inferred from the answer to a bind with a random user)"
    if r["anonymous_search"]:
        out.append(core.Finding(h, 389, "ldap-anonymous-search", "Anonymous LDAP search returns directory objects", "high",
                                "An unauthenticated bind can search the domain (sample: %s). Anyone on the network can list every user, "
                                "group, computer and their attributes." % ", ".join(r["evidence"].get("anonymous_sample", [])),
                                {"sample": r["evidence"].get("anonymous_sample", [])},
                                "Set dSHeuristics character 7 back to 0 and remove ANONYMOUS LOGON read rights from the domain head."))
    if (r.get("dsheuristics") or "")[6:7] == "2":
        out.append(core.Finding(h, 389, "ldap-dsheuristics-anonymous", "dSHeuristics allows anonymous LDAP operations", "medium",
                                "dSHeuristics = %s (7th character 2: fLDAPBlockAnonOps disabled)." % r["dsheuristics"], {"dSHeuristics": r["dsheuristics"]},
                                "Reset the 7th character of dSHeuristics to 0."))
    if r["signing"] == "not required":
        out.append(core.Finding(h, 389, "ldap-signing-not-required", "LDAP signing not required", "high",
                                "The DC accepts unsigned NTLM binds on 389%s. Relayed NTLM authentication (e.g. coerced from a computer "
                                "account or a WPAD/mitm6 victim) can be used against LDAP to add computers, set RBCD delegation or shadow "
                                "credentials, and take over hosts." % note, {"evidence": r["evidence"].get("signing", "")},
                                "GPO 'Domain controller: LDAP server signing requirements' = Require signing (LDAPServerIntegrity = 2); "
                                "on Windows Server 2025 keep the default enforcement."))
    if r["simple_bind"] == "allowed":
        out.append(core.Finding(h, 389, "ldap-cleartext-simple-bind", "Cleartext LDAP simple bind accepted on 389", "medium",
                                "Applications can (and do) send domain passwords in clear text over port 389%s; anyone on the path can "
                                "capture them." % note, {"evidence": r["evidence"].get("simple_bind", "")},
                                "Require signing (which also rejects simple binds without TLS) and move applications to LDAPS."))
    if r["ldaps"] == "no":
        out.append(core.Finding(h, 636, "ldaps-unavailable", "LDAPS not available", "low",
                                "Port 636 does not offer TLS: applications that need encrypted LDAP fall back to cleartext.", {},
                                "Enrol a domain controller certificate (Kerberos Authentication / Domain Controller template)."))
    elif r["ldaps"] in ("TLSv1", "TLSv1.1"):
        out.append(core.Finding(h, 636, "ldaps-old-tls", "LDAPS negotiates %s" % r["ldaps"], "low",
                                "The DC still negotiates a deprecated TLS version on 636.", {}, "Disable TLS 1.0 / 1.1 (SCHANNEL)."))
    if r["channel_binding"] == "not required":
        out.append(core.Finding(h, 636, "ldaps-channel-binding-not-required", "LDAPS channel binding not enforced", "medium",
                                "NTLM binds over LDAPS without a channel-binding token are accepted%s, so NTLM can be relayed to LDAPS "
                                "(where signing does not apply)." % note, {"evidence": r["evidence"].get("channel_binding", "")},
                                "Set 'Domain controller: LDAP server channel binding token requirements' = Always (LdapEnforceChannelBinding = 2)."))
    for lvl, key in (("domain", "domain_level"), ("forest", "forest_level")):
        if r[key] in ("2000", "2003 interim", "2003", "2008", "2008 R2"):
            out.append(core.Finding(h, 389, "ad-%s-level-old" % lvl, "%s functional level %s" % (lvl.capitalize(), r[key]), "low",
                                    "A %s functional level of %s blocks security features (AES Kerberos for all accounts, Protected Users, "
                                    "fine-grained password policies, KDC armoring) and suggests old DCs are or were present." % (lvl, r[key]),
                                    {key: r[key]}, "Retire old DCs and raise the %s functional level." % lvl))
    return out


async def run(args) -> int:
    targets = core.build_targets(args, services=("ldap", "ldaps", "kerberos", "globalcatLDAP"), ports=(389, 636, 88, 3268))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("ldapaudit", __version__, targets=len(hosts))
    core.info("ldapaudit: %d host(s)%s" % (len(hosts), "" if args.user else " (no account: signing / channel binding inferred)"), args.quiet)
    rows = await core.run_all(hosts, functools.partial(audit_dc, args=args), args.concurrency, args.rate, not args.quiet, "dcs")
    rows = [r for r in rows if r]
    for r in rows:
        report.findings.extend(findings_for(r))
        r["anon"] = "yes" if r["anonymous_search"] else "no"
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("dc", "DC"), ("domain", "DOMAIN"), ("domain_level", "DOMAIN LVL"), ("anon", "ANON SEARCH"),
           ("signing", "LDAP SIGNING"), ("simple_bind", "SIMPLE BIND 389"), ("ldaps", "LDAPS"), ("channel_binding", "CHANNEL BINDING")]


def parser():
    p = core.base_parser("ldapaudit", "Audit domain controller LDAP: anonymous search, LDAP signing, LDAPS channel binding, cleartext "
                         "simple binds, LDAPS / TLS version and functional levels. Works without an account.", __version__,
                         epilog="examples:\n  ldapaudit 10.0.0.10 10.0.0.11\n  ldapaudit --from hosts.json -u alice -p 'Summer2026!' -d CORP -o ldap.md")
    a = p.add_argument_group("credentials (optional: makes the signing / binding results certain instead of inferred)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT)")
    p.set_defaults(concurrency=8, timeout=8.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

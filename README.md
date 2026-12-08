# LDAPAudit

[![CI](https://github.com/BegdeBekir/LDAPAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/LDAPAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Audit domain controller LDAP: signing, LDAPS channel binding, anonymous search, cleartext simple binds, LDAPS / TLS and functional levels — with or without an account.**

LDAP on domain controllers decides whether NTLM relay turns into domain compromise. If LDAP signing is not required,
an NTLM authentication coerced from any computer (PetitPotam, PrinterBug, WebDAV) or caught with mitm6 / WPAD can be
relayed to LDAP to create computer accounts, configure resource-based constrained delegation or write shadow
credentials. If LDAPS channel binding is not enforced, the same works against port 636.

LDAPAudit checks each DC for those two settings, anonymous LDAP search, cleartext simple binds on 389, LDAPS
availability and TLS version, dSHeuristics and the domain / forest functional levels. It ships its own LDAP client
(NTLM with signing and sealing, so it works against DCs that require signing — the Windows Server 2025 default) and
needs no third-party package.

Step **9** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `ldap-signing-not-required` | high | Unsigned NTLM binds accepted on 389: LDAP is an NTLM relay target |
| `ldaps-channel-binding-not-required` | medium | NTLM over LDAPS without a channel-binding token accepted |
| `ldap-anonymous-search` | high | An anonymous bind can search users, groups and computers |
| `ldap-dsheuristics-anonymous` | medium | dSHeuristics allows anonymous operations (with -u) |
| `ldap-cleartext-simple-bind` | medium | Simple binds (passwords in clear text) accepted on 389 |
| `ldaps-unavailable / ldaps-old-tls` | low | No LDAPS, or LDAPS with TLS 1.0 / 1.1 |
| `ad-domain-level-old / ad-forest-level-old` | low | Functional level 2008 R2 or older |

## How it works

* **Without an account** — rootDSE (anonymous, always allowed) gives the DC name, naming contexts and functional
  levels. A simple bind with a random user on 389 tells the signing policy: a DC that requires signing rejects every
  simple bind without TLS *before* checking the password (strongerAuthRequired), one that does not reaches credential
  validation (invalidCredentials). For channel binding, an NTLM bind with a random user over LDAPS returns
  `80090346` (SEC_E_BAD_BINDINGS) only when channel binding is enforced.
* **With `-u`** — the same tests with the real account (an unsigned NTLM bind on 389, a simple bind, an NTLM bind over
  LDAPS without a channel-binding token), and dSHeuristics is read from the configuration partition.

The results table says whether each conclusion is inferred or measured; findings say so too.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/LDAPAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/LDAPAudit/releases/latest) and `pip install` it. Without installing: `python -m ldapaudit …` from a checkout.

## Usage

```bash
# no account
ldapaudit 10.0.0.10 10.0.0.11

# with a domain user, all DCs from HostSweep, report files
ldapaudit --from hosts.json -u alice -p 'Summer2026!' -d CORP -o ldap.json -o ldap.md

# pass-the-hash
ldapaudit 10.0.0.10 -u alice -H 8846f7eaee8fb117ad06bdd830b7586c -d CORP
```

Example output (from the [test lab](#tested-against)):

```text
HOST        DC              DOMAIN     DOMAIN LVL  ANON SEARCH  LDAP SIGNING  SIMPLE BIND 389  LDAPS    CHANNEL BINDING
----------  --------------  ---------  ----------  -----------  ------------  ---------------  -------  ---------------
10.77.0.10  dc01.lab.local  lab.local  2008 R2     no           not required  allowed          TLSv1.3  not required

SEVERITY  TARGET          FINDING
--------  --------------  ------------------------------------------
HIGH      10.77.0.10:389  LDAP signing not required
MEDIUM    10.77.0.10:389  Cleartext LDAP simple bind accepted on 389
MEDIUM    10.77.0.10:636  LDAPS channel binding not enforced
LOW       10.77.0.10:389  Domain functional level 2008 R2
LOW       10.77.0.10:389  Forest functional level 2008 R2
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | optional domain account: makes signing and channel-binding results measured instead of inferred |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
hostsweep 10.0.0.0/24 -o hosts.json
ldapaudit --from hosts.json -o ldap.json
smbaudit --from hosts.json -o smb.json      # together: the NTLM relay picture
```

## Safety

Binds and reads only (rootDSE, one small search, one configuration object). Wrong-password binds with random usernames do not touch real accounts, so they cannot lock anyone out.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against a Samba AD DC both with LDAP signing required and with it disabled; the no-account inference and the credentialed measurement agreed in both configurations.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | **LDAPAudit** | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).

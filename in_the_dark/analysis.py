#!/usr/bin/env python3
"""
analysis.py
-----------

The "opening read": In the Dark's attempt at what an experienced tester
says out loud on first seeing a host - not a list of ports, but a short,
ranked, reasoned plan of where to start and why.

Everything else in the tool advises on one port at a time. This module
reasons across the whole host: it weighs the findings against each
other, spots the sequence between them (a credential found on one
service is worth trying on the others; one Active Directory user opens
the whole chain), and puts the quick, confirmed wins ahead of the slow,
uncertain ones.

Two principles hold it to the same standard as the rest of the tool:

  - It is deterministic. Every move comes from an explicit rule over
    what Nmap actually observed - there is no model guessing here, so
    the same scan always produces the same read, and every claim can be
    traced to a line of code.
  - It is honest. A confirmed fact (anonymous FTP really did log in) is
    ranked and worded differently from a version-based lead (the banner
    says vsftpd 2.3.4). Leads always say "verify"; nothing is ever
    called a vulnerability.

The engine is pure: opening_read() takes the parsed scan and returns an
OpeningRead. Rendering lives in main.py, and the HTML report reuses the
same OpeningRead, so the on-screen read and the written one can never
drift apart.
"""

from dataclasses import dataclass
from enum import Enum

from in_the_dark import guidance
from in_the_dark import known_issues
from in_the_dark import script_facts


class Tier(Enum):
    """
    How to rank a move. Lower `order` comes first. The tiers encode the
    core judgement: confirmed quick wins before broad surface before
    cross-service reasoning before unverified version leads before the
    slow groundwork you only do once nothing faster is left.
    """

    QUICK_WIN = (1, "Quick win")
    HIGH_VALUE = (2, "High-value surface")
    CRED_REUSE = (3, "Credential reuse")
    LEAD = (4, "Lead to verify")
    GROUNDWORK = (5, "Lower priority")

    def __init__(self, order, label):
        self.order = order
        self.label = label


@dataclass(frozen=True)
class Move:
    """
    One recommended move in the opening read.

    `why` is the one-line reason it earns its place. `follow_up`, when
    set, is the sequence - what this move sets up next - which is the
    part a port-by-port list can never express. `ports` are the port
    labels it concerns (e.g. "21/tcp"), for display. `attack_ids` are
    MITRE ATT&CK technique IDs, filled in by the ATT&CK layer.
    """

    title: str
    tier: Tier
    why: str
    follow_up: str | None = None
    ports: tuple = ()
    attack_ids: tuple = ()


@dataclass(frozen=True)
class OpeningRead:
    """A one-line read of what the host is, and the ranked moves."""

    headline: str
    moves: tuple = ()


# Services whose presence means "this takes a login", so a credential
# found anywhere is worth trying here before brute-forcing.
_CRED_SERVICES = {
    "ssh", "ftp", "microsoft-ds", "netbios-ssn", "smb", "ms-wbt-server",
    "wsman", "mysql", "ms-sql-s", "ms-sql", "postgresql", "pop3", "pop3s",
    "imap", "imaps", "telnet", "vnc",
}

_WEB_SERVICES = {"http", "https", "http-alt", "http-proxy", "ssl/http"}

_DB_SERVICES = {"mysql", "ms-sql-s", "ms-sql", "postgresql"}

_WINDOWS_HINTS = {"microsoft-ds", "ms-wbt-server", "wsman", "msrpc", "netbios-ssn"}


def _label(port):
    return f"{port.port}/{port.protocol}"


def _open_ports(host):
    return [p for p in host.ports if p.state == "open"]


def _service(port):
    """
    The service name to reason with. Nmap often labels WinRM's ports as
    plain HTTP, but WinRM is a login service and not a website, so the
    port number wins there, as it does in guidance.py.
    """
    if port.port in guidance._WINRM_PORTS:
        return "wsman"
    return (port.service or "").lower()


def _port_script(port, script_id):
    for script in port.scripts:
        if script.id == script_id:
            return script.output
    return None


def _os_says(host, keywords):
    """Whether Nmap's best OS guess (confident) mentions any keyword."""
    if not host.os_matches:
        return False
    best = host.os_matches[0]
    if best.accuracy is None or best.accuracy < 90:
        return False
    name = (best.name or "").lower()
    return any(word in name for word in keywords)


def _headline(host, open_ports):
    """A single honest sentence naming what the host looks like."""

    services = {_service(p) for p in open_ports}
    products = " ".join((p.product or "").lower() for p in open_ports)

    if guidance.domain_controller_note(open_ports) is not None:
        return "This looks like a Windows Active Directory domain controller."

    # SMB ports (139/445) are a weak Windows signal: Samba serves them on
    # Linux too. So only call it Windows on a strong signal (IIS, RDP,
    # WinRM, a Microsoft product string, or Nmap's own OS guess), and
    # never when Samba is present or Nmap says the OS is Unix-like -
    # otherwise the headline could claim "Windows" and then append a
    # "Linux" OS guess in the same breath.
    unixlike = _os_says(host, ("linux", "unix", "bsd")) or "samba" in products
    strong_windows = (
        "iis" in products
        or "microsoft" in products
        or bool(services & {"ms-wbt-server", "wsman", "msrpc"})
        or _os_says(host, ("windows",))
    )
    weak_smb = bool(services & _WINDOWS_HINTS)

    if (strong_windows or weak_smb) and not unixlike:
        base = "This looks like a Windows host."
    elif services & _WEB_SERVICES and services & {"smtp", "submission", "pop3", "imap", "imaps", "pop3s"}:
        base = "This looks like a Linux server running web and mail."
    elif services & _WEB_SERVICES:
        base = "This looks like a web-facing host."
    else:
        base = f"{len(open_ports)} open port{'' if len(open_ports) == 1 else 's'} to work through."

    # Add Nmap's own OS guess when it has a confident one, as a hint.
    if host.os_matches:
        best = host.os_matches[0]
        if best.accuracy is not None and best.accuracy >= 90:
            base += f" Nmap's best OS guess: {best.name}."

    return base


def _quick_wins(target, host, open_ports):
    """Moves from facts a script actually confirmed - the strongest kind."""

    moves = []

    # Host-level facts (SMB signing / guest access).
    for fact in script_facts.for_host(host):
        text = fact.text.lower()
        if "guest" in text or "null session" in text:
            moves.append(Move(
                "List SMB shares with a null/guest session",
                Tier.QUICK_WIN,
                "SMB accepted a session with no real credentials, so its "
                "shares can be listed - and sometimes read - straight away.",
                ports=("445/tcp",),
                attack_ids=("T1135", "T1087"),
            ))

    for port in open_ports:
        label = _label(port)
        for fact in script_facts.for_port(target, port):
            script = fact.script
            if script == "ftp-anon":
                moves.append(Move(
                    "Mirror anonymous FTP",
                    Tier.QUICK_WIN,
                    "Anonymous login is allowed - the files it serves often "
                    "hold configs, backups, source or credentials.",
                    follow_up="Read everything offline, then reuse any "
                              "credentials you find on the other services.",
                    ports=(label,),
                    attack_ids=("T1078", "T1552.001"),
                ))
            elif script == "http-git":
                moves.append(Move(
                    "Dump the exposed .git directory",
                    Tier.QUICK_WIN,
                    "An exposed .git can be rebuilt into the site's full "
                    "source - often with secrets in its commit history.",
                    ports=(label,),
                    attack_ids=("T1552.001", "T1213"),
                ))
            elif script == "nfs-showmount":
                moves.append(Move(
                    "Mount the NFS export",
                    Tier.QUICK_WIN,
                    "An NFS share is exported; mount it and read it, and "
                    "watch for weak permissions you can write through.",
                    ports=(label,),
                    attack_ids=("T1039", "T1135"),
                ))

    return moves


def _high_value(target, open_ports):
    """Moves for the broad, high-value surfaces: AD, the web, databases."""

    moves = []

    dc_note = guidance.domain_controller_note(open_ports)
    if dc_note is not None:
        ad_ports = tuple(
            _label(p) for p in open_ports
            if _service(p) in {"kerberos-sec", "ldap", "ldapssl", "microsoft-ds"}
        )
        moves.append(Move(
            "Work the Active Directory path",
            Tier.HIGH_VALUE,
            "The open ports look like a domain controller, and one valid "
            "user opens the whole chain.",
            follow_up="Get the domain name (from LDAP, SMB or a TLS "
                      "certificate), build a username list, then move "
                      "through Kerberos to BloodHound and escalation.",
            ports=ad_ports,
            attack_ids=("T1087.002", "T1558"),
        ))

    web_ports = [p for p in open_ports if _service(p) in _WEB_SERVICES]
    if web_ports:
        stacks = {s for s in (guidance._web_stack(p) for p in web_ports) if s}
        extra = ""
        if stacks:
            names = ", ".join(sorted(guidance._WEB_STACK_NAMES.get(s, s) for s in stacks))
            extra = f" A known stack is in play ({names}), so use its dedicated scanner."
        moves.append(Move(
            "Enumerate the web service(s)",
            Tier.HIGH_VALUE,
            "The web surface is usually the broadest way in - the content "
            "you discover and the app itself." + extra,
            follow_up="Paths, versions and credentials found here feed "
                      "almost every other service.",
            ports=tuple(_label(p) for p in web_ports),
            attack_ids=("T1595.003", "T1190"),
        ))

    db_ports = [p for p in open_ports if _service(p) in _DB_SERVICES]
    if db_ports:
        moves.append(Move(
            "Probe the database(s)",
            Tier.HIGH_VALUE,
            "A directly reachable database may take a blank or default "
            "login, and from there allow file read or command execution.",
            ports=tuple(_label(p) for p in db_ports),
            attack_ids=("T1190", "T1078"),
        ))

    return moves


def _cred_reuse(open_ports):
    """A single move on reusing credentials, when several services take them."""

    cred_ports = [p for p in open_ports if _service(p) in _CRED_SERVICES]
    services = {_service(p) for p in cred_ports}
    if len(services) < 2:
        return []

    listed = ", ".join(_label(p) for p in cred_ports)
    return [Move(
        "Reuse every credential, everywhere",
        Tier.CRED_REUSE,
        f"Several services here take logins ({listed}). Any username or "
        "password you turn up on one is worth trying on all of them "
        "before you brute-force anything.",
        ports=tuple(_label(p) for p in cred_ports),
        attack_ids=("T1078", "T1110.004"),
    )]


def _leads(open_ports):
    """Named known-issue leads, as moves - always to verify, never claimed."""

    moves = []
    seen = set()
    for port in open_ports:
        generator = _port_script(port, "http-generator")
        issue = known_issues.lead_for(port.product, port.version, generator)
        if issue and issue not in seen:
            seen.add(issue)
            moves.append(Move(
                f"Verify the {port.product or 'service'} version lead",
                Tier.LEAD,
                issue,
                ports=(_label(port),),
                attack_ids=("T1595.002",),
            ))
    return moves


def _groundwork(open_ports):
    """The slow, low-odds work to leave until faster paths are exhausted."""

    moves = []
    ssh_ports = [p for p in open_ports if _service(p) == "ssh"]
    if ssh_ports:
        moves.append(Move(
            "Leave SSH until you have credentials",
            Tier.GROUNDWORK,
            "Modern SSH is hard to attack blind - don't burn time "
            "brute-forcing it. Come back once you have credentials from "
            "elsewhere.",
            ports=tuple(_label(p) for p in ssh_ports),
            attack_ids=("T1110",),
        ))
    return moves


def opening_read(target, scan_result):
    """
    Build the opening read for a scan. Returns an OpeningRead, or None
    when there is nothing to read (no host, or no open ports).

    `target` is the address or hostname used in any example commands;
    `scan_result` is the parsed results.ScanResult.
    """

    if scan_result is None or scan_result.host is None:
        return None

    host = scan_result.host
    open_ports = _open_ports(host)
    if not open_ports:
        return None

    moves = []
    moves += _quick_wins(target, host, open_ports)
    moves += _high_value(target, open_ports)
    moves += _cred_reuse(open_ports)
    moves += _leads(open_ports)
    moves += _groundwork(open_ports)

    if not moves:
        moves = [Move(
            "Work each open service in turn",
            Tier.HIGH_VALUE,
            "Nothing here stands out as a quick win, so enumerate each "
            "service in order, using the per-port guidance below.",
            ports=tuple(_label(p) for p in open_ports),
            attack_ids=("T1046",),
        )]

    # Stable sort by tier: equal tiers keep the order they were added.
    moves.sort(key=lambda move: move.tier.order)

    return OpeningRead(headline=_headline(host, open_ports), moves=tuple(moves))

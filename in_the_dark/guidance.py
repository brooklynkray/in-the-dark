#!/usr/bin/env python3
"""
guidance.py
-----------

Turns a parsed scan result into "where to look next" guidance, one
open port at a time.

This is the module that makes In the Dark more than a friendlier Nmap:
instead of only reporting what is open, it explains, for each open
service, what it is, why it matters, what to check next, and which
established tools do that job. It is aimed at someone who has a scan
result in front of them and is asking "now what?".

Design, and the reasons for it:

- Pure and deterministic. Every producer here takes data and returns a
  Guidance object. Nothing runs a subprocess, prints, touches the
  filesystem, or looks at the local machine. That keeps the judgement
  fully unit-testable without a live target, and keeps the one
  system-dependent step (is a suggested tool installed?) in the
  presentation layer, where it belongs.

- Reacts to evidence Nmap actually has, and never invents certainty.
  The producers branch on real fields of a PortResult - whether the
  service was confirmed or only guessed from the port number
  (`method`), whether a product and version were identified, whether
  the service is TLS-wrapped (`tunnel`), and the port number itself.
  A product/version match becomes a lead to verify with searchsploit,
  never a claim that the target is vulnerable: banners can be faked,
  and Linux distributions backport security fixes, so a version string
  alone proves nothing.

- One explicit producer per service, not a rules engine. Each service
  is a small function chosen by a plain lookup, so the logic for a
  service lives in one readable place. There is no metadata-driven
  loop and no plugin framework - that complexity is not earned here.

- Tool-neutral. Suggested tools are named plainly (whatweb, gobuster,
  ...), not labelled "Kali tools". They are standard security tools
  available on most distributions; they are simply not preinstalled
  everywhere. Whether a given tool is present is decided at display
  time on the machine actually running In the Dark.
"""

import dataclasses
import ipaddress
import re
from dataclasses import dataclass

from in_the_dark import known_issues
from in_the_dark import script_facts
from in_the_dark.results import PortResult


@dataclass(frozen=True)
class SuggestedCommand:
    """
    One suggested command line and what it is for.

    `tool` is the executable the command starts with (e.g. "gobuster").
    It is kept separate so the presentation layer can check whether
    that tool is installed on this machine, without having to parse it
    back out of `command`.
    """

    command: str
    purpose: str
    tool: str


@dataclass(frozen=True)
class Guidance:
    """
    Structured next-step guidance for one open port. Deliberately not
    a single blob of text: the parts are separate so the presentation
    layer can lay them out consistently, and so tests can assert on
    each part on its own.

    `caution` is the one heads-up that should stand out visually - used
    when the service was only guessed from the port number, so every
    other suggestion here is provisional until it is confirmed.
    """

    what: str
    why: str
    checks: tuple[str, ...]
    commands: tuple[SuggestedCommand, ...] = ()
    notes: tuple[str, ...] = ()
    caution: str | None = None
    # Things Nmap's scripts confirmed (script_facts.Fact), filled in by
    # guidance_for_ports() - stronger than a version-based lead.
    facts: tuple = ()


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _was_guessed(port: PortResult) -> bool:
    """
    True when Nmap named the service from its port-number table rather
    than a real probe response (`method == "table"`). That is exactly
    the case where the service name is least trustworthy, so guidance
    built on it has to say so.
    """
    return port.method == "table"


def _searchsploit_lead(port: PortResult) -> str | None:
    """
    Build a searchsploit lead from an identified product AND version,
    or None. A product name alone (e.g. Nmap's generic "PostgreSQL DB")
    returns every exploit ever written for that product - noise, not a
    lead - so no version means no lead. Phrased as a lead to verify,
    never as a confirmed finding - see the module docstring.
    """
    if not port.product or not port.version:
        return None

    term = f"{port.product} {port.version}"

    return (
        f"{term}: look for known issues with 'searchsploit {term}'. "
        "Treat any hit as a lead to verify against this target, not a "
        "confirmed vulnerability - versions can be faked and distributions "
        "backport fixes."
    )


def _guessed_caution(port: PortResult, service_label: str) -> str | None:
    """
    The standard "confirm this first" heads-up, shared by every
    producer, for when the service was only guessed from the port
    number. Keeps the wording identical across services.
    """
    if not _was_guessed(port):
        return None
    return (
        "This service was guessed from the port number, not confirmed by a "
        f"probe. Enable service/version detection and scan again before "
        f"trusting that it is {service_label} - the suggestions here assume "
        "it is."
    )


# ---------------------------------------------------------------------------
# Per-service producers
# ---------------------------------------------------------------------------

_HTTP_SERVICES = {"http", "https", "http-proxy", "http-alt", "https-alt"}
_STANDARD_HTTP_PORTS = {80, 8080, 8000, 8888}
_STANDARD_HTTPS_PORTS = {443, 8443}


def _http_base_url(target: str, port: PortResult) -> tuple[str, bool]:
    """
    Build the base URL to put in example commands, and report whether
    the service is over TLS. The port is included unless it is the
    default for the scheme, so the command is correct to paste as-is.
    """
    is_tls = (
        port.tunnel == "ssl"
        or port.service in ("https", "https-alt")
        or port.port in _STANDARD_HTTPS_PORTS
    )
    scheme = "https" if is_tls else "http"

    # An IPv6 address needs square brackets in a URL, or its colons
    # are read as the start of a port number.
    if ":" in target and not target.startswith("["):
        target = f"[{target}]"

    default_port = 443 if is_tls else 80
    if port.port == default_port:
        return f"{scheme}://{target}", is_tls
    return f"{scheme}://{target}:{port.port}", is_tls


# Web stacks In the Dark can name from what Nmap reported, and the tool
# that enumerates each one. Detection is only a lead - Nmap can be wrong,
# a banner can be faked - so the advice always says "looks like".
_WEB_STACK_TOOLS = {
    "wordpress": SuggestedCommand(
        "wpscan --url {base} --enumerate vp,vt,u",
        "enumerate WordPress plugins, themes and users",
        "wpscan",
    ),
    "drupal": SuggestedCommand(
        "droopescan scan drupal -u {base}",
        "enumerate the Drupal version, modules and users",
        "droopescan",
    ),
    "joomla": SuggestedCommand(
        "joomscan --url {base}",
        "enumerate the Joomla version and components",
        "joomscan",
    ),
}

# File extension worth adding to a content brute-force, by stack.
_WEB_STACK_EXTENSION = {"wordpress": "php", "drupal": "php", "joomla": "php"}

# How each stack is spelled when shown (so it isn't "Wordpress").
_WEB_STACK_NAMES = {"wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla"}


def _port_script(port: PortResult, script_id: str) -> str | None:
    """The output of one script that ran against this port, if it did."""
    for script in port.scripts:
        if script.id == script_id:
            return script.output
    return None


def _web_stack(port: PortResult) -> str | None:
    """
    Best guess at the CMS or framework behind a web service, as a
    lower-case key, or None. Reads Nmap's product/version/extrainfo and
    its http-generator script (the page's own "generator" meta tag). A
    guess, never a fact.
    """
    parts = [
        port.product, port.version, port.extrainfo,
        _port_script(port, "http-generator"),
    ]
    haystack = " ".join(part for part in parts if part).lower()
    for name in _WEB_STACK_TOOLS:
        if name in haystack:
            return name
    return None


def _http_guidance(target: str, port: PortResult) -> Guidance:
    base, is_tls = _http_base_url(target, port)

    checks = [
        "Fingerprint the stack: which web server, framework and, if any, CMS.",
        "Brute-force for hidden paths and files - admin panels, backups, "
        "uploads.",
        "Read the page source, and check robots.txt and sitemap.xml for "
        "paths the site itself points at.",
    ]
    commands = [
        SuggestedCommand(
            f"whatweb {base}",
            "fingerprint the server, framework and any CMS",
            "whatweb",
        ),
        SuggestedCommand(
            f"gobuster dir -u {base} -w <wordlist>",
            "brute-force for hidden paths and files",
            "gobuster",
        ),
        SuggestedCommand(
            f"nikto -h {base}",
            "scan the web server for known issues and misconfigurations",
            "nikto",
        ),
    ]
    notes = []

    stack = _web_stack(port)
    if stack:
        tool = _WEB_STACK_TOOLS[stack]
        checks.insert(
            1,
            f"This looks like {_WEB_STACK_NAMES[stack]}: enumerate it directly "
            f"with {tool.tool}, since outdated plugins, themes and add-ons are "
            "the usual way in.",
        )
        commands.append(
            dataclasses.replace(tool, command=tool.command.format(base=base))
        )
        extension = _WEB_STACK_EXTENSION.get(stack)
        if extension:
            notes.append(
                f"When you brute-force paths, add -x {extension} so gobuster "
                f"also finds the .{extension} files this stack uses."
            )

    product = (port.product or "").lower()
    if "iis" in product or "microsoft" in product:
        notes.append(
            "Microsoft IIS means a Windows host: line this up with any SMB, "
            "WinRM or RDP ports, and look for .asp/.aspx pages and known IIS "
            "paths."
        )

    if is_tls:
        checks.append(
            "Read the TLS certificate - its subject and SAN fields often "
            "leak internal hostnames worth adding to your scan and hosts "
            "file."
        )
        commands.append(
            SuggestedCommand(
                f"openssl s_client -connect {target}:{port.port}",
                "read the TLS certificate for hostnames",
                "openssl",
            )
        )

    standard = _STANDARD_HTTPS_PORTS if is_tls else _STANDARD_HTTP_PORTS
    if port.port not in standard:
        notes.append(
            f"Port {port.port} is an unusual place for a web service, which "
            "is a common home for admin panels, dev servers and APIs. Worth "
            "a close look."
        )

    lead = _searchsploit_lead(port)
    if lead:
        notes.append(lead)

    caution = None
    if _was_guessed(port):
        caution = (
            "This service was guessed from the port number, not confirmed by "
            "a probe. Enable service/version detection and scan again before "
            "trusting that it is really HTTP - the suggestions below assume "
            "it is."
        )

    return Guidance(
        what="A web service. The most common foothold on a lab box.",
        why=(
            "Web apps carry the widest range of issues: hidden pages, login "
            "forms, file uploads, and known flaws in the server or the app "
            "running on it."
        ),
        checks=tuple(checks),
        commands=tuple(commands),
        notes=tuple(notes),
        caution=caution,
    )


def _tcpwrapped_guidance(target: str, port: PortResult) -> Guidance:
    """
    "tcpwrapped" is not a service. It is what Nmap reports when the TCP
    handshake succeeds but the port closes the connection before sending
    anything, so Nmap cannot identify it. Explaining that - and the usual
    causes - is far more useful than treating the word as a product name.
    """
    checks = [
        "Try connecting with TLS rather than plain text: many "
        "\"tcpwrapped\" ports are really an encrypted service (port 465, "
        "for example, is usually SMTP over TLS).",
        "Match the port number to its usual service (465 SMTPS, 636 "
        "LDAPS, and so on) and test that protocol directly.",
        "If it keeps closing the connection, it may be filtered by a "
        "firewall or tcpwrapper to certain clients - note it and move on.",
    ]
    commands = ()
    if port.protocol == "tcp":
        commands = (
            SuggestedCommand(
                f"openssl s_client -connect {target}:{port.port}",
                "connect with TLS and read any banner or certificate",
                "openssl",
            ),
        )
    return Guidance(
        what=(
            "Not a real service: Nmap could open the port but it closed "
            "the connection before identifying itself (Nmap calls this "
            "\"tcpwrapped\")."
        ),
        why=(
            "Something is listening, since the TCP handshake worked, but it "
            "hung up before sending a banner. That usually means a firewall "
            "or tcpwrapper is restricting who may talk to it, or the service "
            "speaks TLS or another protocol the client must start first."
        ),
        checks=tuple(checks),
        commands=commands,
    )


def _generic_guidance(target: str, port: PortResult) -> Guidance:
    """
    Fallback for any open service without its own producer yet, so no
    open port is ever left with nothing to say. Keeps to advice that is
    true for any service: confirm what it is, research its normal
    behaviour, and treat a known version as a lead.
    """
    service = port.service or "unknown"

    if service == "tcpwrapped":
        return _tcpwrapped_guidance(target, port)

    if _was_guessed(port):
        identify = (
            "Confirm what it is: the name is only a guess from the port "
            "number. Scan again with service/version detection on."
        )
    elif port.product and port.version:
        identify = (
            f"Confirm what it is: Nmap identified {port.product} "
            f"{port.version}. Connect to it yourself and check the banner "
            "or response matches."
        )
    elif port.product:
        identify = (
            f"Find the version: Nmap identified {port.product} but not "
            "which version. Connect to it and read its banner or error "
            "messages - you need the version before looking for known issues."
        )
    else:
        identify = (
            "Identify the product: Nmap recognised the protocol but not "
            "the software behind it. Connect to it and read any banner."
        )

    checks = [
        identify,
        "Research how this service normally behaves and its default "
        "configuration, so you can spot what is out of place.",
    ]
    notes = []

    lead = _searchsploit_lead(port)
    if lead:
        checks.append("Look up the identified product and version as a lead.")
        notes.append(lead)

    commands = ()
    if port.protocol == "tcp" and not _was_guessed(port):
        commands = (
            SuggestedCommand(
                f"nc -nv {target} {port.port}",
                "connect and read whatever the service sends first",
                "nc",
            ),
        )

    caution = None
    if _was_guessed(port):
        caution = (
            "The service name was guessed from the port number, not "
            "confirmed. Enable service/version detection and scan again "
            "before trusting it."
        )

    return Guidance(
        what=f"The {service} service on port {port.port}.",
        why=(
            "Any open port is a potential way in or an information leak, even "
            "where In the Dark has no specific playbook for it yet."
        ),
        checks=tuple(checks),
        commands=commands,
        notes=tuple(notes),
        caution=caution,
    )


def _ftp_guidance(target: str, port: PortResult) -> Guidance:
    notes = []
    lead = _searchsploit_lead(port)
    if lead:
        notes.append(lead)

    # ftp(1) takes the port as a second argument; curl and wget need it in
    # the URL. Default FTP port is 21, so only add it when it differs.
    ftp_cmd = f"ftp {target}" if port.port == 21 else f"ftp {target} {port.port}"
    authority = target if port.port == 21 else f"{target}:{port.port}"

    return Guidance(
        what="File Transfer Protocol.",
        why=(
            "A frequent quick win: it often allows anonymous login, and the "
            "files it serves - or accepts, if the directory is writable - can "
            "hand you credentials, source code or a foothold."
        ),
        checks=(
            "Try an anonymous login (user 'anonymous', any password) and list "
            "what is there.",
            "If anonymous works, mirror the whole thing and read it offline - "
            "look for configs, backups, source and files with passwords in "
            "them.",
            "Test whether you can upload a file; a writable FTP directory that "
            "the web server also serves is a path to a web shell.",
            "If it wants real credentials, come back once you have found some "
            "elsewhere and reuse them here.",
        ),
        commands=(
            SuggestedCommand(
                ftp_cmd,
                "connect, then log in as 'anonymous' to test anonymous access",
                "ftp",
            ),
            SuggestedCommand(
                f"curl ftp://{authority}/ --user anonymous:anonymous",
                "list the root anonymously, without an interactive session",
                "curl",
            ),
            SuggestedCommand(
                f"wget -m --no-passive ftp://anonymous:anonymous@{authority}/",
                "mirror everything anonymous FTP exposes, to read offline",
                "wget",
            ),
        ),
        notes=tuple(notes),
        caution=_guessed_caution(port, "FTP"),
    )


def _smb_guidance(target: str, port: PortResult) -> Guidance:
    notes = []
    lead = _searchsploit_lead(port)
    if lead:
        notes.append(lead)

    return Guidance(
        what="Windows file sharing (SMB/CIFS).",
        why=(
            "Commonly misconfigured on lab boxes. A null (unauthenticated) "
            "session can often list shares, users and the OS version, and "
            "sometimes read files outright."
        ),
        checks=(
            "List shares with a null session - no username or password.",
            "Check what access you actually have to each share (read, "
            "write), not just that it is there - a writable share can be a "
            "foothold.",
            "Connect to any readable share and pull the files; note anything "
            "that looks like a config, backup or script.",
            "Enumerate users, groups and the OS version for later use.",
        ),
        commands=(
            SuggestedCommand(
                f"smbclient -L //{target}/ -N",
                "list shares with no credentials",
                "smbclient",
            ),
            SuggestedCommand(
                f"smbmap -H {target}",
                "list shares and show your read/write access to each",
                "smbmap",
            ),
            SuggestedCommand(
                f"netexec smb {target}",
                "read the OS, domain, SMB version and signing status",
                "netexec",
            ),
            SuggestedCommand(
                f"enum4linux -a {target}",
                "broad SMB enumeration: shares, users and OS",
                "enum4linux",
            ),
        ),
        notes=tuple(notes),
        caution=_guessed_caution(port, "SMB"),
    )


# Ghostcat (CVE-2020-1938) was fixed in these Tomcat releases; each
# branch before them is affected. Used only to phrase a lead.
_GHOSTCAT_FIXED = {7: (7, 0, 100), 8: (8, 5, 51), 9: (9, 0, 31)}


def ghostcat_range(version: str | None) -> bool | None:
    """
    True if a Tomcat version string falls in the Ghostcat-affected
    range, False if it is at or past the fix, None if it can't be told
    (no version, an unusual format, or a branch not listed).
    """
    if not version:
        return None
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        return None
    parts = tuple(int(part) for part in match.groups())
    fixed = _GHOSTCAT_FIXED.get(parts[0])
    if fixed is None:
        return None
    if parts[0] == 8 and parts[1] != 5:
        return True if parts[1] < 5 else None
    return parts < fixed


def _ajp_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what=(
            "Apache JServ Protocol (AJP) - the back channel Tomcat uses to "
            "talk to a front-end web server."
        ),
        why=(
            "It is meant to stay internal. Exposed, it talks straight to "
            "Tomcat, and older Tomcat versions are affected by Ghostcat "
            "(CVE-2020-1938), which can read files from the web app such "
            "as WEB-INF/web.xml - a common place for credentials."
        ),
        checks=(
            "Find the Tomcat version - usually on the HTTP port next to it "
            "(often 8080). Ghostcat affects Tomcat before 9.0.31, 8.5.51 "
            "and 7.0.100.",
            "If the version is in that range, test for Ghostcat by trying "
            "to read WEB-INF/web.xml.",
            "Look for credentials in anything you can read, and try them on "
            "the Tomcat manager (/manager/html).",
        ),
        commands=(
            SuggestedCommand(
                f"nmap -p {port.port} --script ajp-methods,ajp-headers {target}",
                "check the AJP service with Nmap's own AJP scripts",
                "nmap",
            ),
            SuggestedCommand(
                "searchsploit ghostcat",
                "find public Ghostcat exploits to read and verify",
                "searchsploit",
            ),
        ),
        notes=(),
        caution=_guessed_caution(port, "AJP"),
    )


def _ssh_guidance(target: str, port: PortResult) -> Guidance:
    notes = []
    lead = _searchsploit_lead(port)
    if lead:
        notes.append(lead)

    return Guidance(
        what="Secure Shell - remote administration.",
        why=(
            "Almost always open and almost never the initial way in by itself: "
            "modern SSH is hard to attack blind, so don't burn time "
            "brute-forcing it. Its value is later, once you have found "
            "credentials elsewhere."
        ),
        checks=(
            "Record the version string and host key - useful for spotting a "
            "reused key or a known-vulnerable build.",
            "Audit the algorithms and configuration with ssh-audit; it also "
            "flags a build with known issues.",
            "Note which authentication methods it offers (password versus "
            "key-only); 'ssh -v' shows them as it connects.",
            "Come back to it with any usernames or credentials you find on "
            "other services rather than brute-forcing it first.",
        ),
        commands=(
            SuggestedCommand(
                f"nc {target} {port.port}",
                "grab the SSH banner and version",
                "nc",
            ),
            SuggestedCommand(
                f"ssh-audit {target}" if port.port == 22
                else f"ssh-audit -p {port.port} {target}",
                "audit the algorithms and flag a known-vulnerable build",
                "ssh-audit",
            ),
            SuggestedCommand(
                f"ssh-keyscan {target}" if port.port == 22
                else f"ssh-keyscan -p {port.port} {target}",
                "fetch the host keys, to spot a key reused across boxes",
                "ssh-keyscan",
            ),
        ),
        notes=tuple(notes),
        caution=_guessed_caution(port, "SSH"),
    )


def _looks_like_ip(value: str) -> bool:
    """True if the target is an IP literal rather than a domain name."""
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _dns_guidance(target: str, port: PortResult) -> Guidance:
    notes = []
    lead = _searchsploit_lead(port)
    if lead:
        notes.append(lead)

    # If we're already scanning by name, use it as the zone to try; if we
    # only have an IP, leave a placeholder, since a zone transfer needs a
    # domain name (from a TLS cert, a web vhost, or the box's hostname).
    domain = "<domain>" if _looks_like_ip(target) else target

    return Guidance(
        what="Domain Name System.",
        why=(
            "A misconfigured DNS server may allow a zone transfer, which dumps "
            "every record it holds - internal hostnames, subdomains and "
            "addresses you would otherwise never see. Quick to test and "
            "occasionally a jackpot."
        ),
        checks=(
            "Attempt a zone transfer - the jackpot; you need a domain name, "
            "taken from a TLS certificate, a web vhost or the box's own "
            "hostname.",
            "Dump every record type for the domain, and do reverse lookups to "
            "map names to addresses.",
            "If the zone is DNSSEC-signed, walk its NSEC/NSEC3 chain to "
            "enumerate the names it holds.",
            "Note the server software for known issues.",
        ),
        commands=(
            SuggestedCommand(
                f"dig axfr @{target} {domain}",
                "attempt a zone transfer"
                + ("" if domain != "<domain>" else " (replace <domain> with a known name)"),
                "dig",
            ),
            SuggestedCommand(
                f"dnsrecon -n {target} -d {domain}",
                "broader DNS enumeration: records, zone transfer and more",
                "dnsrecon",
            ),
            SuggestedCommand(
                f"dig any {domain} @{target}",
                "dump all record types the server will return for the domain",
                "dig",
            ),
        ),
        notes=tuple(notes),
        caution=_guessed_caution(port, "DNS"),
    )


def _kerberos_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="Kerberos - the authentication service for a Windows domain.",
        why=(
            "Port 88 is one of the strongest signs you are looking at an "
            "Active Directory domain controller. Kerberos is the way into "
            "many AD boxes: with a list of usernames you can ask the DC "
            "which accounts need no pre-authentication (AS-REP roasting), "
            "and once you have one set of credentials you can find service "
            "accounts whose tickets can be cracked offline (Kerberoasting)."
        ),
        checks=(
            "Find the domain name first - from LDAP, SMB, a TLS certificate "
            "or the box's own hostname. Almost every AD tool needs it.",
            "Enumerate valid usernames with kerbrute against the DC - it "
            "confirms which accounts exist from a wordlist, with no "
            "credentials.",
            "Build a username list from other services (web pages, SMB, "
            "LDAP) and check which accounts don't require Kerberos "
            "pre-authentication - those hand you a hash to crack offline.",
            "With any valid credentials, look for service accounts (SPNs) "
            "and request their tickets to crack offline.",
            "Kerberos is picky about clocks - if tickets are refused, sync "
            "your clock to the DC before assuming the creds are wrong.",
        ),
        commands=(
            SuggestedCommand(
                f"kerbrute userenum --dc {target} -d <domain> users.txt",
                "confirm which usernames exist, with no credentials",
                "kerbrute",
            ),
            SuggestedCommand(
                f"GetNPUsers.py <domain>/ -dc-ip {target} -usersfile users.txt -no-pass",
                "ask the DC which accounts need no pre-authentication "
                "(AS-REP roasting), using a username list",
                "GetNPUsers.py",
            ),
            SuggestedCommand(
                f"GetUserSPNs.py <domain>/<user>:<password> -dc-ip {target} -request",
                "list service accounts and request their tickets to crack "
                "offline (Kerberoasting) - needs one valid account",
                "GetUserSPNs.py",
            ),
        ),
        notes=(
            "These are standard checks on authorised AD practice boxes. "
            "Replace <domain> and the account placeholders with values you "
            "have actually found - none of this works blind.",
        ),
        caution=_guessed_caution(port, "Kerberos"),
    )


def _ldap_guidance(target: str, port: PortResult) -> Guidance:
    is_tls = port.port in (636, 3269) or port.tunnel == "ssl"
    scheme = "ldaps" if is_tls else "ldap"
    return Guidance(
        what=(
            "LDAP - the directory behind Active Directory (users, groups, "
            "computers and their attributes)."
        ),
        why=(
            "LDAP is where a domain keeps its structure. Many domains allow "
            "an anonymous bind that lets you read the naming context, user "
            "and group lists, and descriptions - and account descriptions "
            "sometimes literally contain passwords. Even read-only, it maps "
            "the whole domain for you."
        ),
        checks=(
            "Read the root DSE first (no credentials needed) to learn the "
            "domain's naming context and the DC's own hostname.",
            "Try an anonymous bind and dump users, groups and computers.",
            "Search account descriptions and comments for passwords.",
            "Come back with any credentials you find for a full, "
            "authenticated dump of the directory.",
        ),
        commands=(
            SuggestedCommand(
                f"ldapsearch -x -H {scheme}://{target} -s base namingcontexts",
                "read the directory's base info with no credentials, to "
                "learn the domain naming context",
                "ldapsearch",
            ),
            SuggestedCommand(
                f"ldapsearch -x -H {scheme}://{target} -b \"<base-dn>\" \"(objectClass=user)\"",
                "list users under the naming context from the previous "
                "command (anonymous bind, where allowed)",
                "ldapsearch",
            ),
            SuggestedCommand(
                f"netexec ldap {target} -u '' -p ''",
                "enumerate the domain anonymously (users and password policy)",
                "netexec",
            ),
        ),
        notes=(
            "<base-dn> looks like DC=corp,DC=local and comes from the first "
            "command's output.",
        ),
        caution=_guessed_caution(port, "LDAP"),
    )


def _winrm_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what=(
            "WinRM - Windows Remote Management, remote PowerShell over HTTP."
        ),
        why=(
            "WinRM is not an initial foothold - it is the payoff. Once you "
            "have valid credentials for an account in the Remote Management "
            "Users group, WinRM gives you a full interactive shell on the "
            "box. On a lab machine, an open 5985 is a strong hint that the "
            "intended path ends in credentials you use here."
        ),
        checks=(
            "Note it and move on until you have credentials - WinRM is not "
            "worth brute-forcing.",
            "Once you have a username and password (or hash), validate it "
            "with netexec first - it marks a working login with (Pwn3d!).",
            "If it works, open an interactive shell and look for the first "
            "flag and ways to escalate.",
        ),
        commands=(
            SuggestedCommand(
                f"netexec winrm {target} -u <user> -p <password>",
                "test whether credentials can log in here, before a shell",
                "netexec",
            ),
            SuggestedCommand(
                f"evil-winrm -i {target} -u <user> -p <password>",
                "open a remote PowerShell shell with credentials you have "
                "already found",
                "evil-winrm",
            ),
        ),
        notes=(
            "Save WinRM for after you have working credentials from another "
            "service - that is the intended order on almost every AD box.",
        ),
        caution=_guessed_caution(port, "WinRM"),
    )


def _rdp_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="Remote Desktop - Windows graphical remote login.",
        why=(
            "RDP rarely gets you in by itself, but once you have credentials "
            "it gives a full desktop. It is also worth recording the machine "
            "and domain name it leaks before login, and checking it isn't an "
            "old build with a known unauthenticated flaw."
        ),
        checks=(
            "Record the NetBIOS and domain names it reveals - Nmap's "
            "rdp-ntlm-info script (part of -sC) prints them without logging "
            "in.",
            "Check the encryption and whether Network Level Authentication "
            "(NLA) is required; with NLA off the host is more exposed.",
            "Note the OS build; a very old Windows may be open to BlueKeep "
            "(CVE-2019-0708), a pre-auth flaw - a lead to verify, never "
            "assume.",
            "Come back with found credentials for a desktop session rather "
            "than guessing passwords here.",
        ),
        commands=(
            SuggestedCommand(
                f"xfreerdp /v:{target} /u:<user> /p:<password> +clipboard",
                "connect to the desktop with credentials you have found",
                "xfreerdp",
            ),
            SuggestedCommand(
                f"nmap -p{port.port} --script=rdp-ntlm-info,rdp-enum-encryption "
                f"{target}",
                "read the names it leaks and whether NLA/encryption is on",
                "nmap",
            ),
        ),
        notes=(
            "Nmap's own rdp-ntlm-info runs with -sC; any domain or computer "
            "name it found is shown under \"Confirmed by Nmap's scripts\".",
        ),
        caution=_guessed_caution(port, "RDP"),
    )


def _msrpc_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="MSRPC endpoint mapper - Windows remote procedure calls.",
        why=(
            "Port 135 is another Windows/AD marker. Even without "
            "credentials, the RPC interfaces sometimes allow a null session "
            "that lists domain users and groups, which seeds the username "
            "list every later Kerberos and SMB step needs."
        ),
        checks=(
            "Try a null-session connection and enumerate users and groups.",
            "Note the machine and domain names for the rest of the "
            "assessment.",
            "Feed any usernames you collect into your Kerberos and SMB "
            "checks.",
        ),
        commands=(
            SuggestedCommand(
                f"rpcclient -U \"\" -N {target}",
                "open a null-session RPC connection (then try enumdomusers)",
                "rpcclient",
            ),
        ),
        notes=(
            "Inside rpcclient, 'enumdomusers' and 'querydominfo' are the "
            "usual first commands.",
        ),
        caution=_guessed_caution(port, "MSRPC"),
    )



def _database_lead(port):
    lead = _searchsploit_lead(port)
    notes = [lead] if lead else []
    notes.append(
        "Try the obvious weak logins first (default or blank passwords), "
        "then reuse any credentials you have already found - databases "
        "are more often reached with found creds than cracked blind."
    )
    return notes


def _mysql_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="MySQL / MariaDB database server.",
        why=(
            "A database often holds the application's user accounts and "
            "password hashes - the keys to the rest of the box. Some are "
            "left open with a blank root password or a reused one, and a "
            "logged-in session can sometimes read local files."
        ),
        checks=(
            "Try to log in - root with a blank password, then any "
            "credentials found elsewhere.",
            "Once in, list the databases and look for a users or accounts "
            "table with password hashes to crack offline.",
            "With a privileged login, try reading local files with "
            "LOAD_FILE() - sometimes a way to grab /etc/passwd or a config "
            "with secrets in it.",
            "Note the version for known issues.",
        ),
        commands=(
            SuggestedCommand(
                f"mysql -h {target} -P {port.port} -u root",
                "try a root login with no password",
                "mysql",
            ),
            SuggestedCommand(
                f"nmap -p{port.port} --script=mysql-empty-password,mysql-info,"
                f"mysql-users {target}",
                "enumerate the server, users and blank passwords without creds",
                "nmap",
            ),
        ),
        notes=tuple(_database_lead(port)),
        caution=_guessed_caution(port, "MySQL"),
    )


def _mssql_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="Microsoft SQL Server database.",
        why=(
            "MSSQL is a Windows/AD service in its own right. With "
            "credentials you can often run operating-system commands "
            "through it (xp_cmdshell) or capture the service account's "
            "hash, which makes it a common route from a database login to "
            "a shell."
        ),
        checks=(
            "Log in with any credentials you have found, or try the sa "
            "account with weak passwords.",
            "Once in, enable and use xp_cmdshell to run operating-system "
            "commands - a common jump from a database login to a shell.",
            "Or make the server authenticate to you (xp_dirtree to a share "
            "you control) and capture the service account's NetNTLM hash.",
            "Note the version and the Windows/domain context.",
        ),
        commands=(
            SuggestedCommand(
                f"impacket-mssqlclient <user>:<password>@{target} -windows-auth"
                + ("" if port.port == 1433 else f" -port {port.port}"),
                "log in to MSSQL with credentials you have found",
                "impacket-mssqlclient",
            ),
            SuggestedCommand(
                f"nmap -p{port.port} --script=ms-sql-info,ms-sql-ntlm-info,"
                f"ms-sql-empty-password {target}",
                "enumerate the instance, its Windows names and blank passwords",
                "nmap",
            ),
        ),
        notes=tuple(_database_lead(port)),
        caution=_guessed_caution(port, "MSSQL"),
    )


def _postgres_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="PostgreSQL database server.",
        why=(
            "Like any database it may hold the app's accounts and hashes. "
            "A default or weak postgres login is common on lab boxes, and "
            "a privileged session can sometimes read files or run "
            "commands."
        ),
        checks=(
            "Try the postgres account with default or weak passwords, then "
            "any credentials found elsewhere.",
            "List databases and look for tables holding users and hashes.",
            "With a superuser login, COPY ... FROM PROGRAM can run "
            "operating-system commands - a route from a database login to a "
            "shell.",
            "Note the version for known issues.",
        ),
        commands=(
            SuggestedCommand(
                f"psql -h {target} -p {port.port} -U postgres",
                "try a postgres login (it will prompt for a password)",
                "psql",
            ),
        ),
        notes=tuple(_database_lead(port)),
        caution=_guessed_caution(port, "PostgreSQL"),
    )


def _smtp_guidance(target: str, port: PortResult) -> Guidance:
    notes = []
    lead = _searchsploit_lead(port)
    if lead:
        notes.append(lead)
    return Guidance(
        what="SMTP - outgoing mail server.",
        why=(
            "SMTP rarely gets you in, but it can confirm which usernames "
            "exist on the system through the VRFY and RCPT commands. A "
            "confirmed username list feeds every later login and Kerberos "
            "step."
        ),
        checks=(
            "Read the banner - it often names the mail software and the "
            "host.",
            "Enumerate usernames with VRFY, EXPN and RCPT TO - if one is "
            "disabled another often still answers.",
            "Test whether it is an open relay (will send mail for anyone) - a "
            "finding in its own right.",
            "Note the software version for known issues.",
        ),
        commands=(
            SuggestedCommand(
                f"nc -nv {target} {port.port}",
                "connect and read the banner, then try VRFY <user>",
                "nc",
            ),
            SuggestedCommand(
                f"smtp-user-enum -M VRFY -U users.txt -t {target}",
                "check a username list against the server (try -M RCPT too)",
                "smtp-user-enum",
            ),
            SuggestedCommand(
                f"nmap -p{port.port} --script=smtp-commands,smtp-open-relay "
                f"{target}",
                "list supported commands and test for an open relay",
                "nmap",
            ),
        ),
        notes=tuple(notes),
        caution=_guessed_caution(port, "SMTP"),
    )


def _mail_retrieval_guidance(target: str, port: PortResult) -> Guidance:
    service = (port.service or "").lower()
    is_imap = "imap" in service
    name = "IMAP" if is_imap else "POP3"
    is_tls = port.tunnel == "ssl" or port.port in (993, 995)
    return Guidance(
        what=f"{name} - mailbox access ({'reads' if is_imap else 'downloads'} mail).",
        why=(
            "Not a way in by itself, but once you have a user's password "
            "their mailbox often contains more credentials, internal "
            "hostnames and hints. Worth coming back to the moment you have "
            "any account."
        ),
        checks=(
            "Note it and move on until you have a username and password.",
            "Come back and log in to read the mailbox for credentials and "
            "internal details.",
            "Record the software version for known issues.",
        ),
        commands=(
            SuggestedCommand(
                (f"openssl s_client -connect {target}:{port.port}"
                 if is_tls else f"nc -nv {target} {port.port}"),
                f"connect to {name} and read the banner"
                + (" (TLS)" if is_tls else ""),
                "openssl" if is_tls else "nc",
            ),
        ),
        notes=(
            f"Save {name} for after you have a mailbox password - that is "
            "when it pays off.",
        ),
        caution=_guessed_caution(port, name),
    )


def _telnet_guidance(target: str, port: PortResult) -> Guidance:
    notes = []
    lead = _searchsploit_lead(port)
    if lead:
        notes.append(lead)
    notes.append(
        "Telnet sends everything, passwords included, in clear text. On a "
        "lab box an open Telnet port sometimes takes a default or blank "
        "login straight to a shell."
    )
    return Guidance(
        what="Telnet - unencrypted remote login.",
        why=(
            "Old and insecure. The banner often reveals the device or OS, "
            "and weak or default credentials are common on the kind of "
            "appliance that still runs Telnet."
        ),
        checks=(
            "Connect and read the banner - it frequently names the device "
            "or OS.",
            "Try default and blank credentials, and any you have found "
            "elsewhere.",
            "Note the version for known issues.",
        ),
        commands=(
            SuggestedCommand(
                f"telnet {target} {port.port}",
                "connect and read the banner, then try a login",
                "telnet",
            ),
        ),
        notes=tuple(notes),
        caution=_guessed_caution(port, "Telnet"),
    )


def _vnc_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="VNC - remote desktop.",
        why=(
            "VNC gives a full graphical session. Many instances are "
            "protected only by a short password, and some older ones by "
            "none at all, so it is worth checking before anything heavier."
        ),
        checks=(
            "Check whether it needs a password at all.",
            "Try any VNC password you have found (they are stored "
            "separately from system passwords, often in a .vnc directory).",
            "Note the version - some have a known authentication bypass.",
        ),
        commands=(
            SuggestedCommand(
                f"vncviewer {target}:{port.port}",
                "connect to the VNC desktop",
                "vncviewer",
            ),
        ),
        notes=(
            _searchsploit_lead(port) or
            "Record the exact version: a few VNC builds have a known "
            "authentication-bypass issue worth reading up on.",
        ),
        caution=_guessed_caution(port, "VNC"),
    )


def _rpcbind_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="rpcbind / portmapper - the directory for RPC services like NFS.",
        why=(
            "rpcbind lists the RPC services the host offers and the ports "
            "they are on. The prize is usually NFS: an exported share with "
            "weak permissions can be mounted and read, and sometimes "
            "written to, with no credentials."
        ),
        checks=(
            "List the registered RPC services to see what is really "
            "running.",
            "If NFS is present, list its exports and try mounting any that "
            "look readable.",
            "Watch for root_squash being off, which can let you plant a "
            "file that runs as root.",
        ),
        commands=(
            SuggestedCommand(
                f"rpcinfo -p {target}",
                "list the RPC services the host offers",
                "rpcinfo",
            ),
            SuggestedCommand(
                f"showmount -e {target}",
                "list NFS exports, if NFS is among them",
                "showmount",
            ),
        ),
        notes=(
            "To read an export: mkdir /mnt/nfs && sudo mount -t nfs "
            f"{target}:/<export> /mnt/nfs -o nolock.",
        ),
        caution=_guessed_caution(port, "rpcbind"),
    )


def _finger_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="finger - a service that reports who is logged in.",
        why=(
            "An old service that can hand over a list of valid usernames "
            "with no credentials at all. That username list feeds every "
            "later login and Kerberos step."
        ),
        checks=(
            "Query the service for a list of users.",
            "Try common account names to confirm which exist.",
            "Feed any usernames you find into your other checks.",
        ),
        commands=(
            SuggestedCommand(
                f"finger @{target}",
                "ask the server who is logged in",
                "finger",
            ),
        ),
        notes=(
            "If finger is scriptable on this box, a username wordlist can "
            "enumerate accounts quickly - a classic on older Unix targets.",
        ),
        caution=_guessed_caution(port, "finger"),
    )


def _snmp_guidance(target: str, port: PortResult) -> Guidance:
    return Guidance(
        what="SNMP - network management (usually over UDP 161).",
        why=(
            "SNMP with a default community string ('public') is a goldmine: "
            "it can list running processes, network connections, installed "
            "software, user accounts and sometimes credentials passed on a "
            "command line."
        ),
        checks=(
            "Try the default community strings 'public' and 'private', and a "
            "short wordlist - onesixtyone does this fast.",
            "If one works, walk the whole tree; snmp-check lays out users, "
            "processes, software and network nicely.",
            "Look carefully at process arguments - passwords are sometimes "
            "visible there.",
            "Try SNMP v1 as well as v2c - some servers only answer v1.",
        ),
        commands=(
            SuggestedCommand(
                f"snmpwalk -v2c -c public {target}",
                "walk the SNMP tree with the default community string",
                "snmpwalk",
            ),
            SuggestedCommand(
                f"onesixtyone {target} public private",
                "quickly find which community strings are valid",
                "onesixtyone",
            ),
            SuggestedCommand(
                f"snmp-check {target} -c public",
                "formatted enumeration: users, processes, software, network",
                "snmp-check",
            ),
        ),
        notes=(
            "SNMP is UDP. If this showed up, you scanned UDP or Nmap "
            "guessed it from the port - confirm it is really answering "
            "before trusting the suggestions.",
        ),
        caution=_guessed_caution(port, "SNMP"),
    )


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
#
# A plain lookup from service name to producer. Adding a service later
# is one (service set, producer) pair here plus one producer function
# above - no framework, no registration machinery. Service names are
# Nmap's own: DNS is "domain", Windows SMB is usually "microsoft-ds".

_SERVICE_PRODUCERS = (
    (_HTTP_SERVICES, _http_guidance),
    ({"ftp"}, _ftp_guidance),
    ({"microsoft-ds", "netbios-ssn", "smb"}, _smb_guidance),
    ({"ajp13", "ajp"}, _ajp_guidance),
    ({"ssh"}, _ssh_guidance),
    ({"domain", "dns"}, _dns_guidance),
    ({"kerberos-sec", "kpasswd5"}, _kerberos_guidance),
    ({"ldap", "ldapssl", "globalcat", "globalcatLDAPssl"}, _ldap_guidance),
    ({"ms-wbt-server"}, _rdp_guidance),
    ({"msrpc"}, _msrpc_guidance),
    ({"wsman"}, _winrm_guidance),
    ({"mysql"}, _mysql_guidance),
    ({"ms-sql-s", "ms-sql"}, _mssql_guidance),
    ({"postgresql"}, _postgres_guidance),
    ({"smtp", "submission"}, _smtp_guidance),
    ({"pop3", "pop3s", "imap", "imaps"}, _mail_retrieval_guidance),
    ({"telnet"}, _telnet_guidance),
    ({"vnc", "vnc-http"}, _vnc_guidance),
    ({"rpcbind", "nfs"}, _rpcbind_guidance),
    ({"finger"}, _finger_guidance),
    ({"snmp"}, _snmp_guidance),
)

_PRODUCERS = {
    service: producer
    for services, producer in _SERVICE_PRODUCERS
    for service in services
}


# WinRM listens on 5985 (HTTP) and 5986 (HTTPS). Nmap often labels
# those ports just "http", which would otherwise get ordinary web
# guidance - so the port number wins for these two.
_WINRM_PORTS = {5985: False, 5986: True}


def _producer_for(port: PortResult):
    """
    Pick the guidance producer for one open port: by Nmap's service
    name, except that ports 5985/5986 are always treated as WinRM even
    when Nmap only saw an HTTP server there.
    """
    if port.port in _WINRM_PORTS:
        return _winrm_guidance
    return _PRODUCERS.get((port.service or "").lower(), _generic_guidance)


def guidance_for(target: str, port: PortResult) -> Guidance | None:
    """
    Return guidance for one open port, or None if there is nothing to
    advise on (a port that is not open). The service name is matched
    case-insensitively; anything without its own producer falls back to
    generic guidance, so an open port always gets something.
    """
    if port.state != "open":
        return None

    return _producer_for(port)(target, port)


@dataclass(frozen=True)
class PortGuidance:
    """
    Guidance for one port in the context of the whole scan. When
    `same_as` is set, this port is another way into a service already
    covered (SMB on 139 and 445) and `advice` is None.
    """

    port: PortResult
    advice: Guidance | None
    same_as: PortResult | None = None


# Services that commonly listen on more than one port at once, where
# the advice for the second port would only repeat the first.
_SHARED_SERVICE_PRODUCERS = (_smb_guidance,)


# Services that, taken together, say "Windows domain controller".
# Kerberos is the strongest single tell; a DC almost always shows
# several of these at once.
_DC_SERVICE_HINTS = {
    "kerberos-sec": "Kerberos (88)",
    "ldap": "LDAP (389)",
    "ldapssl": "LDAPS (636)",
    "globalcat": "global catalog (3268)",
    "msrpc": "MSRPC (135)",
    "microsoft-ds": "SMB (445)",
    "netbios-ssn": "SMB (139)",
}


def domain_controller_note(ports) -> str | None:
    """
    If an open-port set looks like a Windows domain controller, return
    a one-line summary to show once at the top of the guidance. Needs
    Kerberos plus at least one more AD service, so a lone SMB box does
    not trip it.
    """
    seen = {}
    for port in ports:
        if port.state != "open":
            continue
        service = (port.service or "").lower()
        if service in _DC_SERVICE_HINTS:
            seen[service] = _DC_SERVICE_HINTS[service]

    if "kerberos-sec" not in seen or len(seen) < 2:
        return None

    where = ", ".join(seen[s] for s in _DC_SERVICE_HINTS if s in seen)
    return (
        "This looks like an Active Directory domain controller "
        f"({where}). Find the domain name first - from LDAP, SMB or a "
        "TLS certificate - then build a username list; almost every AD "
        "step needs both. Treat this as a strong lead, not a certainty."
    )


def guidance_for_ports(target: str, ports) -> list[PortGuidance]:
    """
    Guidance for every open port of a scan, with three scan-wide touches
    that per-port guidance can't make:

    - SMB on both 139 and 445 is one service: the second port points to
      the first instead of repeating it.
    - AJP gets a Ghostcat lead from the Tomcat version Nmap found on
      another port, if there is one.
    - A TLS certificate shown on more than one port is listed in full
      once; later ports point back to it instead of repeating the names.
    """
    entries = []
    first_by_producer = {}
    seen_cert_texts = {}

    tomcat = [
        p for p in ports
        if p.state == "open" and p.product and "tomcat" in p.product.lower()
    ]

    for port in ports:
        if port.state != "open":
            continue

        producer = _producer_for(port)

        if producer in _SHARED_SERVICE_PRODUCERS:
            first = first_by_producer.get(producer)
            if first is not None:
                entries.append(PortGuidance(port, None, same_as=first))
                continue
            first_by_producer[producer] = port

        advice = producer(target, port)

        if producer is _ajp_guidance and tomcat:
            advice = _with_ghostcat_lead(advice, tomcat[0])

        label = f"{port.port}/{port.protocol}"
        facts = [
            script_facts.collapse_repeated_cert(fact, label, seen_cert_texts)
            for fact in script_facts.for_port(target, port)
        ]
        if facts:
            advice = dataclasses.replace(advice, facts=tuple(facts))

        # A named known-issue lead (e.g. vsftpd 2.3.4's backdoor) is more
        # specific than the generic searchsploit lead, so it goes first. The
        # http-generator string lets a CMS version match too (e.g. Drupal 7).
        issue = known_issues.lead_for(
            port.product, port.version, _port_script(port, "http-generator")
        )
        if issue:
            advice = dataclasses.replace(advice, notes=(issue,) + advice.notes)

        entries.append(PortGuidance(port, advice))

    return entries


def _with_ghostcat_lead(advice: Guidance, tomcat: PortResult) -> Guidance:
    where = f"{tomcat.port}/{tomcat.protocol}"
    in_range = ghostcat_range(tomcat.version)
    if in_range is True:
        lead = (
            f"Tomcat {tomcat.version} on {where} is in the Ghostcat-affected "
            "range. That makes this AJP port a strong lead to verify - not "
            "a confirmed vulnerability: distributions sometimes backport fixes."
        )
    elif in_range is False:
        lead = (
            f"Tomcat {tomcat.version} on {where} is at or past the Ghostcat "
            "fix, so Ghostcat is unlikely here. AJP is still worth checking."
        )
    else:
        lead = (
            f"Tomcat is running on {where}, but its version couldn't be "
            "matched to the Ghostcat range - find the exact version first."
        )
    return dataclasses.replace(advice, notes=advice.notes + (lead,))

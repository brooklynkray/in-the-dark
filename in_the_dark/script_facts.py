#!/usr/bin/env python3
"""
script_facts.py
---------------

Turn the results of Nmap's default scripts (-sC) into plain facts.

Version numbers only ever give leads ("this version *may* be
affected"). Script results are different: the script actually tried
something and reported what happened, e.g. ftp-anon logged in as
"anonymous" and it worked. Those are worth calling out separately, as
things Nmap confirmed, so the learner knows what to try first.

Only a small set of well-known scripts is interpreted, by matching the
fixed wording Nmap's own scripts use. Anything else is still shown as
raw script output elsewhere, just not turned into a fact - a script
whose output can't be matched is never guessed at.

Security: script output reflects the target's responses, so it is
untrusted. Anything taken from it that ends up inside a suggested
command (a hostname for /etc/hosts) is validated first with
target.is_valid_hostname(), so a hostile server can't inject shell
syntax into a command the learner might copy. Suggested commands are
only ever printed, never run.
"""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from in_the_dark import target as target_module

# Script output that is pure noise for a learner (raw response
# fingerprints Nmap prints for unrecognised services).
NOISY_SCRIPTS = frozenset({"fingerprint-strings"})

MAX_LISTED = 10


@dataclass(frozen=True)
class Fact:
    """One thing a script confirmed, with an optional next command."""

    script: str
    text: str
    command: str | None = None


def collapse_repeated_cert(fact, label, seen):
    """
    Avoid repeating one TLS certificate's name list on every port.

    A server with a single SAN certificate presents it on each of its TLS
    ports, so the same long list of names would otherwise appear once per
    port. Called for each fact in port order, with `seen` a dict the
    caller carries across ports: the first port to show a certificate
    keeps the full fact; a later port that shows the exact same text gets
    a short pointer back to it. `label` is the current port's label (e.g.
    "443/tcp"). Non-certificate facts are returned unchanged.
    """
    if fact.script != "ssl-cert":
        return fact
    first = seen.get(fact.text)
    if first is not None:
        return Fact("ssl-cert", f"Same TLS certificate as {first} (names listed above).")
    seen[fact.text] = label
    return fact


def _script(port_or_host_scripts, script_id):
    for script in port_or_host_scripts:
        if script.id == script_id:
            return script.output
    return None


def _shorten(items, limit=MAX_LISTED):
    items = list(items)
    shown = ", ".join(items[:limit])
    if len(items) > limit:
        shown += f", and {len(items) - limit} more"
    return shown


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _valid_hostname(name):
    name = name.strip().rstrip(".").lower()
    if not name or _is_ip(name) or not target_module.is_valid_hostname(name):
        return None
    return name


def _hosts_entry(target, hostnames):
    """An /etc/hosts line for name-based (virtual) hosting, or None."""
    if not hostnames or not _is_ip(target):
        return None
    return f'echo "{target} {" ".join(hostnames)}" | sudo tee -a /etc/hosts'


# ---------------------------------------------------------------------------
# Per-script readers. Each takes the script's output text and returns a
# list of Facts. They match the fixed phrases Nmap's scripts print.
# ---------------------------------------------------------------------------

def _ftp_anon(output, target, port):
    if "Anonymous FTP login allowed" not in output:
        return []
    return [Fact(
        "ftp-anon",
        "Anonymous FTP login is allowed. Log in with the username "
        "'anonymous' and any password, then list and download files.",
        f"ftp {target} {port.port}",
    )]


def _http_title(output, target, port):
    match = re.match(r"Did not follow redirect to (\S+)", output)
    if match:
        host = _valid_hostname(urlsplit(match.group(1)).hostname or "")
        if host is None:
            return []
        return [Fact(
            "http-title",
            f"The site redirects to the name '{host}'. It uses name-based "
            "(virtual) hosting: add the name to /etc/hosts, then browse "
            "and scan it by name - the IP address alone may show "
            "nothing useful.",
            _hosts_entry(target, [host]),
        )]

    title = output.strip().splitlines()[0] if output.strip() else ""
    if not title or title.startswith("Site doesn't have a title"):
        return []
    if len(title) > 120:
        title = title[:117] + "..."
    return [Fact("http-title", f'Page title: "{title}".')]


def _http_robots(output, target, port):
    match = re.match(r"(\d+) disallowed entr(?:y|ies)", output.strip())
    if not match:
        return []
    paths = []
    for line in output.strip().splitlines()[1:]:
        paths.extend(part for part in line.split() if part.startswith("/"))
    if not paths:
        return []
    return [Fact(
        "http-robots.txt",
        f"robots.txt asks search engines to skip {match.group(1)} "
        f"path(s): {_shorten(paths)}. Hidden paths are worth a look.",
    )]


def _http_methods(output, target, port):
    match = re.search(r"Potentially risky methods:\s*(.+)", output)
    if not match:
        return []
    methods = match.group(1).split()
    text = f"The server allows potentially risky HTTP methods: {', '.join(methods)}."
    if "PUT" in methods:
        text += " PUT may let you upload files - test it."
    return [Fact("http-methods", text)]


def _http_git(output, target, port):
    if "Git repository found" not in output:
        return []
    return [Fact(
        "http-git",
        "A .git folder is exposed on the web server. The site's source "
        "code - and sometimes passwords in its history - may be "
        "downloadable.",
    )]


def _ssl_cert(output, target, port):
    names = []
    common = re.search(r"Subject: commonName=([^/\s]+)", output)
    if common:
        names.append(common.group(1))
    alt = re.search(r"Subject Alternative Name: (.+)", output)
    if alt:
        names += re.findall(r"DNS:([^,\s]+)", alt.group(1))

    hostnames = []
    for name in names:
        valid = _valid_hostname(name)
        if valid and "*" not in valid and valid not in hostnames:
            hostnames.append(valid)
    if not hostnames:
        return []
    return [Fact(
        "ssl-cert",
        f"The TLS certificate names this host: {_shorten(hostnames)}. "
        "These names may lead to other sites on the same server.",
        _hosts_entry(target, hostnames[:MAX_LISTED]),
    )]


def _ntlm_info(output, target, port, script_id):
    fields = dict(re.findall(r"^\s*(\w+): (.+)$", output, re.MULTILINE))
    parts = []
    if "DNS_Domain_Name" in fields:
        parts.append(f"domain {fields['DNS_Domain_Name'].strip()}")
    if "DNS_Computer_Name" in fields:
        parts.append(f"computer {fields['DNS_Computer_Name'].strip()}")
    if "Product_Version" in fields:
        parts.append(f"Windows build {fields['Product_Version'].strip()}")
    if not parts:
        return []
    return [Fact(
        script_id,
        "Windows told Nmap its names without logging in: "
        f"{', '.join(parts)}. A domain name means Active Directory - "
        "note it for every later step.",
    )]


def _nfs_showmount(output, target, port):
    exports = [
        line.split()[0] for line in output.strip().splitlines()
        if line.strip().startswith("/")
    ]
    if not exports:
        return []
    return [Fact(
        "nfs-showmount",
        f"NFS shares are exported: {_shorten(exports)}. Try mounting "
        "them and reading the files.",
        f"showmount -e {target}",
    )]


_PORT_READERS = {
    "ftp-anon": _ftp_anon,
    "http-title": _http_title,
    "http-robots.txt": _http_robots,
    "http-methods": _http_methods,
    "http-git": _http_git,
    "ssl-cert": _ssl_cert,
    "nfs-showmount": _nfs_showmount,
}


def for_port(target, port):
    """Facts confirmed by scripts that ran against one port."""

    facts = []
    for script in port.scripts:
        if script.id in _PORT_READERS:
            facts += _PORT_READERS[script.id](script.output, target, port)
        elif script.id.endswith("-ntlm-info"):
            facts += _ntlm_info(script.output, target, port, script.id)
    return facts


def for_host(host):
    """Facts from host-level scripts (Nmap's "Host script results")."""

    facts = []
    scripts = host.host_scripts

    smb2 = _script(scripts, "smb2-security-mode")
    if smb2 and "not required" in smb2:
        facts.append(Fact(
            "smb2-security-mode",
            "SMB signing is enabled but not required. That makes NTLM "
            "relay attacks possible against this host - a classic "
            "Active Directory lead.",
        ))

    smb1 = _script(scripts, "smb-security-mode")
    if smb1:
        if "account_used: guest" in smb1:
            facts.append(Fact(
                "smb-security-mode",
                "SMB accepted a guest login. List the shares without a "
                "password and look for readable files.",
            ))
        if "message_signing: disabled" in smb1:
            facts.append(Fact(
                "smb-security-mode",
                "SMB message signing is disabled - NTLM relay is possible.",
            ))

    discovery = _script(scripts, "smb-os-discovery")
    if discovery:
        fields = dict(re.findall(r"^\s*([A-Za-z ]+): (.+)$", discovery, re.MULTILINE))
        parts = [
            f"{label.lower()} {fields[key].strip()}"
            for key, label in (
                ("OS", "OS"), ("Computer name", "Computer"),
                ("Domain name", "Domain"), ("FQDN", "FQDN"),
            )
            if key in fields
        ]
        if parts:
            facts.append(Fact(
                "smb-os-discovery",
                f"SMB reports: {'; '.join(parts)}.",
            ))

    return facts


def visible_scripts(scripts):
    """Scripts worth showing as raw output (noise filtered out)."""
    return [script for script in scripts if script.id not in NOISY_SCRIPTS]

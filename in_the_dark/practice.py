#!/usr/bin/env python3
"""
practice.py
-----------

Made-up hosts to practise reading a scan on, with nothing scanned and
nothing to set up.

Each one is an ordinary results.ScanResult, so it goes through exactly
the same reasoning as a real scan: the "right" first move is whatever
analysis.opening_read() ranks top, not a separate answer key that could
drift away from the tool's own advice.

The addresses are from 192.0.2.0/24, a range reserved for documentation
(RFC 5737), so a command copied from a practice host can't reach
anybody's real machine.
"""

from dataclasses import dataclass

from in_the_dark import analysis
from in_the_dark.results import HostResult, PortResult, ScanResult, ScriptResult


@dataclass(frozen=True)
class PracticeHost:
    key: str
    name: str
    story: str
    address: str
    scan_result: ScanResult


def _tcp(number, service, product=None, version=None, scripts=(), **extra):
    return PortResult(
        port=number, protocol="tcp", state="open", service=service,
        product=product, version=version, method="probed", confidence=10,
        scripts=tuple(ScriptResult(name, output) for name, output in scripts),
        **extra,
    )


def _host(key, name, story, address, ports, host_scripts=()):
    return PracticeHost(key, name, story, address, ScanResult(
        host=HostResult(
            status="up", ports=tuple(ports),
            host_scripts=tuple(ScriptResult(n, o) for n, o in host_scripts),
        ),
        hosts_up=1, hosts_down=0, exit_status="success",
    ))


HOSTS = (
    _host(
        "bakery", "The bakery",
        "A small shop's only server. It runs the website, and somebody once "
        "needed a quick way to share files.",
        "192.0.2.10",
        [
            _tcp(21, "ftp", "vsftpd", "3.0.3", [
                ("ftp-anon", "Anonymous FTP login allowed (FTP code 230)\n"
                             "-rw-r--r-- 1 0 0 1204 Nov 02 09:14 site-backup.tar.gz"),
            ]),
            _tcp(22, "ssh", "OpenSSH", "8.9p1"),
            _tcp(80, "http", "Apache httpd", "2.4.52", [
                ("http-title", "Fresh bread daily"),
            ]),
        ],
    ),
    _host(
        "head-office", "Head office",
        "One server in a mid-sized company. Everybody's login goes through it.",
        "192.0.2.20",
        [
            _tcp(53, "domain", "Simple DNS Plus"),
            _tcp(88, "kerberos-sec", "Microsoft Windows Kerberos"),
            _tcp(135, "msrpc", "Microsoft Windows RPC"),
            _tcp(389, "ldap", "Microsoft Windows Active Directory LDAP"),
            _tcp(445, "microsoft-ds"),
            _tcp(3268, "ldap", "Microsoft Windows Active Directory LDAP"),
            _tcp(5985, "http", "Microsoft HTTPAPI httpd", "2.0"),
        ],
    ),
    _host(
        "startup", "The startup",
        "A new app, launched in a hurry. The developers copy their work "
        "straight onto the server.",
        "192.0.2.30",
        [
            _tcp(22, "ssh", "OpenSSH", "9.6p1"),
            _tcp(80, "http", "nginx", "1.24.0", [
                ("http-git", "192.0.2.30:80/.git/\n  Git repository found!"),
                ("http-robots.txt", "2 disallowed entries \n/admin /beta"),
            ]),
            _tcp(3306, "mysql", "MySQL", "8.0.36"),
        ],
    ),
    _host(
        "attic", "The box in the attic",
        "An old file server nobody has logged into for years. It still "
        "works, so nobody has asked.",
        "192.0.2.40",
        [
            _tcp(22, "ssh", "OpenSSH", "7.2p2"),
            _tcp(139, "netbios-ssn", "Samba smbd", "4.3.11"),
            _tcp(445, "netbios-ssn", "Samba smbd", "4.3.11"),
        ],
        host_scripts=[
            ("smb-security-mode", "account_used: guest\n"
                                  "message_signing: disabled (dangerous, but default)"),
        ],
    ),
)


def by_key(key):
    return next((host for host in HOSTS if host.key == key), None)


@dataclass(frozen=True)
class Challenge:
    """The moves to choose between, and which of them count as right."""

    options: tuple[str, ...]
    right: tuple[int, ...]


def challenge(host, rng):
    """
    Build the 'what would you do first?' question for a host. Any move in
    the top tier counts as right, since the order inside a tier is taste.
    """
    moves = list(analysis.opening_read(host.address, host.scan_result).moves)
    best = moves[0].tier
    rng.shuffle(moves)
    return Challenge(
        options=tuple(move.title for move in moves),
        right=tuple(i for i, move in enumerate(moves) if move.tier is best),
    )

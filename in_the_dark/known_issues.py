"""
A small, curated set of well-known, version-specific issues.

This is deliberately **not** a vulnerability scanner. It never connects to
anything and never claims a target is vulnerable. It recognises a handful
of famous product-and-version combinations - the ones that come up again
and again on lab and CTF boxes - and phrases each as a *lead to verify*,
with its CVE or common name, so a learner knows what to go and read about.

Why it is safe to do this:

- A version string from a banner can be faked, and distributions backport
  security fixes without changing the version number. So a match here is
  never proof; the wording always says "verify", never "you are
  vulnerable". This mirrors the rest of In the Dark's guidance.
- Matching is conservative. If the version can't be parsed cleanly, or
  Nmap reported a fuzzy range (e.g. "3.X - 4.X"), nothing is returned
  rather than risk a wrong lead.
- The data is a short, hand-picked list, not a feed. Each entry is a
  classic teaching example, chosen because knowing it is genuinely useful.

To add an entry: give the product substring Nmap reports, a predicate on
the parsed version, and the one-line headline. Keep the list famous and
high-signal rather than exhaustive - breadth is what searchsploit is for,
and In the Dark already points people there.
"""

import re
from dataclasses import dataclass
from typing import Callable


Version = tuple[int, ...]


def _parse(version: str | None) -> Version | None:
    """
    Parse a version string to a tuple of ints, e.g. "2.3.4" -> (2, 3, 4).

    Returns None when there is no clean dotted-number version to compare -
    an empty value, or a fuzzy one like "3.X - 4.X" that Nmap sometimes
    reports - so a caller never matches on a guess.
    """
    if not version:
        return None
    match = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?", version.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups() if part is not None)


@dataclass(frozen=True)
class _Entry:
    product: str                       # lower-case substring of Nmap's product
    matches: Callable[[str, Version | None], bool]
    headline: str                      # what it is, named, one line


def _exact(*versions: Version) -> Callable[[str, Version | None], bool]:
    """Match when the parsed version equals one of the given tuples."""
    return lambda raw, parsed: parsed in versions


def _between(low: Version, high: Version) -> Callable[[str, Version | None], bool]:
    """Match when low <= parsed <= high (inclusive)."""
    return lambda raw, parsed: parsed is not None and low <= parsed <= high


def _below(high: Version) -> Callable[[str, Version | None], bool]:
    """Match when a parsed version is below high."""
    return lambda raw, parsed: parsed is not None and parsed < high


def _raw_contains(needle: str) -> Callable[[str, Version | None], bool]:
    """Match on the raw version text (for versions like "3.2.8.1" or "1.3.3c")."""
    return lambda raw, parsed: needle in raw


# The curated list. Famous, high-signal, and spread across the services a
# learner meets early: FTP, SSH, SMTP, SMB, web and IRC.
_ENTRIES = (
    _Entry(
        "vsftpd",
        _exact((2, 3, 4)),
        "vsftpd 2.3.4 is the release that shipped with a backdoor "
        "(CVE-2011-2523): a ':)' in the username opens a root shell on "
        "port 6200",
    ),
    _Entry(
        "proftpd",
        lambda raw, parsed: parsed == (1, 3, 5) or "1.3.5" in raw,
        "ProFTPD 1.3.5 exposes mod_copy (CVE-2015-3306), which can copy "
        "files on the server without logging in",
    ),
    _Entry(
        "proftpd",
        _raw_contains("1.3.3c"),
        "ProFTPD 1.3.3c was distributed with a backdoor (CVE-2010-4221 era) "
        "after a server compromise",
    ),
    _Entry(
        "openssh",
        _below((7, 7)),
        "OpenSSH before 7.7 allows username enumeration (CVE-2018-15473), a "
        "way to confirm which accounts exist before trying passwords",
    ),
    _Entry(
        "exim",
        _between((4, 87), (4, 91)),
        "Exim 4.87 to 4.91 is affected by CVE-2019-10149, a remote command "
        "execution flaw in its mail handling",
    ),
    _Entry(
        "samba",
        _between((3, 5, 0), (4, 6, 3)),
        "Samba 3.5.0 to 4.6.4 is in the SambaCry range (CVE-2017-7494): "
        "remote code execution through a writable share",
    ),
    _Entry(
        "apache",
        _exact((2, 4, 49), (2, 4, 50)),
        "Apache httpd 2.4.49 and 2.4.50 carry the path-traversal and RCE "
        "flaw (CVE-2021-41773, CVE-2021-42013)",
    ),
    _Entry(
        "unrealircd",
        _raw_contains("3.2.8.1"),
        "UnrealIRCd 3.2.8.1 is the trojaned release (CVE-2010-2075) with a "
        "built-in backdoor",
    ),
    _Entry(
        "drupal",
        lambda raw, parsed: parsed is not None and (7, 0) <= parsed < (7, 58),
        "Drupal 7 before 7.58 is open to Drupalgeddon2 (CVE-2018-7600), an "
        "unauthenticated remote code execution flaw",
    ),
    _Entry(
        "miniserv",
        _between((1, 890), (1, 920)),
        "Webmin 1.890 to 1.920 shipped with a backdoor (CVE-2019-15107) that "
        "runs commands through the password-reset page",
    ),
    _Entry(
        "iis",
        _exact((6, 0)),
        "Microsoft IIS 6.0's WebDAV has a pre-auth buffer overflow "
        "(CVE-2017-7269, ScStoragePathFromUrl)",
    ),
    _Entry(
        "samba",
        _between((3, 0, 20), (3, 0, 25)),
        "Samba 3.0.20 to 3.0.25 is open to the 'username map script' command "
        "injection (CVE-2007-2447), an unauthenticated RCE",
    ),
    _Entry(
        "httpfileserver",
        lambda raw, parsed: parsed is not None and parsed[:2] == (2, 3),
        "Rejetto HTTP File Server (HFS) 2.3 has an unauthenticated remote "
        "code execution flaw (CVE-2014-6287)",
    ),
    _Entry(
        "realvnc",
        _raw_contains("4.1.1"),
        "RealVNC 4.1.1 has an authentication bypass (CVE-2006-2369): it can "
        "accept a 'none' security type the client chose",
    ),
    _Entry(
        "opensmtpd",
        lambda raw, parsed: parsed is not None and (6, 6, 0) <= parsed < (6, 6, 2),
        "OpenSMTPD 6.6.0 to 6.6.1 is affected by CVE-2020-7247, a remote "
        "command execution flaw",
    ),
)

_VERIFY = (
    ". Treat this as a lead to verify against this target, not a confirmed "
    "vulnerability - versions can be faked and distributions backport fixes."
)


def _version_in(text: str | None) -> str | None:
    """Pull the first dotted-number version out of a free string, or None."""
    if not text:
        return None
    match = re.search(r"\d+\.\d+(?:\.\d+)*", text)
    return match.group(0) if match else None


def lead_for(
    product: str | None,
    version: str | None,
    generator: str | None = None,
) -> str | None:
    """
    A named lead for this service, or None if nothing famous matches.

    Checks Nmap's product/version, and also a web page's `generator`
    string (from the http-generator script, e.g. "Drupal 7.54") so a
    CMS version matches too. The lead names the issue and its CVE and
    always says to verify it - never a claim that the target is
    vulnerable.
    """
    candidates = []
    if product:
        candidates.append((product.lower(), version))
    if generator:
        candidates.append((generator.lower(), _version_in(generator)))

    for name, ver in candidates:
        raw = (ver or "").strip()
        parsed = _parse(ver)
        for entry in _ENTRIES:
            if entry.product in name and entry.matches(raw, parsed):
                return entry.headline + _VERIFY
    return None

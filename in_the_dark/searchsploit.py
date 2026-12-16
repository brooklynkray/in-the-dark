#!/usr/bin/env python3
"""
searchsploit.py
---------------

Offline Exploit-DB lookups with searchsploit.

In the Dark already recognises famous version-specific issues
(known_issues.py) and tells you to run `searchsploit` on a version it
spotted. This module lets it run that step for you: it queries the
*local* Exploit-DB copy that ships with `searchsploit` and lists the
candidate exploits, so a suggestion becomes a result.

Two things make this safe to do automatically, in the spirit of the
rest of the tool:

  - It is offline and local. searchsploit greps a copy of Exploit-DB on
    disk. It makes no network connection and never touches the scanned
    target, so running it gives nothing away and cannot be an intrusive
    action. (We show the exploit-db.com URL for each hit, but we never
    fetch it - that is for you to open.)
  - The query is built from product/version strings that the target
    influenced (Nmap read them from its banners), so they are untrusted.
    They are passed to searchsploit as separate argv elements with
    shell=False, exactly like every other command this tool runs, and
    each term is first reduced to a safe character set. There is no
    shell and no query string to inject into.

And it stays honest. A name/version match in Exploit-DB is a *lead to
verify* - it does not prove the target is vulnerable (versions get
backported fixes, banners lie, an exploit may not apply). The output
says so.

Like web.py, this is split into pure parts (choices -> argv, output ->
results) that are easy to test without ever running searchsploit.
"""

import json
import re
from dataclasses import dataclass

from in_the_dark.safe_text import clean

SEARCHSPLOIT = "searchsploit"

# A local database search, so this is quick; the timeout is a guard
# against a pathological case, not an expected wait.
SEARCHSPLOIT_TIMEOUT_SECONDS = 60

# Cap the candidates shown, so a very common product (e.g. "apache")
# can't flood the screen or a saved note.
MAX_RESULTS = 40

EXPLOIT_DB_URL = "https://www.exploit-db.com/exploits/"

# Terms are reduced to this set before they reach searchsploit. It keeps
# everything a real product/version string needs (letters, digits, dot,
# hyphen, plus, underscore) and drops anything else. Belt-and-braces on
# top of argv isolation, since the strings are target-influenced.
_SAFE_TERM = re.compile(r"[^A-Za-z0-9.+_-]+")

# A version term worth adding to the query: a dotted-number version like
# 2.3.4 or 1.18. A bare single number is dropped (too noisy to help).
_VERSION_TERM = re.compile(r"^\d+(?:\.\d+)+[a-z0-9.+_-]*$")


@dataclass(frozen=True)
class Exploit:
    """One candidate from Exploit-DB. Always a lead, never a confirmation."""

    title: str
    edb_id: str
    kind: str       # searchsploit's "Type", e.g. remote, local, webapps
    platform: str   # e.g. unix, windows, linux
    path: str       # the local file path searchsploit prints

    @property
    def url(self) -> str:
        # Built from the EDB-ID, never fetched. If the id isn't a plain
        # number we still show the base, which is harmless.
        return EXPLOIT_DB_URL + self.edb_id if self.edb_id.isdigit() else EXPLOIT_DB_URL


@dataclass(frozen=True)
class VersionTarget:
    """A versioned service from a scan that is worth searching Exploit-DB for."""

    port_label: str
    product: str
    version: str | None
    terms: tuple[str, ...]  # the normalised search terms


def _normalise_terms(product, version):
    """
    Turn a product (and maybe a version) into clean, safe search terms.

    Returns a tuple of terms, or () when there is nothing usable to
    search for (no product). Each term is stripped to the safe character
    set; a version is included only when it is a dotted number.
    """

    if not product:
        return ()

    terms = []
    for word in str(product).split():
        word = _SAFE_TERM.sub("", word)
        if word:
            terms.append(word)
    if not terms:
        return ()

    if version:
        candidate = _SAFE_TERM.sub("", str(version).strip())
        if _VERSION_TERM.match(candidate):
            terms.append(candidate)

    return tuple(terms)


def build_query(product, version):
    """The normalised search terms for a product/version, or () if none."""
    return _normalise_terms(product, version)


def build_argv(terms):
    """
    The searchsploit command for a set of terms, as an argv list.

    --json gives machine-readable output to parse; each term is its own
    argv element (searchsploit AND-matches them), never joined into a
    string. Raises ValueError on empty terms, so a caller can never run
    a bare, match-everything search by accident.
    """
    terms = [t for t in terms if t]
    if not terms:
        raise ValueError("refusing to run searchsploit with no search terms")
    return [SEARCHSPLOIT, "--json", *terms]


def version_targets(saved):
    """
    The versioned services in a saved scan worth searching Exploit-DB for.

    One VersionTarget per distinct (product, version) across the open
    ports, in port order. A port with no product, or whose product has
    no safe terms, is skipped. Deduplicated so the same software on two
    ports is searched once.
    """
    result = saved.scan_result
    host = result.host if result is not None else None
    if host is None:
        return []

    targets, seen = [], set()
    for port in host.ports:
        if port.state != "open" or not port.product:
            continue
        terms = _normalise_terms(port.product, port.version)
        if not terms:
            continue
        key = (port.product, port.version)
        if key in seen:
            continue
        seen.add(key)
        targets.append(VersionTarget(
            port_label=f"{port.port}/{port.protocol}",
            product=port.product,
            version=port.version,
            terms=terms,
        ))
    return targets


def parse_output(stdout):
    """
    Turn searchsploit's --json output into Exploit candidates.

    Defensive throughout: searchsploit's output is local, but a results
    file or an unexpected build could still produce something odd, so
    anything that isn't the shape we expect is ignored rather than
    guessed at. All text is cleaned. At most MAX_RESULTS are returned.
    """
    try:
        data = json.loads(stdout)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []

    rows = data.get("RESULTS_EXPLOIT")
    if not isinstance(rows, list):
        return []

    exploits = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        title = clean(str(row.get("Title", ""))).strip()
        if not title:
            continue
        exploits.append(Exploit(
            title=title,
            edb_id=clean(str(row.get("EDB-ID", ""))).strip(),
            kind=clean(str(row.get("Type", ""))).strip(),
            platform=clean(str(row.get("Platform", ""))).strip(),
            path=clean(str(row.get("Path", ""))).strip(),
        ))
        if len(exploits) >= MAX_RESULTS:
            break
    return exploits


def describe(exploit):
    """One readable line for a candidate exploit."""
    tags = [t for t in (exploit.platform, exploit.kind) if t]
    suffix = f"  [{', '.join(tags)}]" if tags else ""
    edb = f"  (EDB-{exploit.edb_id})" if exploit.edb_id else ""
    return f"{exploit.title}{suffix}{edb}"

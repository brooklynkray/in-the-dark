#!/usr/bin/env python3
"""
web.py
------

Guided web content discovery with gobuster.

Once a scan shows a web service, the next question on almost every lab
box is "what's on it that isn't linked from the home page?" This module
builds a gobuster `dir` command for one web port, from choices the
learner makes from fixed menus, and reads gobuster's results back.

Like scan.py it is split into pure parts (choices -> argv, output ->
hits) and leaves running, displaying and consent to main.py.

Security decisions:

- No shell, and no free-text gobuster flags. Every option comes from a
  fixed menu (extensions, speed) or is checked first (wordlist).
- The URL is rebuilt from the saved scan, but the scan file is
  untrusted once on disk, so the host is validated again with
  target.create_target() and the port must be an open web port the
  scan actually found. A value starting with "-" can't get through.
- A custom wordlist must be an existing regular file. It is passed as
  an absolute path, so it always starts with "/" and can never be read
  as an option.
- gobuster's output reflects the target's responses (paths, redirect
  locations) and is treated as untrusted: parsed defensively, capped in
  size, and cleaned by cli.py before it is shown.
"""

import re
import stat
from dataclasses import dataclass
from pathlib import Path

from in_the_dark import guidance
from in_the_dark import notes
from in_the_dark import target

GOBUSTER = "gobuster"

# Long enough for a medium wordlist at a gentle speed; the scan is
# stopped politely (SIGTERM first) if it runs past this.
WEB_TIMEOUT_SECONDS = 900

MAX_HITS = 500


@dataclass(frozen=True)
class Wordlist:
    label: str
    path: str
    why: str


# Offered only when the file exists on this machine. Kali, Arch
# (Omarchy) and SecLists put them in different places.
KNOWN_WORDLISTS = (
    Wordlist(
        "dirb common (~4,600 words)",
        "/usr/share/wordlists/dirb/common.txt",
        "Quick first pass: the most common directory and file names.",
    ),
    Wordlist(
        "dirb common (~4,600 words)",
        "/usr/share/dirb/wordlists/common.txt",
        "Quick first pass: the most common directory and file names.",
    ),
    Wordlist(
        "SecLists common (~4,700 words)",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "Quick first pass, maintained by the SecLists project.",
    ),
    Wordlist(
        "SecLists raft-medium-directories (~30,000 words)",
        "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
        "Deeper search for directories. Takes several minutes.",
    ),
    Wordlist(
        "DirBuster medium (~220,000 words)",
        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "Very thorough and very slow. Use when the quick lists find nothing.",
    ),
)


@dataclass(frozen=True)
class ExtensionPreset:
    label: str
    extensions: tuple[str, ...]
    why: str


EXTENSION_PRESETS = (
    ExtensionPreset("Directories and files only", (), "Fastest: no extensions added."),
    ExtensionPreset(
        "PHP site", ("php", "html", "txt"),
        "Apache and nginx boxes often run PHP. Also finds notes left as .txt.",
    ),
    ExtensionPreset(
        "Java / Tomcat", ("jsp", "html", "txt"),
        "Tomcat serves .jsp pages.",
    ),
    ExtensionPreset(
        "Windows / IIS", ("asp", "aspx", "html", "txt"),
        "IIS serves .asp and .aspx pages.",
    ),
    ExtensionPreset(
        "Backups and leftovers", ("bak", "old", "zip", "txt"),
        "Forgotten backups and archives - a classic lab-box find.",
    ),
)


@dataclass(frozen=True)
class Speed:
    label: str
    threads: int
    why: str


SPEEDS = (
    Speed("Gentle (5 threads)", 5, "Slow and quiet. Use on fragile or rate-limited servers."),
    Speed("Normal (10 threads)", 10, "gobuster's own default. Right for most lab boxes."),
    Speed("Fast (30 threads)", 30, "Much quicker, much noisier. Can overload small servers."),
)


@dataclass(frozen=True)
class WebTarget:
    """An open web port from a scan, with the URL to explore."""

    port: int
    protocol: str
    url: str
    is_tls: bool
    product: str | None


@dataclass(frozen=True)
class WebConfig:
    url: str
    wordlist: str
    extensions: tuple[str, ...]
    threads: int
    is_tls: bool


@dataclass(frozen=True)
class WebHit:
    path: str
    status: int
    size: int | None
    redirect: str | None


def _is_web(port):
    # guidance.py's list of web service names, so the ports offered
    # here are exactly the ones that got web guidance.
    return (
        port.state == "open"
        and port.protocol == "tcp"
        and port.service in guidance._HTTP_SERVICES
    )


def web_targets(saved):
    """
    The open web ports in a saved scan, with URLs to explore. Returns
    [] if there are none, or if the scan's target doesn't pass
    validation (a tampered file must not become a gobuster argument).
    """

    checked = target.create_target(saved.target)
    if checked is None or saved.scan_result.host is None:
        return []

    host = checked.value  # guidance brackets IPv6 addresses for URLs

    found = []
    for port in saved.scan_result.host.ports:
        if not _is_web(port):
            continue
        url, is_tls = guidance._http_base_url(host, port)
        found.append(WebTarget(port.port, port.protocol, url, is_tls, port.product))
    return found


def available_wordlists(known=None):
    """The known wordlists that exist on this machine, one per path."""

    if known is None:
        known = KNOWN_WORDLISTS
    seen, available = set(), []
    for wordlist in known:
        path = Path(wordlist.path)
        if wordlist.path not in seen and path.is_file():
            seen.add(wordlist.path)
            available.append(wordlist)
    return available


def check_wordlist_path(text):
    """
    Validate a wordlist path typed by the user. Returns the absolute
    path as a string, or raises ValueError with a reason.
    """

    text = text.strip()
    if not text:
        raise ValueError("No path given.")

    path = Path(text).expanduser()
    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError(f"Can't find {text}.") from error

    try:
        mode = path.stat().st_mode
    except OSError as error:
        raise ValueError(f"Can't read {text}.") from error

    if not stat.S_ISREG(mode):
        raise ValueError(f"{text} is not a regular file.")

    # resolve() always returns an absolute path, so it starts with "/"
    # and gobuster can never mistake it for an option.
    return str(path)


def suggested_preset(web_target):
    """Pick the extension preset that matches the server, if any."""

    product = (web_target.product or "").lower()
    if "tomcat" in product or "jetty" in product:
        return EXTENSION_PRESETS[2]
    if "iis" in product:
        return EXTENSION_PRESETS[3]
    if "apache" in product or "nginx" in product:
        return EXTENSION_PRESETS[1]
    return EXTENSION_PRESETS[0]


def build_argv(config):
    """
    The gobuster command for a WebConfig, as an argv list. -q, --nc and
    --np keep the output to one line per result so it can be parsed.
    -k (skip TLS certificate checks) is added only for HTTPS: lab boxes
    almost always use self-signed certificates.
    """

    argv = [
        GOBUSTER, "dir",
        "-u", config.url,
        "-w", config.wordlist,
        "-t", str(config.threads),
        "-q", "--nc", "--np",
    ]
    if config.extensions:
        argv += ["-x", ",".join(config.extensions)]
    if config.is_tls:
        argv.append("-k")
    return argv


_HIT_LINE = re.compile(
    r"^/?(?P<path>\S+)\s+\(Status:\s*(?P<status>\d{3})\)"
    r"(?:\s+\[Size:\s*(?P<size>\d+)\])?"
    r"(?:\s+\[-->\s*(?P<redirect>[^\]]*)\])?\s*$"
)


def parse_output(stdout):
    """
    Turn gobuster's quiet output into WebHits, one per path and status.
    Lines that don't match the expected shape are ignored, never
    guessed at. At most MAX_HITS
    are kept, so a server that answers every path can't flood the
    screen or the notes.
    """

    hits, seen = [], set()
    for line in stdout.splitlines():
        match = _HIT_LINE.match(line.strip())
        if not match:
            continue
        # With extensions on, gobuster can report one file twice: the
        # word "robots.txt" and the word "robots" plus ".txt".
        key = (match.group("path"), match.group("status"))
        if key in seen:
            continue
        seen.add(key)
        size = match.group("size")
        hits.append(WebHit(
            path="/" + match.group("path"),
            status=int(match.group("status")),
            size=int(size) if size is not None else None,
            redirect=match.group("redirect"),
        ))
        if len(hits) >= MAX_HITS:
            break
    return hits


def status_meaning(status):
    """A short, plain explanation of an HTTP status for a found path."""

    if 200 <= status < 300:
        return "exists - open it"
    if status in (301, 302, 307, 308):
        return "redirects - often a directory, follow it"
    if status == 401:
        return "needs a login - note it for credentials"
    if status == 403:
        return "exists but forbidden - look for another way in"
    if status == 405:
        return "exists, but not for GET - try other methods"
    if 500 <= status < 600:
        return "server error - may leak details"
    return "unusual response - worth a look"


def describe_hit(hit):
    """One display line for a found path."""

    line = f"{hit.path}  ({hit.status}) - {status_meaning(hit.status)}"
    if hit.redirect:
        line += f"  -> {hit.redirect}"
    return line


def hits_as_note_text(web_target, hits, limit=40, max_length=None):
    """Summarise found paths as note text for the notes file and report."""

    if max_length is None:
        max_length = notes.MAX_NOTE_LENGTH
    shown = hits[:limit]
    parts = [f"{hit.path} ({hit.status})" for hit in shown]
    text = f"gobuster found {len(hits)} path(s) on {web_target.url}: " + ", ".join(parts)
    if len(hits) > limit:
        text += f", and {len(hits) - limit} more"
    # Stay inside the notes size limit: a note over it would make the
    # whole notes file fail its checks when it is next loaded.
    if len(text) > max_length:
        text = text[: max_length - 1] + "\u2026"
    return text

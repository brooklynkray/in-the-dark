#!/usr/bin/env python3
"""
drill.py
--------

Short revision drills built from the field guide.

Two kinds of question come out of here. Recall questions (which port,
which service, which flag) are generated from fieldguide.py, so they can
never disagree with what `explain` says. Scenario questions are written
by hand below: they describe a situation and ask what you would do or
conclude, which is the part a port list can't teach.

What you get wrong comes back sooner. Each question sits in a numbered
box: a right answer moves it up one and it is asked again after a longer
gap, a wrong answer sends it back to the start. This is the Leitner
system, the same idea as a set of flashcards sorted into shoeboxes.

Everything is pure except load_progress() and save_progress(). Time and
randomness are passed in, so tests are repeatable.

The progress file is ours, but it is still read as untrusted input: a
missing, damaged or hand-edited file means "start fresh", never a crash.
"""

import json
import re
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from in_the_dark import fieldguide
from in_the_dark import settings
from in_the_dark import storage

PORTS = "ports"
SCANS = "scans"
SCENARIOS = "scenarios"
TOPICS = (PORTS, SCANS, SCENARIOS)

OPTION_COUNT = 4

# Days until a question is asked again, by box. Box 0 is due straight away.
_GAPS = (0, 1, 3, 7, 14, 30)
TOP_BOX = len(_GAPS) - 1

PROGRESS_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class Question:
    """One question. `answer` is an index into `options`."""

    key: str
    topic: str
    text: str
    options: tuple[str, ...]
    answer: int
    because: str


@dataclass(frozen=True)
class _Scenario:
    """A handwritten question. The right answer is always listed first."""

    key: str
    text: str
    right: str
    wrong: tuple[str, str, str]
    because: str


_SCENARIOS = (
    _Scenario(
        "host-down",
        "A lab machine you know is running shows as 'host seems down'. "
        "What do you try first?",
        "Scan again with -Pn",
        ("Scan again with -T5", "Scan again with -sV", "Give up on the machine"),
        "The host is probably ignoring Nmap's discovery probes, as Windows "
        "firewalls often do. -Pn skips that check and scans anyway.",
    ),
    _Scenario(
        "found-login",
        "You find a username and password in a file on an open FTP server. "
        "SSH and SMB are open too. What next?",
        "Try that login on SSH and SMB",
        ("Brute-force SSH with a big wordlist", "Run the port scan again",
         "Ignore it, it was only for FTP"),
        "People reuse passwords. One known login tried in the places that "
        "accept logins is quicker and quieter than guessing thousands.",
    ),
    _Scenario(
        "version-match",
        "Nmap reports a version with a famous CVE. What have you got?",
        "A lead that still needs checking",
        ("A confirmed vulnerability", "Proof the host was already hacked",
         "Nothing, versions are always fake"),
        "Banners can be wrong, and Linux distributions fix flaws without "
        "changing the version you see. Report it only once it is checked.",
    ),
    _Scenario(
        "dc-ports",
        "Ports 53, 88, 135, 389, 445 and 3268 are open on one host. What is it?",
        "A Windows domain controller",
        ("A Linux web server", "A network printer", "A home router"),
        "Kerberos (88) with LDAP (389) and the global catalog (3268) is the "
        "signature of a domain controller.",
    ),
    _Scenario(
        "nothing-found",
        "A default scan of a lab box finds only SSH. What is the best next step?",
        "Scan all 65,535 TCP ports, then common UDP ports",
        ("Brute-force SSH straight away", "Assume the box is broken",
         "Run the same scan again with -T5"),
        "The default scan covers 1,000 TCP ports and no UDP at all. Look "
        "everywhere before you start guessing passwords.",
    ),
    _Scenario(
        "out-of-scope",
        "On a paid test, you spot a wide-open server that is not on the scope "
        "list. What do you do?",
        "Leave it alone and tell your contact",
        ("Test it quickly, they will thank you", "Scan it, but do not log in",
         "Say nothing about it"),
        "Permission covers only what is written down. Touching anything else "
        "may be a crime, and the server may belong to somebody else.",
    ),
    _Scenario(
        "udp-silence",
        "A UDP scan lists a port as open|filtered. What does that tell you?",
        "Nothing came back, so it could be either",
        ("It is definitely open", "It is definitely blocked",
         "The host is switched off"),
        "Open UDP services often stay quiet, and so do firewalls. Ask the "
        "port properly, with a tool that speaks its protocol.",
    ),
    _Scenario(
        "closed-reply",
        "You send a SYN to a port and get RST back. What state is it in?",
        "Closed",
        ("Open", "Filtered", "Open|filtered"),
        "RST means the host heard you and nothing is listening there. "
        "Silence would suggest a firewall.",
    ),
    _Scenario(
        "guessed-service",
        "Nmap names a service from its port number only, with no probe. How "
        "do you confirm it?",
        "Run version detection (-sV)",
        ("Run OS detection (-O)", "Skip host discovery (-Pn)",
         "Trust it, ports never lie"),
        "Anything can listen on any port. -sV talks to the service and finds "
        "out what is really there.",
    ),
    _Scenario(
        "many-404s",
        "You are defending. One address causes thousands of 404 errors on your "
        "website in a minute. What is it most likely doing?",
        "Guessing hidden pages from a wordlist",
        ("Reading your website normally", "Sending you email",
         "Asking for a zone transfer"),
        "Tools such as gobuster request long lists of likely paths. Most do "
        "not exist, so the log fills with 404s.",
    ),
    _Scenario(
        "clock-skew",
        "Kerberos keeps refusing you with a clock error. What do you fix?",
        "Your machine's time",
        ("Your DNS server's port", "Your screen resolution",
         "The target's firewall"),
        "Kerberos tickets are time-stamped and by default only 5 minutes of "
        "difference is allowed. Sync your clock with the domain controller.",
    ),
    _Scenario(
        "fragile-host",
        "You must scan an old, fragile device on a live network. What is the "
        "sensible choice?",
        "Agree a time, then scan slowly with few ports",
        ("Use -T5 to get it over with", "Run every script Nmap has",
         "Scan it at midday without telling anyone"),
        "Old devices can fall over under a normal scan. Go gently, and make "
        "sure somebody knows it is happening.",
    ),
)


# ---------------------------------------------------------------------------
# Building questions
# ---------------------------------------------------------------------------

def _shuffled(key, topic, text, right, wrong, because, rng):
    options = [right, *wrong]
    rng.shuffle(options)
    return Question(key, topic, text, tuple(options), options.index(right), because)


def _gives_it_away(entry, text):
    """Whether `text` names the entry, which would hand over the answer."""
    lowered = text.lower()
    names = (entry.key, entry.name, *entry.also, *entry.services)
    return any(
        re.search(rf"(?<!\w){re.escape(name.lower())}(?!\w)", lowered)
        for name in names
    )


def _services():
    return [e for e in fieldguide.ENTRIES if e.kind == fieldguide.SERVICE]


def _scans():
    return [e for e in fieldguide.ENTRIES if e.kind == fieldguide.SCAN]


def _port_to_service(entry, rng):
    port = entry.ports[0]
    others = [e.name for e in _services() if port not in e.ports]
    return _shuffled(
        f"port:{entry.key}", PORTS,
        f"Which service usually listens on {entry.port_label}?",
        entry.name, rng.sample(others, OPTION_COUNT - 1),
        f"{entry.name}: {entry.what}", rng,
    )


def _service_to_port(entry, rng):
    others = sorted({
        e.port_label for e in _services()
        if e.ports[0] not in entry.ports
    })
    return _shuffled(
        f"service:{entry.key}", PORTS,
        f"Which port does {entry.name} usually use?",
        entry.port_label, rng.sample(others, OPTION_COUNT - 1),
        f"{entry.name} is on {entry.port_label}. Picture it: {entry.picture}", rng,
    )


def _scan_from_description(entry, rng):
    others = [e.name for e in _scans() if e is not entry]
    return _shuffled(
        f"scan:{entry.key}", SCANS,
        f"Which Nmap option is this? {entry.what}",
        entry.name, rng.sample(others, OPTION_COUNT - 1),
        entry.mix_up or entry.look, rng,
    )


def _builders():
    """Every question as (key, topic, function that builds it)."""
    found = []
    for entry in _services():
        found.append((f"port:{entry.key}", PORTS,
                      lambda rng, e=entry: _port_to_service(e, rng)))
        found.append((f"service:{entry.key}", PORTS,
                      lambda rng, e=entry: _service_to_port(e, rng)))
    for entry in _scans():
        if not _gives_it_away(entry, entry.what):
            found.append((f"scan:{entry.key}", SCANS,
                          lambda rng, e=entry: _scan_from_description(e, rng)))
    for item in _SCENARIOS:
        key = f"scenario:{item.key}"
        found.append((key, SCENARIOS, lambda rng, s=item, k=key: _shuffled(
            k, SCENARIOS, s.text, s.right, s.wrong, s.because, rng)))
    return found


def all_questions(rng, topic=None):
    """Every question, built once each. Mostly useful for tests."""
    return [build(rng) for _, kind, build in _builders() if topic in (None, kind)]


# ---------------------------------------------------------------------------
# Progress
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Card:
    """How well one question is known, and when to ask it next."""

    box: int
    due: date


def after_answer(card, correct, today):
    """The card's next state. `card` is None the first time it is asked."""
    if not correct:
        return Card(0, today)
    box = min((card.box if card else 0) + 1, TOP_BOX)
    return Card(box, today + timedelta(days=_GAPS[box]))


def choose(progress, count, today, rng, topic=None):
    """
    Pick the next questions: those due first (least well known leading),
    then ones never asked. If that isn't enough, the rest are whichever
    come due soonest, so a drill never runs dry.
    """
    due, new, later = [], [], []
    for key, kind, build in _builders():
        if topic not in (None, kind):
            continue
        card = progress.get(key)
        if card is None:
            new.append(build)
        elif card.due <= today:
            due.append((card.box, rng.random(), build))
        else:
            later.append((card.due, rng.random(), build))

    rng.shuffle(new)
    ordered = (
        [item[-1] for item in sorted(due, key=lambda item: item[:2])]
        + new
        + [item[-1] for item in sorted(later, key=lambda item: item[:2])]
    )
    return [build(rng) for build in ordered[:max(count, 0)]]


@dataclass(frozen=True)
class Standing:
    """Where you are overall."""

    total: int
    seen: int
    solid: int
    due: int


def standing(progress, today):
    """`solid` counts questions answered right often enough to rest a week."""
    cards = [progress[key] for key, _, _ in _builders() if key in progress]
    return Standing(
        total=len(_builders()),
        seen=len(cards),
        solid=sum(1 for card in cards if card.box >= 3),
        due=sum(1 for card in cards if card.due <= today),
    )


def progress_path() -> Path:
    return settings._config_dir() / "drill-progress.json"


def load_progress(path=None):
    """Saved progress as {question key: Card}. Never raises."""
    try:
        raw = storage._read_record_file(path or progress_path())
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}

    if not isinstance(data, dict) or data.get("schema_version") != PROGRESS_SCHEMA_VERSION:
        return {}
    cards = data.get("cards")
    if not isinstance(cards, dict):
        return {}

    known = {key for key, _, _ in _builders()}
    progress = {}
    for key, value in cards.items():
        if key not in known or not isinstance(value, dict):
            continue
        box = value.get("box")
        if type(box) is not int or not 0 <= box <= TOP_BOX:
            continue
        try:
            due = date.fromisoformat(value.get("due"))
        except (TypeError, ValueError):
            continue
        progress[key] = Card(box, due)
    return progress


def save_progress(progress, path=None):
    """Write progress. Returns False if it couldn't be saved."""
    path = Path(path or progress_path())
    data = {
        "schema_version": PROGRESS_SCHEMA_VERSION,
        "cards": {
            key: {"box": card.box, "due": card.due.isoformat()}
            for key, card in sorted(progress.items())
        },
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        storage.write_private_atomic(path, json.dumps(data, indent=2) + "\n")
    except OSError:
        return False
    return True

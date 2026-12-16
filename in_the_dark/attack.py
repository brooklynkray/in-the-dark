#!/usr/bin/env python3
"""
attack.py
---------

A small, curated map from In the Dark's recommendations to MITRE ATT&CK
techniques (https://attack.mitre.org/), the common language for
describing adversary behaviour.

Why it's here: tagging each move in the opening read with a technique ID
and a link does two things. It lets a reader cross-reference the advice
against a framework they already use - defenders map detections to
ATT&CK, red teams map their actions to it - and it turns a suggestion
("reuse those credentials") into a named, lookup-able technique
(T1078, Valid Accounts).

This is a deliberately short, hand-picked registry covering only the
techniques the tool actually references, not a mirror of ATT&CK. Each ID
maps to its official name; the URL is derived from the ID, so a
sub-technique like T1078.001 points at .../techniques/T1078/001/.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    """One ATT&CK technique: its ID, official name, and a link to it."""

    id: str
    name: str

    @property
    def url(self) -> str:
        # T1078 -> .../T1078/ ; T1078.001 -> .../T1078/001/
        path = self.id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{path}/"

    @property
    def label(self) -> str:
        return f"{self.id} ({self.name})"


# The techniques the tool references, ID -> official ATT&CK name.
_NAMES = {
    "T1046": "Network Service Discovery",
    "T1078": "Valid Accounts",
    "T1083": "File and Directory Discovery",
    "T1087": "Account Discovery",
    "T1087.002": "Account Discovery: Domain Account",
    "T1110": "Brute Force",
    "T1110.004": "Credential Stuffing",
    "T1135": "Network Share Discovery",
    "T1039": "Data from Network Shared Drive",
    "T1190": "Exploit Public-Facing Application",
    "T1213": "Data from Information Repositories",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1558": "Steal or Forge Kerberos Tickets",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
}


def technique(technique_id: str) -> Technique:
    """
    Resolve one technique ID to a Technique. An ID not in the registry
    still resolves - using the ID as its own name - so a typo degrades to
    a plain link rather than raising.
    """
    return Technique(technique_id, _NAMES.get(technique_id, technique_id))


def techniques(ids) -> list[Technique]:
    """Resolve a sequence of technique IDs, in order."""
    return [technique(i) for i in ids]

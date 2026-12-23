"""
Tests for fieldguide.py: the content is complete and consistent, and
looking something up finds the right entry.
"""

import pytest

from in_the_dark import fieldguide, guidance
from in_the_dark.results import PortResult


def _port(number, service, tunnel=None):
    return PortResult(port=number, protocol="tcp", state="open", service=service,
                      product=None, version=None, tunnel=tunnel)


def test_keys_are_unique():
    keys = [entry.key for entry in fieldguide.ENTRIES]
    assert len(keys) == len(set(keys))


@pytest.mark.parametrize("entry", fieldguide.ENTRIES, ids=lambda e: e.key)
def test_every_entry_is_complete(entry):
    assert entry.what and entry.picture and entry.look
    if entry.kind == fieldguide.SERVICE:
        assert entry.ports and entry.services and entry.defend and entry.spot


def test_no_service_name_is_claimed_twice():
    names = [n for e in fieldguide.ENTRIES for n in e.services]
    assert len(names) == len(set(names))


@pytest.mark.parametrize("typed, key", [
    ("445", "smb"), ("445/tcp", "smb"), ("port 22", "ssh"), ("SMB", "smb"),
    ("zone transfer", "dns"), ("-sS", "-sS"), ("-T4", "-T"), ("  Xmas  ", "-sN"),
])
def test_lookup_finds_what_was_typed(typed, key):
    assert [e.key for e in fieldguide.lookup(typed)][:1] == [key]


def test_nmap_flags_that_differ_only_by_case_stay_apart():
    assert fieldguide.lookup("-sN")[0].name.startswith("Null")
    assert fieldguide.lookup("-sn")[0].name.startswith("Ping sweep")


@pytest.mark.parametrize("typed", ["", "   ", "9999", "nonsense", "99999", "٤٤٥"])
def test_lookup_of_something_unknown_is_empty(typed):
    assert fieldguide.lookup(typed) == []


def test_a_typo_gets_a_suggestion():
    assert "Kerberos" in fieldguide.suggestions("kerbros")


def test_a_scanned_port_goes_by_service_not_number():
    assert fieldguide.for_scanned_port(_port(21, "http")).key == "http"
    assert fieldguide.for_scanned_port(_port(9999, "something-odd")) is None


def test_tls_web_and_winrm_are_recognised():
    assert fieldguide.for_scanned_port(_port(8443, "http", "ssl")).key == "https"
    assert fieldguide.for_scanned_port(_port(5985, "http")).key == "winrm"


def test_every_service_with_a_playbook_is_in_the_guide():
    for service in guidance._PRODUCERS:
        assert fieldguide.for_scanned_port(_port(1, service)) is not None, service

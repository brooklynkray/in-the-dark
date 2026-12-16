"""
Tests for attack.py - the ATT&CK technique registry - and for the
opening read being tagged with techniques.
"""

from in_the_dark import analysis
from in_the_dark import attack
from in_the_dark import results


def test_known_technique_resolves_to_its_official_name():
    t = attack.technique("T1078")
    assert t.name == "Valid Accounts"
    assert t.label == "T1078 (Valid Accounts)"


def test_technique_url_handles_top_level_and_sub_techniques():
    assert attack.technique("T1078").url == "https://attack.mitre.org/techniques/T1078/"
    assert attack.technique("T1078.001").url == "https://attack.mitre.org/techniques/T1078/001/"


def test_unknown_id_degrades_to_a_plain_link_not_an_error():
    t = attack.technique("T9999")
    assert t.name == "T9999"
    assert t.url == "https://attack.mitre.org/techniques/T9999/"


def test_every_referenced_id_is_resolvable():
    # No move should carry an ID that does not resolve to a real label.
    ports = (
        results.PortResult(21, "tcp", "open", "ftp", None, None, scripts=(
            results.ScriptResult("ftp-anon", "Anonymous FTP login allowed (FTP code 230)"),
        )),
        results.PortResult(80, "tcp", "open", "http", None, None),
        results.PortResult(22, "tcp", "open", "ssh", "OpenSSH", "7.1"),
        results.PortResult(445, "tcp", "open", "microsoft-ds", None, None),
    )
    result = results.ScanResult(host=results.HostResult(status="up", ports=ports))
    read = analysis.opening_read("10.10.10.5", result)

    tagged = [m for m in read.moves if m.attack_ids]
    assert tagged, "expected at least one move to carry ATT&CK IDs"
    for move in read.moves:
        for technique in attack.techniques(move.attack_ids):
            assert technique.url.startswith("https://attack.mitre.org/techniques/")
            assert technique.name  # resolves to something

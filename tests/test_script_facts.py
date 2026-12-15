"""
Tests for Nmap default-script (-sC) support: parsing script results,
saving and loading them, turning them into confirmed facts, and
showing them on screen and in reports.

tests/data/nmap-sC-local.xml is real output from Nmap 7.99
(`nmap -sT -sC -sV`) against local test services. The other script
outputs below follow the fixed wording of Nmap's own scripts.
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from in_the_dark import main
from in_the_dark import notes
from in_the_dark import report
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import script_facts
from in_the_dark import storage
from in_the_dark import target

REAL_XML = (Path(__file__).parent / "data" / "nmap-sC-local.xml").read_text()
CREATED_AT = datetime(2026, 12, 15, 21, 0, tzinfo=timezone.utc)
TARGET = "10.10.10.5"


def port(number=80, service="http", scripts=(), **extra):
    return results.PortResult(
        number, "tcp", "open", service, None, None,
        scripts=tuple(results.ScriptResult(i, o) for i, o in scripts), **extra,
    )


def facts(number=80, service="http", scripts=()):
    return script_facts.for_port(TARGET, port(number, service, scripts))


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def test_real_script_results_are_parsed():
    host = results.parse_nmap_xml(REAL_XML).host
    by_port = {p.port: {s.id: s.output for s in p.scripts} for p in host.ports}
    assert by_port[8765]["http-title"] == "Staff Portal"
    assert by_port[8765]["http-robots.txt"] == "2 disallowed entries \n/admin/ /backup/"
    assert "fingerprint-strings" in by_port[5432]


def test_host_scripts_are_parsed():
    xml = REAL_XML.replace(
        "</ports>",
        '</ports><hostscript><script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;'
        '    Message signing enabled but not required"/></hostscript>',
    )
    host = results.parse_nmap_xml(xml).host
    assert host.host_scripts[0].id == "smb2-security-mode"
    assert "not required" in host.host_scripts[0].output


def test_huge_script_output_is_capped():
    xml = REAL_XML.replace('output="Staff Portal"', f'output="{"A" * 20000}"')
    host = results.parse_nmap_xml(xml).host
    title = next(s for p in host.ports for s in p.scripts if s.id == "http-title")
    assert len(title.output) < results.MAX_SCRIPT_OUTPUT + 40


# ---------------------------------------------------------------------------
# Saving and loading
# ---------------------------------------------------------------------------

def save_and_load(tmp_path, scan_result):
    info = target.TargetInfo(value=TARGET, type="IPv4")
    record = storage.build_scan_record(
        info, scan.ScanConfig(), ["nmap", TARGET], scan_result, CREATED_AT,
    )
    path = storage.save_scan_record(record, CREATED_AT, tmp_path)
    return storage.load_scan_record(path)


def test_scripts_survive_saving_with_line_breaks(tmp_path):
    scan_result = results.parse_nmap_xml(REAL_XML)
    saved = save_and_load(tmp_path, scan_result)
    assert saved.scan_result.host.ports == scan_result.host.ports


def test_control_characters_in_saved_script_output_are_cleaned(tmp_path):
    saved = save_and_load(tmp_path, results.parse_nmap_xml(REAL_XML))
    data = json.loads(saved.path.read_text())
    data["result"]["host"]["ports"][2]["scripts"][0]["output"] = "line one\n\x1b[31mred\x9b"
    saved.path.write_text(json.dumps(data))

    output = storage.load_scan_record(saved.path).scan_result.host.ports[2].scripts[0].output
    assert output.split("\n")[0] == "line one"
    assert "\x1b" not in output and "\x9b" not in output


def test_older_scans_without_scripts_still_load(tmp_path):
    saved = save_and_load(tmp_path, results.parse_nmap_xml(REAL_XML))
    data = json.loads(saved.path.read_text())
    for entry in data["result"]["host"]["ports"]:
        del entry["scripts"]
    del data["result"]["host"]["host_scripts"]
    saved.path.write_text(json.dumps(data))
    assert storage.load_scan_record(saved.path).scan_result.host.ports[0].scripts == ()


def test_scripts_of_the_wrong_type_are_refused(tmp_path):
    saved = save_and_load(tmp_path, results.parse_nmap_xml(REAL_XML))
    data = json.loads(saved.path.read_text())
    data["result"]["host"]["ports"][0]["scripts"] = "nope"
    saved.path.write_text(json.dumps(data))
    with pytest.raises(storage.RecordError):
        storage.load_scan_record(saved.path)


# ---------------------------------------------------------------------------
# Facts from port scripts
# ---------------------------------------------------------------------------

def test_anonymous_ftp():
    found = facts(21, "ftp", [("ftp-anon", "Anonymous FTP login allowed (FTP code 230)\n-rw-r--r-- 1 0 0 12 note.txt")])
    assert "Anonymous FTP login is allowed" in found[0].text
    assert found[0].command == "ftp 10.10.10.5 21"


def test_ftp_without_anonymous_login_says_nothing():
    assert facts(21, "ftp", [("ftp-anon", "something else")]) == []


def test_redirect_to_a_virtual_host_suggests_an_etc_hosts_line():
    found = facts(scripts=[("http-title", "Did not follow redirect to http://board.htb/")])
    assert "board.htb" in found[0].text
    assert found[0].command == 'echo "10.10.10.5 board.htb" | sudo tee -a /etc/hosts'


@pytest.mark.parametrize("hostile", [
    'http://a.htb";rm -rf ~;"/',
    "http://$(id).htb/",
    "http://a.htb`id`/",
    "http://-evil/",
])
def test_hostile_redirects_never_reach_a_command(hostile):
    found = facts(scripts=[("http-title", f"Did not follow redirect to {hostile}")])
    safe = re.compile(r'echo "10\.10\.10\.5 [a-z0-9.-]+" \| sudo tee -a /etc/hosts')
    assert all(safe.fullmatch(f.command) for f in found if f.command)


def test_page_title():
    assert facts(scripts=[("http-title", "Staff Portal")])[0].text == 'Page title: "Staff Portal".'


def test_no_title_is_not_a_fact():
    assert facts(scripts=[("http-title", "Site doesn't have a title (text/html).")]) == []


def test_robots_txt_paths():
    found = facts(scripts=[("http-robots.txt", "2 disallowed entries \n/admin/ /backup/")])
    assert "/admin/, /backup/" in found[0].text


def test_risky_methods_and_put():
    found = facts(scripts=[("http-methods", "\n  Supported Methods: GET PUT\n  Potentially risky methods: PUT")])
    assert "PUT may let you upload files" in found[0].text


def test_exposed_git():
    found = facts(scripts=[("http-git", "\n  10.10.10.5:80/.git/\n    Git repository found!")])
    assert ".git folder is exposed" in found[0].text


def test_certificate_names():
    output = (
        "Subject: commonName=dc01.corp.local\n"
        "Subject Alternative Name: DNS:dc01.corp.local, DNS:corp.local, DNS:*.corp.local\n"
        "Not valid before: 2024-01-01T00:00:00"
    )
    found = facts(443, "https", [("ssl-cert", output)])
    assert "dc01.corp.local, corp.local" in found[0].text
    assert "*" not in found[0].command


def test_ntlm_info_reveals_the_domain():
    output = (
        "\n  Target_Name: CORP\n  NetBIOS_Domain_Name: CORP\n"
        "  DNS_Domain_Name: corp.local\n  DNS_Computer_Name: DC01.corp.local\n"
        "  Product_Version: 10.0.17763\n  System_Time: 2026-12-15T21:00:00+00:00"
    )
    found = facts(3389, "ms-wbt-server", [("rdp-ntlm-info", output)])
    assert "domain corp.local" in found[0].text
    assert "computer DC01.corp.local" in found[0].text


def test_nfs_exports():
    found = facts(111, "rpcbind", [("nfs-showmount", "\n  /srv/share *\n  /home 10.0.0.0/8")])
    assert "/srv/share, /home" in found[0].text


def test_unknown_scripts_are_never_guessed_at():
    assert facts(scripts=[("some-new-script", "Anonymous FTP login allowed")]) == []


# ---------------------------------------------------------------------------
# Facts from host scripts
# ---------------------------------------------------------------------------

def host_with(*scripts):
    return results.HostResult(
        status="up", ports=(),
        host_scripts=tuple(results.ScriptResult(i, o) for i, o in scripts),
    )


def test_smb_signing_not_required():
    host = host_with(("smb2-security-mode", "\n  3:1:1: \n    Message signing enabled but not required"))
    assert "NTLM relay" in script_facts.for_host(host)[0].text


def test_smb_signing_required_is_not_a_finding():
    host = host_with(("smb2-security-mode", "\n  3:1:1: \n    Message signing enabled and required"))
    assert script_facts.for_host(host) == []


def test_smb_guest_and_os_discovery():
    host = host_with(
        ("smb-security-mode", "\n  account_used: guest\n  authentication_level: user\n"
                              "  challenge_response: supported\n  message_signing: disabled (dangerous, but default)"),
        ("smb-os-discovery", "\n  OS: Windows 6.1 (Samba 4.13.17-Ubuntu)\n  Computer name: files\n"
                             "  NetBIOS computer name: FILES\\x00\n  Domain name: \\x00\n  FQDN: files"),
    )
    texts = [fact.text for fact in script_facts.for_host(host)]
    assert any("guest login" in text for text in texts)
    assert any("signing is disabled" in text for text in texts)
    assert any("os Windows 6.1 (Samba 4.13.17-Ubuntu)" in text for text in texts)


# ---------------------------------------------------------------------------
# Screens and report
# ---------------------------------------------------------------------------

def test_scan_results_show_scripts_and_confirmed_facts(capsys):
    main.display_scan_results(results.parse_nmap_xml(REAL_XML))
    output = capsys.readouterr().out
    assert "Script results" in output
    assert "http-title: Staff Portal" in output
    assert "fingerprint-strings" not in output
    assert "Confirmed by Nmap's scripts" in output
    assert "/admin/, /backup/" in output


def test_report_lists_confirmed_facts_and_script_output(tmp_path):
    saved = save_and_load(tmp_path, results.parse_nmap_xml(REAL_XML))
    text = report.build_report(saved, notes.NoteBook())
    assert "## Confirmed by Nmap's scripts" in text
    assert 'Page title: "Staff Portal".' in text
    assert "**8765/tcp - http-robots.txt**" in text
    assert "fingerprint-strings" not in text


def test_report_code_block_survives_backticks_and_control_characters():
    block = report.code_block("ok\n```\x1b[2Jx")
    assert block.startswith("````\n")
    assert "\x1b" not in block
    assert block.count("\n") == 3

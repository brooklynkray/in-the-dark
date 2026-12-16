"""
Tests for report.py - the Markdown report built from a saved scan and
its notes - and the "Export a report" menu option.

The report mixes our own Markdown with text we don't control (banners,
notes), so most of these tests check that the second kind can't change
the report's structure or inject HTML.
"""

import os
import stat
from datetime import datetime, timezone

import pytest

from in_the_dark import main
from in_the_dark import notes
from in_the_dark import report
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import storage
from in_the_dark import target

CREATED_AT = datetime(2026, 12, 15, 19, 36, 1, tzinfo=timezone.utc)
GENERATED_AT = datetime(2026, 12, 16, 9, 0, tzinfo=timezone.utc)


def make_saved(tmp_path, ports=None, os_matches=()):
    ports = ports if ports is not None else (
        results.PortResult(21, "tcp", "open", "ftp", "vsftpd", "3.0.3", method="probed"),
        results.PortResult(80, "tcp", "open", "http", "nginx", "1.18.0",
                           extrainfo="Ubuntu", method="probed"),
        results.PortResult(8080, "tcp", "open", "http-proxy", None, None, method="table"),
        results.PortResult(3306, "tcp", "closed", "mysql", None, None),
    )
    scan_result = results.ScanResult(
        host=results.HostResult(
            status="up", ports=ports,
            addresses=(results.Address("10.10.10.5", "ipv4"),),
            hostnames=("lab.thm",), os_matches=os_matches,
        ),
    )
    target_info = target.TargetInfo(value="10.10.10.5", type="IPv4")
    config = scan.ScanConfig()
    record = storage.build_scan_record(
        target_info, config, scan.build_argv(target_info, config),
        scan_result, CREATED_AT,
    )
    path = storage.save_scan_record(record, CREATED_AT, tmp_path)
    return storage.load_scan_record(path)


def note(text, port=21, severity=None):
    return notes.Note(
        created_at=CREATED_AT.isoformat(), text=text, port=port,
        protocol="tcp" if port is not None else None, severity=severity,
    )


BOOK = notes.NoteBook((
    note("Anonymous FTP login allowed", 21, notes.Severity.HIGH),
    note("Default nginx page", 80, None),
    note("Server header leaks version", 80, notes.Severity.LOW),
    note("Ubuntu host", None, None),
))


# ---------------------------------------------------------------------------
# Content
# ---------------------------------------------------------------------------

def test_report_has_the_main_sections(tmp_path):
    text = report.build_report(make_saved(tmp_path), BOOK, GENERATED_AT)
    for heading in ("# Reconnaissance report: 10.10.10.5", "## Summary",
                    "## Findings", "## Open ports", "## Where to look next",
                    "## Notes", "## Scan details"):
        assert heading in text


def test_report_carries_the_where_to_look_next_guidance(tmp_path):
    text = report.build_report(make_saved(tmp_path), BOOK, GENERATED_AT)
    section = text[text.index("## Where to look next"):text.index("## Notes")]
    # A per-port entry with the guidance parts and a copy-pasteable
    # command block, for the open FTP and HTTP ports.
    assert "### 21/tcp - ftp" in section
    assert "**What it is:**" in section
    assert "**Why it matters:**" in section
    assert "**Check next:**" in section
    assert "**Suggested commands:**" in section
    # The command's purpose rides along as a shell comment in the block.
    assert "# connect, then log in as 'anonymous'" in section


def test_report_guidance_includes_named_known_issue_leads(tmp_path):
    # vsftpd 2.3.4 is the famous backdoored build - it should surface as
    # a lead (to verify), carried into the written report.
    port = results.PortResult(21, "tcp", "open", "ftp", "vsftpd", "2.3.4", method="probed")
    saved = make_saved(tmp_path, ports=(port,))
    text = report.build_report(saved, notes.NoteBook(), GENERATED_AT)
    section = text[text.index("## Where to look next"):]
    assert "**Leads and notes:**" in section
    assert "vsftpd 2.3.4" in section
    assert "verify" in section.lower()


def test_summary_counts(tmp_path):
    text = report.build_report(make_saved(tmp_path), BOOK, GENERATED_AT)
    assert "- **Open ports:** 3" in text
    assert "- **Findings:** 2 (1 high, 1 low)" in text
    assert "- **Scanned:** 2026-12-15 19:36 UTC" in text


def test_findings_table_is_most_severe_first(tmp_path):
    text = report.build_report(make_saved(tmp_path), BOOK, GENERATED_AT)
    assert text.index("| 1 | HIGH | 21/tcp |") < text.index("| 2 | LOW | 80/tcp |")


def test_open_ports_table_skips_closed_ports_and_marks_guesses(tmp_path):
    text = report.build_report(make_saved(tmp_path), BOOK, GENERATED_AT)
    assert "| 21/tcp | ftp | vsftpd 3.0.3 | 1 |" in text
    assert "| 80/tcp | http | nginx 1.18.0 (Ubuntu) | 2 |" in text
    assert "http-proxy (guessed)" in text
    assert "3306" not in text


def test_plain_notes_are_grouped_and_findings_are_not_repeated(tmp_path):
    text = report.build_report(make_saved(tmp_path), BOOK, GENERATED_AT)
    notes_section = text[text.index("## Notes"):text.index("## Scan details")]
    assert "### 80/tcp" in notes_section and "### host" in notes_section
    assert "Default nginx page" in notes_section
    assert "Anonymous FTP" not in notes_section


def test_command_and_os_guesses_are_included(tmp_path):
    saved = make_saved(tmp_path, os_matches=(results.OsMatch("Linux 5.4", 96),))
    text = report.build_report(saved, BOOK, GENERATED_AT)
    assert "```\nnmap -sT -sV -sC 10.10.10.5\n```" in text
    assert "Closest OS guesses (no exact match):" in text
    assert "- Linux 5.4 (96%)" in text


def test_never_claims_a_confirmed_vulnerability(tmp_path):
    text = report.build_report(make_saved(tmp_path), BOOK, GENERATED_AT)
    assert "not a confirmed vulnerability" in text
    assert "is vulnerable" not in text.lower()


def test_one_tls_cert_across_ports_is_listed_once(tmp_path):
    cert = (
        "Subject: commonName=mail.example.com\n"
        "Subject Alternative Name: DNS:mail.example.com, DNS:example.com"
    )
    ports = (
        results.PortResult(
            993, "tcp", "open", "ssl/imap", "Dovecot imapd", None, method="probed",
            scripts=(results.ScriptResult("ssl-cert", cert),),
        ),
        results.PortResult(
            995, "tcp", "open", "ssl/pop3", "Dovecot pop3d", None, method="probed",
            scripts=(results.ScriptResult("ssl-cert", cert),),
        ),
    )
    text = report.build_report(
        make_saved(tmp_path, ports=ports), notes.NoteBook(), GENERATED_AT
    )
    # The full name list appears once; the second port points back to the first.
    assert text.count("names this host: mail.example.com") == 1
    assert "Same TLS certificate as 993/tcp" in text


def test_empty_notebook_says_so(tmp_path):
    text = report.build_report(make_saved(tmp_path), notes.NoteBook(), GENERATED_AT)
    assert "No findings were recorded" in text
    assert "No notes were recorded" in text
    assert "- **Findings:** none recorded" in text


def test_host_down_report(tmp_path):
    saved = make_saved(tmp_path, ports=())
    text = report.build_report(saved, notes.NoteBook(), GENERATED_AT)
    assert "No open ports were found." in text


# ---------------------------------------------------------------------------
# Untrusted text can't change the report's structure
# ---------------------------------------------------------------------------

def test_html_in_a_banner_is_escaped(tmp_path):
    port = results.PortResult(
        80, "tcp", "open", "http", "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>", method="probed",
    )
    text = report.build_report(make_saved(tmp_path, ports=(port,)), notes.NoteBook())
    assert "<script>" not in text and "<img" not in text
    assert "&lt;script&gt;" in text


def test_a_note_cannot_break_the_findings_table(tmp_path):
    hostile = note(
        "pipe | in cell\n| 9 | CRITICAL | fake | forged row |", 21,
        notes.Severity.LOW,
    )
    text = report.build_report(make_saved(tmp_path), notes.NoteBook((hostile,)))
    rows = [line for line in text.splitlines() if line.startswith("| 1 |")]
    assert len(rows) == 1
    assert "\\|" in rows[0]
    assert "| 9 | CRITICAL |" not in text


def test_markdown_links_and_emphasis_are_inert(tmp_path):
    hostile = note("**bold** [click](http://evil.example) `code`", None, None)
    text = report.build_report(make_saved(tmp_path), notes.NoteBook((hostile,)))
    assert "\\*\\*bold\\*\\*" in text
    assert "\\[click\\]" in text
    assert "\\`code\\`" in text


def test_backticks_in_the_command_get_a_longer_fence():
    block = report.code(["nmap", "a```b"])
    assert block.startswith("````\n") and block.endswith("\n````")


def test_md_keeps_ordinary_text_readable():
    assert report.md("vsftpd 3.0.3 on 10.10.10.5 - see notes.") == \
        "vsftpd 3.0.3 on 10.10.10.5 - see notes."


# ---------------------------------------------------------------------------
# Writing and the menu option
# ---------------------------------------------------------------------------

def test_report_is_written_privately_beside_the_scan(tmp_path):
    saved = make_saved(tmp_path)
    path = report.write_report(saved, BOOK)
    assert path.parent == saved.path.parent
    assert path.name.endswith(".report.md")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert "Anonymous FTP login allowed" in path.read_text()


def test_report_file_is_not_listed_as_a_scan(tmp_path):
    saved = make_saved(tmp_path)
    report.write_report(saved, BOOK)
    scans, skipped = storage.list_saved_scans(tmp_path)
    assert len(scans) == 1 and skipped == []


def test_exporting_again_replaces_the_report(tmp_path):
    saved = make_saved(tmp_path)
    report.write_report(saved, notes.NoteBook())
    path = report.write_report(saved, BOOK)
    assert "Anonymous FTP" in path.read_text()


def test_export_from_the_notes_menu(tmp_path, monkeypatch, capsys):
    saved = make_saved(tmp_path)
    notes.save_notes(saved.path, BOOK)
    answers = iter(["5", "b"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))

    main.work_on_scan(saved)

    output = capsys.readouterr().out
    assert "Report saved to" in output
    assert report.report_path_for(saved.path).exists()


def test_a_failed_export_is_reported_not_raised(tmp_path, monkeypatch, capsys):
    saved = make_saved(tmp_path)

    def broken(path, text):
        raise PermissionError("read-only file system")

    monkeypatch.setattr(storage, "write_private_atomic", broken)
    assert main.export_report(saved, BOOK) is None
    assert "Could not write the report" in capsys.readouterr().out


def test_the_temporary_xml_output_is_left_out_of_the_command():
    argv = ["sudo", "-n", "--", "nmap", "-sS", "-oX", "/tmp/in-the-dark-x/nmap.xml", "10.10.10.5"]
    assert report.shown_command(argv) == ["sudo", "-n", "--", "nmap", "-sS", "10.10.10.5"]


def test_extrainfo_that_nmap_already_bracketed_is_not_double_bracketed(tmp_path):
    port = results.PortResult(80, "tcp", "open", "http", "Apache httpd", "2.4.41",
                              extrainfo="(Ubuntu)", method="probed")
    text = report.build_report(make_saved(tmp_path, ports=(port,)), notes.NoteBook())
    assert "Apache httpd 2.4.41 (Ubuntu)" in text
    assert "((Ubuntu))" not in text


def test_report_flags_a_domain_controller_in_the_summary(tmp_path):
    ports = (
        results.PortResult(88, "tcp", "open", "kerberos-sec", None, None, method="probed"),
        results.PortResult(389, "tcp", "open", "ldap", None, None, method="probed"),
        results.PortResult(445, "tcp", "open", "microsoft-ds", None, None, method="probed"),
    )
    saved = make_saved(tmp_path, ports=ports)
    text = report.build_report(saved, notes.NoteBook())
    assert "domain controller" in text.lower()


def test_report_without_ad_ports_has_no_dc_note(tmp_path):
    text = report.build_report(make_saved(tmp_path), notes.NoteBook())
    assert "domain controller" not in text.lower()

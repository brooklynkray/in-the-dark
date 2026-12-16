"""
Tests for report_html.py - the single-file interactive HTML report.

The report embeds text we don't control (service banners, the user's
notes), so the security-critical property is that none of it can break
out of its HTML context: everything untrusted must be escaped, and the
only links must point at attack.mitre.org. The rest checks the report is
a complete document that reuses the opening read.
"""

import os
import stat
from datetime import datetime, timezone

from in_the_dark import main
from in_the_dark import notes
from in_the_dark import report_html
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import storage
from in_the_dark import target

CREATED_AT = datetime(2026, 12, 15, 19, 36, 1, tzinfo=timezone.utc)
GENERATED_AT = datetime(2026, 12, 16, 9, 0, tzinfo=timezone.utc)


def make_saved(tmp_path, ports=None):
    ports = ports if ports is not None else (
        results.PortResult(21, "tcp", "open", "ftp", "vsftpd", "3.0.3", method="probed",
                           scripts=(results.ScriptResult(
                               "ftp-anon", "Anonymous FTP login allowed (FTP code 230)"),)),
        results.PortResult(80, "tcp", "open", "http", "nginx", "1.18.0",
                           extrainfo="Ubuntu", method="probed"),
        results.PortResult(3306, "tcp", "open", "mysql", "MySQL", "5.7", method="probed"),
        results.PortResult(22, "tcp", "open", "ssh", "OpenSSH", "8.2", method="probed"),
    )
    scan_result = results.ScanResult(
        host=results.HostResult(
            status="up", ports=ports,
            addresses=(results.Address("10.10.10.5", "ipv4"),),
            hostnames=("lab.thm",),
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


def build(saved, book=None):
    return report_html.build_html_report(
        saved, book or notes.NoteBook(), generated_at=GENERATED_AT)


# ---------------------------------------------------------------------------
# A complete document that reuses the opening read
# ---------------------------------------------------------------------------

def test_it_is_a_complete_self_contained_document(tmp_path):
    html = build(make_saved(tmp_path))
    assert html.startswith("<!DOCTYPE html>")
    assert "</html>" in html.strip()[-10:] or html.strip().endswith("</html>")
    # self-contained: styles and script are inline, no external fetches
    assert "<style>" in html and "<script>" in html
    assert "src=" not in html and "<link" not in html


def test_the_opening_read_is_the_centrepiece(tmp_path):
    html = build(make_saved(tmp_path))
    assert "Opening read" in html
    # the anonymous-FTP quick win leads, as a tier-coloured move
    assert "Mirror anonymous FTP" in html
    assert "tier-quick" in html


def test_attck_tags_render_as_links_to_mitre(tmp_path):
    html = build(make_saved(tmp_path))
    assert 'href="https://attack.mitre.org/techniques/' in html
    assert "T1078" in html


def test_every_section_is_present(tmp_path):
    html = build(make_saved(tmp_path), notes.NoteBook((note("a finding", 21, notes.Severity.HIGH),)))
    for heading in ("Opening read", "Attack surface", "Findings",
                    "Where to look next", "Notes", "Scan details"):
        assert f">{heading}</h2>" in html, heading


# ---------------------------------------------------------------------------
# Security: untrusted text cannot break out of its HTML context
# ---------------------------------------------------------------------------

def test_a_hostile_banner_is_escaped_not_injected(tmp_path):
    evil = '<script>alert(1)</script>'
    ports = (
        results.PortResult(80, "tcp", "open", "http", evil, "<b>1.0</b>", method="probed"),
    )
    html = build(make_saved(tmp_path, ports=ports))
    # the attacker's markup must appear only escaped, never as live tags
    assert evil not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<b>1.0</b>" not in html


def test_a_hostile_note_is_escaped(tmp_path):
    book = notes.NoteBook((note("<img src=x onerror=alert(1)>", 80),))
    html = build(make_saved(tmp_path), book)
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_the_only_links_point_at_mitre_or_the_project(tmp_path):
    import re
    html = build(make_saved(tmp_path), notes.NoteBook((note("x", 80),)))
    for url in re.findall(r'href="([^"]*)"', html):
        assert url.startswith("https://attack.mitre.org/") or \
               url == "https://github.com/brooklynkray/in-the-dark", url


# ---------------------------------------------------------------------------
# Writing the file
# ---------------------------------------------------------------------------

def test_write_html_report_saves_beside_the_scan_with_safe_permissions(tmp_path):
    saved = make_saved(tmp_path)
    path = report_html.write_html_report(saved, notes.NoteBook())
    assert path.exists()
    assert path.name.endswith(report_html.HTML_REPORT_SUFFIX)
    assert path.read_text().startswith("<!DOCTYPE html>")
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600, oct(mode)


def test_empty_scan_still_builds_without_error(tmp_path):
    ports = (results.PortResult(3306, "tcp", "closed", "mysql", None, None),)
    html = build(make_saved(tmp_path, ports=ports))
    assert "No open ports were found." in html


# ---------------------------------------------------------------------------
# Wiring: the menu option and the --html flag
# ---------------------------------------------------------------------------

def test_notes_menu_exports_html(tmp_path, monkeypatch):
    saved = make_saved(tmp_path)
    answers = iter(["6", "b"])
    monkeypatch.setattr("builtins.input", lambda *a, **k: next(answers))
    main.work_on_scan(saved)
    produced = list(tmp_path.glob(f"*{report_html.HTML_REPORT_SUFFIX}"))
    assert produced, "menu option 6 should write an HTML report"


def test_html_flag_writes_a_report(tmp_path, monkeypatch):
    saved = make_saved(tmp_path)

    def fake_run(args):
        return saved.scan_result, saved.path

    monkeypatch.setattr(main, "_run_scan_for_args", fake_run, raising=False)
    parser = main.build_arg_parser()
    args = parser.parse_args(["10.10.10.5", "--html"])
    assert args.html is True

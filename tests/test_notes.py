"""
Tests for notes.py and the notes screens in main.py.

Notes live in their own file next to a scan. These tests cover the
round trip, the safety checks on a notes file read back from disk,
the atomic save, and the add/delete flows driven through input().
Everything runs in pytest's tmp_path; nothing here runs Nmap.
"""

import json
import os
import stat
from datetime import datetime, timezone

import pytest

from in_the_dark import main
from in_the_dark import notes
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import storage
from in_the_dark import target

CREATED_AT = datetime(2026, 12, 15, 19, 36, 1, tzinfo=timezone.utc)

SCAN_RESULT = results.ScanResult(
    host=results.HostResult(
        status="up",
        ports=(
            results.PortResult(21, "tcp", "open", "ftp", "vsftpd", "3.0.3", method="probed"),
            results.PortResult(80, "tcp", "open", "http", "nginx", "1.18.0", method="probed"),
            results.PortResult(3306, "tcp", "closed", "mysql", None, None),
        ),
        addresses=(results.Address("10.10.10.5", "ipv4"),),
    ),
)


@pytest.fixture
def saved(tmp_path):
    record = storage.build_scan_record(
        target.TargetInfo(value="10.10.10.5", type="IPv4"),
        scan.ScanConfig(), ["nmap", "10.10.10.5"], SCAN_RESULT, CREATED_AT,
    )
    path = storage.save_scan_record(record, CREATED_AT, tmp_path)
    return storage.load_scan_record(path)


def note(text="anonymous login works", port=21, severity=notes.Severity.HIGH):
    return notes.Note(
        created_at=CREATED_AT.isoformat(), text=text, port=port,
        protocol="tcp" if port is not None else None, severity=severity,
    )


def feed_input(monkeypatch, answers):
    answers = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def test_notes_file_sits_next_to_its_scan(saved):
    path = notes.notes_path_for(saved.path)
    assert path.parent == saved.path.parent
    assert path.name == saved.path.name.replace(".json", ".notes.json")


def test_notes_file_is_not_listed_as_a_scan(saved):
    notes.save_notes(saved.path, notes.NoteBook((note(),)))
    scans, skipped = storage.list_saved_scans(saved.path.parent)
    assert len(scans) == 1 and skipped == []


@pytest.mark.parametrize("name", ["../../etc/passwd", "notes.json", "scan-x.json"])
def test_notes_path_refuses_anything_but_a_scan_file(tmp_path, name):
    with pytest.raises(ValueError):
        notes.notes_path_for(tmp_path / name)


# ---------------------------------------------------------------------------
# Round trip and atomic save
# ---------------------------------------------------------------------------

def test_no_notes_file_means_an_empty_notebook(saved):
    assert notes.load_notes(saved.path).notes == ()


def test_notes_round_trip(saved):
    book = notes.NoteBook((note(), note("robots.txt lists /admin", 80, None),
                           note("Linux box", None, notes.Severity.INFO)))
    notes.save_notes(saved.path, book)
    assert notes.load_notes(saved.path) == book


def test_notes_file_is_private(saved):
    path = notes.save_notes(saved.path, notes.NoteBook((note(),)))
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_saving_twice_replaces_and_leaves_no_temp_files(saved):
    notes.save_notes(saved.path, notes.NoteBook((note(),)))
    notes.save_notes(saved.path, notes.NoteBook((note(), note("two", 80))))
    assert len(notes.load_notes(saved.path).notes) == 2
    assert not [p for p in saved.path.parent.iterdir() if p.name.endswith(".tmp")]


def test_a_failed_save_keeps_the_old_notes(saved, monkeypatch):
    notes.save_notes(saved.path, notes.NoteBook((note(),)))

    def broken_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(notes.os, "replace", broken_replace)
    with pytest.raises(OSError):
        notes.save_notes(saved.path, notes.NoteBook())

    monkeypatch.undo()
    assert len(notes.load_notes(saved.path).notes) == 1
    assert not [p for p in saved.path.parent.iterdir() if p.name.endswith(".tmp")]


def test_saving_over_a_planted_symlink_does_not_write_through_it(saved, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    notes.notes_path_for(saved.path).symlink_to(victim)

    notes.save_notes(saved.path, notes.NoteBook((note(),)))

    assert victim.read_text() == "keep me"
    assert not notes.notes_path_for(saved.path).is_symlink()


# ---------------------------------------------------------------------------
# Untrusted notes files
# ---------------------------------------------------------------------------

def write_notes(saved, record):
    path = notes.notes_path_for(saved.path)
    path.write_text(json.dumps(record))
    return path


def valid_record():
    return {"schema_version": 1, "tool": "in-the-dark-notes",
            "notes": [{"created_at": "x", "text": "hi", "port": 21,
                       "protocol": "tcp", "severity": "low"}]}


@pytest.mark.parametrize("change", [
    lambda r: r.update(tool="other"),
    lambda r: r.update(schema_version=2),
    lambda r: r.update(schema_version=True),
    lambda r: r["notes"][0].update(severity="apocalyptic"),
    lambda r: r["notes"][0].update(port=70000),
    lambda r: r["notes"][0].update(port=True),
    lambda r: r["notes"][0].update(text=["not", "text"]),
    lambda r: r["notes"][0].update(text="x" * (notes.MAX_NOTE_LENGTH + 1)),
    lambda r: r.update(notes="not a list"),
])
def test_bad_notes_files_are_refused(saved, change):
    record = valid_record()
    change(record)
    write_notes(saved, record)
    with pytest.raises(storage.RecordError):
        notes.load_notes(saved.path)


def test_notes_symlink_is_not_followed(saved, tmp_path):
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json.dumps(valid_record()))
    notes.notes_path_for(saved.path).symlink_to(elsewhere)
    with pytest.raises(storage.RecordError):
        notes.load_notes(saved.path)


def test_control_characters_in_notes_are_cleaned(saved):
    record = valid_record()
    record["notes"][0]["text"] = "fine\u001b[2J‮"
    write_notes(saved, record)
    text = notes.load_notes(saved.path).notes[0].text
    assert "\u001b" not in text and "‮" not in text


# ---------------------------------------------------------------------------
# NoteBook behaviour
# ---------------------------------------------------------------------------

def test_findings_are_sorted_most_severe_first():
    book = notes.NoteBook((
        note("a", severity=notes.Severity.LOW),
        note("b", severity=None),
        note("c", severity=notes.Severity.CRITICAL),
        note("d", severity=notes.Severity.LOW),
    ))
    assert [n.text for n in book.findings()] == ["c", "a", "d"]


def test_notes_are_grouped_by_port_and_host():
    book = notes.NoteBook((note("ftp", 21), note("host", None), note("web", 80)))
    assert [n.text for n in book.for_port(21, "tcp")] == ["ftp"]
    assert [n.text for n in book.host_notes()] == ["host"]


@pytest.mark.parametrize("text", ["", "   ", "x" * (notes.MAX_NOTE_LENGTH + 1)])
def test_empty_or_huge_notes_are_rejected(text):
    with pytest.raises(ValueError):
        notes.validate_text(text)


def test_describe_tags_findings():
    assert notes.describe(note()) == "[HIGH] 21/tcp  anonymous login works"
    assert notes.describe(note("plain", None, None)) == "host  plain"


# ---------------------------------------------------------------------------
# main.py screens
# ---------------------------------------------------------------------------

def test_add_a_finding_on_a_port(saved, monkeypatch, capsys):
    # 2 = add a finding, 1 = first open port (21/tcp), 4 = HIGH, text, back
    feed_input(monkeypatch, ["2", "1", "4", "anonymous FTP login allowed", "b"])

    main.work_on_scan(saved)

    book = notes.load_notes(saved.path)
    assert book.notes[0].port == 21
    assert book.notes[0].severity is notes.Severity.HIGH
    assert "Finding saved." in capsys.readouterr().out


def test_add_a_host_note(saved, monkeypatch):
    feed_input(monkeypatch, ["1", "0", "Looks like an Ubuntu box", "b"])
    main.work_on_scan(saved)
    book = notes.load_notes(saved.path)
    assert book.notes[0].port is None and not book.notes[0].is_finding


def test_closed_ports_are_not_offered(saved, monkeypatch):
    # Only 21 and 80 are open, so "3" is invalid; then back out.
    feed_input(monkeypatch, ["1", "3", "b", "b"])
    main.work_on_scan(saved)
    assert notes.load_notes(saved.path).notes == ()


def test_empty_text_cancels_the_note(saved, monkeypatch):
    feed_input(monkeypatch, ["1", "0", "", "b"])
    main.work_on_scan(saved)
    assert notes.load_notes(saved.path).notes == ()


def test_delete_needs_confirmation(saved, monkeypatch):
    notes.save_notes(saved.path, notes.NoteBook((note(),)))

    feed_input(monkeypatch, ["3", "1", "n", "3", "1", "y", "b"])
    main.work_on_scan(saved)

    assert notes.load_notes(saved.path).notes == ()


def test_unreadable_notes_are_not_overwritten(saved, monkeypatch, capsys):
    path = write_notes(saved, {"tool": "something-else"})
    feed_input(monkeypatch, [])  # read-only: no menu, no input

    main.work_on_scan(saved)

    assert "can't be read" in capsys.readouterr().out
    assert json.loads(path.read_text()) == {"tool": "something-else"}


def test_offer_notes_after_a_live_scan(saved, monkeypatch):
    feed_input(monkeypatch, ["y", "1", "0", "first look", "b"])
    main.offer_notes_after_scan(saved.path)
    assert notes.load_notes(saved.path).notes[0].text == "first look"


def test_declining_notes_after_a_live_scan(saved, monkeypatch, capsys):
    feed_input(monkeypatch, [""])
    main.offer_notes_after_scan(saved.path)
    assert "later from Review a saved scan" in capsys.readouterr().out

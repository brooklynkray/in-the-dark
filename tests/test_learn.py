"""
Tests for the learning commands (learn.py), practice hosts (practice.py)
and scan comparison (compare.py), driven the way a user drives them.
"""

import dataclasses
import ipaddress
import random
from datetime import date, datetime, timedelta, timezone

import pytest

from in_the_dark import (
    analysis, compare, drill, executor, learn, main, notes, practice, report,
    report_html, storage,
)
from in_the_dark.results import HostResult, PortResult, ScanResult

TODAY = date(2026, 12, 23)


@pytest.fixture(autouse=True)
def _safe(monkeypatch, tmp_path):
    """A throwaway config folder, and proof that nothing gets run."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.chdir(tmp_path)

    def refuse(*args, **kwargs):
        raise AssertionError("a learning command tried to run a program")
    monkeypatch.setattr(executor, "run", refuse)


def _answers(monkeypatch, *replies):
    queue = list(replies)
    monkeypatch.setattr("builtins.input", lambda prompt="": queue.pop(0))


def _run(monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["in-the-dark", *argv])
    with pytest.raises(SystemExit) as stop:
        main.run()
    return stop.value.code


def _port(number, service="http", product="nginx", version="1.0", state="open"):
    return PortResult(port=number, protocol="tcp", state=state, service=service,
                      product=product, version=version)


def _save(tmp_path, minutes, *ports, target="192.0.2.1", options=("-sV",)):
    when = datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc) + timedelta(minutes=minutes)
    record = {
        "schema_version": storage.SCHEMA_VERSION, "tool": "in-the-dark",
        "created_at": when.isoformat(), "target": {"value": target},
        "command": ["nmap", *options, "-oX", f"/tmp/{minutes}.xml", target],
        "result": storage._to_jsonable(
            ScanResult(host=HostResult(status="up", ports=ports), hosts_up=1)),
    }
    return storage.save_scan_record(record, when, tmp_path / "results")


# explain

@pytest.mark.parametrize("words", [["smb"], ["445"], ["-sS"], ["zone", "transfer"]])
def test_explain_from_the_command_line(monkeypatch, capsys, words):
    assert _run(monkeypatch, "explain", *words) == 0
    out = capsys.readouterr().out
    assert "What it is" in out and "Picture it" in out


def test_explain_with_nothing_lists_everything(monkeypatch, capsys):
    assert _run(monkeypatch, "explain") == 0
    out = capsys.readouterr().out
    assert "Kerberos" in out and "SYN scan" in out


def test_explain_something_unknown_suggests_and_exits_1(monkeypatch, capsys):
    assert _run(monkeypatch, "explain", "kerbros") == 1
    assert "Kerberos" in capsys.readouterr().out


def test_explain_cleans_what_was_typed(monkeypatch, capsys):
    _run(monkeypatch, "explain", "\x1b[2Jx")
    assert "\x1b" not in capsys.readouterr().out


# drill

def test_a_drill_saves_and_scores(monkeypatch, capsys):
    questions = drill.choose({}, 3, TODAY, random.Random(7))
    letters = ["abcd"[q.answer] for q in questions]
    wrong = "abcd"[(questions[2].answer + 1) % 4]
    _answers(monkeypatch, letters[0], "z", letters[1], wrong)
    learn.run_drill(3, today=TODAY, rng=random.Random(7))
    out = capsys.readouterr().out
    assert "2 out of 3" in out and "Enter a letter" in out
    boxes = [drill.load_progress()[q.key].box for q in questions]
    assert boxes == [1, 1, 0]


def test_stopping_a_drill_keeps_what_was_answered(monkeypatch, capsys):
    _answers(monkeypatch, "a", "q")
    learn.run_drill(5, today=TODAY, rng=random.Random(1))
    assert len(drill.load_progress()) == 1
    assert "out of 1" in capsys.readouterr().out


@pytest.mark.parametrize("count", ["0", "101", "x"])
def test_a_silly_question_count_is_refused(monkeypatch, count):
    assert _run(monkeypatch, "drill", "-n", count) == 2


# practice

@pytest.mark.parametrize("host", practice.HOSTS, ids=lambda h: h.key)
def test_practice_hosts_are_playable_and_not_real(host):
    assert ipaddress.ip_address(host.address) in ipaddress.ip_network("192.0.2.0/24")
    question = practice.challenge(host, random.Random(1))
    assert len(question.options) >= 2
    assert 1 <= len(question.right) < len(question.options)


def test_the_practice_answers_are_the_ones_intended():
    first = {h.key: analysis.opening_read(h.address, h.scan_result).moves[0].title
             for h in practice.HOSTS}
    assert first == {
        "bakery": "Mirror anonymous FTP",
        "head-office": "Work the Active Directory path",
        "startup": "Dump the exposed .git directory",
        "attic": "List SMB shares with a null/guest session",
    }


@pytest.mark.parametrize("good", [True, False])
def test_practice_shows_the_reasoning_either_way(monkeypatch, capsys, good):
    question = practice.challenge(practice.by_key("bakery"), random.Random(4))
    pick = next(i for i in range(len(question.options)) if (i in question.right) is good)
    _answers(monkeypatch, "abcdefgh"[pick])
    learn.run_practice(main.display_opening_read, "bakery", random.Random(4))
    out = capsys.readouterr().out
    assert ("Good call" in out) is good
    assert "Opening read" in out


# compare

def test_compare_finds_every_kind_of_change(monkeypatch, tmp_path, capsys):
    _save(tmp_path, 0, _port(21, "ftp"), _port(80), _port(443))
    _save(tmp_path, 5, _port(80, version="2.0"), _port(443), _port(8080))
    assert _run(monkeypatch, "compare") == 0
    out = capsys.readouterr().out
    assert "New: 8080/tcp" in out
    assert "Gone: 21/tcp" in out
    assert "Changed: 80/tcp was nginx 1.0, now nginx 2.0" in out
    assert "1 open port(s) stayed the same" in out
    assert "different options" not in out


def test_compare_warns_when_the_scans_looked_at_different_things(tmp_path):
    a = storage.load_scan_record(_save(tmp_path, 0, _port(80), options=("-p-",)))
    b = storage.load_scan_record(_save(tmp_path, 5, _port(80), options=("-F",)))
    assert any("different options" in c for c in compare.compare(a, b).cautions)


def test_compare_does_not_call_a_down_host_fixed(tmp_path):
    a = storage.load_scan_record(_save(tmp_path, 0, _port(80)))
    down = dataclasses.replace(a, scan_result=ScanResult(host=None, hosts_up=0, hosts_down=1))
    assert any("looked down" in c for c in compare.compare(a, down).cautions)


def test_compare_needs_two_scans_of_one_target(monkeypatch, tmp_path):
    _save(tmp_path, 0, _port(80))
    _save(tmp_path, 5, _port(80), target="192.0.2.2")
    assert _run(monkeypatch, "compare") == 1


def test_comparing_an_old_scan_uses_the_one_before_it(tmp_path, capsys):
    _save(tmp_path, 0, _port(80))
    middle = _save(tmp_path, 5, _port(80), _port(22, "ssh"))
    _save(tmp_path, 10, _port(9999))
    main.compare_with_earlier(storage.load_scan_record(middle))
    out = capsys.readouterr().out
    assert "New: 22/tcp" in out and "9999" not in out


# menus, reports, and the old command line

def test_learn_is_in_the_start_menu(monkeypatch, capsys):
    _answers(monkeypatch, "l", "3", "ssh", "4", "x", "b", "3")
    assert main.choose_start_action() == "exit"
    assert "Secure Shell" in capsys.readouterr().out


def test_reports_say_how_to_lock_it_down(tmp_path):
    saved = storage.load_scan_record(_save(tmp_path, 0, _port(21, "ftp")))
    book = notes.NoteBook()
    assert "How to lock it down:** Replace it with SFTP" in report.build_report(saved, book)
    assert "How to lock it down:</b> Replace it with SFTP" in report_html.build_html_report(saved, book)


def test_a_target_still_goes_to_the_scanner(monkeypatch, capsys):
    assert _run(monkeypatch, "192.0.2.1", "--dry-run") == 0
    assert "nmap" in capsys.readouterr().out

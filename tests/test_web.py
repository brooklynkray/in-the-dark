"""
Tests for web.py (guided gobuster) and the "Explore a web service"
screen in main.py.

gobuster is never actually run here: executor.run is replaced with a
fake that returns real gobuster 3.8 output captured from a local test
server.
"""

import json
from datetime import datetime, timezone

import pytest

from in_the_dark import executor
from in_the_dark import guidance
from in_the_dark import main
from in_the_dark import notes
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import storage
from in_the_dark import target
from in_the_dark import web

CREATED_AT = datetime(2026, 12, 15, 20, 0, tzinfo=timezone.utc)

# Real output from `gobuster dir ... -q --nc --np -x txt` (gobuster 3.8.2).
GOBUSTER_OUTPUT = (
    "admin                (Status: 301) [Size: 0] [--> /admin/]\n"
    "images               (Status: 301) [Size: 0] [--> /images/]\n"
    "backup.txt           (Status: 200) [Size: 7]\n"
    "robots.txt           (Status: 200) [Size: 2]\n"
    "server-status        (Status: 403) [Size: 277]\n"
)

PORTS = (
    results.PortResult(22, "tcp", "open", "ssh", "OpenSSH", "8.2p1", method="probed"),
    results.PortResult(80, "tcp", "open", "http", "Apache httpd", "2.4.41", method="probed"),
    results.PortResult(443, "tcp", "open", "http", "nginx", None, tunnel="ssl", method="probed"),
    results.PortResult(8080, "tcp", "open", "http", "Apache Tomcat", "9.0.7", method="probed"),
    results.PortResult(8443, "tcp", "closed", "https-alt", None, None),
)


def make_saved(tmp_path, value="10.10.10.5", kind="IPv4", ports=PORTS):
    scan_result = results.ScanResult(
        host=results.HostResult(status="up", ports=ports),
    )
    record = storage.build_scan_record(
        target.TargetInfo(value=value, type=kind), scan.ScanConfig(),
        ["nmap", value], scan_result, CREATED_AT,
    )
    path = storage.save_scan_record(record, CREATED_AT, tmp_path)
    return storage.load_scan_record(path)


def feed_input(monkeypatch, answers):
    answers = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))


# ---------------------------------------------------------------------------
# Finding web targets
# ---------------------------------------------------------------------------

def test_web_targets_are_the_open_web_ports(tmp_path):
    found = web.web_targets(make_saved(tmp_path))
    assert [(t.port, t.url, t.is_tls) for t in found] == [
        (80, "http://10.10.10.5", False),
        (443, "https://10.10.10.5", True),
        (8080, "http://10.10.10.5:8080", False),
    ]


def test_ipv6_targets_get_brackets(tmp_path):
    saved = make_saved(tmp_path, value="fe80::1", kind="IPv6")
    urls = [t.url for t in web.web_targets(saved)]
    assert "http://[fe80::1]" in urls
    assert "http://[fe80::1]:8080" in urls


def test_guidance_commands_bracket_ipv6_too():
    port = results.PortResult(8080, "tcp", "open", "http", None, None)
    url, _ = guidance._http_base_url("fe80::1", port)
    assert url == "http://[fe80::1]:8080"


def test_a_tampered_target_never_becomes_a_url(tmp_path):
    saved = make_saved(tmp_path)
    data = json.loads(saved.path.read_text())
    data["target"]["value"] = "-o/tmp/owned"
    saved.path.write_text(json.dumps(data))

    reloaded = storage.load_scan_record(saved.path)
    assert web.web_targets(reloaded) == []


# ---------------------------------------------------------------------------
# Wordlists
# ---------------------------------------------------------------------------

def test_only_existing_wordlists_are_offered(tmp_path):
    real = tmp_path / "common.txt"
    real.write_text("admin\n")
    known = (
        web.Wordlist("real", str(real), ""),
        web.Wordlist("real again", str(real), ""),
        web.Wordlist("missing", str(tmp_path / "nope.txt"), ""),
    )
    assert [w.label for w in web.available_wordlists(known)] == ["real"]


def test_custom_wordlist_becomes_an_absolute_path(tmp_path, monkeypatch):
    (tmp_path / "words.txt").write_text("admin\n")
    monkeypatch.chdir(tmp_path)
    path = web.check_wordlist_path("words.txt")
    assert path == str(tmp_path / "words.txt")
    assert path.startswith("/")


@pytest.mark.parametrize("bad", ["", "   ", "/no/such/file", "-o/tmp/x"])
def test_bad_wordlist_paths_are_refused(bad):
    with pytest.raises(ValueError):
        web.check_wordlist_path(bad)


def test_a_directory_is_not_a_wordlist(tmp_path):
    with pytest.raises(ValueError, match="not a regular file"):
        web.check_wordlist_path(str(tmp_path))


# ---------------------------------------------------------------------------
# Building the command
# ---------------------------------------------------------------------------

def test_argv_for_plain_http():
    config = web.WebConfig("http://10.10.10.5", "/w.txt", (), 10, False)
    assert web.build_argv(config) == [
        "gobuster", "dir", "-u", "http://10.10.10.5", "-w", "/w.txt",
        "-t", "10", "-q", "--nc", "--np",
    ]


def test_argv_adds_extensions_and_skips_tls_checks_only_for_https():
    config = web.WebConfig("https://10.10.10.5", "/w.txt", ("php", "txt"), 30, True)
    argv = web.build_argv(config)
    assert argv[-3:] == ["-x", "php,txt", "-k"]


def test_suggested_extensions_follow_the_server(tmp_path):
    by_port = {t.port: web.suggested_preset(t).label for t in web.web_targets(make_saved(tmp_path))}
    assert by_port == {80: "PHP site", 443: "PHP site", 8080: "Java / Tomcat"}


# ---------------------------------------------------------------------------
# Reading gobuster's output (untrusted)
# ---------------------------------------------------------------------------

def test_real_gobuster_output_is_parsed():
    hits = web.parse_output(GOBUSTER_OUTPUT)
    assert hits[0] == web.WebHit("/admin", 301, 0, "/admin/")
    assert hits[2] == web.WebHit("/backup.txt", 200, 7, None)
    assert [h.status for h in hits] == [301, 301, 200, 200, 403]


def test_noise_and_odd_lines_are_ignored():
    text = "Starting gobuster\n\nProgress: 10 / 20\ngarbage (Status: abc)\n" + GOBUSTER_OUTPUT
    assert len(web.parse_output(text)) == 5


def test_hits_are_capped(monkeypatch):
    monkeypatch.setattr(web, "MAX_HITS", 3)
    assert len(web.parse_output(GOBUSTER_OUTPUT)) == 3


@pytest.mark.parametrize("status, words", [
    (200, "exists"), (301, "redirects"), (401, "login"), (403, "forbidden"),
    (405, "methods"), (500, "error"), (418, "unusual"),
])
def test_status_meanings(status, words):
    assert words in web.status_meaning(status)


def test_note_text_stays_within_the_notes_limit():
    hit = web.WebHit("/" + "a" * 300, 200, 1, None)
    target_ = web.WebTarget(80, "tcp", "http://10.10.10.5", False, None)
    text = web.hits_as_note_text(target_, [hit] * 40)
    assert len(text) <= notes.MAX_NOTE_LENGTH
    notes.validate_text(text)


# ---------------------------------------------------------------------------
# The screen in main.py
# ---------------------------------------------------------------------------

@pytest.fixture
def wordlist(tmp_path, monkeypatch):
    path = tmp_path / "common.txt"
    path.write_text("admin\n")
    monkeypatch.setattr(web, "KNOWN_WORDLISTS", (web.Wordlist("test list", str(path), "for tests"),))
    monkeypatch.setattr(main, "_tool_installed", lambda name: True)
    return path


def fake_run(monkeypatch, stdout=GOBUSTER_OUTPUT, return_code=0, stderr=""):
    calls = []

    def run(argv, timeout=None):
        calls.append((argv, timeout))
        return executor.ExecutionResult(return_code, stdout, stderr, False, False)

    monkeypatch.setattr(main.executor, "run", run)
    return calls


def test_full_web_scan_saves_a_note(tmp_path, monkeypatch, capsys, wordlist):
    saved = make_saved(tmp_path)
    calls = fake_run(monkeypatch)
    # port 1 (80), wordlist default, extensions default, speed default,
    # consent, save note
    feed_input(monkeypatch, ["1", "", "", "", "y", ""])

    book = main.explore_web(saved, notes.NoteBook())

    argv, timeout = calls[0]
    assert argv[:4] == ["gobuster", "dir", "-u", "http://10.10.10.5"]
    assert argv[argv.index("-w") + 1] == str(wordlist)
    assert argv[argv.index("-x") + 1] == "php,html,txt"
    assert timeout == web.WEB_TIMEOUT_SECONDS

    output = capsys.readouterr().out
    assert "/backup.txt  (200) - exists - open it" in output
    assert "/server-status  (403) - exists but forbidden" in output

    assert book.notes[0].port == 80
    assert "gobuster found 5 path(s)" in book.notes[0].text
    assert notes.load_notes(saved.path) == book


def test_nothing_runs_without_consent(tmp_path, monkeypatch, wordlist):
    saved = make_saved(tmp_path)
    calls = fake_run(monkeypatch)
    feed_input(monkeypatch, ["1", "", "", "", "n"])

    main.explore_web(saved, notes.NoteBook())
    assert calls == []


def test_missing_gobuster_is_explained(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(main, "_tool_installed", lambda name: False)
    calls = fake_run(monkeypatch)
    main.explore_web(make_saved(tmp_path), notes.NoteBook())
    assert calls == []
    assert "gobuster isn't installed" in capsys.readouterr().out


def test_no_web_ports(tmp_path, capsys):
    ssh_only = (PORTS[0],)
    main.explore_web(make_saved(tmp_path, ports=ssh_only), notes.NoteBook())
    assert "no open web services" in capsys.readouterr().out


def test_wildcard_server_error_is_explained(tmp_path, monkeypatch, capsys, wordlist):
    fake_run(
        monkeypatch, stdout="", return_code=1,
        stderr="the server returns a status code that matches the provided options for non existing urls",
    )
    feed_input(monkeypatch, ["1", "", "", "", "y"])

    main.explore_web(make_saved(tmp_path), notes.NoteBook())
    output = capsys.readouterr().out
    assert "answer every path" in output
    assert "No paths found" in output


def test_declining_to_save_keeps_notes_unchanged(tmp_path, monkeypatch, wordlist):
    saved = make_saved(tmp_path)
    fake_run(monkeypatch)
    feed_input(monkeypatch, ["1", "", "", "", "y", "n"])

    book = main.explore_web(saved, notes.NoteBook())
    assert book.notes == ()


def test_web_option_in_the_notes_menu(tmp_path, monkeypatch, wordlist):
    saved = make_saved(tmp_path)
    fake_run(monkeypatch)
    # "7" is now the "Explore a web service" option (HTML export took 6).
    feed_input(monkeypatch, ["7", "3", "", "", "", "y", "", "b"])

    main.work_on_scan(saved)

    book = notes.load_notes(saved.path)
    assert book.notes[0].port == 8080


def test_the_same_path_reported_twice_is_listed_once():
    # Seen with -x txt: the word "robots.txt" and "robots" + ".txt".
    text = (
        "robots.txt           (Status: 200) [Size: 2]\n"
        "robots.txt           (Status: 200) [Size: 2]\n"
        "admin                (Status: 301) [Size: 0] [--> /admin/]\n"
    )
    assert [h.path for h in web.parse_output(text)] == ["/robots.txt", "/admin"]

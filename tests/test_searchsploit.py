"""
Tests for searchsploit.py - offline Exploit-DB lookups - and the menu
option that runs them.

The query is built from product/version strings the target influenced,
so the security-relevant tests check those are reduced to safe terms and
passed as separate argv elements (never a shell string, never an empty
match-everything search). The rest covers defensive JSON parsing and
turning a scan into search targets, with searchsploit itself stubbed.
"""

import json

import pytest

from in_the_dark import main
from in_the_dark import notes
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import searchsploit
from in_the_dark import storage
from in_the_dark import target
from in_the_dark import executor


def make_saved(tmp_path, ports):
    scan_result = results.ScanResult(
        host=results.HostResult(
            status="up", ports=ports,
            addresses=(results.Address("10.10.10.5", "ipv4"),),
        ),
    )
    target_info = target.TargetInfo(value="10.10.10.5", type="IPv4")
    config = scan.ScanConfig()
    record = storage.build_scan_record(
        target_info, config, scan.build_argv(target_info, config), scan_result,
        storage.now_utc(),
    )
    path = storage.save_scan_record(record, storage.now_utc(), tmp_path)
    return storage.load_scan_record(path)


# ---------------------------------------------------------------------------
# build_query / build_argv
# ---------------------------------------------------------------------------

def test_query_keeps_product_words_and_a_dotted_version():
    assert searchsploit.build_query("vsftpd", "2.3.4") == ("vsftpd", "2.3.4")
    assert searchsploit.build_query("Apache httpd", "2.4.49") == ("Apache", "httpd", "2.4.49")


def test_query_drops_a_bare_single_number_version():
    # A lone "3" is too noisy to help; only dotted versions are added.
    assert searchsploit.build_query("ProFTPD", "3") == ("ProFTPD",)


def test_query_is_empty_without_a_product():
    assert searchsploit.build_query(None, "2.3.4") == ()
    assert searchsploit.build_query("", "1.0") == ()


def test_query_strips_unsafe_characters_from_terms():
    # A hostile banner can't smuggle anything odd into the terms.
    terms = searchsploit.build_query("vsftpd; rm -rf /", "2.3.4")
    assert all(";" not in t and " " not in t and "/" not in t for t in terms)
    assert "vsftpd" in terms


def test_build_argv_uses_json_and_separate_term_elements():
    argv = searchsploit.build_argv(("vsftpd", "2.3.4"))
    assert argv == ["searchsploit", "--json", "vsftpd", "2.3.4"]


def test_build_argv_refuses_an_empty_search():
    # Never run a bare, match-everything searchsploit by accident.
    with pytest.raises(ValueError):
        searchsploit.build_argv(())
    with pytest.raises(ValueError):
        searchsploit.build_argv(("", ""))


# ---------------------------------------------------------------------------
# version_targets
# ---------------------------------------------------------------------------

def test_version_targets_finds_open_products_and_dedupes(tmp_path):
    ports = (
        results.PortResult(21, "tcp", "open", "ftp", "vsftpd", "2.3.4"),
        results.PortResult(80, "tcp", "open", "http", "Apache httpd", "2.4.49"),
        results.PortResult(8080, "tcp", "open", "http", "Apache httpd", "2.4.49"),  # dup
        results.PortResult(22, "tcp", "open", "ssh", None, None),                   # no product
        results.PortResult(3306, "tcp", "closed", "mysql", "MySQL", "5.7"),         # closed
    )
    saved = make_saved(tmp_path, ports)
    targets = searchsploit.version_targets(saved)
    labels = [(t.product, t.version) for t in targets]
    assert labels == [("vsftpd", "2.3.4"), ("Apache httpd", "2.4.49")]
    assert targets[0].port_label == "21/tcp"


def test_version_targets_empty_when_no_versions(tmp_path):
    ports = (results.PortResult(22, "tcp", "open", "ssh", None, None),)
    assert searchsploit.version_targets(make_saved(tmp_path, ports)) == []


# ---------------------------------------------------------------------------
# parse_output (defensive)
# ---------------------------------------------------------------------------

_SAMPLE = json.dumps({
    "SEARCH": "vsftpd 2.3.4",
    "RESULTS_EXPLOIT": [
        {"Title": "vsftpd 2.3.4 - Backdoor Command Execution",
         "EDB-ID": "49757", "Type": "remote", "Platform": "unix",
         "Path": "/opt/exploitdb/exploits/unix/remote/49757.rb"},
        {"Title": "vsftpd 2.3.4 - Backdoor (Metasploit)",
         "EDB-ID": "17491", "Type": "remote", "Platform": "unix",
         "Path": "/opt/exploitdb/exploits/unix/remote/17491.rb"},
    ],
    "RESULTS_SHELLCODE": [],
})


def test_parse_output_reads_candidates():
    exploits = searchsploit.parse_output(_SAMPLE)
    assert len(exploits) == 2
    assert exploits[0].title == "vsftpd 2.3.4 - Backdoor Command Execution"
    assert exploits[0].edb_id == "49757"
    assert exploits[0].platform == "unix"
    assert exploits[0].url == "https://www.exploit-db.com/exploits/49757"


def test_parse_output_tolerates_rubbish():
    assert searchsploit.parse_output("not json") == []
    assert searchsploit.parse_output("") == []
    assert searchsploit.parse_output(json.dumps([1, 2, 3])) == []
    assert searchsploit.parse_output(json.dumps({"RESULTS_EXPLOIT": "nope"})) == []
    # rows that aren't dicts, or have no title, are skipped
    assert searchsploit.parse_output(json.dumps(
        {"RESULTS_EXPLOIT": [1, {"EDB-ID": "5"}, {"Title": "  "}]})) == []


def test_parse_output_caps_results():
    rows = [{"Title": f"exploit {i}", "EDB-ID": str(i)} for i in range(100)]
    exploits = searchsploit.parse_output(json.dumps({"RESULTS_EXPLOIT": rows}))
    assert len(exploits) == searchsploit.MAX_RESULTS


def test_parse_output_cleans_control_characters():
    row = {"Title": "evil\x1b[2Jtitle", "EDB-ID": "1"}
    exploits = searchsploit.parse_output(json.dumps({"RESULTS_EXPLOIT": [row]}))
    assert "\x1b" not in exploits[0].title


# ---------------------------------------------------------------------------
# Menu wiring (searchsploit stubbed - no subprocess)
# ---------------------------------------------------------------------------

def test_menu_option_runs_searchsploit_and_saves_a_note(tmp_path, monkeypatch):
    ports = (results.PortResult(21, "tcp", "open", "ftp", "vsftpd", "2.3.4"),)
    saved = make_saved(tmp_path, ports)

    monkeypatch.setattr(main, "_tool_installed", lambda name: True)

    captured = {}

    def fake_run(argv, timeout=None):
        captured["argv"] = argv
        return executor.ExecutionResult(
            return_code=0, stdout=_SAMPLE, stderr="",
            timed_out=False, executable_not_found=False,
        )

    monkeypatch.setattr(main.executor, "run", fake_run)
    # choose service 1, then accept saving the note
    answers = iter(["1", "y"])
    monkeypatch.setattr("builtins.input", lambda *a, **k: next(answers))

    book = main.explore_exploits(saved, notes.NoteBook())

    # it ran searchsploit with the safe, JSON argv for this version
    assert captured["argv"] == ["searchsploit", "--json", "vsftpd", "2.3.4"]
    # and saved a note on the right port
    assert book.notes and book.notes[0].port == 21
    assert "Exploit-DB candidate" in book.notes[0].text


def test_menu_option_warns_when_searchsploit_missing(tmp_path, monkeypatch, capsys):
    ports = (results.PortResult(21, "tcp", "open", "ftp", "vsftpd", "2.3.4"),)
    saved = make_saved(tmp_path, ports)
    monkeypatch.setattr(main, "_tool_installed", lambda name: False)

    ran = {"called": False}
    monkeypatch.setattr(main.executor, "run",
                        lambda *a, **k: ran.__setitem__("called", True))

    book = main.explore_exploits(saved, notes.NoteBook())
    assert ran["called"] is False  # never tried to run it
    assert "isn't installed" in capsys.readouterr().out
    assert book.notes == ()

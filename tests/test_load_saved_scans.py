"""
Tests for loading saved scans back (storage.load_scan_record,
storage.list_saved_scans) and the "Review a saved scan" menu in main.py.

A results file is treated as untrusted input once it is on disk, so
most of these tests hand the loader something broken or hostile and
check that it is refused with a reason - never a crash, never a raw
control character reaching the screen. Everything runs in pytest's
tmp_path; nothing here runs Nmap.
"""

import json
import os
from datetime import datetime, timezone

import pytest

from in_the_dark import main
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import storage
from in_the_dark import target

CREATED_AT = datetime(2026, 9, 28, 1, 2, 3, tzinfo=timezone.utc)

TARGET = target.TargetInfo(
    value="lab.thm", type="hostname", resolved_addresses=["10.10.10.5"]
)

SCAN_RESULT = results.ScanResult(
    host=results.HostResult(
        status="up",
        ports=(
            results.PortResult(
                22, "tcp", "open", "ssh", "OpenSSH", "8.2p1",
                extrainfo="Ubuntu Linux; protocol 2.0", method="probed",
                confidence=10, cpes=("cpe:/a:openbsd:openssh:8.2p1",),
                reason="syn-ack",
            ),
            results.PortResult(80, "tcp", "open", "http", "nginx", "1.18.0"),
            results.PortResult(3306, "tcp", "closed", "mysql", None, None),
        ),
        status_reason="echo-reply",
        addresses=(results.Address("10.10.10.5", "ipv4"),),
        hostnames=("lab.thm",),
        os_matches=(results.OsMatch("Linux 5.4", 96),),
        extra_ports=(results.ExtraPorts("filtered", 997),),
    ),
    hosts_up=1,
    hosts_down=0,
    exit_status="success",
)


def save(results_dir, created_at=CREATED_AT, scan_result=SCAN_RESULT):
    record = storage.build_scan_record(
        TARGET, scan.ScanConfig(), ["nmap", "lab.thm"], scan_result, created_at
    )
    return storage.save_scan_record(record, created_at, results_dir)


def write_record(results_dir, record, name="scan-20260928T010203Z-0123abcd.json"):
    """Write a hand-made (possibly hostile) record under a valid name."""
    results_dir.mkdir(exist_ok=True)
    path = results_dir / name
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def valid_record():
    record = storage.build_scan_record(
        TARGET, scan.ScanConfig(), ["nmap", "lab.thm"], SCAN_RESULT, CREATED_AT
    )
    return json.loads(json.dumps(record))


# ---------------------------------------------------------------------------
# Round trip
# ---------------------------------------------------------------------------

def test_a_saved_scan_loads_back_unchanged(tmp_path):
    path = save(tmp_path)
    saved = storage.load_scan_record(path)

    assert saved.scan_result == SCAN_RESULT
    assert saved.target == "lab.thm"
    assert saved.created_at == CREATED_AT.isoformat()
    assert saved.open_port_count == 2


def test_a_host_down_scan_loads_back(tmp_path):
    down = results.ScanResult(host=None, hosts_up=0, hosts_down=1)
    saved = storage.load_scan_record(save(tmp_path, scan_result=down))

    assert saved.scan_result == down
    assert saved.scan_result.host_seems_down
    assert saved.open_port_count == 0


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------

def test_list_is_newest_first(tmp_path):
    older = save(tmp_path, datetime(2026, 1, 1, tzinfo=timezone.utc))
    newer = save(tmp_path, datetime(2026, 6, 1, tzinfo=timezone.utc))

    scans, skipped = storage.list_saved_scans(tmp_path)

    assert [s.path for s in scans] == [newer, older]
    assert skipped == []


def test_list_ignores_files_that_are_not_results_files(tmp_path):
    save(tmp_path)
    (tmp_path / "notes.txt").write_text("hello")
    (tmp_path / "scan-evil.json").write_text("{}")

    scans, skipped = storage.list_saved_scans(tmp_path)

    assert len(scans) == 1
    assert skipped == []


def test_missing_results_directory_means_no_scans(tmp_path):
    assert storage.list_saved_scans(tmp_path / "nope") == ([], [])


def test_broken_files_are_reported_not_hidden(tmp_path):
    save(tmp_path)
    write_record(tmp_path, {"tool": "something-else"})

    scans, skipped = storage.list_saved_scans(tmp_path)

    assert len(scans) == 1
    assert len(skipped) == 1
    assert skipped[0][0] == "scan-20260928T010203Z-0123abcd.json"
    assert "not an In the Dark results file" in skipped[0][1]


# ---------------------------------------------------------------------------
# Refusing files that can't be trusted
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", [2, 0, "1", True, None])
def test_unknown_schema_versions_are_refused(tmp_path, version):
    record = valid_record()
    record["schema_version"] = version
    with pytest.raises(storage.RecordError, match="schema_version"):
        storage.load_scan_record(write_record(tmp_path, record))


def test_invalid_json_is_refused(tmp_path):
    tmp_path.mkdir(exist_ok=True)
    path = tmp_path / "scan-20260928T010203Z-0123abcd.json"
    path.write_text("{not json")
    with pytest.raises(storage.RecordError, match="not valid JSON"):
        storage.load_scan_record(path)


def test_non_utf8_bytes_are_refused(tmp_path):
    path = tmp_path / "scan-20260928T010203Z-0123abcd.json"
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(storage.RecordError, match="not valid JSON"):
        storage.load_scan_record(path)


def test_a_json_list_is_refused(tmp_path):
    with pytest.raises(storage.RecordError, match="not a results record"):
        storage.load_scan_record(write_record(tmp_path, [1, 2, 3]))


def test_symlinks_are_not_followed(tmp_path):
    real = save(tmp_path / "elsewhere")
    link = tmp_path / "scan-20260928T010203Z-0123abcd.json"
    link.symlink_to(real)

    with pytest.raises(storage.RecordError, match="can't open"):
        storage.load_scan_record(link)


def test_a_directory_with_a_results_name_is_refused(tmp_path):
    fake = tmp_path / "scan-20260928T010203Z-0123abcd.json"
    fake.mkdir()
    with pytest.raises(storage.RecordError, match="not a regular file"):
        storage.load_scan_record(fake)


def test_oversized_files_are_refused(tmp_path, monkeypatch):
    path = save(tmp_path)
    monkeypatch.setattr(storage, "MAX_RECORD_BYTES", 100)
    with pytest.raises(storage.RecordError, match="too large"):
        storage.load_scan_record(path)


@pytest.mark.parametrize("bad_port", [True, -1, 65536, "22", 22.0])
def test_bad_port_numbers_are_refused(tmp_path, bad_port):
    record = valid_record()
    record["result"]["host"]["ports"][0]["port"] = bad_port
    with pytest.raises(storage.RecordError):
        storage.load_scan_record(write_record(tmp_path, record))


def test_wrong_field_types_are_refused(tmp_path):
    record = valid_record()
    record["result"]["host"]["ports"][0]["product"] = {"nested": "object"}
    with pytest.raises(storage.RecordError, match="product"):
        storage.load_scan_record(write_record(tmp_path, record))


def test_missing_required_fields_are_refused(tmp_path):
    record = valid_record()
    del record["result"]["host"]["status"]
    with pytest.raises(storage.RecordError, match="status"):
        storage.load_scan_record(write_record(tmp_path, record))


def test_non_text_hostnames_are_refused(tmp_path):
    record = valid_record()
    record["result"]["host"]["hostnames"] = [42]
    with pytest.raises(storage.RecordError, match="hostnames"):
        storage.load_scan_record(write_record(tmp_path, record))


# ---------------------------------------------------------------------------
# Terminal safety
# ---------------------------------------------------------------------------

def test_control_and_bidi_characters_are_neutralised(tmp_path):
    record = valid_record()
    # ESC (C0), CSI (C1) and a right-to-left override - none may reach
    # the terminal raw.
    record["result"]["host"]["ports"][0]["product"] = "evil\u001b[2J\u009b31m‮"
    record["target"]["value"] = "lab\u001b]0;pwned\u0007.thm"

    saved = storage.load_scan_record(write_record(tmp_path, record))
    product = saved.scan_result.host.ports[0].product

    for bad in ("\u001b", "\u009b", "‮", "\u0007"):
        assert bad not in product
        assert bad not in saved.target
    assert product.startswith("evil�")


def test_clean_text_leaves_ordinary_text_alone():
    text = "OpenSSH 8.2p1 Ubuntu-4ubuntu0.5 – café 日本"
    assert storage.clean_text(text) == text


# ---------------------------------------------------------------------------
# main.py - start menu and review flow
# ---------------------------------------------------------------------------

def feed_input(monkeypatch, answers):
    answers = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))


@pytest.mark.parametrize("answer, expected", [
    ("1", "scan"), ("2", "review"), ("3", "exit"), ("q", "exit"),
])
def test_start_menu_choices(monkeypatch, answer, expected):
    feed_input(monkeypatch, [answer])
    assert main.choose_start_action() == expected


def test_start_menu_reasks_on_an_invalid_choice(monkeypatch, capsys):
    feed_input(monkeypatch, ["9", "2"])
    assert main.choose_start_action() == "review"
    assert "Invalid choice" in capsys.readouterr().out


def test_start_menu_detail_toggle_switches_and_reasks(monkeypatch, tmp_path, capsys):
    # Throwaway config dir so the toggle's save never touches real settings.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    from in_the_dark import cli, settings
    monkeypatch.setattr(cli, "_DETAIL", settings.DETAIL_FULL)

    # "d" toggles to brief and re-asks (does not return an action); then
    # "1" picks a real action.
    feed_input(monkeypatch, ["d", "1"])
    assert main.choose_start_action() == "scan"

    assert cli.detail() == settings.DETAIL_BRIEF
    assert settings.get_detail_level() == settings.DETAIL_BRIEF
    assert "Explanations set to brief" in capsys.readouterr().out


def test_main_routes_to_review_without_asking_for_a_target(monkeypatch):
    reviewed = []
    monkeypatch.setattr(main, "show_startup_sequence", lambda: False)
    monkeypatch.setattr(main, "choose_start_action", lambda: "review")
    monkeypatch.setattr(main, "review_saved_scans", lambda: reviewed.append(True))
    monkeypatch.setattr(
        main, "get_target_from_user",
        lambda: pytest.fail("should not ask for a target"),
    )

    main.main()
    assert reviewed == [True]


def test_review_with_no_saved_scans(monkeypatch, capsys, tmp_path):
    feed_input(monkeypatch, [])
    main.review_saved_scans(tmp_path)
    assert "No saved scans yet" in capsys.readouterr().out


def test_review_shows_the_chosen_scan(monkeypatch, capsys, tmp_path):
    save(tmp_path)
    feed_input(monkeypatch, ["1", "b", "q"])

    main.review_saved_scans(tmp_path)
    output = capsys.readouterr().out

    assert "2026-09-28 01:02 UTC  lab.thm  (2 open ports)" in output
    assert "22/tcp open ssh (OpenSSH 8.2p1)" in output
    assert "Where to look next" in output


def test_review_list_shows_the_folder_scans_are_saved_in(monkeypatch, capsys, tmp_path):
    save(tmp_path)
    feed_input(monkeypatch, ["q"])

    main.review_saved_scans(tmp_path)
    output = capsys.readouterr().out

    assert f"Saved in: {tmp_path.resolve()}" in output


def test_review_with_no_scans_says_where_they_will_be_saved(monkeypatch, capsys, tmp_path):
    feed_input(monkeypatch, [])
    main.review_saved_scans(tmp_path)
    output = capsys.readouterr().out
    assert f"saved in: {tmp_path.resolve()}" in output


def test_saved_scan_header_shows_the_full_file_path(monkeypatch, capsys, tmp_path):
    save(tmp_path)
    feed_input(monkeypatch, ["1", "b", "q"])

    main.review_saved_scans(tmp_path)
    output = capsys.readouterr().out

    # The absolute path to the JSON file, not just its bare name.
    assert str(tmp_path.resolve()) in output
    assert ".json" in output


def test_review_rejects_out_of_range_and_path_like_input(monkeypatch, capsys, tmp_path):
    save(tmp_path)
    feed_input(monkeypatch, ["0", "2", "../../etc/passwd", "q"])

    main.review_saved_scans(tmp_path)
    output = capsys.readouterr().out

    assert output.count("Invalid choice") == 3
    assert "Saved scan\n" not in output


def test_review_warns_about_skipped_files(monkeypatch, capsys, tmp_path):
    write_record(tmp_path, {"tool": "in-the-dark", "schema_version": 99})
    feed_input(monkeypatch, [])

    main.review_saved_scans(tmp_path)
    output = capsys.readouterr().out

    assert "Skipped scan-20260928T010203Z-0123abcd.json" in output
    assert "unsupported schema_version 99" in output


def test_a_named_pipe_is_refused_without_hanging(tmp_path):
    fifo = tmp_path / "scan-20260928T010203Z-0123abcd.json"
    os.mkfifo(fifo)
    with pytest.raises(storage.RecordError, match="not a regular file"):
        storage.load_scan_record(fifo)

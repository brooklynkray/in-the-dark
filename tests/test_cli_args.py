"""
Tests for the non-interactive ("expert") command-line mode in main.py:
argument parsing, scan_config_from_args() and run_noninteractive().

The config builder is pure, so it is tested directly. The runner is
tested with input (target validation, DNS enrichment) and output (the
scan itself, saving) stubbed out, so no test touches the network or
Nmap - they exercise only the control flow and the exit codes a script
would rely on.
"""

import pytest

from in_the_dark import main
from in_the_dark import scan


def parse(argv):
    return main.build_arg_parser().parse_args(argv)


# ---------------------------------------------------------------------------
# scan_config_from_args()
# ---------------------------------------------------------------------------

def test_a_bare_target_matches_the_guided_defaults():
    config = main.scan_config_from_args(parse(["10.10.10.5"]))
    # Plumbing fields (xml_output_path, run_with_sudo) aside, the expert
    # default must be the exact same scan the guided flow defaults to.
    assert config == scan.ScanConfig()


def test_flags_map_onto_the_scan_config():
    config = main.scan_config_from_args(
        parse(["10.10.10.5", "-t", "syn", "-O", "-U", "-Pn", "-T", "4",
               "--no-service-detection", "--no-default-scripts"])
    )
    assert config.technique == scan.Technique.SYN
    assert config.os_detection is True
    assert config.udp_scan is True
    assert config.skip_host_discovery is True
    assert config.timing == scan.Timing.T4
    assert config.service_detection is False
    assert config.default_scripts is False


@pytest.mark.parametrize("word, scope", [
    ("common", scan.PortScope.COMMON),
    ("top1000", scan.PortScope.TOP_1000),
    ("all", scan.PortScope.ALL_TCP),
])
def test_port_scope_words(word, scope):
    config = main.scan_config_from_args(parse(["x", "-p", word]))
    assert config.port_scope == scope
    assert config.custom_ports is None


def test_an_explicit_port_spec_becomes_custom():
    config = main.scan_config_from_args(parse(["x", "-p", "80,443,8080"]))
    assert config.port_scope == scan.PortScope.CUSTOM
    assert config.custom_ports == "80,443,8080"


def test_a_malformed_port_spec_raises_valueerror():
    with pytest.raises(ValueError):
        main.scan_config_from_args(parse(["x", "-p", "not-ports!!"]))


# ---------------------------------------------------------------------------
# build_arg_parser()
# ---------------------------------------------------------------------------

def test_version_flag_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        parse(["--version"])
    assert exc.value.code == 0
    assert "In the Dark" in capsys.readouterr().out


def test_no_target_leaves_target_none():
    assert parse([]).target is None


# ---------------------------------------------------------------------------
# run_noninteractive()
# ---------------------------------------------------------------------------

def test_invalid_target_returns_exit_code_2(capsys):
    assert main.run_noninteractive(parse(["definitely not a target!!"])) == 2
    assert "Invalid target" in capsys.readouterr().out


def test_bad_ports_return_exit_code_2(monkeypatch, capsys):
    monkeypatch.setattr(main.target, "enrich_target", lambda t: t)
    assert main.run_noninteractive(parse(["10.10.10.5", "-p", "nope!!"])) == 2


def test_dry_run_prints_the_command_and_does_not_scan(monkeypatch, capsys):
    monkeypatch.setattr(main.target, "enrich_target", lambda t: t)

    def fail_if_run(*a, **k):
        raise AssertionError("the scan must not run on a dry run")
    monkeypatch.setattr(main, "run_and_display_scan", fail_if_run)

    code = main.run_noninteractive(parse(["10.10.10.5", "-t", "syn", "--dry-run"]))
    out = capsys.readouterr().out
    assert code == 0
    assert "Command:" in out
    assert "nmap -sS" in out
    assert "Dry run" in out


def test_successful_run_saves_and_returns_zero(monkeypatch, tmp_path):
    monkeypatch.setattr(main.target, "enrich_target", lambda t: t)

    sentinel = object()
    monkeypatch.setattr(main, "run_and_display_scan", lambda t, c: sentinel)

    saved = {}
    monkeypatch.setattr(
        main, "save_scan_result",
        lambda t, c, r: saved.setdefault("path", tmp_path / "scan.json"),
    )

    assert main.run_noninteractive(parse(["10.10.10.5"])) == 0
    assert saved["path"] == tmp_path / "scan.json"


def test_a_scan_with_no_results_returns_exit_code_1(monkeypatch):
    monkeypatch.setattr(main.target, "enrich_target", lambda t: t)
    monkeypatch.setattr(main, "run_and_display_scan", lambda t, c: None)
    monkeypatch.setattr(main, "save_scan_result", lambda t, c, r: None)

    assert main.run_noninteractive(parse(["10.10.10.5"])) == 1


# ---------------------------------------------------------------------------
# run(): graceful exit on interrupt and end-of-input
# ---------------------------------------------------------------------------

def test_ctrl_c_in_the_guided_flow_exits_cleanly(monkeypatch):
    # No target -> guided flow; the first prompt raises KeyboardInterrupt,
    # which must become a clean exit (130), never a traceback.
    monkeypatch.setattr("sys.argv", ["in-the-dark"])

    def interrupt(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr("builtins.input", interrupt)
    with pytest.raises(SystemExit) as exit_info:
        main.run()
    assert exit_info.value.code == 130


def test_eof_in_the_guided_flow_exits_cleanly(monkeypatch):
    # Ctrl+D, or piped input running out, raises EOFError at a prompt.
    # It must exit 0 with a message, not dump a Python traceback.
    monkeypatch.setattr("sys.argv", ["in-the-dark"])

    def end_of_input(*a, **k):
        raise EOFError

    monkeypatch.setattr("builtins.input", end_of_input)
    with pytest.raises(SystemExit) as exit_info:
        main.run()
    assert exit_info.value.code == 0

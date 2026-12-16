"""
Tests for the interactive scan configuration / consent flow in
main.py: ask_technique(), ask_port_scope(), ask_service_detection(),
ask_os_detection(), ask_timing(), get_scan_config_from_user(), and
get_confirmed_scan_config() - plus the XML-output temp-file lifecycle
and result-display orchestration (_create_xml_output_path(),
_cleanup_xml_output_path(), run_and_display_scan()).

input() is monkeypatched to a fixed queue of responses so these run
without a real terminal or human. None of these tests touch Nmap or a
subprocess - they only exercise the guided-question/consent control
flow and assert on the resulting ScanConfig (or None), on the
preview's printed output for the privilege-warning tests, or on
run_and_display_scan()'s output with executor.run() mocked out.
"""

import os

from in_the_dark import executor
from in_the_dark import main
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import target


def queued_input(monkeypatch, responses):
    """
    Replace input() with one that returns each response in order,
    raising a clear assertion error if more input is requested than
    was queued (instead of a confusing StopIteration).
    """

    responses_iter = iter(responses)

    def fake_input(prompt=""):
        try:
            return next(responses_iter)
        except StopIteration:
            raise AssertionError(
                "input() was called more times than test responses were queued"
            )

    monkeypatch.setattr("builtins.input", fake_input)


TARGET = target.TargetInfo(value="10.10.10.5", type="IPv4")


# ---------------------------------------------------------------------------
# ask_technique() / ask_port_scope() / ask_service_detection() /
# ask_os_detection() / ask_timing()
# ---------------------------------------------------------------------------

def test_ask_technique_accepts_default_on_blank_input(monkeypatch):
    queued_input(monkeypatch, [""])
    assert main.ask_technique(scan.Technique.CONNECT) == scan.Technique.CONNECT


def test_ask_technique_selects_non_default_option(monkeypatch):
    queued_input(monkeypatch, ["2"])
    assert main.ask_technique(scan.Technique.CONNECT) == scan.Technique.SYN


def test_ask_technique_rejects_invalid_input_then_accepts(monkeypatch):
    queued_input(monkeypatch, ["banana", "9", "2"])
    assert main.ask_technique(scan.Technique.CONNECT) == scan.Technique.SYN


def test_ask_port_scope_accepts_default_on_blank_input(monkeypatch):
    queued_input(monkeypatch, [""])
    assert main.ask_port_scope(scan.PortScope.TOP_1000) == scan.PortScope.TOP_1000


def test_ask_port_scope_selects_non_default_option(monkeypatch):
    queued_input(monkeypatch, ["3"])
    assert main.ask_port_scope(scan.PortScope.TOP_1000) == scan.PortScope.ALL_TCP


def test_ask_port_scope_rejects_invalid_input_then_accepts(monkeypatch):
    queued_input(monkeypatch, ["banana", "9", "1"])
    assert main.ask_port_scope(scan.PortScope.TOP_1000) == scan.PortScope.COMMON


def test_ask_custom_ports_accepts_valid_input(monkeypatch):
    queued_input(monkeypatch, ["80,443"])
    assert main.ask_custom_ports(None) == "80,443"


def test_ask_custom_ports_rejects_invalid_input_then_accepts(monkeypatch):
    queued_input(monkeypatch, ["not-ports", "80,443"])
    assert main.ask_custom_ports(None) == "80,443"


def test_ask_custom_ports_requires_non_blank_input_when_no_default(monkeypatch):
    # Blank input is treated as an empty (invalid) specification and
    # re-prompted, since there is no previous value to fall back to.
    queued_input(monkeypatch, ["", "80,443"])
    assert main.ask_custom_ports(None) == "80,443"


def test_ask_custom_ports_preserves_previous_value_on_blank_input(monkeypatch):
    queued_input(monkeypatch, [""])
    assert main.ask_custom_ports("80,443") == "80,443"


def test_ask_custom_ports_selects_new_value_over_previous_default(monkeypatch):
    queued_input(monkeypatch, ["1-1024"])
    assert main.ask_custom_ports("80,443") == "1-1024"


def test_ask_service_detection_accepts_default_on_blank_input(monkeypatch):
    queued_input(monkeypatch, [""])
    assert main.ask_service_detection(True) is True


def test_ask_service_detection_selects_non_default_option(monkeypatch):
    queued_input(monkeypatch, ["n"])
    assert main.ask_service_detection(True) is False


def test_ask_service_detection_rejects_invalid_input_then_accepts(monkeypatch):
    queued_input(monkeypatch, ["maybe", "y"])
    assert main.ask_service_detection(False) is True


def test_ask_os_detection_accepts_default_on_blank_input(monkeypatch):
    queued_input(monkeypatch, [""])
    assert main.ask_os_detection(False) is False


def test_ask_os_detection_selects_non_default_option(monkeypatch):
    queued_input(monkeypatch, ["y"])
    assert main.ask_os_detection(False) is True


def test_ask_os_detection_rejects_invalid_input_then_accepts(monkeypatch):
    queued_input(monkeypatch, ["maybe", "y"])
    assert main.ask_os_detection(False) is True


def test_ask_timing_accepts_default_on_blank_input(monkeypatch):
    queued_input(monkeypatch, [""])
    assert main.ask_timing(scan.Timing.T3) == scan.Timing.T3


def test_ask_timing_selects_non_default_option(monkeypatch):
    queued_input(monkeypatch, ["1"])
    assert main.ask_timing(scan.Timing.T3) == scan.Timing.T0


def test_ask_timing_rejects_invalid_input_then_accepts(monkeypatch):
    queued_input(monkeypatch, ["banana", "9", "6"])
    assert main.ask_timing(scan.Timing.T3) == scan.Timing.T5


def test_ask_skip_host_discovery_accepts_default_on_blank_input(monkeypatch):
    queued_input(monkeypatch, [""])
    assert main.ask_skip_host_discovery(False) is False


def test_ask_skip_host_discovery_selects_non_default_option(monkeypatch):
    queued_input(monkeypatch, ["y"])
    assert main.ask_skip_host_discovery(False) is True


def test_ask_skip_host_discovery_rejects_invalid_input_then_accepts(monkeypatch):
    queued_input(monkeypatch, ["maybe", "-Pn", "n"])
    assert main.ask_skip_host_discovery(True) is False


# ---------------------------------------------------------------------------
# get_scan_config_from_user() - composing all seven questions, with/without
# a previous ScanConfig supplying the defaults. Questions are asked in
# technique, host discovery, port scope, service detection, default
# scripts, OS detection,
# timing order.
# ---------------------------------------------------------------------------

def test_get_scan_config_from_user_defaults_to_scanconfig_defaults(monkeypatch):
    queued_input(monkeypatch, ["", "", "", "", "", "", "", ""])
    assert main.get_scan_config_from_user() == scan.ScanConfig()


def test_get_scan_config_from_user_uses_previous_config_as_default(monkeypatch):
    previous = scan.ScanConfig(
        technique=scan.Technique.SYN,
        port_scope=scan.PortScope.ALL_TCP,
        service_detection=False,
        os_detection=True,
        timing=scan.Timing.T1,
        skip_host_discovery=True,
    )
    # Blank input on all seven questions should preserve the previous
    # answers, not fall back to scan.ScanConfig()'s built-in defaults.
    queued_input(monkeypatch, ["", "", "", "", "", "", "", ""])
    assert main.get_scan_config_from_user(previous) == previous


def test_get_scan_config_from_user_with_custom_port_scope(monkeypatch):
    # Technique and host discovery blank, port scope "4" (CUSTOM)
    # triggers the follow-up question, then service detection/OS
    # detection/timing blank.
    queued_input(monkeypatch, ["", "", "4", "80,443", "", "", "", "", ""])
    config = main.get_scan_config_from_user()
    assert config.port_scope == scan.PortScope.CUSTOM
    assert config.custom_ports == "80,443"


def test_get_scan_config_from_user_leaves_custom_ports_none_for_other_scopes(
    monkeypatch,
):
    # Port scope "3" (ALL_TCP) never triggers the custom-ports
    # question, so no extra input is queued for it.
    queued_input(monkeypatch, ["", "", "3", "", "", "", "", ""])
    config = main.get_scan_config_from_user()
    assert config.port_scope == scan.PortScope.ALL_TCP
    assert config.custom_ports is None


# ---------------------------------------------------------------------------
# get_confirmed_scan_config() - the full guided/preview/consent loop.
# `elevated` doesn't affect the returned ScanConfig, only what the
# preview prints (covered separately below), so a fixed True is used
# throughout these tests to keep them focused on the config itself.
# ---------------------------------------------------------------------------

def test_accepting_default_configuration(monkeypatch):
    # Technique, host discovery, port scope, service detection, OS
    # detection, timing: all blank (default). Consent: "1" (yes).
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "", "1"])
    assert main.get_confirmed_scan_config(TARGET, elevated=True) == scan.ScanConfig()


def test_selecting_non_default_options_and_accepting(monkeypatch):
    # Technique: "2" (SYN). Skip host discovery: "y". Port scope: "3"
    # (ALL_TCP). Service detection: "n" (disabled). OS detection: "y"
    # (enabled). Timing: "6" (T5). Consent: "y".
    queued_input(monkeypatch, ["2", "y", "3", "n", "", "y", "6", "y", "y"])
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    assert config == scan.ScanConfig(
        technique=scan.Technique.SYN,
        skip_host_discovery=True,
        port_scope=scan.PortScope.ALL_TCP,
        service_detection=False,
        os_detection=True,
        timing=scan.Timing.T5,
        udp_scan=True,
    )


def test_declining_and_reconfiguring_preserves_previous_selection(monkeypatch):
    # Pass 1: SYN, skip host discovery, ALL_TCP, service detection
    # off, OS detection on, timing T1, then decline ("2"). Pass 2:
    # accept all six defaults, which must now be the previous answers
    # rather than CONNECT/no -Pn/TOP_1000/enabled/disabled/T3.
    # Consent: "1".
    queued_input(
        monkeypatch,
        ["2", "y", "3", "n", "", "y", "2", "", "2", "", "", "", "", "", "", "", "", "1"],
    )
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    assert config == scan.ScanConfig(
        technique=scan.Technique.SYN,
        skip_host_discovery=True,
        port_scope=scan.PortScope.ALL_TCP,
        service_detection=False,
        os_detection=True,
        timing=scan.Timing.T1,
    )


def test_declining_and_deliberately_changing_one_answer(monkeypatch):
    # Pass 1: technique/timing default, ALL_TCP, detection enabled
    # (default), OS detection off (default), then decline ("2").
    # Pass 2: keep everything else (blank = preserved), but
    # deliberately turn service detection off this time. Consent: "1".
    queued_input(
        monkeypatch,
        ["", "", "3", "", "", "", "", "", "2", "", "", "", "n", "", "", "", "", "1"],
    )
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    assert config == scan.ScanConfig(
        technique=scan.Technique.CONNECT,
        port_scope=scan.PortScope.ALL_TCP,
        service_detection=False,
        os_detection=False,
        timing=scan.Timing.T3,
    )


def test_selecting_custom_ports_and_accepting(monkeypatch):
    # Port scope: "4" (CUSTOM). Custom ports: "1-1024,3389". Everything
    # else blank/default. Consent: "1".
    queued_input(monkeypatch, ["", "", "4", "1-1024,3389", "", "", "", "", "", "1"])
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    assert config == scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM,
        custom_ports="1-1024,3389",
    )


def test_declining_and_reconfiguring_preserves_custom_ports(monkeypatch):
    # Pass 1: CUSTOM with "80,443", then decline ("2"). Pass 2: accept
    # every default, including the preserved custom ports value via
    # blank input (port scope defaults back to CUSTOM too, which
    # re-triggers the custom-ports question). Consent: "1".
    queued_input(
        monkeypatch,
        [
            "", "", "4", "80,443", "", "", "", "", "", "2",  # pass 1 (10 answers)
            "", "", "", "", "", "", "", "", "", "1",      # pass 2 (10 answers)
        ],
    )
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    assert config == scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM,
        custom_ports="80,443",
    )


def test_declining_and_switching_away_from_custom_resets_custom_ports(monkeypatch):
    # Pass 1: CUSTOM with "80,443", then decline ("2"). Pass 2: switch
    # to TOP_1000 ("2") instead - custom_ports must revert to None,
    # not linger from pass 1's answer. Consent: "1".
    queued_input(
        monkeypatch,
        [
            "", "", "4", "80,443", "", "", "", "", "", "2",  # pass 1 (10 answers)
            "", "", "2", "", "", "", "", "", "1",         # pass 2 (9 answers)
        ],
    )
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    assert config.port_scope == scan.PortScope.TOP_1000
    assert config.custom_ports is None


def test_invalid_consent_input_is_rejected_then_reprompted(monkeypatch):
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "", "banana", "1"])
    assert main.get_confirmed_scan_config(TARGET, elevated=True) == scan.ScanConfig()


def test_exiting_at_consent_returns_none(monkeypatch):
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "", "3"])
    assert main.get_confirmed_scan_config(TARGET, elevated=True) is None


# ---------------------------------------------------------------------------
# display_scan_preview() - the privileged-capability warning
# ---------------------------------------------------------------------------

WARNING_TEXT = "refuse to run"
SYN_ONLY_WARNING = "requires elevated privileges for SYN scanning, so Nmap will likely refuse to run it"
OS_ONLY_WARNING = "requires elevated privileges for OS detection, so Nmap will likely refuse to run it"
COMBINED_WARNING = (
    "requires elevated privileges for SYN scanning and OS detection, "
    "so Nmap will likely refuse to run it"
)


def test_preview_warns_when_syn_selected_without_privilege(capsys):
    scan_config = scan.ScanConfig(technique=scan.Technique.SYN)
    main.display_scan_preview(TARGET, scan_config, elevated=False)
    output = capsys.readouterr().out
    assert SYN_ONLY_WARNING in output


def test_preview_does_not_warn_when_syn_selected_with_privilege(capsys):
    scan_config = scan.ScanConfig(technique=scan.Technique.SYN)
    main.display_scan_preview(TARGET, scan_config, elevated=True)
    output = capsys.readouterr().out
    assert WARNING_TEXT not in output


def test_preview_does_not_warn_for_connect_regardless_of_privilege(capsys):
    scan_config = scan.ScanConfig(technique=scan.Technique.CONNECT)
    main.display_scan_preview(TARGET, scan_config, elevated=False)
    output = capsys.readouterr().out
    assert WARNING_TEXT not in output


def test_preview_warns_when_os_detection_selected_without_privilege(capsys):
    scan_config = scan.ScanConfig(os_detection=True)
    main.display_scan_preview(TARGET, scan_config, elevated=False)
    output = capsys.readouterr().out
    assert OS_ONLY_WARNING in output


# ---------------------------------------------------------------------------
# _scan_summary_sentence() - the one-line "In short" summary
# ---------------------------------------------------------------------------

def test_summary_sentence_reads_as_one_coherent_sentence():
    scan_config = scan.ScanConfig()  # defaults
    sentence = main._scan_summary_sentence(scan_config)
    assert sentence == (
        "A TCP Connect scan of the top 1000 TCP ports, with service and "
        "version detection and Nmap's default scripts, at T3 (Normal) timing."
    )


def test_summary_sentence_lists_every_enabled_capability():
    scan_config = scan.ScanConfig(
        technique=scan.Technique.SYN,
        port_scope=scan.PortScope.ALL_TCP,
        os_detection=True,
        udp_scan=True,
        skip_host_discovery=True,
    )
    sentence = main._scan_summary_sentence(scan_config)
    assert "TCP SYN scan of all 65535 TCP ports" in sentence
    assert "OS detection" in sentence
    assert "a UDP sweep" in sentence
    assert "host discovery (ping) is skipped" in sentence


def test_summary_sentence_names_custom_ports():
    scan_config = scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM, custom_ports="80,443"
    )
    assert "TCP ports 80,443" in main._scan_summary_sentence(scan_config)


def test_preview_shows_the_summary_not_a_run_on_purpose(capsys):
    main.display_scan_preview(TARGET, scan.ScanConfig(), elevated=True)
    output = capsys.readouterr().out
    assert "In short:" in output
    assert "Purpose:" not in output


def test_preview_does_not_warn_when_os_detection_selected_with_privilege(capsys):
    scan_config = scan.ScanConfig(os_detection=True)
    main.display_scan_preview(TARGET, scan_config, elevated=True)
    output = capsys.readouterr().out
    assert WARNING_TEXT not in output


def test_preview_does_not_warn_when_os_detection_disabled_and_unprivileged(capsys):
    scan_config = scan.ScanConfig(os_detection=False)
    main.display_scan_preview(TARGET, scan_config, elevated=False)
    output = capsys.readouterr().out
    assert WARNING_TEXT not in output


def test_preview_shows_one_consolidated_warning_for_syn_and_os_detection(capsys):
    scan_config = scan.ScanConfig(
        technique=scan.Technique.SYN, os_detection=True
    )
    main.display_scan_preview(TARGET, scan_config, elevated=False)
    output = capsys.readouterr().out

    # Both capabilities are named together in one warning line...
    assert COMBINED_WARNING in output

    # ...not two separate "refuse to run" paragraphs stacked up.
    assert output.count(WARNING_TEXT) == 1


def test_privilege_warning_does_not_change_the_built_argv(capsys):
    # The warning is purely informational - it must never alter what
    # build_argv() produces for the same ScanConfig.
    scan_config = scan.ScanConfig(
        technique=scan.Technique.SYN, service_detection=False,
        default_scripts=False,
    )

    main.display_scan_preview(TARGET, scan_config, elevated=False)
    argv_unprivileged = scan.build_argv(TARGET, scan_config)

    main.display_scan_preview(TARGET, scan_config, elevated=True)
    argv_privileged = scan.build_argv(TARGET, scan_config)

    assert argv_unprivileged == argv_privileged == ["nmap", "-sS", "10.10.10.5"]


def test_combined_privilege_warning_does_not_change_the_built_argv(capsys):
    # Same guarantee, but for the combined SYN + OS detection case
    # that triggers the consolidated warning.
    scan_config = scan.ScanConfig(
        technique=scan.Technique.SYN,
        service_detection=False,
        default_scripts=False,
        os_detection=True,
    )

    main.display_scan_preview(TARGET, scan_config, elevated=False)
    argv_unprivileged = scan.build_argv(TARGET, scan_config)

    main.display_scan_preview(TARGET, scan_config, elevated=True)
    argv_privileged = scan.build_argv(TARGET, scan_config)

    assert (
        argv_unprivileged
        == argv_privileged
        == ["nmap", "-sS", "-O", "10.10.10.5"]
    )


# ---------------------------------------------------------------------------
# get_confirmed_scan_config() - threading xml_output_path through
# ---------------------------------------------------------------------------

def test_get_confirmed_scan_config_stamps_xml_output_path_onto_result(
    monkeypatch,
):
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "", "1"])
    config = main.get_confirmed_scan_config(
        TARGET, elevated=True, xml_output_path="/tmp/scan.xml"
    )
    assert config.xml_output_path == "/tmp/scan.xml"


def test_get_confirmed_scan_config_without_xml_output_path_leaves_it_none(
    monkeypatch,
):
    # Existing calls that don't pass xml_output_path (the default)
    # must keep working exactly as before this increment.
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "", "1"])
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    assert config.xml_output_path is None


# ---------------------------------------------------------------------------
# display_scan_preview() - the -oX annotation
# ---------------------------------------------------------------------------

def test_preview_annotates_xml_output_path_as_tool_managed(capsys):
    scan_config = scan.ScanConfig(xml_output_path="/tmp/scan.xml")
    main.display_scan_preview(TARGET, scan_config, elevated=True)
    output = capsys.readouterr().out
    assert "/tmp/scan.xml" in output
    assert "not a scan setting you chose" in output


def test_preview_has_no_annotation_when_xml_output_path_is_none(capsys):
    scan_config = scan.ScanConfig(xml_output_path=None)
    main.display_scan_preview(TARGET, scan_config, elevated=True)
    output = capsys.readouterr().out
    assert "not a scan setting you chose" not in output


# ---------------------------------------------------------------------------
# display_scan_preview() - host discovery and the automatic -6 annotation
# ---------------------------------------------------------------------------

IPV6_TARGET = target.TargetInfo(value="2001:db8::10", type="IPv6")


def test_preview_shows_host_discovery_enabled_by_default(capsys):
    main.display_scan_preview(TARGET, scan.ScanConfig(), elevated=True)
    output = capsys.readouterr().out
    assert "Host discovery:" in output
    assert "Enabled" in output
    assert "-Pn" not in output


def test_preview_shows_host_discovery_skipped_and_explains_why(capsys):
    scan_config = scan.ScanConfig(skip_host_discovery=True)
    main.display_scan_preview(TARGET, scan_config, elevated=True)
    output = capsys.readouterr().out
    # Shown in the configuration table, and explained concisely in the
    # one-line summary (the full reasoning already appeared at the
    # question; the preview no longer repeats every option's essay).
    assert "Skipped (-Pn)" in output
    assert "host discovery (ping) is skipped and the target treated as up" in output


def test_preview_annotates_automatic_ipv6_flag(capsys):
    main.display_scan_preview(IPV6_TARGET, scan.ScanConfig(), elevated=True)
    output = capsys.readouterr().out
    assert "nmap -sT -sV -sC -6 2001:db8::10" in output
    assert "-6 flag above was added automatically" in output


def test_preview_has_no_ipv6_annotation_for_ipv4_target(capsys):
    main.display_scan_preview(TARGET, scan.ScanConfig(), elevated=True)
    output = capsys.readouterr().out
    assert "-6 flag" not in output


# ---------------------------------------------------------------------------
# Temp-file lifecycle: _create_xml_output_path() / _cleanup_xml_output_path()
# ---------------------------------------------------------------------------

def _simulate_nmap_writing(path):
    with open(path, "w", encoding="utf-8") as xml_file:
        xml_file.write("<nmaprun/>")


def test_create_xml_output_path_reserves_a_path_in_a_private_directory():
    path = main._create_xml_output_path()
    try:
        directory = os.path.dirname(path)
        assert path.endswith(".xml")
        assert os.path.isdir(directory)
        # Only this user can enter the directory.
        assert os.stat(directory).st_mode & 0o777 == 0o700
        # The file itself is left for Nmap to create.
        assert not os.path.exists(path)
    finally:
        main._cleanup_xml_output_path(path)


def test_create_xml_output_path_returns_a_unique_path_each_time():
    path_one = main._create_xml_output_path()
    path_two = main._create_xml_output_path()
    try:
        assert path_one != path_two
        assert os.path.dirname(path_one) != os.path.dirname(path_two)
    finally:
        main._cleanup_xml_output_path(path_one)
        main._cleanup_xml_output_path(path_two)


def test_cleanup_xml_output_path_removes_the_file_and_its_directory():
    path = main._create_xml_output_path()
    _simulate_nmap_writing(path)
    main._cleanup_xml_output_path(path)
    assert not os.path.exists(path)
    assert not os.path.exists(os.path.dirname(path))


def test_cleanup_xml_output_path_does_not_raise_if_nmap_never_wrote_it():
    path = main._create_xml_output_path()
    main._cleanup_xml_output_path(path)  # must not raise
    assert not os.path.exists(os.path.dirname(path))


def test_cleanup_xml_output_path_never_deletes_anything_else(tmp_path):
    # Not a recursive delete: if the directory holds anything other
    # than the XML file, the file goes but everything else stays.
    path = tmp_path / "nmap.xml"
    _simulate_nmap_writing(path)
    unrelated = tmp_path / "keep-me.txt"
    unrelated.write_text("important", encoding="utf-8")

    main._cleanup_xml_output_path(str(path))

    assert not path.exists()
    assert unrelated.exists()
    assert tmp_path.exists()


# ---------------------------------------------------------------------------
# run_and_display_scan() - orchestration, with executor.run() mocked out.
# This is the first place in the project that mocks executor.run() itself
# rather than letting it run for real (test_executor.py already covers
# executor.py's own behaviour against real, harmless local processes).
# ---------------------------------------------------------------------------

def _fake_execution_result(stdout="", stderr=""):
    return executor.ExecutionResult(
        return_code=0,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        executable_not_found=False,
    )


NORMAL_SCAN_XML = (
    '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
    '<ports><port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="ssh" product="OpenSSH" version="8.2"/>'
    "</port></ports></host></nmaprun>"
)


def test_run_and_display_scan_shows_both_raw_and_structured_output(
    monkeypatch, capsys, tmp_path
):
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(NORMAL_SCAN_XML, encoding="utf-8")

    monkeypatch.setattr(
        main.executor, "run",
        lambda argv: _fake_execution_result(stdout="Nmap scan report..."),
    )

    scan_config = scan.ScanConfig(xml_output_path=str(xml_path))
    main.run_and_display_scan(TARGET, scan_config)

    output = capsys.readouterr().out
    assert "Nmap scan report..." in output       # raw output still shown
    assert "Scan results" in output               # structured summary added
    assert "22/tcp open ssh (OpenSSH 8.2)" in output


def test_run_and_display_scan_skips_structured_display_when_xml_missing(
    monkeypatch, capsys, tmp_path
):
    xml_path = tmp_path / "never-created.xml"  # Nmap "never ran"

    monkeypatch.setattr(
        main.executor, "run",
        lambda argv: _fake_execution_result(stdout="raw output only"),
    )

    scan_config = scan.ScanConfig(xml_output_path=str(xml_path))
    main.run_and_display_scan(TARGET, scan_config)

    output = capsys.readouterr().out
    assert "raw output only" in output
    assert "Scan results" not in output


def test_run_and_display_scan_skips_structured_display_when_xml_empty(
    monkeypatch, capsys, tmp_path
):
    # An empty XML file (e.g. Nmap started but wrote nothing) must not
    # produce a structured results section.
    xml_path = tmp_path / "empty.xml"
    xml_path.write_text("", encoding="utf-8")

    monkeypatch.setattr(
        main.executor, "run",
        lambda argv: executor.ExecutionResult(
            return_code=None, stdout="", stderr="",
            timed_out=False, executable_not_found=True,
        ),
    )

    scan_config = scan.ScanConfig(xml_output_path=str(xml_path))
    main.run_and_display_scan(TARGET, scan_config)

    output = capsys.readouterr().out
    assert "could not be started" in output
    assert "Scan results" not in output


def test_run_and_display_scan_uses_the_same_argv_that_was_previewed(
    monkeypatch, tmp_path
):
    # The exact argv passed to executor.run() must be scan.build_argv()'s
    # output for scan_config - never rebuilt, never a different list.
    captured = {}

    def fake_run(argv):
        captured["argv"] = argv
        return _fake_execution_result()

    monkeypatch.setattr(main.executor, "run", fake_run)

    xml_path = tmp_path / "scan.xml"
    scan_config = scan.ScanConfig(
        technique=scan.Technique.SYN, xml_output_path=str(xml_path)
    )
    main.run_and_display_scan(TARGET, scan_config)

    assert captured["argv"] == scan.build_argv(TARGET, scan_config)


# ---------------------------------------------------------------------------
# display_scan_results() / format_port_line() - richer results
# ---------------------------------------------------------------------------


def test_format_port_line_shows_tunnel_extrainfo_and_table_guess():
    ssh = results.PortResult(
        22, "tcp", "open", "ssh", "OpenSSH", "8.2p1",
        extrainfo="Ubuntu Linux; protocol 2.0", method="probed",
    )
    https = results.PortResult(
        443, "tcp", "open", "http", "nginx", "1.18.0", tunnel="ssl",
    )
    guessed = results.PortResult(
        8080, "tcp", "open", "http-proxy", None, None, method="table",
    )
    closed = results.PortResult(25, "tcp", "closed", None, None, None)

    assert main.format_port_line(ssh) == (
        "22/tcp open ssh (OpenSSH 8.2p1) - Ubuntu Linux; protocol 2.0"
    )
    assert main.format_port_line(https) == "443/tcp open ssl/http (nginx 1.18.0)"
    assert main.format_port_line(guessed) == (
        "8080/tcp open http-proxy [guessed from port number]"
    )
    assert main.format_port_line(closed) == "25/tcp closed"


def _up_host(**overrides):
    fields = dict(
        status="up",
        ports=(results.PortResult(22, "tcp", "open", "ssh", None, None),),
    )
    fields.update(overrides)
    return results.ScanResult(host=results.HostResult(**fields))


def test_display_shows_address_hostnames_extraports_and_os(capsys):
    scan_result = _up_host(
        addresses=(
            results.Address("10.10.10.5", "ipv4"),
            results.Address("02:42:AC:11:00:02", "mac"),
        ),
        hostnames=("lab.thm",),
        extra_ports=(results.ExtraPorts("closed", 999),),
        os_matches=(
            results.OsMatch("Linux 5.4", 96),
            results.OsMatch("Linux 4.15", None),
        ),
    )
    main.display_scan_results(scan_result)
    output = capsys.readouterr().out

    assert "10.10.10.5" in output
    assert "02:42:AC:11:00:02" not in output   # MACs aren't addresses to scan
    assert "lab.thm" in output
    assert "Not shown: 999 closed ports." in output
    assert "Linux 5.4 (96%)" in output
    assert "Linux 4.15" in output


def test_display_explains_missing_os_guess_only_when_os_detection_was_on(capsys):
    main.display_scan_results(_up_host(), scan.ScanConfig(os_detection=True))
    assert "No OS guess" in capsys.readouterr().out

    main.display_scan_results(_up_host(), scan.ScanConfig(os_detection=False))
    assert "No OS guess" not in capsys.readouterr().out


DOWN_WITHOUT_HOST = results.ScanResult(host=None, hosts_up=0, hosts_down=1)


def test_display_host_down_suggests_pn_when_it_was_not_used(capsys):
    main.display_scan_results(DOWN_WITHOUT_HOST, scan.ScanConfig())
    output = capsys.readouterr().out
    assert "reports the host as down" in output
    assert "(-Pn)" in output


def test_display_host_down_with_pn_already_used_suggests_other_checks(capsys):
    config = scan.ScanConfig(skip_host_discovery=True)
    main.display_scan_results(DOWN_WITHOUT_HOST, config)
    output = capsys.readouterr().out
    assert "reports the host as down" in output
    assert "already skipped" in output
    assert "run the scan again with host discovery skipped" not in output


def test_display_host_down_with_host_element_does_not_say_no_ports(capsys):
    scan_result = results.ScanResult(
        host=results.HostResult(status="down", ports=())
    )
    main.display_scan_results(scan_result, scan.ScanConfig(os_detection=True))
    output = capsys.readouterr().out
    assert "reports the host as down" in output
    assert "No ports reported." not in output
    assert "No OS guess" not in output


def test_display_shows_nmap_run_error(capsys):
    scan_result = results.ScanResult(
        host=None, hosts_up=0, hosts_down=0,
        exit_status="error", error_message="Something went wrong",
    )
    main.display_scan_results(scan_result)
    output = capsys.readouterr().out
    assert "Nmap reported an error: Something went wrong" in output
    assert "reports the host as down" not in output


def test_run_and_display_scan_returns_the_parsed_result(monkeypatch, tmp_path):
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(NORMAL_SCAN_XML, encoding="utf-8")
    monkeypatch.setattr(
        main.executor, "run", lambda argv: _fake_execution_result()
    )

    scan_config = scan.ScanConfig(xml_output_path=str(xml_path))
    scan_result = main.run_and_display_scan(TARGET, scan_config)

    assert scan_result.host.ports[0].port == 22


def test_run_and_display_scan_returns_none_without_structured_results(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(
        main.executor, "run", lambda argv: _fake_execution_result()
    )
    scan_config = scan.ScanConfig(
        xml_output_path=str(tmp_path / "never-created.xml")
    )
    assert main.run_and_display_scan(TARGET, scan_config) is None


# ---------------------------------------------------------------------------
# Running only Nmap with sudo, when a scan needs root
# ---------------------------------------------------------------------------
#
# Answers, in order: technique, -Pn, port scope, service detection,
# default scripts, OS detection, timing, UDP scan, then the consent menu.

SYN_THEN_APPROVE = ["2", "", "", "", "", "", "", "", "1"]
SUDO_EXPLANATION = "only Nmap will be run with sudo"


def test_syn_without_privilege_is_approved_to_run_nmap_with_sudo(monkeypatch, capsys):
    queued_input(monkeypatch, SYN_THEN_APPROVE)
    config = main.get_confirmed_scan_config(TARGET, elevated=False)
    output = capsys.readouterr().out

    assert config.run_with_sudo is True
    assert "Yes, run Nmap with sudo" in output
    assert "sudo -n -- nmap -sS" in output
    assert SUDO_EXPLANATION in output


def test_syn_when_already_root_never_uses_sudo(monkeypatch, capsys):
    queued_input(monkeypatch, SYN_THEN_APPROVE)
    config = main.get_confirmed_scan_config(TARGET, elevated=True)
    output = capsys.readouterr().out

    assert config.run_with_sudo is False
    assert "sudo" not in output


def test_unprivileged_connect_scan_never_uses_sudo(monkeypatch, capsys):
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "", "1"])
    config = main.get_confirmed_scan_config(TARGET, elevated=False)
    output = capsys.readouterr().out

    assert config.run_with_sudo is False
    assert "sudo" not in output


def test_reconfiguring_away_from_syn_drops_sudo(monkeypatch):
    queued_input(
        monkeypatch,
        [
            "2", "", "", "", "", "", "", "", "2",  # pass 1: SYN, then Reconfigure
            "1", "", "", "", "", "", "", "", "1",  # pass 2: back to Connect, approve
        ],
    )
    config = main.get_confirmed_scan_config(TARGET, elevated=False)
    assert config.technique == scan.Technique.CONNECT
    assert config.run_with_sudo is False


def test_blank_input_never_approves_running_with_sudo(monkeypatch):
    # A blank answer at the consent menu is rejected, not taken as yes.
    queued_input(monkeypatch, ["2", "", "", "", "", "", "", "", "", "3"])
    assert main.get_confirmed_scan_config(TARGET, elevated=False) is None


def test_preview_with_sudo_explains_it_instead_of_warning_of_failure(capsys):
    scan_config = scan.ScanConfig(
        technique=scan.Technique.SYN, run_with_sudo=True
    )
    main.display_scan_preview(TARGET, scan_config, elevated=False)
    output = capsys.readouterr().out

    assert SUDO_EXPLANATION in output
    assert "sudo -n -- nmap -sS" in output
    assert WARNING_TEXT not in output


def run_main_with(monkeypatch, scan_config, sudo_grants):
    """Run main() with every interactive step replaced by a fake."""
    calls = {"authenticated": 0, "ran": []}

    def fake_authenticate():
        calls["authenticated"] += 1
        return sudo_grants

    monkeypatch.setattr(main, "show_startup_sequence", lambda: False)
    monkeypatch.setattr(main, "choose_start_action", lambda: "scan")
    monkeypatch.setattr(main, "get_target_from_user", lambda: TARGET)
    monkeypatch.setattr(
        main, "get_confirmed_scan_config",
        lambda target_info, elevated, xml_output_path: scan_config,
    )
    monkeypatch.setattr(main.executor, "authenticate_sudo", fake_authenticate)
    monkeypatch.setattr(
        main, "run_and_display_scan",
        lambda target_info, config: calls["ran"].append(config),
    )
    monkeypatch.setattr(main, "save_scan_result", lambda *args: None)

    main.main()
    return calls


def test_scan_is_not_run_when_sudo_refuses(monkeypatch, capsys):
    calls = run_main_with(
        monkeypatch, scan.ScanConfig(run_with_sudo=True), sudo_grants=False
    )
    assert calls["authenticated"] == 1
    assert calls["ran"] == []
    assert "the scan was not run" in capsys.readouterr().out


def test_scan_runs_after_sudo_grants_permission(monkeypatch):
    config = scan.ScanConfig(run_with_sudo=True)
    calls = run_main_with(monkeypatch, config, sudo_grants=True)
    assert calls["authenticated"] == 1
    assert calls["ran"] == [config]


def test_sudo_is_never_asked_for_when_the_scan_does_not_need_it(monkeypatch):
    calls = run_main_with(monkeypatch, scan.ScanConfig(), sudo_grants=True)
    assert calls["authenticated"] == 0
    assert len(calls["ran"]) == 1


# ---------------------------------------------------------------------------
# OS guesses vs an exact OS match
# ---------------------------------------------------------------------------
#
# Nmap only calls a 100% match exact. Anything lower must never be
# presented with more certainty than Nmap itself claims.

NO_EXACT_MATCH = "no exact match"


def _display_os(capsys, *matches):
    main.display_scan_results(_up_host(os_matches=tuple(matches)))
    return capsys.readouterr().out


def test_os_guesses_without_an_exact_match_are_labelled_as_guesses(capsys):
    output = _display_os(
        capsys,
        results.OsMatch("Linux 5.0 - 6.2", 97),
        results.OsMatch("Linux 6.8", 93),
    )
    assert "Closest OS guesses (no exact match)" in output
    assert "treat them as leads, not facts" in output
    assert "Linux 5.0 - 6.2 (97%)" in output


def test_an_exact_os_match_is_not_labelled_as_a_guess(capsys):
    output = _display_os(
        capsys,
        results.OsMatch("Linux 5.4", 100),
        results.OsMatch("Linux 4.15", 95),
    )
    assert "OS details" in output
    assert NO_EXACT_MATCH not in output
    assert "Linux 5.4 (100%)" in output


def test_a_missing_accuracy_is_never_treated_as_exact(capsys):
    output = _display_os(capsys, results.OsMatch("Linux 5.4", None))
    assert NO_EXACT_MATCH in output


# ---------------------------------------------------------------------------
# "Where to look next" guidance rendering (display_guidance)
# ---------------------------------------------------------------------------

def _all_tools_installed(monkeypatch):
    monkeypatch.setattr(main.shutil, "which", lambda name: f"/usr/bin/{name}")


def _no_tools_installed(monkeypatch):
    monkeypatch.setattr(main.shutil, "which", lambda name: None)


def test_guidance_section_is_shown_for_an_open_web_port(monkeypatch, capsys):
    _all_tools_installed(monkeypatch)
    host = _up_host(
        ports=(results.PortResult(80, "tcp", "open", "http", "nginx", "1.18.0",
                                  method="probed"),),
    )
    main.display_scan_results(host)
    output = capsys.readouterr().out

    assert "Where to look next" in output
    assert "web service" in output
    assert "whatweb http://" in output


def test_missing_tools_are_marked_not_installed(monkeypatch, capsys):
    _no_tools_installed(monkeypatch)
    host = _up_host(
        ports=(results.PortResult(80, "tcp", "open", "http", None, None,
                                  method="probed"),),
    )
    main.display_scan_results(host)
    output = capsys.readouterr().out
    assert "(not installed)" in output


def test_installed_tools_are_not_marked(monkeypatch, capsys):
    _all_tools_installed(monkeypatch)
    host = _up_host(
        ports=(results.PortResult(80, "tcp", "open", "http", None, None,
                                  method="probed"),),
    )
    main.display_scan_results(host)
    assert "(not installed)" not in capsys.readouterr().out


def test_guessed_service_shows_a_confirm_first_warning(monkeypatch, capsys):
    _all_tools_installed(monkeypatch)
    host = _up_host(
        ports=(results.PortResult(8080, "tcp", "open", "http-proxy", None, None,
                                  method="table"),),
    )
    main.display_scan_results(host)
    output = capsys.readouterr().out
    assert "[!]" in output
    assert "guessed from the port number" in output


def test_no_guidance_section_when_there_are_no_open_ports(monkeypatch, capsys):
    _all_tools_installed(monkeypatch)
    host = _up_host(ports=(results.PortResult(25, "tcp", "closed", None, None, None),))
    main.display_scan_results(host)
    assert "Where to look next" not in capsys.readouterr().out


# ---------------------------------------------------------------------------
# UDP scan question and privilege
# ---------------------------------------------------------------------------

def test_udp_question_defaults_off_and_can_be_enabled(monkeypatch):
    queued_input(monkeypatch, ["y"])
    assert main.ask_udp_scan(False) is True
    queued_input(monkeypatch, [""])
    assert main.ask_udp_scan(False) is False


def test_udp_scan_is_the_last_guided_question(monkeypatch):
    # Seven blanks then "y" for the eighth (UDP) question.
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "y"])
    config = main.get_scan_config_from_user()
    assert config == scan.ScanConfig(udp_scan=True)


def test_udp_scan_without_privilege_is_run_with_sudo(monkeypatch, capsys):
    # Connect technique, everything default, UDP on, then approve.
    queued_input(monkeypatch, ["", "", "", "", "", "", "", "y", "1"])
    config = main.get_confirmed_scan_config(TARGET, elevated=False)
    output = capsys.readouterr().out
    assert config.run_with_sudo is True
    assert "sudo -n -- nmap -sT -sU" in output
    assert "UDP scanning" in output


def test_open_filtered_udp_port_is_explained(capsys):
    host = _up_host(ports=(
        results.PortResult(161, "udp", "open|filtered", "snmp", None, None),
    ))
    main.display_scan_results(host, scan.ScanConfig(udp_scan=True))
    output = capsys.readouterr().out
    assert "open|filtered" in output
    assert "never replied" in output


def test_plain_tcp_results_have_no_open_filtered_note(capsys):
    main.display_scan_results(_up_host())
    assert "never replied" not in capsys.readouterr().out

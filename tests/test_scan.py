"""
Tests for scan.py - ScanConfig, build_argv(), and the flag/metadata
agreement between them.

These only exercise pure functions and never invoke Nmap: they check
what argv build_argv() *would* produce, not what running it does.
"""

import dataclasses

import pytest

from in_the_dark import scan
from in_the_dark import target


def make_target(value, target_type="IPv4"):
    return target.TargetInfo(value=value, type=target_type)


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

def test_default_scan_config_is_top_1000_with_service_detection():
    config = scan.ScanConfig()
    assert config.port_scope == scan.PortScope.TOP_1000
    assert config.service_detection is True
    assert config.timing == scan.Timing.T3
    assert config.technique == scan.Technique.CONNECT
    assert config.os_detection is False
    assert config.skip_host_discovery is False
    assert config.custom_ports is None
    assert config.xml_output_path is None


def test_scan_config_is_frozen():
    config = scan.ScanConfig()
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.port_scope = scan.PortScope.ALL_TCP


# ---------------------------------------------------------------------------
# Port scope (requirements 1-3)
# ---------------------------------------------------------------------------

def test_common_port_scope_emits_dash_F():
    config = scan.ScanConfig(port_scope=scan.PortScope.COMMON, service_detection=False)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-F" in argv


def test_top_1000_emits_no_explicit_port_flag():
    config = scan.ScanConfig(port_scope=scan.PortScope.TOP_1000, service_detection=False)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-F" not in argv
    assert "-p-" not in argv


def test_all_tcp_emits_dash_p_dash():
    config = scan.ScanConfig(port_scope=scan.PortScope.ALL_TCP, service_detection=False)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-p-" in argv


# ---------------------------------------------------------------------------
# Custom ports
# ---------------------------------------------------------------------------

def test_custom_ports_emits_dash_p_with_value():
    config = scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM, custom_ports="80,443"
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-p" in argv
    assert "80,443" in argv


def test_custom_ports_flag_and_value_sit_in_port_scope_position():
    config = scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM,
        custom_ports="80,443",
        service_detection=True,
        timing=scan.Timing.T4,
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert argv == ["nmap", "-sT", "-p", "80,443", "-sV", "-sC", "-T4", "10.10.10.5"]


def test_custom_ports_value_is_its_own_element_not_fused_with_flag():
    config = scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM, custom_ports="80,443"
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)

    # "-p" and the value are two distinct elements - never "-p80,443".
    assert argv.count("-p") == 1
    assert "-p80,443" not in argv
    assert argv[argv.index("-p") + 1] == "80,443"


@pytest.mark.parametrize("hostile_value", [
    "80;rm -rf /",
    "80 && whoami",
    "80 -oN pwned.txt",
    "$(whoami)",
    "`whoami`",
    "--script=malicious",
])
def test_hostile_custom_ports_value_is_never_split_or_concatenated(hostile_value):
    # Defense in depth: build_argv() must keep custom_ports as one
    # argv element even if something upstream failed to validate it -
    # independent of ports.parse_custom_ports()'s own protections.
    config = scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM, custom_ports=hostile_value
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)

    assert argv.count(hostile_value) == 1
    for element in argv:
        if element != hostile_value:
            assert hostile_value not in element


def test_custom_port_scope_with_none_raises_value_error():
    # CUSTOM + custom_ports=None should be unreachable via the guided
    # flow - this is an internal invariant violation, not something
    # build_argv() should silently paper over.
    config = scan.ScanConfig(port_scope=scan.PortScope.CUSTOM, custom_ports=None)
    with pytest.raises(ValueError):
        scan.build_argv(make_target("10.10.10.5"), config)


def test_advertised_custom_ports_flag_matches_emitted_flag():
    advertised_flag = scan.PORT_SCOPE_INFO[scan.PortScope.CUSTOM].flag
    config = scan.ScanConfig(
        port_scope=scan.PortScope.CUSTOM, custom_ports="80,443"
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert advertised_flag in argv


# ---------------------------------------------------------------------------
# Service detection (requirements 4-5)
# ---------------------------------------------------------------------------

def test_service_detection_true_emits_dash_sV():
    config = scan.ScanConfig(port_scope=scan.PortScope.TOP_1000, service_detection=True)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-sV" in argv


def test_service_detection_false_emits_no_dash_sV():
    config = scan.ScanConfig(port_scope=scan.PortScope.TOP_1000, service_detection=False)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-sV" not in argv


# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------

def test_os_detection_true_emits_dash_O():
    config = scan.ScanConfig(os_detection=True)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-O" in argv


def test_os_detection_false_emits_no_dash_O():
    config = scan.ScanConfig(os_detection=False)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-O" not in argv


def test_os_detection_flag_sits_after_service_detection_and_before_timing():
    config = scan.ScanConfig(
        service_detection=True, os_detection=True, timing=scan.Timing.T4
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert argv == ["nmap", "-sT", "-sV", "-sC", "-O", "-T4", "10.10.10.5"]


# ---------------------------------------------------------------------------
# Timing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("timing,flag", [
    (scan.Timing.T0, "-T0"),
    (scan.Timing.T1, "-T1"),
    (scan.Timing.T2, "-T2"),
    (scan.Timing.T4, "-T4"),
    (scan.Timing.T5, "-T5"),
])
def test_non_default_timing_emits_its_flag(timing, flag):
    config = scan.ScanConfig(timing=timing)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert flag in argv


def test_t3_emits_no_explicit_timing_flag():
    config = scan.ScanConfig(timing=scan.Timing.T3)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert not any(flag.startswith("-T") for flag in argv)


@pytest.mark.parametrize("timing,expected", [
    (scan.Timing.T0, ["nmap", "-sT", "-p-", "-sV", "-sC", "-T0", "10.10.10.5"]),
    (scan.Timing.T3, ["nmap", "-sT", "-p-", "-sV", "-sC", "10.10.10.5"]),
    (scan.Timing.T5, ["nmap", "-sT", "-p-", "-sV", "-sC", "-T5", "10.10.10.5"]),
])
def test_timing_flag_sits_after_service_detection_and_before_target(
    timing, expected
):
    config = scan.ScanConfig(
        port_scope=scan.PortScope.ALL_TCP,
        service_detection=True,
        timing=timing,
    )
    assert scan.build_argv(make_target("10.10.10.5"), config) == expected


# ---------------------------------------------------------------------------
# Technique
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("technique,flag", [
    (scan.Technique.CONNECT, "-sT"),
    (scan.Technique.SYN, "-sS"),
])
def test_technique_emits_its_flag(technique, flag):
    config = scan.ScanConfig(technique=technique)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert flag in argv


@pytest.mark.parametrize("technique", list(scan.Technique))
def test_technique_always_emits_an_explicit_flag(technique):
    # Unlike port scope and timing, technique has no "Nmap default"
    # that can be represented by omitting a flag - both members must
    # always produce one.
    config = scan.ScanConfig(technique=technique)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert any(element in ("-sT", "-sS") for element in argv)


def test_technique_flag_sits_immediately_after_nmap():
    config = scan.ScanConfig(
        technique=scan.Technique.SYN,
        port_scope=scan.PortScope.ALL_TCP,
        service_detection=True,
        timing=scan.Timing.T4,
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert argv == ["nmap", "-sS", "-p-", "-sV", "-sC", "-T4", "10.10.10.5"]


# ---------------------------------------------------------------------------
# XML output path - tool-managed plumbing, not a guided-question field.
# There is no metadata-agreement test here because there is no teaching
# metadata for this field - see ScanConfig's docstring for why.
# ---------------------------------------------------------------------------

def test_xml_output_path_none_emits_no_dash_oX():
    config = scan.ScanConfig()
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-oX" not in argv


def test_xml_output_path_set_emits_dash_oX_with_value():
    config = scan.ScanConfig(xml_output_path="/tmp/scan.xml")
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert "-oX" in argv
    assert "/tmp/scan.xml" in argv


def test_xml_output_path_flag_and_value_sit_immediately_before_target():
    config = scan.ScanConfig(
        port_scope=scan.PortScope.ALL_TCP,
        service_detection=True,
        timing=scan.Timing.T4,
        xml_output_path="/tmp/scan.xml",
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert argv == [
        "nmap", "-sT", "-p-", "-sV", "-sC", "-T4", "-oX", "/tmp/scan.xml",
        "10.10.10.5",
    ]


def test_xml_output_path_value_is_its_own_element_not_fused_with_flag():
    config = scan.ScanConfig(xml_output_path="/tmp/scan.xml")
    argv = scan.build_argv(make_target("10.10.10.5"), config)

    assert argv.count("-oX") == 1
    assert "-oX/tmp/scan.xml" not in argv
    assert argv[argv.index("-oX") + 1] == "/tmp/scan.xml"


@pytest.mark.parametrize("hostile_value", [
    "/tmp/x;rm -rf /",
    "/tmp/x && whoami",
    "$(whoami)",
    "`whoami`",
    "/tmp/x -- --script=malicious",
])
def test_hostile_xml_output_path_is_never_split_or_concatenated(hostile_value):
    # Defense in depth, same as custom_ports: even though this value
    # is always a path inside a tempfile.mkdtemp() directory, never a
    # user-entered string, build_argv() must not rely on that being
    # true - it must keep whatever string is here as one argv element
    # regardless of where it came from.
    config = scan.ScanConfig(xml_output_path=hostile_value)
    argv = scan.build_argv(make_target("10.10.10.5"), config)

    assert argv.count(hostile_value) == 1
    for element in argv:
        if element != hostile_value:
            assert hostile_value not in element


# ---------------------------------------------------------------------------
# Combinations (requirement 6) and canonical ordering
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("port_scope,service_detection,expected", [
    (scan.PortScope.COMMON, True, ["nmap", "-sT", "-F", "-sV", "10.10.10.5"]),
    (scan.PortScope.COMMON, False, ["nmap", "-sT", "-F", "10.10.10.5"]),
    (scan.PortScope.TOP_1000, True, ["nmap", "-sT", "-sV", "10.10.10.5"]),
    (scan.PortScope.TOP_1000, False, ["nmap", "-sT", "10.10.10.5"]),
    (scan.PortScope.ALL_TCP, True, ["nmap", "-sT", "-p-", "-sV", "10.10.10.5"]),
    (scan.PortScope.ALL_TCP, False, ["nmap", "-sT", "-p-", "10.10.10.5"]),
])
def test_port_scope_and_service_detection_combinations(
    port_scope, service_detection, expected
):
    config = scan.ScanConfig(
        port_scope=port_scope, service_detection=service_detection,
        default_scripts=False,
    )
    assert scan.build_argv(make_target("10.10.10.5"), config) == expected


# ---------------------------------------------------------------------------
# Target placement and integrity (requirements 7-9)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("port_scope", list(scan.PortScope))
@pytest.mark.parametrize("service_detection", [True, False])
@pytest.mark.parametrize("timing", list(scan.Timing))
@pytest.mark.parametrize("technique", list(scan.Technique))
@pytest.mark.parametrize("os_detection", [True, False])
@pytest.mark.parametrize("xml_output_path", [None, "/tmp/scan.xml"])
@pytest.mark.parametrize("skip_host_discovery", [True, False])
def test_target_is_always_the_final_argv_element(
    port_scope, service_detection, timing, technique, os_detection,
    xml_output_path, skip_host_discovery,
):
    # CUSTOM needs a companion value to be a valid ScanConfig at all -
    # None is the unreachable invariant-violation case tested
    # separately in test_custom_port_scope_with_none_raises_value_error.
    custom_ports = "80,443" if port_scope == scan.PortScope.CUSTOM else None

    config = scan.ScanConfig(
        port_scope=port_scope,
        custom_ports=custom_ports,
        service_detection=service_detection,
        timing=timing,
        technique=technique,
        os_detection=os_detection,
        xml_output_path=xml_output_path,
        skip_host_discovery=skip_host_discovery,
    )
    argv = scan.build_argv(make_target("example.com", "hostname"), config)
    assert argv[-1] == "example.com"


@pytest.mark.parametrize("hostile_value", [
    "10.10.10.5; rm -rf /",
    "10.10.10.5 && whoami",
    "10.10.10.5 -oN pwned.txt",
    "$(whoami)",
    "`whoami`",
    "10.10.10.5 -- -p 1-65535",
    "--script=malicious",
])
def test_hostile_target_value_is_never_split_or_concatenated(hostile_value):
    config = scan.ScanConfig()
    argv = scan.build_argv(make_target(hostile_value), config)

    # The hostile string arrives, and leaves, as a single argv element -
    # never split on whitespace, never merged with a neighbouring flag.
    assert argv[-1] == hostile_value
    assert argv.count(hostile_value) == 1

    # No other element absorbed part of the hostile value.
    for element in argv[:-1]:
        assert hostile_value not in element


# ---------------------------------------------------------------------------
# Metadata / build_argv agreement (requirement 10)
# ---------------------------------------------------------------------------

# CUSTOM is excluded here and covered by its own dedicated
# test_advertised_custom_ports_flag_matches_emitted_flag below - it
# needs a companion custom_ports value to be a valid ScanConfig at
# all, unlike the other three (parameter-free) port scopes.
@pytest.mark.parametrize(
    "port_scope",
    [scope for scope in scan.PortScope if scope != scan.PortScope.CUSTOM],
)
def test_advertised_port_scope_flag_matches_emitted_flag(port_scope):
    advertised_flag = scan.PORT_SCOPE_INFO[port_scope].flag

    config = scan.ScanConfig(port_scope=port_scope, service_detection=False)
    argv = scan.build_argv(make_target("10.10.10.5"), config)

    if advertised_flag:
        assert advertised_flag in argv
    else:
        # TOP_1000 advertises no flag, so none should be emitted either.
        assert "-F" not in argv
        assert "-p-" not in argv


def test_advertised_service_detection_flag_matches_emitted_flag():
    advertised_flag = scan.SERVICE_DETECTION_INFO.flag

    enabled_argv = scan.build_argv(
        make_target("10.10.10.5"), scan.ScanConfig(service_detection=True)
    )
    disabled_argv = scan.build_argv(
        make_target("10.10.10.5"), scan.ScanConfig(service_detection=False)
    )

    assert advertised_flag in enabled_argv
    assert advertised_flag not in disabled_argv


@pytest.mark.parametrize("timing", list(scan.Timing))
def test_advertised_timing_flag_matches_emitted_flag(timing):
    advertised_flag = scan.TIMING_INFO[timing].flag

    argv = scan.build_argv(
        make_target("10.10.10.5"), scan.ScanConfig(timing=timing)
    )

    if advertised_flag:
        assert advertised_flag in argv
    else:
        # T3 advertises no flag, so no -T flag at all should be emitted.
        assert not any(element.startswith("-T") for element in argv)


@pytest.mark.parametrize("technique", list(scan.Technique))
def test_advertised_technique_flag_matches_emitted_flag(technique):
    advertised_flag = scan.TECHNIQUE_INFO[technique].flag

    argv = scan.build_argv(
        make_target("10.10.10.5"), scan.ScanConfig(technique=technique)
    )

    # Technique has no "no flag" case - both members always advertise
    # and emit an explicit flag.
    assert advertised_flag
    assert advertised_flag in argv


def test_advertised_os_detection_flag_matches_emitted_flag():
    advertised_flag = scan.OS_DETECTION_INFO.flag

    enabled_argv = scan.build_argv(
        make_target("10.10.10.5"), scan.ScanConfig(os_detection=True)
    )
    disabled_argv = scan.build_argv(
        make_target("10.10.10.5"), scan.ScanConfig(os_detection=False)
    )

    assert advertised_flag in enabled_argv
    assert advertised_flag not in disabled_argv


# ---------------------------------------------------------------------------
# Skip host discovery (-Pn)
# ---------------------------------------------------------------------------

def test_skip_host_discovery_false_emits_no_dash_Pn():
    argv = scan.build_argv(make_target("10.10.10.5"), scan.ScanConfig())
    assert "-Pn" not in argv


def test_skip_host_discovery_true_emits_dash_Pn_right_after_technique():
    config = scan.ScanConfig(
        skip_host_discovery=True,
        port_scope=scan.PortScope.ALL_TCP,
        timing=scan.Timing.T4,
    )
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert argv == ["nmap", "-sT", "-Pn", "-p-", "-sV", "-sC", "-T4", "10.10.10.5"]


def test_advertised_host_discovery_flag_matches_emitted_flag():
    advertised_flag = scan.HOST_DISCOVERY_INFO.flag
    config = scan.ScanConfig(skip_host_discovery=True)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert advertised_flag in argv


# ---------------------------------------------------------------------------
# IPv6 (-6) - derived from the validated target, never a user choice
# ---------------------------------------------------------------------------

def make_hostname(resolved_addresses):
    return target.TargetInfo(
        value="lab.example",
        type="hostname",
        resolved_addresses=list(resolved_addresses),
    )


def test_ipv6_address_target_emits_dash_6():
    argv = scan.build_argv(make_target("2001:db8::10", "IPv6"), scan.ScanConfig())
    assert argv == ["nmap", "-sT", "-sV", "-sC", "-6", "2001:db8::10"]


def test_ipv4_address_target_never_emits_dash_6():
    argv = scan.build_argv(make_target("10.10.10.5"), scan.ScanConfig())
    assert "-6" not in argv


def test_hostname_resolving_only_to_ipv6_emits_dash_6():
    target_info = make_hostname(["2001:db8::10", "2001:db8::11"])
    assert scan.needs_ipv6_flag(target_info) is True
    assert "-6" in scan.build_argv(target_info, scan.ScanConfig())


def test_hostname_with_both_families_stays_on_ipv4():
    target_info = make_hostname(["10.10.10.5", "2001:db8::10"])
    assert scan.needs_ipv6_flag(target_info) is False
    assert "-6" not in scan.build_argv(target_info, scan.ScanConfig())


def test_unresolved_hostname_gets_no_dash_6():
    # Nmap is left to report the resolution failure itself.
    assert scan.needs_ipv6_flag(make_hostname([])) is False


def test_dash_6_sits_after_timing_and_before_xml_output():
    config = scan.ScanConfig(
        timing=scan.Timing.T4, xml_output_path="/tmp/scan.xml"
    )
    argv = scan.build_argv(make_target("2001:db8::10", "IPv6"), config)
    assert argv == [
        "nmap", "-sT", "-sV", "-sC", "-T4", "-6", "-oX", "/tmp/scan.xml",
        "2001:db8::10",
    ]


# ---------------------------------------------------------------------------
# run_with_sudo - only ever a prefix, never a change to the Nmap command
# ---------------------------------------------------------------------------

def test_sudo_is_never_added_unless_run_with_sudo_is_set():
    config = scan.ScanConfig(technique=scan.Technique.SYN, os_detection=True)
    argv = scan.build_argv(make_target("10.10.10.5"), config)
    assert argv[0] == "nmap"
    assert "sudo" not in argv


def test_run_with_sudo_only_prefixes_the_nmap_command():
    config = scan.ScanConfig(
        technique=scan.Technique.SYN,
        os_detection=True,
        xml_output_path="/tmp/in-the-dark-abc123/nmap.xml",
    )
    target_info = make_target("10.10.10.5")

    plain = scan.build_argv(target_info, config)
    with_sudo = scan.build_argv(
        target_info, dataclasses.replace(config, run_with_sudo=True)
    )

    assert with_sudo[:3] == ["sudo", "-n", "--"]
    assert with_sudo[3:] == plain


def test_with_sudo_the_target_stays_last_and_after_the_option_terminator():
    config = scan.ScanConfig(run_with_sudo=True)
    target_info = make_target("scanme.example.com", "Hostname")
    argv = scan.build_argv(target_info, config)

    assert argv.count("--") == 1
    assert argv.index("--") < argv.index("nmap")
    assert argv[-1] == "scanme.example.com"


# ---------------------------------------------------------------------------
# Default scripts (-sC)
# ---------------------------------------------------------------------------

def test_default_scripts_are_on_by_default_like_nmap_sc_sv():
    argv = scan.build_argv(make_target("10.10.10.5"), scan.ScanConfig())
    assert argv == ["nmap", "-sT", "-sV", "-sC", "10.10.10.5"]


def test_default_scripts_can_be_turned_off():
    argv = scan.build_argv(
        make_target("10.10.10.5"), scan.ScanConfig(default_scripts=False)
    )
    assert "-sC" not in argv


def test_default_scripts_never_add_a_named_script():
    argv = scan.build_argv(make_target("10.10.10.5"), scan.ScanConfig())
    assert not any(part.startswith("--script") for part in argv)


# ---------------------------------------------------------------------------
# UDP scan (-sU), additive to the TCP technique
# ---------------------------------------------------------------------------

def test_udp_scan_is_off_by_default():
    assert "-sU" not in scan.build_argv(make_target("10.10.10.5"), scan.ScanConfig())


def test_udp_scan_joins_the_connect_technique():
    argv = scan.build_argv(make_target("10.10.10.5"), scan.ScanConfig(udp_scan=True))
    assert argv[:3] == ["nmap", "-sT", "-sU"]


def test_udp_scan_joins_the_syn_technique():
    argv = scan.build_argv(
        make_target("10.10.10.5"),
        scan.ScanConfig(technique=scan.Technique.SYN, udp_scan=True),
    )
    assert argv[:3] == ["nmap", "-sS", "-sU"]


def test_udp_sits_right_after_the_tcp_technique_and_before_ports():
    argv = scan.build_argv(
        make_target("10.10.10.5"),
        scan.ScanConfig(udp_scan=True, port_scope=scan.PortScope.COMMON),
    )
    assert argv.index("-sU") == argv.index("-sT") + 1
    assert argv.index("-sU") < argv.index("-F")

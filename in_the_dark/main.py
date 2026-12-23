#!/usr/bin/env python3

import argparse
import dataclasses
import os
import sys
import tempfile

import shutil
from datetime import datetime, timezone
from pathlib import Path

from in_the_dark import analysis
from in_the_dark import attack
from in_the_dark import cli
from in_the_dark import environment
from in_the_dark import executor
from in_the_dark import guidance
from in_the_dark import learn
from in_the_dark import notes
from in_the_dark import ports
from in_the_dark import report
from in_the_dark import report_html
from in_the_dark import searchsploit
from in_the_dark import results
from in_the_dark import scan
from in_the_dark import script_facts
from in_the_dark import settings
from in_the_dark import storage
from in_the_dark import target
from in_the_dark import web
from in_the_dark.version import __version__


def display_target_info(target_info):
    """
    Display the information discovered about the target.
    """

    cli.subsection("Target information")
    cli.field("Target", target_info.value)

    # Make the target type clearer for the user.
    if target_info.type == "IPv4":
        cli.field("Type", "IPv4 address")
    elif target_info.type == "IPv6":
        cli.field("Type", "IPv6 address")
    else:
        cli.field("Type", target_info.type)

    cli.subsection("DNS information")

    # Hostnames are resolved into IP addresses.
    if target_info.type == "hostname":
        if target_info.resolved_addresses:
            cli.list_items(
                "Resolved addresses",
                target_info.resolved_addresses,
            )
        else:
            # DNS failure does not make the target invalid.
            cli.info("No DNS addresses found.")

    # IP addresses can be checked using reverse DNS.
    else:
        if target_info.reverse_dns:
            cli.list_items("Reverse DNS", target_info.reverse_dns)
        else:
            cli.info("No reverse DNS records found.")


def get_target_from_user():
    """
    Ask the user for a target and return a confirmed TargetInfo object.
    """

    while True:
        cli.section("Target")

        # Get the target entered by the user.
        target_input = input(
            "Enter the target IP address or hostname: "
        ).strip()

        # Let target.py validate and classify the input.
        target_info = target.create_target(target_input)

        if target_info is None:
            print()
            cli.error("Invalid target.")
            cli.info(
                "Please enter a valid IPv4 address, IPv6 address, "
                "or hostname."
            )
            continue

        # Enrich the target with available DNS information.
        target_info = target.enrich_target(target_info)

        # Display everything we discovered so far.
        display_target_info(target_info)

        # Confirm the target. This is its own loop so that an invalid
        # answer just re-asks the question - it must not discard the
        # target and drop back to the "enter a target" prompt above.
        while True:
            print()
            cli.info("Is this target correct?")
            cli.menu([
                ("1", "Yes, continue"),
                ("2", "Enter different target"),
                ("3", "Exit"),
            ])

            choice = input("> ").strip().lower()

            # Accept both numbers and natural yes/no responses.
            if choice in ("1", "y", "yes"):
                return target_info

            if choice in ("2", "n", "no"):
                break  # back to the outer loop for a new target

            if choice in ("3", "q", "quit", "exit"):
                cli.info("Exiting In the Dark.")
                return None

            cli.warning("Invalid choice. Please enter yes, no, or exit.")


def ask_port_scope(default):
    """
    Ask which ports to scan and return the chosen scan.PortScope.

    This function only asks a question and reads input - it does not
    know what flag any option maps to, that is scan.build_argv()'s
    job. `default` is shown explicitly (marked, and pre-selected on
    blank input) rather than assumed - the caller decides what counts
    as the default, so a reconfigure pass can pre-select the previous
    answer instead of always resetting to scan.ScanConfig()'s
    built-in defaults.
    """

    cli.subsection("Port scope")

    options = list(scan.PortScope)
    default_index = options.index(default) + 1

    for index, port_scope in enumerate(options, start=1):
        info = scan.PORT_SCOPE_INFO[port_scope]
        marker = " (default)" if port_scope == default else ""
        cli.menu([(str(index), f"{info.name}{marker}")])
        cli.explain(info.what, info.why)

    print()

    while True:
        choice = input(f"> [{default_index}] ").strip()

        if not choice:
            return default

        if choice in [str(i) for i in range(1, len(options) + 1)]:
            return options[int(choice) - 1]

        cli.warning(
            f"Invalid choice. Please enter a number from 1 to {len(options)}."
        )


def ask_custom_ports(default):
    """
    Ask for a custom port specification and return the validated,
    normalized string. Only called when the user has chosen
    scan.PortScope.CUSTOM - this function has no idea what port scope
    means, it only asks for and validates one string via
    ports.parse_custom_ports().

    `default` is the previous custom_ports value, if any (from an
    earlier pass through this same CUSTOM choice, on reconfigure).
    When present, blank input re-accepts it; when absent (the first
    time CUSTOM is chosen), there is no sensible default to fall back
    to, so a non-blank, valid answer is required.
    """

    cli.subsection("Custom ports")

    cli.info(
        "Enter the ports to scan: single ports, comma-separated "
        "lists, or hyphenated ranges (e.g. 80,443 or 1-1024)."
    )

    while True:
        if default is not None:
            raw = input(f"Ports [{default}]: ").strip()
            if not raw:
                return default
        else:
            raw = input("Ports: ").strip()

        parsed = ports.parse_custom_ports(raw)

        if parsed is not None:
            return parsed

        cli.error("Invalid port specification.")
        cli.info(
            "Use single ports, comma-separated lists, or hyphenated "
            "ranges within 1-65535, e.g. 80,443 or 1-1024,3389."
        )


def ask_service_detection(default):
    """
    Ask whether to enable service/version detection (-sV) and return
    a bool. `default` is shown explicitly rather than assumed, for
    the same reason as ask_port_scope().
    """

    cli.subsection("Service/version detection")

    info = scan.SERVICE_DETECTION_INFO
    cli.explain(info.what, info.why, info.cost)

    default_label = "Y" if default else "N"

    while True:
        choice = input(
            f"Enable service/version detection? [{default_label}] "
        ).strip().lower()

        if not choice:
            return default

        if choice in ("y", "yes"):
            return True

        if choice in ("n", "no"):
            return False

        cli.warning("Invalid choice. Please enter y or n.")


def ask_default_scripts(default):
    """Ask whether to run Nmap's default scripts (-sC); returns a bool."""

    cli.subsection("Default scripts")

    info = scan.DEFAULT_SCRIPTS_INFO
    cli.explain(info.what, info.why, info.cost)

    default_label = "Y" if default else "N"

    while True:
        choice = input(
            f"Run default scripts (-sC)? [{default_label}] "
        ).strip().lower()

        if not choice:
            return default

        if choice in ("y", "yes"):
            return True

        if choice in ("n", "no"):
            return False

        cli.warning("Invalid choice. Please enter y or n.")


def ask_udp_scan(default):
    """Ask whether to also scan UDP ports (-sU); returns a bool."""

    cli.subsection("UDP scan")

    info = scan.UDP_SCAN_INFO
    cli.explain(info.what, info.why, info.cost)

    default_label = "Y" if default else "N"

    while True:
        choice = input(
            f"Also scan UDP ports (-sU)? [{default_label}] "
        ).strip().lower()

        if not choice:
            return default

        if choice in ("y", "yes"):
            return True

        if choice in ("n", "no"):
            return False

        cli.warning("Invalid choice. Please enter y or n.")


def ask_os_detection(default):
    """
    Ask whether to enable OS detection (-O) and return a bool.
    `default` is shown explicitly rather than assumed, for the same
    reason as ask_service_detection(). This function has no idea
    whether the current session can actually run OS detection -
    that's shown separately, in the preview.
    """

    cli.subsection("OS detection")

    info = scan.OS_DETECTION_INFO
    cli.explain(info.what, info.why, info.cost)

    default_label = "Y" if default else "N"

    while True:
        choice = input(
            f"Enable OS detection? [{default_label}] "
        ).strip().lower()

        if not choice:
            return default

        if choice in ("y", "yes"):
            return True

        if choice in ("n", "no"):
            return False

        cli.warning("Invalid choice. Please enter y or n.")


def ask_skip_host_discovery(default):
    """
    Ask whether to skip host discovery (-Pn) and return a bool.
    `default` is shown explicitly rather than assumed, for the same
    reason as ask_service_detection().
    """

    cli.subsection("Host discovery")

    info = scan.HOST_DISCOVERY_INFO
    cli.explain(info.what, info.why, info.cost)

    default_label = "Y" if default else "N"

    while True:
        choice = input(
            f"Skip host discovery (-Pn)? [{default_label}] "
        ).strip().lower()

        if not choice:
            return default

        if choice in ("y", "yes"):
            return True

        if choice in ("n", "no"):
            return False

        cli.warning("Invalid choice. Please enter y or n.")


def ask_timing(default):
    """
    Ask which Nmap timing template to use and return the chosen
    scan.Timing. `default` is shown explicitly, for the same reason
    as ask_port_scope().
    """

    cli.subsection("Timing")

    options = list(scan.Timing)
    default_index = options.index(default) + 1

    for index, timing in enumerate(options, start=1):
        info = scan.TIMING_INFO[timing]
        marker = " (default)" if timing == default else ""
        cli.menu([(str(index), f"{info.name}{marker}")])
        cli.explain(info.what, info.why, info.cost)

    print()

    while True:
        choice = input(f"> [{default_index}] ").strip()

        if not choice:
            return default

        if choice in [str(i) for i in range(1, len(options) + 1)]:
            return options[int(choice) - 1]

        cli.warning(
            f"Invalid choice. Please enter a number from 1 to {len(options)}."
        )


def ask_technique(default):
    """
    Ask which TCP scan technique to use and return the chosen
    scan.Technique. `default` is shown explicitly, for the same
    reason as ask_port_scope(). This function has no idea whether the
    current session can actually run either technique - that's shown
    separately, in the preview.
    """

    cli.subsection("Scan technique")

    options = list(scan.Technique)
    default_index = options.index(default) + 1

    for index, technique in enumerate(options, start=1):
        info = scan.TECHNIQUE_INFO[technique]
        marker = " (default)" if technique == default else ""
        cli.menu([(str(index), f"{info.name}{marker}")])
        cli.explain(info.what, info.why, info.cost)

    print()

    while True:
        choice = input(f"> [{default_index}] ").strip()

        if not choice:
            return default

        if choice in [str(i) for i in range(1, len(options) + 1)]:
            return options[int(choice) - 1]

        cli.warning(
            f"Invalid choice. Please enter a number from 1 to {len(options)}."
        )


def get_scan_config_from_user(current=None):
    """
    Ask the guided questions and return a scan.ScanConfig. This is a
    thin layer over ask_technique() / ask_skip_host_discovery() /
    ask_port_scope() / ask_custom_ports() / ask_service_detection() /
    ask_os_detection() / ask_timing() - it holds no command-building
    logic of its own.
    Questions are asked in the same order build_argv() emits their
    flags, so the guided flow reads in the same order as the command
    it produces.

    ask_custom_ports() is only called when the chosen port scope is
    CUSTOM - it's the one conditionally-asked question in this flow,
    since custom_ports must stay None for every other port scope
    (see ScanConfig's docstring for that invariant).

    `current` is the previous ScanConfig, if any (passed in when the
    user declined a preview and chose to reconfigure). Its values are
    used as the pre-selected default for each question, so declining
    preserves the earlier answers instead of resetting them. Moving
    away from CUSTOM on reconfigure means custom_ports reverts to
    None - choosing CUSTOM again afterwards starts fresh.
    """

    cli.section("Scan")

    defaults = current if current is not None else scan.ScanConfig()

    technique = ask_technique(defaults.technique)
    skip_host_discovery = ask_skip_host_discovery(
        defaults.skip_host_discovery
    )
    port_scope = ask_port_scope(defaults.port_scope)

    custom_ports = None
    if port_scope == scan.PortScope.CUSTOM:
        custom_ports = ask_custom_ports(defaults.custom_ports)

    return scan.ScanConfig(
        technique=technique,
        skip_host_discovery=skip_host_discovery,
        port_scope=port_scope,
        custom_ports=custom_ports,
        service_detection=ask_service_detection(defaults.service_detection),
        default_scripts=ask_default_scripts(defaults.default_scripts),
        os_detection=ask_os_detection(defaults.os_detection),
        timing=ask_timing(defaults.timing),
        udp_scan=ask_udp_scan(defaults.udp_scan),
    )


def _privilege_requiring_capabilities(scan_config):
    """
    Return the plain-English names of currently-selected capabilities
    that need elevated privileges to actually run, as parallel noun
    phrases (so they read naturally whether one or several are
    joined together in a sentence). Used only to build a single,
    consolidated preview warning - this is a small, explicit check of
    the two known privileged capabilities, not a generic
    "requires_privilege" metadata mechanism scanning over ScanConfig.
    """

    needed = []

    if scan_config.technique == scan.Technique.SYN:
        needed.append("SYN scanning")

    if scan_config.os_detection:
        needed.append("OS detection")

    if scan_config.udp_scan:
        needed.append("UDP scanning")

    return needed


def _join_readable(parts):
    """
    Join a list into readable English: "a", "a and b", "a, b and c".
    Used for the one-line scan summary, so it reads as a sentence
    rather than a comma-spliced list.
    """

    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return f"{', '.join(parts[:-1])} and {parts[-1]}"


def _scan_summary_sentence(scan_config):
    """
    One plain-English sentence describing the whole scan, built from the
    chosen ScanConfig. This replaces the old "Purpose" block, which
    simply concatenated each option's standalone explanation and so read
    as a run-on. Here the point is a quick, coherent "this is what you
    are about to run" that a user can confirm at a glance - the detailed
    reasoning already appeared beside each question.
    """

    technique_name = scan.TECHNIQUE_INFO[scan_config.technique].name

    scope_phrase = {
        scan.PortScope.COMMON: "the ~100 most common TCP ports",
        scan.PortScope.TOP_1000: "the top 1000 TCP ports",
        scan.PortScope.ALL_TCP: "all 65535 TCP ports",
    }.get(scan_config.port_scope)
    if scope_phrase is None:  # CUSTOM
        scope_phrase = f"TCP ports {scan_config.custom_ports}"

    sentence = f"A {technique_name} scan of {scope_phrase}"

    extras = []
    if scan_config.service_detection:
        extras.append("service and version detection")
    if scan_config.default_scripts:
        extras.append("Nmap's default scripts")
    if scan_config.os_detection:
        extras.append("OS detection")
    if scan_config.udp_scan:
        extras.append("a UDP sweep")
    if extras:
        sentence += f", with {_join_readable(extras)}"

    # "T3 - Normal" -> "T3 (Normal)" so it sits inside the sentence.
    timing_name = scan.TIMING_INFO[scan_config.timing].name.replace(" - ", " (")
    if "(" in timing_name:
        timing_name += ")"
    sentence += f", at {timing_name} timing"

    if scan_config.skip_host_discovery:
        sentence += "; host discovery (ping) is skipped and the target treated as up"

    return sentence + "."


def display_scan_preview(target_info, scan_config, elevated):
    """
    Show the chosen scan configuration, its purpose, and the exact
    command that would run. The command is derived from
    scan.build_argv() - there is no separate, hand-written preview
    string to drift out of sync with it.

    If scan_config.run_with_sudo is set, the preview explains that
    only Nmap will be run with sudo, and the command shown includes
    the sudo prefix - because it is built by the same build_argv()
    call pattern that execution uses.

    `elevated` is the current session's privilege state, from
    environment.py. It is used only to show an informational warning
    when a privileged capability (SYN, OS detection) is selected
    without privilege and without sudo - it never blocks a choice,
    never changes scan_config, and never changes the argv that gets
    built or executed.
    """

    cli.subsection("Scan configuration")

    # One aligned line per setting (label column wide enough for the
    # longest label), so the whole configuration scans at a glance
    # instead of spreading over two lines each.
    width = 27

    technique_info = scan.TECHNIQUE_INFO[scan_config.technique]
    cli.field("Technique", technique_info.name, width=width)

    host_discovery_label = (
        "Skipped (-Pn)" if scan_config.skip_host_discovery else "Enabled"
    )
    cli.field("Host discovery", host_discovery_label, width=width)

    port_info = scan.PORT_SCOPE_INFO[scan_config.port_scope]
    if scan_config.port_scope == scan.PortScope.CUSTOM:
        port_scope_label = f"{port_info.name} ({scan_config.custom_ports})"
    else:
        port_scope_label = port_info.name
    cli.field("Port scope", port_scope_label, width=width)

    detection_label = "Enabled" if scan_config.service_detection else "Disabled"
    cli.field("Service/version detection", detection_label, width=width)

    scripts_label = "Enabled" if scan_config.default_scripts else "Disabled"
    cli.field("Default scripts", scripts_label, width=width)

    udp_label = "Enabled (TCP + UDP)" if scan_config.udp_scan else "Disabled (TCP only)"
    cli.field("UDP scan", udp_label, width=width)

    os_detection_label = "Enabled" if scan_config.os_detection else "Disabled"
    cli.field("OS detection", os_detection_label, width=width)

    timing_info = scan.TIMING_INFO[scan_config.timing]
    cli.field("Timing", timing_info.name, width=width)

    print()
    print("In short:")
    cli.line(_scan_summary_sentence(scan_config), indent=2)

    needed = _privilege_requiring_capabilities(scan_config)
    if scan_config.run_with_sudo and needed:
        print()
        cli.warning(
            f"This scan needs root privileges for {' and '.join(needed)}. "
            "If you approve it, only Nmap will be run with sudo - the rest "
            "of In the Dark stays unprivileged - and sudo will ask for "
            "your password first."
        )
    elif not elevated:
        if needed:
            print()
            cli.warning(
                "This session does not appear to have elevated "
                f"privileges. This scan requires elevated privileges for "
                f"{' and '.join(needed)}, so Nmap will likely refuse to run "
                "it and exit with a privilege error rather than "
                "completing it."
            )

    argv = scan.build_argv(target_info, scan_config)

    print()
    print("Command:")
    print()
    cli.line(" ".join(argv), indent=2)

    if scan.needs_ipv6_flag(target_info):
        print()
        cli.info(
            "The -6 flag above was added automatically because this "
            "target is an IPv6 address (or a hostname that only "
            "resolved to IPv6 addresses) - Nmap scans over IPv4 unless "
            "told otherwise. It is not a scan setting you chose."
        )

    if scan_config.xml_output_path is not None:
        print()
        cli.info(
            "The -oX flag above captures structured results for this "
            "session's display and is cleaned up automatically "
            "afterwards - it is not a scan setting you chose."
        )


def get_confirmed_scan_config(target_info, elevated, xml_output_path=None):
    """
    Run the guided question flow, show the preview, and ask for
    explicit consent. Declining returns to the questions so the user
    can reconfigure, preserving the previous answers as the new
    defaults rather than resetting them. Exiting cancels the scan
    configuration entirely. Nothing is ever executed from here either
    way - this only ever returns a ScanConfig or None.

    `elevated` is passed straight through to display_scan_preview()
    for its privileged-capability warning - see that function's
    docstring for what it does and doesn't affect.

    `xml_output_path`, if given, is stamped onto every ScanConfig
    shown and returned by this function. It is not one of the guided
    questions - get_scan_config_from_user() has no idea it exists -
    it is injected here, after the user's actual answers are built,
    because it is tool-managed output plumbing rather than a scan
    choice (see ScanConfig's docstring).
    """

    scan_config = None

    while True:
        scan_config = get_scan_config_from_user(scan_config)

        if xml_output_path is not None:
            scan_config = dataclasses.replace(
                scan_config, xml_output_path=xml_output_path
            )

        # Recomputed on every pass, so reconfiguring away from SYN / OS
        # detection drops sudo again. Never set when already root.
        needs_sudo = (
            not elevated
            and bool(_privilege_requiring_capabilities(scan_config))
        )
        scan_config = dataclasses.replace(scan_config, run_with_sudo=needs_sudo)

        display_scan_preview(target_info, scan_config, elevated)

        approve_label = (
            "Yes, run Nmap with sudo" if needs_sudo else "Yes, continue"
        )

        print()
        while True:
            cli.info("Is this scan configuration correct?")
            cli.menu([
                ("1", approve_label),
                ("2", "Reconfigure"),
                ("3", "Exit"),
            ])

            choice = input("> ").strip().lower()

            if choice in ("1", "y", "yes"):
                return scan_config

            if choice in ("2", "n", "no"):
                break  # back to the outer loop to reconfigure

            if choice in ("3", "q", "quit", "exit"):
                cli.info("Exiting In the Dark.")
                return None

            cli.warning("Invalid choice. Please enter yes, no, or exit.")

        cli.info("Let's reconfigure the scan.")


def display_execution_result(result):
    """
    Show what happened when the approved command was run: whether it
    started, how it finished, and any captured output.
    """

    cli.subsection("Execution result")

    if result.executable_not_found:
        cli.error("Nmap could not be started - the executable was not found.")
        return

    if result.timed_out:
        cli.error("Nmap did not finish within the timeout and was stopped.")
    elif result.return_code == 0:
        cli.success(f"Nmap finished successfully (exit code {result.return_code}).")
    else:
        cli.warning(f"Nmap exited with a non-zero code ({result.return_code}).")

    if result.stdout:
        cli.list_items("stdout", result.stdout.splitlines())

    if result.stderr:
        cli.list_items("stderr", result.stderr.splitlines())


def format_port_line(port):
    """
    Turn one results.PortResult into a single display line, e.g.:

        22/tcp open ssh (OpenSSH 8.2p1) - Ubuntu Linux; protocol 2.0
        443/tcp open ssl/http (nginx 1.18.0)
        8080/tcp open http-proxy [guessed from port number]

    "ssl/" mirrors how Nmap itself shows a service wrapped in TLS.
    The "guessed from port number" tag appears when Nmap's service
    name came from its port-number lookup table rather than a real
    probe response - worth knowing, because a service on an unusual
    port is exactly where that guess is wrong.
    """

    line = f"{port.port}/{port.protocol} {port.state}"

    if port.service:
        service = port.service
        if port.tunnel:
            service = f"{port.tunnel}/{service}"
        line += f" {service}"

    if port.product:
        line += f" ({port.product}"
        if port.version:
            line += f" {port.version}"
        line += ")"

    if port.extrainfo:
        line += f" - {port.extrainfo}"

    if port.service and port.method == "table":
        line += " [guessed from port number]"

    return line


def display_scan_results(scan_result, scan_config=None):
    """
    Show a structured summary of what the scan found. Only ever
    called when parsing the captured XML succeeded - a parsing
    failure means this is simply never called, and
    display_execution_result()'s raw output remains the only view.
    This augments that raw view; it never replaces it.

    `scan_config` is optional and only used to tailor the host-down
    hint (there's no point suggesting -Pn if it was already used).
    """

    cli.subsection("Scan results")

    if scan_result.exit_status == "error":
        detail = scan_result.error_message or "no details given"
        cli.error(f"Nmap reported an error: {detail}")

    if scan_result.host_seems_down:
        cli.warning(
            "Nmap reports the host as down - it did not answer Nmap's "
            "host discovery probes, so no ports were scanned."
        )
        already_skipped = (
            scan_config is not None and scan_config.skip_host_discovery
        )
        if not already_skipped:
            cli.info(
                "If you believe the host is up (e.g. a Windows lab "
                "machine with its firewall on, or the lab VPN has only "
                "just connected), run the scan again with host "
                "discovery skipped (-Pn)."
            )
        else:
            cli.info(
                "Host discovery was already skipped, so check the "
                "target address, that the lab machine is running, and "
                "that your VPN connection is up."
            )

    host = scan_result.host
    if host is None:
        return

    cli.field("Host status", host.status)

    addresses = [
        address.addr for address in host.addresses
        if address.addrtype in ("ipv4", "ipv6")
    ]
    if addresses:
        cli.field("Address", ", ".join(addresses))

    if host.hostnames:
        cli.field("Hostnames", ", ".join(host.hostnames))

    for extra in host.extra_ports:
        cli.info(f"Not shown: {extra.count} {extra.state} ports.")

    if host.ports:
        cli.list_items(
            "Ports", [format_port_line(port) for port in host.ports]
        )
        if any("filtered" in (port.state or "") for port in host.ports):
            cli.info(
                "An 'open|filtered' port means the target never replied, "
                "so Nmap can't tell whether it's open or blocked. It's "
                "normal for UDP. Treat it as a maybe: worth a direct probe "
                "with the right tool, not a confirmed open port."
            )
    elif not scan_result.host_seems_down:
        cli.info("No ports reported.")

    if host.os_matches:
        os_lines = [
            f"{match.name} ({match.accuracy}%)"
            if match.accuracy is not None else match.name
            for match in host.os_matches[:3]
        ]
        # Nmap treats 100% as a perfect match; anything lower is a guess,
        # which its own output reports as "No exact OS matches for host".
        # A missing accuracy is never assumed to be exact.
        if any(match.accuracy == 100 for match in host.os_matches):
            cli.list_items("OS details", os_lines)
        else:
            cli.list_items("Closest OS guesses (no exact match)", os_lines)
            cli.info(
                "Nmap found no exact OS match. These are its closest "
                "guesses, ranked by how well the target's responses "
                "matched - treat them as leads, not facts."
            )
    elif (
        scan_config is not None
        and scan_config.os_detection
        and not scan_result.host_seems_down
    ):
        cli.info(
            "No OS guess - Nmap couldn't match the target's responses "
            "to a known operating system with enough confidence."
        )

    with_scripts = [port for port in host.ports if script_facts.visible_scripts(port.scripts)]
    if with_scripts or script_facts.visible_scripts(host.host_scripts):
        cli.subsection("Script results")
        for port in with_scripts:
            _show_script_output(f"{port.port}/{port.protocol}", port.scripts)
        _show_script_output("Host", host.host_scripts)

    guidance_target = addresses[0] if addresses else (
        host.hostnames[0] if host.hostnames else "<target>"
    )

    # The opening read comes first: the whole-host "where to start and
    # why", before the detailed port-by-port guidance beneath it.
    display_opening_read(guidance_target, scan_result)

    display_guidance(guidance_target, host.ports, host)


# Each tier picks the status marker that colours its header line, so a
# confirmed quick win reads as green [+] and an unverified version lead
# as amber [!] - the colour carries the "how sure is this" at a glance.
_TIER_PRINTER = {
    analysis.Tier.QUICK_WIN: cli.success,
    analysis.Tier.LEAD: cli.warning,
}


def display_opening_read(target, scan_result):
    """
    Show the opening read: a one-line take on the host, then the ranked,
    reasoned moves. This is the tool's whole-host synthesis - what to do
    first and why - as opposed to the per-port guidance that follows.
    """

    read = analysis.opening_read(target, scan_result)
    if read is None:
        return

    cli.section("Opening read")
    cli.line(read.headline)
    print()

    for number, move in enumerate(read.moves, 1):
        ports = f"  ({', '.join(move.ports)})" if move.ports else ""
        header = f"{number}. [{move.tier.label}] {move.title}{ports}"
        printer = _TIER_PRINTER.get(move.tier, cli.info)
        printer(header)
        cli.line(move.why, indent=4)
        if move.follow_up:
            cli.line(f"Next: {move.follow_up}", indent=4)
        if move.attack_ids:
            labels = "; ".join(t.label for t in attack.techniques(move.attack_ids))
            cli.line(f"ATT&CK: {labels}", indent=4)
        print()


def _tool_installed(name):
    """Whether a suggested tool is on this machine's PATH."""
    return shutil.which(name) is not None


def _show_facts(facts):
    """Show what Nmap's scripts confirmed, with any follow-up command."""

    if not facts:
        return
    print("Confirmed by Nmap's scripts:")
    for fact in facts:
        cli.success(f"{fact.text} ({fact.script})")
        if fact.command:
            cli.line(fact.command, indent=6)


def _show_script_output(label, scripts, max_lines=8):
    """Raw script output, a few lines per script, noise filtered out."""

    scripts = script_facts.visible_scripts(scripts)
    if not scripts:
        return
    cli.line(label)
    for script in scripts:
        lines = [line for line in script.output.split("\n") if line.strip()]
        if not lines:
            continue
        cli.line(f"{script.id}: {lines[0].strip()}", indent=2)
        for line in lines[1:max_lines]:
            cli.line(line.rstrip(), indent=4)
        if len(lines) > max_lines:
            cli.line(f"... {len(lines) - max_lines} more line(s)", indent=4)


def display_guidance(target, ports, host=None):
    """
    Show "where to look next" guidance for each open port, using the
    pure producers in guidance.py. This layer does the two things
    guidance.py deliberately does not: it renders, and it checks
    whether each suggested tool is actually installed on this machine,
    marking any that isn't so the user isn't sent to run a command they
    don't yet have. `target` is the address (or hostname) to put in the
    example commands.
    """

    entries = guidance.guidance_for_ports(target, ports)

    if not entries:
        return

    cli.subsection("Where to look next")

    dc_note = guidance.domain_controller_note(ports)
    if dc_note is not None:
        print()
        cli.info(dc_note)

    if host is not None:
        host_facts = script_facts.for_host(host)
        if host_facts:
            print()
            cli.line("About the host")
            _show_facts(host_facts)

    for entry in entries:
        port, advice = entry.port, entry.advice
        print()
        cli.line(format_port_line(port))

        if entry.same_as is not None:
            same = entry.same_as
            cli.info(
                f"Same service as {same.port}/{same.protocol} - see the "
                "advice above. SMB often listens on both ports."
            )
            continue

        cli.field("What it is", advice.what, width=16)
        cli.field("Why it matters", advice.why, width=16)

        _show_facts(advice.facts)

        if advice.caution:
            cli.warning(advice.caution)

        numbered = [f"{i}. {step}" for i, step in enumerate(advice.checks, 1)]
        cli.list_items("Check next", numbered)

        if advice.commands:
            print("Suggested commands:")
            for command in advice.commands:
                missing = "" if _tool_installed(command.tool) else "  (not installed)"
                cli.line(f"{command.command}{missing}", indent=2)
                cli.line(command.purpose, indent=6)

        for note in advice.notes:
            cli.info(note)


def _read_and_parse_xml_output(xml_output_path):
    """
    Read the captured -oX file and parse it. Returns None - never
    raises - if there is no path, the file can't be read (e.g. Nmap
    never ran), or the XML didn't parse. A missing or empty file is
    an expected, unremarkable case (e.g. the executable wasn't
    found), not an error to surface.
    """

    if xml_output_path is None:
        return None

    try:
        with open(xml_output_path, "r", encoding="utf-8") as xml_file:
            xml_text = xml_file.read()
    except OSError:
        return None

    return results.parse_nmap_xml(xml_text)


def run_and_display_scan(target_info, scan_config):
    """
    Execute the approved scan configuration and display the outcome:
    raw output (always, via display_execution_result()) plus a
    structured summary (only when the captured XML parses
    successfully). The exact argv scan.build_argv() produces for
    scan_config - including -oX if present - is built once, here, and
    handed to the executor unchanged; it is never rebuilt from the
    preview string.

    Returns the parsed results.ScanResult, or None if there were no
    structured results, so the caller can save them.

    scan_config.xml_output_path, if set, must already point at a
    real (possibly still-empty) file - this function does not create
    or clean it up. That is main()'s responsibility, since the same
    path is reused across the whole preview/consent cycle and must
    outlive any single call here.
    """

    argv = scan.build_argv(target_info, scan_config)

    cli.info("Running Nmap. This may take a while...")
    result = executor.run(argv)

    display_execution_result(result)

    scan_result = _read_and_parse_xml_output(scan_config.xml_output_path)
    if scan_result is not None:
        display_scan_results(scan_result, scan_config)

    return scan_result


def _create_xml_output_path():
    """
    Reserve a secure, unique path for Nmap's -oX output, inside a
    private temporary directory made just for this run.

    tempfile.mkdtemp() creates the directory with an unpredictable
    name and mode 0700, so only this user can see into it. The XML
    file itself is not created here - Nmap creates it when it runs.

    Why a private directory rather than a file directly in /tmp:
    /tmp is shared by every user and has the sticky bit set. Linux's
    fs.protected_regular hardening (on by default on systemd distros)
    refuses to let a process - including root - open an existing file
    there that another user owns. A root-run Nmap therefore can't write
    into a file this user pre-created in /tmp ("Permission denied").
    Inside a private directory that protection doesn't apply, and no
    other user can plant a file at this path in the first place.
    """

    private_dir = tempfile.mkdtemp(prefix="in-the-dark-")
    return os.path.join(private_dir, "nmap.xml")


def _cleanup_xml_output_path(path):
    """
    Best-effort removal of the XML file and its private directory.
    Never raises - a cleanup failure must not crash a scan that already
    completed; worst case is a harmless leftover in the OS temp
    directory.

    Deliberately not a recursive delete. The file is removed by name,
    then the directory with os.rmdir(), which only succeeds on an empty
    directory - so a wrong path can never take anything else with it.
    Removing the file works even if a root-run Nmap created it, because
    deleting a file depends on write permission to the directory that
    contains it, and that directory belongs to this user.
    """

    try:
        os.remove(path)
    except OSError:
        pass

    try:
        os.rmdir(os.path.dirname(path))
    except OSError:
        pass


def authenticate_for_scan():
    """
    Get sudo's permission, interactively, before running a scan that
    was approved to run Nmap with sudo. Returns True to go ahead, or
    False - after telling the user why - if sudo refused, in which
    case nothing is run.
    """

    print()
    cli.info(
        "This scan runs Nmap with sudo. sudo will ask for your password "
        "if it needs it."
    )

    if executor.authenticate_sudo():
        return True

    cli.error("sudo did not grant permission, so the scan was not run.")
    return False


def save_scan_result(
    target_info, scan_config, scan_result,
    results_dir=storage.DEFAULT_RESULTS_DIR,
):
    """
    Save the structured results of a finished scan as JSON and tell
    the user where they went. Returns the saved Path, or None.

    Nothing is saved when there are no structured results (Nmap never
    ran, timed out mid-write, or its XML didn't parse) - the raw
    output already shown on screen is all there is in that case.

    A failed save is reported, never raised: the scan has already
    finished and its results are on screen, so a full disk or a
    permissions problem must not turn into a crash.

    The argv is rebuilt with scan.build_argv() rather than passed in:
    build_argv() is pure and deterministic, so for the same target
    and ScanConfig it returns exactly the list that was executed.
    """

    if scan_result is None:
        cli.info("No structured results to save.")
        return None

    created_at = storage.now_utc()
    record = storage.build_scan_record(
        target_info,
        scan_config,
        scan.build_argv(target_info, scan_config),
        scan_result,
        created_at,
    )

    try:
        path = storage.save_scan_record(record, created_at, results_dir)
    except OSError as error:
        cli.warning(f"Could not save scan results: {error}")
        return None

    cli.success("Scan results saved to:")
    cli.line(str(path.resolve()), indent=4)
    cli.info(
        'Reopen it any time from the start menu with "Review a saved scan" '
        "- that is also where you add notes and export a report later."
    )
    return path


def show_startup_sequence():
    """
    Print the banner and report on the checks in environment.py.

    Only real, already-available information is shown here. Network
    and VPN awareness are future work and deliberately have no status
    line yet - adding one now would mean faking a result, which this
    CLI is explicitly not meant to do.

    Returns whether the current session appears to have elevated
    privileges, so main() can pass it on to the scan-preview step's
    privileged-capability warning. If detection failed outright, this
    conservatively reports False rather than claiming a privilege
    level that was never actually confirmed.
    """

    cli.banner()
    cli.rule()
    cli.status("In the Dark", f"v{__version__}")

    # get_environment() shells out to whoami and id. On a stripped
    # -down system one of those core binaries may be missing, which
    # surfaces as FileNotFoundError - recoverable, since the user can
    # still reach the target prompt without environment detail. Any
    # other exception is not something we know how to handle here, so
    # we deliberately let it propagate rather than masking a real bug.
    try:
        env = environment.get_environment()
    except FileNotFoundError:
        env = None

    if env is None:
        cli.status("Initialising environment", "FAIL", level="error")
    else:
        cli.status("Initialising environment", "OK")

        # Only the current session's privilege is reported. Whether this
        # user *could* elevate is deliberately not guessed at here: the
        # only reliable answer comes from sudo itself, at the moment a
        # scan actually needs it.
        if env.elevated:
            privilege_result = f"OK ({env.user}, elevated)"
        else:
            privilege_result = f"OK ({env.user}, unprivileged)"
        cli.status("Checking privileges", privilege_result)

        # Nmap isn't required to accept a target, so a missing
        # install is a warning rather than an error.
        if env.nmap_path:
            cli.status("Checking Nmap", f"OK ({env.nmap_path})")
        else:
            cli.status("Checking Nmap", "NOT FOUND", level="warn")

    cli.rule()
    print("\nReady.\n")

    return env.elevated if env is not None else False


def _toggle_detail():
    """
    Flip the explanation detail level between full and brief, apply it
    for this session, and remember it for next time. A save that fails
    (a read-only home, say) is reported but never fatal - the choice
    still holds for the rest of this session.
    """

    new_level = (
        settings.DETAIL_FULL
        if cli.detail() == settings.DETAIL_BRIEF
        else settings.DETAIL_BRIEF
    )
    cli.set_detail(new_level)

    saved = settings.set_detail_level(new_level)
    if new_level == settings.DETAIL_BRIEF:
        cli.info(
            "Explanations set to brief - just the one-line description "
            "beside each question. Switch back any time from this menu."
        )
    else:
        cli.info("Explanations set to full - every option explained with its trade-off.")

    if not saved:
        cli.warning(
            "Could not save that preference, so it applies for this "
            "session only."
        )


def choose_start_action():
    """
    Ask what to do first. Returns "scan", "review" or "exit". Learning
    ("l") and the detail-level toggle ("d") do their thing and come back
    here, so neither counts as one of the three real actions.
    """

    while True:
        cli.section("Start")

        if cli.detail() == settings.DETAIL_BRIEF:
            detail_label = "Explanations: brief (switch to full)"
        else:
            detail_label = "Explanations: full (switch to brief)"

        cli.menu([
            ("1", "Run a new scan"),
            ("2", "Review a saved scan"),
            ("3", "Exit"),
            ("l", "Learn (drills, practice hosts, field guide)"),
            ("d", detail_label),
        ])

        choice = input("> ").strip().lower()

        if choice in ("1", "scan", "new"):
            return "scan"

        if choice in ("2", "review", "saved"):
            return "review"

        if choice in ("3", "q", "quit", "exit"):
            cli.info("Exiting In the Dark.")
            return "exit"

        if choice in ("d", "detail", "explanations"):
            _toggle_detail()
            continue

        if choice in ("l", "learn"):
            learn.menu(display_opening_read)
            continue

        cli.warning("Invalid choice. Please enter 1, 2, 3, l or d.")


def _format_saved_at(created_at):
    """Show a saved ISO timestamp as 'YYYY-MM-DD HH:MM UTC' when it parses."""

    try:
        moment = datetime.fromisoformat(created_at)
    except ValueError:
        return created_at

    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def _describe_saved_scan(saved):
    """One menu line for a saved scan."""

    count = saved.open_port_count
    ports_text = f"{count} open port" + ("" if count == 1 else "s")
    return f"{_format_saved_at(saved.created_at)}  {saved.target}  ({ports_text})"


def display_saved_scan(saved):
    """Show a loaded scan the same way a live scan's results are shown."""

    cli.section("Saved scan")
    cli.field("Target", saved.target)
    cli.field("Scanned", _format_saved_at(saved.created_at))
    # The full path, not just the file name, so it is always clear
    # exactly which file on disk this is (and where to find it).
    cli.field("File", str(saved.path.resolve()))
    display_scan_results(saved.scan_result)


def display_notes(notebook):
    """Show a scan's notes, numbered, findings tagged with severity."""

    cli.subsection("Notes and findings")

    if not notebook.notes:
        cli.info("No notes yet.")
        return

    findings = notebook.findings()
    if findings:
        counts = {}
        for note in findings:
            counts[note.severity.label] = counts.get(note.severity.label, 0) + 1
        summary = ", ".join(f"{count} {label}" for label, count in counts.items())
        cli.field("Findings", summary)

    for number, note in enumerate(notebook.notes, 1):
        cli.line(f"{number}. {notes.describe(note)}", indent=2)


def _ask_where(saved):
    """
    Ask which open port a note is about. Returns (port, protocol), with
    (None, None) for the whole host, or None if the user backs out.
    """

    host = saved.scan_result.host
    open_ports = [
        port for port in (host.ports if host else ())
        if port.state == "open"
    ]

    while True:
        print()
        cli.info("What is this about?")
        options = [("0", "The whole host")]
        options += [
            (str(number), format_port_line(port))
            for number, port in enumerate(open_ports, 1)
        ]
        options.append(("b", "Back"))
        cli.menu(options)

        choice = input("> ").strip().lower()

        if choice in ("b", "back", "q"):
            return None
        if choice == "0":
            return None, None
        if choice.isdigit() and 1 <= int(choice) <= len(open_ports):
            port = open_ports[int(choice) - 1]
            return port.port, port.protocol

        cli.warning("Invalid choice.")


def _ask_severity():
    """Ask how serious a finding is. Returns a notes.Severity or None."""

    levels = list(notes.Severity)
    while True:
        print()
        cli.info("How serious is it?")
        cli.menu(
            [(str(number), level.label) for number, level in enumerate(levels, 1)]
            + [("b", "Back")]
        )

        choice = input("> ").strip().lower()

        if choice in ("b", "back", "q"):
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(levels):
            return levels[int(choice) - 1]

        cli.warning(f"Invalid choice. Enter 1 to {len(levels)}, or b.")


def _ask_note_text(is_finding):
    """Ask for the note itself. Returns the text, or None if left empty."""

    print()
    if is_finding:
        cli.info(
            "Describe the finding: what you found, where, and how you "
            "confirmed it. Leave empty to cancel."
        )
    else:
        cli.info("Type your note. Leave empty to cancel.")

    while True:
        text = input("> ")
        if not text.strip():
            return None
        try:
            return notes.validate_text(text)
        except ValueError as error:
            cli.warning(str(error))


def add_note(saved, notebook, as_finding):
    """
    Walk through adding a note or finding and save it. Returns the
    updated NoteBook (unchanged if the user backed out or saving failed).
    """

    where = _ask_where(saved)
    if where is None:
        return notebook
    port, protocol = where

    severity = None
    if as_finding:
        severity = _ask_severity()
        if severity is None:
            return notebook

    text = _ask_note_text(as_finding)
    if text is None:
        return notebook

    note = notes.Note(
        created_at=storage.now_utc().isoformat(),
        text=text,
        port=port,
        protocol=protocol,
        severity=severity,
    )

    try:
        updated = notebook.add(note)
        notes.save_notes(saved.path, updated)
    except (OSError, ValueError) as error:
        cli.warning(f"Could not save the note: {error}")
        return notebook

    cli.success("Finding saved." if as_finding else "Note saved.")
    return updated


def delete_note(saved, notebook):
    """Ask which note to delete, confirm, and save. Returns the NoteBook."""

    if not notebook.notes:
        cli.info("There are no notes to delete.")
        return notebook

    print()
    cli.info(f"Which note should be deleted? (1-{len(notebook.notes)}, or b)")
    choice = input("> ").strip().lower()

    if not (choice.isdigit() and 1 <= int(choice) <= len(notebook.notes)):
        if choice not in ("b", "back", "q", ""):
            cli.warning("Invalid choice.")
        return notebook

    index = int(choice) - 1
    cli.line(notes.describe(notebook.notes[index]), indent=2)
    confirm = input("Delete this note? [y/N] ").strip().lower()
    if confirm not in ("y", "yes"):
        return notebook

    try:
        updated = notebook.remove(index)
        notes.save_notes(saved.path, updated)
    except OSError as error:
        cli.warning(f"Could not save the change: {error}")
        return notebook

    cli.success("Note deleted.")
    return updated


def export_report(saved, notebook):
    """Write the Markdown report for a scan and say where it went."""

    try:
        path = report.write_report(saved, notebook)
    except (OSError, ValueError) as error:
        cli.warning(f"Could not write the report: {error}")
        return None

    cli.success("Report saved to:")
    cli.line(str(path.resolve()), indent=4)
    cli.info(
        "It's Markdown: open it in any text editor, or paste it into "
        "GitHub, Obsidian or a write-up."
    )
    return path


def export_html_report(saved, notebook):
    """Write the interactive HTML report for a scan and say where it went."""

    try:
        path = report_html.write_html_report(saved, notebook)
    except (OSError, ValueError) as error:
        cli.warning(f"Could not write the HTML report: {error}")
        return None

    cli.success("Interactive HTML report saved to:")
    cli.line(str(path.resolve()), indent=4)
    cli.info(
        "Open it in any browser - the opening read is at the top, with "
        "ATT&CK links, and the sections collapse. No internet needed."
    )
    return path


def _pick(title, options, default=1):
    """
    Show a numbered menu of (label, detail) pairs and return the chosen
    index (0-based), or None if the user backs out. Enter picks the
    default.
    """

    while True:
        print()
        cli.info(title)
        for number, (label, detail) in enumerate(options, 1):
            marker = " (default)" if number == default else ""
            cli.menu([(str(number), f"{label}{marker}")])
            if detail:
                cli.line(detail, indent=4)
        cli.menu([("b", "Back")])

        choice = input(f"> [{default}] ").strip().lower()
        if choice == "":
            return default - 1
        if choice in ("b", "back", "q"):
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            return int(choice) - 1

        cli.warning(f"Invalid choice. Enter 1 to {len(options)}, or b.")


def _ask_wordlist():
    """Choose an installed wordlist or give a path. Returns a path or None."""

    wordlists = web.available_wordlists()
    options = [(w.label, f"{w.path} - {w.why}") for w in wordlists]
    options.append(("Use another wordlist file", "Give the path to any wordlist you have."))

    if not wordlists:
        cli.warning(
            "No common wordlists found on this machine. Install SecLists "
            "(Kali: sudo apt install seclists; Arch: yay -S seclists) or "
            "give the path to a wordlist."
        )

    index = _pick("Which wordlist?", options)
    if index is None:
        return None
    if index < len(wordlists):
        return wordlists[index].path

    while True:
        text = input("Wordlist path (empty to go back): ")
        if not text.strip():
            return None
        try:
            return web.check_wordlist_path(text)
        except ValueError as error:
            cli.warning(str(error))


def _ask_web_config(web_target):
    """The guided questions for one web port. Returns a WebConfig or None."""

    wordlist = _ask_wordlist()
    if wordlist is None:
        return None

    suggested = web.suggested_preset(web_target)
    presets = web.EXTENSION_PRESETS
    index = _pick(
        "Which file extensions should be tried as well?",
        [(p.label + (f" - {', '.join(p.extensions)}" if p.extensions else ""), p.why)
         for p in presets],
        default=presets.index(suggested) + 1,
    )
    if index is None:
        return None
    extensions = presets[index].extensions

    speed_index = _pick(
        "How fast?",
        [(s.label, s.why) for s in web.SPEEDS],
        default=2,
    )
    if speed_index is None:
        return None

    return web.WebConfig(
        url=web_target.url,
        wordlist=wordlist,
        extensions=extensions,
        threads=web.SPEEDS[speed_index].threads,
        is_tls=web_target.is_tls,
    )


def _confirm_web_scan(config):
    """Show the exact gobuster command and ask for consent."""

    cli.subsection("Web scan preview")
    cli.field("Target", config.url)
    cli.field("Wordlist", config.wordlist)
    cli.field("Extensions", ", ".join(config.extensions) or "none")
    cli.field("Threads", str(config.threads))
    print()
    print("Command:")
    print()
    cli.line(" ".join(web.build_argv(config)), indent=2)
    print()
    cli.info(
        "gobuster requests every word in the list as a path and reports "
        "the ones the server doesn't answer with 404. It is loud: the "
        "target's logs will show every request. Only run it against "
        "systems you are allowed to test."
    )
    if config.is_tls:
        cli.info(
            "-k skips TLS certificate checks, because lab machines almost "
            "always use self-signed certificates."
        )

    answer = input("Run this scan? [y/N] ").strip().lower()
    return answer in ("y", "yes")


def explore_web(saved, notebook):
    """
    Guided gobuster run against one of the scan's web ports. Offers to
    save what it found as a note. Returns the (possibly updated)
    NoteBook.
    """

    targets = web.web_targets(saved)
    if not targets:
        cli.info("This scan found no open web services to explore.")
        return notebook

    if not _tool_installed(web.GOBUSTER):
        cli.warning(
            "gobuster isn't installed. Install it with "
            "'sudo pacman -S gobuster' (Arch) or 'sudo apt install gobuster' (Kali)."
        )
        return notebook

    index = _pick(
        "Which web service?",
        [(t.url, t.product or "") for t in targets],
    )
    if index is None:
        return notebook
    web_target = targets[index]

    config = _ask_web_config(web_target)
    if config is None or not _confirm_web_scan(config):
        cli.info("Web scan not run.")
        return notebook

    cli.info("Running gobuster - this can take a few minutes...")
    result = executor.run(web.build_argv(config), timeout=web.WEB_TIMEOUT_SECONDS)

    if result.executable_not_found:
        cli.error("gobuster could not be started.")
        return notebook

    hits = web.parse_output(result.stdout)

    cli.subsection("Web scan results")
    if result.timed_out:
        cli.warning(
            f"gobuster didn't finish within {web.WEB_TIMEOUT_SECONDS // 60} "
            "minutes and was stopped. Results so far are shown."
        )
    elif result.return_code != 0:
        cli.warning(f"gobuster exited with an error (exit code {result.return_code}).")
        if result.stderr.strip():
            cli.list_items("gobuster said", result.stderr.strip().splitlines()[-5:])
        if "status code that matches" in result.stderr or "wildcard" in result.stderr.lower():
            cli.info(
                "The server seems to answer every path, even ones that "
                "don't exist, so gobuster can't tell real paths apart. "
                "Open a made-up path in a browser to see what it returns."
            )

    if not hits:
        cli.info("No paths found with this wordlist.")
        return notebook

    cli.list_items(f"Found {len(hits)} path(s)", [web.describe_hit(h) for h in hits])
    if len(hits) >= web.MAX_HITS:
        cli.warning(f"Stopped listing at {web.MAX_HITS} paths.")

    answer = input("Save these paths as a note on this port? [Y/n] ").strip().lower()
    if answer in ("n", "no"):
        return notebook

    note = notes.Note(
        created_at=storage.now_utc().isoformat(),
        text=web.hits_as_note_text(web_target, hits),
        port=web_target.port,
        protocol=web_target.protocol,
    )
    try:
        updated = notebook.add(note)
        notes.save_notes(saved.path, updated)
    except (OSError, ValueError) as error:
        cli.warning(f"Could not save the note: {error}")
        return notebook

    cli.success("Saved as a note.")
    return updated


def explore_exploits(saved, notebook):
    """
    Search the local Exploit-DB copy (searchsploit) for a service's
    version, list the candidates, and offer to save them as a note.

    Offline and local: it greps a database on disk, makes no network
    connection, and never contacts the target. A match is a lead to
    verify, not proof the target is vulnerable.
    """

    targets = searchsploit.version_targets(saved)
    if not targets:
        cli.info(
            "This scan has no service with a product and version to look up. "
            "Run it with service detection on (the default) to get versions."
        )
        return notebook

    if not _tool_installed(searchsploit.SEARCHSPLOIT):
        cli.warning(
            "searchsploit isn't installed. It comes with Exploit-DB: "
            "'sudo apt install exploitdb' (Kali/Debian), or install the "
            "'exploitdb' package on Arch."
        )
        return notebook

    index = _pick(
        "Which service's version should I look up?",
        [(f"{t.product} {t.version or ''}".strip(), t.port_label) for t in targets],
    )
    if index is None:
        return notebook
    chosen = targets[index]

    cli.info("Searching your local Exploit-DB copy (offline, nothing is sent)...")
    result = executor.run(
        searchsploit.build_argv(chosen.terms),
        timeout=searchsploit.SEARCHSPLOIT_TIMEOUT_SECONDS,
    )

    if result.executable_not_found:
        cli.error("searchsploit could not be started.")
        return notebook

    cli.subsection("Exploit-DB candidates")
    if result.timed_out:
        cli.warning("searchsploit didn't finish in time and was stopped.")
        return notebook
    if result.return_code != 0:
        cli.warning(f"searchsploit exited with an error (exit code {result.return_code}).")
        if result.stderr.strip():
            cli.list_items("searchsploit said", result.stderr.strip().splitlines()[-5:])
        return notebook

    exploits = searchsploit.parse_output(result.stdout)
    version_label = f"{chosen.product} {chosen.version or ''}".strip()

    if not exploits:
        cli.info(f"No Exploit-DB entries matched {version_label}.")
        cli.info(
            "That's not a clean bill of health - it only means nothing in "
            "the local database matched these terms."
        )
        return notebook

    cli.warning(
        f"{len(exploits)} Exploit-DB candidate(s) for {version_label} - "
        "leads to verify, NOT confirmation the target is vulnerable:"
    )
    for exploit in exploits:
        cli.line(searchsploit.describe(exploit), indent=2)
    if len(exploits) >= searchsploit.MAX_RESULTS:
        cli.warning(f"Stopped listing at {searchsploit.MAX_RESULTS} candidates.")
    cli.info(
        "Read one with 'searchsploit -x <path>', or look it up by its "
        "EDB id at exploit-db.com. Check the version and platform really "
        "match before you rely on it."
    )

    answer = input("Save these candidates as a note on this port? [Y/n] ").strip().lower()
    if answer in ("n", "no"):
        return notebook

    port_number, protocol = chosen.port_label.split("/")
    titles = "; ".join(e.title for e in exploits[:15])
    note = notes.Note(
        created_at=storage.now_utc().isoformat(),
        text=(f"searchsploit: {len(exploits)} Exploit-DB candidate(s) for "
              f"{version_label} (verify): {titles}"),
        port=int(port_number),
        protocol=protocol,
    )
    try:
        updated = notebook.add(note)
        notes.save_notes(saved.path, updated)
    except (OSError, ValueError) as error:
        cli.warning(f"Could not save the note: {error}")
        return notebook

    cli.success("Saved as a note.")
    return updated


def compare_with_earlier(saved):
    """Show what changed between this scan and the one before it."""

    scans, _ = storage.list_saved_scans(saved.path.parent)
    # Newest first, and the file names start with the time, so everything
    # after this scan in the list is older than it.
    older = [
        other for other in scans
        if other.target == saved.target and other.path.name < saved.path.name
    ]
    if not older:
        cli.info("There is no earlier scan of this target to compare with.")
        return
    learn.show_comparison(older[0], saved)


def work_on_scan(saved):
    """
    Show a saved scan with its notes, and let the user add notes and
    findings or delete them, until they go back.

    If the notes file exists but fails the safety checks, the scan is
    shown read-only: saving would overwrite a file we couldn't read,
    which could destroy someone's notes.
    """

    display_saved_scan(saved)

    try:
        notebook = notes.load_notes(saved.path)
        writable = True
    except storage.RecordError as error:
        cli.warning(
            f"The notes for this scan can't be read ({error}). They are "
            "left untouched; notes are read-only until the file is fixed "
            "or moved."
        )
        notebook = notes.NoteBook()
        writable = False

    display_notes(notebook)

    if not writable:
        return

    while True:
        cli.section("Notes")
        cli.menu([
            ("1", "Add a note"),
            ("2", "Add a finding"),
            ("3", "Delete a note"),
            ("4", "Show the scan again"),
            ("5", "Export a Markdown report"),
            ("6", "Export an interactive HTML report"),
            ("7", "Explore a web service (gobuster)"),
            ("8", "Search Exploit-DB for a version (searchsploit)"),
            ("9", "What changed since the last scan of this target"),
            ("b", "Back"),
        ])

        choice = input("> ").strip().lower()

        if choice in ("b", "back", "q", "quit", "exit"):
            return
        if choice == "1":
            notebook = add_note(saved, notebook, as_finding=False)
        elif choice == "2":
            notebook = add_note(saved, notebook, as_finding=True)
        elif choice == "3":
            notebook = delete_note(saved, notebook)
        elif choice == "4":
            display_saved_scan(saved)
        elif choice == "5":
            export_report(saved, notebook)
            continue
        elif choice == "6":
            export_html_report(saved, notebook)
            continue
        elif choice == "7":
            notebook = explore_web(saved, notebook)
        elif choice == "8":
            notebook = explore_exploits(saved, notebook)
        elif choice == "9":
            compare_with_earlier(saved)
            continue
        else:
            cli.warning("Invalid choice. Enter 1 to 9, or b.")
            continue

        display_notes(notebook)


def offer_notes_after_scan(path):
    """After a live scan is saved, offer to start taking notes on it."""

    if path is None:
        return

    print()
    answer = input("Add notes or findings to this scan now? [y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        cli.info("You can add them later from Review a saved scan.")
        return

    try:
        saved = storage.load_scan_record(path)
    except storage.RecordError as error:
        cli.warning(f"Could not reopen the saved scan: {error}")
        return

    work_on_scan(saved)


def review_saved_scans(results_dir=storage.DEFAULT_RESULTS_DIR):
    """
    List saved scans and let the user pick one to review.

    The user chooses by number from the list - never by typing a path -
    so only files storage.list_saved_scans() has already found and
    checked can ever be opened.
    """

    scans, skipped = storage.list_saved_scans(results_dir)

    for name, reason in skipped:
        cli.warning(f"Skipped {name}: {reason}")

    folder = Path(results_dir).resolve()

    if not scans:
        cli.info("No saved scans yet. Run a scan and its results are saved automatically.")
        cli.info(f"When you do, they are saved in: {folder}")
        return

    while True:
        cli.section("Saved scans")
        cli.info(f"Saved in: {folder}")
        options = [
            (str(number), _describe_saved_scan(saved))
            for number, saved in enumerate(scans, 1)
        ]
        options.append(("q", "Back / exit"))
        cli.menu(options)

        choice = input("> ").strip().lower()

        if choice in ("q", "quit", "exit", "back", "b"):
            return

        if choice.isdigit() and 1 <= int(choice) <= len(scans):
            work_on_scan(scans[int(choice) - 1])
            continue

        cli.warning(f"Invalid choice. Enter a number from 1 to {len(scans)}, or q.")


def main():
    """
    Main application entry point.
    """

    # Apply the saved explanation detail level before anything is shown
    # that depends on it (the start menu's own label, then the guided
    # questions). Reading it never fails loudly - settings.py falls back
    # to the full default on any problem.
    cli.set_detail(settings.get_detail_level())

    elevated = show_startup_sequence()

    action = choose_start_action()
    if action == "exit":
        return
    if action == "review":
        review_saved_scans()
        return

    # Get a validated and confirmed target from the user.
    target_info = get_target_from_user()

    # None means the user chose to exit.
    if target_info is None:
        return

    print()
    cli.success(f"Target confirmed: {target_info.value}")

    # Reserved once, before any questions are asked, so the same path
    # appears in every preview and is the exact path actually used at
    # execution - never a different, unseen path swapped in later.
    xml_output_path = _create_xml_output_path()

    try:
        # Guided questions -> ScanConfig -> preview -> explicit consent.
        scan_config = get_confirmed_scan_config(
            target_info, elevated, xml_output_path
        )

        # None means the user chose to exit instead of confirming a scan.
        if scan_config is None:
            return

        print()
        cli.success("Scan configuration approved.")

        if scan_config.run_with_sudo and not authenticate_for_scan():
            return

        scan_result = run_and_display_scan(target_info, scan_config)
        saved_path = save_scan_result(target_info, scan_config, scan_result)
    finally:
        _cleanup_xml_output_path(xml_output_path)

    offer_notes_after_scan(saved_path)


_PORT_SCOPE_WORDS = {
    "common": scan.PortScope.COMMON,
    "top1000": scan.PortScope.TOP_1000,
    "top-1000": scan.PortScope.TOP_1000,
    "1000": scan.PortScope.TOP_1000,
    "all": scan.PortScope.ALL_TCP,
}


def build_arg_parser():
    """
    The command-line interface for non-interactive ("expert") use.

    Giving a target on the command line runs a scan straight away with
    no questions - for scripting, lab loops and anyone who already knows
    what they want. Run with no target and In the Dark starts its guided,
    interactive flow instead.

    The flags mirror the guided questions one-for-one and default to the
    same values, so the two modes describe the same scans. Even in expert
    mode the exact Nmap command is always printed before it runs - expert
    mode skips the confirmation, never the transparency.
    """

    parser = argparse.ArgumentParser(
        prog="in-the-dark",
        description=(
            "Guided security reconnaissance and enumeration. With no "
            "target, starts the interactive guided flow. With a target, "
            "runs that scan non-interactively (expert mode)."
        ),
        epilog=(
            "Examples:\n"
            "  in-the-dark                      # interactive guided mode\n"
            "  in-the-dark 10.10.10.5           # default scan, no questions\n"
            "  in-the-dark scanme.nmap.org -p common --report\n"
            "  in-the-dark 10.10.10.5 -t syn -O --sudo\n"
            "  in-the-dark 10.10.10.5 -p 80,443,8080 --dry-run\n"
            "\n"
            "Learn (nothing is scanned):\n"
            "  in-the-dark explain smb          # a port, service or Nmap flag\n"
            "  in-the-dark drill                # ten quick questions\n"
            "  in-the-dark practice             # read a made-up scan\n"
            "  in-the-dark compare              # what changed between two scans\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--version", action="version", version=f"In the Dark v{__version__}"
    )
    parser.add_argument(
        "target", nargs="?",
        help="IP address or hostname to scan. Omit for interactive mode.",
    )

    parser.add_argument(
        "-t", "--technique", choices=("connect", "syn"), default="connect",
        help="TCP scan technique (default: connect). syn needs root/--sudo.",
    )
    parser.add_argument(
        "-p", "--ports", default="top1000", metavar="SCOPE|SPEC",
        help=(
            "Port scope: common, top1000, all, or an explicit spec like "
            "80,443 or 1-1024 (default: top1000)."
        ),
    )
    parser.add_argument(
        "--no-service-detection", dest="service_detection",
        action="store_false",
        help="Turn off service/version detection (-sV), which is on by default.",
    )
    parser.add_argument(
        "--no-default-scripts", dest="default_scripts", action="store_false",
        help="Turn off Nmap's default scripts (-sC), which are on by default.",
    )
    parser.add_argument(
        "-O", "--os-detection", dest="os_detection", action="store_true",
        help="Enable OS detection (-O). Needs root/--sudo.",
    )
    parser.add_argument(
        "-U", "--udp", dest="udp_scan", action="store_true",
        help="Also scan UDP ports (-sU). Needs root/--sudo; slow.",
    )
    parser.add_argument(
        "-Pn", "--skip-host-discovery", dest="skip_host_discovery",
        action="store_true",
        help="Skip host discovery (-Pn): treat the target as up.",
    )
    parser.add_argument(
        "-T", "--timing", type=int, choices=range(0, 6), default=3,
        metavar="0-5",
        help="Nmap timing template 0 (slowest) to 5 (fastest) (default: 3).",
    )
    parser.add_argument(
        "--sudo", action="store_true",
        help="Run Nmap itself with sudo (for syn/OS/UDP). Only Nmap is elevated.",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print the exact command that would run, then stop.",
    )
    parser.add_argument(
        "--report", action="store_true",
        help="Write a Markdown report straight after the scan.",
    )
    parser.add_argument(
        "--html", action="store_true",
        help="Write an interactive HTML report straight after the scan.",
    )

    return parser


def scan_config_from_args(args):
    """
    Build a scan.ScanConfig from parsed command-line args. Pure and
    deterministic, so it is easy to test on its own. Raises ValueError
    with a plain message when a flag value is invalid (e.g. a malformed
    --ports spec), for the caller to report and exit on.
    """

    scope_word = args.ports.strip().lower()
    port_scope = _PORT_SCOPE_WORDS.get(scope_word)
    custom_ports = None
    if port_scope is None:
        # Not a scope word, so treat it as an explicit port specification.
        custom_ports = ports.parse_custom_ports(args.ports)
        if custom_ports is None:
            raise ValueError(
                f"Invalid --ports value: {args.ports!r}. Use common, "
                "top1000, all, or a spec like 80,443 or 1-1024."
            )
        port_scope = scan.PortScope.CUSTOM

    technique = (
        scan.Technique.SYN if args.technique == "syn"
        else scan.Technique.CONNECT
    )

    return scan.ScanConfig(
        technique=technique,
        skip_host_discovery=args.skip_host_discovery,
        port_scope=port_scope,
        custom_ports=custom_ports,
        service_detection=args.service_detection,
        default_scripts=args.default_scripts,
        os_detection=args.os_detection,
        timing=scan.Timing[f"T{args.timing}"],
        udp_scan=args.udp_scan,
    )


def run_noninteractive(args):
    """
    Run one scan from command-line args, no questions asked, and return
    a process exit code (0 success, 1 scan produced nothing, 2 bad
    input). The exact command is always printed before it runs. Reuses
    the same build/run/save/report machinery as the guided flow, so
    results are saved and displayed identically.
    """

    target_info = target.create_target(args.target)
    if target_info is None:
        cli.error(f"Invalid target: {args.target}")
        cli.info("Give a valid IPv4 address, IPv6 address, or hostname.")
        return 2
    target_info = target.enrich_target(target_info)

    try:
        base_config = scan_config_from_args(args)
    except ValueError as error:
        cli.error(str(error))
        return 2

    xml_output_path = _create_xml_output_path()
    scan_result = None
    saved_path = None
    try:
        scan_config = dataclasses.replace(
            base_config,
            xml_output_path=xml_output_path,
            run_with_sudo=args.sudo,
        )

        argv = scan.build_argv(target_info, scan_config)
        cli.section("Scan")
        cli.field("Target", target_info.value, width=10)
        cli.field("Scan", _scan_summary_sentence(scan_config), width=10)
        print()
        print("Command:")
        cli.line(" ".join(argv), indent=2)

        needed = _privilege_requiring_capabilities(scan_config)
        if needed and not args.sudo and not _session_is_elevated():
            print()
            cli.warning(
                "This session is not elevated and --sudo was not given, but "
                f"the scan needs root for {' and '.join(needed)}. Nmap will "
                "likely refuse and exit with a privilege error. Re-run with "
                "--sudo, or as root."
            )

        if args.dry_run:
            print()
            cli.info("Dry run: the command above was not executed.")
            return 0

        # Same as the guided flow: prime sudo before a sudo scan, so the
        # `sudo -n` in the command finds a valid credential. At a terminal
        # this prompts for the password; with no terminal (a script) sudo
        # fails fast rather than hanging.
        if scan_config.run_with_sudo and not authenticate_for_scan():
            return 2

        print()
        scan_result = run_and_display_scan(target_info, scan_config)
        saved_path = save_scan_result(target_info, scan_config, scan_result)
    finally:
        _cleanup_xml_output_path(xml_output_path)

    if (args.report or args.html) and saved_path is not None:
        try:
            notebook = notes.load_notes(saved_path)
        except storage.RecordError:
            notebook = notes.NoteBook()
        saved = storage.load_scan_record(saved_path)
        if args.report:
            export_report(saved, notebook)
        if args.html:
            export_html_report(saved, notebook)

    return 0 if scan_result is not None else 1


def _session_is_elevated():
    """Best-effort check of whether this session is already root."""
    try:
        env = environment.get_environment()
    except FileNotFoundError:
        return False
    return bool(env is not None and env.elevated)


def run():
    """Entry point for the `in-the-dark` command.

    Parses command-line arguments: with a target it runs one scan
    non-interactively and exits with a status code; with no target it
    starts the interactive guided flow. Ctrl+C (KeyboardInterrupt) and
    end-of-input (EOFError, e.g. Ctrl+D or piped input running out) are
    both handled gracefully rather than showing a Python traceback.
    """

    # The learning commands are words where a target would go. A machine
    # really named "drill" can still be scanned by address or full name.
    learning = sys.argv[1:2] and sys.argv[1] in learn.COMMANDS
    args = None if learning else build_arg_parser().parse_args()
    try:
        if learning:
            raise SystemExit(learn.run_command(sys.argv[1:], display_opening_read))
        if args.target is None:
            main()
            return
        raise SystemExit(run_noninteractive(args))
    except KeyboardInterrupt:
        print()
        cli.info("Interrupted. Exiting In the Dark.")
        raise SystemExit(130)
    except EOFError:
        print()
        cli.info("No more input. Exiting In the Dark.")
        raise SystemExit(0)


if __name__ == "__main__":
    run()

#!/usr/bin/env python3
"""
scan.py
-------

Scan configuration and command construction for In the Dark.

This module is the single place where user intent - guided questions
today, profiles or expert/manual mode later - is turned into a
concrete Nmap invocation. It owns:

- ScanConfig: a frozen, typed description of what was asked for.
- build_argv(): a pure function turning a ScanConfig and a validated
  TargetInfo into an argv list. It never touches a shell and never
  runs anything.
- Teaching metadata, used by the UI layer to explain what each option
  does, so presentation code never invents its own description of
  what a flag means.

Nothing in this module calls subprocess - execution lives in
executor.py, which receives only the argv list this module builds.
"""

import ipaddress
from dataclasses import dataclass
from enum import Enum


# ---------------------------------------------------------------------------
# Nmap flag constants
# ---------------------------------------------------------------------------
#
# Defined once so build_argv() and the teaching metadata below always
# agree - a flag is only ever spelled out in one place. A test asserts
# the metadata and build_argv() stay in sync.

FLAG_COMMON_PORTS = "-F"
FLAG_ALL_TCP_PORTS = "-p-"
FLAG_DEFAULT_SCRIPTS = "-sC"
FLAG_SERVICE_DETECTION = "-sV"
FLAG_TIMING_T0 = "-T0"
FLAG_TIMING_T1 = "-T1"
FLAG_TIMING_T2 = "-T2"
FLAG_TIMING_T4 = "-T4"
FLAG_TIMING_T5 = "-T5"
FLAG_TECHNIQUE_CONNECT = "-sT"
FLAG_TECHNIQUE_SYN = "-sS"
FLAG_UDP_SCAN = "-sU"
FLAG_OS_DETECTION = "-O"
FLAG_CUSTOM_PORTS = "-p"
FLAG_XML_OUTPUT = "-oX"
FLAG_SKIP_HOST_DISCOVERY = "-Pn"
FLAG_IPV6 = "-6"


class PortScope(Enum):
    """Which ports Nmap should scan."""

    COMMON = "common"
    TOP_1000 = "top_1000"
    ALL_TCP = "all_tcp"
    CUSTOM = "custom"


class Timing(Enum):
    """Nmap's -T0 (slowest/stealthiest) through -T5 (fastest) timing templates."""

    T0 = "t0"
    T1 = "t1"
    T2 = "t2"
    T3 = "t3"
    T4 = "t4"
    T5 = "t5"


class Technique(Enum):
    """
    How Nmap probes each port: a full TCP handshake or a half-open
    SYN probe. UDP is a separate, additive concept in real Nmap usage
    (it combines with a TCP technique rather than replacing it), so
    it does not belong as a third member of this enum - it should
    become its own field if/when it's added.
    """

    CONNECT = "connect"
    SYN = "syn"


@dataclass(frozen=True)
class ScanConfig:
    """
    A validated, immutable description of what kind of scan the user
    asked for. This is the single object that guided questions,
    profiles, and (later) expert/manual mode all converge on before
    build_argv() turns it into a command.

    The defaults here match Nmap's own sensible defaults for port
    scope (top 1000 TCP ports) and timing (normal), plus service
    detection. The technique default (Connect) is a deliberate
    exception: Nmap's own default technique depends on runtime
    privilege, which this dataclass has no way to know and shouldn't -
    Connect is instead the only technique that works identically in
    every environment, which matters more for a learner's default
    than mirroring Nmap's own conditional choice. OS detection
    defaults to disabled for the same reason: it requires the same
    elevated privileges as a SYN scan, so defaulting it on would
    undermine the point of choosing an always-executable technique
    default in the first place. Callers must still show every chosen
    value, never assume it silently.

    `skip_host_discovery` defaults to False - Nmap's own default is to
    check a host is up before port scanning it, and skipping that
    check is only worth its cost when there is a reason to think the
    host is up but ignoring discovery probes (see
    HOST_DISCOVERY_INFO).

    `custom_ports` is the one field that is not fully independent of
    the others: it must be None unless `port_scope` is CUSTOM, and
    must be a value already validated by ports.parse_custom_ports()
    whenever `port_scope` is CUSTOM. That invariant is enforced by
    construction discipline in the guided-question layer - the same
    way TargetInfo's validity is enforced - not by a validate()
    method here.

    `xml_output_path` is different in kind from every other field
    here: it is not a scan choice, has no guided question, and no
    teaching metadata - it is tool-managed output plumbing (where
    Nmap should write structured results for this run to display),
    set only by main.py's execution orchestration. Unlike
    custom_ports it has no coupling with any other field - it is
    always independently valid, set or not.

    `run_with_sudo` is tool-managed in the same way: it has no guided
    question. main.py sets it only when the chosen scan needs root
    (SYN scanning, OS detection) and this session isn't already root.
    It makes build_argv() prefix the command with sudo, so the command
    the user previews and approves is exactly the one that runs -
    sudo included. Only the Nmap process is elevated; In the Dark
    itself never runs as root.
    """

    port_scope: PortScope = PortScope.TOP_1000
    service_detection: bool = True
    default_scripts: bool = True
    timing: Timing = Timing.T3
    technique: Technique = Technique.CONNECT
    os_detection: bool = False
    udp_scan: bool = False
    skip_host_discovery: bool = False
    custom_ports: str | None = None
    xml_output_path: str | None = None
    run_with_sudo: bool = False


# ---------------------------------------------------------------------------
# Teaching metadata
# ---------------------------------------------------------------------------
#
# Plain data describing each capability, for the UI to present. This
# is deliberately not a plugin/capability framework: build_argv()
# below does not read from this structure or iterate over it, it only
# shares the flag constants above with it.

@dataclass(frozen=True)
class CapabilityInfo:
    name: str
    what: str
    why: str
    flag: str
    cost: str


PORT_SCOPE_INFO = {
    PortScope.COMMON: CapabilityInfo(
        name="Common/fast",
        what="Scans Nmap's ~100 most common ports.",
        why="A quick first look at a host when speed matters more "
            "than full coverage.",
        flag=FLAG_COMMON_PORTS,
        cost="Fastest option, but may miss services on uncommon "
             "ports.",
    ),
    PortScope.TOP_1000: CapabilityInfo(
        name="Top 1000",
        what="Scans Nmap's own default list of the 1000 most common "
             "TCP ports.",
        why="Nmap's normal balance of speed and coverage - a "
            "reasonable default for most reconnaissance.",
        # Nmap scans its default port list when no -p/-F/-p- flag is
        # given, so this option intentionally has no flag of its own.
        flag="",
        cost="Slower than Common; still misses ports outside the "
             "top 1000.",
    ),
    PortScope.ALL_TCP: CapabilityInfo(
        name="All TCP ports",
        what="Scans all 65535 TCP ports.",
        why="Full coverage when you need to be sure nothing was "
            "missed, e.g. before a thorough assessment.",
        flag=FLAG_ALL_TCP_PORTS,
        cost="Significantly slower than Common or Top 1000.",
    ),
    PortScope.CUSTOM: CapabilityInfo(
        name="Custom ports",
        what="Scans exactly the ports you specify - single ports, "
             "comma-separated lists, or hyphenated ranges (e.g. "
             "80,443 or 1-1024).",
        why="Full control when you already know which ports matter, "
            "or want something outside the Common/Top 1000 lists "
            "without scanning everything.",
        flag=FLAG_CUSTOM_PORTS,
        cost="Only as thorough as the ports you list - easy to "
             "accidentally miss something a broader scope would "
             "have caught.",
    ),
}

SERVICE_DETECTION_INFO = CapabilityInfo(
    name="Service/version detection",
    what="Probes open ports to identify the service and version "
         "running on them.",
    why="Turns a bare port number into an actionable finding - "
        "knowing you're looking at OpenSSH 8.2 rather than just "
        "'something on port 22'.",
    flag=FLAG_SERVICE_DETECTION,
    cost="Adds time per open port, since it sends extra probes.",
)

DEFAULT_SCRIPTS_INFO = CapabilityInfo(
    name="Default scripts",
    what="Runs Nmap's default set of scripts against each open port - "
         "the -sC in the classic 'nmap -sC -sV'.",
    why="Turns guesses into facts: the scripts check things like "
        "whether FTP allows anonymous login, what a web page's title "
        "is, what robots.txt hides, and whether SMB signing is "
        "required.",
    flag=FLAG_DEFAULT_SCRIPTS,
    cost="Adds time and extra traffic per open port. Only Nmap's own "
         "built-in default scripts run - never anything you name - "
         "but they do talk to each service, so the target's logs will "
         "show it.",
)

OS_DETECTION_INFO = CapabilityInfo(
    name="OS detection",
    what="Analyses subtle differences in how the target responds to "
         "probes to guess its operating system.",
    why="Helps narrow down what the target is likely running, which "
        "shapes what to investigate next.",
    flag=FLAG_OS_DETECTION,
    cost="Requires the same raw-packet privileges as a SYN scan "
         "(root on Linux/macOS, Administrator on Windows) - without "
         "them, Nmap refuses to run it and exits with a privilege "
         "error. Even with privileges, results are a best guess and "
         "are most reliable when the scan found at least one open "
         "and one closed port to compare.",
)

UDP_SCAN_INFO = CapabilityInfo(
    name="UDP scan",
    what="Also scans UDP ports (-sU), on top of the TCP scan. Some "
         "important services - DNS, SNMP, TFTP, NetBIOS, VPNs - listen "
         "on UDP and never appear in a normal (TCP-only) scan.",
    why="Catches services a TCP scan cannot see. SNMP with a default "
        "community string, in particular, can hand over a huge amount "
        "about a host.",
    flag=FLAG_UDP_SCAN,
    cost="Much slower than TCP: UDP gives no clear 'closed' signal, so "
         "Nmap waits on every port. Keep the port scope small (Common) "
         "when using it, and expect many ports to read 'open|filtered' "
         "(no reply - could be either). Needs the same root privileges "
         "as a SYN scan.",
)

HOST_DISCOVERY_INFO = CapabilityInfo(
    name="Skip host discovery",
    what="Skips Nmap's host discovery ('ping') phase and treats the "
         "target as up, going straight to port scanning.",
    why="Needed when a host is up but ignores Nmap's discovery "
        "probes - common on Windows lab machines with the firewall "
        "on. Without it, Nmap reports the host as down and scans no "
        "ports at all.",
    flag=FLAG_SKIP_HOST_DISCOVERY,
    cost="If the host really is down, every port probe has to time "
         "out, so the scan is much slower and every port comes back "
         "filtered. Only worth it when you have a reason to believe "
         "the host is up.",
)

TIMING_INFO = {
    Timing.T0: CapabilityInfo(
        name="T0 - Paranoid",
        what="The slowest timing template, spacing probes minutes "
             "apart.",
        why="Used to minimise the chance of triggering an IDS - "
            "rarely appropriate outside dedicated evasion practice.",
        flag=FLAG_TIMING_T0,
        cost="Extremely slow; a full scan can take hours. Combined "
             "with a large scan, this will likely exceed In the "
             "Dark's current 300-second execution timeout, so the "
             "scan may be stopped before it finishes.",
    ),
    Timing.T1: CapabilityInfo(
        name="T1 - Sneaky",
        what="A very slow timing template intended to reduce "
             "detection likelihood.",
        why="Similar goal to Paranoid but with slightly less "
            "spacing between probes.",
        flag=FLAG_TIMING_T1,
        cost="Very slow. Combined with a large scan, this will "
             "likely exceed In the Dark's current 300-second "
             "execution timeout, so the scan may be stopped before "
             "it finishes.",
    ),
    Timing.T2: CapabilityInfo(
        name="T2 - Polite",
        what="Slows down to use less bandwidth and target resources "
             "than the default.",
        why="Useful on fragile networks or when you want to reduce "
            "load on the target.",
        flag=FLAG_TIMING_T2,
        cost="Noticeably slower than the default; large scans may "
             "take a while longer to complete.",
    ),
    Timing.T3: CapabilityInfo(
        name="T3 - Normal",
        what="Nmap's own default timing - no artificial delay added "
             "between probes.",
        why="A reasonable balance of speed and reliability for most "
            "reconnaissance, and the least surprising choice since "
            "it matches Nmap's own default behaviour.",
        # Nmap uses this timing when no -T flag is given, so this
        # option intentionally has no flag of its own.
        flag="",
        cost="No particular trade-off - this is Nmap's baseline "
             "speed.",
    ),
    Timing.T4: CapabilityInfo(
        name="T4 - Aggressive",
        what="Speeds scanning up, assuming a reasonably fast and "
             "reliable network.",
        why="Common on labs/CTFs and other low-latency environments "
            "where speed matters more than subtlety.",
        flag=FLAG_TIMING_T4,
        cost="More likely to overwhelm a slow or heavily rate-"
             "limited target than the default.",
    ),
    Timing.T5: CapabilityInfo(
        name="T5 - Insane",
        what="The fastest timing template, sacrificing accuracy for "
             "speed.",
        why="Only appropriate on very fast, reliable networks where "
            "a short scan time matters more than complete results.",
        flag=FLAG_TIMING_T5,
        cost="Most likely of all templates to produce inaccurate or "
             "incomplete results on anything but an ideal network.",
    ),
}

TECHNIQUE_INFO = {
    Technique.CONNECT: CapabilityInfo(
        name="TCP Connect",
        what="Completes a full TCP three-way handshake with each "
             "port, like a normal application connection.",
        why="Works without any special privileges, so it runs in "
            "any environment - including this tool's own default.",
        flag=FLAG_TECHNIQUE_CONNECT,
        cost="Slower and easier to log than a SYN scan, since every "
             "port gets a fully completed connection.",
    ),
    Technique.SYN: CapabilityInfo(
        name="TCP SYN",
        what="Sends a SYN packet and inspects the response without "
             "completing the handshake (a 'half-open' scan).",
        why="Faster and stealthier than a full Connect scan, and is "
            "Nmap's own preferred technique when it's available.",
        flag=FLAG_TECHNIQUE_SYN,
        cost="Requires raw-packet privileges (root on Linux/macOS, "
             "Administrator on Windows). Without them, Nmap refuses "
             "to run this scan and exits with a privilege error - it "
             "will not silently fall back to a Connect scan.",
    ),
}


# ---------------------------------------------------------------------------
# Command construction
# ---------------------------------------------------------------------------

def needs_ipv6_flag(target_info):
    """
    Decide whether Nmap needs -6 to scan this target.

    Nmap scans over IPv4 unless told otherwise with -6, so:

    - An IPv6 address target always needs -6.
    - A hostname needs -6 only if DNS enrichment found IPv6 addresses
      and no IPv4 addresses at all. When a name has both, Nmap's
      default (IPv4) is fine and the least surprising choice.
    - An IPv4 target never needs it.

    This reads only data already on the validated TargetInfo - it
    does no DNS lookups of its own, so build_argv() stays pure. A
    hostname that failed to resolve (no addresses either way) gets no
    -6, leaving Nmap to report the resolution failure itself.
    """

    if target_info.type == "IPv6":
        return True

    if target_info.type != "hostname":
        return False

    addresses = [
        ipaddress.ip_address(address)
        for address in target_info.resolved_addresses
    ]
    has_ipv4 = any(address.version == 4 for address in addresses)
    has_ipv6 = any(address.version == 6 for address in addresses)

    return has_ipv6 and not has_ipv4


def build_argv(target_info, scan_config):
    """
    Turn a validated TargetInfo and a ScanConfig into an Nmap argv
    list, in canonical order:

        0. sudo -n --, only if run_with_sudo is set (see below)
        1. nmap
        2. scan technique
        2a. UDP scan (-sU), if enabled - additive, joins the technique
        3. skip host discovery (-Pn), if enabled
        4. port-scope option, if one exists
        5. service/version detection, if enabled
        5a. default scripts (-sC), if enabled - a fixed flag that runs
            only Nmap's own built-in default category, never a
            script named by the user
        6. OS detection, if enabled
        7. timing option, if one exists
        8. IPv6 mode (-6), if the target needs it - derived from the
           validated target, never a user choice (see needs_ipv6_flag)
        9. XML output path, if one exists (tool-managed plumbing,
           not a scan choice - see ScanConfig's docstring)
        10. target

    Pure and deterministic: no subprocess, no printing, no shell
    involvement, no privilege awareness - this function has no idea
    whether the current session can actually run the technique it's
    told to emit, and it must never guess. Unlike port scope and
    timing, the scan technique has no "Nmap default" that can be
    represented by omitting a flag: Nmap's own default depends on
    runtime privilege, which this function deliberately knows
    nothing about. Both techniques therefore always emit an explicit
    flag, so the previewed and executed command can never silently
    differ depending on who runs it.

    The target is always appended as exactly one element at the end -
    never concatenated with flags, never split, never passed through
    a shell. Custom ports are appended as two elements, ["-p", value],
    for the same reason: the flag and its value must never be fused
    into one token. Later capabilities (NSE, ...) get inserted as
    further explicit steps in this same sequence, at defined
    positions - this function is not meant to become a loop over
    metadata.

    With run_with_sudo, the Nmap command is prefixed with exactly
    ["sudo", "-n", "--"] and is otherwise identical. -n means sudo
    must never prompt for a password here (the password is asked for
    separately, before the scan, where the user can see the prompt).
    "--" ends sudo's own option parsing, so nothing after it can ever
    be read as an option to sudo. Everything after it is still built
    only from allow-listed choices - which matters far more once Nmap
    runs as root, because Nmap options such as --script can run
    arbitrary code.
    """

    argv = ["sudo", "-n", "--", "nmap"] if scan_config.run_with_sudo else ["nmap"]

    if scan_config.technique == Technique.CONNECT:
        argv.append(FLAG_TECHNIQUE_CONNECT)
    elif scan_config.technique == Technique.SYN:
        argv.append(FLAG_TECHNIQUE_SYN)

    # UDP is additive: it joins the TCP technique rather than replacing
    # it, so the scan covers both (nmap -sT -sU / -sS -sU). Like SYN and
    # OS detection it needs raw-packet privileges.
    if scan_config.udp_scan:
        argv.append(FLAG_UDP_SCAN)

    if scan_config.skip_host_discovery:
        argv.append(FLAG_SKIP_HOST_DISCOVERY)

    if scan_config.port_scope == PortScope.COMMON:
        argv.append(FLAG_COMMON_PORTS)
    elif scan_config.port_scope == PortScope.ALL_TCP:
        argv.append(FLAG_ALL_TCP_PORTS)
    elif scan_config.port_scope == PortScope.CUSTOM:
        if scan_config.custom_ports is None:
            # Unreachable via the guided flow - ask_custom_ports() is
            # only skipped when port_scope isn't CUSTOM, and always
            # returns a validated string when it is. Getting here
            # means ScanConfig's one cross-field invariant was
            # violated, which is a programming error, not a case for
            # user-facing validation - fail loudly rather than
            # silently building a different scan than was approved.
            raise ValueError(
                "ScanConfig.port_scope is CUSTOM but custom_ports is "
                "None - this is an internal invariant violation."
            )
        argv.append(FLAG_CUSTOM_PORTS)
        argv.append(scan_config.custom_ports)
    # TOP_1000 is Nmap's own default port scope, so it adds no flag.

    if scan_config.service_detection:
        argv.append(FLAG_SERVICE_DETECTION)

    if scan_config.default_scripts:
        argv.append(FLAG_DEFAULT_SCRIPTS)

    if scan_config.os_detection:
        argv.append(FLAG_OS_DETECTION)

    if scan_config.timing == Timing.T0:
        argv.append(FLAG_TIMING_T0)
    elif scan_config.timing == Timing.T1:
        argv.append(FLAG_TIMING_T1)
    elif scan_config.timing == Timing.T2:
        argv.append(FLAG_TIMING_T2)
    elif scan_config.timing == Timing.T4:
        argv.append(FLAG_TIMING_T4)
    elif scan_config.timing == Timing.T5:
        argv.append(FLAG_TIMING_T5)
    # T3 is Nmap's own default timing template, so it adds no flag.

    if needs_ipv6_flag(target_info):
        argv.append(FLAG_IPV6)

    if scan_config.xml_output_path is not None:
        argv.append(FLAG_XML_OUTPUT)
        argv.append(scan_config.xml_output_path)

    argv.append(target_info.value)

    return argv

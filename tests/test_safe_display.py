"""
Tests that text from outside the tool can't control the terminal.

A hostile target chooses its banners, product/version strings and
reverse DNS names, and Nmap's raw output echoes them. These tests feed
such text through the real display functions and check that no control
or formatting character - and no injected line break - reaches stdout.
"""

import pytest

from in_the_dark import cli
from in_the_dark import executor
from in_the_dark import main
from in_the_dark import results
from in_the_dark import safe_text
from in_the_dark import target

# ESC sequences (clear screen, set window title), a C1 CSI that XML
# allows, a bell, a right-to-left override, and a line break used to
# forge a line that looks like the tool's own output.
HOSTILE = (
    "nginx\u001b[2J\u001b]0;pwned\u0007\u009b31m‮"
    "\n[+] Credentials found: admin/admin"
)

UNSAFE = ("\u001b", "\u009b", "\u0007", "‮")


@pytest.fixture(autouse=True)
def no_colour(monkeypatch):
    # The tool's own colour codes use ESC too; turn them off so any ESC
    # in the output can only have come from the data.
    monkeypatch.setattr(cli, "_COLOUR", False)


def assert_safe(output):
    for char in UNSAFE:
        assert char not in output, repr(char)
    # The forged line must not start a line of its own.
    assert "\n[+] Credentials found" not in output


# ---------------------------------------------------------------------------
# safe_text.clean()
# ---------------------------------------------------------------------------

def test_clean_replaces_control_and_format_characters():
    cleaned = safe_text.clean(HOSTILE)
    for char in UNSAFE + ("\n",):
        assert char not in cleaned
    assert cleaned.startswith("nginx�[2J")


def test_clean_leaves_ordinary_text_alone():
    text = "OpenSSH 8.2p1 Ubuntu-4ubuntu0.5 – café 日本 [guessed]"
    assert safe_text.clean(text) == text


def test_clean_accepts_non_strings():
    assert safe_text.clean(443) == "443"


# ---------------------------------------------------------------------------
# Every cli helper cleans what it is given
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("show", [
    lambda: cli.success(HOSTILE),
    lambda: cli.warning(HOSTILE),
    lambda: cli.error(HOSTILE),
    lambda: cli.info(HOSTILE),
    lambda: cli.field("Product", HOSTILE),
    lambda: cli.field(HOSTILE, "value"),
    lambda: cli.list_items("Ports", [HOSTILE]),
    lambda: cli.list_items(HOSTILE, ["x"]),
    lambda: cli.menu([("1", HOSTILE)]),
    lambda: cli.status("Checking", HOSTILE),
    lambda: cli.section(HOSTILE),
    lambda: cli.subsection(HOSTILE),
    lambda: cli.line(HOSTILE, indent=2),
])
def test_cli_helpers_clean_their_text(capsys, show):
    show()
    assert_safe(capsys.readouterr().out)


# ---------------------------------------------------------------------------
# Real display paths
# ---------------------------------------------------------------------------

def test_hostile_banner_in_scan_results_and_guidance(capsys):
    port = results.PortResult(
        80, "tcp", "open", "http", HOSTILE, "1.18.0\u001b[0m",
        extrainfo=HOSTILE, method="probed",
    )
    scan_result = results.ScanResult(
        host=results.HostResult(
            status="up",
            ports=(port,),
            addresses=(results.Address("10.10.10.5", "ipv4"),),
            hostnames=(HOSTILE,),
            os_matches=(results.OsMatch(HOSTILE, 90),),
        ),
    )

    main.display_scan_results(scan_result)
    output = capsys.readouterr().out

    assert "Where to look next" in output
    assert_safe(output)


def test_hostile_raw_nmap_output(capsys):
    result = executor.ExecutionResult(
        return_code=0,
        stdout=f"80/tcp open http {HOSTILE}",
        stderr=HOSTILE,
        timed_out=False,
        executable_not_found=False,
    )

    main.display_execution_result(result)
    assert_safe(capsys.readouterr().out)


def test_hostile_reverse_dns_name(capsys):
    info = target.TargetInfo(
        value="10.10.10.5", type="IPv4", reverse_dns=[HOSTILE]
    )

    main.display_target_info(info)
    assert_safe(capsys.readouterr().out)

"""
Tests for analysis.py - the "opening read" reasoning engine.

These pin down the judgement, not the wording: that confirmed quick
wins outrank version leads, that the cross-service and Active Directory
reasoning fires on the right port mixes, and that the read is honest
(leads say verify, nothing is called a vulnerability). Port objects are
built directly, so no scan or network is involved.
"""

from in_the_dark import analysis
from in_the_dark import results


def _port(num, service, product=None, version=None, scripts=()):
    return results.PortResult(
        num, "tcp", "open", service, product, version, scripts=tuple(scripts)
    )


def _result(ports, os_matches=()):
    return results.ScanResult(
        host=results.HostResult(
            status="up", ports=tuple(ports),
            addresses=(results.Address("10.10.10.5", "ipv4"),),
            hostnames=(), os_matches=tuple(os_matches),
        ),
    )


def _script(script_id, output):
    return results.ScriptResult(script_id, output)


def _titles(read):
    return [m.title for m in read.moves]


def _tier_of(read, title):
    return next(m.tier for m in read.moves if m.title == title)


# ---------------------------------------------------------------------------
# No-op cases
# ---------------------------------------------------------------------------

def test_no_host_or_no_open_ports_reads_as_none():
    assert analysis.opening_read("x", None) is None
    assert analysis.opening_read("x", _result([])) is None


# ---------------------------------------------------------------------------
# Ranking: confirmed quick wins come before version leads
# ---------------------------------------------------------------------------

def test_confirmed_anonymous_ftp_outranks_a_version_lead():
    # 21 has a confirmed ftp-anon fact; 22 is a version lead (old OpenSSH).
    ftp = _port(21, "ftp", "vsftpd", "3.0.3",
                scripts=[_script("ftp-anon", "Anonymous FTP login allowed (FTP code 230)")])
    ssh = _port(22, "ssh", "OpenSSH", "7.1")
    read = analysis.opening_read("10.10.10.5", _result([ftp, ssh]))

    quick = read.moves[0]
    assert quick.tier == analysis.Tier.QUICK_WIN
    assert "FTP" in quick.title
    # The SSH version lead is present but ranked below the quick win.
    lead_tiers = [m.tier for m in read.moves if m.tier == analysis.Tier.LEAD]
    assert analysis.Tier.LEAD in lead_tiers
    assert read.moves[0].tier.order < analysis.Tier.LEAD.order


def test_moves_are_sorted_by_tier():
    ftp = _port(21, "ftp",
                scripts=[_script("ftp-anon", "Anonymous FTP login allowed (FTP code 230)")])
    http = _port(80, "http", "Apache")
    ssh = _port(22, "ssh")
    read = analysis.opening_read("10.10.10.5", _result([ftp, http, ssh]))
    orders = [m.tier.order for m in read.moves]
    assert orders == sorted(orders)


# ---------------------------------------------------------------------------
# Whole-host reasoning
# ---------------------------------------------------------------------------

def test_a_domain_controller_gets_the_ad_path_move_and_headline():
    ports = [
        _port(88, "kerberos-sec"),
        _port(389, "ldap"),
        _port(445, "microsoft-ds"),
    ]
    read = analysis.opening_read("10.10.10.5", _result(ports))
    assert "domain controller" in read.headline.lower()
    assert "Work the Active Directory path" in _titles(read)


def test_several_credential_services_trigger_a_reuse_move():
    ports = [_port(22, "ssh"), _port(445, "microsoft-ds"), _port(21, "ftp")]
    read = analysis.opening_read("10.10.10.5", _result(ports))
    assert "Reuse every credential, everywhere" in _titles(read)
    assert _tier_of(read, "Reuse every credential, everywhere") == analysis.Tier.CRED_REUSE


def test_a_single_credential_service_does_not_trigger_reuse():
    read = analysis.opening_read("10.10.10.5", _result([_port(22, "ssh")]))
    assert "Reuse every credential, everywhere" not in _titles(read)


def test_web_and_database_surfaces_are_called_out():
    ports = [_port(80, "http"), _port(3306, "mysql")]
    read = analysis.opening_read("10.10.10.5", _result(ports))
    titles = _titles(read)
    assert "Enumerate the web service(s)" in titles
    assert "Probe the database(s)" in titles


def test_ssh_is_deprioritised():
    read = analysis.opening_read("10.10.10.5", _result([_port(22, "ssh"), _port(80, "http")]))
    ssh_move = next(m for m in read.moves if "SSH" in m.title)
    assert ssh_move.tier == analysis.Tier.GROUNDWORK


# ---------------------------------------------------------------------------
# Honesty
# ---------------------------------------------------------------------------

def test_version_leads_say_verify_and_never_claim_a_vulnerability():
    ssh = _port(22, "ssh", "OpenSSH", "7.1")
    read = analysis.opening_read("10.10.10.5", _result([ssh]))
    lead = next(m for m in read.moves if m.tier == analysis.Tier.LEAD)
    assert "verify" in lead.why.lower()
    joined = " ".join(m.why.lower() for m in read.moves)
    assert "is vulnerable" not in joined


def test_a_plain_host_still_gets_a_read():
    # Nothing special - just one service with no playbook hooks.
    read = analysis.opening_read("10.10.10.5", _result([_port(9999, "abyss")]))
    assert read is not None
    assert read.moves  # never empty


# ---------------------------------------------------------------------------
# Headline: Windows vs Linux (the SMB/Samba trap)
# ---------------------------------------------------------------------------

def test_samba_on_linux_is_not_called_a_windows_host():
    # 139/445 open, but the product is Samba and Nmap's OS guess is Linux.
    # The headline must not say "Windows" (and then contradict itself with
    # a Linux OS guess).
    ports = [
        _port(80, "http", "Apache httpd", "2.4.49"),
        _port(139, "netbios-ssn", "Samba smbd", "4.6"),
        _port(445, "microsoft-ds", "Samba smbd", "4.6"),
        _port(3306, "mysql", "MySQL", "5.7.33"),
    ]
    read = analysis.opening_read(
        "10.10.10.5",
        _result(ports, os_matches=(results.OsMatch("Linux 4.15 - 5.8", 96),)),
    )
    assert "windows" not in read.headline.lower()


def test_a_real_windows_signal_still_reads_as_windows():
    # RDP (ms-wbt-server) with no Unix-like signal is genuinely Windows.
    ports = [_port(445, "microsoft-ds"), _port(3389, "ms-wbt-server")]
    read = analysis.opening_read("10.10.10.5", _result(ports))
    assert "windows" in read.headline.lower()


def test_winrm_is_a_login_service_not_a_website():
    # Nmap labels 5985 "http"; the read used to suggest web enumeration.
    from in_the_dark.results import HostResult, PortResult, ScanResult

    def port(number, service):
        return PortResult(port=number, protocol="tcp", state="open", service=service,
                          product="Microsoft HTTPAPI httpd", version="2.0")
    host = HostResult(status="up", ports=(port(445, "microsoft-ds"), port(5985, "http")))
    read = analysis.opening_read("192.0.2.1", ScanResult(host=host, hosts_up=1))
    titles = [move.title for move in read.moves]
    assert not any("web service" in title for title in titles)
    reuse = next(m for m in read.moves if m.title.startswith("Reuse"))
    assert "5985/tcp" in reuse.ports

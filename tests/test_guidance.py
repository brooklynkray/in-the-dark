"""
Tests for guidance.py - the "where to look next" producers.

These pin down the two things that make the guidance trustworthy:
it reacts to what Nmap actually observed (confirmed vs guessed, version
present or not, TLS or not, the port number), and it never claims more
certainty than that evidence supports.
"""

import pytest

from in_the_dark import guidance
from in_the_dark import results


TARGET = "10.10.10.5"


def _port(**overrides):
    fields = dict(
        port=80,
        protocol="tcp",
        state="open",
        service="http",
        product=None,
        version=None,
    )
    fields.update(overrides)
    return results.PortResult(**fields)


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def test_a_closed_port_gets_no_guidance():
    assert guidance.guidance_for(TARGET, _port(state="closed")) is None


def test_an_unhandled_service_falls_back_to_generic_guidance():
    # ident has no producer of its own, so it must hit the fallback.
    advice = guidance.guidance_for(TARGET, _port(service="ident", port=113))
    assert advice is not None
    assert "ident" in advice.what
    # A probed TCP service gets a plain banner grab, nothing riskier.
    assert [c.command for c in advice.commands] == ["nc -nv 10.10.10.5 113"]


def test_generic_guidance_suggests_no_command_for_a_guessed_service():
    advice = guidance.guidance_for(
        TARGET, _port(service="ident", port=113, method="table")
    )
    assert advice.commands == ()


def test_generic_guidance_suggests_no_tcp_command_for_udp():
    advice = guidance.guidance_for(
        TARGET, _port(service="echo", port=7, protocol="udp", method="probed")
    )
    assert advice.commands == ()


def test_generic_only_asks_for_service_detection_when_the_name_was_guessed():
    guessed = guidance.guidance_for(
        TARGET, _port(service="ipp", port=631, method="table")
    )
    probed = guidance.guidance_for(
        TARGET,
        _port(service="ipp", port=631, method="probed",
              product="CUPS", version="2.4"),
    )
    assert "service/version detection" in guessed.checks[0]
    assert "service/version detection" not in probed.checks[0]
    assert "CUPS 2.4" in probed.checks[0]


def test_generic_asks_for_the_version_when_only_the_product_is_known():
    advice = guidance.guidance_for(
        TARGET,
        _port(service="ident", port=113, method="probed",
              product="Pidentd"),
    )
    assert advice.checks[0].startswith("Find the version")
    assert not any("searchsploit" in note for note in advice.notes)


def test_generic_with_no_product_asks_to_identify_it():
    advice = guidance.guidance_for(
        TARGET, _port(service="unknown", port=9999, method="probed")
    )
    assert advice.checks[0].startswith("Identify the product")


def test_http_proxy_alias_routes_to_the_http_producer():
    # A guessed "http-proxy" on 8080 must get web guidance, not generic.
    advice = guidance.guidance_for(TARGET, _port(service="http-proxy", port=8080))
    assert "web service" in advice.what


# ---------------------------------------------------------------------------
# HTTP producer
# ---------------------------------------------------------------------------

def test_confirmed_http_suggests_whatweb_and_gobuster_without_a_caution():
    advice = guidance.guidance_for(
        TARGET, _port(product="nginx", version="1.18.0", method="probed")
    )
    tools = [command.tool for command in advice.commands]
    assert "whatweb" in tools
    assert "gobuster" in tools
    assert advice.caution is None


def test_guessed_http_warns_to_confirm_before_trusting_it():
    advice = guidance.guidance_for(TARGET, _port(service="http", method="table"))
    assert advice.caution is not None
    assert "guessed from the port number" in advice.caution


def test_http_always_suggests_a_web_server_scan():
    advice = guidance.guidance_for(TARGET, _port(product="nginx", method="probed"))
    assert any(command.tool == "nikto" for command in advice.commands)


def test_wordpress_is_recognised_and_gets_wpscan():
    port = _port(
        product="Apache httpd", method="probed",
        scripts=(results.ScriptResult("http-generator", "WordPress 6.2"),),
    )
    advice = guidance.guidance_for(TARGET, port)
    assert any(command.tool == "wpscan" for command in advice.commands)
    assert any("WordPress" in check for check in advice.checks)
    # The suggested command is spelled correctly, not "Wordpress".
    assert not any("Wordpress" in check for check in advice.checks)
    # It hints at the file extension to add to a brute-force.
    assert any("-x php" in note for note in advice.notes)


def test_iis_is_flagged_as_a_windows_host():
    advice = guidance.guidance_for(
        TARGET, _port(product="Microsoft IIS httpd", version="10.0", method="probed")
    )
    assert any("Windows host" in note for note in advice.notes)


def test_plain_web_server_gets_no_cms_tool():
    advice = guidance.guidance_for(TARGET, _port(product="nginx", method="probed"))
    tools = [command.tool for command in advice.commands]
    assert "wpscan" not in tools and "droopescan" not in tools
    assert not any("looks like" in check for check in advice.checks)


def test_https_uses_the_https_scheme_and_suggests_reading_the_certificate():
    advice = guidance.guidance_for(
        TARGET, _port(port=443, tunnel="ssl", method="probed")
    )
    commands = " ".join(command.command for command in advice.commands)
    assert f"https://{TARGET}" in commands
    assert any(command.tool == "openssl" for command in advice.commands)
    assert any("certificate" in check for check in advice.checks)


def test_http_url_includes_a_non_default_port():
    advice = guidance.guidance_for(TARGET, _port(port=8080, method="probed"))
    commands = " ".join(command.command for command in advice.commands)
    assert f"http://{TARGET}:8080" in commands


def test_web_service_on_a_genuinely_unusual_port_is_flagged():
    # 3000 is not one of the common web ports, so it is worth a mention.
    advice = guidance.guidance_for(TARGET, _port(port=3000, method="probed"))
    assert any("unusual" in note for note in advice.notes)


def test_web_service_on_a_common_alt_port_is_not_flagged_as_unusual():
    # 8080 is a common alternate HTTP port; flagging it would be noise.
    for common in (80, 8080):
        advice = guidance.guidance_for(TARGET, _port(port=common, method="probed"))
        assert not any("unusual" in note for note in advice.notes)


# ---------------------------------------------------------------------------
# The searchsploit lead - a lead to verify, never a claimed vulnerability
# ---------------------------------------------------------------------------

def test_a_version_produces_a_searchsploit_lead_phrased_as_something_to_verify():
    advice = guidance.guidance_for(
        TARGET, _port(product="Apache httpd", version="2.4.41", method="probed")
    )
    lead = " ".join(advice.notes)
    assert "searchsploit Apache httpd 2.4.41" in lead
    assert "verify" in lead
    # It must never assert the target is vulnerable.
    assert "vulnerable" not in lead.lower()


def test_a_product_without_a_version_gives_no_searchsploit_lead():
    # "searchsploit PostgreSQL DB" would list every PostgreSQL exploit ever.
    advice = guidance.guidance_for(
        TARGET, _port(product="nginx", method="probed")
    )
    assert not any("searchsploit" in note for note in advice.notes)


def test_no_version_means_no_searchsploit_lead():
    advice = guidance.guidance_for(TARGET, _port(method="probed"))
    assert not any("searchsploit" in note for note in advice.notes)


# ---------------------------------------------------------------------------
# FTP / SMB / SSH / DNS producers
# ---------------------------------------------------------------------------

def test_ftp_suggests_an_anonymous_login_check():
    advice = guidance.guidance_for(TARGET, _port(service="ftp", port=21))
    assert "anonymous" in " ".join(advice.checks).lower()
    assert any(command.tool == "ftp" for command in advice.commands)


def test_ftp_offers_to_mirror_anonymously():
    advice = guidance.guidance_for(TARGET, _port(service="ftp", port=21))
    commands = " ".join(command.command for command in advice.commands)
    assert "curl ftp://" in commands
    assert "wget -m" in commands
    assert "anonymous:anonymous" in commands


def test_ftp_on_a_nonstandard_port_puts_the_port_in_the_commands():
    advice = guidance.guidance_for(TARGET, _port(service="ftp", port=2121))
    commands = " ".join(command.command for command in advice.commands)
    assert "ftp://" + TARGET + ":2121" in commands
    assert f"ftp {TARGET} 2121" in commands


def test_smb_service_names_all_route_to_smb_guidance():
    for name in ("microsoft-ds", "netbios-ssn", "smb"):
        advice = guidance.guidance_for(TARGET, _port(service=name, port=445))
        assert "SMB" in advice.what
        assert any(command.tool == "smbclient" for command in advice.commands)


def test_a_famous_version_gets_its_named_lead_first():
    entries = _scan_wide(
        _port(service="ftp", port=21, product="vsftpd", version="2.3.4", method="probed")
    )
    notes = entries[0].advice.notes
    assert any("CVE-2011-2523" in note for note in notes)
    # The named lead comes before the generic searchsploit lead.
    assert "CVE-2011-2523" in notes[0]


def test_a_patched_version_gets_no_named_lead():
    entries = _scan_wide(
        _port(service="ftp", port=21, product="vsftpd", version="3.0.3", method="probed")
    )
    assert not any("CVE-" in note for note in entries[0].advice.notes)


def test_smb_checks_share_access_not_just_existence():
    advice = guidance.guidance_for(TARGET, _port(service="microsoft-ds", port=445))
    tools = [command.tool for command in advice.commands]
    # smbmap shows read/write access; netexec reads OS/domain/signing.
    assert "smbmap" in tools and "netexec" in tools
    assert any("write" in check for check in advice.checks)


def test_ssh_advises_against_brute_forcing_first():
    advice = guidance.guidance_for(TARGET, _port(service="ssh", port=22))
    joined = " ".join(advice.checks).lower()
    assert "brute" in joined  # the point is to say: don't, not yet


def test_ssh_suggests_auditing_the_server():
    advice = guidance.guidance_for(TARGET, _port(service="ssh", port=22))
    tools = [command.tool for command in advice.commands]
    assert "ssh-audit" in tools and "ssh-keyscan" in tools


def test_ssh_on_a_nonstandard_port_passes_the_port_to_the_tools():
    advice = guidance.guidance_for(TARGET, _port(service="ssh", port=2222))
    commands = " ".join(command.command for command in advice.commands)
    assert "ssh-audit -p 2222" in commands
    assert "ssh-keyscan -p 2222" in commands


def test_dns_is_matched_on_nmaps_service_name_domain():
    # Nmap names the DNS service "domain", not "dns".
    advice = guidance.guidance_for(TARGET, _port(service="domain", port=53))
    assert "Domain Name System" in advice.what
    commands = " ".join(command.command for command in advice.commands)
    assert "axfr" in commands


def test_dns_against_an_ip_leaves_a_domain_placeholder():
    advice = guidance.guidance_for(TARGET, _port(service="domain", port=53))
    commands = " ".join(command.command for command in advice.commands)
    assert "<domain>" in commands
    assert any(command.tool == "dnsrecon" for command in advice.commands)


def test_dns_against_a_hostname_uses_it_as_the_zone():
    advice = guidance.guidance_for("dc.lab.thm", _port(service="domain", port=53))
    commands = " ".join(command.command for command in advice.commands)
    assert "dig axfr @dc.lab.thm dc.lab.thm" in commands
    assert "<domain>" not in commands


def test_every_new_producer_warns_when_the_service_was_guessed():
    for name, portnum in (("ftp", 21), ("microsoft-ds", 445), ("ssh", 22),
                          ("domain", 53)):
        advice = guidance.guidance_for(
            TARGET, _port(service=name, port=portnum, method="table")
        )
        assert advice.caution is not None
        assert "guessed from the port number" in advice.caution


# ---------------------------------------------------------------------------
# AJP and Ghostcat
# ---------------------------------------------------------------------------

def test_ajp_gets_its_own_guidance():
    advice = guidance.guidance_for(
        TARGET, _port(service="ajp13", port=8009, product="Apache Jserv", method="probed")
    )
    assert "AJP" in advice.what
    assert "Ghostcat" in advice.why
    assert any("ajp-methods" in c.command for c in advice.commands)
    assert "vulnerable" not in " ".join(advice.notes).lower()


@pytest.mark.parametrize("version, expected", [
    ("9.0.7", True), ("9.0.30", True), ("9.0.31", False), ("9.0.98", False),
    ("8.5.50", True), ("8.5.51", False), ("8.0.53", True),
    ("7.0.99", True), ("7.0.100", False),
    ("10.1.20", None), (None, None), ("", None), ("unknown", None),
])
def test_ghostcat_range(version, expected):
    assert guidance.ghostcat_range(version) is expected


def _scan_wide(*ports):
    return guidance.guidance_for_ports(TARGET, ports)


AJP = dict(service="ajp13", port=8009, product="Apache Jserv", method="probed")


def test_ajp_next_to_an_affected_tomcat_gets_a_lead_to_verify():
    entries = _scan_wide(
        _port(**AJP),
        _port(port=8080, product="Apache Tomcat", version="9.0.7", method="probed"),
    )
    lead = " ".join(entries[0].advice.notes)
    assert "Tomcat 9.0.7 on 8080/tcp is in the Ghostcat-affected range" in lead
    assert "not a confirmed vulnerability" in lead


def test_ajp_next_to_a_patched_tomcat_says_unlikely():
    entries = _scan_wide(
        _port(**AJP),
        _port(port=8080, product="Apache Tomcat", version="9.0.98", method="probed"),
    )
    assert "Ghostcat is unlikely" in " ".join(entries[0].advice.notes)


def test_ajp_without_tomcat_gets_no_lead():
    entries = _scan_wide(_port(**AJP))
    assert entries[0].advice.notes == ()


# ---------------------------------------------------------------------------
# SMB on two ports is one service
# ---------------------------------------------------------------------------

SMB_139 = dict(service="netbios-ssn", port=139, product="Samba smbd", version="4", method="probed")
SMB_445 = dict(service="netbios-ssn", port=445, product="Samba smbd", version="4", method="probed")


def test_smb_on_139_and_445_is_advised_once():
    entries = _scan_wide(_port(**SMB_139), _port(**SMB_445))
    assert entries[0].advice is not None and entries[0].same_as is None
    assert entries[1].advice is None and entries[1].same_as.port == 139


def test_web_ports_are_never_merged():
    entries = _scan_wide(_port(port=80), _port(port=8080))
    assert all(entry.advice is not None for entry in entries)


def test_closed_ports_are_skipped_scan_wide():
    entries = _scan_wide(_port(state="closed"), _port(port=8080))
    assert [entry.port.port for entry in entries] == [8080]


def test_display_points_the_second_smb_port_to_the_first(capsys):
    from in_the_dark import main
    main.display_guidance(TARGET, [_port(**SMB_139), _port(**SMB_445)])
    output = capsys.readouterr().out
    assert output.count("Windows file sharing") == 1
    assert "Same service as 139/tcp" in output


# ---------------------------------------------------------------------------
# One TLS certificate across several ports is listed once
# ---------------------------------------------------------------------------

def _tls_port(port, names, service="ssl/http"):
    san = ", ".join(f"DNS:{name}" for name in names)
    output = f"Subject: commonName={names[0]}\nSubject Alternative Name: {san}"
    return _port(
        port=port,
        service=service,
        method="probed",
        scripts=(results.ScriptResult("ssl-cert", output),),
    )


def test_same_tls_cert_on_several_ports_is_listed_once():
    entries = _scan_wide(
        _tls_port(993, ["mail.example.com", "example.com"]),
        _tls_port(995, ["mail.example.com", "example.com"]),
    )
    first = " ".join(f.text for f in entries[0].advice.facts)
    second = " ".join(f.text for f in entries[1].advice.facts)
    assert "names this host: mail.example.com" in first
    assert "Same TLS certificate as 993/tcp" in second
    # The long name list is not repeated on the later port.
    assert "mail.example.com" not in second


def test_a_different_tls_cert_is_still_listed_in_full():
    entries = _scan_wide(
        _tls_port(993, ["mail.example.com"]),
        _tls_port(3306, ["db.example.com"], service="mysql"),
    )
    second = " ".join(f.text for f in entries[1].advice.facts)
    assert "names this host: db.example.com" in second
    assert "Same TLS certificate" not in second


# ---------------------------------------------------------------------------
# "tcpwrapped" is explained, not treated as a product
# ---------------------------------------------------------------------------

def test_tcpwrapped_is_explained_not_treated_as_a_service():
    advice = guidance.guidance_for(
        TARGET, _port(service="tcpwrapped", port=465, method="table")
    )
    assert "Not a real service" in advice.what
    # It must not read like "the tcpwrapped service on port 465".
    assert "tcpwrapped service on port" not in advice.what
    assert any("openssl s_client" in c.command for c in advice.commands)


# ---------------------------------------------------------------------------
# Active Directory services
# ---------------------------------------------------------------------------

def test_kerberos_gets_its_own_playbook():
    advice = guidance.guidance_for(TARGET, _port(service="kerberos-sec", port=88, method="probed"))
    assert "Kerberos" in advice.what
    assert any("GetNPUsers.py" in c.command for c in advice.commands)
    assert any("GetUserSPNs.py" in c.command for c in advice.commands)
    # Never presented as a confirmed vulnerability.
    assert "vulnerable" not in (" ".join(advice.notes) + advice.why).lower()


def test_kerberos_suggests_username_enumeration_with_kerbrute():
    advice = guidance.guidance_for(TARGET, _port(service="kerberos-sec", port=88, method="probed"))
    assert any(c.tool == "kerbrute" for c in advice.commands)


def test_ldap_offers_anonymous_enumeration_with_netexec():
    advice = guidance.guidance_for(TARGET, _port(service="ldap", port=389, method="probed"))
    assert any(c.tool == "netexec" for c in advice.commands)


def test_winrm_validates_creds_before_a_shell():
    advice = guidance.guidance_for(TARGET, _port(service="wsman", port=5985, method="probed"))
    assert any(c.tool == "netexec" for c in advice.commands)
    assert any("evil-winrm" in c.command for c in advice.commands)


def test_ldap_anonymous_bind_playbook_uses_the_right_scheme():
    plain = guidance.guidance_for(TARGET, _port(service="ldap", port=389, method="probed"))
    assert any("ldap://" in c.command for c in plain.commands)
    secure = guidance.guidance_for(TARGET, _port(service="ldapssl", port=636, method="probed"))
    assert any("ldaps://" in c.command for c in secure.commands)


def test_ldap_on_636_is_treated_as_tls_even_if_named_ldap():
    advice = guidance.guidance_for(TARGET, _port(service="ldap", port=636, method="probed"))
    assert any("ldaps://" in c.command for c in advice.commands)


def test_winrm_by_service_name():
    advice = guidance.guidance_for(TARGET, _port(service="wsman", port=5985, method="probed"))
    assert "WinRM" in advice.what
    assert any("evil-winrm" in c.command for c in advice.commands)


def test_winrm_port_wins_even_when_nmap_says_http():
    # 5985 often shows as plain http; it must not get web guidance.
    advice = guidance.guidance_for(TARGET, _port(service="http", port=5985, product="Microsoft HTTPAPI httpd", method="probed"))
    assert "WinRM" in advice.what


def test_ordinary_http_is_still_web_guidance():
    advice = guidance.guidance_for(TARGET, _port(service="http", port=80, method="probed"))
    assert "WinRM" not in advice.what


def test_rdp_playbook_points_at_the_sc_ntlm_fact():
    advice = guidance.guidance_for(TARGET, _port(service="ms-wbt-server", port=3389, method="probed"))
    assert "Remote Desktop" in advice.what
    assert any("xfreerdp" in c.command for c in advice.commands)
    assert "rdp-ntlm-info" in " ".join(advice.notes)


def test_rdp_mentions_nla_and_bluekeep_as_a_lead():
    advice = guidance.guidance_for(TARGET, _port(service="ms-wbt-server", port=3389, method="probed"))
    joined = " ".join(advice.checks)
    assert "NLA" in joined
    assert "CVE-2019-0708" in joined
    # BlueKeep is a lead to verify, never asserted.
    assert "verify" in joined.lower() and "assume" in joined.lower()


def test_msrpc_null_session_playbook():
    advice = guidance.guidance_for(TARGET, _port(service="msrpc", port=135, method="probed"))
    assert "MSRPC" in advice.what
    assert any("rpcclient" in c.command for c in advice.commands)


# ---------------------------------------------------------------------------
# Domain-controller detection
# ---------------------------------------------------------------------------

def _dc_ports():
    return [
        _port(service="msrpc", port=135, method="probed"),
        _port(service="netbios-ssn", port=139, product="Samba", method="probed"),
        _port(service="kerberos-sec", port=88, method="probed"),
        _port(service="ldap", port=389, method="probed"),
        _port(service="microsoft-ds", port=445, method="probed"),
        _port(service="globalcat", port=3268, method="probed"),
    ]


def test_domain_controller_is_recognised():
    note = guidance.domain_controller_note(_dc_ports())
    assert note is not None
    assert "domain controller" in note.lower()
    assert "Kerberos (88)" in note
    assert "strong lead, not a certainty" in note


def test_a_lone_smb_box_is_not_called_a_domain_controller():
    ports = [
        _port(service="microsoft-ds", port=445, method="probed"),
        _port(service="netbios-ssn", port=139, method="probed"),
    ]
    assert guidance.domain_controller_note(ports) is None


def test_kerberos_alone_is_not_enough_for_the_dc_note():
    assert guidance.domain_controller_note([_port(service="kerberos-sec", port=88)]) is None


def test_closed_ad_ports_do_not_trigger_the_dc_note():
    ports = [
        _port(service="kerberos-sec", port=88, state="closed"),
        _port(service="ldap", port=389, state="closed"),
    ]
    assert guidance.domain_controller_note(ports) is None


# ---------------------------------------------------------------------------
# Databases, mail, and other common lab services
# ---------------------------------------------------------------------------

def _advice(service, port, **kw):
    return guidance.guidance_for(TARGET, _port(service=service, port=port, method="probed", **kw))


def test_mysql_playbook():
    advice = _advice("mysql", 3306)
    assert "MySQL" in advice.what
    assert any("mysql -h 10.10.10.5" in c.command for c in advice.commands)
    assert any("weak" in note.lower() or "reuse" in note.lower() for note in advice.notes)
    # Deeper: NSE enumeration and file-read via LOAD_FILE.
    assert any(c.tool == "nmap" and "mysql-info" in c.command for c in advice.commands)
    assert "LOAD_FILE" in " ".join(advice.checks)


def test_mssql_playbook_mentions_command_execution():
    advice = _advice("ms-sql-s", 1433)
    assert "SQL Server" in advice.what
    assert "xp_cmdshell" in " ".join(advice.checks)
    # Deeper: NetNTLM capture and NSE enumeration.
    assert "NetNTLM" in " ".join(advice.checks)
    assert any(c.tool == "nmap" and "ms-sql-info" in c.command for c in advice.commands)


def test_mssql_on_a_nonstandard_port_passes_it_to_the_client():
    advice = _advice("ms-sql-s", 14330)
    assert any("-port 14330" in c.command for c in advice.commands)


def test_postgresql_playbook():
    advice = _advice("postgresql", 5432)
    assert "PostgreSQL" in advice.what
    assert any("psql -h 10.10.10.5" in c.command for c in advice.commands)
    # Deeper: superuser command execution via COPY FROM PROGRAM.
    assert "FROM PROGRAM" in " ".join(advice.checks)


def test_smtp_playbook_is_about_username_enumeration():
    advice = _advice("smtp", 25)
    assert "SMTP" in advice.what
    assert "VRFY" in " ".join(advice.checks + tuple(c.purpose for c in advice.commands))


def test_smtp_also_tests_for_an_open_relay():
    advice = _advice("smtp", 25)
    assert "open relay" in " ".join(advice.checks).lower()
    assert any("smtp-open-relay" in c.command for c in advice.commands)


def test_pop3_and_imap_share_a_playbook_but_name_themselves():
    pop = _advice("pop3", 110)
    imap = _advice("imap", 143)
    assert "POP3" in pop.what
    assert "IMAP" in imap.what


def test_imaps_uses_a_tls_client():
    advice = _advice("imaps", 993)
    assert any("openssl s_client" in c.command for c in advice.commands)


def test_pop3_cleartext_uses_netcat():
    advice = _advice("pop3", 110)
    assert any(c.command.startswith("nc ") for c in advice.commands)


def test_telnet_playbook_warns_about_cleartext():
    advice = _advice("telnet", 23)
    assert "Telnet" in advice.what
    assert "clear text" in " ".join(advice.notes)


def test_vnc_playbook():
    advice = _advice("vnc", 5900)
    assert "VNC" in advice.what
    assert any("vncviewer" in c.command for c in advice.commands)


def test_rpcbind_playbook_points_at_nfs():
    advice = _advice("rpcbind", 111)
    assert "rpcbind" in advice.what
    assert any("showmount" in c.command for c in advice.commands)
    assert "mount -t nfs" in " ".join(advice.notes)


def test_finger_playbook_is_about_usernames():
    advice = _advice("finger", 79)
    assert "finger" in advice.what
    assert any("finger @10.10.10.5" in c.command for c in advice.commands)


def test_snmp_playbook_mentions_community_strings():
    advice = _advice("snmp", 161, protocol="udp")
    assert "SNMP" in advice.what
    assert "public" in " ".join(advice.checks)
    assert any("snmpwalk" in c.command for c in advice.commands)


def test_snmp_suggests_a_community_brute_and_formatted_enum():
    advice = _advice("snmp", 161, protocol="udp")
    tools = [c.tool for c in advice.commands]
    assert "onesixtyone" in tools and "snmp-check" in tools


def test_database_version_still_only_a_lead():
    advice = _advice("mysql", 3306, product="MySQL", version="5.7.30")
    joined = " ".join(advice.notes)
    assert "searchsploit" in joined
    assert "lead to verify" in joined
    assert "vulnerable" not in joined.lower()


def test_new_playbooks_carry_the_guessed_caution():
    advice = guidance.guidance_for(TARGET, _port(service="mysql", port=3306, method="table"))
    assert advice.caution is not None

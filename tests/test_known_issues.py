"""
Tests for known_issues.py - the curated, named version leads.

These pin down the two properties that keep this honest: it fires on the
famous version and names the CVE, and it stays quiet on anything it can't
be sure about (a near-miss version, a fuzzy range, a faked-looking value),
so it never produces a wrong lead. Every lead must say "verify", never
claim the target is vulnerable.
"""

import pytest

from in_the_dark import known_issues


@pytest.mark.parametrize("product, version, needle", [
    ("vsftpd", "2.3.4", "CVE-2011-2523"),
    ("ProFTPD", "1.3.5", "CVE-2015-3306"),
    ("Exim smtpd", "4.89", "CVE-2019-10149"),
    ("Exim smtpd", "4.87", "CVE-2019-10149"),
    ("Exim smtpd", "4.91", "CVE-2019-10149"),
    ("OpenSSH", "7.2", "CVE-2018-15473"),
    ("Samba smbd", "4.5.16", "CVE-2017-7494"),
    ("Apache httpd", "2.4.49", "CVE-2021-41773"),
    ("Apache httpd", "2.4.50", "CVE-2021-41773"),
    ("UnrealIRCd", "3.2.8.1", "CVE-2010-2075"),
    ("Drupal", "7.54", "CVE-2018-7600"),
    ("MiniServ httpd", "1.910", "CVE-2019-15107"),
    ("Microsoft IIS httpd", "6.0", "CVE-2017-7269"),
    ("Samba smbd", "3.0.20-Debian", "CVE-2007-2447"),
    ("HttpFileServer httpd", "2.3", "CVE-2014-6287"),
    ("HttpFileServer httpd", "2.3c", "CVE-2014-6287"),
    ("RealVNC", "4.1.1", "CVE-2006-2369"),
    ("OpenSMTPD", "6.6.1", "CVE-2020-7247"),
])
def test_famous_versions_get_a_named_lead(product, version, needle):
    lead = known_issues.lead_for(product, version)
    assert lead is not None
    assert needle in lead
    # Always a lead to verify, never a claim.
    assert "not a confirmed vulnerability" in lead
    assert "you are vulnerable" not in lead.lower()


@pytest.mark.parametrize("product, version", [
    ("vsftpd", "3.0.3"),       # patched release
    ("Exim smtpd", "4.86"),    # just below the range
    ("Exim smtpd", "4.92"),    # just above the range
    ("OpenSSH", "7.7"),        # the fix itself
    ("OpenSSH", "9.9"),        # modern
    ("Apache httpd", "2.4.52"),  # patched
    ("Samba smbd", "4.6.4"),   # just past the range
    ("Drupal", "7.58"),        # the Drupalgeddon2 fix
    ("MiniServ httpd", "1.930"),  # patched Webmin
    ("Microsoft IIS httpd", "10.0"),  # modern IIS
    ("Samba smbd", "3.0.28"),  # past the usermap range
    ("HttpFileServer httpd", "2.4"),  # not the 2.3 line
    ("RealVNC", "4.1.3"),      # patched RealVNC
    ("OpenSMTPD", "6.6.2"),    # the OpenSMTPD fix
])
def test_near_miss_versions_stay_quiet(product, version):
    assert known_issues.lead_for(product, version) is None


def test_a_cms_version_matches_from_the_generator_string():
    # Nmap reports the server as Apache, but http-generator names the CMS.
    lead = known_issues.lead_for("Apache httpd", None, generator="Drupal 7.54")
    assert lead is not None and "CVE-2018-7600" in lead
    # The patched CMS version via the generator stays quiet.
    assert known_issues.lead_for("Apache httpd", None, generator="Drupal 7.58") is None


def test_fuzzy_or_missing_versions_never_match():
    # Nmap sometimes reports a range it couldn't pin down.
    assert known_issues.lead_for("Samba smbd", "3.X - 4.X") is None
    assert known_issues.lead_for("vsftpd", None) is None
    assert known_issues.lead_for("vsftpd", "") is None
    assert known_issues.lead_for(None, "2.3.4") is None


def test_the_product_has_to_match_too():
    # The right version string on the wrong product is not a match.
    assert known_issues.lead_for("nginx", "2.3.4") is None

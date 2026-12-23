#!/usr/bin/env python3
"""
report.py
---------

Turning a saved scan and its notes into a Markdown report.

build_report() is pure: SavedScan + NoteBook in, Markdown text out, no
filesystem. write_report() is the only part that touches the disk.

The report mixes two kinds of text: our own headings, and text we don't
control - banners and product strings chosen by the target, and notes
typed by the tester. Every piece of the second kind goes through
md() (or code() for the command), so it can't:

- break a table (| and line breaks),
- start a heading, list, quote or code block,
- create a link, image or emphasis that wasn't intended,
- inject raw HTML (<script>, <img onerror=...>) into a Markdown
  viewer that renders it.

The report states plainly that ports and services come from Nmap and
that findings are the tester's own: it never upgrades a version match
into a confirmed vulnerability.
"""

import re
from datetime import datetime, timezone

from in_the_dark import fieldguide
from in_the_dark import guidance
from in_the_dark import notes
from in_the_dark import script_facts
from in_the_dark import storage
from in_the_dark.safe_text import clean
from in_the_dark.version import __version__

REPORT_SUFFIX = ".report.md"

# Characters that are Markdown syntax anywhere in a line. Line-start
# syntax (#, -, +, 1.) doesn't need escaping: untrusted text is only
# ever placed after a fixed prefix ("- ", "| ", "### "), never at the
# start of a line. Links need "[", so escaping brackets also defuses
# "(" ")" and "!". < > & become HTML entities instead.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~])")


def md(text):
    """Make untrusted text inert inside Markdown, including table cells."""

    text = clean(text)  # control characters and line breaks -> U+FFFD
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", text)


def code(parts):
    """
    A command as a fenced code block. Inside a fence Markdown is not
    parsed, so the only thing to get right is a fence longer than any
    run of backticks in the text.
    """

    text = clean(" ".join(parts))
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def code_block(text):
    """
    Multi-line untrusted text (script output) as a fenced block. Each
    line is cleaned on its own so the line breaks survive, and the
    fence is longer than any run of backticks inside.
    """

    text = "\n".join(clean(line) for line in text.split("\n"))
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def _format_time(iso_text):
    try:
        moment = datetime.fromisoformat(iso_text)
    except ValueError:
        return iso_text
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def _port_label(port):
    return f"{port.port}/{port.protocol}"


def _service_label(port):
    service = port.service or "unknown"
    if port.tunnel:
        service = f"{port.tunnel}/{service}"
    if port.method == "table":
        service += " (guessed)"
    return service


def _product_label(port):
    parts = [part for part in (port.product, port.version) if part]
    text = " ".join(parts)
    if port.extrainfo:
        extra = port.extrainfo
        # Nmap sometimes brackets extrainfo itself, e.g. "(Ubuntu)".
        if not (extra.startswith("(") and extra.endswith(")")):
            extra = f"({extra})"
        text = f"{text} {extra}" if text else port.extrainfo
    return text


def shown_command(argv):
    """
    The command as a reader needs it: without "-oX <temp file>", which
    is In the Dark's own plumbing for capturing results, not a scan
    choice. The saved scan file keeps the exact command verbatim.
    """

    shown = []
    skip_next = False
    for part in argv:
        if skip_next:
            skip_next = False
            continue
        if part == "-oX":
            skip_next = True
            continue
        shown.append(part)
    return shown


def _guidance_section(saved, host, open_ports):
    """
    The "where to look next" guidance, as Markdown lines: per open port,
    what the service is, why it matters, what to check, suggested
    commands, and any named known-issue leads.

    This reuses the same guidance.guidance_for_ports() producers the
    on-screen flow uses, so the written report carries the tool's most
    useful output - not just the raw scan and the tester's notes. It
    stays honest: the intro and the leads say "verify", never
    "vulnerable". Nmap's confirmed script facts are deliberately left
    out here, since they already have their own section above.

    Returns [] when there is nothing to say, so the caller can add it
    unconditionally.
    """

    if host is None or not open_ports:
        return []

    entries = guidance.guidance_for_ports(saved.target, host.ports)
    if not entries:
        return []

    lines = [
        "",
        "## Where to look next",
        "",
        "_Automated next-step suggestions, from the open ports and the "
        "service versions Nmap reported. A version match is a lead to "
        "verify against this target, not a confirmed vulnerability._",
        "",
    ]

    for entry in entries:
        lines += [f"### {md(_port_label(entry.port))} - {md(_service_label(entry.port))}", ""]

        if entry.same_as is not None:
            lines += [
                f"Another way into the service on {md(_port_label(entry.same_as))} "
                "- see its guidance above.",
                "",
            ]
            continue

        advice = entry.advice
        if advice is None:
            continue

        lines += [
            f"**What it is:** {md(advice.what)}",
            "",
            f"**Why it matters:** {md(advice.why)}",
            "",
        ]

        if advice.caution:
            lines += [f"> **Heads-up:** {md(advice.caution)}", ""]

        if advice.checks:
            lines += ["**Check next:**", ""]
            for number, step in enumerate(advice.checks, 1):
                lines.append(f"{number}. {md(step)}")
            lines.append("")

        if advice.commands:
            # One copy-pasteable block per port: each command preceded by
            # its purpose as a shell comment.
            block = []
            for command in advice.commands:
                block.append(f"# {clean(command.purpose)}")
                block.append(clean(command.command))
            lines += ["**Suggested commands:**", "", code_block("\n".join(block)), ""]

        if advice.notes:
            lines += ["**Leads and notes:**", ""]
            for note in advice.notes:
                lines.append(f"- {md(note)}")
            lines.append("")

        entry_in_guide = fieldguide.for_scanned_port(entry.port)
        if entry_in_guide is not None and entry_in_guide.defend:
            lines += [f"**How to lock it down:** {md(entry_in_guide.defend)}", ""]

    return lines


def build_report(saved, notebook, generated_at=None):
    """Build the Markdown report for one saved scan and its notes."""

    generated_at = generated_at or storage.now_utc()
    result = saved.scan_result
    host = result.host
    open_ports = [p for p in (host.ports if host else ()) if p.state == "open"]
    findings = notebook.findings()

    lines = [
        f"# Reconnaissance report: {md(saved.target)}",
        "",
        f"- **Scanned:** {md(_format_time(saved.created_at))}",
        f"- **Report generated:** {generated_at.astimezone(timezone.utc):%Y-%m-%d %H:%M UTC}",
        f"- **Tool:** In the Dark v{__version__}",
        "",
        "## Summary",
        "",
    ]

    if host is None:
        status = "down (no response to host discovery)" if result.host_seems_down else "no host data"
    else:
        status = md(host.status)
    lines.append(f"- **Host status:** {status}")

    if host is not None:
        addresses = [a.addr for a in host.addresses if a.addrtype in ("ipv4", "ipv6")]
        if addresses:
            lines.append(f"- **Address:** {md(', '.join(addresses))}")
        if host.hostnames:
            lines.append(f"- **Hostnames:** {md(', '.join(host.hostnames))}")

    lines.append(f"- **Open ports:** {len(open_ports)}")

    if findings:
        counts = {}
        for note in findings:
            counts[note.severity.label] = counts.get(note.severity.label, 0) + 1
        breakdown = ", ".join(f"{count} {label.lower()}" for label, count in counts.items())
        lines.append(f"- **Findings:** {len(findings)} ({breakdown})")
    else:
        lines.append("- **Findings:** none recorded")

    dc_note = guidance.domain_controller_note(host.ports if host else ())
    if dc_note is not None:
        lines += ["", f"> {md(dc_note)}"]

    # Findings
    lines += ["", "## Findings", ""]
    if findings:
        lines += [
            "| # | Severity | Where | Finding |",
            "| --- | --- | --- | --- |",
        ]
        for number, note in enumerate(findings, 1):
            lines.append(
                f"| {number} | {note.severity.label} | {md(note.where)} | {md(note.text)} |"
            )
        lines += [
            "",
            "_Findings are the tester's own observations, recorded in In the Dark. "
            "They have not been independently verified by the tool._",
        ]
    else:
        lines.append("No findings were recorded for this scan.")

    # Open ports
    lines += ["", "## Open ports", ""]
    if open_ports:
        lines += [
            "| Port | Service | Product and version | Notes and findings |",
            "| --- | --- | --- | --- |",
        ]
        for port in open_ports:
            count = len(notebook.for_port(port.port, port.protocol))
            lines.append(
                f"| {_port_label(port)} | {md(_service_label(port))} | "
                f"{md(_product_label(port))} | {count or ''} |"
            )
        lines += [
            "",
            "_Ports, services and versions are as reported by Nmap. A version "
            "match is a lead to verify, not a confirmed vulnerability; "
            "\"guessed\" means Nmap named the service from its port number only._",
        ]
    else:
        lines.append("No open ports were found.")

    # What Nmap's scripts confirmed. A TLS certificate shared across ports
    # is listed in full once; later ports point back to it (the same
    # collapse the on-screen guidance uses), so the report stays readable.
    facts = []
    if host is not None:
        facts += [("host", fact) for fact in script_facts.for_host(host)]
        seen_cert_texts = {}
        for port in open_ports:
            label = _port_label(port)
            facts += [
                (label, script_facts.collapse_repeated_cert(fact, label, seen_cert_texts))
                for fact in script_facts.for_port(saved.target, port)
            ]
    if facts:
        lines += ["", "## Confirmed by Nmap's scripts", ""]
        for where, fact in facts:
            lines.append(f"- **{md(where)}:** {md(fact.text)} _({md(fact.script)})_")

    # Where to look next - the service guidance and known-issue leads,
    # the same output the on-screen flow shows.
    lines += _guidance_section(saved, host, open_ports)

    # Notes, grouped by where they apply
    plain_notes = [note for note in notebook.notes if not note.is_finding]
    lines += ["", "## Notes", ""]
    if plain_notes:
        groups = {}
        for note in plain_notes:
            groups.setdefault(note.where, []).append(note)
        for where, group in groups.items():
            lines += [f"### {md(where)}", ""]
            for note in group:
                lines.append(f"- {md(note.text)} _({md(_format_time(note.created_at))})_")
            lines.append("")
    else:
        lines += ["No notes were recorded for this scan.", ""]

    # Scan details
    lines += ["## Scan details", ""]
    command = shown_command(saved.command)
    if command:
        lines += ["Command run:", "", code(command), ""]
    if host is not None:
        script_sets = [
            (_port_label(port), script_facts.visible_scripts(port.scripts))
            for port in host.ports
        ] + [("Host", script_facts.visible_scripts(host.host_scripts))]
        script_sets = [(where, scripts) for where, scripts in script_sets if scripts]
        if script_sets:
            lines += ["Script output:", ""]
            for where, scripts in script_sets:
                for script in scripts:
                    lines += [f"**{md(where)} - {md(script.id)}**", "", code_block(script.output), ""]
    if host is not None and host.os_matches:
        exact = any(match.accuracy == 100 for match in host.os_matches)
        heading = "OS match" if exact else "Closest OS guesses (no exact match)"
        lines.append(f"{heading}:")
        lines.append("")
        for match in host.os_matches[:3]:
            accuracy = f" ({match.accuracy}%)" if match.accuracy is not None else ""
            lines.append(f"- {md(match.name)}{accuracy}")
        lines.append("")
    lines.append(f"Source file: `{saved.path.name}`")
    lines += [
        "",
        "---",
        "",
        "_Generated by In the Dark for authorised security testing and "
        "education only._",
        "",
    ]

    return "\n".join(lines)


def report_path_for(scan_path):
    """The report file beside a scan file, derived from its generated name."""

    notes_path = notes.notes_path_for(scan_path)  # validates the name
    return notes_path.with_name(
        notes_path.name[: -len(notes.NOTES_SUFFIX)] + REPORT_SUFFIX
    )


def write_report(saved, notebook):
    """Build and save the report next to the scan. Returns its Path."""

    path = report_path_for(saved.path)
    return storage.write_private_atomic(path, build_report(saved, notebook))

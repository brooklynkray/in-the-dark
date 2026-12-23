#!/usr/bin/env python3
"""
report_html.py
--------------

A single-file, self-contained, interactive HTML report.

Where report.py writes Markdown for pasting into a write-up, this writes
one HTML file you can open in any browser or hand to someone else - no
server, no external CSS or JavaScript, no network. The centrepiece is
the opening read (analysis.py): the ranked, reasoned plan of where to
start, with each move's MITRE ATT&CK techniques as links. Beneath it sit
the attack surface, findings, the per-port guidance, the confirmed
script facts, the notes and the scan details.

Two things matter here beyond looks:

  - Safety. Everything that came from the scanned host or the user's
    notes - banners, product strings, note text - is untrusted, and all
    of it is passed through html.escape() before it reaches the page, so
    a hostile banner cannot inject markup or script. The only links are
    to attack.mitre.org, built from fixed technique IDs, never from
    scanned data.
  - No drift. It reuses the same analysis.opening_read() and
    guidance.guidance_for_ports() the on-screen flow uses, so the HTML
    report says exactly what the tool said live.

The interactivity (filtering the opening read by tier, collapsing
sections) is a few lines of dependency-free vanilla JavaScript.
"""

import html
from datetime import timezone

from in_the_dark import analysis
from in_the_dark import attack
from in_the_dark import fieldguide
from in_the_dark import guidance
from in_the_dark import notes as notes_module
from in_the_dark import report
from in_the_dark import script_facts
from in_the_dark import storage
from in_the_dark.safe_text import clean
from in_the_dark.version import __version__

HTML_REPORT_SUFFIX = ".report.html"

# Tier -> css class, so colour carries the ranking (green quick win,
# amber lead, and so on). Keyed by the tier's label.
_TIER_CLASS = {
    "Quick win": "tier-quick",
    "High-value surface": "tier-high",
    "Credential reuse": "tier-cred",
    "Lead to verify": "tier-lead",
    "Lower priority": "tier-low",
}

_SEVERITY_CLASS = {
    "CRITICAL": "sev-critical",
    "HIGH": "sev-high",
    "MEDIUM": "sev-medium",
    "LOW": "sev-low",
    "INFO": "sev-info",
}


def e(text) -> str:
    """Escape untrusted text for HTML, after cleaning control characters."""
    return html.escape(clean("" if text is None else str(text)))


def _format_time(iso_text):
    from datetime import datetime
    try:
        moment = datetime.fromisoformat(iso_text)
    except (ValueError, TypeError):
        return str(iso_text)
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
    parts = [p for p in (port.product, port.version) if p]
    text = " ".join(parts)
    if port.extrainfo:
        text = f"{text} ({port.extrainfo})" if text else port.extrainfo
    return text or "-"


_CSS = """
:root {
  --bg:#0d1117; --panel:#161b22; --panel2:#1c232c; --line:#30363d;
  --text:#e6edf3; --muted:#9aa5b1; --accent:#58a6ff;
  --quick:#3fb950; --high:#58a6ff; --cred:#bc8cff; --lead:#d29922; --low:#8b949e;
  --crit:#f85149; --hi:#ff7b72; --med:#d29922; --lo:#58a6ff; --info:#8b949e;
}
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--text);
  font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
.wrap { max-width:960px; margin:0 auto; padding:32px 20px 80px; }
a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
header.top { border-bottom:1px solid var(--line); padding-bottom:20px; margin-bottom:28px; }
header.top h1 { margin:0 0 4px; font-size:22px; letter-spacing:.5px; }
header.top .sub { color:var(--muted); font-size:14px; }
header.top .target { color:var(--accent); font-weight:600; }
h2.section { font-size:13px; text-transform:uppercase; letter-spacing:1.5px; color:var(--muted);
  border-bottom:1px solid var(--line); padding-bottom:8px; margin:40px 0 18px; cursor:pointer;
  user-select:none; display:flex; align-items:center; gap:8px; }
h2.section::before { content:"\\25be"; font-size:11px; color:var(--muted); transition:transform .15s; }
h2.section.collapsed::before { transform:rotate(-90deg); }
.collapsible.hidden { display:none; }
.headline { font-size:19px; font-weight:600; margin:0 0 20px; }
.filters { display:flex; flex-wrap:wrap; gap:8px; margin:0 0 20px; }
.filters button { background:var(--panel); color:var(--muted); border:1px solid var(--line);
  border-radius:20px; padding:4px 12px; font-size:12px; cursor:pointer; }
.filters button.off { opacity:.4; text-decoration:line-through; }
.move { background:var(--panel); border:1px solid var(--line); border-left-width:4px;
  border-radius:8px; padding:14px 16px; margin:0 0 12px; }
.move.tier-quick { border-left-color:var(--quick); }
.move.tier-high { border-left-color:var(--high); }
.move.tier-cred { border-left-color:var(--cred); }
.move.tier-lead { border-left-color:var(--lead); }
.move.tier-low { border-left-color:var(--low); }
.move .mhead { display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:6px; }
.move .rank { color:var(--muted); font-variant-numeric:tabular-nums; }
.move .title { font-weight:600; font-size:16px; }
.badge { font-size:11px; text-transform:uppercase; letter-spacing:.5px; padding:2px 9px;
  border-radius:12px; font-weight:600; white-space:nowrap; }
.tier-quick .badge { background:rgba(63,185,80,.15); color:var(--quick); }
.tier-high .badge { background:rgba(88,166,255,.15); color:var(--high); }
.tier-cred .badge { background:rgba(188,140,255,.15); color:var(--cred); }
.tier-lead .badge { background:rgba(210,153,34,.15); color:var(--lead); }
.tier-low .badge { background:rgba(139,148,158,.15); color:var(--low); }
.ports { color:var(--muted); font-size:13px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
.move .why { margin:2px 0; }
.move .next { color:var(--muted); font-size:14px; margin-top:4px; }
.move .next b { color:var(--text); font-weight:600; }
.attck { margin-top:8px; display:flex; flex-wrap:wrap; gap:6px; }
.attck a { font-size:11px; font-family:ui-monospace,monospace; background:var(--panel2);
  border:1px solid var(--line); border-radius:4px; padding:2px 7px; color:var(--muted); }
.attck a:hover { color:var(--accent); border-color:var(--accent); text-decoration:none; }
table { width:100%; border-collapse:collapse; margin:0 0 10px; font-size:14px; }
th,td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.5px; }
td.mono,.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
.sev { font-size:11px; font-weight:700; padding:2px 8px; border-radius:4px; }
.sev-critical{background:rgba(248,81,73,.2);color:var(--crit);}
.sev-high{background:rgba(255,123,114,.2);color:var(--hi);}
.sev-medium{background:rgba(210,153,34,.2);color:var(--med);}
.sev-low{background:rgba(88,166,255,.2);color:var(--lo);}
.sev-info{background:rgba(139,148,158,.2);color:var(--info);}
.card { background:var(--panel); border:1px solid var(--line); border-radius:8px;
  padding:14px 16px; margin:0 0 12px; }
.card h3 { margin:0 0 8px; font-size:15px; }
.card h3 .svc { color:var(--muted); font-weight:400; font-size:13px; }
.card .kv { margin:4px 0; } .card .kv b { color:var(--muted); font-weight:600; }
.card ol { margin:8px 0; padding-left:22px; } .card li { margin:3px 0; }
pre { background:#010409; border:1px solid var(--line); border-radius:6px; padding:12px;
  overflow-x:auto; font-size:13px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  color:var(--text); margin:8px 0; }
pre .cmt { color:var(--low); }
.lead { background:rgba(210,153,34,.08); border:1px solid rgba(210,153,34,.3);
  border-radius:6px; padding:8px 12px; margin:6px 0; font-size:14px; }
.fact { color:var(--quick); } .fact .sid { color:var(--muted); font-size:12px; }
.muted { color:var(--muted); }
footer { margin-top:50px; padding-top:20px; border-top:1px solid var(--line);
  color:var(--muted); font-size:13px; }
.disclaimer { background:var(--panel); border:1px solid var(--line); border-radius:6px;
  padding:10px 14px; font-size:13px; color:var(--muted); margin-bottom:24px; }
"""

_JS = """
document.querySelectorAll('h2.section').forEach(function(h){
  h.addEventListener('click', function(){
    h.classList.toggle('collapsed');
    var body = h.nextElementSibling;
    if (body && body.classList.contains('collapsible')) body.classList.toggle('hidden');
  });
});
document.querySelectorAll('.filters button').forEach(function(b){
  b.addEventListener('click', function(){
    b.classList.toggle('off');
    var tier = b.getAttribute('data-tier');
    var hide = b.classList.contains('off');
    document.querySelectorAll('.move.'+tier).forEach(function(m){
      m.style.display = hide ? 'none' : '';
    });
  });
});
"""


def _opening_read_html(read):
    if read is None:
        return ""
    parts = ['<h2 class="section">Opening read</h2>',
             '<div class="collapsible">',
             f'<p class="headline">{e(read.headline)}</p>']

    tiers = []
    for move in read.moves:
        if move.tier.label not in tiers:
            tiers.append(move.tier.label)
    if len(tiers) > 1:
        parts.append('<div class="filters">')
        for label in tiers:
            cls = _TIER_CLASS.get(label, "tier-low")
            parts.append(f'<button data-tier="{cls}">{e(label)}</button>')
        parts.append('</div>')

    for number, move in enumerate(read.moves, 1):
        cls = _TIER_CLASS.get(move.tier.label, "tier-low")
        parts.append(f'<div class="move {cls}">')
        parts.append('<div class="mhead">')
        parts.append(f'<span class="rank">{number}.</span>')
        parts.append(f'<span class="badge">{e(move.tier.label)}</span>')
        parts.append(f'<span class="title">{e(move.title)}</span>')
        if move.ports:
            parts.append(f'<span class="ports">{e(", ".join(move.ports))}</span>')
        parts.append('</div>')
        parts.append(f'<div class="why">{e(move.why)}</div>')
        if move.follow_up:
            parts.append(f'<div class="next"><b>Next:</b> {e(move.follow_up)}</div>')
        if move.attack_ids:
            parts.append('<div class="attck">')
            for t in attack.techniques(move.attack_ids):
                parts.append(f'<a href="{e(t.url)}" target="_blank" rel="noopener" '
                             f'title="{e(t.name)}">{e(t.id)} {e(t.name)}</a>')
            parts.append('</div>')
        parts.append('</div>')

    parts.append('</div>')
    return "\n".join(parts)


def _attack_surface_html(open_ports):
    if not open_ports:
        return '<h2 class="section">Attack surface</h2><div class="collapsible"><p class="muted">No open ports were found.</p></div>'
    rows = ["<h2 class=\"section\">Attack surface</h2>", '<div class="collapsible">',
            "<table><tr><th>Port</th><th>Service</th><th>Product and version</th></tr>"]
    for port in open_ports:
        rows.append(
            f"<tr><td class='mono'>{e(_port_label(port))}</td>"
            f"<td>{e(_service_label(port))}</td>"
            f"<td class='mono'>{e(_product_label(port))}</td></tr>"
        )
    rows.append("</table></div>")
    return "\n".join(rows)


def _findings_html(findings):
    if not findings:
        return ('<h2 class="section">Findings</h2><div class="collapsible">'
                '<p class="muted">No findings were recorded for this scan.</p></div>')
    rows = ['<h2 class="section">Findings</h2>', '<div class="collapsible">',
            "<table><tr><th>#</th><th>Severity</th><th>Where</th><th>Finding</th></tr>"]
    for number, note in enumerate(findings, 1):
        sev = note.severity.label
        cls = _SEVERITY_CLASS.get(sev, "sev-info")
        rows.append(
            f"<tr><td>{number}</td><td><span class='sev {cls}'>{e(sev)}</span></td>"
            f"<td class='mono'>{e(note.where)}</td><td>{e(note.text)}</td></tr>"
        )
    rows.append("</table>")
    rows.append('<p class="muted">Findings are the tester\'s own observations, '
                'recorded in In the Dark; they have not been independently verified by the tool.</p>')
    rows.append("</div>")
    return "\n".join(rows)


def _guidance_html(target, host, open_ports):
    if host is None or not open_ports:
        return ""
    entries = guidance.guidance_for_ports(target, host.ports)
    if not entries:
        return ""
    parts = ['<h2 class="section">Where to look next</h2>', '<div class="collapsible">',
             '<p class="muted">Automated next-step suggestions, from the open ports and '
             'the versions Nmap reported. A version match is a lead to verify, not a '
             'confirmed vulnerability.</p>']
    for entry in entries:
        parts.append('<div class="card">')
        parts.append(f'<h3>{e(_port_label(entry.port))} '
                     f'<span class="svc">{e(_service_label(entry.port))}</span></h3>')
        if entry.same_as is not None:
            parts.append(f'<p class="muted">Another way into the service on '
                         f'{e(_port_label(entry.same_as))} - see its guidance above.</p>')
            parts.append('</div>')
            continue
        advice = entry.advice
        if advice is None:
            parts.append('</div>')
            continue
        parts.append(f'<p class="kv"><b>What it is:</b> {e(advice.what)}</p>')
        parts.append(f'<p class="kv"><b>Why it matters:</b> {e(advice.why)}</p>')
        if advice.caution:
            parts.append(f'<div class="lead">{e(advice.caution)}</div>')
        if advice.checks:
            parts.append('<p class="kv"><b>Check next:</b></p><ol>')
            for step in advice.checks:
                parts.append(f'<li>{e(step)}</li>')
            parts.append('</ol>')
        if advice.commands:
            block = []
            for command in advice.commands:
                block.append(f'<span class="cmt"># {e(command.purpose)}</span>')
                block.append(e(command.command))
            parts.append('<pre>' + "\n".join(block) + '</pre>')
        for note in advice.notes:
            parts.append(f'<div class="lead">{e(note)}</div>')
        in_guide = fieldguide.for_scanned_port(entry.port)
        if in_guide is not None and in_guide.defend:
            parts.append(f'<p class="kv"><b>How to lock it down:</b> {e(in_guide.defend)}</p>')
        parts.append('</div>')
    parts.append('</div>')
    return "\n".join(parts)


def _facts_html(target, host, open_ports):
    facts = []
    if host is not None:
        facts += [("host", f) for f in script_facts.for_host(host)]
        seen = {}
        for port in open_ports:
            label = _port_label(port)
            facts += [(label, script_facts.collapse_repeated_cert(f, label, seen))
                      for f in script_facts.for_port(target, port)]
    if not facts:
        return ""
    parts = ['<h2 class="section">Confirmed by Nmap\'s scripts</h2>', '<div class="collapsible">']
    for where, fact in facts:
        parts.append(f'<p class="fact">✓ <b>{e(where)}:</b> {e(fact.text)} '
                     f'<span class="sid">({e(fact.script)})</span></p>')
    parts.append('</div>')
    return "\n".join(parts)


def _notes_html(notebook):
    plain = [n for n in notebook.notes if not n.is_finding]
    parts = ['<h2 class="section">Notes</h2>', '<div class="collapsible">']
    if not plain:
        parts.append('<p class="muted">No notes were recorded for this scan.</p>')
    else:
        groups = {}
        for note in plain:
            groups.setdefault(note.where, []).append(note)
        for where, group in groups.items():
            parts.append(f'<p class="kv"><b>{e(where)}</b></p><ul>')
            for note in group:
                parts.append(f'<li>{e(note.text)} '
                             f'<span class="muted">({e(_format_time(note.created_at))})</span></li>')
            parts.append('</ul>')
    parts.append('</div>')
    return "\n".join(parts)


def _details_html(saved, host):
    parts = ['<h2 class="section">Scan details</h2>', '<div class="collapsible">']
    cmd = report.shown_command(saved.command)
    if cmd:
        parts.append(f'<p class="kv"><b>Command:</b></p><pre>{e(cmd)}</pre>')
    if host is not None and host.os_matches:
        exact = any(m.accuracy == 100 for m in host.os_matches)
        heading = "OS match" if exact else "Closest OS guesses (no exact match)"
        parts.append(f'<p class="kv"><b>{e(heading)}:</b></p><ul>')
        for match in host.os_matches[:3]:
            acc = f" ({match.accuracy}%)" if match.accuracy is not None else ""
            parts.append(f'<li>{e(match.name)}{e(acc)}</li>')
        parts.append('</ul>')
    parts.append(f'<p class="muted mono">Source file: {e(saved.path.name)}</p>')
    parts.append('</div>')
    return "\n".join(parts)


def build_html_report(saved, notebook, generated_at=None):
    """Build the complete, self-contained HTML report as a string."""

    generated_at = generated_at or storage.now_utc()
    result = saved.scan_result
    host = result.host if result is not None else None
    open_ports = [p for p in (host.ports if host else ()) if p.state == "open"]
    findings = notebook.findings()
    read = analysis.opening_read(saved.target, result)

    generated = generated_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    body = "\n".join(filter(None, [
        _opening_read_html(read),
        _attack_surface_html(open_ports),
        _findings_html(findings),
        _guidance_html(saved.target, host, open_ports),
        _facts_html(saved.target, host, open_ports),
        _notes_html(notebook),
        _details_html(saved, host),
    ]))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>In the Dark report: {e(saved.target)}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
<header class="top">
<h1>In the Dark</h1>
<div class="sub">Reconnaissance report for <span class="target">{e(saved.target)}</span></div>
<div class="sub">Scanned {e(_format_time(saved.created_at))} &middot; report generated {e(generated)} &middot; In the Dark v{e(__version__)}</div>
</header>
<div class="disclaimer">For authorised security testing and education only. Every version-based lead is something to verify against the target, not a confirmed vulnerability. Findings are the tester's own observations.</div>
{body}
<footer>Generated by <a href="https://github.com/brooklynkray/in-the-dark" target="_blank" rel="noopener">In the Dark</a>. Section headings collapse; the opening read filters by tier.</footer>
</div>
<script>{_JS}</script>
</body>
</html>
"""


def html_report_path_for(scan_path):
    """The HTML report file beside a scan file, from its generated name."""
    notes_path = notes_module.notes_path_for(scan_path)  # validates the name
    return notes_path.with_name(
        notes_path.name[: -len(notes_module.NOTES_SUFFIX)] + HTML_REPORT_SUFFIX
    )


def write_html_report(saved, notebook):
    """Build and save the HTML report next to the scan. Returns its Path."""
    path = html_report_path_for(saved.path)
    return storage.write_private_atomic(path, build_html_report(saved, notebook))

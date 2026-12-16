<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/banner.png" alt="In the Dark - guided security reconnaissance and enumeration">
</p>

<p align="center">
  <a href="https://github.com/brooklynkray/in-the-dark/actions/workflows/tests.yml"><img src="https://github.com/brooklynkray/in-the-dark/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <a href="https://pypi.org/project/in-the-dark/"><img src="https://img.shields.io/pypi/v/in-the-dark" alt="PyPI"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
  <a href="https://github.com/brooklynkray/in-the-dark/releases/latest"><img src="https://img.shields.io/github/v/release/brooklynkray/in-the-dark" alt="latest release"></a>
  <a href="https://buymeacoffee.com/brooklynkrm"><img src="https://img.shields.io/badge/%E2%98%95-buy%20me%20a%20coffee-ffdd00" alt="buy me a coffee"></a>
</p>

<p align="center">
  <b>The recon tool that explains itself.</b><br>
  It runs Nmap for you, opens every scan with a ranked plan of where to start,<br>
  explains what it found and which tools to use, and writes it all up as a report.
</p>

<p align="center">
  <sub>Made for people learning pentesting on authorised labs like TryHackMe and Hack The Box ·
  <a href="https://buymeacoffee.com/brooklynkrm">support the project ☕</a></sub>
</p>

---

## The problem

You run a scan. You get a wall of open ports and version numbers. Then what?

Every other tool assumes you already know. In the Dark doesn't. For each thing it finds, it tells you **what it is, why it matters, what to check next, and which tool to use** — in plain English, while you learn the real tools rather than hiding behind this one. Every command is shown in full before it runs, and nothing happens without your say-so.

It's built for people who are learning, but it stays honest enough for people who aren't: it never claims a vulnerability it hasn't confirmed, and it shows you exactly what it's doing at every step.

## See it in action

**1. Start it and pick a target.** You answer plain questions — no flags to memorise — and always see the exact Nmap command before it runs.

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/start-menu.png" alt="The start menu" width="640">
</p>

**2. It scans, then opens with a plan.** Before the per-port detail, it gives you an **opening read** — one analyst's-eye summary of the whole host and a *ranked* list of where to start, quick wins first, slow brute-force last. Each move is tagged with its [MITRE ATT&CK](https://attack.mitre.org/) technique, so the advice speaks the same language as the frameworks defenders and red teams already use. Then the detail: things Nmap's scripts *confirmed* come first (here: an exposed `.git` folder and hidden paths in `robots.txt`), followed by what to check and which tools to use. Notice it's honest — a version is a *lead to verify*, never a "you're vulnerable".

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/guided-analysis.png" alt="The opening read: a ranked, ATT&CK-tagged plan of where to start, above the scan results and confirmed facts" width="820">
</p>

**3. Dig deeper where it counts.** Found a web service? It runs a guided `gobuster` scan and explains every path it finds. Spotted a product and version? It can run `searchsploit` against your **local, offline** Exploit-DB copy and list the candidate exploits — honestly flagged as leads to verify, never as proof.

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/web-scan.png" alt="Guided gobuster web scan, each path explained by its status code" width="820">
</p>

**4. Write it up.** One command turns the whole scan and your notes into a clean Markdown report, ready to paste into a write-up — or an interactive, single-file **HTML report** you can open in any browser or hand to someone else. The opening read is its centrepiece, with clickable ATT&CK links and collapsible sections; it's fully self-contained, so it needs no internet and phones nowhere.

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/opening-read.png" alt="The interactive HTML report, led by the opening read and ATT&CK-tagged moves" width="820">
</p>

<p align="center">
  <sub><a href="https://htmlpreview.github.io/?https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/sample-report.html">▶ Open a live sample report in your browser</a> &nbsp;·&nbsp; synthetic demo host, nothing real</sub>
</p>

## Why it's different

- **It opens with a plan.** Before any port-by-port detail, it reads the whole host at once and hands you a *ranked* list of where to start — quick wins first, slow brute-force last — each tagged with its [MITRE ATT&CK](https://attack.mitre.org/) technique. Most tools dump the ports and leave the thinking to you.
- **It explains, it doesn't just dump.** Other tools give you output and assume the knowledge. This one teaches as you go.
- **It's honest.** A found version is a lead to verify, not a confirmed hole. It says "guessed" when Nmap guessed, and marks tools you don't have installed instead of pretending they're there.
- **It joins the dots.** It spots a Windows **domain controller** from its ports and says so, flags an old Tomcat next to an exposed AJP port as a Ghostcat lead, and turns Nmap's script results into plain findings.
- **It knows the classics.** It recognises famous version-specific issues — vsftpd 2.3.4's backdoor, Drupalgeddon2, the Samba and Rejetto HFS flaws behind well-known lab boxes — and names them, with the CVE, as leads to verify. It connects to nothing to do this; it reads the version Nmap already found.
- **It's safe by design.** It never builds a shell command, never runs as root except Nmap itself (and only after you approve the exact command), and treats everything a target sends back as hostile. ([How it works safely](#how-it-works-safely).)

## Quick start

You need **Python 3.11+** and **Nmap**. `gobuster` (web step) and `searchsploit` / Exploit-DB (offline exploit search) are optional; the tool tells you when a step needs one and how to install it.

First install those, plus `pipx` (which installs Python apps cleanly).

On Arch-based systems (including Omarchy):

```bash
sudo pacman -S nmap gobuster python-pipx
```

On Debian-based systems (including Kali):

```bash
sudo apt install nmap gobuster pipx
```

Then install In the Dark and run it:

```bash
pipx install in-the-dark
in-the-dark
```

That's it — `in-the-dark` now works from any folder. `pipx` keeps it in its own isolated environment, so it never clashes with your other Python tools. Update it later with `pipx upgrade in-the-dark`.

<details>
<summary>Want the very latest, straight from GitHub?</summary>

```bash
pipx install git+https://github.com/brooklynkray/in-the-dark.git
```

</details>

<details>
<summary>Prefer to run it straight from the source?</summary>

```bash
git clone https://github.com/brooklynkray/in-the-dark.git
cd in-the-dark
python3 -m in_the_dark
```

</details>

Only scan machines you're allowed to test.

## Two ways to run it

**Guided (default).** Run `in-the-dark` with no arguments and it walks you through every choice, explaining each one, shows you the exact command, and asks before it runs. Best for learning, and for when you want to think about each option.

**Expert (scriptable).** Give it a target and it runs straight away — no questions — so it fits in a script, a loop over a host list, or a quick one-liner. It still prints the exact Nmap command before running; expert mode skips the confirmation, never the transparency.

```bash
in-the-dark 10.10.10.5                       # default scan, no prompts
in-the-dark 10.10.10.5 -t syn -O --sudo      # SYN + OS detection, Nmap via sudo
in-the-dark scanme.nmap.org -p common --report   # fast scan, write a Markdown report
in-the-dark 10.10.10.5 --html                    # scan, then an interactive HTML report
in-the-dark 10.10.10.5 -p 80,443,8080 --dry-run  # just show the command
```

The flags mirror the guided questions one-for-one (`-p common|top1000|all|<spec>`, `-t connect|syn`, `-O`, `-U`, `-Pn`, `-T 0..5`, `--no-service-detection`, `--no-default-scripts`, `--sudo`, `--report`, `--html`, `--dry-run`). Run `in-the-dark --help` for the full list. Exit codes are script-friendly: `0` success, `1` the scan produced nothing, `2` bad input.

## What it covers

- **Guided Nmap scan.** Target (IPv4, IPv6 or hostname), then plain questions: scan technique, host discovery, port scope, service detection, default scripts (`-sC`), OS detection, timing, and whether to also scan UDP. You review the exact command and approve it; results are saved as JSON.
- **An opening read.** A whole-host reasoning engine that weighs every open port together and gives you a ranked plan of where to start — quick wins first (anonymous FTP, an exposed `.git`, a null SMB session), then the high-value surfaces (the web, a domain controller, databases), then credential reuse and slower leads. Every move carries its [MITRE ATT&CK](https://attack.mitre.org/) technique IDs. It's deterministic: the same scan always gives the same read, and it reasons only from what Nmap actually saw.
- **Confirmed findings from Nmap's scripts** — anonymous FTP, SMB signing not required, a redirect to a virtual host (with the `/etc/hosts` line to add), paths hidden in `robots.txt`, an exposed `.git`, and more.
- **Service playbooks** for the web, FTP, SSH, DNS, SMB, the Active Directory stack (Kerberos, LDAP, WinRM, RDP, MSRPC), databases (MySQL, MSSQL, PostgreSQL), mail (SMTP, POP3, IMAP), and Telnet, VNC, NFS, finger and SNMP. Each reacts to what Nmap found and names the exact tool to use — `wpscan` for WordPress, `smbmap`/`netexec` for SMB, `kerbrute` for Active Directory, `ssh-audit`, `dnsrecon`, and so on. Anything else gets sensible general advice.
- **Named known-issue leads** — recognises famous product-and-version combinations (vsftpd 2.3.4, Drupalgeddon2, Samba usermap, Rejetto HFS, Webmin, and more) and names them with their CVE as leads to verify, never as confirmed vulnerabilities.
- **Scan-wide smarts** — recognises a domain controller, flags Ghostcat on an AJP + old-Tomcat pair, and advises SMB once across ports 139 and 445.
- **Review saved scans** without re-running Nmap.
- **Notes and findings** with severities (info to critical), listed most severe first.
- **Guided web content discovery** with `gobuster`, results explained by status code.
- **Offline Exploit-DB search** with `searchsploit` — builds the query from a service's product and version, lists the candidate exploits (with their EDB ids), and saves them as a note. It's local and makes no network connection, so it gives nothing away; a match is a lead to verify, never confirmation the target is vulnerable.
- **Markdown reports** you can paste straight into a write-up - and they carry the full "where to look next" guidance and named leads, not just the raw ports, so the report is as useful as the live session.
- **Interactive HTML reports** — one self-contained file (no internet, no external anything) built around the opening read, with clickable ATT&CK links, tier filtering and collapsible sections. Open it in a browser or hand it to someone else.

## Learn the tools behind the advice

In the Dark names every tool it suggests, so you can go and read its real documentation — the point is to teach, not to hide the tools. Good official references to keep open while you work:

- **Nmap reference guide** (every flag, explained): <https://nmap.org/book/man.html>
- **Nmap: Network Scanning** — the complete book, free online: <https://nmap.org/book/>
- **Nmap NSE scripts** (what `-sC` actually runs): <https://nmap.org/nsedoc/>
- **gobuster** (the guided web step): <https://github.com/OJ/gobuster>
- **searchsploit / Exploit-DB** (the offline exploit search): <https://www.exploit-db.com/searchsploit>

When the guidance points you at a tool it doesn't ship with — `wpscan`, `smbmap`, `netexec`, `kerbrute`, `ssh-audit`, `dnsrecon` and the rest — look up that project's own docs; In the Dark tells you the command to start from, and the tool's manual tells you the rest.

> New to this? Practise only on targets built for it — [TryHackMe](https://tryhackme.com), [Hack The Box](https://www.hackthebox.com) and Nmap's own `scanme.nmap.org` are made to be scanned. Everywhere else, get permission first.

## Roadmap

In the Dark is actively being built. It already installs from PyPI as a single `in-the-dark` command and does the whole flow — scan, reason, enumerate, report; here's what's planned next:

- Still more named known-issue leads, and deeper per-service playbooks (an ongoing effort).
- More scan-wide pattern spotting (recognising a kind of box from its whole set of ports).
- Quality-of-life touches across the whole flow.

Ideas and feedback are very welcome — open an issue.

## How it works safely

This tool runs other programs and handles data from the hosts it scans, so a few decisions are deliberate. If you're just using it, you don't need to read this — but if you're wondering whether it's trustworthy, here's why it is. For the reasoned, interview-grade version — assets, adversaries, trust boundaries, the control for each threat, and an honest account of what is *not* defended — see the full [**threat model**](docs/THREAT-MODEL.md).

- **No shell, ever.** Commands are built as argument lists and run with `shell=False`. A target like `10.10.10.5; rm -rf ~` reaches Nmap as one (invalid) argument, not a second command.
- **No free-text flags.** Every option maps to a fixed, allow-listed flag. A free-text flag box would be an injection surface even without a shell (for example `--script` or output options). This is the single rule that stops a root-run Nmap from becoming a root shell.
- **Targets are validated before use.** Only IP addresses and well-formed hostnames are accepted, so a value that starts with `-` can never be read by Nmap as an option.
- **Everything a target sends back is untrusted.** Banners, product strings, reverse DNS and Nmap's raw output could carry terminal control sequences (clear the screen, forge a fake `[+]` line) or worse. Every string printed passes through `safe_text.clean()`, which replaces control and invisible characters — including C1 controls like U+009B — with a visible marker.
- **Only Nmap is ever elevated, and only with consent.** When a scan needs root (SYN, OS detection, UDP), the preview shows the exact `sudo -n -- nmap ...` command and the approval says so. `sudo -v` asks for your password in the open; the scan then runs with `-n`, so sudo can never sit on a hidden prompt. Input handling, parsing and saving never run as root.
- **Guidance never claims a vulnerability.** The advice reacts only to what Nmap observed. An identified version becomes a `searchsploit` lead to verify, never a confirmed finding, and suggested tools are checked against your `PATH`.
- **Default scripts are a fixed flag.** `-sC` runs only Nmap's own built-in scripts; there's no way to name one. A hostname taken from script output (for an `/etc/hosts` suggestion) must pass validation first, so a hostile server can't slip shell syntax into a command you might copy.
- **The web step follows the same rules.** No shell, no free-text `gobuster` flags; the target is re-validated from the saved scan, a custom wordlist must be a real file passed as an absolute path, and output is parsed defensively, capped and cleaned.
- **Saved results are untrusted when read back.** A results file could be edited between runs, so the loader only lists files matching the generated name pattern, opens them without following symlinks, caps the size, checks the schema version, type-checks every field, and cleans control characters. A file that fails is skipped with a reason, never loaded.
- **Reports can't be hijacked by what they quote.** Banners and notes are escaped before they go into a report — through `html.escape()` for the HTML report, Markdown-escaping for the Markdown one — so a hostile banner can't inject script, markup, links, or break the findings table. The HTML report's only links are to `attack.mitre.org`, built from fixed technique IDs, never from scanned data.
- **Saved results** get generated file names (never built from the target, so no path traversal), are never overwritten, and are readable only by you (`0600`).

## Results files

Each completed scan is saved as `results/scan-<UTC timestamp>-<random>.json`: the `schema_version`, the target, the scan choices, the exact command that ran, and the parsed results. Notes and findings live in a separate `scan-<...>.notes.json` beside it, so the scan file — the evidence — is never rewritten. Notes files are private (`0600`), written atomically, and checked on load. `results/*.json` is git-ignored, so scan data is never committed by accident.

## Running the tests

```bash
python3 -m pytest
```

Use `python3 -m pytest` (not bare `pytest`) so the project root is on the import path. The tests never run Nmap or gobuster, or touch the network. GitHub Actions runs the same suite on Python 3.11, 3.12 and 3.13 for every push and pull request.

## Support

In the Dark is free and open source, and always will be. I build it slowly and deliberately, with the help of AI, but a lot of it is my own thinking — the goal is something genuinely useful for people learning cybersecurity.

If it's helped you and you'd like to say thanks, you can [buy me a coffee](https://buymeacoffee.com/brooklynkrm). ☕ It's never expected, and it mostly just covers the costs behind the scenes. Either way, thank you for using it.

## Disclaimer

In the Dark is intended for authorised security testing, cybersecurity education, and defensive use only. Only scan systems you own or have explicit permission to test.

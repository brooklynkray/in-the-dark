<p align="center">
  <img src="docs/images/banner.png" alt="In the Dark - guided security reconnaissance and enumeration">
</p>

<p align="center">
  <a href="https://github.com/brooklynkray/in-the-dark/actions/workflows/tests.yml"><img src="https://github.com/brooklynkray/in-the-dark/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
  <a href="https://github.com/brooklynkray/in-the-dark/releases/latest"><img src="https://img.shields.io/github/v/release/brooklynkray/in-the-dark" alt="latest release"></a>
</p>

<p align="center">
  A guided recon tool for security learners. It runs Nmap for you, explains what it found,<br>
  tells you where to look next, helps you explore web services, and turns your notes into a report.<br>
  <sub>Built for authorised labs such as TryHackMe and Hack The Box.</sub>
</p>

## Why

Most recon tools print output and leave you to work out what it means. In the Dark explains, at each step:

- What was discovered, and why it matters
- What would normally be investigated next, and with which tools
- What to write down

Every command is shown in full before it runs, and nothing runs without your say-so, so you learn the real tools rather than hiding behind this one.

## What it does

![Where to look next: advice for an exposed AJP port next to Tomcat 9.0.7](docs/images/where-to-look-next.png)

1. **Guided Nmap scan.** Enter a target (IPv4, IPv6 or hostname), then answer plain questions: scan technique, host discovery, port scope, service detection, default scripts (`-sC`), OS detection, timing, and whether to also scan UDP. Review the exact command and approve it. Results are parsed from Nmap's XML and saved as JSON in `results/`.
2. **Where to look next.** Things Nmap's scripts confirmed come first, e.g. anonymous FTP allowed, SMB signing not required, a redirect to a virtual host name (with the `/etc/hosts` line to add), paths hidden in robots.txt, or an exposed `.git` folder. Then each open port gets advice: what the service is, why it matters, what to check, and suggested commands, with a note if a tool isn't installed. Playbooks cover the web, FTP, SSH, DNS, SMB, the Active Directory services (Kerberos, LDAP, WinRM, RDP, MSRPC), databases (MySQL, MSSQL, PostgreSQL), mail (SMTP, POP3, IMAP), and Telnet, VNC, NFS, finger and SNMP; anything else gets sensible general advice. UDP services like DNS, SNMP and TFTP only appear when you choose to scan UDP. It also connects ports: it recognises a Windows domain controller from its Kerberos, LDAP and SMB ports and says so up front, flags an AJP port next to an old Tomcat as a Ghostcat lead, and advises SMB on 139 and 445 once. Version matches are always presented as leads to verify, never as confirmed vulnerabilities.
3. **Review saved scans.** Choose **Review a saved scan** at the start menu to see any earlier scan and its advice again, without re-running Nmap.
4. **Notes and findings.** Add notes about the host or a specific port, or record findings with a severity (info to critical). Findings are listed most severe first.
5. **Explore a web service.** A guided gobuster scan against one of the scan's web ports. Pick a wordlist (only ones installed are offered, or use your own), file extensions (suggested from the server, e.g. `.jsp` for Tomcat) and a speed. Approve the exact command. Found paths are explained by status code and can be saved as a note.
6. **Export a report.** A Markdown report beside the scan (`scan-<...>.report.md`): summary, findings table, open ports, notes by port and the exact Nmap command. Paste it into a write-up, GitHub or Obsidian.

<table>
  <tr>
    <td width="50%"><img src="docs/images/web-scan.png" alt="Guided gobuster scan: preview, consent and explained results"></td>
    <td width="50%"><img src="docs/images/report.png" alt="Exported Markdown report with findings table"></td>
  </tr>
  <tr>
    <td align="center"><sub>Exploring a web service</sub></td>
    <td align="center"><sub>The exported report</sub></td>
  </tr>
</table>

## Requirements

- Python 3.11 or newer
- Nmap on your `PATH`
- gobuster, optional, for exploring web services
- SYN scans (`-sS`) and OS detection (`-O`) need root. In the Dark itself always runs as your normal user; for those scans it offers to run only Nmap with `sudo`, which needs your user to be allowed to use sudo

On Arch-based systems (including Omarchy):

```bash
sudo pacman -S nmap gobuster python python-pytest
```

On Debian-based systems (including Kali):

```bash
sudo apt install nmap gobuster python3 python3-pytest
```

## Usage

```bash
python3 main.py
```

<img src="docs/images/start-menu.png" alt="Start menu" width="480">

## Running the Tests

```bash
python3 -m pytest
```

Use `python3 -m pytest` rather than bare `pytest`, so the project root is on the import path. The tests never run Nmap or gobuster, or touch the network. GitHub Actions runs the same suite on Python 3.11, 3.12 and 3.13 for every push and pull request.

## Security Design

This is a tool that runs other programs and handles data from hosts it scans, so a few decisions are deliberate:

- **No shell, ever.** Commands are built as argument lists and run with `shell=False`. A target like `10.10.10.5; rm -rf ~` reaches Nmap as one (invalid) argument, not a second command.
- **No free-text Nmap flags.** Every option maps to a fixed, allow-listed flag. A free-text flag box would be an injection surface even without a shell (for example `--script` or output options).
- **Targets are validated before use.** Only IP addresses and well-formed hostnames are accepted, so a value that starts with `-` can never be read by Nmap as an option.
- **Nmap output is untrusted input.** Banners and product strings come from the target. The XML parser never crashes on malformed or unexpected input, and treats field contents as inert data.
- **Target-supplied text is cleaned before it is shown.** Banners, product and version strings, reverse DNS names and Nmap's raw output are chosen by the target, and could carry terminal control sequences (clear the screen, rewrite earlier lines, set the window title) or a line break that forges a fake "[+]" line. Every string the CLI prints passes through `safe_text.clean()`, which replaces control and invisible formatting characters - including C1 controls such as U+009B, which Nmap's XML can legally carry - with a visible U+FFFD. Saved results keep the original data; cleaning happens only on the way to the screen.
- **Only Nmap is ever elevated, and only with consent.** When a scan needs root, the preview shows the exact command, `sudo -n -- nmap ...`, and the approval option says so. After approval, `sudo -v` asks for your password in the open; the scan then runs with `-n`, so sudo can never sit waiting on a hidden password prompt. Input handling, parsing of untrusted Nmap output and saving results never run as root. Because Nmap options such as `--script` can run arbitrary code, the no-free-text-flags rule is what stops a root-run Nmap from becoming a root shell.
- **Temporary XML output** goes in a private, unpredictably named `mkdtemp` directory (mode 0700) and is always removed afterwards. A shared `/tmp` file would be refused to a root-run Nmap by the kernel's `fs.protected_regular` hardening.
- **Guidance never claims a vulnerability.** The "where to look next" advice reacts only to what Nmap observed (confirmed vs guessed service, identified version, TLS, port number). An identified version becomes a `searchsploit` lead to verify, never a confirmed finding, and suggested tools are checked against your `PATH` and marked when not installed rather than assumed present.
- **Saved results are untrusted when read back.** A results file could be edited, damaged or replaced between runs, so the loader only lists files with the generated name pattern and you pick by number, never by typing a path. Files are opened without following symlinks, must be regular files under 5 MB, and must carry the exact `schema_version` this version understands. Every field is type-checked, and control and invisible formatting characters are replaced, because JSON (unlike Nmap's XML) can carry a raw escape character that would otherwise reach your terminal. A file that fails is listed as skipped with the reason, never loaded.
- **The web step follows the same rules as the Nmap step.** No shell and no free-text gobuster flags: every option comes from a fixed menu. The URL is rebuilt from the saved scan, but its target is validated again and the port must be an open web port the scan found, so a tampered results file can't turn into a gobuster argument. A custom wordlist must be an existing regular file and is passed as an absolute path, so it can never be read as an option. gobuster's output reflects the target and is parsed defensively, capped at 500 paths and cleaned before display.
- **Default scripts are a fixed flag.** `-sC` runs only Nmap's own built-in default scripts; there is no way to name a script. Script output reflects the target, so it is capped in size and cleaned before display, and a hostname taken from it (for an `/etc/hosts` suggestion) must pass hostname validation first, so a hostile server can't slip shell syntax into a command you might copy.
- **Reports can't be hijacked by what they quote.** Banners and notes are escaped before they go into the Markdown report, so a hostile service banner can't inject HTML (`<script>`), links or emphasis, or break the findings table with a `|` or a line break. The report says that ports and versions come from Nmap and that a version match is a lead, not a confirmed vulnerability.
- **Saved results** get generated file names (never built from the target, so no path traversal), are created without overwriting anything, and are readable only by your user (`0600`). Odd characters from the target are stored as `\uXXXX` escapes.

## Results Files

Each completed scan is saved as `results/scan-<UTC timestamp>-<random>.json`. The file holds a `schema_version`, the target, the scan choices, the exact command that ran, and the parsed results (ports with service, product, version, extra info, SSL tunnel and CPE identifiers; addresses; hostnames; OS guesses; and whether the host seemed down). Notes and findings for a scan are kept in a separate file beside it, `scan-<...>.notes.json`, so the scan file - the evidence - is never rewritten. Notes files are private (`0600`), are saved atomically (written to a temporary file and renamed into place, so a crash can never leave a half-written file), and are checked on load like scan files. If a notes file fails those checks, the tool shows the scan read-only rather than risk overwriting it. `results/*.json` is git-ignored, so scan data is never committed by accident.

## Support

In the Dark is free and open source, and always will be. I build it slowly and deliberately, with the goal of making something genuinely useful for people learning cybersecurity.

If it has helped you and you'd like to say thanks, you can [buy me a coffee](https://buymeacoffee.com/brooklynkrm). It's never expected, and it mostly just covers the costs behind the scenes. Either way, thank you for using it.

## Disclaimer

In the Dark is intended for authorised security testing, cybersecurity education, and defensive use only.

Only scan systems you own or have explicit permission to test.

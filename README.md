# In the Dark

A guided cybersecurity reconnaissance and enumeration tool built for learning.

## Purpose

In the Dark is designed to help security learners understand what to do after discovering a host, port, or service during authorised security testing.

Rather than simply running tools and displaying their output, the application aims to explain:

- What was discovered
- Why it matters
- What would normally be investigated next
- Which tools or techniques could be appropriate
- What the learner should record
- Whether a service appears normal or unusual for its port

## Project Goals

The project will initially focus on:

1. Host and port discovery
2. Service and version detection
3. Service-specific enumeration guidance
4. Web enumeration
5. Structured note taking
6. Findings and evidence tracking
7. Reporting

The long-term goal is to develop a guided workflow from reconnaissance through investigation and documentation.

## Current Status

Stages 1 and 2 (host/port discovery and service/version detection) are built around a guided Nmap workflow:

1. Enter and confirm a target (IPv4, IPv6 or hostname, with DNS enrichment)
2. Answer guided questions: scan technique, host discovery (`-Pn`), port scope, service detection, OS detection, timing
3. Review a preview of the exact command and what each choice does, then give explicit consent
4. Nmap runs; raw output is shown, plus a structured summary parsed from Nmap's XML
5. The structured results are saved as JSON in `results/` for later stages to load
6. For each open port, "Where to look next" guidance explains what the service is, why it matters, what to check, and which established tools to use

Saved scans can be reviewed later without re-running Nmap: choose **Review a saved scan** at the start menu, pick one from the list, and its results and "Where to look next" guidance are shown again.

Each scan can carry **notes and findings**. After a scan (or when reviewing one), add a note about the whole host or a specific open port, or record a finding with a severity (info, low, medium, high, critical). Findings are listed most severe first.

From the notes menu, **Explore a web service** runs a guided gobuster scan against one of the scan's open web ports. Pick a wordlist (only ones installed on your machine are offered, or give your own), file extensions (suggested from the server, e.g. `.jsp` for Tomcat) and a speed; review the exact command; approve it. Found paths are explained by status code (exists, redirects, needs a login, forbidden) and can be saved as a note on that port, so they appear in the report. gobuster must be installed (`sudo pacman -S gobuster` or `sudo apt install gobuster`).

From the notes menu, **Export a report** writes a Markdown report beside the scan (`scan-<...>.report.md`): a summary, the findings table (most severe first), the open ports, your notes grouped by port, and the exact Nmap command. Paste it into a write-up, GitHub or Obsidian, or hand it to someone.

## Requirements

- Python 3.11 or newer
- Nmap on your `PATH`
- SYN scans (`-sS`) and OS detection (`-O`) need root. In the Dark itself always runs as your normal user; for those scans it offers to run only Nmap with `sudo`, which needs your user to be allowed to use sudo

On Arch-based systems (including Omarchy):

```bash
sudo pacman -S nmap python python-pytest
```

On Debian-based systems (including Kali):

```bash
sudo apt install nmap python3 python3-pytest
```

## Usage

```bash
python3 main.py
```

## Running the Tests

```bash
python3 -m pytest
```

Use `python3 -m pytest` rather than bare `pytest`, so the project root is on the import path. The tests never run Nmap or touch the network. GitHub Actions runs the same suite on Python 3.11, 3.12 and 3.13 for every push and pull request.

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
- **Reports can't be hijacked by what they quote.** Banners and notes are escaped before they go into the Markdown report, so a hostile service banner can't inject HTML (`<script>`), links or emphasis, or break the findings table with a `|` or a line break. The report says that ports and versions come from Nmap and that a version match is a lead, not a confirmed vulnerability.
- **Saved results** get generated file names (never built from the target, so no path traversal), are created without overwriting anything, and are readable only by your user (`0600`). Odd characters from the target are stored as `\uXXXX` escapes.

## Results Files

Each completed scan is saved as `results/scan-<UTC timestamp>-<random>.json`. The file holds a `schema_version`, the target, the scan choices, the exact command that ran, and the parsed results (ports with service, product, version, extra info, SSL tunnel and CPE identifiers; addresses; hostnames; OS guesses; and whether the host seemed down). Notes and findings for a scan are kept in a separate file beside it, `scan-<...>.notes.json`, so the scan file - the evidence - is never rewritten. Notes files are private (`0600`), are saved atomically (written to a temporary file and renamed into place, so a crash can never leave a half-written file), and are checked on load like scan files. If a notes file fails those checks, the tool shows the scan read-only rather than risk overwriting it. `results/*.json` is git-ignored, so scan data is never committed by accident.

## Disclaimer

In the Dark is intended for authorised security testing, cybersecurity education, and defensive use only.

Only scan systems you own or have explicit permission to test.

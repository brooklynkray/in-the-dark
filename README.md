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
  Scan a host, get a ranked plan of where to start, understand every step,<br>
  and write it up. Then drill what you learned until it sticks.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#learn-with-it">Learn with it</a> ·
  <a href="#work-with-it">Work with it</a> ·
  <a href="https://htmlpreview.github.io/?https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/sample-report.html">Sample report</a> ·
  <a href="https://github.com/brooklynkray/in-the-dark/blob/main/docs/THREAT-MODEL.md">Threat model</a>
</p>

---

You run a scan. You get a wall of open ports and version numbers. Then what?

In the Dark answers that. It runs Nmap for you, reads the whole host at once, and tells you **where to start, why it matters, what to check next and which tool to use**, in plain English. It shows every command before it runs, and it never claims a vulnerability it hasn't confirmed.

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/opening-read.png" alt="The HTML report, led by a ranked plan of where to start" width="820">
</p>

## Quick start

You need **Python 3.11+** and **Nmap**. `gobuster` and `searchsploit` are optional, and the tool tells you when a step wants one.

```bash
sudo pacman -S nmap gobuster python-pipx     # Arch, Omarchy
sudo apt install nmap gobuster pipx          # Debian, Ubuntu, Kali

pipx install in-the-dark
in-the-dark
```

<details>
<summary>Get the newest version straight from GitHub, or run it from source</summary>

New features land here before they reach PyPI.

```bash
pipx install --force git+https://github.com/brooklynkray/in-the-dark.git
```

```bash
git clone https://github.com/brooklynkray/in-the-dark.git
cd in-the-dark
python3 -m in_the_dark
```

</details>

> **Only scan machines you own or have permission to test.** New to this? [TryHackMe](https://tryhackme.com), [Hack The Box](https://www.hackthebox.com) and Nmap's own `scanme.nmap.org` are there to be scanned.

## Learn with it

*New in 1.1, which isn't on PyPI yet: for now, install it [straight from GitHub](#quick-start).* These four commands scan nothing and need no internet, so they work on a train. They are also under **Learn** in the start menu.

| Command | What it does |
| --- | --- |
| `in-the-dark explain smb` | Looks up a port, service, Nmap flag or idea. Try `445`, `-sS` or `zone transfer` |
| `in-the-dark drill` | Ten quick questions. The ones you miss come back sooner |
| `in-the-dark practice` | Shows you a made-up scan and asks what you would do first |
| `in-the-dark compare` | Shows what changed between your last two scans of a target |

**The field guide** covers 55 services, scan types and ideas. Each entry gives you a picture to remember it by, what to look for, how to lock it down, and what a defender would see.

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/explain.png" alt="The field guide entry for SMB" width="820">
</p>

**Drills** mix recall with judgement: which port, which flag, and what you would do in a given situation. There are 90 questions, spaced out so that you revise what you are about to forget. Handy for CEH, Security+, PNPT and the like.

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/drill.png" alt="Two scenario questions, one right and one wrong, each explained" width="820">
</p>

## Work with it

**Guided.** Run `in-the-dark` on its own. It walks you through each choice, shows you the exact Nmap command, and asks before it runs.

**Expert.** Give it a target and it runs straight away, so it fits in a script. It still prints the command first.

```bash
in-the-dark 10.10.10.5                           # default scan, no questions
in-the-dark 10.10.10.5 -t syn -O --sudo          # SYN scan and OS detection
in-the-dark scanme.nmap.org -p common --report   # quick scan and a Markdown report
in-the-dark 10.10.10.5 --html                    # an interactive HTML report
in-the-dark 10.10.10.5 -p 80,443 --dry-run       # only show the command
```

Run `in-the-dark --help` for every flag. Exit codes: `0` success, `1` nothing found or nothing to show, `2` bad input.

### What you get from a scan

- **An opening read.** A ranked plan for the whole host: confirmed quick wins first, slow guesswork last. Each move carries its [MITRE ATT&CK](https://attack.mitre.org/) technique. It is built from fixed rules, not AI, so the same scan always gives the same answer.
- **Confirmed facts.** Anonymous FTP, guest SMB, an exposed `.git`, hidden paths in `robots.txt`, names in a certificate, and more, taken from Nmap's own scripts.
- **A playbook for each service.** Web, FTP, SSH, DNS, SMB, Active Directory, databases, mail, SNMP, NFS and others, with commands ready to copy and a note if you don't have the tool.
- **Known-issue leads.** Famous versions such as vsftpd 2.3.4 or Drupalgeddon2 are named with their CVE, always as something to verify.
- **Next steps built in.** Guided `gobuster` for websites, and an offline Exploit-DB search through `searchsploit`.
- **Notes and findings,** rated from info to critical and saved beside the scan.
- **Reports.** Markdown for your write-up, or one self-contained HTML file. Both say how to lock each service down, which is the part a client needs.

<p align="center">
  <img src="https://raw.githubusercontent.com/brooklynkray/in-the-dark/main/docs/images/web-scan.png" alt="A guided gobuster scan, with each path explained by its status code" width="820">
</p>

### Before and after

Scan a host, fix it, scan it again, then run `in-the-dark compare`. It lists new ports, closed ports and changed versions, and warns you if the two scans didn't check the same things.

## Can you trust it?

It runs other programs and reads data from machines you don't control, so this matters.

- **No shell, ever.** Commands are argument lists, so `10.10.10.5; rm -rf ~` is one invalid target, not two commands.
- **No free-text Nmap flags.** Every option maps to a fixed, allowed flag.
- **Only Nmap is ever run as root,** and only when you ask for a scan that needs it.
- **Everything a target sends back is treated as hostile.** Banners are cleaned before they reach your terminal and escaped before they reach a report.
- **Your results stay yours.** They are saved in `results/` where you ran it, readable only by you. Nothing is uploaded and there is no telemetry.

The [threat model](https://github.com/brooklynkray/in-the-dark/blob/main/docs/THREAT-MODEL.md) has the full version, including what it does *not* protect against. Found a hole? See [SECURITY.md](https://github.com/brooklynkray/in-the-dark/blob/main/SECURITY.md).

## Going deeper

In the Dark names the real tools so that you can go and learn them. Good places to start: the [Nmap reference guide](https://nmap.org/book/man.html), the free [Nmap book](https://nmap.org/book/), the [NSE script docs](https://nmap.org/nsedoc/), [gobuster](https://github.com/OJ/gobuster) and [searchsploit](https://www.exploit-db.com/searchsploit).

## Contributing

Ideas, bug reports and corrections to the field guide are all welcome: [open an issue](https://github.com/brooklynkray/in-the-dark/issues) or read [CONTRIBUTING.md](https://github.com/brooklynkray/in-the-dark/blob/main/CONTRIBUTING.md).

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
```

The suite has over 1,500 tests. None of them run Nmap or touch the network, and they pass on Python 3.11, 3.12 and 3.13 for every change.

**Next up:** more practice hosts, more scenario questions, and recognising more kinds of machine from their ports.

## Support

In the Dark is free and open source, and always will be. I build it with the help of AI, but a lot of it is my own thinking. If it helped you, you can [buy me a coffee](https://buymeacoffee.com/brooklynkrm) ☕

## Disclaimer

For authorised security testing, education and defence only. Only scan systems you own or have explicit permission to test. [MIT licensed](https://github.com/brooklynkray/in-the-dark/blob/main/LICENSE).

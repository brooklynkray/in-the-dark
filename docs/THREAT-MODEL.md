# Threat model and security design

This document explains *why* In the Dark is built the way it is: what it is
protecting, who it is protecting against, where its trust boundaries are, and
which concrete control stops each thing that could go wrong. The README's
"How it works safely" section is the short version; this is the reasoned one.

It is written to be falsifiable. Every control points at real code, and the
"residual risks" section is honest about what is *not* defended. If you can get
user input into a command, bypass the flag allow-list, escape the results
directory, or misuse the sudo path, the model is wrong and that is a security
report (see [`SECURITY.md`](../SECURITY.md)).

## 1. What this tool actually is

In the Dark is a Python program that **runs other programs** (Nmap, gobuster),
feeds them input that a human chose, and **parses output that a scanned host
influenced**. That one sentence is the whole security problem:

- It executes external binaries, so **command injection** is the headline risk.
- It takes human input (targets, ports, options), so there is an **input
  boundary** to validate.
- It reads back what Nmap and the target produced, so **tool output is untrusted
  input**, not trusted data.
- It can run Nmap with **root** for some scan types, so a mistake can be a
  mistake *as root*.

The design treats each of those as a boundary with a named control, rather than
sprinkling checks around and hoping.

## 2. Assets - what we are protecting

| Asset | Why it matters |
|-------|----------------|
| The user's machine and shell | The tool runs commands; the worst outcome is arbitrary command or code execution on the operator's own box. |
| The user's root/sudo privilege | Some scans elevate Nmap. A bypass here turns a scanner into a root shell. |
| The user's filesystem | The tool writes scan results and reports. It must not write outside where it should, follow symlinks, or clobber evidence. |
| The integrity of what the operator sees | A pentester *acts* on this output. A forged "[+] Credentials found" line, or a report that misrepresents findings, is a real harm. |
| Scope discipline | Scanning out of scope is a legal and ethical failure, not just a bug. |

## 3. Adversaries - who we are protecting against

- **A hostile or compromised scan target.** This is the main adversary. It fully
  controls its own banners, service/version strings, reverse DNS, TLS
  certificate fields, and therefore Nmap's output about it. It wants to inject
  terminal control sequences, forge tool output, or get a payload into a command
  the operator later copies and runs.
- **A tampered results file on disk.** A saved scan could be edited between runs
  (by another process, another user, or a synced folder) before it is read back.
- **The operator's own mistakes.** Fat-fingering a target, pasting something odd,
  or being tricked by a target into running a "suggested" command. The tool
  should make the safe path the easy one.

Explicitly **out of scope**: a local attacker who already has the operator's
privileges (they have already won), and the security of Nmap/gobuster themselves
(we treat them as trusted binaries on the operator's `PATH`).

## 4. Trust boundaries and data flow

```
  human input                target (hostile)
      │                            │
      ▼                            ▼
 ┌─────────┐   argv list    ┌──────────────┐   raw output   ┌──────────┐
 │ target  │──────────────▶ │  executor    │ ─────────────▶ │  parser  │
 │ + scan  │  (validated,   │ shell=False  │  (untrusted)   │ results  │
 │ config  │   allow-listed)│              │                │          │
 └─────────┘                └──────────────┘                └────┬─────┘
      ▲                                                          │
      │                                                          ▼
  [BOUNDARY 1]                                            ┌──────────────┐
  input validation                                        │ guidance,    │
                                                           │ analysis,    │
  [BOUNDARY 2] ◀── disk ──────────────────────────────────│ reports      │
  saved file read-back                                     └──────┬───────┘
                                                                  │
                                                        [BOUNDARY 3]
                                                      output to screen / file
                                                      (clean + escape)
```

Three boundaries, three controls:

1. **Input in** (human choices to a command): validate and allow-list *before*
   anything is built.
2. **Data back from disk** (a saved results file): re-validate on load, do not
   trust that we wrote it.
3. **Data out** (to the terminal or a report file): everything the target
   influenced is cleaned and escaped at the single point where it leaves.

## 5. Threats and the control for each

### 5.1 Command injection (the headline risk)

**Threat.** User input or target-derived text ends up executed as a shell
command or as an unintended Nmap option.

**Controls.**

- **No shell, ever.** [`executor.py`](../in_the_dark/executor.py) runs an
  `argv` list with `shell=False`, always. There is no `os.system`, no
  `os.popen`, no command-string construction. A target like
  `10.10.10.5; rm -rf ~` arrives at Nmap as one (invalid) argument, never a
  second command.
- **One build site, one run site.** [`scan.build_argv()`](../in_the_dark/scan.py)
  is the only place a command is assembled, and `executor.run()` takes only the
  finished `list[str]` - not the `TargetInfo` or `ScanConfig` - so it *cannot*
  alter a command, only run one that was already built, previewed and approved.
- **No free-text flags.** Every option maps to a fixed, allow-listed constant
  (`FLAG_TECHNIQUE_SYN`, `FLAG_DEFAULT_SCRIPTS`, and so on). There is deliberately
  no "extra flags" box. This is the single most important rule: a free-text flag
  is an injection surface *even without a shell*, because Nmap options like
  `--script` or its output flags can run scripts or write files. Removing that
  box is what stops a root-run Nmap from becoming a root shell.
- **The target is always the last argv element**, and only ever one element.

### 5.2 Malicious target value (option smuggling, traversal)

**Threat.** A target that begins with `-` is read by Nmap as an option; a target
crafted to traverse paths; a target that is really a shell fragment.

**Control.** [`target.py`](../in_the_dark/target.py) validates at the boundary:
only a well-formed IPv4/IPv6 address or a hostname matching a strict per-label
pattern (`[A-Za-z0-9-]`, no leading/trailing hyphen, length limits) is accepted.
Anything starting with `-`, containing a space, a slash, or shell metacharacters
is rejected as invalid before it can reach `build_argv`. The same validation
gates hostnames taken from *script output* (for an `/etc/hosts` suggestion), so a
hostile server cannot smuggle shell syntax into a line the operator might copy.

### 5.3 Forged terminal output / output spoofing

**Threat.** The target controls its banners and therefore Nmap's text about it.
Printed raw, that text can carry ANSI/terminal control sequences to clear the
screen, move the cursor to overwrite earlier lines, set the window title, or use
bidi overrides to forge a line that looks like the tool said it - for example a
fake `[+] Credentials found`. Nmap's XML can legally carry C1 controls such as
U+009B, which many terminals treat like `ESC [`.

**Control.** [`safe_text.py`](../in_the_dark/safe_text.py)'s `clean()` replaces
every control character (Unicode category `Cc`: C0, DEL and C1) and every
invisible formatting character (category `Cf`: bidi overrides, zero-width
characters) with the visible replacement character `U+FFFD`. It is applied in
[`cli.py`](../in_the_dark/cli.py) to every string a caller prints, so the single
place output is produced is the single place it is made safe. The tool's *own*
styling escapes are added *after* cleaning, so they are never confused with
target-supplied ones.

### 5.4 Untrusted tool output treated as data

**Threat.** Parsing Nmap's output as if it were trustworthy - over-reading,
trusting a version string as fact, crashing on malformed input.

**Controls.** The parser is defensive and type-checks fields. Guidance and the
opening read **never claim a vulnerability**: an identified product/version
becomes a *lead to verify* (a `searchsploit`/CVE pointer), never a confirmed
finding. Suggested tools are checked against the operator's `PATH` before being
recommended. The reasoning in [`analysis.py`](../in_the_dark/analysis.py) is
deterministic and derives only from what Nmap actually observed - there is no
model or guesswork inventing findings.

### 5.5 Privilege misuse (the sudo path)

**Threat.** Elevation that is silent, broader than needed, or sits on a hidden
password prompt.

**Controls.**

- Only **Nmap** is ever elevated, and only for scan types that require it (SYN,
  OS detection, UDP). Input handling, parsing, saving and report-writing never
  run as root.
- When a scan needs root, the preview shows the exact `sudo -n -- nmap ...`
  command and the approval says so. `-n` means sudo never prompts; `--` ends
  sudo's own option parsing so nothing after it can be read as a sudo option.
- `authenticate_sudo()` runs the fixed command `sudo -v` (it takes no arguments,
  so nothing can be appended) to let the operator enter their password **in the
  open, first**. The scan then runs with `-n`, so sudo can never sit on a hidden
  prompt mid-scan.
- Nothing in the tool *decides* to use sudo on its own: a sudo prefix only ever
  arrives as part of an argv the operator has already previewed and approved.

### 5.6 Filesystem threats (traversal, symlink, clobbering evidence)

**Threat.** Writing outside the results directory, following a symlink to
overwrite something, or rewriting the scan file (the evidence).

**Controls** (in [`storage.py`](../in_the_dark/storage.py)). Saved results get
**generated** file names (`scan-<UTC timestamp>-<random>.json`) never built from
the target, so a target string cannot cause path traversal. Files are never
overwritten, are written atomically, and are created readable only by the owner
(`0600`). Notes and findings live in a *separate* `scan-<...>.notes.json`, so the
scan file - the evidence - is never rewritten when notes change.

### 5.7 Tampered results file on read-back (Boundary 2)

**Threat.** A results file edited between runs, or a planted file, is loaded and
trusted.

**Controls.** The loader only lists files matching the generated name pattern,
opens them **without following symlinks**, caps the file size, checks the
`schema_version`, type-checks every field, and runs text through `clean()` on the
way back in. A file that fails any check is skipped with a reason, never
partially loaded.

### 5.8 Report injection (Boundary 3)

**Threat.** A hostile banner or a crafted note injects markup, script, or links
into an exported report, or breaks its structure.

**Controls.** Both report writers escape untrusted text before it is embedded:
[`report_html.py`](../in_the_dark/report_html.py) runs every target/note string
through `clean()` then `html.escape()`, so a banner cannot inject HTML or script;
[`report.py`](../in_the_dark/report.py) escapes for Markdown. The HTML report is
fully **self-contained** (inline CSS/JS, no network), and its *only* links point
at `attack.mitre.org`, built from fixed MITRE ATT&CK technique IDs - never from
anything the target supplied.

### 5.9 The web step (gobuster)

The web content-discovery step follows the same rules as the Nmap path: no shell,
no free-text gobuster flags, the target is **re-validated** from the saved scan
(not trusted because it is on disk), a custom wordlist must be a real file passed
as an absolute path, and output is parsed defensively, capped and cleaned.

## 6. Residual risks and honest limits

No model is complete. What this design does **not** claim to defend:

- **Nmap and gobuster themselves.** They are trusted binaries. A vulnerability in
  Nmap, or a malicious binary planted earlier on the operator's `PATH`, is
  outside this model.
- **A target that attacks Nmap's parser or the network stack.** We defend against
  what Nmap *reports*; we do not defend Nmap's own handling of hostile packets.
- **An operator who disables the safeguards** by editing the source. The controls
  protect against hostile input and targets, not against the operator choosing to
  remove them.
- **Scope and legality.** The tool states "authorised use only" and validates
  targets, but it cannot know whether a given host is in scope. That judgement
  stays with the operator.
- **Denial of a copy-paste footgun is partial.** Suggested commands are built from
  validated values, but a determined operator can always run anything by hand;
  the tool reduces, not eliminates, the chance of pasting something harmful.

## 7. Assumptions

- The operator is authorised to scan the target.
- `nmap` and `gobuster` on `PATH` are the genuine tools.
- The machine's own account security (who can read `0600` files, who can write
  the results directory) is sound.
- The terminal honours standard control sequences (hence why cleaning them
  matters) but is not itself malicious.

## 8. Testing this model (responsible disclosure)

This section is an invitation to help harden In the Dark, not a guide to
attacking anyone with it. The code is open source, so its defences are meant to
be examined in the open: a control you can only trust because nobody has looked
at it is not a control at all. Every claim above is a boundary the tool asserts
it holds. If you can make one fail, that is a finding worth reporting.

The most valuable reports break one of these boundaries:

1. Getting user- or target-controlled input into an executed command.
2. Bypassing the flag allow-list or the target validation.
3. Escaping the results directory, or getting a symlink followed on read-back.
4. Making the tool print a forged line that looks like its own output.
5. Getting markup or script into an exported report.

Please report anything you find **privately** - not in a public issue - via the
process in [`SECURITY.md`](../SECURITY.md). You will get an acknowledgement and,
where it is a real issue, a fix and credit.

#!/usr/bin/env python3
"""
executor.py
-----------

Process execution for In the Dark.

This module owns the one place an argv list is actually run. It takes
the exact list[str] scan.build_argv() produced and nothing else - no
TargetInfo, no ScanConfig - so it cannot construct or alter a command,
only execute one that has already been built, previewed, and
consented to.

- ExecutionResult: an immutable, structured outcome that makes normal
  success, a non-zero exit, a missing executable, and a timeout
  distinguishable without parsing an exception string.
- run(): executes argv via subprocess with shell=False, always. On a
  timeout it sends SIGTERM and only kills the process if it ignores
  that (see _stop()).
- authenticate_sudo(): runs the fixed command "sudo -v" so the user
  can enter their password before a scan that was approved to run
  Nmap with sudo. It takes no arguments, so nothing can be added to
  that command.

No shell, no os.system(), no os.popen(), no command-string
construction, no output parsing. This module never decides to use
sudo: a sudo prefix only ever arrives as part of an argv the user has
already previewed and approved. What Nmap printed is returned as-is
for the caller to display.
"""

import subprocess
from dataclasses import dataclass

# A process timeout, not a scan timeout - this is "give up waiting on
# the OS process" (used verbatim by callers today), not Nmap's own
# -T0..-T5 timing templates, which are a separate, later concept.
DEFAULT_TIMEOUT_SECONDS = 300

# How long a timed-out process gets to exit after SIGTERM before it is
# killed outright. Nmap normally exits within a second of SIGTERM.
STOP_GRACE_SECONDS = 5


@dataclass(frozen=True)
class ExecutionResult:
    """
    The outcome of running one argv list.

    `return_code` is None whenever no process actually finished
    (executable not found, or it timed out) - callers should check
    `executable_not_found` and `timed_out` first, not infer the
    outcome from `return_code` alone.
    """

    return_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    executable_not_found: bool


def run(argv, timeout=DEFAULT_TIMEOUT_SECONDS):
    """
    Execute argv and return a structured ExecutionResult.

    argv is passed to subprocess.run() exactly as given - a list,
    with shell=False - never joined into a string, never re-parsed,
    never modified. This function has no idea what argv represents;
    it is not Nmap-specific.
    """

    try:
        process = subprocess.Popen(
            argv,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError:
        return ExecutionResult(
            return_code=None,
            stdout="",
            stderr="",
            timed_out=False,
            executable_not_found=True,
        )

    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        stdout, stderr = _stop(process)
        return ExecutionResult(
            return_code=None,
            stdout=stdout or "",
            stderr=stderr or "",
            timed_out=True,
            executable_not_found=False,
        )

    return ExecutionResult(
        return_code=process.returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        executable_not_found=False,
    )


def _stop(process):
    """
    Stop a process that ran past its timeout: SIGTERM first, SIGKILL
    only if it is still running after STOP_GRACE_SECONDS.

    Why not SIGKILL straight away (what subprocess.run() does): when the
    scan runs as `sudo -n -- nmap ...`, the process we started is sudo,
    not Nmap. sudo passes SIGTERM on to Nmap, so Nmap stops cleanly. A
    SIGKILL can't be caught, so sudo would die without telling Nmap -
    and whether a root Nmap is then left running depends on the sudo
    version and its use_pty setting (issue #8). Asking politely first
    makes this safe on every distribution.

    Returns whatever output the process wrote before it stopped.
    """

    process.terminate()
    try:
        return process.communicate(timeout=STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()


def authenticate_sudo():
    """
    Ask sudo to authenticate this user, interactively, before a scan
    that needs root. Returns True if sudo accepted the user, False if
    it refused (wrong password, not allowed to use sudo) or sudo isn't
    installed.

    Deliberately not captured: sudo's password prompt has to reach the
    user's terminal. The scan itself then runs with "sudo -n", which
    never prompts, so a password prompt can never be hidden inside
    captured output or eat into the scan timeout. There is no timeout
    here either - sudo applies its own password timeout.
    """

    try:
        completed = subprocess.run(["sudo", "-v"], shell=False)
    except FileNotFoundError:
        return False

    return completed.returncode == 0

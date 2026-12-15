#!/usr/bin/env python3
"""
storage.py
----------

Saving a finished scan to disk as JSON, so later stages (service
enumeration guidance, notes, findings, reporting) have something to
load instead of re-running Nmap.

This module owns the one place In the Dark writes results files, and
the one place it reads them back (see "Loading saved scans back"
below). Saving is split into two parts on purpose:

- build_scan_record(): pure - turns the target, the approved
  ScanConfig, the exact argv that ran and the parsed ScanResult into
  a plain dict. No filesystem, easy to test.
- save_scan_record(): the only function here that touches the disk.

Security decisions, stated so they're easy to explain:

- The file name is generated (UTC timestamp + random suffix) and is
  NEVER built from the target or any other user input. A target such
  as "../../home/you/.bashrc" can't steer where the file lands, so
  path traversal isn't possible by construction. The final path is
  still checked to sit directly inside the results directory, as
  defence in depth.
- Files are created with os.open(O_CREAT | O_EXCL) and mode 0600:
  O_EXCL refuses to overwrite anything already at that path (including
  a planted symlink), and 0600 means only your user can read the
  results. Scan results describe a target's exposure, so they're
  treated as sensitive by default.
- json.dump() keeps its default ensure_ascii=True, so any odd
  characters in target-supplied strings (banners, product names) are
  written as \\uXXXX escapes. Running `cat` on a results file can't
  feed control characters to your terminal.

The record carries a `schema_version`. If the shape ever changes,
bump it, so a loader in a later stage can tell old files from new.
"""

import dataclasses
import enum
import json
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

from in_the_dark import results
from in_the_dark.safe_text import clean as clean_text

SCHEMA_VERSION = 1

# A "results" folder in whatever directory the tool is run from. For a
# pentest you work from an engagement folder, so each engagement keeps its
# own results together; installed globally, it writes beside where you are,
# not inside the Python package. Resolved at use time, so it follows the
# current working directory. .gitignore excludes results/*.json from commits.
DEFAULT_RESULTS_DIR = Path("results")


def _to_jsonable(value):
    """
    Recursively convert dataclasses, enums and tuples into plain JSON
    types. Enums are stored by their .value ("syn", "t4") so the file
    doesn't depend on Python class names.
    """

    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _to_jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
        }

    if isinstance(value, enum.Enum):
        return value.value

    if isinstance(value, (list, tuple)):
        return [_to_jsonable(item) for item in value]

    if isinstance(value, dict):
        return {key: _to_jsonable(item) for key, item in value.items()}

    return value


def build_scan_record(target_info, scan_config, argv, scan_result, created_at):
    """
    Build the dict that gets saved for one scan.

    `argv` is the exact command that ran, including the -oX path to
    the (by now deleted) temporary XML file - it is kept verbatim as
    an honest record of what was executed. `xml_output_path` is left
    out of the scan configuration, since it's tool plumbing rather
    than a choice the learner made.
    """

    config = _to_jsonable(scan_config)
    config.pop("xml_output_path", None)

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "in-the-dark",
        "created_at": created_at.isoformat(),
        "target": _to_jsonable(target_info),
        "scan_config": config,
        "command": list(argv),
        "host_seems_down": scan_result.host_seems_down,
        "result": _to_jsonable(scan_result),
    }


def _results_file_name(created_at):
    """
    Generate a results file name from the time and a random suffix.
    Never derived from user input - see the module docstring.
    """

    timestamp = created_at.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"scan-{timestamp}-{secrets.token_hex(4)}.json"


def save_scan_record(record, created_at, results_dir=DEFAULT_RESULTS_DIR):
    """
    Write `record` as JSON to a new file in `results_dir` and return
    its Path.

    Raises OSError (including FileExistsError) if the directory can't
    be created or the file can't be written - the caller decides how
    to report that, since a failed save must not crash a scan that
    already finished.
    """

    results_dir = Path(results_dir)
    results_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    path = results_dir / _results_file_name(created_at)

    # Defence in depth: the name is generated, so this should always
    # hold - but if a future change ever lets input reach the name,
    # this refuses to write anywhere outside the results directory.
    if path.resolve().parent != results_dir.resolve():
        raise OSError(f"Refusing to write outside {results_dir}: {path}")

    file_descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    with os.fdopen(file_descriptor, "w", encoding="utf-8") as results_file:
        json.dump(record, results_file, indent=2)
        results_file.write("\n")

    return path


def now_utc():
    """The current time in UTC. Its own function so tests can replace it."""

    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Loading saved scans back
# ---------------------------------------------------------------------------
#
# A results file sits on disk between runs, so by the time it is read
# back it is untrusted input: it may have been edited by hand, damaged,
# replaced, or written by a newer version of the tool. The loader
# therefore checks everything it uses rather than trusting the shape
# save_scan_record() wrote:
#
# - Only files whose names match the generated pattern are listed, and
#   the user picks from that list - no typed paths, so no path traversal.
# - Files are opened with O_NOFOLLOW and must be regular files under a
#   size cap, so a planted symlink (e.g. to /dev/zero or another user's
#   file) or a huge file is refused rather than read.
# - schema_version and the tool name must match exactly; an unknown
#   version is refused, never guessed at.
# - Every field is type-checked, and every string has control and
#   formatting characters replaced. JSON can carry a raw ESC character
#   (\u001b) that Nmap's XML never could, so without this a tampered
#   file could send escape sequences to the terminal when displayed.
# - Any problem raises RecordError with a plain reason; nothing here
#   crashes on bad input.

RESULTS_FILE_PATTERN = re.compile(r"scan-\d{8}T\d{6}Z-[0-9a-f]{8}\.json")

# Real records are a few KB; this leaves ample room for large scans.
MAX_RECORD_BYTES = 5 * 1024 * 1024


class RecordError(ValueError):
    """A saved results file that can't safely be loaded."""


@dataclasses.dataclass(frozen=True)
class SavedScan:
    """One saved scan, loaded and checked, ready to display."""

    path: Path
    created_at: str
    target: str
    scan_result: results.ScanResult
    command: tuple[str, ...] = ()

    @property
    def open_port_count(self):
        host = self.scan_result.host
        if host is None:
            return 0
        return sum(1 for port in host.ports if port.state == "open")


def _get(data, key, kind, *, optional=False, where="record"):
    """
    Fetch data[key] and check its type. `kind` is str, int or list.
    Strings come back cleaned. bool is refused where an int is wanted,
    since JSON true/false would otherwise pass as 1/0.
    """

    if not isinstance(data, dict):
        raise RecordError(f"{where} is not an object")

    value = data.get(key)

    if value is None:
        if optional:
            return None
        raise RecordError(f"{where} is missing '{key}'")

    if kind is int and (isinstance(value, bool) or not isinstance(value, int)):
        raise RecordError(f"{where}: '{key}' should be a whole number")

    if not isinstance(value, kind):
        raise RecordError(f"{where}: '{key}' has the wrong type")

    return clean_text(value) if kind is str else value


def _scripts_from_list(items, where):
    """
    Rebuild script results. Output keeps its line breaks (they carry
    meaning in script output), but every line is cleaned like any
    other text from the file, and the caps from results.py apply
    again, since the file may have been edited.
    """

    if items is None:
        return ()
    if not isinstance(items, list):
        raise RecordError(f"{where}: 'scripts' should be a list")

    scripts = []
    for item in items[:results.MAX_SCRIPTS]:
        script_id = _get(item, "id", str, where=f"{where} script")
        if not isinstance(item.get("output"), str):
            raise RecordError(f"{where} script: 'output' should be text")
        output = item["output"][:results.MAX_SCRIPT_OUTPUT + 40]
        output = "\n".join(clean_text(line) for line in output.split("\n"))
        scripts.append(results.ScriptResult(id=script_id, output=output))
    return tuple(scripts)


def _port_from_dict(data):
    where = "port entry"
    number = _get(data, "port", int, where=where)
    if not 0 <= number <= 65535:
        raise RecordError(f"{where}: port {number} is out of range")

    confidence = _get(data, "confidence", int, optional=True, where=where)
    cpes = _get(data, "cpes", list, optional=True, where=where) or []
    if not all(isinstance(cpe, str) for cpe in cpes):
        raise RecordError(f"{where}: 'cpes' should be a list of text")

    return results.PortResult(
        port=number,
        protocol=_get(data, "protocol", str, where=where),
        state=_get(data, "state", str, where=where),
        service=_get(data, "service", str, optional=True, where=where),
        product=_get(data, "product", str, optional=True, where=where),
        version=_get(data, "version", str, optional=True, where=where),
        extrainfo=_get(data, "extrainfo", str, optional=True, where=where),
        tunnel=_get(data, "tunnel", str, optional=True, where=where),
        method=_get(data, "method", str, optional=True, where=where),
        confidence=confidence,
        cpes=tuple(clean_text(cpe) for cpe in cpes),
        reason=_get(data, "reason", str, optional=True, where=where),
        scripts=_scripts_from_list(data.get("scripts"), where),
    )


def _list_of(data, key, build):
    """Build a tuple from an optional list field, one item at a time."""

    items = _get(data, key, list, optional=True, where="host") or []
    return tuple(build(item) for item in items)


def _host_from_dict(data):
    def address(item):
        return results.Address(
            addr=_get(item, "addr", str, where="address"),
            addrtype=_get(item, "addrtype", str, where="address"),
        )

    def os_match(item):
        return results.OsMatch(
            name=_get(item, "name", str, where="OS match"),
            accuracy=_get(item, "accuracy", int, optional=True, where="OS match"),
        )

    def extra_ports(item):
        return results.ExtraPorts(
            state=_get(item, "state", str, where="extra ports"),
            count=_get(item, "count", int, where="extra ports"),
        )

    def hostname(item):
        if not isinstance(item, str):
            raise RecordError("host: 'hostnames' should be a list of text")
        return clean_text(item)

    return results.HostResult(
        status=_get(data, "status", str, where="host"),
        ports=_list_of(data, "ports", _port_from_dict),
        status_reason=_get(data, "status_reason", str, optional=True, where="host"),
        addresses=_list_of(data, "addresses", address),
        hostnames=_list_of(data, "hostnames", hostname),
        os_matches=_list_of(data, "os_matches", os_match),
        extra_ports=_list_of(data, "extra_ports", extra_ports),
        host_scripts=_scripts_from_list(data.get("host_scripts"), "host"),
    )


def scan_result_from_dict(data):
    """Rebuild a results.ScanResult from a saved record's 'result'."""

    where = "result"
    host_data = _get(data, "host", dict, optional=True, where=where)

    return results.ScanResult(
        host=_host_from_dict(host_data) if host_data is not None else None,
        hosts_up=_get(data, "hosts_up", int, optional=True, where=where),
        hosts_down=_get(data, "hosts_down", int, optional=True, where=where),
        exit_status=_get(data, "exit_status", str, optional=True, where=where),
        error_message=_get(data, "error_message", str, optional=True, where=where),
    )


def _read_record_file(path):
    """
    Read a results file without following symlinks, refusing anything
    that isn't a regular file or is larger than MAX_RECORD_BYTES.
    """

    # O_NONBLOCK: opening a planted named pipe (FIFO) would otherwise
    # hang here waiting for a writer. It has no effect on regular files.
    try:
        file_descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except OSError as error:
        raise RecordError(f"can't open the file ({error.strerror})") from error

    # Check the type on the open descriptor, before wrapping it, so a
    # directory or device is refused (and the descriptor closed) rather
    # than raising an unexpected error.
    info = os.fstat(file_descriptor)
    if not stat.S_ISREG(info.st_mode):
        os.close(file_descriptor)
        raise RecordError("not a regular file")

    with os.fdopen(file_descriptor, "rb") as record_file:
        if info.st_size > MAX_RECORD_BYTES:
            raise RecordError("file is too large to be a results file")
        # Read one byte past the cap in case the file grew after fstat().
        raw = record_file.read(MAX_RECORD_BYTES + 1)

    if len(raw) > MAX_RECORD_BYTES:
        raise RecordError("file is too large to be a results file")

    return raw


def load_scan_record(path):
    """
    Load and check one saved results file. Returns a SavedScan, or
    raises RecordError saying why the file can't be trusted.
    """

    path = Path(path)
    raw = _read_record_file(path)

    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RecordError("not valid JSON") from error

    if not isinstance(record, dict):
        raise RecordError("not a results record")

    if record.get("tool") != "in-the-dark":
        raise RecordError("not an In the Dark results file")

    version = record.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise RecordError(
            f"unsupported schema_version {version!r} "
            f"(this version reads {SCHEMA_VERSION})"
        )

    target_data = _get(record, "target", dict)

    return SavedScan(
        path=path,
        created_at=_get(record, "created_at", str),
        target=_get(target_data, "value", str, where="target"),
        scan_result=scan_result_from_dict(_get(record, "result", dict)),
        command=_command_from_record(record),
    )


def _command_from_record(record):
    """The argv that ran, as cleaned text. Optional: older files may lack it."""

    command = _get(record, "command", list, optional=True) or []
    if not all(isinstance(part, str) for part in command):
        raise RecordError("record: 'command' should be a list of text")
    return tuple(clean_text(part) for part in command)


def write_private_atomic(path, text):
    """
    Write `text` to `path`, replacing any existing file atomically.

    The text goes to a new private (0600) temporary file in the same
    directory, is flushed to disk, then renamed over `path`. A crash or
    full disk mid-write leaves the old file intact, and rename()
    replaces a symlink at `path` rather than writing through it.
    Raises OSError on failure, after removing the temporary file.
    """

    path = Path(path)
    temp_path = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    file_descriptor = os.open(
        temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as out_file:
            out_file.write(text)
            out_file.flush()
            os.fsync(out_file.fileno())
        os.replace(temp_path, path)
    except BaseException:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise

    return path


def list_saved_scans(results_dir=DEFAULT_RESULTS_DIR):
    """
    Load every saved scan in `results_dir`, newest first.

    Returns (scans, skipped): `skipped` is a list of (file name, reason)
    for files that look like results files but failed the checks, so
    the caller can say so instead of hiding them. Files whose names
    don't match the generated pattern are ignored entirely. A missing
    results directory simply means no scans yet.
    """

    results_dir = Path(results_dir)
    if not results_dir.is_dir():
        return [], []

    scans, skipped = [], []

    # The generated names start with a UTC timestamp, so sorting them
    # in reverse is newest first without trusting anything inside.
    names = sorted(
        (
            entry.name for entry in results_dir.iterdir()
            if RESULTS_FILE_PATTERN.fullmatch(entry.name)
        ),
        reverse=True,
    )

    for name in names:
        try:
            scans.append(load_scan_record(results_dir / name))
        except RecordError as error:
            skipped.append((name, str(error)))

    return scans, skipped

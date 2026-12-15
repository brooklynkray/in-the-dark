#!/usr/bin/env python3
"""
notes.py
--------

Notes and findings attached to a saved scan.

A learner's notes ("anonymous FTP login works", "found /admin") live in
their own file next to the scan they belong to:

    results/scan-20261215T193601Z-858db719.json        <- what Nmap saw
    results/scan-20261215T193601Z-858db719.notes.json  <- what you found

Keeping them apart is deliberate: the scan file is the evidence and is
never rewritten, while notes change every time the learner adds or
removes one. A note can be marked as a finding with a severity, which
is what a report is later built from.

Security decisions:

- The notes path is derived only from the scan file's own generated
  name, never from user input, so it can't point anywhere else.
- Notes files are read with the same checks as scan files (no
  symlinks, regular files only, size cap, exact schema version, every
  field type-checked and cleaned of control characters).
- Saving writes a new private (0600) temporary file in the same
  directory and atomically renames it over the old one, so a crash or
  a full disk mid-save never leaves a half-written notes file.
- Note text is length-limited and stored as typed; it is cleaned when
  read back and when shown, like every other piece of text.
"""

import enum
import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import storage
from safe_text import clean

NOTES_SCHEMA_VERSION = 1
NOTES_TOOL = "in-the-dark-notes"
NOTES_SUFFIX = ".notes.json"

MAX_NOTE_LENGTH = 2000
MAX_NOTES = 1000


class Severity(enum.Enum):
    """How serious a finding is, lowest first."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def label(self):
        return self.value.upper()

    @property
    def rank(self):
        return list(Severity).index(self)


@dataclass(frozen=True)
class Note:
    """
    One note. `port` is None for a note about the whole host.
    `severity` is None for a plain note, or set for a finding.
    """

    created_at: str
    text: str
    port: int | None = None
    protocol: str | None = None
    severity: Severity | None = None

    @property
    def is_finding(self):
        return self.severity is not None

    @property
    def where(self):
        """'22/tcp' or 'host', for display."""
        if self.port is None:
            return "host"
        return f"{self.port}/{self.protocol or 'tcp'}"


@dataclass(frozen=True)
class NoteBook:
    """All the notes for one scan, in the order they were added."""

    notes: tuple[Note, ...] = field(default_factory=tuple)

    def add(self, note):
        if len(self.notes) >= MAX_NOTES:
            raise ValueError(f"A scan can hold at most {MAX_NOTES} notes.")
        return NoteBook(self.notes + (note,))

    def remove(self, index):
        """Remove the note at `index` (0-based)."""
        if not 0 <= index < len(self.notes):
            raise IndexError(index)
        return NoteBook(self.notes[:index] + self.notes[index + 1:])

    def for_port(self, port, protocol):
        return [
            note for note in self.notes
            if note.port == port and (note.protocol or "tcp") == protocol
        ]

    def host_notes(self):
        return [note for note in self.notes if note.port is None]

    def findings(self):
        """Findings, most severe first, oldest first within a severity."""
        found = [note for note in self.notes if note.is_finding]
        return sorted(found, key=lambda note: -note.severity.rank)


def validate_text(text):
    """
    Check a note typed by the user. Returns the trimmed text, or raises
    ValueError with a reason to show them.
    """

    text = text.strip()
    if not text:
        raise ValueError("A note can't be empty.")
    if len(text) > MAX_NOTE_LENGTH:
        raise ValueError(
            f"Keep a note under {MAX_NOTE_LENGTH} characters "
            f"(this one is {len(text)})."
        )
    return text


def notes_path_for(scan_path):
    """
    The notes file that belongs to a scan file. Refuses anything that
    isn't a generated scan file name, so this can only ever produce a
    sibling of a real scan file.
    """

    scan_path = Path(scan_path)
    if not storage.RESULTS_FILE_PATTERN.fullmatch(scan_path.name):
        raise ValueError(f"Not a results file name: {scan_path.name}")
    return scan_path.with_name(scan_path.name[:-len(".json")] + NOTES_SUFFIX)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _note_from_dict(data):
    get = storage._get
    where = "note"

    port = get(data, "port", int, optional=True, where=where)
    if port is not None and not 0 <= port <= 65535:
        raise storage.RecordError(f"{where}: port {port} is out of range")

    severity_value = get(data, "severity", str, optional=True, where=where)
    try:
        severity = Severity(severity_value) if severity_value else None
    except ValueError as error:
        raise storage.RecordError(
            f"{where}: unknown severity {severity_value!r}"
        ) from error

    text = get(data, "text", str, where=where)
    if len(text) > MAX_NOTE_LENGTH:
        raise storage.RecordError(f"{where}: text is too long")

    return Note(
        created_at=get(data, "created_at", str, where=where),
        text=text,
        port=port,
        protocol=get(data, "protocol", str, optional=True, where=where),
        severity=severity,
    )


def load_notes(scan_path):
    """
    Load the notes for a scan. No notes file yet means an empty
    NoteBook. A notes file that fails the checks raises RecordError,
    so the caller can refuse to overwrite it by accident.
    """

    path = notes_path_for(scan_path)
    if not os.path.lexists(path):
        return NoteBook()

    raw = storage._read_record_file(path)

    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise storage.RecordError("notes file is not valid JSON") from error

    if not isinstance(record, dict) or record.get("tool") != NOTES_TOOL:
        raise storage.RecordError("not an In the Dark notes file")

    version = record.get("schema_version")
    if isinstance(version, bool) or version != NOTES_SCHEMA_VERSION:
        raise storage.RecordError(
            f"unsupported notes schema_version {version!r}"
        )

    items = storage._get(record, "notes", list)
    if len(items) > MAX_NOTES:
        raise storage.RecordError("notes file holds too many notes")

    return NoteBook(tuple(_note_from_dict(item) for item in items))


# ---------------------------------------------------------------------------
# Saving
# ---------------------------------------------------------------------------

def _note_to_dict(note):
    return {
        "created_at": note.created_at,
        "port": note.port,
        "protocol": note.protocol,
        "severity": note.severity.value if note.severity else None,
        "text": note.text,
    }


def save_notes(scan_path, notebook):
    """
    Write the notes for a scan, replacing any earlier version
    atomically. Returns the notes file's Path. Raises OSError if it
    can't be written; the old file, if any, is then left untouched.
    """

    path = notes_path_for(scan_path)
    record = {
        "schema_version": NOTES_SCHEMA_VERSION,
        "tool": NOTES_TOOL,
        "scan_file": Path(scan_path).name,
        "notes": [_note_to_dict(note) for note in notebook.notes],
    }

    temp_path = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    file_descriptor = os.open(
        temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as notes_file:
            json.dump(record, notes_file, indent=2)
            notes_file.write("\n")
            notes_file.flush()
            os.fsync(notes_file.fileno())
        # rename() replaces a symlink at `path` itself rather than
        # writing through it, so a planted link can't redirect the save.
        os.replace(temp_path, path)
    except BaseException:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise

    return path


def describe(note):
    """One display line for a note, e.g. '[HIGH] 21/tcp  anonymous login works'."""

    tag = f"[{note.severity.label}] " if note.is_finding else ""
    return clean(f"{tag}{note.where}  {note.text}")

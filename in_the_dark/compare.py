#!/usr/bin/env python3
"""
compare.py
----------

What changed between two saved scans of the same target: ports that
opened, ports that closed, and services whose version moved.

For a tester this is the retest ("did they fix it?"). For a defender it
is the useful half of regular scanning, because a new open port nobody
expected matters more than the forty that were there last week.

Pure: it takes two loaded scans and returns a Comparison. It is careful
about one trap. If the two scans did not look at the same things, a port
missing from one proves nothing, so that is reported as a caution rather
than left for the reader to notice.
"""

from dataclasses import dataclass

from in_the_dark.results import PortResult


@dataclass(frozen=True)
class Change:
    """The same open port, seen differently in each scan."""

    before: PortResult
    after: PortResult


@dataclass(frozen=True)
class Comparison:
    opened: tuple[PortResult, ...]
    closed: tuple[PortResult, ...]
    changed: tuple[Change, ...]
    unchanged: int
    cautions: tuple[str, ...]

    @property
    def is_same(self):
        return not (self.opened or self.closed or self.changed)


def describe_software(port):
    """'Apache httpd 2.4.52', falling back to the service name."""
    parts = [part for part in (port.product, port.version) if part]
    return " ".join(parts) or port.service or "unknown service"


def _open_ports(saved):
    host = saved.scan_result.host
    if host is None:
        return {}
    return {(p.port, p.protocol): p for p in host.ports if p.state == "open"}


def _options_used(saved):
    """The Nmap options that ran, without sudo or the temporary file."""
    options, skip = [], False
    for part in saved.command:
        if skip:
            skip = False
        elif part == "-oX":
            skip = True
        elif part not in ("sudo", "-n", "--"):
            options.append(part)
    return options


def compare(before, after):
    """Compare two storage.SavedScan objects, older one first."""
    old, new = _open_ports(before), _open_ports(after)

    changed, unchanged = [], 0
    for key in sorted(old.keys() & new.keys()):
        a, b = old[key], new[key]
        if (a.service, a.product, a.version) == (b.service, b.product, b.version):
            unchanged += 1
        else:
            changed.append(Change(a, b))

    cautions = []
    if before.target != after.target:
        cautions.append("These scans are of two different targets.")
    for label, saved in (("earlier", before), ("later", after)):
        if saved.scan_result.host_seems_down:
            cautions.append(
                f"The host looked down in the {label} scan, so its ports "
                "were never checked."
            )
        elif saved.scan_result.exit_status == "error":
            cautions.append(f"Nmap reported an error in the {label} scan, "
                            "so it may be incomplete.")
    if _options_used(before) != _options_used(after):
        cautions.append(
            "The two scans used different options. A port may be missing "
            "because it was not checked, not because it closed."
        )

    return Comparison(
        opened=tuple(new[key] for key in sorted(new.keys() - old.keys())),
        closed=tuple(old[key] for key in sorted(old.keys() - new.keys())),
        changed=tuple(changed),
        unchanged=unchanged,
        cautions=tuple(cautions),
    )


def latest_pair(scans, target=None):
    """
    The two newest scans of one target, as (before, after), or None.
    `scans` is newest first, as storage.list_saved_scans() returns them.
    With no target, uses the most recently scanned one that has a pair.
    """
    seen = {}
    for saved in scans:
        if target is not None and saved.target.lower() != target.lower():
            continue
        if saved.target in seen:
            return saved, seen[saved.target]
        seen[saved.target] = saved
    return None

"""In the Dark: guided security reconnaissance and enumeration.

A single package so the tool installs as the `in-the-dark` command. The
modules keep their own jobs (scan, results, guidance, report, ...); this
file just marks the directory as a package and re-exports the version.
"""

from in_the_dark.version import __version__

__all__ = ["__version__"]

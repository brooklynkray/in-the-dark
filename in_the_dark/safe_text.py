#!/usr/bin/env python3
"""
safe_text.py
------------

Making text that came from outside the tool safe to print.

Much of what In the Dark shows is chosen by the target, not by us:
service banners, product and version strings, reverse DNS names,
Nmap's own raw output that echoes them, and anything read back from a
results file. A hostile target can put terminal control sequences in
that text. Printed raw, they can recolour or clear the screen, move
the cursor to overwrite earlier lines, set the window title, or (with
bidi overrides and line breaks) make a line look like something the
tool said - e.g. a fake "[+] Credentials found". Note that Nmap's XML
can legally carry C1 controls such as U+009B, which many terminals
treat exactly like ESC [.

clean() replaces every control character (Unicode category Cc, which
covers C0, DEL and C1, including newlines and tabs) and every invisible
formatting character (category Cf, e.g. bidi overrides and zero-width
characters) with U+FFFD, the visible replacement character. It is
applied in cli.py to every piece of text the caller passes in, so the
one place output is produced is the one place it is made safe. The
tool's own styling escapes are added after cleaning and are unaffected.

Stored data is never cleaned this way: results files keep exactly what
Nmap reported (json.dump escapes it), and cleaning happens on the way
to the screen or on the way back in from disk.
"""

import unicodedata

REPLACEMENT_CHARACTER = "�"

_UNSAFE_CATEGORIES = ("Cc", "Cf")


def clean(text):
    """
    Return `text` with control and formatting characters replaced by
    U+FFFD. Non-string values are converted with str() first, so
    callers can pass numbers without thinking about it.
    """

    if not isinstance(text, str):
        text = str(text)

    if text.isprintable():
        # Fast path: str.isprintable() is False for every Cc and Cf
        # character, so ordinary text skips the per-character check.
        return text

    return "".join(
        REPLACEMENT_CHARACTER
        if unicodedata.category(char) in _UNSAFE_CATEGORIES
        else char
        for char in text
    )

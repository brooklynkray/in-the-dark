"""Lets the tool run as `python3 -m in_the_dark` during development.

The installed `in-the-dark` command uses the same entry point (run).
"""

from in_the_dark.main import run

if __name__ == "__main__":
    run()

#!/usr/bin/env python3
"""
learn.py
--------

The learning side of In the Dark at the terminal: `explain`, `drill`,
`practice` and `compare`, plus the menu that offers them in the guided
flow.

This is the presentation layer for fieldguide.py, drill.py, practice.py
and compare.py, which hold the content and the logic. None of these
commands run a program or send a single packet.
"""

import argparse
import random
from datetime import date

from in_the_dark import cli
from in_the_dark import compare
from in_the_dark import drill
from in_the_dark import fieldguide
from in_the_dark import practice
from in_the_dark import storage

COMMANDS = ("explain", "drill", "practice", "compare")

DEFAULT_QUESTIONS = 10
MAX_QUESTIONS = 100


# ---------------------------------------------------------------------------
# explain
# ---------------------------------------------------------------------------

def show_entry(entry):
    cli.section(entry.name)
    if entry.ports:
        protocol = "udp" if entry.udp else "tcp"
        cli.wrapped_field("Ports", ", ".join(f"{p}/{protocol}" for p in entry.ports))
    cli.wrapped_field("What it is", entry.what)
    cli.wrapped_field("Picture it", entry.picture)
    cli.wrapped_field("Look for", entry.look)
    if entry.defend:
        cli.wrapped_field("Lock it down", entry.defend)
    if entry.spot:
        cli.wrapped_field("Defenders see", entry.spot)
    if entry.mix_up:
        cli.wrapped_field("Don't mix up", entry.mix_up)


def show_index():
    headings = (
        (fieldguide.SERVICE, "Services"),
        (fieldguide.SCAN, "Nmap scans and options"),
        (fieldguide.IDEA, "Ideas"),
    )
    cli.section("Field guide")
    for kind, title in headings:
        cli.subsection(title)
        for entry in fieldguide.ENTRIES:
            if entry.kind == kind:
                label = entry.port_label if entry.ports else ""
                cli.line(f"{label:<11}{entry.name}" if kind == fieldguide.SERVICE
                         else entry.name, indent=2)
    print()
    cli.info("Look one up with: in-the-dark explain smb  (or a port, or a flag)")


def explain(text):
    """Show what matches `text`. Returns whether anything did."""
    entries = fieldguide.lookup(text)
    for entry in entries:
        show_entry(entry)
    if entries:
        return True

    cli.warning(f"'{text}' isn't in the field guide.")
    close = fieldguide.suggestions(text)
    if close:
        cli.info(f"Did you mean: {', '.join(close)}?")
    else:
        cli.info("See everything in it with: in-the-dark explain")
    return False


# ---------------------------------------------------------------------------
# drill
# ---------------------------------------------------------------------------

def _ask_option(options):
    """Show lettered options and return the chosen index, or None to stop."""
    letters = "abcdefghijklmnopqrstuvwxyz"[:len(options)]
    cli.menu(list(zip(letters, options)))
    while True:
        choice = input("> ").strip().lower()
        if choice in ("q", "quit", "exit", "stop"):
            return None
        if len(choice) == 1 and choice in letters:
            return letters.index(choice)
        cli.warning(f"Enter a letter from a to {letters[-1]}, or q to stop.")


def _show_standing(progress, today):
    now = drill.standing(progress, today)
    cli.info(
        f"Overall: {now.seen} of {now.total} questions seen, {now.solid} solid, "
        f"{now.due} due now."
    )


def run_drill(count=DEFAULT_QUESTIONS, topic=None, today=None, rng=None):
    """Ask a round of questions, saving after every answer."""
    today = today or date.today()
    rng = rng or random.Random()
    progress = drill.load_progress()
    questions = drill.choose(progress, count, today, rng, topic)

    cli.section("Drill")
    cli.info(f"{len(questions)} questions. Answer with a letter, or q to stop. "
             "Ones you miss come back sooner.")

    right, asked, saved = 0, 0, True
    missed = []
    for number, question in enumerate(questions, 1):
        print()
        cli.paragraph(f"{number}. {question.text}")
        picked = _ask_option(question.options)
        if picked is None:
            break
        asked += 1
        correct = picked == question.answer
        if correct:
            right += 1
            cli.success("Right.")
        else:
            answer = question.options[question.answer]
            missed.append((question.text, answer))
            cli.error(f"Not quite. The answer is: {answer}")
        cli.paragraph(question.because, indent=4)
        progress[question.key] = drill.after_answer(
            progress.get(question.key), correct, today)
        saved = drill.save_progress(progress) and saved

    print()
    if asked:
        cli.section("Score")
        cli.info(f"{right} out of {asked}.")
        if missed:
            print()
            cli.line("Worth another look:")
            for text, answer in missed:
                cli.paragraph(text, indent=2)
                cli.paragraph(f"Answer: {answer}", indent=6)
        if not saved:
            cli.warning("Your progress couldn't be saved, so this round won't count.")
    _show_standing(progress, today)


# ---------------------------------------------------------------------------
# practice
# ---------------------------------------------------------------------------

def run_practice(show_read, key=None, rng=None):
    """
    Read a made-up scan and pick the first move, then see the tool's own
    reasoning. `show_read` displays an opening read (main.py owns that).
    """
    rng = rng or random.Random()
    host = practice.by_key(key) if key else rng.choice(practice.HOSTS)

    cli.section(f"Practice host: {host.name}")
    cli.info("Made up for practice. Nothing is being scanned.")
    cli.paragraph(host.story)
    print()
    cli.list_items("Open ports", [
        f"{p.port}/{p.protocol}  {p.service}  {compare.describe_software(p)}"
        for p in host.scan_result.host.ports
    ])
    scripts = [(f"{p.port}/{p.protocol}", s) for p in host.scan_result.host.ports
               for s in p.scripts]
    scripts += [("host", s) for s in host.scan_result.host.host_scripts]
    if scripts:
        cli.list_items("What Nmap's scripts said", [
            f"{where}  {s.id}: {' / '.join(s.output.splitlines())}" for where, s in scripts
        ])

    print()
    cli.line("What would you do first?")
    question = practice.challenge(host, rng)
    picked = _ask_option(question.options)
    if picked is None:
        return
    if picked in question.right:
        cli.success("Good call. Here is the full reasoning.")
    else:
        best = question.options[question.right[0]]
        cli.warning(f"There's a quicker way in: {best.lower()}. Here is why.")
    show_read(host.address, host.scan_result)


# ---------------------------------------------------------------------------
# compare
# ---------------------------------------------------------------------------

def show_comparison(before, after):
    result = compare.compare(before, after)

    cli.section("What changed")
    cli.field("Target", after.target)
    cli.field("Earlier scan", before.created_at[:16].replace("T", " "))
    cli.field("Later scan", after.created_at[:16].replace("T", " "))
    print()

    for caution in result.cautions:
        cli.warning(caution)
    for port in result.opened:
        cli.warning(f"New: {port.port}/{port.protocol} is open "
                    f"({compare.describe_software(port)})")
    for port in result.closed:
        cli.success(f"Gone: {port.port}/{port.protocol} is no longer seen open "
                    f"({compare.describe_software(port)})")
    for change in result.changed:
        cli.info(f"Changed: {change.after.port}/{change.after.protocol} was "
                 f"{compare.describe_software(change.before)}, now "
                 f"{compare.describe_software(change.after)}")
    if result.is_same:
        cli.info("No differences in the open ports or their versions.")
    cli.info(f"{result.unchanged} open port(s) stayed the same.")


def run_compare(target=None, results_dir=storage.DEFAULT_RESULTS_DIR):
    """Compare the two newest scans of a target. Returns whether it could."""
    scans, skipped = storage.list_saved_scans(results_dir)
    for name, reason in skipped:
        cli.warning(f"Skipped {name}: {reason}")

    pair = compare.latest_pair(scans, target)
    if pair is None:
        about = f"of {target} " if target else "of the same target "
        cli.info(f"You need two saved scans {about}to compare. Scan it again "
                 "and run this from the same folder.")
        return False
    show_comparison(*pair)
    return True


# ---------------------------------------------------------------------------
# Menu and command line
# ---------------------------------------------------------------------------

def menu(show_read):
    """The learning menu inside the guided flow."""
    while True:
        cli.section("Learn")
        cli.menu([
            ("1", "Quick drill (10 questions)"),
            ("2", "Practise reading a scan"),
            ("3", "Look something up"),
            ("4", "Browse the field guide"),
            ("b", "Back"),
        ])
        choice = input("> ").strip().lower()
        if choice in ("b", "back", "q", "quit", "exit"):
            return
        if choice == "1":
            run_drill()
        elif choice == "2":
            run_practice(show_read)
        elif choice == "3":
            text = input("A port, a service or an Nmap flag: ").strip()
            if text:
                explain(text)
        elif choice == "4":
            show_index()
        else:
            cli.warning("Invalid choice. Enter 1 to 4, or b.")


def _question_count(text):
    number = int(text)
    if not 1 <= number <= MAX_QUESTIONS:
        raise argparse.ArgumentTypeError(f"choose from 1 to {MAX_QUESTIONS}")
    return number


def build_parser():
    parser = argparse.ArgumentParser(
        prog="in-the-dark",
        description="Learning commands. None of these scan anything.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    # Listed here for --help only: run_command() handles it directly.
    commands.add_parser("explain", help="look up a port, service, Nmap flag or idea")

    p = commands.add_parser("drill", help="quick questions that adapt to what you miss")
    p.add_argument("topic", nargs="?", choices=drill.TOPICS)
    p.add_argument("-n", "--questions", type=_question_count,
                   default=DEFAULT_QUESTIONS, metavar="N")

    p = commands.add_parser("practice", help="read a made-up scan and pick the first move")
    p.add_argument("host", nargs="?", choices=[h.key for h in practice.HOSTS])

    p = commands.add_parser("compare", help="what changed between two saved scans")
    p.add_argument("target", nargs="?")
    return parser


def run_command(argv, show_read):
    """Run one learning command and return a process exit code."""
    # explain skips argparse, which would read a flag such as -sS as an
    # option of our own rather than as the thing to look up.
    if argv[0] == "explain":
        text = " ".join(argv[1:]).strip()
        if text in ("-h", "--help"):
            cli.info("Usage: in-the-dark explain [a port, service, Nmap flag or idea]")
            return 0
        if not text:
            show_index()
            return 0
        return 0 if explain(text) else 1

    args = build_parser().parse_args(argv)
    if args.command == "drill":
        run_drill(args.questions, args.topic)
        return 0
    if args.command == "practice":
        run_practice(show_read, args.host)
        return 0
    return 0 if run_compare(args.target) else 1

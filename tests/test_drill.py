"""
Tests for drill.py: questions are fair, spacing works, and a damaged
progress file never causes a crash.
"""

import json
import random
from datetime import date, timedelta

import pytest

from in_the_dark import drill, fieldguide

TODAY = date(2026, 12, 23)


@pytest.mark.parametrize("seed", range(5))
def test_every_question_is_fair(seed):
    questions = drill.all_questions(random.Random(seed))
    assert len({q.key for q in questions}) == len(questions)
    for q in questions:
        assert len(q.options) == len(set(q.options)) == drill.OPTION_COUNT, q.key
        assert 0 <= q.answer < len(q.options)
        assert q.because


@pytest.mark.parametrize("seed", range(5))
def test_port_questions_have_only_one_right_answer(seed):
    for q in drill.all_questions(random.Random(seed), drill.PORTS):
        kind, key = q.key.split(":")
        entry = fieldguide.by_key(key)
        for index, option in enumerate(q.options):
            if index == q.answer:
                continue
            if kind == "port":
                other = next(e for e in fieldguide.ENTRIES if e.name == option)
                assert entry.ports[0] not in other.ports
            else:
                assert int(option.split("/")[0]) not in entry.ports


def test_a_scan_question_never_names_its_own_answer():
    for q in drill.all_questions(random.Random(1), drill.SCANS):
        entry = fieldguide.by_key(q.key.removeprefix("scan:"))
        assert not drill._gives_it_away(entry, q.text)


def test_right_answers_space_out_and_a_wrong_one_resets():
    card, gaps = None, []
    for _ in range(7):
        card = drill.after_answer(card, True, TODAY)
        gaps.append((card.due - TODAY).days)
    assert gaps == [1, 3, 7, 14, 30, 30, 30]
    assert drill.after_answer(card, False, TODAY) == drill.Card(0, TODAY)


def test_due_questions_come_before_new_and_new_before_later():
    progress = {
        "port:smb": drill.Card(0, TODAY),
        "port:ssh": drill.Card(2, TODAY - timedelta(days=1)),
        "port:ftp": drill.Card(4, TODAY + timedelta(days=9)),
    }
    keys = [q.key for q in drill.choose(progress, 500, TODAY, random.Random(3))]
    assert keys[:2] == ["port:smb", "port:ssh"]
    assert keys[-1] == "port:ftp"


def test_topic_and_count_are_respected():
    chosen = drill.choose({}, 5, TODAY, random.Random(1), drill.SCENARIOS)
    assert len(chosen) == 5
    assert {q.topic for q in chosen} == {drill.SCENARIOS}


def test_progress_round_trips_and_is_private(tmp_path):
    path = tmp_path / "new" / "progress.json"
    progress = {"port:smb": drill.Card(3, TODAY)}
    assert drill.save_progress(progress, path) is True
    assert drill.load_progress(path) == progress
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("content", [
    "not json {", "[]", "{}", '{"schema_version": 99, "cards": {}}',
    '{"schema_version": 1, "cards": []}', "[" * 100000,
])
def test_a_damaged_progress_file_means_start_fresh(tmp_path, content):
    path = tmp_path / "progress.json"
    path.write_text(content, encoding="utf-8")
    assert drill.load_progress(path) == {}


def test_bad_cards_are_dropped_and_good_ones_kept(tmp_path):
    good = {"box": 1, "due": "2026-12-24"}
    cards = {
        "port:smb": good, "port:made-up": good,
        "port:ssh": {"box": True, "due": "2026-12-24"},
        "port:ftp": {"box": 99, "due": "2026-12-24"},
        "port:dns": {"box": 1, "due": 5}, "port:ldap": "x",
    }
    path = tmp_path / "progress.json"
    path.write_text(json.dumps({"schema_version": 1, "cards": cards}), encoding="utf-8")
    assert list(drill.load_progress(path)) == ["port:smb"]


def test_an_unwritable_place_is_reported_not_raised(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    assert drill.save_progress({}, blocker / "progress.json") is False


def test_standing_counts():
    progress = {"port:smb": drill.Card(3, TODAY + timedelta(days=7)),
                "port:ssh": drill.Card(0, TODAY)}
    s = drill.standing(progress, TODAY)
    assert (s.seen, s.solid, s.due) == (2, 1, 1)
    assert s.total == len(drill.all_questions(random.Random(1)))

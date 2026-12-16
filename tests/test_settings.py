"""
Tests for settings.py - the small persistent preferences store.

Each test points settings at a throwaway config directory via
XDG_CONFIG_HOME (monkeypatched), so nothing touches the real user
config. The behaviours pinned down are: a sensible default when nothing
is stored, a save/load round-trip, and graceful fallback on a missing,
malformed or wrongly-typed file (a preferences file must never crash
the tool).
"""

import json

from in_the_dark import settings


def _point_at(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


def test_detail_level_defaults_to_full_when_nothing_is_stored(monkeypatch, tmp_path):
    _point_at(monkeypatch, tmp_path)
    assert settings.get_detail_level() == settings.DETAIL_FULL


def test_set_then_get_detail_level_round_trips(monkeypatch, tmp_path):
    _point_at(monkeypatch, tmp_path)
    assert settings.set_detail_level(settings.DETAIL_BRIEF) is True
    assert settings.get_detail_level() == settings.DETAIL_BRIEF
    # And back again.
    assert settings.set_detail_level(settings.DETAIL_FULL) is True
    assert settings.get_detail_level() == settings.DETAIL_FULL


def test_unknown_detail_level_is_rejected(monkeypatch, tmp_path):
    _point_at(monkeypatch, tmp_path)
    try:
        settings.set_detail_level("verbose")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for an unknown level")


def test_a_malformed_config_file_falls_back_to_the_default(monkeypatch, tmp_path):
    _point_at(monkeypatch, tmp_path)
    path = tmp_path / "in-the-dark" / "config.json"
    path.parent.mkdir(parents=True)
    path.write_text("this is not json {", encoding="utf-8")

    assert settings.load() == {}
    assert settings.get_detail_level() == settings.DETAIL_FULL


def test_a_non_object_config_file_falls_back_to_the_default(monkeypatch, tmp_path):
    _point_at(monkeypatch, tmp_path)
    path = tmp_path / "in-the-dark" / "config.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps([1, 2, 3]), encoding="utf-8")

    assert settings.load() == {}
    assert settings.get_detail_level() == settings.DETAIL_FULL


def test_an_unrecognised_stored_value_falls_back_to_the_default(monkeypatch, tmp_path):
    _point_at(monkeypatch, tmp_path)
    path = tmp_path / "in-the-dark" / "config.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"detail_level": "nonsense"}), encoding="utf-8")

    assert settings.get_detail_level() == settings.DETAIL_FULL

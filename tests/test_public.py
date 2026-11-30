"""Public smoke tests for the Attribution Reporting pipeline."""

from __future__ import annotations

import pytest

from atr import attribute, expire, match, parse_source, parse_trigger, register, summary

TRIGGER_A = "https://news.example|1111111111111111|dd=promo"
TRIGGER_B = "https://news.example|2222222222222222|dd=promo"


def _state():
    return {"sources": {}, "dedup": {}, "reports": []}


def test_source_descriptor_is_normalised() -> None:
    source = parse_source("HTTPS://News.Example.:443/|0123456789ABCDEF|exp=1700|pri=500|pri=3|dd=Promo-1|zz=1")
    assert source["origin"] == "https://news.example"
    assert source["source_id"] == "0123456789abcdef"
    assert source["expires_at"] == 1700
    assert source["priority"] == 1
    assert source["dedup"] == "promo-1"
    assert source["warnings"] == ["duplicate:pri", "priority-invalid", "unknown:zz"]
    default = parse_source("https://news.example|0123456789abcdef|exp=1700")
    assert default["priority"] == 1
    assert default["dedup"] == ""
    assert default["warnings"] == []


def test_trigger_dedup_key_is_folded() -> None:
    trigger = parse_trigger("HTTPS://News.Example:443|FEDCBA9876543210|dd=Promo-A")
    assert trigger["origin"] == "https://news.example"
    assert trigger["trigger_id"] == "fedcba9876543210"
    assert trigger["dedup"] == "promo-a"
    with pytest.raises(ValueError):
        parse_trigger("https://news.example|fedcba9876543210")
    with pytest.raises(ValueError):
        parse_trigger("https://news.example|fedcba9876543210|dd=bad key")


def test_registration_guards_and_rollback() -> None:
    state = _state()
    first = register(state, "https://news.example|0123456789abcdef|exp=1800|pri=5", 1600)
    assert first["codes"] == []
    assert set(first["state"]["sources"]) == {"0123456789abcdef"}
    stale = register(state, "https://news.example|aaaaaaaaaaaaaaaa|exp=1599", 1600)
    assert stale["codes"] == ["source-expired"]
    assert stale["state"] == state
    repeated = register(first["state"], "https://news.example|0123456789abcdef|exp=1900|pri=9", 1600)
    assert repeated["codes"] == ["duplicate-source"]
    assert repeated["state"] == first["state"]
    assert repeated["state"]["sources"]["0123456789abcdef"]["priority"] == 5


def test_attribution_ranks_and_burns_the_key() -> None:
    state = _state()
    for raw in (
        "https://news.example|bbbbbbbbbbbbbbbb|exp=1800|pri=9|dd=promo",
        "https://news.example|aaaaaaaaaaaaaaaa|exp=1800|pri=9|dd=promo",
        "https://news.example|cccccccccccccccc|exp=1800|pri=2|dd=promo",
    ):
        step = register(state, raw, 1500)
        assert step["codes"] == []
        state = step["state"]
    assert match(state, TRIGGER_A, 1600) == [
        "aaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbb",
        "cccccccccccccccc",
    ]
    first = attribute(state, TRIGGER_A, 1600)
    assert first["codes"] == []
    assert first["report"] == {
        "source": "aaaaaaaaaaaaaaaa",
        "trigger": "1111111111111111",
        "priority": 9,
        "dedup": "promo",
    }
    assert first["state"]["dedup"] == {"https://news.example": ["promo"]}
    second = attribute(first["state"], TRIGGER_B, 1600)
    assert second["codes"] == ["no-match"]
    assert second["report"] is None
    assert second["state"] == first["state"]


def test_expire_and_summary_follow_the_registry() -> None:
    state = _state()
    first = register(state, "https://news.example|0123456789abcdef|exp=1700|pri=5", 1600)
    assert first["codes"] == []
    second = register(first["state"], "https://news.example|fedcba9876543210|exp=1800", 1600)
    assert second["codes"] == []
    taken = register(second["state"], "https://news.example|0123456789abcdef|exp=1900", 1600)
    assert taken["codes"] == ["duplicate-source"]
    assert taken["state"] == second["state"]
    assert expire(second["state"], 1700)["expired"] == ()
    moved = expire(second["state"], 1701)
    assert moved["expired"] == ("0123456789abcdef",)
    report = summary(moved["state"])
    assert report["sources"] == {"active": 1, "attributed": 0, "expired": 1}
    assert report["origins"] == {"https://news.example": 2}
    assert report["reports"] == 0
    assert expire(moved["state"], 1900)["expired"] == ("fedcba9876543210",)
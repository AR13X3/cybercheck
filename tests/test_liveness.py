"""The one rule for "is the page still live" (lookalikelog/liveness.py) and everything that shows it: the dashboard's
rows and the bot. Offline. The SQL side runs against a real Postgres in tests/integration/test_it_liveness.py."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from html import unescape
from pathlib import Path

import pytest

from lookalikelog import blocklist, bot, liveness
from lookalikelog.liveness import LIVE_COLS, current_state, is_live
from lookalikelog.scoring import default_watchlist
from lookalikelog.web import app as app_mod
from lookalikelog.web import pages_live
from lookalikelog.web.common import templates

NOW = datetime(2026, 11, 16, 14, 30, tzinfo=timezone.utc)
H = timedelta(hours=1)
LIVE = {"live_state": "live", "last_live_at": NOW - H, "dns_state": "resolves", "takedown_at": None}
# what the row says -> (is_live, current_state)
CASES = {
    "live": ({}, True, "live"),
    "name gone": ({"dns_state": "nxdomain"}, False, "no_dns"),
    "taken down, name still resolves": ({"takedown_at": NOW}, False, "down"),
    "taken down at the last live check": ({"takedown_at": NOW - H}, False, "down"),
    "taken down and name gone": ({"takedown_at": NOW, "dns_state": "nxdomain"}, False, "no_dns"),
    "seen live again after a takedown": ({"takedown_at": NOW - 2 * H}, True, "live"),
    "a lookup without an answer proves nothing": ({"dns_state": "no_answer"}, True, "live"),
    "a failed lookup proves nothing": ({"dns_state": "error"}, True, "live"),
    "never seen live": ({"last_live_at": None}, False, "unknown"),
    "down": ({"live_state": "down"}, False, "down"),
    "down and name gone": ({"live_state": "down", "dns_state": "nxdomain", "takedown_at": NOW}, False, "down"),
    "not checked": ({"live_state": "unknown", "last_live_at": None}, False, "unknown"),
}
by_case = pytest.mark.parametrize("changes, live, state", CASES.values(), ids=CASES.keys())
GLYPH = {"live": "live", "no_dns": "no DNS", "down": "down", "unknown": None}        # ui.live_pill's words; none = no pill


def domain(**kw) -> dict:
    return {"id": 5, "registered_domain": "commbank-secure.top", "unicode_domain": None, "hostnames": ["commbank-secure.top"],
            "hostname": "commbank-secure.top", "brand_id": "commbank", "tier": "high", "score": 81, "final_score": 95,
            "status": "open", "ai_verdict": "phishing", "ai_confidence": 0.97, "first_seen": NOW, **LIVE, **kw}


def words(markup: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def pills(markup: str) -> list[str]:
    """The page-state pills in a piece of markup, without their glyphs."""
    return [words(re.sub(r'<span class="pill-glyph".*?</span>', "", p))
            for p in re.findall(r'<span class="pill[^"]*" title="Page state from the fetcher">.*?</span>[^<]*</span>', markup, re.S)]


def render(source: str, **kw) -> str:
    return templates.env.from_string(source).render(**kw)


# ---- the rule --------------------------------------------------------------------------------------------

@by_case
def test_the_rule(changes, live, state):
    row = {**LIVE, **changes}
    assert is_live(row) is live and current_state(row) == state
    assert (current_state(row) == "live") is is_live(row)


def test_the_blocklist_uses_the_same_rule():
    assert blocklist.is_live is liveness.is_live


def test_rows_need_the_columns_the_rule_reads():
    assert {c.strip() for c in LIVE_COLS.split(",")} == set(LIVE)


def test_nothing_shows_or_counts_the_stored_live_state_on_its_own():
    """domains.live_state stays 'live' when a name is gone: pages go through current_state, queries through LIVE_SQL."""
    web = Path(app_mod.__file__).parent
    files = [*web.glob("*.py"), *(web / "templates").glob("*.html"), Path(bot.__file__)]
    assert len(files) > 20
    found = [(f.name, m) for f in files for m in re.findall(
        r"""live_state["')]*\s*(?:==?|<>|!=)\s*["']live["']|live_pill\(\w+\.live_state\)""", f.read_text(encoding="utf-8"))]
    # the one that may: the evidence pane says "was live before" of a page that no longer is
    assert found == [("_row.html", "live_state == 'live'")]


# ---- rows ------------------------------------------------------------------------------------------------

@by_case
def test_rows_show_the_state_as_it_stands(changes, live, state):
    r = domain(**changes)
    want = [GLYPH[state]] if GLYPH[state] else []
    assert pills(render('{% from "_row.html" import list_row %}{{ list_row(r) }}', r=r)) == want                # /domains
    assert pills(render('{% from "_row.html" import signal_items %}{{ signal_items(r) }}', r=r)) == want        # /domain/<id>
    # /review: the hidden words, the tooltip and the quick filter "Live pages" the row counts in
    q = render('{% from "_row.html" import queue_row %}{{ queue_row(r) }}', r=r)
    assert ("page live" in q) is live and ('data-flags="high live ai"' in q) is live
    assert (f"page {GLYPH[state]}" in q) is bool(want)


@by_case
def test_the_overview_feed_and_its_poll_agree(changes, live, state):
    r = domain(issuer="R11", **changes)
    polled = app_mod._recent_row(r)
    assert polled["live_state"] == state and polled["first_seen"] == NOW.isoformat()
    # the columns read for the rule do not go out: the rest of the row does, as it is
    assert set(r) - set(polled) == {"last_live_at", "dns_state", "takedown_at"} and polled["issuer"] == "R11"


@by_case
def test_the_marks_on_the_terrain(changes, live, state):
    kind, what = pages_live.mark_kind(domain(**changes))
    if changes.get("takedown_at") and not live:
        assert (kind, what) == ("protected", "taken down")
    else:
        assert (kind, what) == ("danger", "AI phishing 97%" + (", page live" if live else ""))


def page_fact(**changes) -> str:
    d = domain(**changes)
    return words(render('{% from "_row.html" import page_state %}{{ page_state({"d": d, "latest": none}) }}', d=d))


def test_the_evidence_says_why_a_live_page_no_longer_is():
    assert page_fact() == "live"
    assert page_fact(dns_state="nxdomain") == "does not resolve , was live before"
    assert page_fact(takedown_at=NOW) == "taken down , was live before"            # a registry hold: the name can still resolve
    assert page_fact(takedown_at=NOW, dns_state="nxdomain") == "does not resolve , was live before"
    assert page_fact(takedown_at=NOW - 2 * H) == "live"
    assert page_fact(live_state="down", dns_state="nxdomain") == "down"


# ---- the review filter -----------------------------------------------------------------------------------

def test_the_live_filter_and_its_opposite_split_the_queue():
    assert app_mod.review_query(live="yes")[0] == f"{app_mod.QUEUE_WHERE} AND {liveness.LIVE_SQL}"
    assert app_mod.review_query(live="no")[0] == f"{app_mod.QUEUE_WHERE} AND NOT {liveness.LIVE_SQL}"
    assert "%" not in liveness.LIVE_SQL and "{" not in liveness.LIVE_SQL           # goes into queries with parameters and .format()


# ---- the bot ---------------------------------------------------------------------------------------------

ONLINE, GONE = "It was online when we last checked.", "It appears to have been taken down, but copies often pop up elsewhere."


@by_case
def test_the_bot_says_online_only_while_the_page_is_live(changes, live, state):
    b = bot.Bot(None, watchlist=default_watchlist(), ai_on=False)
    row = {**domain(status="confirmed", source="ct", reasons=[]), **changes}
    notes = b._from_row(bot.FoundHost("commbank-secure.top", "commbank-secure.top"), row, None).notes
    assert notes == ([ONLINE] if live else [GONE] if changes.get("takedown_at") else [])

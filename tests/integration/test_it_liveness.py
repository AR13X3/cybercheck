"""Integration: a domain whose name is gone, or that was taken down, is not counted, filtered or listed as live, though
the fetcher never visits it again and its stored live_state stays 'live'. The SQL rule (liveness.LIVE_SQL) against
the Python one (liveness.is_live), then every page, API and the bot over the same six domains, on a real Postgres."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from html import unescape
from itertools import product

import pytest

from lookalikelog import blocklist, db
from lookalikelog.liveness import LIVE_SQL, is_live
from lookalikelog.store import store_hit

from test_it_ui_ops import section
from test_it_web import WL, StubTelegram, call, client, get, hit_for, one, sql, tg_update  # noqa: F401 (fixtures)

# key -> (hostname, what the fetcher and enrich stored, the pill it gets). All are open, judged phishing and blocklisted.
DOMAINS = {
    "live": ("commbank-secure.top", "live_state = 'live', last_live_at = now() - interval '1 hour'", "live"),
    "gone": ("mygov-au-login.com", "live_state = 'live', last_live_at = now() - interval '1 hour', dns_state = 'nxdomain'",
             "no DNS"),
    # a registry hold: recorded as taken down while the name still resolved
    "held": ("auspost.parcel-redelivery.top", "live_state = 'live', last_live_at = now() - interval '2 hours', "
             "takedown_at = now() - interval '1 hour', takedown_signal = 'rdap_hold'", "down"),
    "back": ("nab-login-secure.top", "live_state = 'live', last_live_at = now() - interval '1 hour', "
             "takedown_at = now() - interval '2 hours', takedown_signal = 'rdap_hold'", "live"),
    "down": ("anz-update.info", "live_state = 'down', last_live_at = now() - interval '3 hours'", "down"),
    "new": ("telstra-billing.co", "live_state = 'unknown'", None),
}
PILL = {key: pill for key, (_, _, pill) in DOMAINS.items()}
LIVE_KEYS = {"live", "back"}


async def _seed() -> dict:
    ids = {}
    p = await db.pool()
    async with p.connection() as conn:
        for key, (host, cols, _) in DOMAINS.items():
            ids[key], inserted = await store_hit(conn, hit_for(host), "ct", "R11", "Oak")
            assert inserted
            await conn.execute(
                "UPDATE domains SET tier = 'high', dns_state = 'resolves', ai_verdict = 'phishing', ai_confidence = 0.95, "
                "final_score = 95, registrar = 'NameSilo, LLC', registrar_iana_id = 1479, enriched_at = now(), "
                "blocklisted = true, blocklist_listed_at = now(), blocklist_expires_at = now() + interval '90 days' "
                "WHERE id = %s", (ids[key],))
            await conn.execute(f"UPDATE domains SET {cols} WHERE id = %s", (ids[key],))
            await db.add_event(conn, ids[key], "czds_new_delegation", {"tld": "top"})
            await conn.execute("INSERT INTO reports (domain_id, channel, kind, status) "
                               "VALUES (%s, 'registrar_abuse', 'email', 'pending_review')", (ids[key],))
    return ids


@pytest.fixture(scope="module")
def ids(client):  # noqa: F811
    return call(client, _seed)


def words(markup: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def pills(markup: str) -> list[str]:
    """The page-state pills in a piece of markup, without their glyphs."""
    return [words(re.sub(r'<span class="pill-glyph".*?</span>', "", p))
            for p in re.findall(r'<span class="pill[^"]*" title="Page state from the fetcher">.*?</span>[^<]*</span>', markup, re.S)]


def shown(html: str, ids: dict, tag: str = r'<tr data-(?:href="/domain/|id=")(\d+)"[^>]*>(.*?)</tr>') -> dict:
    """{key: its page-state pill} for the rows of a table, in no particular order. Each domain at most once."""
    key_of = {v: k for k, v in ids.items()}
    rows = [(key_of[int(i)], pills(body)) for i, body in re.findall(tag, html, re.S)]
    assert len(dict(rows)) == len(rows) and all(len(p) <= 1 for _, p in rows), rows
    return {k: (p[0] if p else None) for k, p in rows}


# ---- the rule, in SQL and in Python ----------------------------------------------------------------------

def test_the_sql_rule_is_the_python_rule(client):  # noqa: F811
    t = datetime(2026, 11, 16, 14, 30, tzinfo=timezone.utc)
    times = (None, t, t + timedelta(hours=1), t + timedelta(hours=2))
    combos = list(product(("unknown", "live", "down", "no_dns", "blocked"),
                          ("unknown", "resolves", "nxdomain", "no_answer", "error", None), times, times))
    rows = sql(client, f"SELECT *, {LIVE_SQL} AS yes, NOT {LIVE_SQL} AS no FROM unnest(%s::text[], %s::text[], "
                       "%s::timestamptz[], %s::timestamptz[]) AS d(live_state, dns_state, last_live_at, takedown_at)",
               tuple(list(c) for c in zip(*combos)))
    assert len(rows) == len(combos) == 480
    for r in rows:
        assert r["yes"] is is_live(r) is blocklist.is_live(r) and r["no"] is (not r["yes"]), r
    assert sum(r["yes"] for r in rows) == 30           # 5 DNS states x 6 pairs of times


# ---- counts and filters ----------------------------------------------------------------------------------

def test_counts_and_filters_leave_out_pages_that_are_gone(ids, client):  # noqa: F811
    rows = {r["id"]: r for r in sql(client, "SELECT * FROM domains")}
    assert {k for k, i in ids.items() if rows[i]["live_state"] == "live"} == LIVE_KEYS | {"gone", "held"}     # as stored
    assert {k for k, i in ids.items() if blocklist.is_live(rows[i])} == LIVE_KEYS
    assert get(client, "/api/recent").json()["stats"]["live"] == 2
    j = get(client, "/api/live/summary").json()
    assert j["live"] == 2 and j["live_phishing"] == 2
    t = get(client, "/live/list?show=live-phishing").text
    assert shown(t, ids) == {k: "live" for k in LIVE_KEYS} and "2 domains" in t
    # the review queue: the filter, its opposite, the header's count and the flag that keeps the count right
    t = get(client, "/review").text
    assert 'data-live="2"' in t
    flags = dict(re.findall(r'<a class="q-link dom" href="/domain/(\d+)"[^>]* data-flags="([^"]*)"', t))
    assert {k for k, i in ids.items() if "live" in flags[str(i)].split()} == LIVE_KEYS and len(flags) == 6
    for live, want in (("yes", LIVE_KEYS), ("no", set(ids) - LIVE_KEYS)):
        t = get(client, f"/review?live={live}").text
        assert {int(x) for x in re.findall(r'<tr data-id="(\d+)">', t)} == {ids[k] for k in want}, live
        assert f'data-live="{2 if live == "yes" else 0}"' in t
    # /takedown: "up" is every domain without a takedown, "live" only the ones whose page is up
    t = get(client, "/takedown?scope=tracked").text
    assert re.search(r'data-label="Still up">4 <span class="ops-d">1 live</span>', t)


# ---- rows ------------------------------------------------------------------------------------------------

def test_rows_show_the_state_as_it_stands(ids, client):  # noqa: F811
    assert shown(get(client, "/domains").text, ids) == PILL
    assert shown(get(client, "/live/list").text, ids) == PILL
    assert shown(section(get(client, "/blocklist").text, "listed"), ids) == PILL
    assert shown(section(get(client, "/czds").text, "hits"), ids) == PILL
    up = section(get(client, "/takedown?scope=tracked").text, "still-up")
    assert shown(up, ids) == {k: PILL[k] for k in ("live", "gone", "down", "new")}
    assert "nxdomain" not in up                                          # "no DNS" says it already
    # the overview's feed marks live pages only; what its poll adds later comes from /api/recent
    feed = shown(get(client, "/").text, ids, r'<li class="fl [^"]*" data-id="(\d+)"[^>]*>(.*?)</li>')
    assert feed == {k: "live" if k in LIVE_KEYS else None for k in ids}
    state = {"live": "live", "no DNS": "no_dns", "down": "down", None: "unknown"}
    rows = {r["id"]: r for r in get(client, "/api/recent").json()["rows"]}
    assert {k: rows[i]["live_state"] for k, i in ids.items()} == {k: state[PILL[k]] for k in ids}
    assert not {"last_live_at", "dns_state", "takedown_at"} & set(rows[ids["live"]])
    minute = one(client, "SELECT first_seen FROM domains WHERE id = %s", (ids["gone"],))["first_seen"]
    hits = get(client, "/api/live/minute", params={"at": minute.isoformat()}).json()["hits"]
    assert next(h for h in hits if h["id"] == ids["gone"])["live_state"] == "no_dns"


def test_one_domain_at_a_time(ids, client):  # noqa: F811
    page = {"live": "live", "gone": "does not resolve , was live before", "held": "taken down , was live before",
            "back": "live", "down": "down", "new": "not visited yet"}
    rid = {r["domain_id"]: r["id"] for r in sql(client, "SELECT id, domain_id FROM reports")}
    for key, i in ids.items():
        assert pills(get(client, f"/domain/{i}").text) == ([PILL[key]] if PILL[key] else []), key
        t = get(client, f"/review/evidence/{i}").text
        assert words(re.search(r"<dt>Page</dt><dd[^>]*>(.*?)</dd>", t, re.S)[1]) == page[key], key
        site = words(re.search(r"<dt>Site</dt><dd[^>]*>(.*?)</dd>", get(client, f"/reports/{rid[i]}").text, re.S)[1])
        assert ("live" in site) is (key in LIVE_KEYS) and ("taken down" in site) is (key == "held"), (key, site)


def test_marks_on_the_terrain(ids, client):  # noqa: F811
    marks = {m["id"]: m["what"] for m in get(client, "/api/live/terrain?window=24h").json()["marks"]}
    assert {k: marks[i] for k, i in ids.items()} == {
        "live": "AI phishing 95%, page live", "back": "AI phishing 95%, page live", "gone": "AI phishing 95%",
        "held": "taken down", "down": "AI phishing 95%", "new": "AI phishing 95%"}


# ---- the bot ---------------------------------------------------------------------------------------------

def test_the_bot_says_online_only_for_a_live_page(ids, client):  # noqa: F811
    from lookalikelog import bot
    api = StubTelegram()
    b = bot.Bot(api, watchlist=WL, ai_on=False)
    for n, (key, (host, _, _)) in enumerate(DOMAINS.items()):
        call(client, b.handle_update, tg_update(n + 1, {"id": 777000, "type": "private", "first_name": "Sam"}, f"Is {host} real?"))
        reply = api.sent[-1][1]
        assert ("It was online when we last checked." in reply) is (key in LIVE_KEYS), (key, reply)
        assert ("taken down" in reply) is (key == "held"), (key, reply)

"""Integration: the operations pages on the new UI (AI, blocklist, CZDS, bot, takedowns) rendered against a real
Postgres. Seeds through store_hit and the pipeline helpers of test_it_web.py (imported, not copied), then checks
what the reviewer sees: states with glyphs and text, every POST and its fields, empty states that say what to do,
and no inline style, script or handler anywhere."""
from __future__ import annotations

import re

from lookalikelog.web import app as app_mod

from test_it_web import (REVIEWER, WL, StubTelegram, call, client, confirm, get, one, post,  # noqa: F401
                         redirect, sql, tg_update, world)

OPS = ("/ai", "/blocklist", "/czds", "/bot", "/takedown", "/takedown?scope=tracked")


def clean(html: str) -> None:
    assert ' style="' not in html and "<style" not in html
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)
    assert not re.search(r"<[a-z][^>]*\son[a-z]+\s*=", html)
    assert html.count("<h1") == 1
    assert re.search(r'<link rel="stylesheet" href="/static/ops\.css\?v=[0-9a-f]{10}">', html)
    assert re.search(r'<script src="/static/ops\.js\?v=[0-9a-f]{10}" defer></script>', html)


def page(c, path: str) -> str:
    r = get(c, path)
    assert r.headers["content-security-policy"] == app_mod.CSP
    clean(r.text)
    return r.text


def section(html: str, panel_id: str) -> str:
    m = re.search(rf'<section class="panel[^"]*" id="{panel_id}"', html)
    assert m, panel_id
    return html[m.start():html.index("</section>", m.start())]


KCARD = re.compile(
    r'<(?:a|div) class="kcard ([^"]*)"(?: href="([^"]*)")?(?: data-tip="[^"]*")?(?: tabindex="0")?>\s*<span class="kcard-head"><span class="kcard-l">[^<]*</span>'
    r'(?:<span class="kcard-desc">([^<]*)</span>)?</span>\s*'
    r'<span class="kcard-n"><span class="kcard-val">([^<]*)</span>(?:<span class="of"> / ([^<]*)</span>)?</span>'
    r'(?:\s*<span class="kcard-foot">(?:<span class="kcard-delta kcard-delta--[a-z]+">([^<]*)</span>)?'
    r'(?: <span class="kcard-note">([^<]*)</span>)?</span>)?\s*'
    r'(?:<svg class="area [^"]*"[^>]*? aria-label="([^"]*)")?')


def kcard(html: str, label: str) -> dict:
    """The one KPI card (ui.kpi_card) labelled `label`, every part read from inside that card only: its value, the
    "/ total", the description, the delta and foot lines, the link, the classes and the corner chart's aria-label
    (None for a part the card does not have). Fails unless exactly one card has the label."""
    starts = [m.start() for m in re.finditer(r'<(?:a|div) class="kcard [^"]*"[^>]*>\s*<span class="kcard-head">'
                                             r'<span class="kcard-l">' + re.escape(label) + "</span>", html)]
    assert len(starts) == 1, (label, len(starts))
    card = html[starts[0]:]
    card = card[:card.index("</a>" if card.startswith("<a ") else "</div>")]
    m = KCARD.match(card)
    assert m, (label, card[:600])
    return dict(zip(("classes", "href", "desc", "value", "total", "delta", "foot", "chart"), m.groups()))


# ---- a fresh install ------------------------------------------------------------------------------------

def test_ops_pages_on_an_empty_database_say_what_to_do_next(client):
    assert one(client, "SELECT count(*) AS n FROM domains")["n"] == 0
    for path in OPS:
        page(client, path)
    t = page(client, "/blocklist")
    assert "Nothing listed yet." in t and 'href="/review">Open the review queue' in t
    assert "No changes yet." in t and "not built yet" in t and 'id="excluded"' not in t
    t = page(client, "/ai")
    assert "No AI calls yet." in t and "The judge job has not run yet." in t and "no API key" in t
    t = page(client, "/czds")
    assert "No CZDS hits in the last 30 days." in t and "No zone files processed yet." in t
    assert "waiting for the first CZDS check" in t                 # CZDS_TLDS zones the job has not seen
    t = page(client, "/bot")
    assert "No chats are waiting." in section(t, "pending") and "777000" in section(t, "chats")
    t = page(client, "/takedown")
    assert "No flagged domains yet." in t and "Nothing flagged is still up." in t
    assert section(t, "hist").count('class="hbar-fill" x="0" y="0" width="0"') == 10


# ---- AI ---------------------------------------------------------------------------------------------------

def test_ai_page_meters_and_calls(world, client):
    t = page(client, "/ai")
    caps = section(t, "caps")
    # today's spend (with the open reservation's estimate) is far under the $1.60 cap. Each cap is one small row: its
    # name, the spend of the cap, a thin meter and when it resets.
    assert caps.count('<li class="ops-cap ops-cap--ok" data-cap=') == 3
    assert caps.count('<svg class="meter meter--violet"') == 3 and caps.count("% used, resets <time") == 3
    day = caps[caps.index('data-cap="day"'):]
    day = day[:day.index("</li>")]
    assert '<span class="ops-cap-l">Spent today (UTC)</span>' in day
    assert '<span class="ops-cap-val">$0.13</span><span class="ops-of"> of $1.60</span>' in day
    assert "8% used, resets <time" in day and 'aria-label="Spent today (UTC), share of the cap: ' in day
    assert '<span class="ops-of"> of $48.00</span>' in caps[caps.index('data-cap="month"'):]
    cards = t[t.index('class="kcards ops-kcards"'):t.index('class="ops-ai"')]
    # judged pages in the last 24 hours beside the pages still waiting for a check; the triaged names are in the job's facts
    assert kcard(cards, "Waiting for a check")["delta"] == "4 judged in 24 h"
    assert "<dt>Last 24 h</dt><dd>4 pages judged, 1 name triaged</dd>" in section(t, "judge")
    calls = section(t, "calls")
    n_calls = one(client, "SELECT count(*) AS n FROM ai_calls")["n"]
    assert calls.count('<td class="muted nowrap" title=') == n_calls
    problems = one(client, "SELECT count(*) AS n FROM ai_calls WHERE status IN "
                           "('refusal', 'api_error', 'error', 'invalid', 'abandoned')")["n"]
    assert calls.count("<tr data-problem>") == problems == 3 and f"{problems} refused or failed" in calls
    assert "</span>pending</span>" in calls and "AI phishing" in calls and "refused: cyber" in calls
    assert f'href="/domain/{world["phish"]}"' in calls
    # today's refusals and failures (budget.py's counters, UTC day) in one card, out of today's calls, one click
    # from the call log; the month's refusals in its description
    today = one(client, "SELECT count(*) AS n, count(*) FILTER (WHERE status = 'refusal') AS refused, "
                        "count(*) FILTER (WHERE status IN ('api_error', 'error', 'invalid')) AS failed "
                        "FROM ai_calls WHERE at >= date_trunc('day', now(), 'UTC')")
    bad = kcard(cards, "Refused or failed")
    assert today["refused"] >= 1 and bad["href"] == "#calls" and "kcard--hl" in bad["classes"]
    assert re.fullmatch(r"today \(UTC\); \d+ refusals? this month", bad["desc"])
    assert (bad["value"], bad["total"]) == (str(today["refused"] + today["failed"]), str(today["n"]))
    assert bad["delta"] == f"{today['refused']} refused, {today['failed']} failed"
    # the last 24 hours, from ai_calls: calls and spend per hour (the corner charts of the first two cards), and a
    # dot grid row per purpose
    last = one(client, "SELECT count(*) AS n, COALESCE(sum(cost_usd), 0) AS cost FROM ai_calls "
                       "WHERE at > now() - interval '24 hours'")
    assert last["n"] == n_calls
    spend, per_hour = kcard(cards, "Spend, last 24 h"), kcard(cards, "Calls, last 24 h")
    assert spend["value"] == "$%.2f" % last["cost"] and "kcard--hl" not in spend["classes"]
    assert per_hour["value"] == f"{n_calls:,}" and per_hour["delta"] == f"{today['n']:,} today (UTC)"
    # the seed writes every call within seconds, so they fall in at most two of the 24 hours: too few points for a
    # corner chart (ui.kpi_card draws none under three: a lone spike reads as a glitch), so the cards show their
    # numbers alone
    hours = one(client, "SELECT count(DISTINCT floor(extract(epoch FROM now() - at) / 3600)) AS n FROM ai_calls "
                        "WHERE at > now() - interval '24 hours'")["n"]
    assert hours < 3 and spend["chart"] is None and per_hour["chart"] is None
    act = section(t, "activity")
    assert f"{n_calls} calls" in act and 'class="dotgrid' in act
    grid = act[act.index('class="dg"'):]
    assert re.search(rf'aria-label="AI calls per hour by purpose, last 24 hours: {n_calls} calls, \$[0-9.]+ \(', grid)
    assert ">Page judge</span>" in grid and "3 refused or failed" in grid
    assert grid.count('class="dg-c dg-m dg-m--') >= 1                   # an hour with a refusal or failure
    # three priced calls moved one, two and three hours back: calls and spend in four hours, and both cards draw
    # the day as a corner chart whose label states the numbers (moved back afterwards: the module shares the data)
    moved = [r["id"] for r in sql(client, "SELECT id FROM ai_calls WHERE cost_usd > 0 ORDER BY id LIMIT 3")]
    assert len(moved) == 3
    try:
        for k, cid in enumerate(moved, 1):
            sql(client, "UPDATE ai_calls SET at = at - make_interval(hours => %s::int) WHERE id = %s", (k, cid))
        t = page(client, "/ai")
        cards = t[t.index('class="kcards ops-kcards"'):t.index('class="ops-ai"')]
        spend, per_hour = kcard(cards, "Spend, last 24 h"), kcard(cards, "Calls, last 24 h")
        assert spend["value"] == "$%.2f" % last["cost"] and per_hour["value"] == f"{n_calls:,}"
        assert spend["chart"].startswith("AI spend per hour in US dollars, last 24 hours: 24 points, peak ")
        assert re.fullmatch(r"AI calls per hour, last 24 hours: 24 points, peak \d+, latest \d+", per_hour["chart"])
    finally:
        for k, cid in enumerate(moved, 1):
            sql(client, "UPDATE ai_calls SET at = at + make_interval(hours => %s::int) WHERE id = %s", (k, cid))


# ---- blocklist --------------------------------------------------------------------------------------------

def test_blocklist_page_explains_each_listing(world, client):
    for key in ("phish", "down"):
        confirm(client, key, world, "it: ops page")
    assert redirect(post(client, "/blocklist/rebuild", page="/blocklist"), "/blocklist")["msg"] == "built"
    t = page(client, "/blocklist?msg=built")
    assert 'class="flash flash--ok" role="status"' in t and "Blocklist rebuilt." in t
    listed = section(t, "listed")
    # a reviewer's decision versus the automated rule (open, AI phishing 92%, combined score 93)
    phish = listed[listed.index(f'data-href="/domain/{world["phish"]}"'):]
    assert "Confirmed by a reviewer" in phish.split("</tr>")[0]
    auto = listed[listed.index(f'data-href="/domain/{world["auto"]}"'):].split("</tr>")[0]
    assert "Rules: score 93, AI phishing 92%" in auto and "not reviewed yet" in auto
    assert f'action="/blocklist/{world["auto"]}/exclude"' in auto and 'name="note"' in auto and "data-confirm=" in auto
    # build state, files to subscribe to, and never a publish button
    build = section(t, "build")
    assert re.search(r"<dt>Last build</dt><dd>\d{4}-\d\d-\d\d \d\d:\d\d UTC</dd>", build) and "serial" in build and "scripts/publish-blocklist.sh" in build
    files = section(t, "files")
    assert 'href="/blocklist/files/hosts.txt" download' in files and 'data-copy-path="/blocklist/files/rpz.zone"' in files
    assert not re.search(r"<button[^>]*>[^<]*[Pp]ublish", t)
    # exclude with a note: the change log shows it, and the domain moves to the excluded panel
    did = world["auto"]
    assert redirect(post(client, f"/blocklist/{did}/exclude", {"note": "kit already gone"}, "/blocklist"),
                    "/blocklist")["msg"] == "excluded"
    t = page(client, "/blocklist?msg=excluded")
    changes = section(t, "changes")
    assert "</span>excluded</span>" in changes and "kit already gone by " + REVIEWER in changes
    excluded = section(t, "excluded")
    assert f'action="/blocklist/{did}/include"' in excluded and REVIEWER in excluded
    assert f'data-href="/domain/{did}"' not in section(t, "listed")
    assert redirect(post(client, f"/blocklist/{did}/include", page="/blocklist"), "/blocklist")["msg"] == "included"
    assert 'id="excluded"' not in page(client, "/blocklist")


# ---- CZDS -------------------------------------------------------------------------------------------------

def test_czds_page_zone_states(world, client):
    t = page(client, "/czds")
    zones = section(t, "zones")
    # top processed, shop baseline (both up to date); online and au are in CZDS_TLDS but never seen (waiting)
    assert "2 up to date" in zones and "2 waiting" in zones
    assert zones.count('<tr class="ops-row--ok">') == 2 and zones.count('<tr class="ops-row--waiting">') == 2
    assert "baseline stored" in zones and "3,912,004" in zones
    runs = section(t, "runs")
    assert '<tr class="ops-row--warning">' in runs and "HTTP 503 from the download server" in runs
    hits = section(t, "hits")
    assert f'data-href="/domain/{world["czds"]}"' in hits and "CT first, then CZDS" in hits
    assert "CZDS credentials configured" in t and "czds-it-password-not-real" not in t


# ---- bot --------------------------------------------------------------------------------------------------

def test_bot_page_puts_waiting_chats_first(world, client):
    from lookalikelog import bot as botmod
    b = botmod.Bot(StubTelegram(), watchlist=WL, ai_on=False)
    stranger = {"id": 6660001, "type": "private", "first_name": "Kim", "username": "kim_<b>au</b>"}
    call(client, b.handle_update, tg_update(101, stranger, "hello"))
    t = page(client, "/bot")
    pending = section(t, "pending")
    assert t.index('id="pending"') < t.index('id="chats"')
    assert f'action="/bot/chat/{stranger["id"]}/status"' in pending and "kim_&lt;b&gt;au&lt;/b&gt;" in pending
    assert 'value="allowed"' in pending and "Allow this chat" in pending and "data-confirm=" in pending
    assert "<b>au</b>" not in t
    redirect(post(client, f"/bot/chat/{stranger['id']}/status", {"status": "allowed"}, "/bot"), "/bot")
    assert one(client, "SELECT status, status_by FROM bot_chats WHERE chat_id = %s", (stranger["id"],)) == {
        "status": "allowed", "status_by": REVIEWER}
    t = page(client, "/bot")
    assert f"/bot/chat/{stranger['id']}/status" not in section(t, "pending")
    chats = section(t, "chats")
    assert f'action="/bot/chat/{stranger["id"]}/status"' in chats and "</span>allowed</span>" in chats
    redirect(post(client, f"/bot/chat/{stranger['id']}/status", {"status": "blocked"}, "/bot"), "/bot")
    assert "</span>blocked</span>" in section(page(client, "/bot"), "chats")


# ---- takedowns --------------------------------------------------------------------------------------------

def test_takedown_page_time_to_takedown(world, client):
    confirm(client, "down", world, "it: takedown")
    sql(client, "UPDATE domains SET reported_at = takedown_at - interval '17 hours' WHERE id = %s", (world["down"],))
    t = page(client, "/takedown")
    assert t.count('class="kcard-desc">of flagged domains') == 1
    hist = section(t, "hist")
    # taken down 20 h after first seen and 17 h after the report: both in the "6 to 24 h" bucket
    row = hist[hist.index("6 to 24 h"):].split("</tr>")[0]
    assert row.count('<span class="hbar-n">1</span>') == 2 and row.count('width="100" height="8"') == 4
    assert "20.0 h" in t and "17.0 h" in t and ">NXDOMAIN</td>" in section(t, "recent")
    still = section(t, "still-up")
    assert "commbank-secure.top" in still and "</span>live</span>" in still
    assert f'data-href="/domain/{world["phish"]}"' in still
    assert 'data-tabs' in t and 'id="by-registrar"' in t and "GoDaddy.com, LLC" in section(t, "by-registrar")
    assert "AS16509 AMAZON-02" in section(t, "by-as")
    assert 'value="confirmed" selected' in get(client, "/takedown?scope=nope").text
    # the cards: taken down and still up, each out of all flagged (confirmed) domains; the share gone is
    # the taken-down card's note
    f = one(client, "SELECT count(*) AS n, count(takedown_at) AS down, count(*) FILTER (WHERE takedown_at IS NULL) "
                    "AS up FROM domains WHERE status = 'confirmed'")
    gone, still_up = kcard(t, "Taken down"), kcard(t, "Still up")
    assert f["down"] == 1 and f["up"] == f["n"] - 1
    assert (gone["value"], gone["total"], gone["delta"]) == ("1", str(f["n"]), f"{round(100 / f['n'])}%")
    assert (still_up["value"], still_up["total"], still_up["desc"]) == (str(f["up"]), str(f["n"]), "of flagged domains")
    assert still_up["href"] == "#still-up" and 'class="filterbar' in t


def test_ops_pages_render_after_everything_above(world, client):
    for path in OPS:
        page(client, path)
    assert one(client, "SELECT count(*) AS n FROM domain_events WHERE kind = 'blocklist_excluded'")["n"] >= 1

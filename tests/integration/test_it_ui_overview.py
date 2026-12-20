"""The overview page, /live/list and /api/live/* against a real Postgres, on the same seeded world as
test_it_web.py (store_hit, the fetch job with a stub fetcher, the AI budget, the dashboard's own POSTs)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

import pytest

from lookalikelog.web import pages_live
from test_it_web import HOSTS, client, get, one, post, sql, world  # noqa: F401  (fixtures used by name)


@pytest.fixture(autouse=True)
def _fresh_terrain():
    pages_live.reset_cache()          # the terrain is cached per window; every test reads the database again
    yield
    pages_live.reset_cache()


def _tile(html: str, key: str) -> tuple[str, str, str, str]:
    """(href, value, note, description) of the number tile whose value has the id `key`: s-hits, k-high, k-queue, k-live
    or k-reports. The note is the small text beside the number ("" without one)."""
    m = re.search(r'<a class="kcard [^"]*" href="([^"]+)" data-tip="([^"]*)">(?:(?!</a>).)*?<span class="kcard-val" id="%s">([^<]*)</span>'
                  r'</span>(?:\s*<span class="kcard-foot"> <span class="kcard-note">([^<]*)</span></span>)?' % key, html, re.S)
    assert m, key
    return m.group(1).replace("&amp;", "&"), m.group(3), m.group(4) or "", m.group(2)


def _queue(html: str) -> tuple[str, str, str]:
    """(href, open now, decided in the last 7 days) of the "Waiting for you" tile."""
    href, value, _, desc = _tile(html, "k-queue")
    m = re.fullmatch(r"Open in the review queue now, ([\d,]+) decided in the last 7 days", desc)
    assert m, desc
    return href, value, m.group(1)


def _live(html: str) -> tuple[str, str, str]:
    """(href, pages up now that the AI calls phishing, pages the AI judged, all time) of the "Live phishing pages" tile."""
    href, value, note, _ = _tile(html, "k-live")
    m = re.fullmatch(r"of ([\d,]+) judged", note)
    assert m, note
    return href, value, m.group(1)


def _verdict(html: str, key: str) -> tuple[str, str]:
    """(href, count) of one row of "AI verdicts": phishing, suspicious, cleared or unjudged."""
    m = re.search(r'<a class="vd" href="([^"]+)">(?:(?!</a>).)*?id="t-%s">([^<]*)</span></a>' % key, html, re.S)
    assert m, key
    return m.group(1).replace("&amp;", "&"), m.group(2)


def _list_ids(html: str) -> list[int]:
    return [int(x) for x in re.findall(r'<tr data-href="/domain/(\d+)">', html)]


def test_overview_on_an_empty_database(client):
    assert one(client, "SELECT count(*) AS n FROM domains")["n"] == 0
    r = get(client, "/")
    assert "No suspicious domains yet." in r.text and 'data-max-id="0"' in r.text
    assert "The certificate stream has not reported yet." in r.text           # no heartbeat: say what to do
    assert '<span class="ov-ambient-n" id="s-certs">0</span> certificates in the last 5 min' in r.text
    assert _tile(r.text, "s-hits")[:3] == ("/live/list?window=24h", "0", "0 review")
    assert _tile(r.text, "k-high")[:3] == ("/live/list?tier=high&window=24h", "0", "")
    assert 'class="tf-mark ' not in r.text and not re.search(r'<circle class="tf-[wrh]\d', r.text)   # empty, no marks
    assert "No hits in the last 24 hours." in r.text and "Nothing to judge in the last 24 hours." in r.text
    assert _tile(r.text, "k-queue")[2] == "none high" and "kcard--hl" not in r.text             # nothing to point at
    assert _tile(r.text, "k-reports")[:3] == ("/reports", "0", "")
    assert _live(r.text) == ("/live/list?show=live-phishing", "0", "0")
    assert _queue(r.text) == ("/review", "0", "0")
    assert 'class="vd"' not in r.text                              # no judged pages: a sentence, not four empty rows
    j = get(client, "/api/live/summary").json()
    assert j["open_review"] == 0 and j["total"] == 0 and j["heartbeat"] is None and j["judged"] == 0
    assert len(j["recent"]) == 15 and all(m["c"] == 0 for m in j["recent"])
    t = get(client, "/api/live/terrain").json()
    assert t["window"] == "24h" and set("".join(t["levels"])) == {"0"} and t["cells"] == [] and t["marks"] == []
    assert t["cpm_max"] == 0 and t["total"] == {"hits": 0, "high": 0, "review": 0, "certs": 0}
    p = get(client, "/api/live/pipeline?window=7d").json()
    assert p["window"] == "7d" and all(x["total"] == 0 and len(x["counts"]) == 28 for x in p["rows"])
    j = get(client, "/api/live/minute?at=" + datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")).json()
    assert j["hits"] == [] and j["certs"] == 0 and j["total"] == 0
    for show in ("live-phishing", "confirmed-week", "taken-down"):
        assert "Nothing matches this list right now." in get(client, f"/live/list?show={show}").text, show
    get(client, "/api/live/minute?at=nope", 400)


def test_overview_on_the_seeded_world(world, client):
    r = get(client, "/")
    html = r.text
    main = html[html.index("<main"):]
    assert main.count("<h1") == 1 and "<h1>Threat overview</h1>" in main[main.index('class="page-head"'):]
    assert '<span class="ov-ambient-n" id="s-certs">3,552</span> certificates in the last 5 min' in html
    # the feed: newest first, the IDN's display form, a static list that overview.js extends
    top = one(client, "SELECT max(id) AS id FROM domains")["id"]
    assert f'data-max-id="{top}"' in html and 'data-src="/api/recent"' in html
    feed = html[html.index('<ol class="feed"'):html.index("</ol>", html.index('<ol class="feed"'))]
    ids = [int(x) for x in re.findall(r'<li class="fl [^"]*" data-id="(\d+)"', feed)]
    assert len(ids) == 100 and ids == sorted(ids, reverse=True) and ids[0] == top
    assert HOSTS["idn"] in feed and "commbаnk-login.top" in feed and HOSTS["phish"] in feed
    # every line states its scores the app's one way (name score, then the combined one once there is one)
    assert feed.count('<span class="fl-score"><span class="visually-hidden">score </span><span class="sc-name">') == 100
    finals = one(client, "SELECT count(*) AS n FROM (SELECT final_score FROM domains ORDER BY id DESC LIMIT 100) t "
                         "WHERE final_score IS NOT NULL")["n"]
    assert feed.count('<span class="sc-final">') == finals
    # the terrain's numbers are the database's: hits first seen in the window, certificates in ingest_stats
    t = get(client, "/api/live/terrain?window=24h").json()
    start, end = datetime.fromisoformat(t["start"]), datetime.fromisoformat(t["end"])
    n = one(client, "SELECT count(*) AS n, count(*) FILTER (WHERE tier = 'high') AS high, "
                    "count(*) FILTER (WHERE tier = 'review') AS review FROM domains "
                    "WHERE first_seen >= %s AND first_seen < %s", (start, end))
    certs = one(client, "SELECT COALESCE(sum(certs), 0) AS c FROM ingest_stats WHERE minute >= %s AND minute < %s",
                (start, end))["c"]
    assert n["n"] > 0 and t["total"]["hits"] == n["n"] and t["total"]["high"] == n["high"]
    assert sum(c[2] for c in t["cells"]) == n["n"] and sum(t["hits"]) == n["n"]
    assert t["total"]["certs"] == certs == 1840 + 1712 + 1655                     # the row 30 h ago is outside
    assert t["total"]["review"] == n["review"] > 0
    # the first two tiles: the hits with the review tier ones beside them, then the high tier ones
    assert _tile(html, "s-hits")[1:3] == (f'{n["n"]:,}', f'{n["review"]:,} review')
    busiest = one(client, "SELECT max(n) AS n FROM (SELECT count(*) AS n FROM domains WHERE tier = 'high' AND first_seen >= %s "
                          "AND first_seen < %s GROUP BY date_trunc('hour', first_seen)) t", (start, end))["n"]
    assert _tile(html, "k-high")[1:3] == (f'{n["high"]:,}', f"busiest hour: {busiest}")
    assert any(ch != "0" for ch in "".join(t["levels"]))
    marks = {m["id"]: m for m in t["marks"]}
    assert marks[world["phish"]]["kind"] == "danger" and marks[world["phish"]]["what"].startswith("AI phishing")
    assert marks[world["phish"]]["host"] == "login.commbank-secure.top"
    assert f'class="tf-mark tf-mark--red" href="/domain/{world["phish"]}"' in html     # the no-JS fallback
    # the pipeline: distinct domains from the event log
    p = get(client, "/api/live/pipeline").json()
    rows = {x["key"]: x for x in p["rows"]}
    for key in ("went_live", "ai_verdict", "reported", "taken_down"):
        want = one(client, "SELECT count(DISTINCT domain_id) AS n FROM domain_events WHERE kind = %s AND at >= %s "
                           "AND at < %s", (key, start, end))["n"]
        assert rows[key]["total"] == want, key
    assert rows["went_live"]["total"] > 0 and rows["ct"]["total"] == certs and rows["scored"]["total"] == n["n"]
    assert 'aria-label="Pipeline by stage, last 24 hours: 5,207 certificates' in html
    # the tiles about work to do and the verdict rows, each matching the list behind it
    assert _live(html)[:2] == ("/live/list?show=live-phishing", "2")
    lst = get(client, "/live/list?show=live-phishing").text
    assert sorted(_list_ids(lst)) == sorted([world["phish"], world["auto"]])
    assert "2 domains: an AI phishing verdict and the page was live at the last check." in lst
    judged = one(client, "SELECT count(*) AS n FROM domains WHERE ai_verdict IS NOT NULL AND ai_verdict <> 'error'")
    assert _live(html)[2] == f'{judged["n"]:,}'
    open_review = one(client, "SELECT count(*) AS n FROM domains WHERE status = 'open' AND tier IN ('review','high')")
    decided = one(client, "SELECT count(*) AS n FROM domains WHERE status <> 'open' AND tier IN ('review','high') "
                          "AND status_changed_at > now() - interval '7 days'")
    assert _queue(html) == ("/review", f'{open_review["n"]:,}', f'{decided["n"]:,}')
    high = one(client, "SELECT count(*) AS n FROM domains WHERE status = 'open' AND tier = 'high'")["n"]
    assert _tile(html, "k-queue")[2] == f"{high:,} high" and high > 0
    assert re.search(r'<a class="kcard [^"]*kcard--hl" href="/review"', html) and html.count("kcard--hl") == 1
    # no API key in this world: the verdict panel says why its pages are not judged
    verdicts = html[html.index('id="verdicts"'):html.index('id="live-hits"')]
    assert re.search(r'<p class="ov-ai-state" id="ov-ai-state"><svg [^>]*><use href="#i-unknown"/></svg>'
                     r'<span>AI is off \(no API key, or AI_ENABLED=false\): pages are not judged\.</span></p>', verdicts)
    href, value = _verdict(html, "phishing")
    assert href == "/live/list?verdict=phishing&tier=flagged&window=24h" and value == "2"
    assert sorted(_list_ids(get(client, href).text)) == sorted([world["phish"], world["auto"]])
    for key in ("suspicious", "cleared", "unjudged"):
        href, value = _verdict(html, key)
        assert len(_list_ids(get(client, href).text)) == int(value.replace(",", "")), key
    # hits by brand: the filler brand leads; its number links to exactly that list
    brand = one(client, "SELECT brand_id, count(*) AS n FROM domains WHERE first_seen > now() - interval '24 hours' "
                        "AND brand_id IS NOT NULL GROUP BY brand_id ORDER BY n DESC, brand_id LIMIT 1")
    rows = re.findall(r'<a class="br-name" href="/live/list\?brand=([^"&]+)&amp;window=24h">[^<]+</a></td>\s*'
                      r'<td class="num br-high(?: is-on)?">([\d,]+)</td>\s*<td class="num br-review">([\d,]+)</td>\s*'
                      r'<td class="num br-n">([\d,]+)</td>', html)
    counts = [int(r[3].replace(",", "")) for r in rows]
    assert rows[0][0] == brand["brand_id"] and counts[0] == brand["n"] and counts == sorted(counts, reverse=True)
    t0 = one(client, "SELECT count(*) FILTER (WHERE tier = 'high') AS high, count(*) FILTER (WHERE tier = 'review') AS review "
                     "FROM domains WHERE first_seen > now() - interval '24 hours' AND brand_id = %s", (brand["brand_id"],))
    assert rows[0][1:3] == (f'{t0["high"]:,}', f'{t0["review"]:,}')
    # the window control changes the frame (every number says its window), and an unknown window falls back to 24 h
    week = get(client, "/?window=7d").text
    assert 'href="/?window=7d" aria-current="page"' in week
    assert "New lookalike domains, last 7 days" in week and 'aria-label="Threat terrain, last 7 days: ' in week
    assert 'href="/?window=24h" aria-current="page"' in get(client, "/?window=bogus").text
    # nothing the CSP would block in the page body
    body = html[html.index("<main"):]
    assert "style=" not in body and not re.search(r"<script(?![^>]*\bsrc=)", body)


def test_lists_behind_the_numbers(world, client):
    now_min = one(client, "SELECT to_char(date_trunc('minute', first_seen) AT TIME ZONE 'UTC', "
                          "'YYYY-MM-DD\"T\"HH24:MI\"Z\"') AS t FROM domains WHERE id = %s", (world["phish"],))["t"]
    # one minute: the API and the list agree with the database
    j = get(client, f"/api/live/minute?at={now_min}").json()
    lo = datetime.fromisoformat(now_min.replace("Z", "+00:00"))
    n = one(client, "SELECT count(*) AS n FROM domains WHERE first_seen >= %s "
                    "AND first_seen < %s + interval '1 minute'", (lo, lo))["n"]
    assert j["total"] == n and world["phish"] in [h["id"] for h in j["hits"]] and j["list"].endswith(now_min)
    assert len(j["hits"]) == min(n, 20)
    lst = get(client, j["list"]).text
    assert world["phish"] in _list_ids(lst) and f"first seen {now_min[:10]} {now_min[11:16]} UTC" in lst
    # the table under the pipeline links to the list for that clock hour
    hour = now_min[:14] + "00Z"
    html = get(client, "/").text
    assert f'href="/live/list?hour={hour}&amp;tier=high">' in html
    lst = get(client, f"/live/list?hour={hour}&tier=high").text
    assert world["phish"] in _list_ids(lst)
    high_ids = {r["id"] for r in sql(client, "SELECT id FROM domains WHERE tier = 'high' AND first_seen >= %s "
                                             "AND first_seen < %s + interval '1 hour'",
                                     (lo.replace(minute=0), lo.replace(minute=0)))}
    assert set(_list_ids(lst)) == high_ids
    # hostile parameters are ignored, never an error
    r = get(client, "/live/list?show=%27%3B%20DROP%20TABLE%20domains%3B--&tier=x&verdict=%00&at=never")
    assert "<h1>Hits</h1>" in r.text
    assert one(client, "SELECT count(*) AS n FROM domains")["n"] > 0
    get(client, "/api/live/terrain?window=%27%3B--")
    get(client, "/api/live/pipeline?window=%00")


def test_numbers_follow_review_decisions(world, client):
    before = get(client, "/api/live/summary").json()
    assert before["confirmed_week"] == 0 and before["live_phishing"] == 2
    # confirm the phishing domain and the one that was taken down, through the dashboard's own form
    for key in ("phish", "down"):
        r = post(client, f"/domain/{world[key]}/status", {"status": "confirmed"}, page=f"/domain/{world[key]}")
        assert r.status_code == 303, r.text
    after = get(client, "/api/live/summary").json()
    assert after["confirmed_week"] == 2 and after["taken_down"] == 1
    assert after["decided_week"] == before["decided_week"] + 2
    assert after["open_review"] == one(client, "SELECT count(*) AS n FROM domains WHERE status = 'open' "
                                               "AND tier IN ('review', 'high')")["n"] < before["open_review"]
    html = get(client, "/").text
    # the queue tile: what is still open, and the two decisions in its description
    assert _queue(html) == ("/review", f'{after["open_review"]:,}', f'{after["decided_week"]:,}')
    assert after["decided_week"] == one(client, "SELECT count(*) AS n FROM domains WHERE status <> 'open' AND tier IN "
                                                "('review', 'high') AND status_changed_at > now() - interval '7 days'")["n"]
    # the confirmations are in the pipeline's Confirmed row (the status events)
    p = get(client, "/api/live/pipeline").json()
    assert next(x for x in p["rows"] if x["key"] == "confirmed")["total"] >= 2
    lst = get(client, "/live/list?show=taken-down").text
    assert _list_ids(lst) == [world["down"]]
    lst = get(client, "/live/list?show=confirmed-week").text
    assert sorted(_list_ids(lst)) == sorted([world["phish"], world["down"]])
    # the takedown list uses the same scope as /takedown?scope=tracked
    assert get(client, "/takedown?scope=tracked").status_code == 200
    # reports waiting for a human: whatever the confirmations queued, as the reports page counts them
    waiting = one(client, "SELECT count(*) AS n FROM reports WHERE status = 'pending_review'")["n"]
    assert after["reports_waiting"] == waiting and _tile(html, "k-reports")[1] == f"{waiting:,}"
    # the feed shows the decision
    feed = html[html.index('<ol class="feed"'):]
    line = feed[feed.index(f'data-id="{world["phish"]}"'):]
    assert "confirmed phishing" in line[:line.index("</li>")]

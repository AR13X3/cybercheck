"""The triage pages (/review two-pane queue, /review/evidence/<id>, /domain/<id>, /domains sorting) against a real
Postgres, seeded the way the pipeline does it (the world of test_it_web: store_hit, the fetch job with a stub
fetcher, the AI budget, the judge's columns). Decisions go through the dashboard's own POST route."""
from __future__ import annotations

import re
from html import unescape

from lookalikelog.store import store_hit
from lookalikelog import db

from test_it_web import (HOSTS, call, client, get, hit_for, one, post, redirect, sql, world)  # noqa: F401 (fixtures)

EVIL = "<img src=x onerror=alert(1)>"


def _queue_ids(html: str) -> list[int]:
    return [int(x) for x in re.findall(r'<tr data-id="(\d+)">', html)]


def _words(markup: str) -> str:
    """The text of a piece of markup, the parts for a screen reader included."""
    return " ".join(unescape(re.sub(r"<[^>]+>", "", markup)).split())


def _says(html: str) -> list[str]:
    """The case in words: the sentence with the verdict, then the grey lines under it."""
    return [_words(x) for x in re.findall(r'<p class="case-(?:sum|why)">(.*?)</p>', html, re.S)]


def _facts(html: str) -> dict[str, str]:
    """The facts beside the picture: {label: what it says}."""
    return {_words(k): _words(v) for k, v in re.findall(r"<dt>(.*?)</dt><dd[^>]*>(.*?)</dd>", html, re.S)}


def _folds(html: str) -> dict[str, str]:
    """The lines under the case, each with the result that stands on it while it is closed."""
    return {_words(h): _words(r) for h, r in
            re.findall(r'<h3>([^<]*)</h3>\s*<span class="fold-r">(.*?)</span>(?=<svg|</div>)', html, re.S)}


def _expected(client, order: str, extra: str = "", params=()) -> list[int]:
    return [r["id"] for r in sql(client, "SELECT id FROM domains WHERE status = 'open' AND tier IN ('review','high') "
                                         f"{extra} ORDER BY {order} LIMIT 300", params)]


def test_review_queue_order_filters_and_counts(world, client):
    t = get(client, "/review").text
    ids = _queue_ids(t)
    assert ids == _expected(client, "(tier = 'high') DESC, COALESCE(final_score, score) DESC, first_seen DESC, id DESC")
    tiers = {r["id"]: r["tier"] for r in sql(client, "SELECT id, tier FROM domains")}
    first_review = next(i for i, x in enumerate(ids) if tiers[x] == "review")
    assert all(tiers[x] == "high" for x in ids[:first_review]) and all(tiers[x] == "review" for x in ids[first_review:])
    assert ids[0] == world["phish"] and world["watch"] not in ids
    # each tier is a heading over its domains, once
    body = t[t.index("data-queue>"):t.index("</tbody>")]
    high, review = [body.index(f'<tr class="q-group"><th scope="colgroup" colspan="4">{x} tier</th></tr>') for x in ("High", "Review")]
    assert high < body.index(f'data-id="{ids[0]}"') and body.index(f'data-id="{ids[first_review - 1]}"') < review
    assert review < body.index(f'data-id="{ids[first_review]}"') and body.count('class="q-group"') == 2 and "mark--high" not in body
    n = one(client, "SELECT count(*) AS n, count(*) FILTER (WHERE tier = 'high') AS h FROM domains "
                    "WHERE status = 'open' AND tier IN ('review','high')")
    assert f'<span class="page-count page-count--red">{n["n"]:,}</span>' in t and f'data-high="{n["h"]}"' in t
    # by score alone is one choice away: the tiers are mixed, so a row of the high tier has a mark in place of a heading
    t = get(client, "/review?sort=score").text
    assert _queue_ids(t) == _expected(client, "COALESCE(final_score, score) DESC, first_seen DESC, id DESC")
    assert 'class="q-group"' not in t and 'title="Filters: highest score first"' in t
    body = t[t.index("data-queue>"):t.index("</tbody>")]
    assert body.count("mark--high") == sum(tiers[x] == "high" for x in ids) > 0
    # filters
    assert set(_queue_ids(get(client, "/review?tier=high").text)) == {
        x for x in ids if tiers[x] == "high"}
    assert _queue_ids(get(client, "/review?live=yes").text) == _expected(
        client, "(tier = 'high') DESC, COALESCE(final_score, score) DESC, first_seen DESC, id DESC",
        "AND live_state = 'live'")
    assert set(_queue_ids(get(client, "/review?ai=phishing").text)) == {world["phish"], world["auto"]}
    assert world["phish"] not in _queue_ids(get(client, "/review?ai=none").text)
    t = get(client, "/review?brand=auspost&tier=review")
    assert world["auto"] in _queue_ids(t.text) and world["phish"] not in _queue_ids(t.text)
    # the page says what narrows the queue, in the order of the form
    assert 'title="Filters: review tier, auspost"' in t.text and 'value="auspost" selected' in t.text
    assert '<span class="filters-l">Filters<span class="filters-set">: review tier, auspost</span></span>' in t.text
    t = get(client, "/review?brand=no-such-brand").text
    assert _queue_ids(t) == [] and "Nothing here." in t and "No open domain matches these filters" in t
    # hostile filter values are just values
    assert _queue_ids(get(client, "/review", params={"brand": "'; DROP TABLE domains; --", "ai": "x"}).text) == []
    get(client, "/review?id=abc", 422)


def test_review_evidence_pane(world, client):
    t = get(client, "/review").text
    pane = t[t.index('<section class="evidence case" id="evidence"'):]
    assert f'data-domain-id="{world["phish"]}"' in pane[:200]
    assert HOSTS["phish"] == "login.commbank-secure.top"
    host = '<span class="host-sub">login.</span><span class="host-reg">commbank-secure.top</span>'
    assert re.search(rf'<a class="q-link dom" href="/domain/{world["phish"]}"[^>]* aria-current="true">{re.escape(host)}</a>', t)
    assert f'<span class="dom dom--exact">{host}</span></h2>' in pane and '<span class="case-also">and 1 more</span>' in pane
    shot = world["pages"][(world["phish"], "desktop")]
    mobile = world["pages"][(world["phish"], "mobile")]
    assert f'href="/screenshot/{shot["id"]}" data-lightbox' in pane and f'src="/screenshot/{mobile["id"]}"' in pane
    # AI explanation (from the AI call: the seeded page row only has the verdict), what the page asks for
    first, why = _says(pane)
    assert first.startswith("AI verdict: Phishing, 97% sure. Asks for a password (form") and "Imitates commbank." in first
    assert why.startswith("AI explanation: ") and "Copies the NetBank log-on page" in why
    # the score: the number and its kind beside the picture, the points of each side in its line. The seeded combined score
    # was worked out from 60 for the name, which scored something else when it was stored: the line says so
    facts, folds = _facts(pane), _folds(pane)
    assert facts["Score"] == "95 combined" and facts["Tier"] == "high" and facts["Page"] == "live" and facts["Brand"] == "commbank"
    score = one(client, "SELECT score FROM domains WHERE id = %s", (world["phish"],))["score"]
    assert score != 60 and folds["Why it scored 95"] == f"the name was scored again since: {score}"
    assert f'<b>The name</b> <b class="ledger-n">{score}</b>' in pane and "added to a name score of 60" in pane
    assert '<b class="ledger-n">+35</b>' in pane and "+15" in pane and "domain name score" not in pane
    # what the blocklist would list if confirmed: the whole registered domain; the hostnames seen are in the line that opens
    assert facts["Blocklist"] == "not on it" and facts["If confirmed"] == "lists the whole domain and everything under it"
    assert folds["Hostnames seen"] == "2, in 2 sightings" and '<li class="dom">secure.commbank-secure.top</li>' in pane
    assert f'action="/domain/{world["phish"]}/status"' in pane and "report drafts" in pane
    assert 'href="https://' not in pane
    # the fragment is the same pane on its own
    r = get(client, f"/review/evidence/{world['phish']}")
    assert r.headers["cache-control"] == "no-store" and r.text.lstrip().startswith('<section class="evidence case" id="evidence"')
    assert "Copies the NetBank log-on page" in r.text and "<html" not in r.text
    # a domain without a page or a verdict, selected by id (also outside the queue: watch tier): what is missing and why,
    # and no state of a page nobody has looked at
    t = get(client, f"/review?id={world['watch']}").text
    pane = t[t.index('<section class="evidence case" id="evidence"'):]
    assert f'data-domain-id="{world["watch"]}"' in pane[:200] and _says(pane)[0] == "No screenshot or AI verdict yet."
    score = one(client, "SELECT score, final_score FROM domains WHERE id = %s", (world["watch"],))
    assert score["final_score"] is None and _facts(pane)["Score"] == f"{score['score']} name only"
    assert "not checked" not in pane and "case-pics" not in pane and f"<h3>Why it scored {score['score']}</h3>" in pane
    assert "likely target westpac" in _folds(pane)["AI name triage"]
    # a fetch that failed is the state of the page, with the error as the reason
    t = get(client, f"/review/evidence/{world['review']}").text
    assert _facts(t)["Page"] == "fetch failed" and _says(t)[-1].startswith("The last fetch failed: net::ERR_CONNECTION_REFUSED")
    # a name that is gone: its page is down, the reason names the lookup, and one hostname under a shared site is all it lists
    t = get(client, f"/review/evidence/{world['down']}").text
    assert _facts(t)["Page"] == "down" and "mark--live" not in t
    assert _says(t) == ["No screenshot or AI verdict yet.", "The name does not resolve (nxdomain), so there is nothing to fetch."]
    assert _facts(t)["If confirmed"].startswith("lists only this hostname: the brand appears only in a subdomain")
    # the official domain: Confirm is disabled and says why (the server refuses it too)
    t = get(client, f"/review/evidence/{world['official']}").text
    assert re.search(r'value="confirmed" disabled aria-describedby="ev-official-\d+">Confirm phishing', t)
    assert "commbank.com.au is an official brand domain" in t and "If confirmed" not in _facts(t)
    get(client, "/review/evidence/99999999", 404)
    get(client, "/review/evidence/99999999999999999999", 404)


def test_triage_decision_and_undo_through_the_pane_form(world, client):
    """What triage.js does: post the pane's form fields to /domain/<id>/status, then status=open to undo."""
    did = world["auto"]
    before = _queue_ids(get(client, "/review").text)
    assert did in before
    page = "/review"
    redirect(post(client, f"/domain/{did}/status", {"status": "benign", "note": "parked redelivery page"}, page),
             f"/domain/{did}")
    after = _queue_ids(get(client, "/review").text)
    assert did not in after and after == [x for x in before if x != did]
    t = get(client, f"/review/evidence/{did}").text
    assert "<b>Marked benign or parked</b> by reviewer@example.org" in t and 'value="open" data-decide="open">Reopen' in t
    assert re.search(r'value="benign" data-decide="benign" disabled', t) and "If confirmed" not in _facts(t)
    redirect(post(client, f"/domain/{did}/status", {"status": "open", "note": ""}, page), f"/domain/{did}")
    assert _queue_ids(get(client, "/review").text) == before
    d = one(client, "SELECT status, notes FROM domains WHERE id = %s", (did,))
    assert d["status"] == "open" and d["notes"] == "parked redelivery page"
    # the official domain: the server refuses a confirm with a message the pane shows
    r = post(client, f"/domain/{world['official']}/status", {"status": "confirmed"}, page)
    assert r.status_code == 400 and "official brand domain" in r.json()["detail"]


def test_domain_page_evidence_first(world, client):
    queue = _expected(client, "(tier = 'high') DESC, COALESCE(final_score, score) DESC, first_seen DESC, id DESC")
    did = queue[1]
    t = get(client, f"/domain/{did}").text
    assert f"(2 of {len(queue)})" in t
    assert f'href="/domain/{queue[0]}" data-shortcut="["' in t and f'href="/domain/{queue[2]}" data-shortcut="]"' in t
    t = get(client, f"/domain/{world['phish']}").text
    assert ">Strong evidence of phishing. Waiting for your decision.</h2>" in t
    order = [t.index(x) for x in ('class="panel verdict"', 'class="decision decision-bar"', "Latest screenshot",
                                  "Why it was flagged", "What the page asks for", "Details", "Page snapshots",
                                  "AI checks", 'class="timeline"', "Recent checks")]
    assert order == sorted(order)
    assert re.search(r'<span class="tl-kind">first_seen</span>', t) and '<span class="tl-kind">ai_verdict</span>' in t
    assert "Copies the NetBank log-on page" in t and '<span class="ask-label">password</span>' in t
    assert 'data-shortcut="c"' in t and 'data-shortcut="f"' in t and 'data-shortcut="b"' in t
    assert 'data-shortcut="n"' in t and 'value="open"' not in t[t.index("decision-bar"):t.index("decision-help")]
    # a domain outside the queue: next goes to the top of the queue
    t = get(client, f"/domain/{world['watch']}").text
    assert f'href="/domain/{queue[0]}" data-shortcut="]"' in t and 'data-shortcut="["' not in t
    t = get(client, f"/domain/{world['official']}").text
    assert re.search(r'value="confirmed" disabled aria-describedby="official-note"', t)
    t = get(client, f"/domain/{world['down']}").text
    assert "Taken down <time" in t and "(nxdomain)" in t


def test_domains_sorting_and_paging(world, client):
    total = one(client, "SELECT count(*) AS n FROM domains")["n"]
    t = get(client, "/domains").text
    assert f"{total:,} domains. Showing 1 to 200." in t and 'aria-sort="descending"><a class="sort is-sorted"' in t
    ids = _queue_ids(get(client, "/domains?sort=combined&dir=desc").text)
    want = [r["id"] for r in sql(client, "SELECT id FROM domains ORDER BY final_score DESC NULLS LAST, "
                                         "first_seen DESC, id DESC LIMIT 200")]
    assert ids == want and ids[0] == world["phish"]
    ids = _queue_ids(get(client, "/domains?sort=host&dir=asc&q=commbank").text)
    want = [r["id"] for r in sql(client, "SELECT id FROM domains WHERE id = ANY(%s) ORDER BY registered_domain ASC, "
                                         "first_seen DESC, id DESC", (ids,))]       # the database's collation
    assert ids == want and len(ids) >= 3
    ids = _queue_ids(get(client, "/domains?sort=tier").text)
    tiers = {r["id"]: r["tier"] for r in sql(client, "SELECT id, tier FROM domains")}
    rank = {"high": 3, "review": 2, "watch": 1}
    assert [rank[tiers[i]] for i in ids] == sorted((rank[tiers[i]] for i in ids), reverse=True)
    # paging keeps the sort; pages never overlap
    r = get(client, "/domains?sort=score&dir=asc")
    assert "q=&amp;tier=&amp;status=&amp;brand=&amp;page=2&amp;sort=score&amp;dir=asc" in r.text
    p1, p2 = _queue_ids(r.text), _queue_ids(get(client, "/domains?sort=score&dir=asc&page=2").text)
    assert len(p1) == 200 and len(p1) + len(p2) == total and not set(p1) & set(p2)
    assert "Previous page" in get(client, "/domains?sort=score&dir=asc&page=2").text
    # unknown sort keys are ignored, not SQL
    assert _queue_ids(get(client, "/domains", params={"sort": "id; DROP TABLE domains", "dir": "x"}).text) == \
        _queue_ids(get(client, "/domains").text)


def test_domains_open_card_names_the_review_queue_share(world, client):
    """The Open tile counts every tier; its note names how many of those are in the review queue, the same number
    the queue's own header gives (watch tier never enters the queue)."""
    n = one(client, "SELECT count(*) FILTER (WHERE status = 'open') AS open, "
                    "count(*) FILTER (WHERE status = 'open' AND tier IN ('review','high')) AS q FROM domains")
    assert n["q"] > 1 and n["open"] > n["q"]                      # the world has watch-tier open domains too
    t = get(client, "/domains").text
    cards = t[t.index('<nav class="dom-kpis"'):t.index("</nav>", t.index('<nav class="dom-kpis"'))]
    assert '<span class="kcard-desc">Undecided, every tier</span>' in cards
    assert f'<span class="kcard-note">{n["q"]:,} in the queue</span>' in cards
    assert f'<span class="page-count page-count--red">{n["q"]:,}</span>' in get(client, "/review").text
    t = get(client, "/domains?tier=watch").text
    assert "Undecided, watch tier" in t and '<span class="kcard-note">none in the queue</span>' in t


async def _store(host: str) -> int:
    p = await db.pool()
    async with p.connection() as conn:
        return (await store_hit(conn, hit_for(host), "ct", "R11", EVIL))[0]


def test_attacker_text_is_escaped_on_every_triage_page(world, client):
    did = call(client, _store, "commbank-netbank-verify.top")
    try:
        sql(client, "UPDATE domains SET unicode_domain = %s, brand_id = %s, notes = %s, "
                    "ai_triage = %s WHERE id = %s",
            (EVIL, "commbank", EVIL, db.jsonb({"assessment": EVIL, "likely_target": EVIL, "reason": EVIL}), did))
        for path in ("/review", f"/review?id={did}", f"/review/evidence/{did}", f"/domain/{did}", "/domains",
                     "/domains?q=commbank-netbank"):
            t = get(client, path).text
            assert EVIL not in t, path
            assert not re.search(r'(?:href|src|action)="(?:https?:)?//', t), path       # no page links to what it shows
        assert "&lt;img src=x onerror=alert(1)&gt;" in get(client, f"/domain/{did}").text
    finally:
        sql(client, "DELETE FROM domains WHERE id = %s", (did,))

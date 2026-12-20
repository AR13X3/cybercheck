"""The operations pages on the new UI (AI, blocklist, CZDS, bot, takedowns): presentation helpers, the static
files they load, and each page rendered through the real app (CSP, base.html) with the database faked.
No network, no database."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from lookalikelog import blocklist as bl
from lookalikelog import czds
from lookalikelog.web import app as app_mod
from lookalikelog.web import common, pages_ai, pages_blocklist, pages_bot, pages_czds, pages_takedown

LOCAL = "http://127.0.0.1:8430"
NOW = datetime.now(timezone.utc)
H = timedelta(hours=1)
XSS = "<script>alert(1)</script>"
TEMPLATES = Path(app_mod.__file__).parent / "templates"
STATIC = Path(app_mod.__file__).parent / "static"
OPS_TEMPLATES = ("ai_overview.html", "blocklist_index.html", "czds_index.html", "bot_index.html", "takedown_stats.html")


@pytest.fixture(autouse=True)
def _quiet_status_line(monkeypatch):
    """The status line never touches the (faked) database in these tests: every segment reads unknown."""
    async def unknown():
        return common.unknown_status("test")
    common.reset_status_cache()
    monkeypatch.setattr(common, "_query_status", unknown)
    yield
    common.reset_status_cache()


def client() -> TestClient:
    return TestClient(app_mod.app, base_url=LOCAL)


def assert_clean_page(html: str) -> None:
    """What every ops page must look like under the CSP: no inline style/script/handlers, its own assets."""
    assert ' style="' not in html and "<style" not in html
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)
    assert not re.search(r"<[a-z][^>]*\son[a-z]+\s*=", html)
    assert html.count("<h1") == 1
    assert re.search(r'<link rel="stylesheet" href="/static/ops\.css\?v=[0-9a-f]{10}">', html)
    assert re.search(r'<script src="/static/ops\.js\?v=[0-9a-f]{10}" defer></script>', html)
    assert "http://" not in html.split("<main", 1)[0] and "https://" not in html.split("<main", 1)[0]


def section(html: str, panel_id: str) -> str:
    """The HTML of one <section id=...> panel."""
    m = re.search(rf'<section class="panel[^"]*" id="{panel_id}"', html)
    assert m, panel_id
    start = m.start()
    return html[start:html.index("</section>", start)]


# ---- templates and static files ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", OPS_TEMPLATES)
def test_ops_templates_have_no_inline_script_style_or_handlers(name):
    src = re.sub(r"\{#.*?#\}", "", (TEMPLATES / name).read_text(encoding="utf-8"), flags=re.S)
    assert "style=" not in src and "<style" not in src
    assert not re.search(r"<script(?![^>]*\bsrc=)", src)
    assert not re.search(r"\son[a-z]+\s*=", src)
    assert "|safe" not in src.replace(" ", "") and "Markup" not in src
    assert '{% import "_ui.html" as ui %}' in src and "_row.html" not in src
    assert "asset('ops.css')" in src and "asset('ops.js')" in src


def test_ops_static_files_are_served_and_self_contained():
    c = client()
    css = c.get("/static/ops.css")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    js = c.get("/static/ops.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    for text in (css.text, js.text):
        assert "http://" not in text and "https://" not in text and "@import" not in text
    assert "url(" not in css.text
    # DOM is built as text only, and nothing is evaluated
    assert "innerHTML" not in js.text and "eval(" not in js.text and "new Function" not in js.text
    assert re.fullmatch(r"/static/ops\.js\?v=[0-9a-f]{10}", common.asset("ops.js"))


# ---- AI ---------------------------------------------------------------------------------------------------

def test_call_status_and_spend_tone():
    assert pages_ai.call_status("ok") == ("ok", "green", "●")        # ok is calm, not orange
    assert pages_ai.call_status("refusal")[1:] == ("amber", "▲")
    assert pages_ai.call_status("pending")[1] == "outline"
    assert pages_ai.call_status("api_error") == ("api error", "red", "■")
    assert pages_ai.call_status(None)[1] == "muted"
    assert pages_ai.spend_tone(0) == "violet" and pages_ai.spend_tone(69) == "violet"
    assert pages_ai.spend_tone(70) is None and pages_ai.spend_tone(100) is None   # the meter's amber / red


def test_spend_view_states_and_resets():
    now = datetime(2026, 12, 31, 22, 15, tzinfo=timezone.utc)
    s = {"spent_today": 0.8, "daily_cap": 1.6, "spent_month": 40.0, "monthly_cap": 48.0,
         "triage_spent_today": 0.5, "triage_cap": 0.4}
    day, month, triage = pages_ai.spend_view(s, now)
    assert (day["key"], day["pct"], day["state"], day["tone"]) == ("day", 50, "ok", "violet")
    assert day["left"] == pytest.approx(0.8)
    assert (month["pct"], month["state"], month["tone"]) == (83, "warn", None)
    assert (triage["pct"], triage["state"], triage["left"]) == (100, "over", 0.0)
    assert day["resets"] == datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert month["resets"] == datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert pages_ai._resets(datetime(2026, 2, 28, 1, tzinfo=timezone.utc))["month"] == datetime(2026, 3, 1, tzinfo=timezone.utc)
    # a cap of 0 reads as used up; missing numbers never break the page
    assert pages_ai.spend_view({"daily_cap": 0})[0]["state"] == "over"


class _Cur:
    def __init__(self, rows):
        self.rows = rows

    async def fetchall(self):
        return self.rows

    async def fetchone(self):
        return self.rows[0] if self.rows else None


class _AIConn:
    def __init__(self, calls):
        self.calls = calls

    async def execute(self, sql, params=None):
        if sql.lstrip().startswith("SELECT c.id"):
            return _Cur(self.calls)
        if "GROUP BY purpose" in sql:
            return _Cur([{"purpose": "page_judge", "calls": 3, "cost": 0.05, "refusals": 1, "errors": 1,
                          "cache_read": 300, "input": 700}])
        if "AS pages_pending" in sql:
            return _Cur([{"pages_pending": 2, "judged_24h": 4, "triaged_24h": 1}])
        return _Cur([])


def _ai_client(monkeypatch, status: dict, calls: list[dict], job=None):
    conn = _AIConn(calls)

    class _Ctx:
        async def __aenter__(self):
            return conn

        async def __aexit__(self, *exc):
            return False

    class _Pool:
        def connection(self):
            return _Ctx()

    async def pool():
        return _Pool()

    async def budget_status(c):
        return status

    async def kv_get(c, key, default=None):
        assert key == "job:judge"
        return job
    monkeypatch.setattr(pages_ai.db, "pool", pool)
    monkeypatch.setattr(pages_ai.db, "kv_get", kv_get)
    monkeypatch.setattr(pages_ai.api, "budget_status", budget_status)
    return client()


AI_STATUS = {"enabled": True, "has_key": True, "available": False, "reason": "daily AI budget used up",
             "model": "claude-opus-5-5", "effort": "low", "fallbacks": "default", "spent_today": 1.7,
             "daily_cap": 1.6, "spent_month": 12.0, "monthly_cap": 48.0, "triage_spent_today": 0.1,
             "triage_cap": 0.4, "calls_today": 9, "calls_month": 40, "refusals_today": 1, "refusals_month": 2,
             "errors_today": 1}


def _call(**kw):
    base = {"id": 1, "at": NOW, "purpose": "page_judge", "model": "claude-opus-5-5", "fallback_model": None,
            "status": "ok", "stop_reason": "end_turn", "input_tokens": 100, "output_tokens": 20,
            "cache_read_tokens": 0, "cache_write_tokens": 0, "cost_usd": 0.01, "estimated_cost_usd": 0.02,
            "duration_ms": 900, "error": None, "domain_id": 7, "page_id": 3, "registered_domain": "commbank-x.top",
            "verdict": "phishing", "refusal_category": None}
    return {**base, **kw}


def test_ai_page_renders_meters_states_and_filters(monkeypatch):
    calls = [_call(), _call(id=2, status="invalid", error=XSS, verdict=None),
             _call(id=3, status="refusal", verdict=None, refusal_category="cyber", fallback_model="claude-sonnet-5"),
             _call(id=4, status="pending", verdict=None, domain_id=None, registered_domain=None)]
    r = _ai_client(monkeypatch, AI_STATUS, calls, job={"last_run": NOW.isoformat(), "ok": False,
                                                        "error": "<b>boom</b>", "duration_s": 2.5}).get("/ai")
    assert r.status_code == 200 and r.headers["content-security-policy"] == app_mod.CSP
    t = r.text
    assert_clean_page(t)
    assert "page-sub" not in t and "AI not available" in t and "daily AI budget used up" in t
    # the page head names the section and says AI is paused (a cap was reached, so not just switched off)
    assert '<span class="page-ico" aria-hidden="true"><svg class="ico" aria-hidden="true" focusable="false"><use href="#i-spark"/>' in t
    assert re.search(r'<h1>AI usage <span class="page-count page-count--red">paused</span></h1>', t)
    # why it is paused, right under the head
    notice = t[t.index('<div class="flash flash--error" role="group" aria-label="AI availability">'):]
    assert "AI not available: daily AI budget used up." in notice[:notice.index("</div>")]
    # the daily meter is over its cap (red, full), the month is under, triage at 25%
    caps = section(t, "caps")
    assert '<li class="ops-cap ops-cap--over" data-cap="day">' in caps and "Cap reached." in caps
    assert '<li class="ops-cap ops-cap--ok" data-cap="month">' in caps
    assert '<svg class="meter meter--red"' in t and '<svg class="meter meter--violet"' in t
    assert 'width="100" height="4"/></svg>' in t and 'width="25" height="4"/></svg>' in t
    assert "$1.70" in t and "of $1.60" in t and "$12.00" in t and "of $48.00" in t
    assert re.search(r'<span class="kcard-l">Waiting for a check</span>.*?<span class="kcard-val">2</span>', t, re.S)
    assert re.search(r'<a class="kcard kcard--accent kcard--hl" href="#calls"[^>]*>\s*<span class="kcard-head">'
                     r'<span class="kcard-l">Refused or failed', t)
    # call states: glyph and text with each tone; problems are marked for the "refused or failed only" toggle
    assert "</span>refusal</span>" in t and "</span>pending</span>" in t and "</span>invalid</span>" in t
    assert t.count("<tr data-problem>") == 2 and 'data-filter-problems="calls-rows"' in t
    # only a call that went wrong has a chip; the other verdicts are plain words
    assert re.search(r'<td class="ops-calm">\s*<span class="pill[^>]*>.*?</span>AI phishing</span>', t)
    assert not re.search(r'<td class="ops-calm">[^/]*</span>(?:refusal|invalid)</span>', t)
    assert "refused: cyber" in t and "(fallback)" in t and "AI phishing" in t
    assert "4 newest, 2 refused or failed" in section(t, "calls")
    assert XSS not in t and "&lt;script&gt;" in t and "<b>boom</b>" not in t and "failed" in t
    assert 'href="/domain/7"' in t
    # the call log fits a laptop: six columns, the result right after the domain, the model beside the purpose
    # (named as in the dot grid), the cache tokens beside in / out
    calls_html = section(t, "calls")
    assert re.findall(r'<th scope="col"[^>]*>([^<]+)</th>', calls_html) == [
        "When", "Domain", "Result", "Purpose", "Cost", "Tokens in / out, then cache"]
    assert 'Page judge <span class="ops-d">claude-opus-5-5' in calls_html and ">page_judge<" not in t
    assert '100 / 20 <span class="ops-d ops-d--l">cache 0 / 0</span>' in calls_html
    # a call that went fine shows its verdict alone: no "ok" pill in front of it
    assert "</span>ok</span>" not in calls_html


def test_ai_page_with_ai_turned_off_and_no_calls(monkeypatch):
    status = {**AI_STATUS, "enabled": False, "has_key": False, "available": False, "reason": "AI_ENABLED is false",
              "spent_today": 0.0, "spent_month": 0.0, "triage_spent_today": 0.0, "calls_today": 0, "refusals_today": 0,
              "errors_today": 0}
    t = _ai_client(monkeypatch, status, []).get("/ai").text
    assert_clean_page(t)
    # said once, with what turns it on; the reason ("AI_ENABLED is false") would repeat it
    notice = t[t.index('aria-label="AI availability">'):]
    notice = notice[:notice.index("</div>")]
    assert "AI is off. Set <code>AI_ENABLED=true</code> in <code>.env</code> to turn it on." in notice
    assert "no API key" in notice and "AI not available" not in t and "AI_ENABLED is false" not in t
    # switched off on purpose: information, not an error
    assert '<div class="flash flash--info" role="group" aria-label="AI availability">' in t and "flash--error" not in t
    assert re.search(r'<h1>AI usage <span class="page-count page-count--muted">off</span></h1>', t)
    assert "No AI calls yet." in t and "The judge job has not run yet." in t
    assert 'data-filter-for="calls-rows"' not in t                  # no filter box over an empty table


def test_ai_page_says_when_the_judge_stopped_early(monkeypatch):
    # AI is available, but the judge's last run stopped before the next call would pass the cap: the head and a
    # notice at the top say so (instead of leaving it inside the job's JSON); the reason stays text
    status = {**AI_STATUS, "available": True, "reason": None, "spent_today": 1.42, "refusals_today": 0, "errors_today": 0}
    job = {"last_run": NOW.isoformat(), "ok": True, "duration_s": 0.2,
           "result": {"judged": 0, "stopped": "daily AI budget reached " + XSS}}
    t = _ai_client(monkeypatch, status, [_call()], job=job).get("/ai").text
    assert_clean_page(t)
    assert re.search(r'<h1>AI usage <span class="page-count page-count--amber">judge stopped</span></h1>', t)
    # the head's one action stays on this page's task: it jumps to the caps (never off to the review queue)
    head = t[t.index('<header class="page-head">'):t.index("</header>", t.index('<header class="page-head">'))]
    assert 'class="page-actions"' in head and 'href="#caps"' in head and "Check the caps" in head
    assert 'href="/review"' not in head
    notice = t[t.index('<div class="flash flash--warn" role="group" aria-label="Judge job">'):]
    notice = notice[:notice.index("</div>")]
    assert "the judge stopped early: daily AI budget reached &lt;script&gt;" in notice and "2 pages wait" in notice
    assert XSS not in t and "AI not available" not in t
    # the job panel agrees with the head: the last run reads "stopped early" (amber), not "ok", and says why
    judge = section(t, "judge")
    assert "</span>stopped early</span>" in judge and "</span>ok</span>" not in judge
    assert "<dt>Why it stopped</dt><dd>daily AI budget reached &lt;script&gt;" in judge
    # a run that finished normally: no notice, the head reads available, the job's "ok" is calm
    job["result"] = {"judged": 3}
    t = _ai_client(monkeypatch, status, [_call()], job=job).get("/ai").text
    assert 'aria-label="Judge job"' not in t
    assert re.search(r'<h1>AI usage <span class="page-count">available</span></h1>', t)
    # nothing stopped and no cap reached: no action in the head at all
    head = t[t.index('<header class="page-head">'):t.index("</header>", t.index('<header class="page-head">'))]
    assert 'class="page-actions"' not in head
    assert '<span class="pill pill--green"><span class="pill-glyph" aria-hidden="true">●</span>ok</span>' in section(t, "judge")
    assert "Why it stopped" not in t


# ---- blocklist --------------------------------------------------------------------------------------------

def test_annotate_listed_and_event_labels():
    rows = pages_blocklist.annotate_listed([
        {"status": "confirmed", "blocklist_expires_at": NOW + timedelta(days=3)},
        {"status": "open", "blocklist_expires_at": NOW + timedelta(days=60)},
        {"status": "open", "blocklist_expires_at": None}], NOW)
    assert [(r["via"], r["expires_soon"]) for r in rows] == [("confirmed", True), ("score", False), ("score", False)]
    assert pages_blocklist.event_label("blocklisted") == ("listed", "teal", "●")
    assert pages_blocklist.event_label("blocklist_excluded")[1] == "amber"
    assert pages_blocklist.event_label("something_new") == ("something new", "muted", "○")
    assert set(pages_blocklist.MESSAGE_TONES) == set(pages_blocklist.MESSAGES)


def test_listed_per_day_counts_still_listed_domains_by_day():
    now = datetime(2026, 11, 25, 12, tzinfo=timezone.utc)
    rows = [{"blocklist_listed_at": now}, {"blocklist_listed_at": now - timedelta(hours=13)},
            {"blocklist_listed_at": now - timedelta(days=13)}, {"blocklist_listed_at": now - timedelta(days=30)},
            {"blocklist_listed_at": None}]
    s = pages_blocklist.listed_per_day(rows, days=14, now=now)
    assert len(s) == 14 and s[-1] == 1 and s[-2] == 1 and s[0] == 1 and sum(s) == 3
    # the newest LIMIT rows all fall inside the window: older days may be missing, so no chart at all
    assert pages_blocklist.listed_per_day(rows[:2], days=14, now=now, limit=2) is None
    assert pages_blocklist.listed_per_day(rows[:4], days=14, now=now, limit=4) is not None


def test_listed_running_total_ends_on_the_listed_count():
    # the card's curve: domains listed before the window are the base, and the line ends on the card's number
    assert pages_blocklist.listed_running_total([1, 0, 2, 0], 10) == [8, 8, 10, 10]
    assert pages_blocklist.listed_running_total([1, 0, 2], 0) == [1, 1, 3]       # a count that lags never goes negative
    assert pages_blocklist.listed_running_total(None, 5) is None


def _blocklist_client(monkeypatch, tmp_path, listed, excluded=(), events=()):
    async def fake_fetchall(sql, params=()):
        if "FROM domains WHERE blocklisted\n" in sql or sql.lstrip().startswith("SELECT id, registered_domain, unicode_domain, brand_id, status, final_score"):
            return [dict(r) for r in listed]
        if "WHERE blocklist_excluded" in sql:
            return list(excluded)
        if "FROM domain_events" in sql:
            return list(events)
        raise AssertionError(sql)

    async def fake_fetchone(sql, params=()):
        if "count(*) FILTER" in sql:
            return {"listed": len(listed), "confirmed": 1, "automated": len(listed) - 1, "excluded": len(excluded),
                    "expiring": 1}
        if params == (bl.KV_STATE,):
            return {"value": {"built_at": NOW.isoformat(), "updated_at": NOW.isoformat(), "serial": 2026111601,
                              "held_czds": 2}}
        if params == (bl.KV_REBUILD,):
            return {"updated_at": NOW - timedelta(minutes=2)}
        raise AssertionError(sql)
    monkeypatch.setattr(pages_blocklist, "fetchall", fake_fetchall)
    monkeypatch.setattr(pages_blocklist, "fetchone", fake_fetchone)
    monkeypatch.setattr(bl, "out_dir", lambda: tmp_path)
    return client()


def test_blocklist_page_shows_why_each_domain_is_listed(monkeypatch, tmp_path):
    (tmp_path / "hosts.txt").write_text("0.0.0.0 x.top\n")
    listed = [{"id": 7, "registered_domain": "commbank-login.top", "unicode_domain": None, "brand_id": "commbank",
               "status": "confirmed", "final_score": None, "ai_verdict": None, "ai_confidence": None,
               "live_state": "live", "last_live_at": NOW, "dns_state": "resolves", "takedown_at": None,
               "blocklist_listed_at": NOW - timedelta(days=3),
               "blocklist_expires_at": NOW + timedelta(days=3)},
              {"id": 8, "registered_domain": XSS + ".top", "unicode_domain": None, "brand_id": "anz",
               "status": "open", "final_score": 93, "ai_verdict": "phishing", "ai_confidence": 0.92,
               "live_state": "unknown", "blocklist_listed_at": NOW, "blocklist_expires_at": NOW + timedelta(days=80)}]
    excluded = [{"id": 9, "registered_domain": "nab-x.top", "unicode_domain": None, "brand_id": "nab",
                 "status": "open", "blocklist_excluded_at": NOW, "blocklist_excluded_by": "rev@example.org"}]
    events = [{"at": NOW, "kind": "blocklist_excluded", "detail": {"note": "<i>wait</i>", "by": "rev@example.org"},
               "id": 9, "registered_domain": "nab-x.top"}]
    r = _blocklist_client(monkeypatch, tmp_path, listed, excluded, events).get("/blocklist?msg=failed")
    assert r.status_code == 200
    t = r.text
    assert_clean_page(t)
    assert 'class="flash flash--error" role="alert"' in t and "The build failed" in t
    # why: a reviewer's decision, or the automated rule with its score and AI verdict, in words (everything here is
    # phishing, so a mark on each row would say nothing)
    listed_html = section(t, "listed")
    reviewed, by_rule = listed_html.split('data-href="/domain/8"')
    assert "Confirmed by a reviewer" in reviewed and "not reviewed yet" not in reviewed
    assert 'Rules: score 93, AI phishing 92%\n        <span class="ops-d">not reviewed yet</span>' in by_rule
    # an entry that expires soon is the one thing marked in this list
    assert re.search(r'data-label="Expires"><span class="ops-mark ops-mark--red" aria-hidden="true">▲</span>\d{4}-\d\d-\d\d '
                     r'<span class="ops-d">unless still live</span></td>', reviewed)
    assert "ops-mark" not in by_rule and "</span>live</span>" in reviewed and "not checked" in by_rule
    # every POST and its fields; removing asks first (with JS), and there is no publish button
    assert 'action="/blocklist/rebuild"' in t
    # removing sits behind a disclosure in the row (a native <details>, so it works without JS)
    assert re.search(r'<details class="ops-remove">\s*<summary class="btn btn--sm btn--quiet">Remove</summary>\s*'
                     r'<form method="post" action="/blocklist/7/exclude" class="ops-exclude">\s*'
                     r'<label class="visually-hidden" for="note-7">', t)
    assert 'name="note" maxlength="500"' in t and 'data-confirm="Remove commbank-login.top from the blocklist?"' in t
    assert 'action="/blocklist/9/include"' in t and "Allow on blocklist again" in t
    assert not re.search(r"<button[^>]*>[^<]*[Pp]ublish", t) and "publish" not in " ".join(re.findall(r'action="([^"]*)"', t))
    assert "scripts/publish-blocklist.sh" in t
    # status of the build and the files
    assert "A rebuild was requested" in t and "serial 2026111601" in t
    assert re.search(r"<dt>Last build</dt><dd>\d{4}-\d\d-\d\d \d\d:\d\d UTC</dd>", section(t, "build"))
    # the domains listed by the rules alone are one click from review
    assert re.search(r'<a class="kcard kcard--accent kcard--hl" href="/review\?ai=phishing"[^>]*>\s*<span class="kcard-head">'
                     r'<span class="kcard-l">Not reviewed yet</span>', t)
    assert "2 held back</span>" in t and "Held back: found in CZDS zone files" in t
    # the head says when the files were written; how many are listed is the first tile's number
    assert "<h1>Blocklist</h1>" in t and re.search(r'class="page-actions">\s*<span class="ops-head-note">Built <time', t)
    assert 'action="/blocklist/rebuild"' in t.split('class="page-actions"', 1)[1].split("</header>", 1)[0]
    # the listed card draws the last 14 days from the listed rows (one added three days ago, one this hour), as a
    # running total that ends on the card's number (four days above zero: enough points for a chart)
    assert re.search(r'<span class="kcard-l">Listed</span>.*?<span class="kcard-val">2</span>.*?\+2 in 7 days.*?'
                     r'<svg class="area area--accent kcard-chart" viewBox="0 0 120 40" preserveAspectRatio="none" role="img" '
                     r'aria-label="Domains listed now, running total by the day they were added, last 14 days: 14 points, '
                     r'peak 2, latest 2"', t, re.S)
    # the change log keeps to its own scroll box beside the rules
    assert 'class="data table--cards ops-t ops-short"' in section(t, "changes") and "table-wrap--tall" in section(t, "changes")
    assert 'href="/blocklist/files/hosts.txt" download' in t and 'data-copy-path="/blocklist/files/hosts.txt"' in t
    assert "not built yet" in t                                   # the other files
    # hostile text stays text
    assert XSS not in t and "&lt;script&gt;alert(1)&lt;/script&gt;.top" in t and "<i>wait</i>" not in t
    assert "wait&lt;/i&gt; by rev@example.org" in t


def test_blocklist_listed_card_draws_no_chart_for_a_single_day(monkeypatch, tmp_path):
    # both domains listed within the last hour: the running total is above zero on at most two days, and a lone
    # step would read as a glitch, so the card shows its number and delta without a corner chart
    listed = [{"id": n, "registered_domain": f"x{n}.top", "unicode_domain": None, "brand_id": None,
               "status": "confirmed", "final_score": None, "ai_verdict": None, "ai_confidence": None,
               "live_state": "unknown", "blocklist_listed_at": NOW - n * timedelta(minutes=20),
               "blocklist_expires_at": NOW + timedelta(days=80)} for n in (1, 2)]
    t = _blocklist_client(monkeypatch, tmp_path, listed).get("/blocklist").text
    assert_clean_page(t)
    card = t[t.index('<span class="kcard-l">Listed</span>'):]
    card = card[:card.index("</a>")]
    assert '<span class="kcard-val">2</span>' in card and "+2 in 7 days" in card
    assert "kcard-chart" not in card and "<svg" not in card


def _listed(n: int) -> list[dict]:
    return [{"id": i, "registered_domain": f"parcel{i}.example", "unicode_domain": None, "brand_id": "auspost",
             "status": "confirmed", "final_score": None, "ai_verdict": None, "ai_confidence": None, "live_state": "live",
             "blocklist_listed_at": NOW, "blocklist_expires_at": NOW + timedelta(days=80)} for i in range(1, n + 1)]


def test_a_long_list_is_cut_by_css_only_and_opens_with_a_plain_link(monkeypatch, tmp_path):
    # twelve listed domains: the page shows ten (ops.css), but every row and its Remove form is in the HTML, and the
    # link under the table opens the rest without JS (it points at the table's body)
    t = _blocklist_client(monkeypatch, tmp_path, _listed(12)).get("/blocklist").text
    html = section(t, "listed")
    assert html.count('<tr data-href="/domain/') == 12 and html.count('/exclude" class="ops-exclude"') == 12
    assert re.search(r'<table class="data [^"]*\bops-short\b', html) and '<tbody id="listed-rows"' in html
    assert '<a href="#listed-rows" data-show-all="listed-rows">Show all 12 domains</a>' in html
    assert 'data-filter-for="listed-rows"' in html                  # the filter searches all twelve (ops.js)
    t = _blocklist_client(monkeypatch, tmp_path, _listed(10)).get("/blocklist").text
    assert "Show all" not in t and "data-show-all" not in t


def test_blocklist_page_when_nothing_is_listed(monkeypatch, tmp_path):
    t = _blocklist_client(monkeypatch, tmp_path, []).get("/blocklist").text
    assert_clean_page(t)
    assert "Nothing listed yet." in t and 'href="/review"' in t
    assert 'data-filter-for="listed-rows"' not in t and 'id="excluded"' not in t
    assert "No changes yet." in t and "not built yet" in t


# ---- CZDS -------------------------------------------------------------------------------------------------

def test_zone_state_groups_and_summary():
    assert pages_czds.zone_state("ok") == {"group": "ok", "tone": "green", "glyph": "●", "label": "ok",
                                           "text": "processed"}
    assert pages_czds.zone_state(None)["group"] == "waiting" and pages_czds.zone_state(None)["label"] == "pending"
    assert pages_czds.zone_state("downloading")["tone"] == "outline"
    assert pages_czds.zone_state("retrying")["group"] == "warning"
    for bad in ("error", "invalid", "terms", "no_access", "low_disk", "revoked", "brand_new_state"):
        assert pages_czds.zone_state(bad)["group"] == "problem" and pages_czds.zone_state(bad)["glyph"] == "■", bad
    # every status the job writes has a description and a group
    assert set(pages_czds.STATE_GROUPS) <= set(pages_czds.STATUS_TEXT)
    summary = pages_czds.zone_summary([{"status": "ok"}, {"status": "baseline"}, {"status": "error"},
                                       {"status": "pending"}])
    assert [(g["group"], g["n"]) for g in summary] == [("problem", 1), ("waiting", 1), ("ok", 2)]
    assert pages_czds.zone_summary([]) == []


def _czds_client(monkeypatch, zones, runs=(), hits=(), has_credentials=True, job=None, tlds=("top", "shop", "au")):
    async def fake_fetchall(sql, params=()):
        if "FROM czds_zones" in sql:
            return list(zones)
        if "FROM czds_runs" in sql:
            return list(runs)
        if "FROM domain_events" in sql:
            return list(hits)
        raise AssertionError(sql)

    async def fake_fetchone(sql, params=()):
        if "FROM kv" in sql:
            return {"value": job or {"ok": True, "duration_s": 3.2, "result": {"zones": 2}}, "updated_at": NOW}
        return {"stored_by_czds": 5, "new_24h": 1, "new_7d": 4, "known_7d": 2}
    cfg = czds.CzdsConfig(username="u@example.org" if has_credentials else "",
                          password="pw-not-shown" if has_credentials else "", tlds=tlds)
    monkeypatch.setattr(pages_czds, "fetchall", fake_fetchall)
    monkeypatch.setattr(pages_czds, "fetchone", fake_fetchone)
    monkeypatch.setattr(czds, "load_config", lambda s=None: cfg)
    monkeypatch.setattr(czds, "disk_usage", lambda c: 1 << 30)
    return client()


def test_czds_page_zone_states_are_clear(monkeypatch):
    zones = [{**dict.fromkeys(pages_czds.ZONE_KEYS), "tld": "top", "configured": True, "approved": True,
              "status": "ok", "total_names": 1000, "new_names": 10, "hits": 2, "next_due": NOW + 5 * H,
              "last_download": NOW - H},
             {**dict.fromkeys(pages_czds.ZONE_KEYS), "tld": "shop", "configured": True, "approved": True,
              "status": "error", "error": XSS}]
    runs = [{"tld": "shop", "at": NOW, "status": "retrying", "total_names": None, "new_names": None,
             "removed_names": None, "hits": None, "new_hits": None, "file_bytes": None, "duration_s": None,
             "error": "HTTP 503"}]
    t = _czds_client(monkeypatch, zones, runs).get("/czds").text
    assert_clean_page(t)
    assert "pw-not-shown" not in t and "u@example.org" not in t
    assert "<h1>CZDS zones</h1>" in t
    # the failing zone is said by the marked tile and counted by the panel, not a third time by the head
    assert re.search(r'<a class="kcard kcard--accent kcard--hl" href="#zones"[^>]*>.*?<span class="kcard-val">1</span>'
                     r'<span class="of"> / 3</span>.*?1 failing</span>', t, re.S)
    assert "one per TLD in CZDS_TLDS; 2 of 3 approved for this account" in t
    zones_html = section(t, "zones")
    assert '<tr class="ops-row--ok">' in zones_html and '<tr class="ops-row--problem">' in zones_html
    assert "1 failing" in zones_html and "1 up to date" in zones_html
    assert re.search(r'title="processed">.*?</span>ok</span>', zones_html) and "</span>error</span>" in zones_html
    # what went wrong sits beside the state, as text
    assert '</span>error</span> <span class="ops-d ops-err">&lt;script&gt;alert(1)&lt;/script&gt;</span>' in zones_html
    assert XSS not in t and "&lt;script&gt;" in t
    assert re.search(r'<time datetime="[^"]+" title="[^"]+ UTC">in [45]h</time>', zones_html)
    # one line a zone, every number with its own column; one card per zone on a phone, without the empty values
    assert re.findall(r'<th scope="col"[^>]*>([^<]+)</th>', zones_html) == [
        "Zone", "State", "Downloaded", "Processed", "Next", "Names", "New", "Removed", "Hits, new", "File"]
    assert 'class="data table--cards ops-t ops-short"' in zones_html
    assert re.search(r'data-label="Hits">2 <span class="ops-d"></span></td>', zones_html) and 'class="nowrap" data-label="Downloaded">' in zones_html
    shop = zones_html.split(".shop</td>")[1].split("</tr>")[0]
    assert shop.count("ops-none") == 8 and 'class="nowrap ops-none" data-label="Downloaded">' in shop
    runs_html = section(t, "runs")
    assert '<tr class="ops-row--warning">' in runs_html and '</span>retrying</span> <span class="ops-d ops-err">HTTP 503</span>' in runs_html
    assert 'not in CZDS</span> <span class="dom">au</span>' in t
    assert '"zones": 2' in t and "No CZDS hits in the last 30 days." in t
    assert "<form" not in t.split("<main", 1)[1]                    # GET only: no forms on this page


def test_czds_hits_show_both_scores_and_name_the_source_only_when_it_is_news(monkeypatch):
    base = {"unicode_domain": None, "brand_id": "commbank", "tier": "high", "score": 71, "status": "open", "czds_at": NOW,
            "dns_state": "resolves", "live_state": "live", "ai_verdict": "phishing"}
    hits = [{**base, "id": 1, "registered_domain": "seen-first.example", "source": "ct", "final_score": 100},
            {**base, "id": 2, "registered_domain": "zone-only.example", "source": "czds", "final_score": None}]
    html = section(_czds_client(monkeypatch, [], hits=hits).get("/czds").text, "hits")
    assert re.findall(r'<th scope="col"[^>]*>([^<]+)</th>', html) == [
        "When", "Tier", "Score / combined", "Domain", "Brand", "Checks", "Status"]
    first, second = html.split('data-href="/domain/2"')
    # the zone file is what this list is about: the source is said only when something else saw the domain first
    assert "CT first, then CZDS" in first and "first, then CZDS" not in second
    assert re.search(r'data-label="Score"><span class="muted">71</span> <span class="ops-combined"><span class="ops-sep muted" aria-hidden="true">/ </span>'
                     r'<span class="visually-hidden">combined </span>100</span>', first)
    assert re.search(r'data-label="Score"><span>71</span> <span class="ops-combined"></span>', second)
    # the tier is the one chip of a row; checks and status are plain words
    assert re.search(r'<td class="ops-checks ops-calm">\s*<span class="muted">DNS resolves</span>', first)


def test_czds_page_without_credentials_shows_setup_steps(monkeypatch):
    job = {"ok": True, "duration_s": 0.0, "result": {"skipped": "no CZDS credentials " + XSS}}
    t = _czds_client(monkeypatch, [], has_credentials=False, job=job).get("/czds").text
    assert_clean_page(t)
    assert "no CZDS credentials" in t and 'id="setup"' in t and "CZDS_PASSWORD" in t
    # a run that skipped its work reads "skipped" with the reason, not "ok"
    job_html = section(t, "job")
    assert "</span>skipped</span>" in job_html and "</span>ok</span>" not in job_html
    assert "<dt>Why</dt><dd>no CZDS credentials &lt;script&gt;" in job_html and XSS not in t
    assert re.search(r'<h1>CZDS zones <span class="page-count page-count--muted">not set up</span></h1>', t)
    # nothing to count yet: the setup steps lead, and the empty hit and file tables are left out
    assert 'class="kcards' not in t and 'id="hits"' not in t and 'id="runs"' not in t
    # the head is the title alone; how the job works is in its panel
    assert "page-sub" not in t and "scores the new" in job_html
    # no CZDS_TLDS either: the empty zones table says what to do and links to the steps
    t = _czds_client(monkeypatch, [], has_credentials=False, job=job, tlds=()).get("/czds").text
    zones_html = section(t, "zones")
    assert "No zones yet." in zones_html and '<a href="#setup">Set up CZDS</a>' in zones_html


# ---- bot --------------------------------------------------------------------------------------------------

def test_bot_helpers():
    assert [pages_bot.verdict_label(v) for v in ("confirmed", "not_a_domain", None)] == ["confirmed", "not a domain", "unknown"]
    assert pages_bot.chat_look("pending") == ("pending", "amber", "▲")
    chats = [{"chat_id": 1, "effective": "allowed"}, {"chat_id": 2, "effective": "pending"},
             {"chat_id": 3, "effective": "blocked"}, {"chat_id": 4, "effective": "pending"}]
    pending, others = pages_bot.split_chats(chats)
    assert [c["chat_id"] for c in pending] == [2, 4] and [c["chat_id"] for c in others] == [1, 3]


FORWARDED = {"id": 1, "at": NOW, "chat_id": 111, "title": "Ops", "username": None, "host": "https://evil.example/login",
             "reg": "evil.example", "verdict": "suspicious", "domain_id": None, "tier": None, "domain_status": None,
             "source": None}


def _bot_client(monkeypatch, chats, forwarded=(FORWARDED,)):
    async def fake_fetchall(sql, params=()):
        if "FROM bot_chats" in sql:
            return [dict(c) for c in chats]
        if "WITH ORDINALITY" in sql:
            return [dict(r) for r in forwarded]
        return []

    async def fake_fetchone(sql, params=()):
        if "kv" in sql:
            return {"value": {"ok": False, "error": "<b>409 conflict</b>", "username": "CCBot"}, "updated_at": NOW}
        return {"checks_24h": 3, "checks_30d": 9, "domains_30d": 12, "new_30d": 2, "stored_by_bot": 4}
    monkeypatch.setattr(pages_bot, "fetchall", fake_fetchall)
    monkeypatch.setattr(pages_bot, "fetchone", fake_fetchone)
    monkeypatch.setattr(pages_bot, "settings", lambda: SimpleNamespace(
        telegram_allowed_chats=[111, 333], telegram_bot_token="", bot_daily_limit_per_chat=20))
    return client()


def _chat(chat_id, status, title):
    return {"chat_id": chat_id, "chat_type": "private", "title": title, "username": None, "status": status,
            "status_changed_at": None, "status_by": None, "first_seen": NOW, "last_seen": NOW,
            "today_messages": 0, "today_ai": 0, "total_messages": 1, "total_domains": 0, "total_ai": 0}


def test_bot_page_puts_chats_awaiting_approval_first(monkeypatch):
    chats = [_chat(999, "pending", XSS), _chat(111, "pending", "Env group"), _chat(555, "blocked", "Spam")]
    t = _bot_client(monkeypatch, chats).get("/bot").text
    assert_clean_page(t)
    pending = section(t, "pending")
    others = section(t, "chats")
    assert t.index('id="pending"') < t.index('id="chats"') < t.index('id="recent"')
    # 999 waits; 111 is pending in the table but allowed by TELEGRAM_ALLOWED_CHATS, so it is not waiting
    assert 'action="/bot/chat/999/status"' in pending and "/bot/chat/111/" not in pending
    assert 'name="status" value="allowed"' in pending and 'name="status" value="blocked"' in pending
    assert "Allow this chat" in pending and 'data-confirm="Block &lt;script&gt;alert(1)&lt;/script&gt;?"' in pending
    # the head says what the bot itself reports; the marked tile says a chat waits
    assert re.search(r'<h1>Telegram bot <span class="page-count page-count--red">error</span></h1>', t)
    assert re.search(r'<a class="kcard kcard--accent kcard--hl" href="#pending"[^>]*>\s*<span class="kcard-head">'
                     r'<span class="kcard-l">Waiting for approval</span>.*?<span class="kcard-val">1</span>', t, re.S)
    # one chat waits, so allowing it is the page's next step (the ink button); Block is a quiet one beside it
    assert re.search(r'<button type="submit" class="btn btn--primary btn--sm"[^>]*>Allow this chat', pending)
    assert re.search(r'<button type="submit" class="btn btn--quiet btn--sm"[^>]*>Block this chat', pending)
    assert t.count("btn--primary") == 1 and "btn--primary" not in others
    assert "/bot/chat/111/status" in others and "/bot/chat/555/status" in others and "/bot/chat/333/status" in others
    assert "in TELEGRAM_ALLOWED_CHATS, not seen yet" in others
    # one line a chat: its id and type beside the title, and Allow / Block in the last column
    assert others.count('<th scope="col"') == 7 and '<span class="ops-d">555 · private</span>' in others
    notice = t[t.index('<div class="flash flash--error" role="group" aria-label="Bot process">'):]
    assert "&lt;b&gt;409 conflict&lt;/b&gt;" in notice[:notice.index("</div>")]
    # the process: an error, the token, and forwarded hostnames as text, never links
    assert "token not set (TELEGRAM_BOT_TOKEN)" in t and "<b>409 conflict</b>" not in t and "as @CCBot" in t
    assert 'href="https://evil.example' not in t and "https://evil.example/login" in t
    assert XSS not in t


def test_bot_page_with_several_chats_waiting_has_no_ink_button(monkeypatch):
    # two decisions: neither is "the" next step, so both rows get the same outlined Allow
    t = _bot_client(monkeypatch, [_chat(1, "pending", "Kim"), _chat(2, "pending", "Lee")]).get("/bot").text
    pending = section(t, "pending")
    assert pending.count("Allow this chat</button>") == 2 and "btn--primary" not in t
    assert len(re.findall(r'<button type="submit" class="btn btn--sm"[^>]*>Allow this chat', pending)) == 2


def test_bot_forwarded_domain_keeps_its_tier_once_decided(monkeypatch):
    rows = [{**FORWARDED, "domain_id": 1, "domain_status": "confirmed", "tier": "high"},
            {**FORWARDED, "domain_id": 2, "domain_status": "open", "tier": "high"}]
    decided, waiting = re.findall(r"<tr\b.*?</tr>", section(_bot_client(monkeypatch, [], rows).get("/bot").text, "recent"), re.S)[-2:]
    assert "confirmed phishing" in decided and '<span class="ops-d">high tier</span>' in decided
    assert "</span>high</span>" in waiting and ">open</span>" in waiting and "high tier" not in waiting


def test_bot_page_before_setup_leads_with_the_steps(monkeypatch):
    async def fake_fetchall(sql, params=()):
        return []

    async def fake_fetchone(sql, params=()):
        return None if "kv" in sql else {}
    monkeypatch.setattr(pages_bot, "fetchall", fake_fetchall)
    monkeypatch.setattr(pages_bot, "fetchone", fake_fetchone)
    monkeypatch.setattr(pages_bot, "settings", lambda: SimpleNamespace(
        telegram_allowed_chats=[], telegram_bot_token="", bot_daily_limit_per_chat=20))
    t = client().get("/bot").text
    assert_clean_page(t)
    assert re.search(r'<h1>Telegram bot <span class="page-count page-count--muted">not set up</span></h1>', t)
    assert 'id="setup"' in t and "TELEGRAM_BOT_TOKEN" in t and 'class="kcards' not in t and 'id="recent"' not in t
    assert "No chats are waiting." in section(t, "pending")
    # both empty tables point at the steps above them
    assert '<a href="#setup">Set up the bot</a>' in section(t, "pending")
    assert '<a href="#setup">Set up the bot</a>' in section(t, "chats")


def test_bot_page_with_nothing_waiting(monkeypatch):
    t = _bot_client(monkeypatch, [_chat(5, "allowed", "Sam")]).get("/bot").text
    assert "No chats are waiting." in section(t, "pending")
    assert 'href="#setup"' not in t                                  # set up: the empty row has no setup link
    # nothing to decide: the tile is not marked and links nowhere
    assert re.search(r'<div class="kcard kcard--accent"[^>]*>\s*<span class="kcard-head"><span class="kcard-l">Waiting for approval</span>'
                     r'.*?<span class="kcard-val">0</span>.*?nothing to decide', t, re.S)
    assert 'id="setup"' not in t                                     # a chat exists: no setup steps


# ---- takedowns --------------------------------------------------------------------------------------------

def test_histogram_and_bucket_sql():
    rows = pages_takedown.histogram({"first_b0": 4, "first_b2": 2, "rep_b1": 1, "rep_b4": 3})
    assert [r["label"] for r in rows] == ["under 6 h", "6 to 24 h", "1 to 3 days", "3 to 7 days", "over 7 days"]
    assert [(r["first"], r["first_w"]) for r in rows] == [(4, 100), (0, 0), (2, 50), (0, 0), (0, 0)]
    assert [(r["rep"], r["rep_w"]) for r in rows] == [(0, 0), (1, 33), (0, 0), (0, 0), (3, 100)]
    assert all(r["first_w"] == 0 and r["rep_w"] == 0 for r in pages_takedown.histogram({}))
    sql = pages_takedown.SUMMARY_SQL
    assert "count(*) FILTER (WHERE h_first >= 0 AND h_first < 6) AS first_b0" in sql
    assert "count(*) FILTER (WHERE h_rep >= 168) AS rep_b4" in sql and "{where}" in sql
    assert pages_takedown.age_tone(None) is None and pages_takedown.age_tone(30) is None
    assert pages_takedown.age_tone(72) == "amber" and pages_takedown.age_tone(200) == "red"


def test_league_axis_and_order():
    # a log axis from 0 to 30 days: an hour, a day and a week all stay readable, and it never runs past 100
    assert pages_takedown.axis_pos(None) is None and pages_takedown.axis_pos(0) == 0
    assert [t["x"] for t in pages_takedown.axis_ticks()] == [15.1, 35.3, 53.5, 68.4, 80.0, 100.0]
    assert pages_takedown.axis_pos(5000) == 100 and pages_takedown.axis_pos(-3) == 0
    rows = [{"name": "slow", "total": 4, "down": 2, "up": 2, "med_first": 90.0, "p90_first": 200.0},
            {"name": "none", "total": 2, "down": 0, "up": 2, "med_first": None},
            {"name": "fast", "total": 3, "down": 3, "up": 0, "med_first": 2.0, "p90_first": 5.0, "med_rep": 1.0},
            {"name": "none-more", "total": 5, "down": 0, "up": 5, "med_first": None}]
    league = pages_takedown.league(rows)
    assert [r["name"] for r in league] == ["fast", "slow", "none-more", "none"]
    fast = league[0]
    assert fast["med_first_s"] == "2.0 h" and fast["down_pct"] == 100 and fast["med_rep_x"] == pages_takedown.axis_pos(1.0)
    assert 0 < fast["med_first_x"] < fast["p90_first_x"] < league[1]["med_first_x"]
    assert league[2]["med_first_x"] is None and league[2]["down_pct"] == 0


def test_league_verdicts_name_the_fastest_the_slowest_and_the_most_still_up():
    rows = pages_takedown.league([
        {"name": "Slow Ltd", "total": 4, "down": 2, "up": 2, "live_now": 0, "med_first": 90.0},
        {"name": None, "total": 9, "down": 9, "up": 6, "live_now": 6, "med_first": 0.5},   # unknown: left out
        {"name": "Fast Inc", "total": 3, "down": 3, "up": 0, "med_first": 2.0},
        {"name": "Never Pty", "total": 5, "down": 0, "up": 5, "live_now": 2, "med_first": None}])
    v = {x["key"]: x for x in pages_takedown.verdicts(rows, "registrar")}
    assert (v["fastest"]["name"], v["fastest"]["value"], v["fastest"]["sub"]) == ("Fast Inc", "2.0 h", "median, 3 of 3 taken down")
    assert (v["slowest"]["name"], v["slowest"]["value"]) == ("Slow Ltd", "3.8 d")
    assert (v["most-up"]["name"], v["most-up"]["value"], v["most-up"]["tone"]) == ("Never Pty", "5 up", "flame")
    assert v["most-up"]["sub"] == "2 live, none taken down yet"
    # one timed group: no "slowest"; nothing still up: no "most still up"; hosting networks are named by AS
    one = pages_takedown.verdicts(pages_takedown.league([{"asn": 13335, "name": "CF", "total": 1, "down": 1, "up": 0,
                                                          "med_first": 1.0}]), "as")
    assert [(x["key"], x["name"]) for x in one] == [("fastest", "AS13335 CF")]
    assert pages_takedown.verdicts([], "as") == [] and pages_takedown.verdicts(pages_takedown.league([{"asn": None, "up": 3}]), "as") == []


def test_takedown_page(monkeypatch):
    agg = {"total": 3, "down": 2, "up": 1, "live_now": 1, "reported": 2, "med_first": 20.0, "p90_first": 70.0,
           "n_rep": 1, "med_rep": 5.5, "p90_rep": 5.5, "first_b1": 1, "first_b2": 1, "rep_b0": 1}
    seen = []

    async def fake_fetchone(sql, params=()):
        seen.append(sql)
        return dict(agg)

    async def fake_fetchall(sql, params=()):
        if "GROUP BY COALESCE" in sql:
            return [dict(agg, name=XSS, iana_id=1479)]
        if "GROUP BY asn" in sql:
            return [dict(agg, asn=13335, name="CLOUDFLARENET")]
        if "takedown_at IS NULL" in sql:
            return [{"id": 5, "registered_domain": "commbank-login.top", "unicode_domain": None, "hostname": None,
                     "brand_id": "commbank", "registrar": "NameSilo", "asn": 13335, "as_name": "CF",
                     "dns_state": "resolves", "live_state": "live", "first_seen": NOW, "reported_at": None,
                     "last_live_at": NOW, "enriched_at": NOW, "age_h": 200.0, "reported_h": None}]
        if "ORDER BY takedown_at DESC" in sql:
            return []
        raise AssertionError(sql)
    monkeypatch.setattr(pages_takedown, "fetchall", fake_fetchall)
    monkeypatch.setattr(pages_takedown, "fetchone", fake_fetchone)
    t = client().get("/takedown?scope=tracked").text
    assert_clean_page(t)
    assert any("AS first_b0" in s for s in seen)
    assert t.count('class="kcard-desc">of flagged domains') == 1
    assert 'value="tracked" selected' in t and 'name="scope"' in t and 'method="get" action="/takedown"' in t
    # the scope filter sits in the page head, before every number it scopes, and only once
    head = t[t.index('<header class="page-head">'):t.index("</header>", t.index('<header class="page-head">'))]
    assert 'method="get" action="/takedown"' in head and t.count('action="/takedown"') == 1 and 'class="chip"' not in t
    assert "<h1>Takedowns</h1>" in head
    # still up with a live page: the marked tile
    assert re.search(r'<a class="kcard kcard--accent kcard--hl" href="#still-up"[^>]*>.*?1 with a live page</span>', t, re.S)
    hist = section(t, "hist")
    assert hist.count('class="hbar-fill"') == 10 and 'width="100" height="8"' in hist
    # the league: two thin lines on the log axis with a dot at the median, every number also in text
    reg = section(t, "by-registrar")
    assert reg.count('<span class="ttd-tick" data-t="') == 12            # in the column head, and once above the cards
    assert "IANA 1479" in reg and '2<span class="ops-of"> / 3</span> <span class="ops-d">67%</span>' in reg
    first, rep = pages_takedown.axis_pos(20.0), pages_takedown.axis_pos(5.5)
    assert f'<path class="ttd-line" d="M0 5H{first}" ' in reg and f'<path class="ttd-dot" d="M{first} 5h.01" ' in reg
    assert f'<path class="ttd-tail" d="M{first} 5H{pages_takedown.axis_pos(70.0)}" ' in reg
    assert f'<path class="ttd-line is-rep" d="M0 13H{rep}" ' in reg and f'<path class="ttd-dot is-rep" d="M{rep} 13h.01" ' in reg
    assert '20.0 h <span class="ops-d ops-d--m">p90 2.9 d</span>' in reg
    assert '5.5 h <span class="ops-d ops-d--l">p90 5.5 h, 1 reported</span>' in reg and '1 <span class="ops-d">1 live</span>' in reg
    # almost every group has a live page: the rows carry no mark, the numbers say it
    assert "ops-row--problem" not in reg and "ops-mark" not in reg
    # a league this short answers "who is fastest" itself: no line above it
    assert "ttd-verdicts" not in t
    asn = section(t, "by-as")
    assert '<span class="ttd-name">AS13335 CLOUDFLARENET</span>' in asn
    still = section(t, "still-up")
    # up for more than 7 days: the one orange mark, and the cell says what it means
    assert "</span>live</span>" in still and ('title="up for more than 7 days"><span class="ops-mark ops-mark--red" '
                                              'aria-hidden="true">■</span>8.3 d</td>') in still
    # registrar and network share a column; a live page resolves, so its DNS state is not repeated
    assert "<th scope=\"col\">Registrar and network</th>" in still and "<th scope=\"col\">Hosting</th>" not in still
    assert 'NameSilo <span class="ops-d">AS13335 CF</span>' in still and "DNS" not in still
    assert '<tr data-href="/domain/5">' in still and "not reported" in still
    assert 'data-tabs' in t and 'href="#by-registrar"' in t and 'id="by-as"' in t
    assert XSS not in t and "&lt;script&gt;" in t and "No takedowns seen yet." in t


def _takedown_client(monkeypatch, registrars=(), still_up=()):
    async def fake_fetchone(sql, params=()):
        return {"total": 0}

    async def fake_fetchall(sql, params=()):
        if "GROUP BY COALESCE" in sql:
            return [dict(r) for r in registrars]
        if "takedown_at IS NULL" in sql:
            return [dict(r) for r in still_up]
        return []
    monkeypatch.setattr(pages_takedown, "fetchall", fake_fetchall)
    monkeypatch.setattr(pages_takedown, "fetchone", fake_fetchone)
    return client()


def test_a_long_takedown_league_gets_its_answer_in_one_line(monkeypatch):
    rows = [{"name": f"Registrar {i}" + (XSS if i == 11 else ""), "iana_id": i, "total": 5, "down": 3, "up": i, "live_now": 1,
             "reported": 0, "med_first": float(i), "p90_first": 2.0 * i, "n_rep": 0} for i in range(1, 12)]
    reg = section(_takedown_client(monkeypatch, rows).get("/takedown").text, "by-registrar")
    line = reg[reg.index('<ul class="ttd-verdicts" aria-label="Registrars at a glance">'):reg.index("</ul>")]
    # what each answer stands on is in the line itself, not in a tooltip a touch screen never shows
    assert re.search(r'Fastest</span> <span class="ttd-verdict-name">Registrar 1</span> '
                     r'<span class="muted">(?:60 min|1\.0 h) median, 3 of 5 taken down</span>', line)
    assert "Slowest" in line and "Most still up" in line and "Registrar 11&lt;script&gt;" in line and XSS not in line
    assert '<span class="muted">11 up, 1 live, 3 taken down</span>' in line and "title=" not in line
    # eleven groups: ten on show, the link opens the rest
    assert reg.count('class="ttd-name"') == 11 and 'href="#registrar-rows" data-show-all="registrar-rows">Show all 11 registrars</a>' in reg


def test_still_up_says_the_dns_state_when_it_is_news(monkeypatch):
    base = {"unicode_domain": None, "hostname": None, "brand_id": None, "registrar": None, "asn": None, "as_name": None,
            "first_seen": NOW, "reported_at": None, "last_live_at": NOW, "enriched_at": None, "age_h": 5.0, "reported_h": None}
    rows = [{**base, "id": 1, "registered_domain": "a.example", "dns_state": "resolves", "live_state": "live"},
            {**base, "id": 2, "registered_domain": "b.example", "dns_state": "no_address", "live_state": "live"},
            {**base, "id": 3, "registered_domain": "c.example", "dns_state": "resolves", "live_state": "down"},
            {**base, "id": 4, "registered_domain": "d.example", "dns_state": None, "live_state": None},
            {**base, "id": 5, "registered_domain": "e.example", "dns_state": "nxdomain", "live_state": "live"}]
    still = section(_takedown_client(monkeypatch, still_up=rows).get("/takedown").text, "still-up")
    cells = [still.split(f'<tr data-href="/domain/{i}">')[1].split("</tr>")[0] for i in (1, 2, 3, 4, 5)]
    assert "DNS" not in cells[0] and "DNS no address" in cells[1] and "DNS resolves" in cells[2]
    assert "DNS unknown" in cells[3] and "not checked" in cells[3]
    assert "no DNS</span>" in cells[4] and "nxdomain" not in cells[4] and ">live<" not in cells[4]     # was live, name gone: said once
    assert "registrar unknown" in cells[0] and "network unknown" in cells[0] and "ops-mark" not in still   # five hours: not old

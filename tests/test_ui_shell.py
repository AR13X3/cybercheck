"""The shell (base.html: sidebar, phone bar, health list, icon sprite), the shared macros in _ui.html (number tiles,
charts, rings, badges, dot grid, segmented control, filter pills, icon buttons) and the stylesheets' palette: black and
white, orange as a trace. No network, no database (the status line is faked)."""
from __future__ import annotations

import re
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lookalikelog import db
from lookalikelog.web import app as app_mod
from lookalikelog.web import common

LOCAL = "http://127.0.0.1:8430"
XSS = '<img src=x onerror=alert(1)>"\''
STATIC = Path(app_mod.__file__).parent / "static"
CSS_FILES = sorted(p.name for p in STATIC.glob("*.css"))


class Cur:
    def __init__(self, rows):
        self.rows = rows

    async def fetchone(self):
        return self.rows[0] if self.rows else None

    async def fetchall(self):
        return self.rows


class FakeConn:
    async def execute(self, sql, params=()):
        return Cur([])

    @asynccontextmanager
    async def transaction(self):
        yield self


class FakePool:
    @asynccontextmanager
    async def connection(self):
        yield FakeConn()


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("WEB_ALLOWED_HOSTS", raising=False)

    async def status():
        return common.build_status({"certs_5m": 2060, "heartbeat_at": None, "open_review": 7, "open_high": 2,
                                    "worker_at": None, "fetch_job": None, "fetch_at": None, "ai_today": 1.25},
                                   5.0, True)

    async def pool():
        return FakePool()
    common.reset_status_cache()
    monkeypatch.setattr(common, "_query_status", status)
    monkeypatch.setattr(db, "pool", pool)
    yield
    common.reset_status_cache()


def client() -> TestClient:
    return TestClient(app_mod.app, base_url=LOCAL)


def render(src: str, **ctx) -> str:
    return common.templates.env.from_string('{% import "_ui.html" as ui %}' + src).render(**ctx)


# ---- pure helpers ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("n, want", [(None, "-"), ("", "-"), (0, "0"), (981, "981"), (999, "999"), (1000, "1k"),
                                     (1234, "1.2k"), (7400, "7.4k"), (882_000, "882k"), (999_950, "1M"),
                                     (2_400_000, "2.4M"), (3_000_000_000, "3B"), (-1500, "-1.5k"), (12.5, "12.5"),
                                     ("nope", "nope"), (float("nan"), "-")])
def test_compact(n, want):
    assert common.compact(n) == want


def test_gauge_geometry():
    g = common.gauge_geom(1, 4)
    assert g["pct"] == 25 and g["frac"] == 0.25 and not g["empty"]
    assert g["track"].startswith("M21.72 78.28A40 40 0 1 1 ") and g["arc"].startswith("M21.72 78.28A40 40 0 0 1 ")
    # a quarter of 270 degrees from the lower left ends up left of centre, above the middle
    assert g["ex"] < 50 and g["ey"] < 50 and g["nx"] < 50
    full = common.gauge_geom(10, 4)                       # clamped
    assert full["pct"] == 100 and full["arc"].split("A")[1].split()[3] == "1"     # large-arc flag
    for empty in (common.gauge_geom(0, 0), common.gauge_geom(None, None), common.gauge_geom("x", 3)):
        assert empty["arc"] == "" and empty["pct"] == 0
    assert common.gauge_geom(0, 0)["empty"] and not common.gauge_geom(0, 5)["empty"]


def test_spark_geometry():
    s = common.spark_geom([0, 2, 4, 1], "bars")
    assert s["n"] == 4 and s["max"] == 4 and s["sum"] == 7 and s["peak_i"] == 2
    assert len(s["bars"]) == 3 and [b[4] for b in s["bars"]] == [False, True, False]
    top = [b for b in s["bars"] if b[4]][0]
    assert top[1] == 2.0 and abs(top[1] + top[3] - s["base"]) < 0.01           # the peak bar reaches the top
    p = common.spark_geom([0, 3, 0, 1], "peaks")
    assert p["path"].count("Z") == 2 and p["path"].startswith("M")
    line = common.spark_geom([1, 2], "line")
    assert len(line["points"].split()) == 2
    empty = common.spark_geom([], "bars")
    assert empty["n"] == 0 and empty["bars"] == [] and empty["peak_i"] is None
    zeros = common.spark_geom([0, 0, None, "x"], "bars")
    assert zeros["bars"] == [] and zeros["peak_i"] is None and zeros["max"] == 0


def test_nav_groups_follow_the_job():
    nav = [("/", "Overview"), ("/review", "Review"), ("/domains", "All domains"), ("/blocklist", "Blocklist"),
           ("/reports", "Reports"), ("/ai", "AI"), ("/new-module", "New module")]
    g = common.nav_groups("/domain/5", nav)
    assert [x["label"] for x in g["groups"]] == ["Monitor", "Respond", "Pipeline"]
    paths = [[i["path"] for i in x["items"]] for x in g["groups"]]
    # grouped by job and ordered within the group whatever order the modules registered in; an unknown module
    # lands in the last group
    assert paths == [["/", "/review", "/domains"], ["/reports", "/blocklist"], ["/ai", "/new-module"]]
    mon = g["groups"][0]["items"]
    assert [i["label"] for i in mon] == ["Overview", "Review queue", "Domains"] and mon[2]["active"]
    assert g["active"]["path"] == "/domains" and [i["icon"] for i in mon] == ["overview", "inbox", "globe"]
    assert g["groups"][2]["items"][1]["icon"] == "dot"                   # a module without an icon still renders
    g = common.nav_groups("/ai", nav)
    assert g["active"]["label"] == "AI usage" and g["active"]["chord"] == "g a" and g["active"]["full"] == "AI"
    assert g["active"]["chord_label"] == "Go to AI usage" and mon[1]["chord_label"] == "Go to review queue"


def test_status_summary_picks_the_worst_tone():
    seg = lambda tone: {"tone": tone, "label": "VPN", "value": "off"}    # noqa: E731
    assert common.status_summary({"ok": True, "segments": [seg("teal"), seg("violet")]}) == \
        {"tone": "teal", "text": "All systems normal"}
    assert common.status_summary({"ok": True, "segments": [seg("teal"), seg("amber")]})["text"] == "1 needs attention"
    s = common.status_summary({"ok": True, "segments": [seg("red"), seg("amber"), seg("teal")]})
    assert s == {"tone": "red", "text": "2 need attention", "detail": "VPN: off, VPN: off"}      # what is wrong, in words
    ct = {"key": "ct", "label": "ct", "tone": "red", "value": "stalled"}                         # the sidebar's words
    assert common.status_summary({"ok": True, "segments": [ct]})["detail"] == "CT stream: stalled"
    assert common.status_summary({"ok": False, "segments": [seg("muted")] * 6})["text"] == "Status unknown"
    assert common.status_summary(None)["tone"] == "muted"
    # the summary is about the services: a full review queue is work, not a fault, and has its own count in the nav
    work = {"key": "queue", "tone": "red"}
    # a service switched off on purpose is not an unknown state; one whose state is not known is
    ai = {"key": "ai", "label": "ai", "tone": "muted", "value": "off"}
    assert common.status_summary({"ok": True, "segments": [seg("teal"), ai]})["text"] == "All systems normal"
    assert common.status_summary({"ok": True, "segments": [seg("teal"), dict(ai, value="unknown")]})["text"] == "Some states unknown"
    assert common.status_summary({"ok": True, "segments": [seg("teal"), work]}) == {"tone": "teal", "text": "All systems normal"}
    assert common.status_summary({"ok": True, "segments": [seg("amber"), work]})["text"] == "1 needs attention"


def test_area_geometry_and_resample():
    a = common.spark_geom([0, 4, 2, 8], "area")
    assert a["line"].startswith("M0.00 ") and a["line"].count("C") == 3 and a["area"].endswith("Z")
    assert a["last_x"] == 120.0 and a["last_y"] == 2.0                    # ends at the right edge, at the peak
    # monotone: no control point leaves the band between the top and the baseline, so the curve never overshoots
    ys = [float(v) for v in re.findall(r"-?\d+\.\d+", a["line"])][1::2]
    assert ys and all(2.0 <= y <= a["base"] for y in ys)
    one = common.spark_geom([5], "area")
    assert one["line"].startswith("M0.00") and "L120.00" in one["line"]
    assert common.spark_geom([], "area")["area"] == ""
    assert common.resample(list(range(144)), 24)[:2] == [15.0, 51.0] and len(common.resample(list(range(144)), 24)) == 24
    assert common.resample([1, 2, 3], 24) == [1.0, 2.0, 3.0]
    assert common.resample([2, 4, 6, 8], 2, "mean") == [3.0, 7.0]


# ---- the shell -------------------------------------------------------------------------------------------

def test_sidebar_nav_status_and_sprite():
    r = client().get("/review")
    assert r.status_code == 200, r.text
    html = r.text
    head = html.split("<main", 1)[0]
    assert "http://" not in head and "https://" not in head
    # font preloaded from this origin, the stylesheet carries the hash
    assert '<link rel="preload" href="/static/fonts/Inter-latin.woff2" as="font" type="font/woff2" crossorigin>' in head
    assert re.search(r'<link rel="icon" href="/static/mark\.svg\?v=[0-9a-f]{10}" type="image/svg\+xml">', head)
    # sidebar nav: Review queue is current, carries the queue count (with the orange dot when some are high tier) and its
    # chord
    assert re.search(r'<a class="nav-link is-active" href="/review" aria-current="page" data-chord="g r" '
                     r'data-chord-label="Go to review queue" data-label="Review queue"><svg class="ico nav-ico" '
                     r'aria-hidden="true" focusable="false"><use href="#i-inbox"/></svg><span class="nav-label">'
                     r'Review queue</span><span class="nav-badge nav-badge--high" data-status-badge="queue" '
                     r'title="7 waiting for review">7</span><span class="nav-chord" aria-hidden="true">g r</span></a>',
                     head)
    # every section is one click away, grouped by job; group names label their lists
    side = head[head.index('<nav class="side-nav"'):head.index("</nav>")]
    for path in ("/", "/domains", "/reports", "/blocklist", "/takedown", "/ai", "/czds", "/bot"):
        assert f'href="{path}"' in side, path
    for i, name in enumerate(("Monitor", "Respond", "Pipeline"), 1):
        assert f'<p class="nav-group-label" id="cc-ng-{i}">{name}</p>' in side
        assert f'<ul class="nav-list" aria-labelledby="cc-ng-{i}">' in side
    assert head.count('aria-current="page"') == 1
    # every nav chord is declared once
    assert len(re.findall(r'data-chord="g r"', html)) == 1
    # search, help and rail buttons (JS only), the phone menu with a no-JS anchor fallback into the drawer
    assert 'action="/domains" role="search"' in head and 'data-global-search' in head
    assert re.search(r'<button type="button" class="icon-btn icon-btn--sm side-help js-only" hidden data-help-open', head)
    assert re.search(r'<button type="button" class="icon-btn icon-btn--sm rail-toggle js-only" hidden data-rail-toggle '
                     r'aria-pressed="false" aria-label="Collapse the sidebar"', head)
    assert '<a class="menu-btn" href="#cc-nav" aria-controls="cc-nav" data-menu-toggle>' in head
    assert '<aside class="sidebar" id="cc-nav" aria-label="Sidebar">' in head and 'class="sheet-close" href="#main"' in head
    assert "<html lang=\"en\">" in html                                  # no rail cookie: the full sidebar
    # the status list keeps its contract for app.js and the tests, under friendlier labels
    st = html.index('id="cc-status"')
    bar = html[st:html.index("</ul>", st)]
    assert bar.count('class="seg ') == 6 and "seg--red" in bar and "7 open, 2 high" in bar
    assert '<span class="seg-label">CT stream</span>' in bar and 'class="seg-meter-fill"' in bar
    # one health summary for the sidebar head, the rail and the phone bar, about the services only: the queue's red
    # segment is not in it, and the services this fixture knows nothing about are called unknown, not normal
    assert ('<span class="health-sum health-sum--muted" data-health-summary data-tip="Some states unknown">Some states unknown'
            '</span>') in head
    assert '<span class="health-pip health-pip--muted" data-health-pip role="img" aria-label="Health: Some states unknown"' in head
    # one icon sprite with the badge shapes, the section icons and the hatch under chart lines (no gradients)
    for sym in ("i-shield", "i-danger", "i-alert", "i-unknown", "i-search", "i-keyboard", "i-menu", "i-overview", "i-inbox",
                "i-globe", "i-send", "i-ban", "i-flag", "i-spark", "i-database", "i-chat", "i-sidebar", "cc-hatch"):
        assert f'id="{sym}"' in head, sym
    assert re.search(r'<pattern id="cc-hatch" [^>]*patternUnits="userSpaceOnUse"[^>]*><path class="hatch" ', head)
    assert "Gradient" not in head
    assert ' style="' not in html and "<style" not in html


def test_a_service_that_needs_attention_is_named_wherever_health_shows(monkeypatch):
    """The collapsed sidebar and the phone bar only have room for a mark: it changes shape (app.css), its name and tooltip
    say what is wrong, and it can be focused then."""
    async def status():
        return common.build_status({"certs_5m": 0, "heartbeat_at": None, "open_review": 0, "open_high": 0, "worker_at": None,
                                    "fetch_job": None, "fetch_at": None, "ai_today": 6.0}, 5.0, True)
    common.reset_status_cache()
    monkeypatch.setattr(common, "_query_status", status)
    head = client().get("/review").text.split("<main", 1)[0]
    bad = re.findall(r'<li class="seg seg--(?:red|amber)" data-status-key="(?!queue)', head)
    n = len(bad)
    assert n >= 1
    text = f"{n} need{'s' if n == 1 else ''} attention"
    m = re.search(r'<span class="health-sum health-sum--(red|amber)" data-health-summary data-tip="([^"]*)" data-tip-sub="([^"]+)" '
                  r'tabindex="0">([^<]*)</span>', head)
    assert m and m[2] == m[4] == text and m[3].count(": ") >= n
    pip = re.search(r'<span class="health-pip health-pip--(\w+)" data-health-pip role="img" aria-label="([^"]*)"([^>]*)>', head)
    assert pip and pip[1] == m[1] and pip[2] == f"Health: {text} ({m[3]})" and 'tabindex="0"' in pip[3]
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    for sel in (r"\.health-sum--amber::before, \.health-sum--red::before", r"\.health-pip--amber, \.health-pip--red"):
        assert re.search(sel + r" \{[^}]*border-radius: 1px", css)          # a square, not only another colour


def test_module_pages_are_current_and_the_rail_is_remembered():
    html = client().get("/ai").text
    head = html.split("<main", 1)[0]
    assert re.search(r'<a class="nav-link is-active" href="/ai" aria-current="page" data-chord="g a" '
                     r'data-chord-label="Go to AI usage" data-label="AI usage">', head)
    assert head.count('aria-current="page"') == 1
    # the rail choice comes back from the cookie, so the server renders it and the page never jumps
    c = client()
    c.cookies.set("cc_rail", "1")
    html = c.get("/ai").text
    assert html.startswith('<!doctype html>') and '<html lang="en" class="rail">' in html
    assert 'data-rail-toggle aria-pressed="true" aria-label="Collapse the sidebar"' in html
    c.cookies.set("cc_rail", "nope")
    assert '<html lang="en">' in c.get("/ai").text


# ---- macros ----------------------------------------------------------------------------------------------

def test_gauge_macro():
    t = render('{{ ui.gauge(1.25, 5, "AI spend today", shown="$1.25", shown_total="$5", id="g-ai") }}')
    assert '<figure class="gauge">' in t and 'role="img" aria-label="AI spend today: $1.25 of $5 (25%)"' in t
    assert 'class="gauge-arc"' in t and 'class="gauge-needle"' in t and 'class="gauge-end"' in t
    assert "url(#" not in t                                           # the arc's colour is the stylesheet's: ink
    assert '<span class="gauge-val" id="g-ai">$1.25</span><span class="of"> / $5</span>' in t
    t = render('{{ ui.gauge(0, 0, "Queue", href="/review", tone="amber") }}')
    assert t.startswith('<a class="gauge gauge--amber" href="/review">') and 'class="gauge-arc"' not in t
    assert 'aria-label="Queue: 0 of 0"' in t
    t = render('{{ ui.gauge(882000, 992000, "Assets") }}')
    assert '>882k</span><span class="of"> / 992k</span>' in t


def test_sparkline_macro():
    t = render('{{ ui.sparkline([0, 2, 4, 1], "Hits per 10 minutes", start="24 h ago", end="now") }}')
    assert 'aria-label="Hits per 10 minutes: 4 points, peak 4, total 7"' in t
    assert t.count('class="spark-bar') == 3 and 'class="spark-bar is-peak"' in t
    assert 'stroke-dasharray="1 3"' in t and "<span>24 h ago</span><span>now</span>" in t
    t = render('{{ ui.sparkline([], "Empty", kind="peaks") }}')
    assert 'aria-label="Empty: no data"' in t and "spark-max" not in t
    t = render('{{ ui.sparkline([0, 5, 0], "High peaks", kind="peaks", tone="red") }}')
    assert 'class="spark-fill" d="M' in t and "spark--red" in t


def test_kpi_card_macro():
    """The small number tile (ui.kpi_card): label, number, one short note, sometimes a trend line. `desc` is the full
    sentence: the tooltip for a pointer and hidden text for a screen reader, never a second visible line."""
    t = render('{{ ui.kpi_card("Hits, 24 h", "1,204", desc="New lookalike domains", foot="12 review", series=[1, 2, 3], '
               'chart_label="Hits per hour", href="/live/list", id="s-hits") }}')
    assert t.startswith('<a class="kcard kcard--accent" href="/live/list" data-tip="New lookalike domains">')
    assert '<span class="kcard-l">Hits, 24 h</span><span class="kcard-desc">New lookalike domains</span>' in t
    assert '<span class="kcard-n"><span class="kcard-val" id="s-hits">1,204</span></span>' in t
    assert '<span class="kcard-note">12 review</span>' in t
    assert 'role="img" aria-label="Hits per hour: 3 points, peak 3, latest 3"' in t
    assert 'class="area-line"' in t and 'class="area-end"' in t and "style=" not in t
    # without a link it is a plain box; without 3 non-zero points there is no line, without a note no empty foot
    t = render('{{ ui.kpi_card("Reports to send", 0, total=4, series=[0, 2, 3], highlight=True) }}')
    assert t.startswith('<div class="kcard kcard--accent kcard--hl">') and t.endswith("</div>")
    assert '<span class="kcard-val">0</span><span class="of"> / 4</span>' in t
    assert "<svg" not in t and "kcard-foot" not in t and "data-tip" not in t
    t = render('{{ ui.kpi_card(x, x, desc=x, foot=x, delta=x) }}', x=XSS)
    assert "<img" not in t and t.count("&lt;img") == 6


def test_badges_tiles_and_tips_escape_attacker_text():
    t = render('{{ ui.badge("danger", host ~ ", AI phishing", href="/domain/5") }}', host=XSS)
    assert t.startswith('<a class="badge badge--red" href="/domain/5" aria-label="')
    assert "<img" not in t and "&lt;img" in t and 'data-tip="&lt;img' in t
    assert '<use href="#i-danger"/>' in t
    t = render('{{ ui.badge("bogus", "x") }}')
    assert 'class="badge badge--grey" role="img" aria-label="x"' in t and "tabindex" not in t
    t = render('{{ ui.tip(host, "alert") }}', host=XSS)
    assert '<span class="tip-pill">' in t and "<img" not in t and 'tip-ico--amber' in t
    t = render('{{ ui.tile("protected", "Benign or parked", 88, 340, "Judged pages", href="/live/list?v=benign") }}')
    assert t.startswith('<a class="tile tile--green" href="/live/list?v=benign">')
    assert '<span class="tile-val">88</span><span class="of"> / 340</span>' in t and "#i-shield" in t


def test_controls():
    t = render('{{ ui.icon_button("pause", "Pause live updates", pressed=False, data={"action": "pause"}, js_only=True) }}')
    assert t.startswith('<button type="button" class="icon-btn js-only" aria-label="Pause live updates" '
                        'data-tip="Pause live updates" aria-pressed="false" data-action="pause" hidden>')
    t = render('{{ ui.icon_button("clock", "Window", href="/?window=7d", text="7 d") }}')
    assert t.startswith('<a class="icon-btn icon-btn--text" href="/?window=7d"') and ">7 d</span></a>" in t
    t = render('{% call ui.fab_row("Terrain controls") %}x{% endcall %}')
    assert t == '<div class="fab-row" role="group" aria-label="Terrain controls">x</div>'
    t = render('{{ ui.segmented([("/?w=6h", "6 h"), ("/?w=24h", "24 h")], active="/?w=24h", label="Window") }}')
    assert '<nav class="tabs segmented" aria-label="Window">' in t and 'class="tab is-active" href="/?w=24h" aria-current="page"' in t
    t = render('{% call ui.filter_bar() %}{{ ui.filter_pill("Tier", "tier", ["high", "review"], selected="high", any_label="Any") }}{% endcall %}')
    assert '<label class="fpill-l" for="fp-tier">Tier</label>' in t and '<option value="high" selected>' in t
    assert '<button type="submit" class="btn btn--sm">Apply</button>' in t
    t = render('{{ ui.search_pill(value=v, label="Search hits") }}', v=XSS)
    assert 'role="search"' in t and 'value="&lt;img' in t and 'aria-label="Search hits"' in t


def test_kpi_total_and_old_markup():
    assert render('{{ ui.kpi("open", 2) }}') == '<div class="kpi"><div class="n">2</div><div class="l">open</div></div>'
    t = render('{{ ui.kpi("open", 7, total=42) }}')
    assert '<div class="n">7<span class="of"> / 42</span></div><div class="l">open</div>' in t
    t = render('{{ ui.stat("882k", "992k", "Attacked assets", id="s1") }}')
    assert '<span class="stat-val" id="s1">882k</span><span class="of"> / 992k</span>' in t


def test_dot_grid_macro():
    rows = [{"label": "Seen in CT", "total": "1,204", "cells": [{"level": 0}, {"level": 4, "title": "14:00: 300"},
                                                                {"level": None}, {"marker": "danger", "title": XSS}]}]
    t = render('{{ ui.dot_grid(rows, "Pipeline by stage", cols=["24 h ago", "now"]) }}', rows=rows)
    assert 'role="img" aria-label="Pipeline by stage"' in t
    assert '<i class="dg-c dg-l0"></i><i class="dg-c dg-l4" title="14:00: 300"></i><i class="dg-c dg-x"></i>' in t
    assert 'class="dg-c dg-m dg-m--red" title="&lt;img' in t and "#i-danger" in t
    assert '<span class="dg-total" aria-hidden="true">1,204</span>' in t and "<span>now</span>" in t


# ---- static files ----------------------------------------------------------------------------------------

def css_of(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def tokens() -> dict[str, str]:
    """The custom properties of app.css's first :root block."""
    css = re.sub(r"/\*.*?\*/", "", css_of("app.css"), flags=re.S)
    root = css[css.index(":root {"):]
    return {k: v.strip() for k, v in re.findall(r"(--[\w-]+):\s*([^;]+);", root[:root.index("}")])}


def contrast(a: str, b: str) -> float:
    """WCAG 2 contrast ratio of two #rrggbb colours."""
    def lum(h):
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in c]
        return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + .05) / (lo + .05)


def test_font_and_css_contract():
    css = css_of("app.css")
    # one bundled font, with its licence beside it; nothing else is served from the fonts folder
    assert '@font-face' in css and 'src: url("fonts/Inter-latin.woff2") format("woff2");' in css and "font-display: swap" in css
    assert sorted(p.name for p in (STATIC / "fonts").iterdir()) == ["Inter-OFL.txt", "Inter-latin.woff2"]
    font = (STATIC / "fonts" / "Inter-latin.woff2").read_bytes()
    assert font[:4] == b"wOF2" and 10_000 < len(font) < 200_000
    assert "SIL OPEN FONT LICENSE" in (STATIC / "fonts" / "Inter-OFL.txt").read_text(encoding="utf-8").upper()
    r = client().get("/static/fonts/Inter-latin.woff2")
    assert r.status_code == 200 and r.content == font
    assert r.headers["content-type"] in ("font/woff2", "application/octet-stream")
    assert "prefers-reduced-motion: reduce" in css
    # the historical tone slots (class names such as pill--teal, badge--red) map onto ink, greys and the one orange
    t = tokens()
    assert {k: t[k] for k in ("--teal", "--red", "--amber", "--violet")} == {
        "--teal": "var(--ink)", "--red": "var(--accent)", "--amber": "var(--ink)", "--violet": "var(--ink)"}
    # ink is the main action; a destructive button is white with an orange dot, so the two never look alike, until the
    # confirm dialog, where it is the main action
    assert re.search(r"\.btn--primary, button\.primary,[^{]*\{ background: var\(--ink\);", css)
    assert re.search(r"\.btn--danger[^{]*::before \{[^}]*background: var\(--accent\);", css)
    assert not re.search(r"\.btn--danger\s*\{[^}]*background: var\(--accent\)", css)
    # the rail is written for the cookie class and for the tablet range
    assert "html.rail { --side-w: var(--rail-w); }" in css and "@media (min-width: 900px) and (max-width: 1199.98px)" in css
    # a hovered badge grows with `scale`, so a pinned badge (.pin) keeps its translate(-50%, -50%) centring, and the
    # danger badge outranks a:hover so a linked one keeps its colour
    assert re.search(r"a\.badge:hover, \.badge:focus-visible \{ scale: 1\.\d+;", css) and "transform: scale(" not in css
    assert ".pin { position: absolute; transform: translate(-50%, -50%); }" in css
    assert ".badge.badge--red { background: var(--ink);" in css
    # filter pills: the app's own caret, 40 px on touch screens, and no rule takes their height away
    pill = css[css.index("select.fpill-select {"):]
    assert "-webkit-appearance: none; appearance: none;" in pill[:pill.index("}")] and "min-height: 28px;" in pill[:pill.index("}")]
    assert "select.fpill-select { min-height: 40px; }" in css[css.index("pointer: coarse"):]
    assert not re.search(r"select\.fpill-select[^{]*\{[^}]*min-height: 0", css)
    # the review queue is in the nav with its count, so the health list does not show it a second time
    assert '.seg[data-status-key="queue"] { display: none; }' in css


def test_contrast_of_the_palette():
    """Text 4.5:1, outlines and marks 3:1 (WCAG 2.1 AA), computed from the tokens. The orange passes for marks only:
    as text it must be --accent-ink."""
    t = tokens()
    white, strip, track = t["--surface"], t["--surface-2"], t["--surface-3"]
    assert (white, t["--on-ink"]) == ("#ffffff", "#ffffff")
    for name in ("--ink", "--text", "--muted", "--accent-ink"):
        for ground in (white, strip, track):
            assert contrast(t[name], ground) >= 4.5, (name, ground)
    assert contrast(t["--muted"], t["--surface-4"]) >= 4.5                        # the current nav item, pills
    assert contrast(t["--on-ink"], t["--ink"]) >= 4.5 and contrast(t["--on-ink"], t["--ink-2"]) >= 4.5
    for ground in (white, strip, track):
        assert 3 <= contrast(t["--accent"], ground) < 4.5, ground
    assert contrast(t["--accent"], t["--ink"]) >= 3                                # the dot on an ink button
    assert contrast(t["--control"], white) >= 3 and contrast(t["--focus"], t["--bg"]) >= 3
    assert contrast(t["--green"], white) >= 3


# the look that was replaced: translucent panels, glows, a warm family of fills. None of its tokens may come back
REMOVED = re.compile(
    r"(?<![\w-])--(?:white|flame|flame-hi|peach|accent-hi|accent-deep|teal-hi|glass|glass-2|glass-3|glass-overlay|stroke|stroke-2|rim|"
    r"on-accent|link|blur|bg-deep|line-strong|fs-36|fs-48|glow-[\w-]+|panel[\w-]*|(?:teal|red|amber|green|violet|grey)-(?:bg|line))"
    r"(?![\w-])")

MARK = r"::before|::after|::marker|::placeholder|\.ico\b|-ico\b|glyph|-mark\b|caret|-dot\b"


@pytest.mark.parametrize("name", CSS_FILES)
def test_stylesheets_keep_to_the_current_look(name):
    css = re.sub(r"/\*.*?\*/", "", css_of(name), flags=re.S)
    assert not sorted(set(REMOVED.findall(css))), sorted({m.group(0) for m in REMOVED.finditer(css)})
    assert "backdrop-filter" not in css and "blur(" not in css
    # every token used is one app.css defines (or the file itself, for a local one such as --cut)
    defined = set(re.findall(r"(--[\w-]+)\s*:", re.sub(r"/\*.*?\*/", "", css_of("app.css"), flags=re.S) + css))
    assert not {v for v in re.findall(r"var\((--[\w-]+)", css)} - defined
    # neither the orange nor the faint grey is ever the colour of words (see test_contrast_of_the_palette). An icon or a
    # glyph may use them, and so may ::before marks: such a rule names the mark in its selector
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if re.search(r"(?<![-\w])color: *var\(--(?:accent|red|faint)\)", body):
            words = [x.strip() for x in sel.split(",") if not re.search(MARK, x)]
            assert not words, (words, body.strip())
    # charts are hatched, never filled with a gradient; a gradient is only ever a mask (the fade at the end of a list)
    for prop, value in re.findall(r"([\w-]+)\s*:\s*([^;{}]*gradient\([^;{}]*)", css):
        assert "mask" in prop, (prop, value[:80])
    if name == "app.css":
        assert ".area-fill { fill: url(#cc-hatch); }" in css and ".hatch" in css


def test_app_js_exposes_the_new_helpers():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    for name in ("CC.tooltip = ", "CC.canvasDPR = ", "CC.observeSize = ", "CC.reducedMotion = ", "CC.loop = ",
                 "CC.icon = ", "CC.badge = ", "CC.compact = ", "CC.token = ", "CC.menu = "):
        assert name in js, name
    # the old API is still there
    for name in ("CC.el = ", "CC.poll = ", "CC.post = ", "CC.getJSON = ", "CC.toast = ", "CC.confirm = ",
                 "CC.shortcut = ", "CC.rows = ", "CC.data = ", "CC.lightbox = ", "CC.copy = ", "CC.busy = "):
        assert name in js, name

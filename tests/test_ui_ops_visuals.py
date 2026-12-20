"""The pieces the operations pages share (ops_macros.html: marks, facts, notices, the filter box and "Show all"), the
AI page's last-24-hours view (pages_ai.hourly_view and its template), the takedown league's time axis, and the CSS
contract of ops.css / reports.css. No network, no database: pages render through the real app with the database
faked."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from lookalikelog.web import common, pages_ai, pages_takedown
from test_ui_ops import AI_STATUS, XSS, _AIConn, _ai_client, _call, _quiet_status_line  # noqa: F401

STATIC = Path(common.__file__).parent / "static"
TEMPLATES = Path(common.__file__).parent / "templates"


def render(src: str, **ctx) -> str:
    return common.templates.env.from_string('{% import "ops_macros.html" as ops %}' + src).render(**ctx)


# ---- ops_macros.html --------------------------------------------------------------------------------------

def test_facts_are_a_definition_list_that_skips_missing_values_and_escapes():
    t = render('{{ ops.facts([("Model", x), ("Effort", None), ("Kept", "30 days")]) }}', x=XSS)
    assert t.startswith('<dl class="kv ops-facts"><div><dt>Model</dt><dd>&lt;script&gt;')
    assert "Effort" not in t and "<dt>Kept</dt><dd>30 days</dd>" in t and XSS not in t


def test_marks_are_decoration_and_only_the_red_tone_is_orange():
    # the glyph is hidden from screen readers: the value or the words beside it say the same
    assert render('{{ ops.mark("▲") }}') == '<span class="ops-mark" aria-hidden="true">▲</span>'
    assert render('{{ ops.mark("■", "red") }}') == '<span class="ops-mark ops-mark--red" aria-hidden="true">■</span>'
    assert "ops-mark--red" not in render('{{ ops.mark("▲", "amber") }}')
    assert render('{{ ops.ok() }}') == ('<span class="pill pill--green"><span class="pill-glyph" aria-hidden="true">●</span>'
                                        'ok</span>')


@pytest.mark.parametrize("tone,glyph", [("info", "●"), ("warn", "▲"), ("error", "■")])
def test_notice_is_a_named_group_in_the_flash_box(tone, glyph):
    # a state of the page, not an answer to an action: a group with a name, no alert that interrupts a screen reader
    t = render('{% call ops.notice(tone, label) %}Now <code>{{ x }}</code>{% endcall %}', tone=tone, label="Judge job", x=XSS)
    assert t == (f'<div class="flash flash--{tone}" role="group" aria-label="Judge job"><span class="flash-glyph" aria-hidden="true">'
                 f'{glyph}</span><span class="flash-text">Now <code>&lt;script&gt;alert(1)&lt;/script&gt;</code></span></div>')


def test_filter_box_needs_js_and_names_its_field():
    t = render('{{ ops.filter_box("x-rows", "x-filter", "Filter calls", "Purpose or domain") }}')
    # it only works with ops.js, so it stays hidden until app.js shows .js-only
    assert t.startswith('<div class="ops-tools js-only" hidden>')
    assert '<label class="visually-hidden" for="x-filter">Filter calls</label>' in t
    assert re.search(r'<input class="input" type="search" id="x-filter" placeholder="Purpose or domain" [^>]*data-filter-for="x-rows"', t)
    assert '<span class="ops-count" data-filter-count="x-rows" aria-live="polite"></span>' in t
    assert "checkbox" not in t
    # empty it has no words yet, but it stays in the accessibility tree, so a screen reader hears the first count too
    css = _rules((STATIC / "ops.css").read_text(encoding="utf-8"))
    assert not re.search(r"\.ops-count[^{]*\{[^}]*(?:display: none|visibility: hidden)", css)
    t = render('{{ ops.filter_box("x-rows", "x-filter", "Filter", "Any", problems="Failed only") }}')
    assert '<label class="ops-check"><input type="checkbox" data-filter-problems="x-rows"> Failed only</label>' in t


def test_show_all_is_a_plain_link_that_works_without_js():
    css = (STATIC / "ops.css").read_text(encoding="utf-8")
    js = (STATIC / "ops.js").read_text(encoding="utf-8")
    # ten rows or fewer: nothing to open
    assert render('{{ ops.show_all("x-rows", 10, "calls") }}') == "" and render('{{ ops.show_all("x-rows", 0, "calls") }}') == ""
    # it says what it opens: a page can have several of these links
    t = render('{{ ops.show_all("x-rows", 1234, "calls") }}')
    assert '<a href="#x-rows" data-show-all="x-rows">Show all 1,234 calls</a>' in t and t.count("<a ") == 1
    assert r"replace(/^Show all [\d,]+/, 'Show fewer')" in js
    # the server can have more than it sent
    t = render('{{ ops.show_all("x-rows", 10, "calls", more_href="/ai?limit=200#x-rows", more_label="Load 200") }}')
    assert "Show all" not in t and '<a href="/ai?limit=200#x-rows">Load 200</a>' in t
    # the stylesheet hides row 11 and on (SHORT), unless the body is the page's target, opened, or being filtered
    short = common.templates.env.get_template("ops_macros.html").module.SHORT
    assert (f".ops-short > tbody:is(:not(:target, .is-open), .is-closed):not(.is-filtering) > tr:nth-child(n+{short + 1}) "
            "{ display: none; }") in css
    for hook in ("data-show-all", "is-open", "is-closed", "is-filtering", "aria-expanded"):
        assert hook in js, hook
    # the cut is for the screen only: paper gets every row (or every row the filter left), laid out as usual, and the
    # scroll box of a long table opens up
    screen = re.search(r"@media screen \{(.*?)\n\}", css, re.S)
    assert screen and ".ops-short > tbody" in screen.group(1) and css.count(".ops-short > tbody") == 1
    paper = re.search(r"@media print \{(.*?)\n\}", css, re.S).group(1)
    assert ".ops-all { display: none; }" in paper
    assert re.search(r"\.table-wrap--tall:has\(> table\.ops-t\) \{ max-height: none; overflow: visible; \}", paper)
    assert "table-row" not in paper


def test_ops_macros_have_no_inline_style_and_no_drawing_of_their_own():
    src = (TEMPLATES / "ops_macros.html").read_text(encoding="utf-8")
    assert "style=" not in src and "<svg" not in src and "url(" not in src     # meters and charts are _ui.html's


# ---- AI: the last 24 hours ----------------------------------------------------------------------------------

def test_hourly_view_builds_rows_cells_and_totals():
    rows = [{"purpose": "page_judge", "ago_h": 0, "calls": 4, "cost": 0.04, "refusals": 0, "errors": 1},
            {"purpose": "page_judge", "ago_h": 5, "calls": 2, "cost": 0.02, "refusals": 1, "errors": 0},
            {"purpose": "domain_triage", "ago_h": 23, "calls": 1, "cost": 0.001, "refusals": 0, "errors": 0},
            {"purpose": "zz_new", "ago_h": 99, "calls": 1, "cost": 0.0, "refusals": 0, "errors": 0},
            {"purpose": "watchlist", "ago_h": "x"}]                     # unusable: skipped
    h = pages_ai.hourly_view(rows)
    assert [r["label"] for r in h["rows"]] == ["Page judge", "Domain triage", "Zz new"]
    judge = h["rows"][0]
    assert judge["total"] == "6" and len(judge["cells"]) == 24
    now, five = judge["cells"][23], judge["cells"][18]
    assert (now["level"], now["marker"]) == (4, "danger") and "this hour: 4 calls, $0.0400, 1 failed" == now["title"]
    assert (five["level"], five["marker"]) == (2, "alert") and five["title"] == "5 h ago: 2 calls, $0.0200, 1 refused"
    assert judge["cells"][0] == {"level": 0, "title": None, "marker": None}
    assert h["rows"][1]["cells"][0]["level"] == 1 and h["rows"][2]["cells"][0]["level"] == 1   # 99 h: oldest column
    assert h["calls"][23] == 4 and h["calls"][0] == 2 and sum(h["calls"]) == h["total_calls"] == 8
    assert h["cost"][23] == 0.04 and h["problems"] == 2
    assert h["label"].startswith("AI calls per hour by purpose, last 24 hours: 8 calls, $0.06 (Page judge 6")
    assert h["label"].endswith(", 2 refused or failed")
    empty = pages_ai.hourly_view([])
    assert empty["rows"] == [] and empty["total_calls"] == 0 and empty["calls"] == [0] * 24


class _HourlyConn(_AIConn):
    """Calls in three of the last 24 hours: enough points for the cards' corner charts (ui.kpi_card draws none
    for fewer than three)."""
    ROWS = [{"purpose": "page_judge", "ago_h": 5, "calls": 2, "cost": 0.02, "refusals": 0, "errors": 0},
            {"purpose": "page_judge", "ago_h": 2, "calls": 3, "cost": 0.03, "refusals": 1, "errors": 0},
            {"purpose": XSS, "ago_h": 0, "calls": 1, "cost": 0.01, "refusals": 0, "errors": 0}]

    async def execute(self, sql, params=None):
        if "AS ago_h" in sql:
            from test_ui_ops import _Cur
            return _Cur([dict(r) for r in self.ROWS])
        return await super().execute(sql, params)


class _SparseHourlyConn(_HourlyConn):
    """Calls in only two of the last 24 hours."""
    ROWS = _HourlyConn.ROWS[1:]


def test_ai_page_shows_caps_cards_and_the_last_24_hours(monkeypatch):
    monkeypatch.setattr("test_ui_ops._AIConn", _HourlyConn)
    t = _ai_client(monkeypatch, AI_STATUS, [_call()]).get("/ai").text
    caps = t[t.index('id="caps"'):t.index("</section>", t.index('id="caps"'))]
    # every cap is a row: label, spent of cap, a meter. The day is over (red, full), the month and triage are fine
    assert caps.count('<li class="ops-cap') == 3
    assert 'role="img" aria-label="Spent today (UTC), share of the cap: 100%"' in caps
    assert caps.count('<svg class="meter meter--violet"') == 2 and caps.count('<svg class="meter meter--red"') == 1
    assert '<span class="ops-cap-val">$1.70</span><span class="ops-of"> of $1.60</span>' in caps
    assert "Cap reached. These calls wait until it resets <time" in caps
    assert caps.count("25% used, resets <time") == 2 and caps.count("ops-mark--red") == 1
    # the KPI row: spend and calls per hour as corner area charts, both over the same 24 hours as their number
    cards = t[t.index('class="kcards ops-kcards"'):t.index('class="ops-ai"')]
    # (the one marked card is the one that needs a look: calls refused or failed today)
    assert cards.count('class="kcard ') == 4 and cards.count("kcard--hl") == 1
    assert re.search(r'<a class="kcard kcard--accent kcard--hl" href="#calls"[^>]*>\s*<span class="kcard-head">'
                     r'<span class="kcard-l">Refused or failed</span>', cards)
    assert re.search(r'<span class="kcard-l">Spend, last 24 h</span>.*?<span class="kcard-val">\$0\.06</span>', cards, re.S)
    assert re.search(r'<span class="kcard-l">Calls, last 24 h</span>.*?<span class="kcard-val">6</span>', cards, re.S)
    assert 'aria-label="AI spend per hour in US dollars, last 24 hours: 24 points, peak 0' in cards
    assert 'aria-label="AI calls per hour, last 24 hours: 24 points, peak 3, latest 1"' in cards
    assert "1 refused, 1 failed" in cards                              # today's status: 1 refusal, 1 error
    act = t[t.index('id="activity"'):]
    act = act[:act.index("</section>")]
    assert "6 calls, $0.06" in act and 'class="dotgrid' in act and 'class="ops-legend"' in act
    assert ">Page judge</span>" in act and ', 1 refused or failed"' in act      # in the grid's accessible name
    assert XSS not in act and "&lt;script&gt;" in act                 # a purpose name is text


def test_ai_cards_draw_no_chart_for_calls_in_fewer_than_three_hours(monkeypatch):
    # two busy hours out of 24: the cards keep their numbers, but a lone spike or two would read as a glitch, so
    # neither card draws a corner chart; the dot grid still shows each hour
    monkeypatch.setattr("test_ui_ops._AIConn", _SparseHourlyConn)
    t = _ai_client(monkeypatch, AI_STATUS, [_call()]).get("/ai").text
    cards = t[t.index('class="kcards ops-kcards"'):t.index('class="ops-ai"')]
    assert re.search(r'<span class="kcard-l">Spend, last 24 h</span>.*?<span class="kcard-val">\$0\.04</span>', cards, re.S)
    assert re.search(r'<span class="kcard-l">Calls, last 24 h</span>.*?<span class="kcard-val">4</span>', cards, re.S)
    assert "kcard-chart" not in cards and "<svg" not in cards
    assert "busiest hour $0.03" in cards
    assert 'class="dotgrid' in t[t.index('id="activity"'):]


def test_ai_page_without_calls_in_the_last_day(monkeypatch):
    t = _ai_client(monkeypatch, AI_STATUS, []).get("/ai").text
    assert "No AI calls in the last 24 hours." in t and 'class="dotgrid' not in t


# ---- CSS contract -------------------------------------------------------------------------------------------

#: names app.css no longer defines (the dark theme's): a var() on one of them would silently draw nothing
REMOVED_TOKENS = re.compile(
    r"--(?:white|flame(?:-hi)?|peach|accent-hi|accent-deep|teal-hi|glass(?:-\w+)?|stroke(?:-2)?|rim|on-accent|link|glow-\w+"
    r"|panel(?:-\w+)?|line-strong|blur|bg-deep|fs-36|fs-48|\w+-bg|(?:teal|green|amber|red|violet)-line)\b")


def _rules(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


@pytest.mark.parametrize("name", ["ops.css", "reports.css"])
def test_page_css_uses_the_shared_tokens(name):
    css = (STATIC / name).read_text(encoding="utf-8")
    assert "url(" not in css and "@import" not in css and "http" not in css
    # the UI font everywhere: monospace only for code, drafts and addresses (the To field)
    for m in re.finditer(r"var\(--mono\)", css):
        start = css.rfind("}", 0, m.start()) + 1
        selector = css[start:css.index("{", start)]
        assert re.search(r"addr|\.rq-to\b|body|ips|code|pre\b|draft", selector), (name, selector.strip())
    assert not re.search(r"#[0-9a-fA-F]{6}\b", css), name          # colours come from app.css tokens
    assert "border-left: 3px" not in css                                # no terminal-style rules
    # every token it reads exists in app.css, or is its own
    defined = set(re.findall(r"(--[\w-]+)\s*:", (STATIC / "app.css").read_text(encoding="utf-8") + css))
    assert set(re.findall(r"var\((--[\w-]+)", css)) <= defined, name
    assert not REMOVED_TOKENS.search(_rules(css)), name


def test_ops_css_has_no_old_palette_and_its_axis_matches_the_league():
    css = (STATIC / "ops.css").read_text(encoding="utf-8")
    rules = _rules(css)
    assert not REMOVED_TOKENS.search(rules)
    # no colour of its own: hex, rgb(), hsl() and friends all live in app.css, as tokens
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b(?=[^{}]*[;}])", re.sub(r"[^{}]*\{", "{", rules))
    assert not re.search(r"\b(?:rgba?|hsla?|oklch|oklab|color-mix)\(", rules)
    assert "var(--teal)" not in css and "var(--violet)" not in css and "var(--red)" not in css
    # flat: no gradient, blur or drop shadow (a box-shadow only draws an edge or a ring: no blur radius)
    assert "gradient(" not in rules and "filter:" not in rules and "text-shadow" not in rules
    for m in re.finditer(r"box-shadow:\s*([^;}]+)", rules):
        for part in m.group(1).split(","):
            lengths = re.findall(r"(?<![\w-])\d+(?:px)?(?![\w-])", re.sub(r"var\([^)]*\)", "", part))
            assert part.strip() == "none" or (len(lengths) == 4 or (part.strip().startswith("inset") and len(lengths) == 3)), part
            assert part.strip() == "none" or lengths[2] == "0", part          # x y BLUR spread
    # nothing under 11 px except the marks, which are glyphs; numbers are never set larger than the page title
    assert not re.search(r"font-size: (?:[0-9]|10)px", re.sub(r"\.ops-mark \{[^}]*\}", "", rules))
    assert not re.search(r"--fs-(?:2[2-9]|[3-9]\d)\b", rules)
    # the number tiles are the shared ones: this file may place them in a grid, never restyle them
    assert not re.search(r"\.kcard(?:[\s.:{>-]|\b(?!s))", rules)
    # the tick labels sit where pages_takedown puts the gridlines
    for t in pages_takedown.axis_ticks()[:-1]:
        m = re.search(r'\.ttd-tick\[data-t="%s"\] \{ left: ([0-9.]+)%%; \}' % t["key"], css)
        assert m and float(m.group(1)) == t["x"], t
    assert re.search(r'\.ttd-tick\[data-t="30d"\] \{ left: auto; right: 0;', css)      # the last one ends the axis

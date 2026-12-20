"""Triage pages (/review, /review/evidence/<id>, /domain/<id>, /domains): data helpers and rendering. Offline:
no database (the page queries are replaced with canned rows), no sockets."""
from __future__ import annotations

import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl

import pytest
from fastapi.testclient import TestClient

from lookalikelog import blocklist, db, enrich
from lookalikelog.liveness import LIVE_SQL
from lookalikelog.scoring import default_watchlist
from lookalikelog.web import app as app_mod
from lookalikelog.web import common

LOCAL = "http://127.0.0.1:8430"
NOW = datetime(2026, 11, 16, 14, 30, tzinfo=timezone.utc)
EVIL = '<img src=x onerror=alert(1)>'
TEMPLATES = Path(app_mod.__file__).parent / "templates"
STATIC = Path(app_mod.__file__).parent / "static"


def domain(i=5, host="commbank-secure.top", **kw):
    row = {"id": i, "registered_domain": host, "unicode_domain": None, "tld": "top", "brand_id": "commbank",
           "score": 81, "tier": "high", "reasons": [{"points": 45, "why": "brand keyword"}, {"points": 36, "why": "bait"}],
           "hostnames": ["login." + host, host], "sightings": 2, "source": "ct", "first_seen": NOW,
           "last_seen": NOW, "issuer": "R11", "ct_log": "Oak", "status": "open", "status_changed_at": None,
           "status_by": None, "notes": None, "dns_state": "resolves", "ips": ["45.77.1.10"], "asn": 20473,
           "as_name": "AS-VULTR", "ip_country": "US", "registrar": "NameSilo, LLC", "registrar_abuse_email": None,
           "hosting_abuse_email": None, "rdap_status": [], "registered_at": NOW - timedelta(days=2),
           "enriched_at": NOW, "live_state": "live", "first_live_at": NOW, "last_live_at": NOW, "page_score": 55,
           "ai_verdict": "phishing", "ai_confidence": 0.97, "ai_brand": "commbank", "final_score": 95,
           "final_reasons": [{"points": 60, "why": "domain"}, {"points": 20, "why": "creds"}, {"points": 15, "why": "AI"}],
           "final_score_at": NOW, "reported_at": None, "takedown_at": None, "takedown_signal": None,
           "next_check_at": None, "check_count": 1, "watch_until": None, "blocklisted": False,
           "blocklist_expires_at": None, "blocklist_excluded": False, "blocklist_excluded_by": None,
           "enrich_state": {}, "ai_triage": None}
    row.update(kw)
    return row


def page(i, profile="desktop", **kw):
    row = {"id": i, "domain_id": 5, "fetched_at": NOW - timedelta(minutes=i), "url": "https://login.commbank-secure.top/",
           "final_url": "https://login.commbank-secure.top/", "http_status": 200, "title": "NetBank - Log on",
           "egress_ip": "203.0.113.45", "user_agent_profile": profile, "has_password_field": True,
           "has_otp_field": False, "has_card_field": False, "form_actions": ["https://login.commbank-secure.top/auth.php"],
           "brand_mentions": ["commbank"], "features": {}, "screenshot_path": f"screenshots/{i}.webp", "error": None,
           "is_evidence": False, "retain_until": NOW + timedelta(days=60), "ai_result": None}
    row.update(kw)
    return row


# a domain the pipeline has only named: no lookup answer it could use, no page, no verdict, no combined score
NOTHING_YET = dict(ai_verdict=None, ai_confidence=None, ai_brand=None, final_score=None, final_reasons=None,
                   final_score_at=None, live_state="unknown", first_live_at=None)


def pane(pages=(), **kw) -> str:
    """The evidence of /review for one domain, as GET /review/evidence/<id> answers it."""
    return app_mod._EVIDENCE_PANE.render(ev=app_mod.evidence(domain(**kw), list(pages)), statuses=app_mod.STATUSES)


def words(markup: str, seen: bool = False) -> str:
    """The text of a piece of markup. seen: without the parts only a screen reader gets."""
    if seen:
        markup = re.sub(r'<(\w+) class="visually-hidden">.*?</\1>', "", markup, flags=re.S)
    return " ".join(unescape(re.sub(r"<[^>]+>", "", markup)).split())


def says(html: str) -> list[str]:
    """The case in words: the sentence with the verdict, then the grey lines under it."""
    return [words(x) for x in re.findall(r'<p class="case-(?:sum|why)">(.*?)</p>', html, re.S)]


def facts(html: str) -> dict[str, str]:
    """The facts beside the picture: {label: what it says}."""
    return {words(k): words(v) for k, v in re.findall(r"<dt>(.*?)</dt><dd[^>]*>(.*?)</dd>", html, re.S)}


def folds(html: str) -> dict[str, str]:
    """The lines under the case, each with the result that stands on it while it is closed."""
    box = html[html.index('<div class="folds">'):html.index("<form ")]
    return {words(h): words(r) for h, r in
            re.findall(r'<h3>(.*?)</h3>\s*<span class="fold-r">(.*?)</span>(?=<svg|</div>)', box, re.S)}


def ledgers(html: str) -> list[tuple[str, str, list[tuple[str, str]]]]:
    """The score's sums: (heading with its note, total, [(reason, points)]) for each side."""
    out = []
    for box in re.findall(r'<div class="ledger">(.*?)</div>', html, re.S):
        head = re.search(r'<p class="ledger-h">(.*?) <b class="ledger-n">(.*?)</b></p>', box, re.S)
        out.append((words(head.group(1)) if head else "", head.group(2) if head else "",
                    [(words(w), n) for w, n in re.findall(r'<span class="ledger-why">(.*?)</span>.*?<span class="ledger-n">(.*?)</span>',
                                                          box, re.S)]))
    return out


def number(points: str) -> int:
    return int(points.replace("\N{MINUS SIGN}", "-"))


class Page(HTMLParser):
    """The elements of a page, and enough of CSS selectors to ask which of them a script would find."""
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self, html: str):
        super().__init__()
        self.nodes: list[tuple[str, dict, tuple]] = []
        self.inside: list[tuple[str, dict, tuple]] = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        node = (tag, dict(attrs), tuple(self.inside))
        self.nodes.append(node)
        if tag not in self.VOID:
            self.inside.append(node)

    def handle_startendtag(self, tag, attrs):
        self.nodes.append((tag, dict(attrs), tuple(self.inside)))

    def handle_endtag(self, tag):
        while self.inside and self.inside.pop()[0] != tag:
            pass

    @staticmethod
    def _is(node, part: str) -> bool:
        bits = re.findall(r'^[a-z][a-z0-9]*|#[\w-]+|\.[\w-]+|\[[\w-]+(?:="[^"]*")?\]', part)
        assert "".join(bits) == part, f"selector not understood: {part}"
        tag, attrs, _ = node
        for b in bits:
            if b[0] == "#":
                ok = attrs.get("id") == b[1:]
            elif b[0] == ".":
                ok = b[1:] in (attrs.get("class") or "").split()
            elif b[0] == "[":
                name, _, value = b[1:-1].partition("=")
                ok = name in attrs and (not value or attrs[name] == value.strip('"'))
            else:
                ok = tag == b
            if not ok:
                return False
        return True

    def find(self, selector: str) -> list[dict]:
        """The attributes of every element that matches: compound selectors, with a space for "inside"."""
        *outer, last = re.findall(r'(?:"[^"]*"|[^\s"])+', selector)
        found = []
        for node in self.nodes:
            if not self._is(node, last):
                continue
            above = list(node[2])
            for part in reversed(outer):
                while above and not self._is(above[-1], part):
                    above.pop()
                if not above:
                    break
                above.pop()
            else:
                found.append(node[1])
        return found


# ---- pure helpers ------------------------------------------------------------------------------------

def test_review_query_cleans_every_filter():
    where, params, f = app_mod.review_query()
    assert where == app_mod.QUEUE_WHERE and params == [] and f == {"tier": "", "brand": "", "live": "", "ai": "",
                                                                     "sort": "priority"}
    where, params, f = app_mod.review_query("high", " commbank\x00 ", "yes", "phishing", "score")
    assert "tier = %s" in where and "brand_id = %s" in where and f"AND {LIVE_SQL}" in where
    assert "ai_verdict = %s" in where and params == ["high", "commbank", "phishing"] and f["sort"] == "score"
    where, params, f = app_mod.review_query("watch", "", "no", "none", "bogus")     # watch is never in the queue
    assert "tier = %s" not in where and f"AND NOT {LIVE_SQL}" in where and "ai_verdict IS NULL" in where
    assert params == [] and f == {"tier": "", "brand": "", "live": "no", "ai": "none", "sort": "priority"}
    _, params, f = app_mod.review_query(ai="'; DROP TABLE domains; --", live="maybe")
    assert params == [] and f["ai"] == "" and f["live"] == ""
    assert app_mod.filters_active(f) is False and app_mod.filters_active({"brand": "anz"}) is True
    # the default order puts high tier first, then the combined score
    assert app_mod.QUEUE_SORTS["priority"].startswith("(tier = 'high') DESC, COALESCE(final_score, score) DESC")
    assert all(s.endswith("id DESC") for s in app_mod.QUEUE_SORTS.values())


def test_page_asks_reads_the_newest_snapshot_per_profile_and_the_ai():
    pages = [page(1, "desktop"), page(2, "mobile", has_password_field=False, has_otp_field=True),
             page(3, "desktop", has_card_field=True)]            # older desktop: ignored
    asks = app_mod.page_asks(pages, {"asks_for": ["passwords", "identity", "none", "bogus"]})
    assert [(a["key"], a["label"], a["form"], a["ai"]) for a in asks] == [
        ("password", "password", True, True), ("otp", "one-time code", True, False),
        ("identity", "identity documents", False, True)]
    assert app_mod.page_asks([page(1, features={"has_identity_field": True}, has_password_field=False)]) == [
        {"key": "identity", "label": "identity documents", "form": True, "ai": False}]
    assert app_mod.page_asks([], None) == [] and app_mod.page_asks([page(1, has_password_field=None)], "x") == []


def test_evidence_picks_screenshots_and_the_ai_explanation():
    pages = [page(1, "mobile", ai_result={"verdict": "error", "explanation": "AI check failed"}),
             page(2, "desktop", ai_result={"verdict": "phishing", "confidence": 0.9}),
             page(3, "desktop", screenshot_path=None)]
    calls = [{"page_id": 99, "result": {"explanation": "other page"}},
             {"page_id": 2, "result": {"explanation": "Copies NetBank", "asks_for": ["otp"]}}]
    ev = app_mod.evidence(domain(), pages, calls)
    assert ev["shot"]["id"] == 2 and ev["shot_mobile"]["id"] == 1 and ev["latest"]["id"] == 1
    assert ev["ai_page"]["id"] == 2 and ev["ai"]["explanation"] == "Copies NetBank"     # not the error verdict
    assert [a["key"] for a in ev["asks"]] == ["password", "otp"]
    assert ev["bl_scope"] is not None and ev["bl_scope"].wildcard and ev["official"] is False
    # only a mobile capture: it is the main shot; no pages at all
    ev = app_mod.evidence(domain(), [page(4, "mobile")])
    assert ev["shot"]["id"] == 4 and ev["shot_mobile"] is None and ev["ai"] is None
    ev = app_mod.evidence(domain(registered_domain="commbank.com.au"), [])
    assert ev["shot"] is None and ev["latest"] is None and ev["asks"] == [] and ev["official"] is True
    # an invalid AI result is not a verdict
    assert app_mod.evidence(domain(), [page(5, ai_result={"verdict": "phishing", "invalid": True})])["ai"] is None


def test_queue_neighbours():
    ids = [7, 3, 9, 1]
    assert app_mod.queue_neighbours(ids, 7) == {"pos": 1, "total": 4, "prev": None, "next": 3}
    assert app_mod.queue_neighbours(ids, 9) == {"pos": 3, "total": 4, "prev": 3, "next": 1}
    assert app_mod.queue_neighbours(ids, 1) == {"pos": 4, "total": 4, "prev": 9, "next": None}
    assert app_mod.queue_neighbours(ids, 42) == {"pos": None, "total": 4, "prev": None, "next": 7}
    assert app_mod.queue_neighbours([], 42) == {"pos": None, "total": 0, "prev": None, "next": None}


def test_domains_sorting_is_whitelisted_and_stable():
    assert app_mod.domains_order() == ("first_seen DESC, id DESC", "seen", "desc")
    assert app_mod.domains_order("seen", "asc") == ("first_seen ASC, id ASC", "seen", "asc")
    sql, key, d = app_mod.domains_order("combined", "")
    assert (key, d) == ("combined", "desc") and sql == "final_score DESC NULLS LAST, first_seen DESC, id DESC"
    assert app_mod.domains_order("host", "")[0].startswith("registered_domain ASC")
    for evil in ("score; DROP TABLE domains", "id", "1"):
        assert app_mod.domains_order(evil, "sideways") == ("first_seen DESC, id DESC", "seen", "desc")


def test_status_series_counts_each_decision_per_day():
    rows = [{"status": "confirmed", "age": 0, "n": 3}, {"status": "confirmed", "age": 13, "n": 1},
            {"status": "confirmed", "age": 0, "n": 2},                      # same day twice: added up
            {"status": "open", "age": 14, "n": 9}, {"status": "open", "age": -1, "n": 9},   # outside the window
            {"status": "bogus", "age": 1, "n": 4}, {"status": "benign", "age": "2", "n": 4}, {"status": None}]
    s = app_mod.status_series(rows)
    assert set(s) == set(app_mod.STATUSES) and all(len(v) == app_mod.SERIES_DAYS for v in s.values())
    assert s["confirmed"][-1] == 5 and s["confirmed"][0] == 1 and sum(s["confirmed"]) == 6   # oldest first
    assert sum(s["open"]) == 0 and sum(s["benign"]) == 0 and sum(s["false_positive"]) == 0
    assert app_mod.status_series([], 3) == {k: [0, 0, 0] for k in app_mod.STATUSES}


def test_domains_links_keep_the_filters_and_the_sort():
    f = {"q": "auspost-track", "tier": "", "status": "", "brand": ""}
    # the default sort adds nothing (the long-standing link format)
    assert app_mod.domains_query_string(f, 2) == "q=auspost-track&tier=&status=&brand=&page=2"
    qs = dict(parse_qsl(app_mod.domains_query_string(f, 3, "combined", "asc"), keep_blank_values=True))
    assert qs == {"q": "auspost-track", "tier": "", "status": "", "brand": "", "page": "3", "sort": "combined",
                  "dir": "asc"}
    links = app_mod.sort_links(f, "score", "desc")
    assert links["score"]["aria"] == "descending" and links["score"]["next_dir"] == "asc"
    assert "sort=score&dir=asc" in links["score"]["href"] and "page=1" in links["score"]["href"]
    assert links["host"]["aria"] is None and "sort=host&dir=asc" in links["host"]["href"]
    assert links["seen"]["href"] == "?q=auspost-track&tier=&status=&brand=&page=1"
    assert "q=a%26b%3D" in app_mod.domains_query_string({"q": "a&b="}, 1)          # values are encoded


# ---- templates ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["review.html", "domain.html", "domains.html", "_row.html"])
def test_triage_templates_have_no_inline_script_style_or_handlers(name):
    src = re.sub(r"\{#.*?#\}", "", (TEMPLATES / name).read_text(encoding="utf-8"), flags=re.S)
    assert "style=" not in src and "<style" not in src
    assert not re.search(r"<script(?![^>]*\bsrc=)", src)
    assert not re.search(r"\son[a-z]+\s*=", src)
    assert "|safe" not in src.replace(" ", "") and "Markup" not in src


def test_triage_static_files():
    js = (STATIC / "triage.js").read_text(encoding="utf-8")
    assert ".innerHTML" not in js and "outerHTML" not in js and "eval(" not in js and "http://" not in js and "https://" not in js
    assert "redirect: 'manual'" in js and "DOMParser" in js and "sanitize(" in js
    css = (STATIC / "triage.css").read_text(encoding="utf-8")
    assert "@import" not in css and "url(" not in css and "prefers-reduced-motion" in css
    r = TestClient(app_mod.app, base_url=LOCAL).get("/static/triage.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]


def _css_rules(css: str) -> list[tuple[str, str]]:
    """(selector, body) of every innermost rule, media blocks included (comments dropped)."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    return [(sel.strip(), body) for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css)]


def _css_rules_at(css: str) -> list[tuple[str, str, str]]:
    """The same with the conditions (@media, @container) the rule stands under in front."""
    css, at, decls, out, last = re.sub(r"/\*.*?\*/", "", css, flags=re.S), [], [], [], 0
    for m in re.finditer(r"[{};]", css):
        text, last = css[last:m.start()].strip(), m.end()
        if m.group() == "{":
            at.append(text)
            decls = []
            continue
        decls += [text] if text else []
        if m.group() == "}":
            sel = at.pop()
            if not sel.startswith("@"):
                out.append((" ".join(at), sel, "; ".join(decls)))
            decls = []
    return out


def test_triage_css_keeps_links_and_touch_targets():
    """The app's link convention (an internal domain link keeps its faint underline) and the 40 px touch floor:
    page CSS may make a control compact for a mouse, never on touch or narrow screens."""
    css = (STATIC / "triage.css").read_text(encoding="utf-8")
    for sel, body in _css_rules(css):
        if re.search(r"\.dom\b|\.q-link\b", sel):
            assert "text-decoration: none" not in body and "text-decoration:none" not in body, sel
    # the 40 px floor itself is app.css's: the page's own rules never make a control smaller than that, except the
    # search field, which sits in a 40 px pill there, and what a wide window with a mouse gets
    app = (STATIC / "app.css").read_text(encoding="utf-8")
    floor = app[app.index("@media (max-width: 899.98px), (pointer: coarse) {"):]
    floor = floor[:floor.index("\n}")]
    for part in (".btn, button, .btn--sm, .input", "select { min-height: 40px; }", ".icon-btn, .icon-btn--sm { width: 40px; height: 40px;",
                 "select.fpill-select { min-height: 40px; }", ".tab, .segmented .tab, .brand--bar { min-height: 40px; }"):
        assert part in floor, part
    sized = 0
    for at, sel, body in _css_rules_at(css):
        if re.search(r"\.btn\b|\.icon-btn|fpill-select|\.input\b|\.filters-menu > summary|\.tab\b", sel) and ".ico" not in sel.replace(".icon-btn", ""):
            for px in re.findall(r"(?:min-height|(?<![\w-])height): (\d+)px", body):
                sized += 1
                assert int(px) >= 40 or at == "@media (min-width: 900px) and (pointer: fine)", (at, sel, body)
    assert sized >= 2                                             # the Filters button and the phone's decision buttons
    flat = re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", "", css, flags=re.S))
    assert ("@media (max-width: 899.98px), (pointer: coarse) { .dom-search .search-input { height: 38px; } }") in flat
    # the queue's quick filters are tabs, which app.css makes 40 px tall wherever the pointer is coarse, not only on
    # narrow screens; a line that opens grows to the same height there (20 px of text, 10 above and below)
    assert 'class="tab{{ ' in (TEMPLATES / "review.html").read_text(encoding="utf-8")
    assert "@media (max-width: 899.98px), (pointer: coarse) { .fold > summary { padding: 10px 8px;" in flat
    assert re.search(r"\.fold \{[^}]*line-height: 20px;", flat)
    # the decision buttons are the largest targets on a phone, and the page keeps room for the bar they sit in
    assert re.search(r"\.decision-buttons \.btn \{ flex: 1 1 auto; min-height: 44px;", flat)

    def room(page_class):                                         # (widest window, for an official domain's note, pixels)
        out = []
        for at, sel, body in _css_rules_at(css):
            px = re.search(r"padding-bottom: (\d+)px", body)
            if px and page_class in sel and re.search(r"(^|[ )])main$", sel):
                out.append((float(re.search(r"max-width: ([\d.]+)px", at).group(1)), ".decision-official" in sel, int(px.group(1))))
        return out
    # (more room for an official domain, whose note makes the bar taller; more again where Confirm takes its own row)
    assert room("page-domain") == [(899.98, False, 152), (899.98, True, 214), (379.98, False, 196), (379.98, True, 246)]
    assert room("page-review") == [(899.98, False, 152), (899.98, True, 214), (339.98, False, 202), (339.98, True, 282)]


def test_triage_css_is_quiet():
    """Black, white and grey: the page's own rules use orange for a few small marks only, never as a text colour or
    a filled area, no number is over 20 px, and nothing names a colour of its own."""
    css = (STATIC / "triage.css").read_text(encoding="utf-8")
    orange = [sel for sel, body in _css_rules(css) if "var(--accent" in body]
    assert sorted(orange) == sorted([
        ".ask--red .ask-ico", 'table.queue > tbody > tr:has(a[aria-current="true"])::before',
        ".case-verdict--phishing .case-ico", ".mark:is(.mark--high, .mark--live)",
        ".tl--red .tl-dot", "table.data.domains > tbody > tr.is-cursor"])
    # the two marks of a case are an icon and a glyph of 7 px, the queue's is a line of 2 px
    rules = dict(_css_rules(css))
    assert "width: 15px; height: 15px;" in rules[".case-ico"] and "width: 7px; height: 7px;" in rules[".mark"]
    assert "width: 2px;" in rules['table.queue > tbody > tr:has(a[aria-current="true"])::before']
    plain = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|!important|—", plain)
    assert max(int(px) for px in re.findall(r"font-size: (\d+)px", plain)) <= 20


def test_names_and_addresses_are_never_cut_off():
    """The end of a hostname or of a phishing URL is the part that tells: they wrap, and only the page's title, which
    has a tooltip, may end in an ellipsis."""
    rules = _css_rules((STATIC / "triage.css").read_text(encoding="utf-8"))
    for name in (".host-sub", ".host-reg", ".q-link", ".q-main", ".case-url", ".ev-title", ".case-as", ".case-name", ".hosts li"):
        mine = [body for sel, body in rules if re.search(re.escape(name) + r"(?![\w-])", sel)]
        assert mine and not any("ellipsis" in b or re.search(r"overflow(-x)?: (hidden|clip)(?!.*clip-path)", b) for b in mine), name
    for name in (".host-sub", ".host-reg", ".case-url", ".case-as", ".hosts li"):
        assert any(sel == name and "overflow-wrap: anywhere" in body for sel, body in rules), name
    assert 'class="case-title" title="{{ s.title }}"' in (TEMPLATES / "_row.html").read_text(encoding="utf-8")


def test_triage_js_keeps_the_header_in_step_with_the_server(canned):
    """After a decision the three quick-filter counts and the count chip say what the server would: triage.js updates
    the numbers by their order on the page, and the chip follows high > 0 (its orange dot), any (amber) or none
    (muted)."""
    js = (STATIC / "triage.js").read_text(encoding="utf-8")
    src = (TEMPLATES / "review.html").read_text(encoding="utf-8")
    assert "var STAT_KEYS = ['high', 'live', 'ai'];" in js
    canned.update(queue=[domain(5)], counts={"n": 1234, "high": 1111, "live": 22, "ai_phish": 3}, domain=domain(5))
    t = TestClient(app_mod.app, base_url=LOCAL).get("/review").text
    nav = t[t.index("data-head-stats"):t.index("</nav>", t.index("data-head-stats"))]
    assert nav.startswith('data-head-stats data-high="1111" data-live="22" data-ai="3">')          # the raw counts
    assert re.findall(r'>([^<>]+) <span class="tab-count stat-val">([^<]+)</span>', nav) == [
        ("High tier", "1.1k"), ("Live pages", "22"), ("AI phishing", "3")]
    assert "CC.$$('.stat-val', box)" in js and "vals[i].textContent = CC.compact(n)" in js
    assert re.search(r"'page-count page-count--' \+ \(total === 0 \? 'muted' : \(headCount\('high'\) > 0 \? 'red' : 'amber'\)\)", js)
    assert re.search(r'count_tone=\("red" if high else "amber"\) if total else "muted"', src)
    # the queue's own count reads the same before and after
    assert "'first ' + shown + ' of '" in js and "first {{ rows | length }} of" in src
    assert 'data-queue-count aria-live="polite">first 1 of 1,234</p>' in t


def test_triage_js_finds_every_hook_in_the_templates(canned, monkeypatch):
    """triage.js works on what the server rendered. Every selector and attribute it asks for must be there: on the page,
    or in the evidence that GET /review/evidence/<id> answers (which replaces the pane, so it carries its own)."""
    js = re.sub(r"/\*.*?\*/|(?<!:)//[^\n]*", "", (STATIC / "triage.js").read_text(encoding="utf-8"), flags=re.S)
    status = common.build_status({"certs_5m": 1, "heartbeat_at": None, "open_review": 2, "open_high": 1, "worker_at": None,
                                  "fetch_job": None, "fetch_at": None, "ai_today": None}, None, False)
    monkeypatch.setitem(common.templates.env.globals, "status_line", lambda: status)
    canned.update(queue=[domain(5), domain(6)], counts={"n": 2, "high": 2, "live": 2, "ai_phish": 2}, domain=domain(5), pages=[page(1)])
    c = TestClient(app_mod.app, base_url=LOCAL)
    whole, part = Page(c.get("/review").text), Page(c.get("/review/evidence/5").text)
    canned["domain"] = domain(5, registered_domain="commbank.com.au")
    official = Page(c.get("/review/evidence/5").text)

    asked = set(re.findall(r"CC\.\$\$?\('([^']+)'[,)]", js)) | set(re.findall(r"closest\('([^']+)'\)", js))
    asked |= {"#" + x for x in re.findall(r"getElementById\('([^']+)'\)", js)}
    assert len(asked) >= 24 and {"#evidence", "[data-pane]", "tr[data-id]", "details[data-fold]", "img.shot"} <= asked
    for sel in asked - {"*"}:
        sel = sel.replace("[open]", "")                           # open is what the reader does to it
        assert whole.find(sel) or official.find(sel), sel
    # what belongs to the evidence is in the fragment too, or it would be gone after the first j
    for sel in ("#evidence[data-domain-id]", "form[data-decision][data-domain][action]", "[data-note]", "[data-ev-flash]",
                "details[data-fold]", ".js-only[hidden]", ".case-body--shot img.shot", ".case-body--shot .case-bar", ".case-body--shot .case-pic"):
        assert part.find(sel) and whole.find("[data-pane] " + sel), sel
    # the attributes read from each of them
    for sel in ("[data-triage][data-total]", "[data-queue] tr[data-id] a.q-link[data-select][data-flags][href]",
                "[data-head-stats][data-high][data-live][data-ai]", "[data-triage] .triage-queue .queue-wrap", "details[data-filters] summary",
                '[data-status-badge="queue"][title="2 waiting for review"]', 'body[data-page="review"]'):
        assert whole.find(sel), sel
    read = set(re.findall(r"getAttribute\('(data-[\w-]+)'\)", js))
    assert read and all(whole.find(f"[{name}]") for name in read), read
    # the decisions: a key presses the button of its status, and the message about it knows every status
    keys = re.findall(r"CC\.shortcut\('(\w)',[^;]*?press\('(\w+)', e\)", js)
    assert keys == [("c", "confirmed"), ("f", "false_positive"), ("b", "benign")]
    for key, value in keys:
        assert part.find(f'form[data-decision] button[name="status"][value="{value}"][aria-keyshortcuts="{key}"]'), value
    done = re.search(r"var DONE = \{(.*?)\}", js, re.S).group(1)
    assert set(re.findall(r"(\w+): '[^']*'", done)) == set(app_mod.STATUSES)
    # the sizes it hands to the stylesheet are the ones the stylesheet lays the picture out with
    css = (STATIC / "triage.css").read_text(encoding="utf-8")
    for name in {*re.findall(r"setProperty\('(--[\w-]+)',", js), *re.findall(r"var\((--[\w-]+)\)", js), "--r1", "--r2"}:
        assert f"var({name}" in css, name


def test_triage_js_moves_and_takes_back():
    """Keys faster than the connection lose no step, and an undo puts a row back where the server had it."""
    js = (STATIC / "triage.js").read_text(encoding="utf-8")

    def body(name):
        start = js.index(f"function {name}(")
        return js[start:js.index("\n    }\n", start)]
    # a move makes the answer that is still on its way an old one, and an old answer changes nothing
    assert "if (moved) { ++loadSeq; loadSoon(id); }" in body("move") and "select(id);" in body("move")
    assert "var seq = ++loadSeq;" in body("load") and body("load").count("if (seq !== loadSeq) { return; }") == 2
    # no decision about a domain that is marked but not on screen yet
    assert "behind(p)" in body("decide") and "behind(p)" in body("press")
    # the place in the server's order, headings included, whatever the order of the undos
    assert "tr._ccPos = i;" in js and "tr._ccPos > last.row._ccPos" in body("undo") and "q.insertBefore(last.row, after || null);" in body("undo")
    css = re.sub(r"\s+", " ", (STATIC / "triage.css").read_text(encoding="utf-8"))
    assert "tr.q-group:not(:has(+ tr[data-id])) { display: none; }" in css        # a heading goes with its last row and comes back
    # the sidebar's number and the line the reader opened follow
    assert "updateBadge(delta);" in body("updateCount") and "d.open = key === openFold;" in body("enhancePane")


def test_evidence_pane_escapes_attacker_text_and_never_links_urls():
    d = domain(registered_domain="x" + EVIL + ".top", unicode_domain=EVIL, hostnames=[EVIL + ".top", EVIL + ".net"],
               brand_id=EVIL, ai_brand=EVIL + "2", blocklist_excluded=True, blocklist_excluded_by=EVIL, status="benign", status_by=EVIL,
               reasons=[{"points": 81, "why": EVIL}], ai_triage={"assessment": EVIL, "likely_target": EVIL, "reason": EVIL})
    shots = [page(1, final_url="https://evil.example/" + EVIL, title=EVIL,
                  ai_result={"verdict": "phishing", "confidence": 0.9, "explanation": EVIL, "asks_for": ["otp"]}),
             page(2, "mobile", final_url="https://mobile.example/" + EVIL)]
    broken = [page(1, screenshot_path=None, has_password_field=None, error=EVIL, title=EVIL)]
    for pages in (shots, broken):
        html = app_mod._EVIDENCE_PANE.render(ev=app_mod.evidence(d, pages), statuses=app_mod.STATUSES)
        assert EVIL not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
        # every link, picture and form of the pane stays in the dashboard
        links = [v for node in Page(html).nodes for k, v in node[1].items() if k in ("href", "src", "action")]
        assert links and all(re.fullmatch(r"/(domain|screenshot)/\d+(/status)?|#i-[a-z-]+", x) for x in links), links
    d.update(status="open", blocklist_excluded=False)
    html = app_mod._EVIDENCE_PANE.render(ev=app_mod.evidence(d, shots), statuses=app_mod.STATUSES)
    assert EVIL not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
    assert 'href="https://' not in html and 'href="http://' not in html and "evil.example" in html and "mobile.example" in html
    assert re.search(r'<a [^>]*href="/screenshot/1"[^>]*data-lightbox', html)
    # the decision form: same action and field names as the domain page, Enter cannot decide
    form = html[html.index('<form method="post" action="/domain/5/status"'):]
    first = form[form.index("<button"):form.index(">", form.index("<button")) + 1]
    assert "disabled" in first and 'name="status"' not in first
    assert form.index('name="note"') < form.index('name="status"')
    for value, label in (("confirmed", "Confirm phishing"), ("false_positive", "False positive"),
                         ("benign", "Benign / parked")):
        assert re.search(rf'name="status" value="{value}"[^>]*>{re.escape(label)}', form), value
    assert 'value="open"' not in form                     # open: nothing to reopen
    m = re.search(r'value="confirmed"[^>]*data-confirm="([^"]*)"[^>]*data-confirm-detail="([^"]*)"', form, re.S)
    assert m and "as phishing?" in m.group(1) and "report drafts" in m.group(2)


def test_evidence_pane_signals_hostname_and_blocklist_preview():
    """Every signal that is known is a fact or in the sentence, one that is not is left to the line that says what is
    missing; the hostname the queue row showed is the title, with its registered domain apart; the blocklist preview
    counts many hostnames instead of listing them, names one or two, and says why the whole domain is not listed."""
    hs = [f"commbank-{i}.weebly.com" for i in range(5)]
    html = pane(registered_domain="weebly.com", hostnames=hs, ai_verdict=None, ai_confidence=None, ai_brand=None, live_state="unknown")
    assert facts(html)["Tier"] == "high" and facts(html)["Page"] == "not visited yet" and 'class="pill' not in html
    assert says(html)[0] == "No screenshot or AI verdict yet." and "mark--live" not in html and "judged" not in html
    known = pane([page(1)])
    assert facts(known)["Tier"] == "high" and facts(known)["Page"] == "live" and says(known)[0].startswith("AI verdict: Phishing, 97% sure.")
    assert '<span class="mark mark--high" aria-hidden="true">' in known and '<span class="mark mark--live" aria-hidden="true">' in known
    assert ('<h2 class="ev-title" id="ev-title"><span class="visually-hidden">Evidence for </span><span class="dom dom--exact">'
            '<span class="host-sub">commbank-0.</span><span class="host-reg">weebly.com</span></span></h2>') in html
    assert '<span class="case-also">and 4 more</span>' in html and folds(html)["Hostnames seen"] == "5, in 2 sightings"
    then = facts(html)["If confirmed"]
    assert then == "lists only the 5 hostnames seen: shared hosting platform" and "commbank-3.weebly.com" not in then
    assert '<li class="dom">commbank-3.weebly.com</li>' in html   # ... they are in the line that opens
    html = pane(registered_domain="weebly.com", hostnames=["commbank-1.weebly.com"])
    assert facts(html)["If confirmed"] == "lists only this hostname: shared hosting platform" and "case-also" not in html
    html = pane(registered_domain="weebly.com", hostnames=["commbank-1.weebly.com", "commbank-2.weebly.com"])
    assert facts(html)["If confirmed"] == "lists only commbank-1.weebly.com and commbank-2.weebly.com: shared hosting platform"
    # the platform's own names are never listed: the sum says so, and so does each of them, after the others
    html = pane(registered_domain="weebly.com", hostnames=["www.weebly.com", *hs[:3]])
    assert facts(html)["If confirmed"] == "lists only 3 of the 4 hostnames seen: shared hosting platform"
    assert [words(x) for x in re.findall(r'<li class="dom">(.*?)</li>', html)] == [*hs[:3], "www.weebly.com not listed"]
    html = pane(registered_domain="weebly.com", hostnames=["www.weebly.com"])
    assert facts(html)["If confirmed"].startswith("lists nothing, it has no hostname of its own")
    # the registered domain is the first hostname: nothing stands before it; a whole domain is said so
    html = pane(hostnames=["commbank-secure.top", "login.commbank-secure.top"])
    assert "host-sub" not in html and '<span class="host-reg">commbank-secure.top</span></span></h2>' in html
    assert facts(html)["If confirmed"] == "lists the whole domain and everything under it"
    # more hostnames than the line shows: the rest is counted
    html = pane(hostnames=[f"h{i}.commbank-secure.top" for i in range(15)])
    assert html.count('<li class="dom">') == 12 and "3 more on the domain page." in html


def test_hostname_outside_the_registered_domain_has_its_own_line():
    """The title always holds the registered domain, the name a decision is about. A hostname that only looks like a
    longer form of it, or is another name altogether, stands under it, escaped and as text."""
    for other in ("commbank-login.example.net", "notcommbank-secure.top", EVIL + ".net"):
        html = pane([page(1)], hostnames=[other, "login.commbank-secure.top"])
        title = html[html.index("<h2"):html.index("</h2>")]
        assert words(title) == "Evidence for commbank-secure.top" and "host-sub" not in title, other
        seen = re.findall(r'<p class="case-as">(.*?)</p>', html, re.S)
        assert [words(x) for x in seen] == [f"Seen as {other}"] and 'class="dom dom--exact"' in seen[0] and "<a " not in seen[0]
        assert EVIL not in html
    # inside it there is no such line; an international name is said in letters, beside its exact spelling
    shown = "commb\N{CYRILLIC SMALL LETTER A}nk-login.top"
    html = pane(registered_domain="xn--commbnk-login-01k.top", unicode_domain=shown, hostnames=["www.xn--commbnk-login-01k.top"])
    assert re.findall(r'<p class="case-as">(.*?)</p>', html) == [f'Displayed as <span class="dom dom--exact">{shown}</span>']
    assert 'data-copy="xn--commbnk-login-01k.top"' in html and '<span class="host-reg">xn--commbnk-login-01k.top</span>' in html
    assert "case-as" not in pane()


def test_page_state_is_true_and_agrees_with_the_reason():
    """Page says what is known of it, in the same terms as the line that says why there is no picture: never "not
    checked", and no state of a page for a name that does not resolve or a fetch that failed."""
    now = datetime.now(timezone.utc)
    refused = "net::ERR_CONNECTION_REFUSED"
    failed = page(1, screenshot_path=None, http_status=None, title=None, has_password_field=None, fetched_at=now, error=refused)
    loaded = page(1, screenshot_path=None, has_password_field=False, fetched_at=now)
    for kw, pages, state, why in (
            ({"dns_state": "nxdomain"}, [], "does not resolve", "The name does not resolve (nxdomain), so there is nothing to fetch."),
            ({"dns_state": "no_answer"}, [], "does not resolve", "The name does not resolve (no_answer), so there is nothing to fetch."),
            ({"dns_state": "unknown"}, [], "not looked up yet", "The name has not been looked up yet, so there is nothing to fetch."),
            ({"dns_state": None}, [], "not looked up yet", "The name has not been looked up yet, so there is nothing to fetch."),
            ({"dns_state": "error"}, [], "lookup failed", "The last name lookup failed, so nothing was fetched."),
            ({}, [], "not visited yet", "The fetcher has not visited it yet."),
            ({"tier": "watch"}, [], "not visited yet", "The fetcher visits domains of the review and high tiers."),
            ({}, [failed], "fetch failed", f"The last fetch failed: {refused}"),
            ({"live_state": "live"}, [failed], "live last fetch failed", f"The last fetch failed: {refused}"),
            ({"live_state": "down"}, [failed], "down", f"The last fetch failed: {refused}"),
            ({"live_state": "down", "dns_state": "nxdomain"}, [failed], "down", f"The last fetch failed: {refused}"),
            ({}, [loaded], "loaded", "The page loaded, but no picture of it was kept. Its title: NetBank - Log on")):
        html = pane(pages, **{**NOTHING_YET, **kw})
        assert (facts(html)["Page"], says(html)[-1]) == (state, why), kw
        assert "not checked" not in html and "unknown" not in html, kw
        assert ("mark--live" in html) is (kw.get("live_state") == "live"), kw                # an orange dot only for a live page
    # the error is text from the network: in the tooltip of the state too
    html = pane([page(1, error=EVIL)], live_state="live")
    assert 'title="&lt;img src=x onerror=alert(1)&gt;">last fetch failed</span>' in html and EVIL not in html


def test_page_is_not_live_once_its_name_is_gone():
    html = pane([page(1)], dns_state="nxdomain", live_state="live")
    assert facts(html)["Page"] == "does not resolve, was live before" and "mark--live" not in html


def test_missing_evidence_is_said_once_with_its_reason():
    """What is still missing and why: one line on the domain page (missing_note), the sentence of the case and the line
    under it on /review. A part that is not there has no empty box."""
    note = common.templates.env.from_string('{% from "_row.html" import missing_note %}{{ missing_note(ev) }}')

    def missing(pages=(), **kw):
        html = note.render(ev=app_mod.evidence(domain(**{**NOTHING_YET, **kw}), list(pages)))
        assert html.count('class="ev-missing"') == (1 if html else 0) and EVIL not in html
        return words(html) or None
    none = "No screenshot, AI verdict or combined score yet."
    for kw, why in (({"dns_state": "unknown"}, "The name has not been looked up yet, so there is nothing to fetch."),
                    ({"dns_state": "nxdomain"}, "The name does not resolve (nxdomain), so there is nothing to fetch."),
                    ({}, "The fetcher has not visited it yet."),
                    ({"tier": "watch"}, "The fetcher visits domains of the review and high tiers.")):
        assert missing(**kw) == f"{none} {why}", kw
        html = pane(**{**NOTHING_YET, **kw})
        assert says(html) == ["No screenshot or AI verdict yet.", why], kw
        # no picture: what the name scored for stands in its place, open, and the score says that it is of the name only
        assert "<img" not in html and "case-pics" not in html and "Asks for" not in html, kw
        assert '<div class="case-score-open"><h3>Why it scored 81</h3>' in html and facts(html)["Score"] == "81 name only", kw
        assert list(folds(html)) == ["Hostnames seen"], kw
    failed = page(1, screenshot_path=None, http_status=None, error=EVIL, has_password_field=None)
    assert missing([failed]) == f"{none} The last fetch failed: {EVIL}"                   # (words() has unescaped it)
    assert says(pane([failed], **NOTHING_YET)) == ["No screenshot or AI verdict yet.", f"The last fetch failed: {EVIL}"]
    # the page loaded: what it asks for is known, each part that is still missing is named
    loaded = page(1, screenshot_path=None, has_password_field=False)
    assert missing([loaded], final_score=59, final_reasons=[]) == "No screenshot or AI verdict yet. The page loaded, but no picture of it was kept."
    html = pane([loaded], **{**NOTHING_YET, "final_score": 59, "final_reasons": []})
    assert says(html)[0] == "No screenshot or AI verdict yet. Asks for no password, code or card." and facts(html)["Score"] == "59 combined"
    assert missing([loaded], final_score=39, final_reasons=[], ai_verdict="benign") == (
        "No screenshot. The page loaded, but no picture of it was kept.")                 # not "yet": it was visited
    assert says(pane([loaded], ai_verdict="benign"))[-1].startswith("No screenshot. The page loaded, but no picture of it was kept.")
    assert missing([page(1)], final_score=70, final_reasons=[]) == (
        "No AI verdict yet. The judge looks at a snapshot within a few minutes of the fetch.")
    assert missing([page(1)], ai_verdict="phishing") == "No combined score yet. The combined score is worked out soon after the fetch."
    html = pane([page(1)], **{**NOTHING_YET, "ai_verdict": "phishing"})
    assert says(html)[-1] == "The combined score is worked out soon after the fetch." and facts(html)["Score"] == "81 name only"
    # nothing missing: no line
    judged = page(1, ai_result={"verdict": "phishing", "confidence": 0.97, "explanation": "Copies NetBank"})
    assert missing([judged], ai_verdict="phishing", final_score=95, final_reasons=[]) is None
    assert says(pane([judged])) == ["AI verdict: Phishing, 97% sure. Asks for a password (form). Imitates commbank.",
                                    "AI explanation: Copies NetBank"]


def test_no_verdict_is_promised_that_will_not_come():
    """The judge reads open domains of the review and high tiers and snapshots of the last three days, and notes why it
    left one out: the line under the sentence says which of these it is."""
    now = datetime.now(timezone.utc)

    def why(status="open", tier="high", **kw):
        html = pane([page(1, **{"fetched_at": now, **kw})], **{**NOTHING_YET, "status": status, "tier": tier})
        first, last = says(html)
        assert first.startswith("No AI verdict yet." if status == "open" else "No AI verdict."), first
        return last
    assert why() == "The newest snapshot waits for the judge, normally for a few minutes."
    assert why(fetched_at=now - timedelta(days=4)) == "The newest snapshot was not judged in time."
    assert why(ai_result={"skipped": "redirected to an official brand site"}) == (
        "The newest snapshot was not judged: redirected to an official brand site.")
    assert why(ai_result={"invalid": True}) == "The AI check of the newest snapshot did not work."
    assert why(ai_result={"error": "529 overloaded"}) == "The AI check of the newest snapshot did not work: 529 overloaded"
    assert why(status="confirmed") == "Decided domains are not judged."
    assert why(tier="watch") == "The judge reads domains of the review and high tiers."
    assert says(pane(**{**NOTHING_YET, "status": "benign"})) == ["No screenshot or AI verdict.", "It was decided before a first fetch."]


def test_case_sentence_says_the_verdict_and_what_the_page_asks_for():
    """The case in one sentence: the verdict and how sure the AI is, what the page asks for and how we know, whom it
    imitates. A page is said to ask for nothing only when the newest snapshots were read."""
    def sentence(pages, **kw):
        return says(pane(pages, **kw))[0]
    judged = {"verdict": "phishing", "confidence": 0.97, "explanation": "Copies NetBank"}
    both = page(1, ai_result={**judged, "asks_for": ["passwords"]})
    assert sentence([both]) == "AI verdict: Phishing, 97% sure. Asks for a password (form and AI). Imitates commbank."
    assert 'title="form fields and AI">(form and AI)</span>' in pane([both])
    assert sentence([page(1, has_password_field=False, ai_result={**judged, "asks_for": ["otp"]})]) == (
        "AI verdict: Phishing, 97% sure. Asks for a one-time code (AI only). Imitates commbank.")
    # not the same for all of it: the sentence is short, which saw what is in the tooltip and read out
    mixed = [page(1, has_card_field=True, ai_result={**judged, "asks_for": ["passwords", "identity"]})]
    each = "password: form fields and AI; card details: form fields; identity documents: AI only"
    assert words(re.search(r'<p class="case-sum">(.*?)</p>', pane(mixed), re.S).group(1), seen=True) == (
        "Phishing, 97% sure. Asks for a password, card details and identity documents (form or AI). Imitates commbank.")
    assert f"(form or AI, {each})" in sentence(mixed) and f'title="{each}"' in pane(mixed)
    # nothing asked for: said of a page that loaded, for the newest snapshot of each kind
    plain = page(1, has_password_field=False)
    failed = page(1, error="net::ERR_TIMED_OUT", screenshot_path=None, has_password_field=None)
    assert "Asks for no password, code or card." in sentence([plain])
    assert "sks for" not in sentence([]) and "sks for" not in sentence([plain], ai_verdict="error")
    assert "sks for" not in sentence([failed, page(2, has_password_field=False)])
    assert "An earlier snapshot asked for a password (form)." in sentence([failed, page(2)]) and "Asks for" not in sentence([failed, page(2)])
    # a check that failed is not a verdict and has no certainty
    html = pane([page(1, ai_result={"verdict": "error", "explanation": "No readable text"})], ai_verdict="error", ai_confidence=0.9, ai_brand=None)
    assert says(html) == ["AI verdict: The AI could not judge it. Asks for a password (form).", "AI explanation: No readable text"]
    assert "90%" not in html
    assert says(pane([page(1)], ai_confidence=None)) == [
        "AI verdict: Phishing. Asks for a password (form). Imitates commbank.", "No explanation was stored with this verdict."]
    # every verdict has its icon
    for verdict, icon in (("phishing", "danger"), ("suspicious", "alert"), ("benign", "shield"), ("parked", "shield"), ("error", "unknown")):
        html = pane([page(1)], ai_verdict=verdict)
        assert re.search(rf'case-verdict--{verdict}"><svg class="ico case-ico" aria-hidden="true"[^>]*><use href="#i-{icon}"/>', html), verdict
    # the brand of the name is a fact beside it, with the AI's word when that is another one
    assert facts(pane([page(1)]))["Brand"] == "commbank"
    assert facts(pane([page(1)], ai_brand="anz"))["Brand"] == "commbank by its name, the AI says anz"
    assert "Brand" not in facts(pane([page(1)], brand_id=None))


def test_case_pictures_say_what_they_show():
    """The frame over a picture holds the page's title, when it was taken and the final URL in full, as text. The mobile
    one names its address only when it ended somewhere else."""
    html = pane([page(1), page(2, "mobile"), page(3)])
    frames = re.split(r'<div class="case-pic(?=[ "])', html)[1:]
    assert len(frames) == 2 and 'class="case-body case-body--shot case-body--two"' in html
    assert '<span class="case-title" title="NetBank - Log on"><span class="visually-hidden">Page title: </span>NetBank - Log on</span>' in frames[0]
    assert re.search(r'<span class="case-when">Desktop, <time [^>]*>[^<]+</time><span class="case-n">, newest of 3</span></span>', frames[0])
    assert '<p class="case-url"><span class="visually-hidden">Final URL: </span>https://login.commbank-secure.top/</p>' in frames[0]
    assert 'href="/screenshot/1" data-lightbox' in frames[0] and 'alt="Screenshot of https://login.commbank-secure.top/"' in frames[0]
    assert frames[1].startswith(' case-pic--phone">') and "Final URL" not in frames[1] and 'src="/screenshot/2"' in frames[1]
    assert re.search(r'<p class="case-when">Mobile<br><time ', frames[1])
    html = pane([page(1), page(2, "mobile", final_url="https://m.other.example/pay")])
    assert "Final URL: </span>https://m.other.example/pay</p>" in html and 'href="https://' not in html
    # an older picture under a newer snapshot without one is not called the newest; ten are all the pane loads
    html = pane([page(1, screenshot_path=None), page(2)])
    assert "newest of" not in html and ", 2 snapshots</span>" in html
    assert ", newest of 10+</span>" in pane([page(i) for i in range(1, 11)]) and "newest of" not in pane([page(1)])
    # only a mobile capture: it is the picture, with its address
    html = pane([page(1, "mobile", title=None)])
    assert 'class="case-body case-body--shot case-body--phone"' in html and "Mobile, <time" in html and "Page title" not in html
    assert html.count("<img") == 1 and html.count("Final URL: ") == 1


def test_folded_lines_carry_their_result():
    """Each line under the case is complete while it is closed: the score says its sum, the hostnames how many. Opened,
    the score is two ledgers whose points add up to the numbers on the line."""
    name = [{"points": 40, "why": "brand keyword"}, {"points": 35, "why": "bait words"}]
    given = [{"points": 75, "why": "domain name score"}, {"points": 15, "why": "page asks for a password"},
             {"points": 8, "why": "page features score 89/100"}, {"points": 13, "why": "AI page check: phishing (97% confident)"},
             {"points": -11, "why": "limited to 100"}]
    base = dict(score=75, reasons=name, final_score=100, final_reasons=given, page_score=89, hostnames=["login.commbank-secure.top"], sightings=3)
    html = pane([page(1)], **base)
    assert folds(html) == {"Why it scored 100": "name 75, page and AI +25", "Hostnames seen": "only this one, 3 sightings"}
    assert re.search(r'<details class="fold" name="case-detail" data-fold="score">\s*<summary><h3>Why it scored 100</h3>', html)
    (left, n, by_name), (right, rest, by_page) = ledgers(html)
    assert (left, n, rest) == ("The name", "75", "+25") and re.fullmatch(r"The page and the AI worked out \S+ ago", right)
    assert sum(number(p) for _, p in by_name) == 75 and sum(number(p) for _, p in by_page) == 25
    # what the name gave is on its own side, not once more on the other; a deduction has a real minus and a grey bar
    assert "domain name score" not in html and by_page[-1] == ("limited to 100", "\N{MINUS SIGN}11")
    assert html.count('<li class="is-less">') == 1 and '<li class="is-less"><span class="ledger-why">limited to 100</span>' in html
    assert '<rect width="40" height="4"/>' in html and '<rect width="11" height="4"/>' in html
    assert "page features 89" not in right                        # a reason says it already
    # the AI is named only when it gave or took points, and the page's side can take some away
    silent = given[:2] + [{"points": -10, "why": "page is live but has no forms"}, {"points": 0, "why": "AI could not judge the page"}]
    html = pane([page(1)], **{**base, "final_score": 80, "final_reasons": silent})
    assert folds(html)["Why it scored 80"] == "name 75, page +5" and ledgers(html)[1][0].startswith("The page worked out")
    assert "page features 89" in ledgers(html)[1][0] and ledgers(html)[1][2][-1] == ("AI could not judge the page", "0")
    less = [given[0], {"points": -20, "why": "page is live but has no forms"}]
    assert folds(pane([page(1)], **{**base, "final_score": 55, "final_reasons": less}))["Why it scored 55"] == "name 75, page \N{MINUS SIGN}20"
    # the name was scored again after the combined score: said, and each side keeps its own sum
    html = pane([page(1)], **{**base, "score": 82})
    assert folds(html)["Why it scored 100"] == "the name was scored again since: 82"
    assert [x[1] for x in ledgers(html)] == ["82", "+25"] and "added to a name score of 75" in ledgers(html)[1][0]
    # no combined score yet
    html = pane([page(1)], **{**base, "final_score": None, "final_reasons": None, "final_score_at": None})
    assert folds(html)["Why it scored 75"] == "from the name alone" and len(ledgers(html)) == 1
    # several hostnames open; one or none is a line with nothing to open
    for hs, line, opens in (([], "none, 3 sightings", 0), (["login.commbank-secure.top"], "only this one, 3 sightings", 0),
                            (["a.commbank-secure.top", "commbank-secure.top"], "2, in 3 sightings", 1)):
        html = pane([page(1)], **{**base, "hostnames": hs})
        assert folds(html)["Hostnames seen"] == line and html.count('data-fold="hosts"') == opens, hs
    assert folds(pane([page(1)], **{**base, "sightings": 1}))["Hostnames seen"] == "only this one, 1 sighting"
    # the AI's reading of the name, where there is one
    html = pane([page(1)], **base, ai_triage={"assessment": "likely_phishing", "likely_target": "westpac", "reason": "brand plus verify"})
    assert folds(html)["AI name triage"] == "likely phishing, likely target westpac: brand plus verify"


def test_decided_domain_says_so_above_the_note():
    """Who decided what and when, in plain words with a check, in the decision bar. The decision already made is not
    offered again, the others and Reopen are."""
    at = datetime.now(timezone.utc) - timedelta(days=13, hours=1)
    for status, said in (("confirmed", "Confirmed phishing"), ("false_positive", "Marked false positive"), ("benign", "Marked benign or parked")):
        html = pane([page(1)], status=status, status_by="alex@example.org", status_changed_at=at)
        form = html[html.index("<form "):]
        state = re.search(r'<p class="decision-state">(.*?)</p>', form, re.S).group(1)
        assert words(state) == f"{said} by alex@example.org, 13d ago" and '<use href="#i-check"/>' in state
        assert form.index("decision-state") < form.index("data-note") and 'class="pill' not in html
        assert 'class="btn" name="status" value="open" data-decide="open">Reopen' in form
        buttons = [b for b in Page(form).find("button") if b.get("name") == "status"]
        assert [b["value"] for b in buttons] == ["open", "false_positive", "benign", "confirmed"]
        assert [b["value"] for b in buttons if "disabled" in b] == [status]
        assert 'class="evidence case is-decided"' in html and "If confirmed" not in facts(html)        # it was decided
    assert words(re.search(r'<p class="decision-state">(.*?)</p>', pane(status="benign"), re.S).group(1)) == "Marked benign or parked"
    html = pane([page(1)])
    assert "decision-state" not in html and "Reopen" not in html and "is-decided" not in html
    # its own button is hidden, as it would do nothing; an official domain's disabled Confirm stays, beside its reason
    css = re.sub(r"\s+", " ", (STATIC / "triage.css").read_text(encoding="utf-8"))
    assert ".decision--end .btn:disabled:not([aria-describedby]) { display: none; }" in css


def test_official_domain_cannot_be_confirmed_from_the_pane():
    html = pane(registered_domain="commbank.com.au", hostnames=["netbank.commbank.com.au"])
    assert re.search(r'value="confirmed" disabled aria-describedby="ev-official-5">Confirm phishing', html)
    note = re.search(r'<p class="hint decision-official" id="ev-official-5">(.*?)</p>', html, re.S).group(1)
    assert words(note).startswith("commbank.com.au is an official brand domain or on the allowlist, so it cannot be confirmed as phishing.")
    assert "data-confirm=" not in html and 'aria-keyshortcuts="c"' not in html
    assert "If confirmed" not in facts(html)                      # it cannot be
    for value in ("false_positive", "benign"):
        assert re.search(rf'value="{value}" data-decide="{value}" aria-keyshortcuts', html), value
    # a decided domain offers Reopen and says who decided
    html = pane(status="false_positive", status_by="alex@example.org", status_changed_at=NOW)
    assert 'value="open" data-decide="open">Reopen' in html and "<b>Marked false positive</b> by alex@example.org, " in html
    assert re.search(r'value="false_positive" data-decide="false_positive" disabled', html)


def test_if_confirmed_is_what_the_blocklist_build_does():
    """A domain kept off the blocklist stays off it when it is confirmed, whatever its names would list: the fact beside
    the picture and the question before the decision both say so, in the order of blocklist.skip_reason."""
    cfg, watchlist = blocklist.BuildConfig(), default_watchlist()
    by = {"blocklist_excluded": True, "blocklist_excluded_by": "alex@example.org"}
    gov = {"registered_domain": "shire.gov.au", "hostnames": ["mygov-login.shire.gov.au"]}
    whole = "lists the whole domain and everything under it"
    lifted = "stays off the blocklist until the exclusion is lifted"
    for kw, state, then, asked, skipped in (
            ({}, "not on it", whole, f"The blocklist {whole}.", None),
            (by, "kept off by alex@example.org", lifted, f"The domain {lifted}.", "excluded by a reviewer"),
            ({**gov, **by}, "kept off by alex@example.org", lifted, f"The domain {lifted}.", "excluded by a reviewer"),
            (gov, "not on it", "stays off the blocklist, as a government domain", "The domain stays off the blocklist, as a government domain.",
             "government domain"),
            ({"source": "czds"}, "not on it", "held back by default, as it came via CZDS",
             f"A domain found via CZDS is held back from the blocklist by default; where that is allowed, the blocklist {whole}.", blocklist.CZDS_REASON)):
        html = pane([page(1)], **kw)
        assert (facts(html)["Blocklist"], facts(html)["If confirmed"]) == (state, then), kw
        assert unescape(re.search(r'data-confirm-detail="([^"]*)"', html).group(1)).endswith("on the Reports page. " + asked), kw
        assert blocklist.skip_reason(domain(**{**kw, "status": "confirmed"}), cfg, watchlist) == skipped, kw
    # listed already: until when, and nothing left to promise
    said = facts(pane([page(1)], blocklisted=True, blocklist_expires_at=NOW + timedelta(days=90)))
    assert said["Blocklist"] == "listed until 2027-02-14" and "If confirmed" not in said
    # none of the names of an excluded domain is listed, so no single one says it
    assert "not listed" not in pane(registered_domain="weebly.com", hostnames=["www.weebly.com", "commbank.weebly.com"], **by)


# ---- routes with canned rows -------------------------------------------------------------------------

class _Cur:
    async def fetchone(self):
        return None

    async def fetchall(self):
        return []


class _Conn:
    async def execute(self, sql, params=()):
        return _Cur()


@pytest.fixture
def canned(monkeypatch):
    """The page queries answer from `data`; the status line gets an empty database (never a real one)."""
    @asynccontextmanager
    async def connection():
        yield _Conn()

    class Pool:
        pass
    pool = Pool()
    pool.connection = connection

    async def get_pool():
        return pool
    monkeypatch.setattr(db, "pool", get_pool)
    common.reset_status_cache()
    data = {"queue": [], "counts": {"n": 0, "high": 0}, "domain": None, "pages": [], "older": [], "calls": [],
            "brands": []}
    seen: list[tuple[str, tuple]] = []

    async def fetchall(sql, params=()):
        s = " ".join(sql.split())
        seen.append((s, tuple(params)))
        if s.startswith("SELECT id, registered_domain"):
            return data["queue"]
        if s.startswith("SELECT * FROM pages"):
            return data["pages"]
        if s.startswith("SELECT page_id, result FROM ai_calls"):
            return data["calls"]
        if s.startswith("SELECT brand_id"):
            return data["brands"]
        if s.startswith("SELECT id FROM domains"):
            return [{"id": r["id"]} for r in data["queue"]]
        return []

    async def fetchone(sql, params=()):
        s = " ".join(sql.split())
        seen.append((s, tuple(params)))
        if s.startswith("SELECT count(*) AS n, count(*) FILTER"):
            return data["counts"]
        if s.startswith("SELECT * FROM domains WHERE id"):
            return data["domain"] if data["domain"] and data["domain"]["id"] == params[0] else None
        if s.startswith("SELECT id, fetched_at, ai_result FROM pages"):      # "older": past the ten newest, newest first
            return min((p for p in data["older"] if app_mod._usable_ai(p)), default=None,
                       key=lambda p: p["ai_result"]["verdict"] == "error")                  # a real verdict first
        return None
    monkeypatch.setattr(app_mod, "fetchall", fetchall)
    monkeypatch.setattr(app_mod, "fetchone", fetchone)
    data["seen"] = seen
    yield data
    common.reset_status_cache()


def test_review_page_empty(canned):
    r = TestClient(app_mod.app, base_url=LOCAL).get("/review")
    assert r.status_code == 200 and r.headers["content-security-policy"] == app_mod.CSP
    assert "Nothing here." in r.text and "Every review and high domain has a decision." in r.text
    assert re.search(r'<link rel="stylesheet" href="/static/triage\.css\?v=\w+">', r.text)
    assert re.search(r'<script src="/static/triage\.js\?v=\w+" defer></script>', r.text)
    assert 'data-page="review"' in r.text and r.text.count("<h1") == 1
    assert "data-queue" not in r.text and "data-head-stats" not in r.text          # no list and no counts of nothing
    r = TestClient(app_mod.app, base_url=LOCAL).get("/review?tier=high&ai=none")
    assert "No open domain matches these filters" in r.text and 'href="/review">Show the whole queue' in r.text
    assert "Every review and high domain has a decision." not in r.text and "data-head-stats" in r.text
    # a domain asked for by its id is shown, whether the queue has it or not
    canned["domain"] = domain(5, status="benign")
    t = TestClient(app_mod.app, base_url=LOCAL).get("/review?id=5").text
    assert 'data-triage data-total="0"' in t and 'id="evidence" data-domain-id="5"' in t and "Nothing here." in t


def test_review_page_with_a_queue(canned):
    q = [domain(5), domain(6, "anz-update.info", tier="review", final_score=None, ai_verdict=None, live_state="down",
                            unicode_domain=EVIL)]
    canned.update(queue=q, counts={"n": 2, "high": 1}, domain=q[0], brands=[{"brand_id": "commbank", "n": 2}],
                  pages=[page(1, ai_result={"verdict": "phishing", "confidence": 0.97, "explanation": "Copies NetBank"})])
    c = TestClient(app_mod.app, base_url=LOCAL)
    r = c.get("/review?brand=commbank&live=yes&sort=score")
    t = r.text
    assert r.status_code == 200 and EVIL not in t
    assert [int(x) for x in re.findall(r'<tr data-id="(\d+)">', t)] == [5, 6]
    assert '<span class="page-count page-count--red">2</span>' in t and 'data-queue-count aria-live="polite">2 domains</p>' in t
    assert 'data-head-stats data-high="1"' in t
    # the filters that narrow the queue are said on the page: live on its own switch, the rest on the Filters button
    assert 'title="Filters: commbank, highest score first"' in t and Page(t).find('.quick a.is-active[aria-current="true"]')
    assert ('aria-current="true"><span class="host-sub">login.</span><span class="host-reg">commbank-secure.top</span></a>') in t  # the first is selected
    assert t.count('aria-current="true"><span') == 1
    assert 'data-select="?brand=commbank&amp;live=yes&amp;sort=score&amp;id=6"' in t
    assert 'id="evidence" data-domain-id="5"' in t and "Copies NetBank" in t and "one-time code" not in t
    assert 'value="commbank" selected' in t and 'value="yes" selected' in t and 'value="score" selected' in t
    queue_sql, params = next((s, p) for s, p in canned["seen"] if s.startswith("SELECT id, registered_domain"))
    assert "brand_id = %s" in queue_sql and LIVE_SQL in queue_sql and params == ("commbank",)
    assert queue_sql.endswith("ORDER BY " + app_mod.QUEUE_SORTS["score"] + " LIMIT 300")
    # without a filter there is nothing to add: the chip and the numbers say it
    t = c.get("/review").text
    assert "page-sub" not in t and "filters-set" not in t
    # ?id= selects a domain that exists; one that does not says so
    canned["domain"] = q[1]
    t = c.get("/review?id=6").text
    assert 'id="evidence" data-domain-id="6"' in t and Page(t).find('tr[data-id="6"] a.q-link[aria-current="true"]')
    assert "That domain was not found." in c.get("/review?id=999").text
    assert c.get("/review?id=abc").status_code == 422
    assert c.get("/review?id=99999999999999999999").status_code in (200, 422)


def test_review_filters_label_names_what_is_set(canned):
    """Nothing narrows or reorders the queue unseen. The three quick filters show their own state, a white segment with a
    cross and words for a screen reader; the Filters button names everything else that is set."""
    canned.update(queue=[domain(5)], counts={"n": 1, "high": 1, "live": 1, "ai_phish": 1}, domain=domain(5), brands=[{"brand_id": "anz", "n": 4}])
    c = TestClient(app_mod.app, base_url=LOCAL)

    def head(query):
        t = c.get("/review" + query).text
        t = t[t.index('<header class="page-head">'):t.index("</header>", t.index('<header class="page-head">'))]
        button = t[t.index("<summary"):t.index("</summary>")]
        label = words(re.search(r'<span class="filters-l">(.*?)</span>(?:<span class="filters-n"|$)', button, re.S).group(1))
        tip = re.search(r'^<summary class="btn btn--sm" title="([^"]*)">', button)
        n = re.search(r'<span class="filters-n" aria-hidden="true">(\d+)</span>', button)       # in place of the words on a phone
        quick = re.findall(r'<a class="tab is-active" href="([^"]*)" aria-current="true">([^<]+) <', t)
        return label, unescape(tip.group(1)) if tip else None, int(n.group(1)) if n else 0, quick, t.count('href="/review">Clear</a>')
    assert head("") == ("Filters", None, 0, [], 0)
    # the quick filters are beside it: not named again. Each switches itself off and leaves the others on
    assert head("?tier=high&live=yes&ai=phishing") == ("Filters", None, 0, [
        ("/review?live=yes&amp;ai=phishing", "High tier"), ("/review?tier=high&amp;ai=phishing", "Live pages"),
        ("/review?tier=high&amp;live=yes", "AI phishing")], 2)     # beside the button, and in the sheet for phones
    assert head("?tier=high") == ("Filters", None, 0, [("/review", "High tier")], 2)
    said = "Filters: review tier, anz, no live page, AI: not judged yet, newest first"
    assert head("?tier=review&brand=anz&live=no&ai=none&sort=newest") == (said, said, 5, [], 2)
    assert head("?sort=score") == ("Filters: highest score first",) * 2 + (1, [], 2)
    assert head("?brand=anz&ai=phishing") == ("Filters: anz",) * 2 + (1, [("/review?brand=anz", "AI phishing")], 2)
    t = c.get("/review?tier=high").text
    assert '<span class="visually-hidden">, filter on</span><svg class="ico quick-off"' in t and t.count(", filter on") == 1
    # every value the server knows has its words, in the sheet and on the button
    sheet = t[t.index('<form method="get" action="/review"'):]
    for name, known in (("tier", app_mod.QUEUE_TIERS), ("live", app_mod.LIVE_FILTERS), ("ai", app_mod.AI_FILTERS), ("sort", app_mod.QUEUE_SORTS)):
        menu = re.search(rf'<select class="fpill-select" id="qf-{name}" name="{name}">(.*?)</select>', sheet, re.S).group(1)
        assert set(re.findall(r'<option value="([^"]+)"', menu)) == set(known), name
        for value in known:
            label, _, n, quick, _ = head(f"?{name}={value}")
            assert n + len(quick) == (0 if value == "priority" else 1) and label.startswith("Filters"), (name, value)
    # a brand is free text from the address
    r = c.get("/review", params={"brand": EVIL})
    assert EVIL not in r.text and 'title="Filters: &lt;img src=x onerror=alert(1)&gt;"' in r.text


def test_review_evidence_fragment(canned):
    c = TestClient(app_mod.app, base_url=LOCAL)
    assert c.get("/review/evidence/5").status_code == 404
    assert c.get("/review/evidence/0").status_code == 404
    assert c.get("/review/evidence/x").status_code == 422
    canned["domain"] = domain(5)
    r = c.get("/review/evidence/5")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.headers["content-security-policy"] == app_mod.CSP
    assert r.text.lstrip().startswith('<section class="evidence case" id="evidence"') and "<html" not in r.text
    assert 'action="/domain/5/status"' in r.text
    # the same evidence as on the page, so nothing of it changes when the script swaps it in
    canned.update(queue=[domain(5)], counts={"n": 1, "high": 1}, pages=[page(1)])
    t, part = c.get("/review").text, c.get("/review/evidence/5").text.strip()
    assert part in t


def test_ai_explanation_outlives_ten_newer_unjudged_snapshots(canned):
    """The judge stops at a decision while tracked fetching goes on, so the snapshot with the AI's answer falls out of
    the ten newest: its explanation and what it says the page asks for still show, and it is not one more snapshot."""
    verdict = {"verdict": "phishing", "confidence": 0.97, "explanation": "Copies NetBank", "asks_for": ["otp"]}
    newest = [page(i) for i in range(1, 11)]
    newest[3]["ai_result"] = {"skipped": "domain judged recently"}                        # marked, but not a verdict
    older = [page(11), page(12), page(13, ai_result={"verdict": "error", "invalid": True, "explanation": "Broken"}),
             page(14, ai_result=verdict)]
    canned.update(domain=domain(5, status="confirmed", status_changed_at=NOW), pages=newest, older=older)
    c = TestClient(app_mod.app, base_url=LOCAL)

    def older_queries():
        return [(s, p) for s, p in canned["seen"] if s.startswith("SELECT id, fetched_at, ai_result FROM pages")]
    for path in ("/domain/5", "/review/evidence/5", "/review?id=5"):
        canned["seen"].clear()
        t = c.get(path).text
        assert "Copies NetBank" in t and "No explanation was stored" not in t and "Broken" not in t, path
        assert "one-time code" in t, path                                                 # only the AI said so
        assert "/screenshot/14" not in t and "11 snapshots" not in t, path
        assert [p for _, p in older_queries()] == [(5,)], path
    t = c.get("/domain/5").text
    assert "10 snapshots" in t and t.count('<article class="snapshot">') == 10
    # only its AI result is used: what the forms ask for still comes from the newest snapshot
    ev = app_mod.evidence(canned["domain"], newest, [], older[-1])
    assert ev["pages"] is newest and ev["latest"]["id"] == 1 and ev["shot"]["id"] == 1 and ev["ai_page"]["id"] == 14
    assert [(a["key"], a["form"], a["ai"]) for a in ev["asks"]] == [("password", True, False), ("otp", False, True)]
    # a usable answer among the ten is the newer one: nothing older is asked for
    newest[9]["ai_result"] = dict(verdict, explanation="Still NetBank")
    canned["seen"].clear()
    for path in ("/domain/5", "/review/evidence/5"):
        t = c.get(path).text
        assert "Still NetBank" in t and "Copies NetBank" not in t, path
    # ... nor when the ten were not filled, as there is nothing older
    canned["pages"] = [page(1)]
    t = c.get("/domain/5").text
    assert "No explanation was stored" in t and "one-time code" not in t and older_queries() == []


def test_ai_explanation_is_not_hidden_by_a_failed_check(canned):
    """A failed AI check never replaces the domain's verdict, so its text must not stand beside that verdict when the
    real one is past the ten newest snapshots. With no real verdict at all, the newest failed check is what there is."""
    failed = {"verdict": "error", "confidence": 0.0, "asks_for": []}
    newest = [page(i) for i in range(1, 11)]
    newest[4]["ai_result"] = dict(failed, explanation="Newer check failed")
    real = page(13, ai_result={"verdict": "phishing", "confidence": 0.97, "explanation": "Copies NetBank", "asks_for": ["otp"]})
    older = [page(11), page(12, ai_result=dict(failed, explanation="Older check failed")), real]
    canned.update(domain=domain(5, status="confirmed", status_changed_at=NOW), pages=newest, older=older)
    c = TestClient(app_mod.app, base_url=LOCAL)
    for path in ("/domain/5", "/review/evidence/5"):
        t = c.get(path).text
        assert "Copies NetBank" in t and "one-time code" in t and "check failed" not in t, path
    canned.update(domain=domain(5, ai_verdict="error", ai_confidence=0.0), older=older[:2])
    for path in ("/domain/5", "/review/evidence/5"):
        t = c.get(path).text
        assert "Newer check failed" in t and "Older check failed" not in t and "one-time code" not in t, path


def test_no_page_says_that_a_benign_domain_stays_watched(canned):
    """The DNS checks and the page fetches skip a domain marked benign or false positive, and only a person reopens it."""
    from lookalikelog.jobs import fetch
    assert "status NOT IN ('false_positive', 'benign')" in " ".join(enrich.DUE_SQL.split())
    assert "d.status IN ('open', 'confirmed')" in " ".join(fetch.DUE_SQL.split())
    c = TestClient(app_mod.app, base_url=LOCAL)
    soon = dict(next_check_at=NOW + timedelta(hours=1), watch_until=NOW + timedelta(days=14))
    for status in ("benign", "false_positive"):
        canned["domain"] = domain(5, status=status, status_changed_at=NOW, **soon)
        said = facts(c.get("/domain/5").text)
        assert said["Benign / parked"].endswith("Page and DNS checks stop, so it only comes back if you reopen it.")
        assert said["Next check"] == "none, checks stop after this decision", status
    canned["domain"] = domain(5, **soon)
    assert facts(c.get("/domain/5").text)["Next check"] == "2026-11-16 15:30 UTC, watched until 2026-11-30"
    for f in TEMPLATES.glob("*.html"):
        assert not re.search(r"still watched|stays? watched", f.read_text(encoding="utf-8"), re.I), f.name


def test_domain_page_layout(canned):
    q = [domain(4, "anz-update.info"), domain(5), domain(6, "nab-login.top")]
    canned.update(queue=q, domain=q[1], pages=[page(1)])
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    assert "(2 of 3)" in t and 'href="/domain/4" data-shortcut="["' in t and 'href="/domain/6" data-shortcut="]"' in t
    assert '<section class="panel verdict" aria-labelledby="verdict-h">' in t
    assert 'id="verdict-h">Strong evidence of phishing. Waiting for your decision.</h2>' in t
    assert 'class="decision decision-bar"' in t and "Which decision fits?" in t
    # the help is a disclosure: its summary carries a chevron (triage.css turns it while open)
    assert re.search(r'<summary>Which decision fits\?<svg class="ico decision-help-ico" aria-hidden="true"[^>]*>'
                     r'<use href="#i-chevron-down"/></svg></summary>', t)
    # ... and it stands outside the form, so opening it never makes the sticky bar taller
    assert t.index('class="decision decision-bar"') < t.index("</form>", t.index("decision-bar")) < t.index('class="decision-help"')
    assert t.index('class="panel verdict"') < t.index("decision-bar") < t.index("Latest screenshot") < t.index("Details")
    assert '<span class="ask-label">password</span>' in t and 'class="timeline"' in t and "No events yet." in t
    assert 'data-page="domain"' in t and t.count("<h1") == 1
    # two columns: the screenshot, why it was flagged and the score; then the AI verdict, the requests, the blocklist and
    # the facts. Everything is there once
    def ids(t):
        return re.findall(r'<section class="panel[^"]*" id="(p-[a-z]+)"', t[t.index('<div class="ev-grid">'):t.index('class="dom-history"')])
    assert ids(t) == ["p-shot", "p-why", "p-score", "p-ai", "p-asks", "p-bl", "p-details", "p-hosts"]
    assert 'class="ev-missing"' not in t
    # nothing fetched: one line instead of four empty panels, and the hostnames fill the shorter column
    canned["pages"] = []
    q[1].update(ai_verdict=None, final_score=None, live_state="unknown")
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    assert ids(t) == ["p-why", "p-hosts", "p-bl", "p-details"]
    assert t.count("No screenshot, AI verdict or combined score yet.") == 1 and t.count('class="ev-missing"') == 1
    assert t.index('class="decision decision-bar"') < t.index('class="ev-missing"') < t.index('class="ev-grid"')


def test_domain_details_name_what_is_not_known(canned):
    """Facts first, then one line for the ones missing (a column of dashes hides the few facts there are)."""
    canned.update(domain=domain(5, issuer=None, ct_log=None, asn=None, registrar="NameSilo, LLC", notes=EVIL))
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    det = t[t.index('id="p-details"'):t.index('class="dom-history"')]
    assert '<dt>Registrar</dt><dd>NameSilo, LLC, registered <span class="nowrap">2026-11-14</span></dd>' in det and "<dt>Hosting</dt>" not in det
    assert ('<dt>Not known yet</dt><dd><span class="muted">certificate, hosting, registrar abuse contact, hosting abuse contact, '
            'RDAP status</span></dd>') in det
    assert '<span class="notes">&lt;img src=x onerror=alert(1)&gt;</span>' in det and EVIL not in t


def test_domain_details_say_which_abuse_contact_is_missing(canned):
    """A report needs both contacts: the one that is known is a fact, the other is named as not known yet."""
    canned.update(domain=domain(5, hosting_abuse_email="abuse@hosting.example", rdap_status=["client hold"]))
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    assert "<dt>Hosting abuse</dt><dd>abuse@hosting.example</dd>" in t and "<dt>Registrar abuse</dt>" not in t
    assert '<dt>Not known yet</dt><dd><span class="muted">registrar abuse contact</span></dd>' in t


def test_decided_domains_wear_no_orange(canned):
    """A decided domain no longer asks for a look: the page, the pane and the list row are marked, and triage.css turns
    the glyphs of their pills and requests, and the marks of a case, to ink."""
    css = re.sub(r"\s+", " ", (STATIC / "triage.css").read_text(encoding="utf-8"))
    for orange, ink in ((".ask--red .ask-ico { color: var(--accent); }", ".is-decided :is(.pill-glyph, .ask-ico) { color: var(--ink); }"),
                        (".case-verdict--phishing .case-ico { color: var(--accent); }", ".is-decided .case-ico { color: var(--ink); }"),
                        (".mark:is(.mark--high, .mark--live) { background: var(--accent); }",
                         ".is-decided .mark:is(.mark--high, .mark--live) { background: var(--ink); }")):
        assert 0 <= css.index(orange) < css.index(ink)                                      # the later one wins
    c = TestClient(app_mod.app, base_url=LOCAL)
    for status, marked in (("open", False), ("confirmed", True)):
        canned.update(domain=domain(5, status=status, status_changed_at=NOW), pages=[page(1)])
        assert ("is-decided" in c.get("/domain/5").text) is marked
        part = c.get("/review/evidence/5").text
        assert ('<section class="evidence case is-decided" id="evidence"' in part) is marked
        assert "case-verdict--phishing" in part and "mark--high" in part and "mark--live" in part       # all inside it


def test_queue_headings_name_the_tier_only_in_the_default_order(canned):
    """High tier first is the usual order: each tier is a heading over its domains. In another order the tiers are
    mixed, so a high-tier row carries the mark; under a tier filter neither says anything."""
    q = [domain(5), domain(6, "a.info"), domain(7, "b.info", tier="review"), domain(8, "c.info", tier="review")]
    canned.update(queue=q, counts={"n": 4, "high": 2}, domain=q[0])
    c = TestClient(app_mod.app, base_url=LOCAL)

    def rows(query=""):
        t = c.get("/review" + query).text
        body = t[t.index("data-queue>"):t.index("</tbody>")]
        assert body.count('<span class="visually-hidden">high tier, </span>') == sum(d["tier"] == "high" for d in canned["queue"])
        marks = [int(i) for i, row in re.findall(r'<tr data-id="(\d+)">(.*?)</tr>', body, re.S)
                 if '<span class="mark mark--high" aria-hidden="true"></span>' in row]
        order = re.findall(r'<tr class="q-group"><th scope="colgroup" colspan="4">([^<]+)</th></tr>|<tr data-id="(\d+)">', body)
        return [name or int(i) for name, i in order], marks
    tiers = ["High tier", 5, 6, "Review tier", 7, 8]
    assert rows() == (tiers, []) and rows("?brand=commbank&live=yes") == (tiers, [])        # the order is the usual one
    for query in ("?sort=score", "?sort=newest"):
        assert rows(query) == ([5, 6, 7, 8], [5, 6]), query
    canned["queue"] = q[:2]
    for query in ("?tier=high", "?tier=high&sort=newest"):
        assert rows(query) == ([5, 6], []), query
    canned["queue"] = q[2:]
    assert rows() == (["Review tier", 7, 8], []) and rows("?tier=review") == ([7, 8], [])


def test_queue_rows_print_what_is_known(canned):
    """Two lines a row: the hostname with its registered domain apart; then the brand and the age, what came of the page
    in a word, and the score. The tier, the page state and how sure the AI is are in the tooltip and in hidden text.
    What is not known leaves a gap, never "not checked"."""
    blank = dict(tier="review", final_score=None, ai_verdict=None, ai_confidence=None, score=64, live_state="unknown")
    q = [domain(5, first_seen=datetime.now(timezone.utc) - timedelta(hours=8)), domain(6, "anz-update.info", **{**blank, "live_state": "live"}),
         domain(7, "nab-login.top", **{**blank, "brand_id": None, "hostnames": ["nab-login.top"]}), domain(8, "x.info", ai_verdict="error", ai_confidence=0.9),
         domain(9, "y.info", **{**blank, "live_state": "no_dns"}), domain(10, "z.info", **{**blank, "live_state": "blocked", "score": 40}),
         domain(11, "xn--commbnk-login-01k.top", unicode_domain=EVIL, ai_verdict="suspicious", live_state="down", hostnames=[])]
    canned.update(queue=q, counts={"n": len(q), "high": 3}, domain=q[0])
    t = TestClient(app_mod.app, base_url=LOCAL).get("/review").text
    body = t[t.index("data-queue>"):t.index("</tbody>")]
    rows = {int(i): row for i, row in re.findall(r'<tr data-id="(\d+)">(.*?)</tr>', body, re.S)}
    assert list(rows) == [5, 6, 7, 8, 9, 10, 11] and EVIL not in t and "not checked" not in body and "unknown" not in body

    def cells(i, seen=True):
        return [words(x, seen) for x in re.findall(r"<td[^>]*>(.*?)</td>", rows[i], re.S)]

    def tip(i):
        return re.search(r'<a class="q-link dom"[^>]* title="([^"]*)"', rows[i]).group(1)
    assert cells(5) == ["login.commbank-secure.top", "commbank 8h ago", "phishing", "95"]
    assert cells(5, False)[2:] == ["high tier, page live, AI phishing, 97% sure", "Combined score: 95"]
    assert tip(5) == "Combined score 95, high tier, page live, AI phishing, 97% sure"
    assert '<span class="host-sub">login.</span><span class="host-reg">commbank-secure.top</span></a>' in rows[5]
    # no verdict: the page state stands in its place; neither: nothing
    assert [cells(i)[2] for i in (6, 7, 9, 10)] == ["live", "", "no DNS", "blocked"]
    assert cells(6, False)[2:] == ["review tier, page live", "Domain-name score: 64"] and tip(6) == "Domain-name score 64, review tier, page live"
    assert cells(7, False)[2] == "review tier," and tip(7) == "Domain-name score 64, review tier"
    assert "q-brand" not in rows[7] and "host-sub" not in rows[7]
    # a failed check is no verdict, and its certainty is not one either
    assert cells(8)[2] == "check failed" and "90%" not in rows[8]
    assert cells(11)[0] == "xn--commbnk-login-01k.top" + EVIL and '<span class="dom-alt">&lt;img' in rows[11] and cells(11)[2] == "suspicious"
    assert "page down" in tip(11)
    # the weight of the score is its band
    assert [re.search(r'class="q-score (n--\w+)"', rows[i]).group(1) for i in (5, 6, 10)] == ["n--red", "n--amber", "n--muted"]
    # each column has its name, for a screen reader
    head = t[t.index('<table class="data queue">'):t.index("data-queue>")]
    assert '<thead class="visually-hidden">' in head and re.findall(r'<th scope="col">([^<]+)</th>', head) == [
        "Domain", "Brand and age", "Tier, page and AI verdict", "Score"]


def test_domains_page_sort_headers(canned):
    c = TestClient(app_mod.app, base_url=LOCAL)
    t = c.get("/domains?sort=combined&dir=asc&q=x").text
    assert 'aria-sort="ascending"><a class="sort is-sorted" href="?q=x&amp;tier=&amp;status=&amp;brand=&amp;page=1&amp;sort=combined&amp;dir=desc"' in t
    assert '<input type="hidden" name="sort" value="combined"><input type="hidden" name="dir" value="asc">' in t
    assert "Nothing here." in t and "No domain matches." in t


# ---- layout ------------------------------------------------------------------------------------------

def test_review_page_pieces(canned):
    """Three small head numbers that filter, the other filters as selects in a sheet (same field names and ids), two-line
    queue rows with a plain score, and one case: name, sentence, picture beside the facts, lines that open, and a decision
    bar with one ink button."""
    q = [domain(5), domain(6, "anz-update.info", tier="review", final_score=None, score=64, ai_verdict=None)]
    canned.update(queue=q, counts={"n": 2, "high": 1, "live": 1, "ai_phish": 1}, domain=q[0],
                  brands=[{"brand_id": "commbank", "n": 2}], pages=[page(1)])
    t = TestClient(app_mod.app, base_url=LOCAL).get("/review?brand=nab").text
    # the header: the inbox icon, the open count as a chip (its dot is orange while high-tier domains wait)
    start = t.index('<header class="page-head">')
    head = t[start:t.index("</header>", start)]
    assert '<use href="#i-inbox"/>' in head and '<span class="page-count page-count--red">2</span>' in head
    # the three numbers are quick filters: each keeps the other filters and adds its own
    assert '<a class="tab" href="/review?brand=nab&amp;live=yes">Live pages <span class="tab-count stat-val">1</span></a>' in head
    assert 'class="of"' not in head                               # the total is the chip, said once
    assert '<a class="tab" href="/review?tier=high&amp;brand=nab">High tier ' in head
    assert '<a class="tab" href="/review?brand=nab&amp;ai=phishing">AI phishing ' in head
    # ... and the one already on switches itself off again
    t2 = TestClient(app_mod.app, base_url=LOCAL).get("/review?tier=high").text
    assert re.search(r'<a class="tab is-active" href="/review" aria-current="true">High tier .*?<span class="visually-hidden">, filter on</span>', t2)
    # the other filters are selects in one GET form to /review, in a sheet that opens without JS; a brand that is no
    # longer queued stays selectable
    sheet = head[head.index('<details class="filters-menu" data-filters>'):head.index("</details>")]
    form = sheet[sheet.index('<form method="get" action="/review" class="triage-filters"'):sheet.index("</form>")]
    for fid, name in (("qf-tier", "tier"), ("qf-brand", "brand"), ("qf-live", "live"), ("qf-ai", "ai"), ("qf-sort", "sort")):
        assert f'<label class="fpill-l" for="{fid}">' in form and f'id="{fid}" name="{name}"' in form
    assert '<option value="nab" selected>nab (0)</option>' in form and 'href="/review">Clear' in form
    assert '<button type="submit" class="btn btn--sm">Apply</button>' in form
    # a queue row: the score as a plain number in a column of its own, which the widths keep in line
    rows = [" ".join(x.split()) for x in re.findall(r'<tr data-id="\d+">(.*?)</tr>', t, re.S)]
    assert len(rows) == 2 and "ring" not in t[t.index("data-queue>"):t.index("</tbody>")] and "pill--" not in "".join(rows)
    assert rows[0].endswith('<td class="q-score n--red"><span class="visually-hidden">Combined score: </span>95</td>')
    assert rows[1].endswith('<td class="q-score n--amber"><span class="visually-hidden">Domain-name score: </span>64</td>')
    for row in rows:
        assert re.findall(r'<td class="(q-\w+)', row) == ["q-main", "q-who", "q-state", "q-score"]      # a gap, not a shift
    css = re.sub(r"\s+", " ", (STATIC / "triage.css").read_text(encoding="utf-8"))
    assert "table.queue > tbody > tr[data-id] { grid-template-columns: minmax(0, 1fr) auto 24px;" in css
    assert "table.queue > tbody > tr > td.q-main { grid-column: 1 / -1;" in css
    assert "table.queue td.q-score { text-align: right; font-variant-numeric: tabular-nums; }" in css
    # the case: the verdict in words beside its icon, the score with its kind, the exact spelling in monospace with its copy
    pane = t[t.index('<section class="evidence case" id="evidence"'):]
    assert '<use href="#i-danger"/>' in pane and says(pane)[0].startswith("AI verdict: Phishing, 97% sure.") and 'class="gauge' not in pane
    assert ('<dt>Score</dt><dd title="Combined score (domain, page and AI), out of 100"><span class="case-score n--red">95</span> '
            '<span class="muted">combined</span></dd>') in pane
    assert '<span class="dom dom--exact"><span class="host-sub">login.</span><span class="host-reg">commbank-secure.top</span></span>' in pane
    assert 'data-copy="commbank-secure.top"' in pane and 'aria-label="Copy commbank-secure.top"' in pane
    assert ".dom--exact { font-family: var(--mono);" in (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r'<a class="btn btn--quiet btn--sm case-open" href="/domain/5" data-shortcut="o"[^>]*>Domain page<', pane)
    # one ink button; the routine decisions are white, come first and stand apart from it
    assert 'class="btn btn--primary btn--danger btn--confirm" name="status" value="confirmed"' in pane
    assert pane.count("btn--primary") == 1 and t[t.index("<main"):].count("btn--primary") == 1
    assert 'class="btn" name="status" value="false_positive"' in pane and 'class="btn" name="status" value="benign"' in pane
    assert pane.index('value="false_positive"') < pane.index('value="benign"') < pane.index('value="confirmed"')
    assert '<form method="post" action="/domain/5/status" class="decision decision--end"' in pane and 'aria-label="Decision"' in pane
    assert re.search(r'<label class="visually-hidden" for="ev-note-5">Note, saved with the decision</label>\s*'
                     r'<input class="input" type="text" id="ev-note-5" name="note"', pane)
    # the frame names the final URL as text, never as a link
    assert '<p class="case-url"><span class="visually-hidden">Final URL: </span>https://login.commbank-secure.top/</p>' in pane
    # evidence order for a fast yes or no: the name, the sentence, the facts that weigh, the picture, the rest of the facts,
    # the lines that open (up to 12 long names stay folded, so they push nothing away), then the decision, which CSS keeps at
    # the window's edge
    order = [pane.index(x) for x in ('id="ev-title"', 'class="case-sum"', 'class="case-why"', "<dt>Score</dt>", "<dt>Tier</dt>", "<dt>Page</dt>",
                                     "<dt>Brand</dt>", 'class="case-pics"', "<dt>First seen</dt>", "<dt>Blocklist</dt>", "<dt>If confirmed</dt>",
                                     "<h3>Why it scored 95</h3>", "<h3>Hostnames seen</h3>", 'class="decision decision--end"')]
    assert order == sorted(order)
    assert folds(pane)["Hostnames seen"] == "2, in 2 sightings" and re.fullmatch(r"\S+ ago via CT", facts(pane)["First seen"])
    # each fact once: the number of the score is beside the picture and in the line that explains it, nowhere else
    assert list(facts(pane)) == ["Score", "Tier", "Page", "Brand", "First seen", "Blocklist", "If confirmed"]
    case = re.sub(r"<[^>]+>", " ", pane[:pane.index("</section>")])
    assert len(re.findall(r"\b97%", case)) == 1 and len(re.findall(r"\b95\b", case)) == 2
    # the header numbers carry their raw counts and each queue link says which of them its domain is in, so
    # triage.js can keep them right after a decision
    assert 'data-head-stats data-high="1" data-live="1" data-ai="1"' in head
    links = dict(re.findall(r'href="/domain/(\d+)"[^>]*data-flags="([^"]*)"', t))
    assert links == {"5": "high live ai", "6": "live"}


def test_review_page_works_without_javascript(canned):
    """A row opens the domain's own page, the filters are a GET form, the lines and the sheet open by themselves, the
    decisions post; what only works with the script is hidden until it runs."""
    canned.update(queue=[domain(5)], counts={"n": 1, "high": 1}, domain=domain(5), pages=[page(1)])
    t = TestClient(app_mod.app, base_url=LOCAL).get("/review").text
    p = Page(t)
    assert p.find('tr[data-id="5"] a.q-link[href="/domain/5"]') and len(p.find("details.fold summary")) == 2
    assert "Without JavaScript, a domain in the queue opens its own page, where you decide and move to the next one." in t
    main = Page(t[t.index("<main"):t.index("</main>")])
    for node in main.nodes:
        if "js-only" in (node[1].get("class") or "").split():
            assert "hidden" in node[1], node
    assert main.find(".queue-keys[hidden]") and main.find(".exact-copy[hidden]")
    assert not [n for n in main.nodes if n[0] == "button" and n[1].get("type") == "button" and "hidden" not in n[1]]


def test_domain_page_verdict_and_lifecycle(canned, monkeypatch):
    d = domain(5, status="confirmed", status_by="alex@example.org", status_changed_at=NOW, reported_at=NOW,
               takedown_at=None, first_live_at=NOW - timedelta(hours=1))
    canned.update(queue=[], domain=d, pages=[page(1, ai_result={"verdict": "phishing", "confidence": 0.97})])
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    v = t[t.index('<section class="panel verdict"'):t.index('class="decision decision-bar"')]
    assert '<span class="visually-hidden">Combined score: </span><span class="score-tile-n n--red">95</span>' in v
    assert '<h2 class="verdict-line" id="verdict-h">Confirmed phishing</h2>' in v
    life = v[v.index('<ol class="life"'):v.index("</ol>")]
    steps = re.findall(r'<li class="life-step([^"]*)">.*?<span class="life-l">([^<]+)</span>', life)
    assert [s[1] for s in steps] == ["Seen in CT", "Page fetched", "Page live", "AI judged", "Confirmed", "Reported",
                                     "Taken down"]
    assert [("is-done" in s[0]) for s in steps] == [True, True, True, True, True, True, False]
    # one mark: the last step reached, where the domain stands now
    assert [("is-last" in s[0]) for s in steps] == [False, False, False, False, False, True, False]
    assert life.count("<time ") == 6 and "not yet" in life
    # "Page fetched" is the first fetch, not the newest one, so the times run in order
    canned["pages"] = [page(1), page(30)]
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    life = t[t.index('<ol class="life"'):t.index("</ol>", t.index('<ol class="life"'))]
    fetched = re.search(r'<span class="life-l">Page fetched</span><span class="life-t"><time datetime="([^"]+)"', life)
    assert fetched and fetched.group(1) == (NOW - timedelta(minutes=30)).isoformat()
    # a tracked domain has more snapshots than the page loads: the first fetch is older than all of them
    old = NOW - timedelta(days=9)
    orig = app_mod.fetchone

    async def fetchone(sql, params=()):
        return {"at": old, "judged": old + timedelta(hours=1)} if "min(fetched_at)" in sql else await orig(sql, params)
    with monkeypatch.context() as m:
        m.setattr(app_mod, "fetchone", fetchone)
        t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    fetched = re.search(r'<span class="life-l">Page fetched</span><span class="life-t"><time datetime="([^"]+)"', t)
    assert fetched and fetched.group(1) == old.isoformat()
    judged = re.search(r'<span class="life-l">AI judged</span><span class="life-t"><time datetime="([^"]+)"', t)
    assert judged and judged.group(1) == (old + timedelta(hours=1)).isoformat()
    assert '<span class="panel-sub">2 hostnames, 2 sightings</span>' in t
    # a false positive: the pipeline stands at that decision; the official-domain note keeps its icon and words
    canned["domain"] = domain(5, registered_domain="commbank.com.au", status="false_positive", status_changed_at=NOW)
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domain/5").text
    assert 'id="verdict-h">Marked false positive</h2>' in t
    assert re.search(r'<li class="life-step is-done is-last"><span class="life-dot" aria-hidden="true"></span>'
                     r'<span class="life-l">False positive</span>', t)
    assert 'class="btn" name="status" value="open"' in t
    assert re.search(r'value="confirmed" disabled aria-describedby="official-note"', t)


def test_domains_decision_tiles_switch_the_status_filter(canned, monkeypatch):
    seen = []
    orig = app_mod.fetchall

    series_sql = []

    async def fetchall(sql, params=()):
        s = " ".join(sql.split())
        if s.startswith("SELECT status, count(*) AS n,"):
            seen.append((s, tuple(params)))
            return [{"status": "open", "n": 1200, "queued": 0}, {"status": "confirmed", "n": 31, "queued": 0},
                    {"status": "benign", "n": 4, "queued": 0}]
        if s.startswith("SELECT status, ((now()"):
            series_sql.append((s, tuple(params)))
            return [{"status": "confirmed", "age": 0, "n": 3}, {"status": "confirmed", "age": 6, "n": 2},
                    {"status": "confirmed", "age": 13, "n": 1}, {"status": "benign", "age": 2, "n": 2}]
        return await orig(sql, params)
    monkeypatch.setattr(app_mod, "fetchall", fetchall)
    c = TestClient(app_mod.app, base_url=LOCAL)
    t = c.get("/domains?q=nab&status=confirmed&sort=score&dir=asc").text
    # counted under the other filters, never the status one (the totals and the "+N in 14 days" alike)
    assert seen and "status = %s" not in seen[0][0] and "ILIKE" in seen[0][0] and "confirmed" not in seen[0][1]
    assert series_sql and "status = %s" not in series_sql[0][0] and "ILIKE" in series_sql[0][0]
    assert series_sql[0][1] == seen[0][1] and "interval '14 days'" in series_sql[0][0]
    # the queue's share of each decision is counted with the queue's own definition
    assert f"count(*) FILTER (WHERE {app_mod.QUEUE_WHERE}) AS queued" in seen[0][0]
    # the four decisions are number tiles over the list; each one switches the decision filter
    cards = t[t.index('<nav class="dom-kpis"'):t.index("</nav>", t.index('<nav class="dom-kpis"'))]
    assert cards.count('<a class="kcard ') == 4
    tiles = dict(re.findall(r'<span class="kcard-l">([^<]+)</span>.*?<span class="kcard-val">([^<]+)</span>', cards, re.S))
    assert tiles == {"Open": "1,200", "Confirmed phishing": "31", "False positive": "0", "Benign or parked": "4"}
    # the active tile is marked, says how to clear it, and its link clears it
    assert '<a class="kcard kcard--accent is-active" href="?q=nab&amp;tier=&amp;status=&amp;' \
           'brand=&amp;page=1&amp;sort=score&amp;dir=asc"' in cards
    assert '<span class="kcard-desc">Filter on. Select again to show every decision.</span>' in cards
    assert cards.count("is-active") == 1
    assert 'href="?q=nab&amp;tier=&amp;status=benign&amp;brand=&amp;page=1&amp;sort=score&amp;dir=asc"' in cards
    # the note under each number sums the 14 days (confirmed 3 + 2 + 1, false positive none, benign 2); no chart
    assert re.findall(r'<span class="kcard-note">([^<]+)</span>', cards) == [
        "none in the queue", "+6 in 14 days", "+0 in 14 days", "+2 in 14 days"]
    assert "<svg" not in cards and 'class="of"' not in cards
    # filters: a search pill and filter pills in the same GET form (field names and ids kept)
    form = t[t.index('class="filterbar domains-filters"'):]
    form = form[:form.index("</form>")]
    assert 'id="df-q" name="q" value="nab"' in form and 'data-search' in form
    for fid, name in (("df-tier", "tier"), ("df-status", "status"), ("df-brand", "brand")):
        assert f'id="{fid}" name="{name}"' in form
    assert '<option value="confirmed" selected>' in form


def test_domains_open_card_names_the_review_queue_share(canned, monkeypatch):
    """Open counts every tier (watch included), so it is larger than the queue's number on /review, the sidebar and
    the overview: its caption says it counts every tier and its note names the queue's share, as plain text inside
    the tile's link (no nested link)."""
    orig = app_mod.fetchall
    rows = {"open": [{"status": "open", "n": 7872, "queued": 2124}, {"status": "confirmed", "n": 4, "queued": 0}]}

    async def fetchall(sql, params=()):
        s = " ".join(sql.split())
        if s.startswith("SELECT status, count(*) AS n,"):
            return rows["open"]
        if s.startswith("SELECT status, ((now()"):
            return [{"status": "open", "age": a, "n": 500 + a} for a in range(14)]
        return await orig(sql, params)
    monkeypatch.setattr(app_mod, "fetchall", fetchall)
    c = TestClient(app_mod.app, base_url=LOCAL)

    def open_card(path):
        t = c.get(path).text
        cards = t[t.index('<nav class="dom-kpis"'):t.index("</nav>", t.index('<nav class="dom-kpis"'))]
        start = cards.index('<a class="kcard ')
        return cards[start:cards.index("</a>", start) + 4]
    card = open_card("/domains")
    assert '<span class="kcard-desc">Undecided, every tier</span>' in card
    assert '<span class="kcard-val">7,872</span>' in card
    assert '<span class="kcard-l">Open</span>' in card
    assert '<span class="kcard-note">2,124 in the queue</span>' in card
    assert card.count("<a ") == 1 and card.count("</a>") == 1                     # the note is text, not a link
    # under a tier filter the caption names that tier; watch tier never enters the queue
    rows["open"] = [{"status": "open", "n": 5700, "queued": 0}]
    card = open_card("/domains?tier=watch")
    assert '<span class="kcard-desc">Undecided, watch tier</span>' in card
    assert '<span class="kcard-note">none in the queue</span>' in card and "2,124" not in card
    # an unknown tier filters nothing, so the caption stays "every tier"
    assert "Undecided, every tier" in open_card("/domains?tier=bogus")


def test_domains_rows_carry_every_fact_once(canned, monkeypatch):
    """One strip a row: each score carries its name for the phone cards (which have no column heads), an undecided
    domain says open in plain words, a decided one carries its decision pill and is marked so its card shows it on a
    phone too."""
    rows = [domain(5, tier="review"), domain(6, "anz-update.info", status="benign", final_score=None, live_state="unknown",
                                             ai_verdict=None, unicode_domain=EVIL)]
    orig = app_mod.fetchall

    async def fetchall(sql, params=()):
        s = " ".join(sql.split())
        return rows if s.startswith("SELECT * FROM domains") or " LIMIT " in s and "FROM domains" in s else await orig(sql, params)
    monkeypatch.setattr(app_mod, "fetchall", fetchall)
    t = TestClient(app_mod.app, base_url=LOCAL).get("/domains").text
    body = t[t.index("<tbody data-rows>"):t.index("</tbody>")]
    assert EVIL not in t
    first, second = re.findall(r"<tr data-id=.*?</tr>", body, re.S)
    assert first.startswith('<tr data-id="5">') and '<span class="muted" title="Review decision">open</span>' in first
    # two scores never read as "81 / 95": beside a combined score the name score says what it is, in words you can see
    assert ('<td class="num c-score c-score--2nd"><span class="c-l">name<span class="visually-hidden"> score</span> </span>81</td>'
            in first)
    assert '<span class="c-l visually-hidden">combined score </span><span class="n--red">95</span>' in first
    assert '<td class="num c-score"><span class="c-l visually-hidden">name<span' in second         # alone in the corner
    css = re.sub(r"\s+", " ", (STATIC / "triage.css").read_text(encoding="utf-8"))
    assert ".c-l { display: none; }" in css and "table.data.domains .c-l { display: inline; }" in css and '"/ "' not in css
    assert "AI phishing" in first and "live</span>" in first
    assert second.startswith('<tr data-id="6" class="is-decided">') and 'title="Not computed yet">-</span>' in second
    assert "benign" in second[second.index('class="c-status"'):] and '<td class="signals"></td>' in second

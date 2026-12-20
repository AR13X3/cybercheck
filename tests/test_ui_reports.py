"""The /reports pages' presentation layer (lookalikelog/web/pages_reports.py helpers, reports_* templates,
static/reports.css and reports.js). Network and database are mocked: the dashboard fixtures come from
tests/test_reporting.py (FakeDB). The routes' business rules are tested there, not here."""
from __future__ import annotations

import re
from datetime import timedelta
from types import SimpleNamespace

import pytest

from lookalikelog.web import pages_reports as w
from test_reporting import (NOW, ROOT, SMTP_ENV, cfg, fake, fake_smtp, offline, rid, run, web)  # noqa: F401

TEMPLATES = ROOT / "lookalikelog" / "web" / "templates"
STATIC = ROOT / "lookalikelog" / "web" / "static"
REPORT_TEMPLATES = ("reports_index.html", "reports_detail.html", "reports_macros.html")


def row(**kw) -> dict:
    """A view() row as the templates get it."""
    r = {"id": 5, "domain_id": 1, "channel": "registrar_abuse", "kind": "email", "status": "pending_review",
         "auto": False, "registered_domain": "commbank-login.top", "domain_status": "confirmed",
         "payload": {"to": "abuse@registrar.example", "subject": "S", "body": "B"}, "error": None,
         "takedown_at": None, "next_attempt_at": None, "attempts": 0}
    r.update(kw)
    return w.view(r)


SMTP = SimpleNamespace(smtp=object(), mode="review")
NO_SMTP = SimpleNamespace(smtp=None, mode="review")
OFF = SimpleNamespace(smtp=object(), mode="off")


# ---- next_step ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kw, conf, action, tone, title", [
    ({}, SMTP, "approve", "amber", "Approve and send"),
    ({}, NO_SMTP, "mailto", "amber", "Send it from your mail client"),
    ({}, OFF, "mailto", "amber", "Send it from your mail client"),
    ({"payload": {"to": "", "subject": "S", "body": "B"}}, SMTP, "save", "amber", "Add the abuse address"),
    ({"payload": {"to": "abuse@commbank-login.top", "subject": "S", "body": "B"}}, SMTP, "save", "amber",
     "Add the abuse address"),                                         # on the reported domain: withheld
    ({"status": "failed", "error": "SMTP 550"}, SMTP, "approve", "red", "Fix it and approve again"),
    ({"domain_status": "open"}, SMTP, "domain", "amber", "Confirm the domain first"),
    ({"domain_status": "false_positive"}, SMTP, "reject", "muted", "Close this report"),
    ({"domain_status": "benign", "kind": "manual", "channel": "scamwatch"}, SMTP, "reject", "muted",
     "Close this report"),
    ({"kind": "manual", "channel": "scamwatch", "payload": {"fields": []}}, SMTP, "done", "amber",
     "File the web form"),
    ({"kind": "api", "channel": "netcraft", "status": "failed", "error": "HTTP 500"}, SMTP, "retry", "red",
     "Sending failed"),
    ({"kind": "api", "channel": "netcraft", "status": "failed", "domain_status": "open"}, SMTP, "domain", "amber",
     "Confirm the domain first"),
    ({"kind": "api", "channel": "netcraft", "status": "skipped", "error": "test"}, SMTP, "retry", "amber",
     "Skipped"),
    ({"kind": "manual", "channel": "scamwatch", "status": "skipped", "payload": {}}, SMTP, None, "muted",
     "Skipped"),
    ({"status": "approved"}, SMTP, None, "teal", "Queued for sending"),
    ({"status": "sending"}, SMTP, None, "teal", "Sending now"),
    ({"status": "sent"}, SMTP, None, "green", "Sent"),
    ({"status": "sent", "takedown_at": NOW}, SMTP, None, "green", "Taken down"),
    ({"status": "rejected"}, SMTP, None, "muted", "Rejected"),
    # the site is already down: a draft or web form waiting for the reviewer is closed, whatever else it lacks
    ({"takedown_at": NOW}, SMTP, "reject", "green", "Close this report"),
    ({"takedown_at": NOW, "payload": {"to": "", "subject": "S", "body": "B"}}, NO_SMTP, "reject", "green",
     "Close this report"),
    ({"takedown_at": NOW, "status": "failed", "error": "SMTP 550"}, SMTP, "reject", "green", "Close this report"),
    ({"takedown_at": NOW, "kind": "manual", "channel": "scamwatch", "payload": {"fields": []}}, SMTP, "reject",
     "green", "Close this report"),
    ({"takedown_at": NOW, "kind": "api", "channel": "netcraft", "status": "failed", "error": "HTTP 500"}, SMTP,
     "retry", "red", "Sending failed"),                                  # API reports keep Retry / Reject
])
def test_next_step(kw, conf, action, tone, title):
    s = w.next_step(row(**kw), conf)
    assert (s["action"], s["tone"], s["title"]) == (action, tone, title)
    assert s["glyph"] in "●✓▲■○" and s["text"].endswith(".")
    # only closing a report for a site that is gone prefills the reject form's reason
    assert s["reason"] == (w.SITE_DOWN_REASON if kw.get("takedown_at") and action == "reject" else "")


def test_next_step_text_says_why():
    assert "SMTP 550" in w.next_step(row(status="failed", error="SMTP 550\nmailbox"), SMTP)["text"]
    assert "\n" not in w.next_step(row(status="failed", error="SMTP 550\nmailbox"), SMTP)["text"]
    assert "Reporting is off" in w.next_step(row(), OFF)["text"]
    assert "SMTP is not configured" in w.next_step(row(), NO_SMTP)["text"]
    assert "false positive" in w.next_step(row(domain_status="false_positive"), SMTP)["text"]


# ---- evidence_view ------------------------------------------------------------------------------------------

def test_evidence_from_email_facts():
    facts = {"urls": [f"https://x{i}.commbank-login.top/" for i in range(7)], "asks_for": ["a password"],
             "registrar": "Example\nRegistrar", "as_name": "EXAMPLE-HOST", "ip_country": "NL",
             "ips": ["203.0.113.7"], "page_seen": "2026-11-16 03:04 UTC", "page_profile": "mobile",
             "egress_country": "AU", "brand": "Commonwealth Bank", "form_posts_elsewhere": True, "screenshot": True}
    r = row(payload={"to": "a@b.example", "facts": facts, "page_id": 10, "attach_screenshot": True})
    ev = w.evidence_view(r)
    assert ev["urls"] == facts["urls"][:5] and ev["more_urls"] == 2
    assert ev["asks_for"] == ["a password"] and ev["form_posts_elsewhere"] is True
    assert ev["registrar"] == "Example Registrar" and ev["hosting"] == "EXAMPLE-HOST (NL)"
    assert ev["page_id"] == 10 and ev["egress_country"] == "AU" and ev["brand"] == "Commonwealth Bank"


def test_evidence_from_api_and_manual_payloads():
    api = row(kind="api", channel="netcraft", payload={"urls": ["https://a.top/", 7, None], "brand": "CommBank"})
    ev = w.evidence_view(api)
    assert ev["urls"] == ["https://a.top/"] and ev["brand"] == "CommBank" and ev["page_id"] is None
    manual = row(kind="manual", channel="microsoft_smartscreen", payload={"page_id": "10", "screenshot": True, "fields": [
        {"label": "URLs (one per line)", "value": "https://a.top/\n\nhttps://b.top/x"},
        {"label": "Threat type", "value": "Phishing"}]})
    ev = w.evidence_view(manual)
    assert ev["urls"] == ["https://a.top/", "https://b.top/x"] and ev["page_id"] is None   # page_id not an int
    bare = w.evidence_view(row(payload={}, as_name=None, ip_country=None, registrar=None))
    assert bare["urls"] == [] and bare["hosting"] == "" and bare["registrar"] == ""


def test_evidence_names_the_country_once_and_the_brand_by_name(monkeypatch):
    # the AS name often ends with its country already: "(US)" after "..., LLC, US" says it twice
    ev = w.evidence_view(row(payload={"facts": {"as_name": "AS-VULTR - The Constant Company, LLC, US",
                                                "ip_country": "US"}}))
    assert ev["hosting"] == "AS-VULTR - The Constant Company, LLC, US"
    assert w.evidence_view(row(payload={"facts": {"as_name": "EXAMPLE-HOST, NL", "ip_country": "US"}}))[
        "hosting"] == "EXAMPLE-HOST, NL (US)"
    # without a brand in the facts, the watchlist's display name stands in for the raw brand id
    from lookalikelog import scoring
    brand = next(iter(scoring.default_watchlist().brands.values()))
    assert w.evidence_view(row(payload={}, brand_id=brand.id))["brand"] == brand.name
    assert w.brand_name("no_such_brand") == "no_such_brand" and w.brand_name(None) == ""

    def broken():
        raise RuntimeError("watchlist unavailable")
    monkeypatch.setattr(scoring, "default_watchlist", broken)
    assert w.brand_name(brand.id) == brand.id                                # a label never breaks the page


def test_until_text_and_counts():
    assert w.until_text(None) == "now" and w.until_text(NOW - timedelta(minutes=5), NOW) == "now"
    assert w.until_text(NOW + timedelta(seconds=30), NOW) == "in 30s"
    assert w.until_text(NOW + timedelta(minutes=5), NOW) == "in 5m"
    assert w.until_text(NOW + timedelta(hours=3), NOW) == "in 3h"
    assert w.until_text(NOW.replace(tzinfo=None) + timedelta(days=2), NOW) == "in 2d"
    n = w.queue_counts({"drafts": 2, "manual": 3, "failed": 1, "queued": None}, {"closed": [{}, {}]}, [{}])
    assert n["todo"] == 7 and n["queued"] == 0 and n["closed"] == 2 and n["unreported"] == 1


def test_every_message_has_a_tone():
    assert set(w.MESSAGES) == set(w.MESSAGE_TONES)
    assert set(w.MESSAGE_TONES.values()) <= {"ok", "info", "warn", "error"}


def test_live_sites_come_first_and_forms_group_by_domain():
    rows = [{"id": 1, "registered_domain": "a.top", "takedown_at": NOW}, {"id": 2, "registered_domain": "b.top"},
            {"id": 3, "registered_domain": "a.top", "takedown_at": NOW}, {"id": 4, "registered_domain": "c.top"},
            {"id": 5, "registered_domain": "b.top"}]
    assert [r["id"] for r in w.live_first(rows)] == [2, 4, 5, 1, 3]                  # stable inside each part
    groups = w.manual_groups(rows)
    assert [(d, [r["id"] for r in items]) for d, items in groups] == [("b.top", [2, 5]), ("c.top", [4]),
                                                                       ("a.top", [1, 3])]


def _conf(**kw):
    base = dict(smtp=object(), mode="review", reporter_email="r@x.example", rate_per_hour=10)
    base.update(kw)
    return SimpleNamespace(**base)


def test_setup_issues_name_only_what_changes_the_work():
    ok = SimpleNamespace(ok=True)
    assert w.setup_issues(_conf(), ok, 0, {}, {}) == []
    got = w.setup_issues(_conf(smtp=None, reporter_email=""), ok, 0, {}, {})
    assert [i["tone"] for i in got] == ["amber", "muted"]
    assert "REPORTER_EMAIL is not set" in got[0]["text"] and "Netcraft" in got[0]["text"]
    assert "SMTP is off" in got[1]["text"] and "mail client" in got[1]["text"]
    # automatic mode sends without a reviewer, so the queue says so even when nothing is wrong
    auto = w.setup_issues(_conf(mode="auto"), ok, 0, {}, {})
    assert [i["tone"] for i in auto] == ["muted"] and "reported without you" in auto[0]["text"]
    # worst first: a failed worker run leads; limits, pauses and mode follow
    got = w.setup_issues(_conf(mode="off"), ok, 10, {"Netcraft": NOW}, {"last_run": NOW, "ok": False})
    assert got[0]["tone"] == "red" and "failed" in got[0]["text"]
    texts = " ".join(i["text"] for i in got)
    assert "reporting is off" in texts and "10 of 10" in texts and "1 channel paused" in texts
    assert "sandbox" in w.setup_issues(_conf(mode="auto"), SimpleNamespace(ok=False), 0, {}, {})[0]["text"]
    assert "limit is 0" in w.setup_issues(_conf(rate_per_hour=0), ok, 0, {}, {})[0]["text"]


def test_history_tells_the_story_oldest_first():
    r = row(status="sent", kind="api", channel="netcraft", sent_via="api", created_at=NOW - timedelta(hours=3),
            sent_at=NOW - timedelta(hours=1), takedown_at=NOW, reviewed_by="rev@example.org",
            reviewed_at=NOW - timedelta(hours=2), payload={"created_by": "worker", "trigger": "confirmed",
                                                          "edited_at": (NOW - timedelta(minutes=150)).isoformat(),
                                                          "edited_by": "rev@example.org"})
    attempts = [{"at": NOW - timedelta(minutes=70), "via": "api", "ok": True, "http_status": 200, "error": None},
                {"at": NOW - timedelta(minutes=90), "via": "api", "ok": False, "http_status": 500, "error": "boom\nx"}]
    h = w.history(r, attempts)
    assert [e["title"] for e in h] == ["Created", "Draft edited", "Approved for sending", "Delivery attempt",
                                       "Delivery attempt", "Sent", "Site taken down"]
    assert h[0]["detail"] == "by worker, trigger confirmed" and h[2]["detail"] == "by rev@example.org"
    assert (h[3]["result"], h[3]["tone"], h[3]["detail"]) == ("failed", "red", "via API, HTTP 500, boom x")
    assert (h[4]["result"], h[4]["tone"]) == ("ok", "green") and h[5]["detail"] == "via API"
    manual = w.history(row(kind="manual", channel="scamwatch", status="sent", sent_via="manual", sent_by="rev",
                           sent_at=NOW, reviewed_by="rev", reviewed_at=NOW, created_at=NOW - timedelta(days=1),
                           payload={}), [])
    assert [e["title"] for e in manual] == ["Created", "Marked as done"] and manual[1]["detail"] == "by rev"
    rejected = w.history(row(status="rejected", error="rejected by rev: wrong host", reviewed_by="rev",
                             reviewed_at=NOW, created_at=None), [])
    assert [e["title"] for e in rejected] == ["Rejected", "Created"]          # no time sorts last
    assert rejected[0]["detail"] == "rejected by rev: wrong host"


# ---- templates and static files -------------------------------------------------------------------------

def test_report_templates_follow_the_csp_rules():
    for name in REPORT_TEMPLATES:
        src = re.sub(r"\{#.*?#\}", "", (TEMPLATES / name).read_text(encoding="utf-8"), flags=re.S)
        assert "style=" not in src and "<style" not in src, name
        assert not re.search(r"<script(?![^>]*\bsrc=)", src), name          # page script is a file
        assert not re.search(r"\son[a-z]+\s*=", src), name
        assert not re.search(r"\|\s*safe\b", src) and "Markup" not in src and "autoescape false" not in src, name


def test_static_files_use_no_unsafe_dom_apis():
    js = re.sub(r"/\*.*?\*/", "", (STATIC / "reports.js").read_text(encoding="utf-8"), flags=re.S)
    assert "innerHTML" not in js and "eval(" not in js and "document.write" not in js and "http" not in js
    css = (STATIC / "reports.css").read_text(encoding="utf-8")
    assert "url(" not in css and "@import" not in css
    # colours are app.css tokens only: no colour written out here, and none of the tokens that were retired with
    # the black and white look
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(|gradient\(|backdrop-filter", css)
    used = set(re.findall(r"var\((--[\w-]+)", css))
    app = (STATIC / "app.css").read_text(encoding="utf-8")
    assert used and all(re.search(rf"{t}\s*:", app) for t in used), used
    for old in ("--white", "--flame", "--peach", "--glass", "--stroke", "--rim", "--glow", "--panel", "--teal-line",
                "--accent-hi", "--accent-deep", "--accent-soft", "--on-accent", "--sans", "--blur", "--bg-deep", "--fs-36",
                "--fs-48"):
        assert old not in css, old


def test_orange_is_a_dot_not_a_fill_or_a_button():
    css = re.sub(r"/\*.*?\*/", "", (STATIC / "reports.css").read_text(encoding="utf-8"), flags=re.S)
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if "var(--accent)" in body:
            # a small dot (always a ::before), a small icon, or the 2 px edge of the row a link points at
            dot = all("::before" in x for x in sel.split(","))
            assert dot or "rq-fact-ico" in sel or "inset 2px 0 0 var(--accent)" in body, sel
            assert not re.search(r"(?<!-)\bborder[^;]*var\(--accent\)", body), sel


# ---- rendered pages (FakeDB) --------------------------------------------------------------------------

def test_index_groups_the_queue_by_what_to_do(web):
    f = web.db
    t = web.get("/reports").text
    assert 'href="/static/reports.css?v=' in t and 'src="/static/reports.js?v=' in t
    for tab in ("#todo", "#sending", "#done", "#closed", "#setup"):
        assert f'href="{tab}"' in t
    assert t.index('id="drafts"') < t.index('id="forms"') < t.index('id="failed"') < t.index('id="queued"')
    reg = rid(f, "registrar_abuse")
    item = t[t.index(f'id="r{reg}"'):]
    item = item[:item.index("</details>")]
    # closed, one line says all of it: domain, recipient, channel, the next step and the age, the action at the end
    assert re.search(r'<details class="rq-item" id="r%d" data-rq-row>\s*<summary class="rq-sum">' % reg, t)
    line = item[:item.index("</summary>")]
    assert "commbank-login.top" in line and "Registrar abuse" in line
    assert re.search(r'<span class="rq-s-age"><span class="visually-hidden">created </span><time', line)
    # a long address breaks before its @, not in the middle of its domain
    assert '<span class="rq-s-to"><span class="visually-hidden">to </span>abuse<wbr>@registrar.example</span>' in line
    # the usual step (send it) is what the list is for: the line does not say it, the open draft's ink button does
    assert "rq-s-step" not in line and "Send it from your mail client" not in line
    assert '<span class="rq-s-chan" title="Registrar abuse contact">Registrar abuse contact</span>' in line
    assert re.search(r'<span class="rq-go" aria-hidden="true"><span class="rq-go-l">Review</span>', line)
    assert "<a " not in line and "<button" not in line                     # the strip itself is the control
    # the evidence sits beside the draft: screenshot, reported URL as text, the domain page to check against
    ev = item[item.index('class="rq-ev"'):]
    assert 'src="/screenshot/10"' in ev and '<span class="url">https://' in ev and 'href="/domain/1"' in ev
    assert 'href="https://' not in ev
    assert re.search(r'class="btn btn--danger"[^>]*>Reject draft<', item)  # white with a dot, never the ink one
    assert item.count("btn--primary") == 1                                 # one ink button: the next step
    assert "site already down" not in item                                 # the site is live
    f.domains[1]["takedown_at"] = NOW
    t2 = web.get("/reports").text
    item2 = t2[t2.index(f'id="r{reg}"'):]
    assert "site already down" in item2[:item2.index("</summary>")]
    # the queue item's next step is to close it, and its reject form carries the reason
    assert '<span class="rq-step">Close it: site already down</span>' in item2[:item2.index("</summary>")]
    assert f'id="note{reg}" name="note"' in item2 and f'value="{w.SITE_DOWN_REASON}"' in item2
    d = web.get(f"/reports/{reg}").text
    nxt = d[d.index('class="rq-next'):d.index('class="grid-aside')]
    assert "The site was already taken down" in nxt and "To send it anyway, use the draft below." in nxt
    assert "Nothing needs sending any more." in nxt and "edit it only if you still want to send it" in d
    # the detail page's next step closes it through the Draft panel's own reject form (same route, same fields,
    # the reason prefilled); it asks first and is a white button with a dot, not the ink one; so is Save draft
    assert "Close this report" in nxt and "btn--primary" not in nxt and "Save draft" not in nxt
    assert re.search(r'<button type="submit" form="reject-%d" class="btn btn--danger" data-shortcut="a"[^>]*'
                     r'data-confirm="Close this report\?"[^>]*>Close report<kbd' % reg, nxt)
    rej = d[d.index(f'id="reject-{reg}"') - 80:]
    rej = rej[:rej.index("</form>")]
    assert f'<form method="post" action="/reports/{reg}/reject" class="rq-reject" id="reject-{reg}">' in rej
    assert 'name="back" value="detail"' in rej and f'name="note" maxlength="300"' in rej
    assert f'value="{w.SITE_DOWN_REASON}"' in rej
    form = d[d.index(f'id="draft-{reg}"'):]
    form = form[:form.index("</form>")]
    assert re.search(r'<button type="submit" class="btn"\s+data-shortcut="s"[^>]*>Save draft<kbd', form)
    assert 'class="btn btn--primary" href="mailto:abuse@registrar.example?subject=' in item
    assert 'formaction="/reports/%d/sent"' % reg in item and "Reject draft" in item
    # Enter in a field never approves or marks anything
    assert re.search(r'<form method="post" action="/reports/%d/save"[^>]*>\s*<button type="submit" disabled hidden'
                     % reg, item)
    sw = rid(f, "scamwatch")
    item = t[t.index(f'id="r{sw}"'):]
    item = item[:item.index("</details>")]
    assert 'href="https://forms.scamwatch.gov.au/report-a-scamwebsite/" target="_blank" rel="noopener noreferrer"' in item
    assert f'data-copy-target="#f{sw}-1"' in item and f'data-copy-target="#f{sw}-2"' in item
    assert f'data-rq-copy-all="r{sw}"' in item and "Paste each field, in order" in item and "Mark as done" in item
    assert "Never add anything personal: some forms share the text" in item
    # the numbers: one row of small tiles, at most one of them marked; the title repeats none of them
    assert "<h1>Reports</h1>" in t
    tiles = t[t.index('class="kcards rq-kpis"'):t.index('class="rq-notice"')]
    assert re.findall(r'kcard-l">([^<]+)<', tiles) == ["Email drafts", "Web forms", "Failed sends", "Sent, 24 h",
                                                            "Domains reported"]
    assert tiles.count("kcard--hl") == 1 and 'href="#drafts"' in tiles and ">3<" in tiles
    assert '<use href="#i-send"/>' in t[:t.index("<h1>")].split('class="page-head"')[1]
    # setup is one calm line that links to the Setup tab, before the tabs; the facts live on that tab
    notice = t[t.index('class="rq-notice'):t.index('aria-label="Report queue"')]
    assert "SMTP is off, so you send email drafts from your mail client" in notice and 'href="#setup"' in notice
    setup = t[t.index('id="setup"'):]
    assert "SMTP for approved emails: off" in setup and "Rate limit: 0 of 10 sends" in setup and "Mode: " in setup


def test_index_with_smtp_offers_approve_first(web):
    web.state.cfg = cfg(SMTP_ENV, data_dir=web.state.cfg.data_dir)
    f = web.db
    t = web.get("/reports").text
    reg = rid(f, "registrar_abuse")
    item = t[t.index(f'id="r{reg}"'):]
    item = item[:item.index("</details>")]
    assert re.search(r'<button type="submit" class="btn btn--primary"\s+formaction="/reports/%d/approve"' % reg, item)
    assert 'data-confirm="Queue this email for sending?"' in item
    assert item.index("Approve and send (SMTP)") < item.index("Open in my mail client") < item.index("Save draft")


def test_index_empty_states(fake, monkeypatch, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from lookalikelog.web.common import templates
    fake()
    monkeypatch.setattr(w, "load_config", lambda: cfg(data_dir=tmp_path))
    app = FastAPI()
    w.register(app, templates, [])
    t = TestClient(app, base_url="http://127.0.0.1:8430").get("/reports").text
    assert "Nothing waits for you." in t and "No email drafts waiting." in t and "No web forms waiting." in t
    assert 'href="/review">Open the review queue' in t and "No failures." in t and "Nothing sent yet." in t
    assert "Confirmed, not reported yet" not in t


def test_detail_shows_the_next_step_as_the_primary_button(web):
    web.state.cfg = cfg(SMTP_ENV, data_dir=web.state.cfg.data_dir)
    f = web.db
    reg = rid(f, "registrar_abuse")
    t = web.get(f"/reports/{reg}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Approve and send" in nxt and f'form="draft-{reg}" formaction="/reports/{reg}/approve"' in nxt
    assert 'data-shortcut="a"' in nxt
    # the form keeps its fields and the secondary actions, but not a second approve button
    form = t[t.index(f'id="draft-{reg}"'):]
    form = form[:form.index("</form>")]
    for name in ('name="to"', 'name="subject"', 'name="body"', 'name="back" value="detail"', "Save draft",
                 "Mark as sent", "Open in my mail client"):
        assert name in form, name
    assert "/approve" not in form
    # the disabled default button comes before the next-step button, so Enter in a field does nothing
    assert t.index(f'form="draft-{reg}" disabled hidden') < t.index('class="rq-next')
    assert "Evidence" in t and "History" in t and "Attempts" in t and "Stored data" in t


def test_mark_as_sent_waits_for_an_address(web):
    f = web.db
    reg = rid(f, "registrar_abuse")
    f.reports[reg]["payload"]["to"] = ""
    t = web.get(f"/reports/{reg}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Add the abuse address" in nxt and "Save draft" in nxt
    form = t[t.index(f'id="draft-{reg}"'):]
    form = form[:form.index("</form>")]
    # the button stays in the markup (same POST, asks first); reports.css hides it, and the row it would sit in
    # alone, while To shows its placeholder (empty), so it needs no JS; a hint says why
    assert re.search(r'<button type="submit" class="btn rq-mark-sent" formaction="/reports/%d/sent" '
                     r'data-confirm="Mark this email as sent\?"[^>]*data-shortcut="m"[^>]*>Mark as sent<kbd' % reg, form)
    assert re.search(r'<input class="input rq-to"[^>]*name="to" value=""[^>]*placeholder="[^"]+"', form)
    assert "Mark as sent appears once To has an address." in form
    css = (STATIC / "reports.css").read_text(encoding="utf-8")
    assert ".rq-draft:has(.rq-to:placeholder-shown) .rq-mark-sent { display: none; }" in css
    assert ".rq-draft:has(.rq-to:placeholder-shown) .rq-actions:not(:has(> :not(.rq-mark-sent))) { display: none; }" in css
    # with an address it is an ordinary white button beside the others (no key m on the queue)
    f.reports[reg]["payload"]["to"] = "abuse@registrar.example"
    q = web.get("/reports").text
    item = q[q.index(f'id="r{reg}"'):]
    item = item[:item.index("</details>")]
    assert re.search(r'<button type="submit" class="btn rq-mark-sent" formaction="/reports/%d/sent" '
                     r'data-confirm="Mark this email as sent\?"[^>]*>Mark as sent</button>' % reg, item)
    assert "Mark as sent appears once" not in item                      # the mail link exists: no hint


def test_standalone_links_are_touch_targets():
    css = (STATIC / "reports.css").read_text(encoding="utf-8")
    touch = css[css.index("@media (max-width: 899.98px), (pointer: coarse) {"):]
    touch = touch[:touch.index("\n}\n")]
    assert re.search(r"\.rq-open, \.rq-ev-links a, \.rq-notice-more \{[^}]*min-height: 40px; \}", touch)
    # a domain in a table row or a fact: 18 px of text plus 13 px above and below to press (the first row of a table
    # loses a few at the edge of its box), without moving any line
    assert re.search(r"\.rq-kv dd > a::after, \.rq-table td\.card-title > \.dom::after \{ content: \"\"; position: absolute; "
                     r"inset: -13px 0; \}", touch)
    assert re.search(r"\.rq-kv dd > a, \.rq-table td\.card-title > \.dom \{ display: inline-block; position: relative;[^}]*\}", touch)
    assert "min-height: 0" not in css                                   # nothing takes the 40 px away again
    # the strips and the folded lines are controls too: the whole line is the target
    assert re.search(r"\.rq-sum, \.rq-rest-sum, \.rq-disclose > summary \{ min-height: 4[0-9]px; \}", touch)


def test_detail_manual_and_api_reports(web):
    f = web.db
    sw = rid(f, "scamwatch")
    t = web.get(f"/reports/{sw}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Mark as done" in nxt and 'action="/reports/%d/sent"' % sw in nxt and "Open the official form" in nxt
    assert 'name="back" value="detail"' in nxt
    body = t[t.index('class="grid-aside'):]
    # the ink button is the next-step box's alone; the numbered steps still end with step 3, a white
    # "Mark as done" (the same POST, no second key a) so the action is at hand after the last field
    work = body[:body.index('id="p-evidence-h"')]
    assert "btn--primary" not in work and 'data-shortcut="a"' not in work
    done = work[work.index('class="rq-st rq-done"'):]
    assert re.search(r'<form method="post" action="/reports/%d/sent" class="inline">\s*'
                     r'<input type="hidden" name="back" value="detail">\s*<button type="submit" class="btn"' % sw, done)
    assert "Not applicable" in body and f'data-copy-target="#f{sw}-1"' in body
    assert 'src="/screenshot/10"' in body and f'href="/reports/{sw}/screenshot.jpg" download' in body
    nc = rid(f, "netcraft")
    t = web.get(f"/reports/{nc}").text
    assert "Queued for sending" in t and "Send now" in t and "Cancel" in t
    assert 'data-confirm-ok="Stop sending"' in t and 'data-confirm-ok="Cancel"' not in t     # the dialog has its own Cancel
    # a failed API report: Retry is the step, shown once (the ink button with key a), beside Reject
    f.reports[nc].update(status="failed", error="HTTP 500", attempts=3)
    t = web.get(f"/reports/{nc}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Sending failed" in nxt and nxt.count(">Retry<") == 1 and nxt.count(f'action="/reports/{nc}/retry"') == 1
    assert 'class="btn btn--primary" data-shortcut="a"' in nxt and ">Reject</button>" in nxt
    f.reports[nc].update(status="sent", sent_at=NOW, sent_via="api", external_id="uuid-1", error=None)
    t = web.get(f"/reports/{nc}").text
    assert "Nothing to do" in t and "uuid-1" in t and "Send now" not in t


def test_detail_escapes_page_derived_text(web):
    f = web.db
    sw = rid(f, "scamwatch")
    f.reports[sw]["payload"]["fields"][0]["value"] = 'https://x.top/"><img src=x onerror=alert(1)>'
    f.reports[sw]["error"] = "<b>boom</b>"
    t = web.get(f"/reports/{sw}").text
    assert "<img src=x" not in t and "&lt;img src=x onerror=alert(1)&gt;" in t
    assert "<b>boom</b>" not in t
    assert 'href="https://x.top' not in t                               # reported URLs are text, never links


def test_flash_tone(web):
    assert 'class="flash flash--error"' in web.get("/reports?msg=bad_to").text
    assert 'class="flash flash--ok"' in web.get("/reports?msg=created").text
    assert 'class="flash flash--' not in web.get("/reports?msg=nope").text


def test_queue_strips_and_the_detail_head(web):
    f = web.db
    t = web.get("/reports").text
    # reports pages need app.css and their own file only
    assert "/static/ops.css" not in t and t.index("/static/app.css?v=") < t.index('href="/static/reports.css?v=')
    # the hourly limit: one line with a small bar on the Sending tab, its words and its number beside it
    sending = t[t.index('id="sending"'):t.index('id="done"')]
    assert re.search(r'<b>0 of 10</b> sends in the last hour\s*<svg class="meter[^>]* role="img" '
                     r'aria-label="Sends in the last hour, of the hourly limit: 0%"', sending)
    assert "nothing is dropped" in sending and "between sends on one channel" in sending
    # every strip starts closed, so the list reads one line a report; nothing is opened for you
    drafts = t[t.index('id="drafts"'):t.index('id="forms"')]
    assert drafts.count('<details class="rq-item"') == 3 and " open>" not in drafts
    # column names over the strips are for the eye only: each strip says the words itself where it needs them
    assert re.search(r'<div class="rq-cols" aria-hidden="true"><span>Domain</span><span>To</span>', drafts)
    reg = rid(f, "registrar_abuse")
    item = t[t.index(f'id="r{reg}"'):]
    item = item[:item.index("</details>")]
    # one copy button per field, beside it: the same icon button for the address, the subject and the body
    for target, what in (("to", "the address"), ("su", "the subject"), ("bo", "the body")):
        assert re.search(r'<button type="button" class="icon-btn icon-btn--sm js-only rq-copy" hidden '
                         r'data-copy-target="#%s%d" aria-label="Copy %s"[^>]*><svg class="ico"[^>]*>'
                         r'<use href="#i-copy"/></svg></button>' % (target, reg, what), item), what
    assert "Once you save, the text is yours and the AI never rewrites it." in item or (
        f.reports[reg]["payload"].get("ai") != "pending")
    # the detail page: the status with a dot that says it waits for the reviewer, then the next step in words
    d = web.get(f"/reports/{reg}").text
    nxt = d[d.index('class="rq-next'):d.index('class="grid-aside')]
    assert re.search(r'<p class="rq-status"><span class="pill pill--red"[^>]*><span class="pill-glyph"[^>]*>●</span>'
                     r'\s*waiting for you', nxt)
    assert re.search(r'<h2 class="rq-next-title" id="rq-next-h"><span class="rq-next-k">Next step</span> Send it', nxt)
    assert nxt.count("btn--primary") == 1 and 'href="/reports">' in d[:d.index("<h1>")]


def test_a_step_that_stops_the_report_is_marked_on_its_strip(web):
    f = web.db
    reg = rid(f, "registrar_abuse")

    def line() -> str:
        t = web.get("/reports").text
        item = t[t.index(f'id="r{reg}"'):]
        return item[:item.index("</summary>")]
    f.reports[reg]["payload"].update(to="", to_warning="Not filled in: it is on the reported domain itself")
    assert "address withheld" in line() and '<span class="rq-step rq-step--look">Add the abuse address' in line()
    f.reports[reg]["payload"].update(to="abuse@commbank-login.top", to_warning="")    # typed in, on the site itself
    assert "rq-step--look" in line() and "mailto:" not in line()
    f.reports[reg]["payload"].update(to="abuse@registrar.example")
    f.domains[1]["status"] = "open"
    assert '<span class="rq-step rq-step--look">Confirm the domain first' in line()
    f.domains[1]["status"] = "false_positive"
    assert '<span class="rq-step">Close it: false positive' in line()


def test_web_forms_are_one_strip_a_domain(web):
    f = web.db
    t = web.get("/reports").text
    forms = t[t.index('id="forms"'):t.index('id="failed"')]
    n = sum(1 for r in f.reports.values() if r["kind"] == "manual" and r["status"] == "pending_review")
    assert n > 1 and forms.count('<details class="rq-item rq-group" data-rq-row>') == 1
    assert forms.count('<details class="rq-item rq-form"') == n
    # a channel's short name on the domain's strip, its full name on the form's own line
    strip = forms[:forms.index("</summary>")]
    assert "Scamwatch" in strip and "Report a scam website" not in strip and "Report a scam website" in forms
    assert "rq-s-step" not in strip and '<span class="rq-go-l">File</span>' in strip
    # forms that must not be filed (the domain is harmless, or its site is gone) are never offered with the word File
    f.domains[1]["status"] = "benign"
    t = web.get("/reports").text
    strip = t[t.index('class="rq-item rq-group"'):]
    strip = strip[:strip.index("</summary>")]
    assert '<span class="rq-step">Close it: benign</span>' in strip
    assert '<span class="rq-go-l">Open</span>' in strip and ">File<" not in strip


def test_an_automatic_report_always_shows_its_pill_and_its_reference_stays_out_of_the_line(web):
    f = web.db
    nc = rid(f, "netcraft")

    def line() -> str:
        t = web.get("/reports").text
        item = t[t.index(f'<tr id="r{nc}">'):]
        return item[:item.index("</tr>")]
    # queued, failed, sent: the pill is the only mark that no reviewer saw it, so it stands beside the text that may
    # be cut short (never inside it)
    cell = re.compile(r'<td class="rq-td-chan"><span class="rq-chan"><span class="rq-chan-l" title="Netcraft report API">'
                      r'Netcraft report API</span><span class="pill[^>]*>(?:<span[^>]*>.</span>)?automatic</span></span></td>')
    f.reports[nc]["auto"] = False
    assert "automatic" not in line()
    f.reports[nc]["auto"] = True
    assert cell.search(line())
    f.reports[nc].update(status="failed", error="HTTP 422", attempts=5)
    assert cell.search(line()) and '<td class="rq-td-note">HTTP 422 <span class="nowrap">(5 tries)</span></td>' in line()
    f.reports[nc].update(status="sent", sent_at=NOW, sent_via="api", sent_by="worker", external_id="9f3c-\"1", error=None,
                         response={"status": {"state": "processing", "urls": [{"url_takedown_state": "in_progress"}]}})
    assert cell.search(line())
    # one line: how it went and the channel's state of it; the long reference is in the title and read out, escaped
    assert ('<td class="rq-td-how" title="API, processing; takedown: in_progress, reference 9f3c-&#34;1">API, processing; '
            'takedown: in_progress<span class="visually-hidden">, reference 9f3c-&#34;1</span></td>') in line()
    css = (STATIC / "reports.css").read_text(encoding="utf-8")
    assert ".rq-chan > .pill { flex: none; }" in css
    # a rejected one was not sent, so it does not say it was sent automatically
    f.reports[nc].update(status="rejected")
    assert "automatic" not in line()


def test_the_head_says_what_has_no_tile_and_where_to_start(web):
    f = web.db

    def head() -> str:
        t = web.get("/reports").text
        return t[t.index('class="page-head"'):t.index('class="kcards')]
    first = next(r["id"] for r in f.reports.values() if r["kind"] == "email" and r["status"] == "pending_review")
    assert 'class="page-sub"><a href="#unreported">2 confirmed domains</a> have no reports yet.</p>' in head()
    # one ink button, to the first draft (a strip with that id: reports.js opens it, without JS the link jumps to it)
    assert f'<a class="btn btn--primary" href="#r{first}">Review the first draft</a>' in head()
    # only domains without reports wait: nothing can be sent yet, so there is no button
    for r in f.reports.values():
        r["status"] = "rejected"
    f.domains[4]["status"] = "open"
    h = head()
    assert 'class="page-sub"><a href="#unreported">1 confirmed domain</a> has no reports yet.</p>' in h
    assert "btn--primary" not in h and "page-actions" not in h
    f.domains[7]["status"] = "open"
    assert 'class="page-sub">Nothing waits for you.</p>' in head()


def test_the_filter_never_says_a_report_outside_the_list_does_not_exist(web):
    f = web.db
    nomatch = re.compile(r'data-rq-nomatch>(.*?)</p>')

    def sent() -> str:
        t = web.get("/reports").text
        return t[t.index('id="sent"'):t.index('id="closed"')]
    assert nomatch.search(sent()).group(1) == "Nothing in this list matches the filter."
    # the page lists the latest sent reports only: the head says so, and so does the filter
    real = f.h[w.SUMMARY_SQL]
    f.h[w.SUMMARY_SQL] = lambda p: [dict(real(p)[0], sent=336)]
    f.reports[rid(f, "netcraft")].update(status="sent", sent_at=NOW, sent_via="api")
    s = sent()
    assert '<span class="panel-sub">latest 1 of 336</span>' in s
    assert nomatch.search(s).group(1) == ('No match in the latest 1 of 336. For the rest, <a href="/domains" data-rq-more>look up '
                                         'the domain</a>: its page lists its reports.')
    js = (STATIC / "reports.js").read_text(encoding="utf-8")
    assert "'/domains?q=' + encodeURIComponent(" in js


def test_long_lists_fold_their_rest_and_the_filter_reads_every_row(web):
    f = web.db
    base = f.reports[rid(f, "registrar_abuse")]
    for i in range(40):
        f.reports[8000 + i] = dict(base, id=8000 + i, payload=dict(base["payload"]))
    t = web.get("/reports").text
    drafts = t[t.index('id="drafts"'):t.index('id="forms"')]
    head, rest = drafts.split('<details class="rq-rest" data-rq-fold>')
    assert head.count("data-rq-row") == 20 and rest.count("data-rq-row") == 23        # nothing is left out
    assert "23 more email drafts" in rest[:rest.index("</summary>")]
    # the filter: a labelled text box that only works with JS, so it is hidden without it; it is not the page's
    # search box ("/" stays on the search for all domains) and no form sends it
    bar = t[t.index('class="rq-bar"'):t.index('id="todo"')]
    assert re.search(r'<div class="rq-filter js-only" hidden>', bar) and "<form" not in bar
    assert re.search(r'<label class="visually-hidden" for="rq-filter">Filter these reports', bar)
    box = re.search(r'<input[^>]*id="rq-filter"[^>]*>', bar).group(0)
    assert 'type="text"' in box and "data-search" not in box and "name=" not in box
    assert 'role="status" data-rq-filter-count' in bar
    js = (STATIC / "reports.js").read_text(encoding="utf-8")
    assert "fetch(" not in js and "data-rq-fold" in js and "clearFilter" in js
    # a short list is not folded
    for i in range(40):
        del f.reports[8000 + i]
    t = web.get("/reports").text
    assert "data-rq-fold" not in t


def test_detail_closing_a_report_is_not_the_ink_button_and_history_is_listed(web):
    f = web.db
    reg = rid(f, "registrar_abuse")
    f.domains[1]["status"] = "false_positive"
    t = web.get(f"/reports/{reg}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Close this report" in nxt and f'form="reject-{reg}" class="btn btn--danger"' in nxt
    assert "btn--primary" not in nxt and ">Close report<kbd" in nxt
    # the site is still up: no reason is prefilled (only a site already down fills it in)
    assert f'name="note" maxlength="300" placeholder="Reason (optional)" autocomplete="off">' in t
    hist = t[t.index('id="p-history-h"'):]
    assert '<li class="rq-tl rq-tl--muted">' in hist and "Created" in hist


def test_detail_columns_keep_the_work_beside_its_evidence(web):
    f = web.db

    def columns(report_id):
        t = web.get(f"/reports/{report_id}").text
        return (t[t.index('<div class="rq-main">'):t.index('<div class="rq-aside">')],
                t[t.index('<div class="rq-aside">'):])
    main, aside = columns(rid(f, "registrar_abuse"))
    # the draft, then the raw data; the evidence it states and what happened to it beside them
    assert main.index('class="panel rq-draft-panel"') < main.index('class="panel rq-raw"')
    assert "rq-history" not in main
    assert aside.index('class="panel rq-evidence"') < aside.index('class="panel rq-history"')
    # the evidence head is the title and its one link, so the link stays on the title row in a narrow column
    head = aside[aside.index('class="panel-head"'):aside.index("</header>")]
    assert "panel-sub" not in head and 'class="panel-more" href="/domain/1">Domain page' in head
    # an automated report has no text to work on: its history takes the place beside the evidence
    main, aside = columns(rid(f, "netcraft"))
    assert main.index('class="panel rq-history"') < main.index('class="panel rq-raw"') and "rq-history" not in aside


def test_the_last_error_is_said_once_on_the_detail_page(web):
    f = web.db
    reg = rid(f, "registrar_abuse")
    f.reports[reg].update(status="failed", error="SMTP 550 mailbox unavailable", attempts=1)
    t = web.get(f"/reports/{reg}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    hist = t[t.index('id="p-history-h"'):]
    assert "SMTP 550 mailbox unavailable" in nxt and "<dt>Note</dt>" not in hist
    # where the next step does not say it (the domain was closed since), the record does
    f.domains[1]["status"] = "benign"
    t = web.get(f"/reports/{reg}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "SMTP 550" not in nxt and "<dt>Note</dt><dd>SMTP 550 mailbox unavailable" in t


def test_counts_say_when_a_list_is_cut_and_brands_show_by_name(web):
    from lookalikelog import scoring
    f = web.db
    t = web.get("/reports").text
    # confirmed domains without reports name their brand as the evidence does, not by its id
    unrep = t[t.index('id="unreported"'):t.index('id="sending"')]
    assert f'<td class="rq-td-chan">{scoring.default_watchlist().brands["commbank"].name}</td>' in unrep
    tabs = t[t.index('aria-label="Report queue"'):t.index('id="todo"')]
    assert re.search(r'href="#closed">Closed <span class="tab-count">0</span>', tabs)
    # the Closed list stops at its limit: the tab still counts every closed report
    base = f.reports[rid(f, "registrar_abuse")]
    for i in range(w.LIST_LIMITS["closed"] + 1):
        f.reports[9000 + i] = dict(base, id=9000 + i, status="rejected", payload=dict(base["payload"]))
    t = web.get("/reports").text
    tabs = t[t.index('aria-label="Report queue"'):t.index('id="todo"')]
    assert f'href="#closed">Closed <span class="tab-count">{w.LIST_LIMITS["closed"] + 1}</span>' in tabs


def test_per_channel_table_stacks_into_cards_on_phones(web):
    t = web.get("/reports").text
    setup = t[t.index('id="setup"'):]
    assert 'aria-label="Reports per channel"' in setup
    assert 'class="data table--cards rq-chan-table"' in setup
    # every count is labelled for the card layout (the fake database has no per-channel rows: read the template)
    src = (TEMPLATES / "reports_index.html").read_text(encoding="utf-8")
    rows = src[src.index("{% for c in per_channel %}"):src.index("{% else %}{{ ui.empty_row(9")]
    assert '<td class="card-title">{{ c.label }}</td>' in rows
    for label in ("Kind", "Waiting", "Queued", "Sent", "Failed", "Rejected", "Skipped", "Last sent"):
        assert f'data-label="{label}"' in rows, label

"""The /reports pages' new layout against a real Postgres: the queue grouped by what the reviewer must do, the
detail page's next step and evidence summary, and that every POST still works from the new markup.

The world is seeded exactly as tests/integration/test_it_web.py seeds it (store_hit, the enrich columns, the
fetch job with a stub fetcher, the AI budget) by importing its fixtures and helpers; reports are created and
moved through their states with the dashboard's own POST routes and the report engine's SQL."""
from __future__ import annotations

import re

from test_it_web import (ENV, REVIEWER, _worker_attempt, call, client, confirm, get, one, page_of,  # noqa: F401
                         post, redirect, report_action, reports_of, sql, world)


def _item(t: str, rid: int, end: str = "</details>") -> str:
    """The markup of one queue item (details or table row) on /reports."""
    start = t.index(f'id="r{rid}"')
    return t[start:t.index(end, start)]


def _no_inline_code(t: str) -> None:
    assert "style=" not in t and "<style" not in t
    assert not re.search(r"<script(?![^>]*\bsrc=)(?![^>]*application/json)", t)
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", t)


def test_empty_queue_says_what_to_do(client):
    assert one(client, "SELECT count(*) AS n FROM reports")["n"] == 0
    r = get(client, "/reports")
    t = r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert "Nothing waits for you." in t and "No email drafts waiting." in t and "No web forms waiting." in t
    assert 'href="/review">Open the review queue' in t and "No failures." in t
    assert "Mode: " in t and "Rate limit: 0 of 10 sends" in t and "SMTP for approved emails: on, from" in t
    _no_inline_code(t)
    css = get(client, "/static/reports.css")
    js = get(client, "/static/reports.js")
    assert css.headers["content-type"].startswith("text/css") and "javascript" in js.headers["content-type"]


def test_queue_groups_reports_by_the_next_action(world, client):
    confirm(client, "phish", world, "NetBank clone")
    assert redirect(post(client, f"/reports/create/{world['phish']}"), "/reports")["msg"] == "created"
    rep = reports_of(client, world["phish"])
    t = get(client, "/reports").text
    _no_inline_code(t)
    todo = t[t.index('id="todo"'):t.index('id="sending"')]
    # three email drafts, each with channel, domain, recipient, its age and the button for the next step
    for ch in ("registrar_abuse", "hosting_abuse", "brand:commbank"):
        item = _item(todo, rep[ch]["id"])
        assert "commbank-secure.top" in item and re.search(r'created </span><time datetime=', item)
        assert re.search(r'class="btn btn--primary"[^>]*>Approve and send', item)         # SMTP is configured in ENV
    reg = _item(todo, rep["registrar_abuse"]["id"])
    assert "abuse@namesilo.com" in reg and 'action="/reports/%d/save"' % rep["registrar_abuse"]["id"] in reg
    assert 'formaction="/reports/%d/approve"' % rep["registrar_abuse"]["id"] in reg
    # three web forms, grouped under the domain, with the official link and copy buttons per field
    forms = todo[todo.index('id="forms"'):todo.index('id="failed"')]
    assert forms.count('class="rq-item rq-group"') == 1 and '<span class="rq-go-l">File</span>' in forms
    sw = rep["scamwatch"]["id"]
    item = _item(forms, sw)
    assert "https://forms.scamwatch.gov.au/report-a-scamwebsite/" in item and "Paste each field, in order" in item
    assert f'data-copy-target="#f{sw}-1"' in item and 'href="https://login.commbank-secure.top' not in item
    # Netcraft went to the sending tab, not the to-do list
    nc = rep["netcraft"]["id"]
    assert f'id="r{nc}"' not in todo
    assert re.search(rf'<tr id="r{nc}">.*?queued.*?Send now', t, re.S)
    # the counts: each number once, on the tile that links to its list; three email drafts to approve, three web
    # forms to file, and one report queued for sending on the Sending tab
    def tile(label: str) -> int:
        m = re.search(rf'<a class="kcard[^>]*>(?:(?!</a>).)*?{re.escape(label)}<(?:(?!</a>).)*?kcard-val">([\d,]+)<', t,
                      re.S)
        assert m, label
        return int(m.group(1).replace(",", ""))
    assert re.search(r'href="#sending"[^>]*>Sending <span class="tab-count">1</span></a>', t)
    # "of the to-do": the To do tab counts everything that waits, the sum of the tiles (drafts, web forms, failed
    # sends) and of the confirmed domains without reports, which say their number on their own list
    tab = int(re.search(r'href="#todo"[^>]*>To do <span class="tab-count">(\d+)</span></a>', t).group(1))
    unrep = re.search(r'id="unreported-h">Confirmed, not reported yet</h2>\s*<span class="panel-sub">(\d+) domains?,',
                      todo)
    unrep_n = int(unrep.group(1)) if unrep else 0
    n = (tile("Email drafts"), tile("Web forms"), tile("Failed sends"), unrep_n)
    assert n[0] == 3 and n[1] == 3 and tab == sum(n), (tab, n)
    # those domains have no tile, so the line under the title says them; the ink button opens the first draft
    head = t[t.index('class="page-head"'):t.index('class="kcards')]
    said = re.search(r'<a href="#unreported">(\d+) confirmed domains?</a> ha(?:s|ve) no reports yet', head)
    assert (int(said.group(1)) if said else 0) == unrep_n
    first = re.search(r'<details class="rq-item" id="(r\d+)"', todo).group(1)
    assert f'<a class="btn btn--primary" href="#{first}">Review the first draft</a>' in head
    assert todo.count('<details class="rq-item" id=') == 3 and forms.count('<details class="rq-item rq-form" id=') == 3
    # each email draft carries the report icon; the hourly limit is a line with a small bar on the Sending tab
    for ch in ("registrar_abuse", "hosting_abuse", "brand:commbank"):
        assert re.search(r'<svg class="ico rq-ico" aria-hidden="true"[^>]*><use href="#i-report"/></svg>',
                         _item(todo, rep[ch]["id"], "</summary>"))
    sending = t[t.index('id="sending"'):t.index('id="done"')]
    assert re.search(r'<b>0 of 10</b> sends in the last hour\s*<svg class="meter[^>]* role="img" '
                     r'aria-label="Sends in the last hour, of the hourly limit: 0%"', sending)


def test_email_detail_next_step_and_evidence(world, client):
    rep = reports_of(client, world["phish"])
    rid = rep["registrar_abuse"]["id"]
    t = get(client, f"/reports/{rid}").text
    _no_inline_code(t)
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Approve and send" in nxt and f'form="draft-{rid}" formaction="/reports/{rid}/approve"' in nxt
    ev = t[t.index('id="p-evidence-h"'):t.index('id="p-history-h"')]
    assert "AI phishing" in ev and "97%" in ev and "confirmed phishing" in ev and "a password" in ev
    assert '<span class="url">https://login.commbank-secure.top/' in ev
    assert 'href="https://login.commbank-secure.top' not in t           # reported URLs are never links
    page_id = rep["registrar_abuse"]["payload"]["page_id"]
    assert f'src="/screenshot/{page_id}"' in ev and f'href="/reports/{rid}/screenshot.jpg" download' in ev
    assert get(client, f"/screenshot/{page_id}").headers["content-type"] == "image/webp"
    assert "NameSilo, LLC" in ev and "AS-VULTR (US)" in ev
    # the approve button outside the form still posts the form's edited fields
    body = "Edited from the next-step button.\n— LookalikeLog"
    assert report_action(client, rid, "approve", {"to": "abuse@namesilo.com", "subject": "Phishing report",
                                                  "body": body}, detail=True) == "queued"
    r = one(client, "SELECT status, payload FROM reports WHERE id = %s", (rid,))
    assert r["status"] == "approved" and r["payload"]["body"] == body
    t = get(client, f"/reports/{rid}?msg=queued").text
    assert 'class="flash flash--ok"' in t and "Queued for sending" in t and "Send now" in t and "Cancel" in t
    # failed by the worker: the next step says why and offers the fix
    call(client, _worker_attempt, rid, "registrar_abuse", "smtp", "failed")
    t = get(client, f"/reports/{rid}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Fix it and approve again" in nxt and "SMTP 550 5.1.1 mailbox unavailable" in nxt
    assert re.search(rf'<tr id="r{rid}">.*?SMTP 550.*?Retry', get(client, "/reports").text, re.S)


def test_manual_detail_and_mark_done(world, client):
    rep = reports_of(client, world["phish"])
    sw = rep["scamwatch"]["id"]
    t = get(client, f"/reports/{sw}").text
    _no_inline_code(t)
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "File the web form" in nxt and "Mark as done" in nxt and 'name="back" value="detail"' in nxt
    assert 'href="https://forms.scamwatch.gov.au/report-a-scamwebsite/"' in nxt
    fields = t[t.index('class="rq-fields"'):]
    assert 'data-copy-target="#f%d-1"' % sw in fields and "Website URL" in fields
    assert "https://login.commbank-secure.top/" in fields and "Not applicable" in fields
    assert report_action(client, sw, "sent", detail=True) == "done"
    t = get(client, f"/reports/{sw}?msg=done").text
    assert "Marked as done." in t and "Nothing to do" in t and "Mark as done" not in t
    sent = get(client, "/reports").text
    assert re.search(rf'<tr id="r{sw}">.*?by hand.*?awaiting takedown', sent, re.S)


def test_sent_api_report_and_closed_states(world, client):
    rep = reports_of(client, world["phish"])
    nc = rep["netcraft"]["id"]
    resp = {"uuid": "9a8b7c6d5e4f40312a1b0c9d8e7f6a5b", "test": False,
            "status": {"state": "processing", "urls": [{"url": "https://login.commbank-secure.top/",
                                                        "url_takedown_state": "in_progress"}]}}
    call(client, _worker_attempt, nc, "netcraft", "api", "sent", resp)
    t = get(client, "/reports").text
    row = _item(t, nc, "</tr>")
    assert "processing; takedown: in_progress" in row and resp["uuid"] in row and "awaiting takedown" in row
    t = get(client, f"/reports/{nc}").text
    assert "Nothing to do" in t and ">ok<" in t and "Send now" not in t
    # the brand mailbox draft rejected from the queue page: listed under Closed with the reason
    brand = rep["brand:commbank"]["id"]
    assert report_action(client, brand, "reject", {"note": "CBA already knows"}) == "rejected"
    t = get(client, "/reports").text
    closed = t[t.index('id="closed"'):t.index('id="setup"')]
    assert re.search(rf'<tr id="r{brand}">.*?rejected.*?CBA already knows', closed, re.S)
    # a domain reopened after its reports were made: the drafts ask to confirm it first
    confirm(client, "idn", world)
    assert redirect(post(client, f"/reports/create/{world['idn']}"), "/reports")["msg"] == "created"
    idn = reports_of(client, world["idn"])
    redirect(post(client, f"/domain/{world['idn']}/status", {"status": "open"}), f"/domain/{world['idn']}")
    t = get(client, f"/reports/{idn['hosting_abuse']['id']}").text
    nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
    assert "Confirm the domain first" in nxt and f'href="/domain/{world["idn"]}"' in nxt
    assert "Approve and send (SMTP)" not in t
    # marked false positive: the next step is to close it
    redirect(post(client, f"/domain/{world['idn']}/status", {"status": "false_positive"}),
             f"/domain/{world['idn']}")
    t = get(client, f"/reports/{idn['hosting_abuse']['id']}").text
    assert "Close this report" in t and f'form="reject-{idn["hosting_abuse"]["id"]}"' in t


def test_every_report_renders_with_the_new_layout(world, client):
    for r in sql(client, "SELECT id FROM reports ORDER BY id"):
        t = get(client, f"/reports/{r['id']}").text
        _no_inline_code(t)
        assert t.count("<h1>") == 1 and 'class="rq-next' in t
        ids = re.findall(r'\sid="([^"]+)"', t)
        assert len(ids) == len(set(ids)), (r["id"], [i for i in ids if ids.count(i) > 1])
    t = get(client, "/reports").text
    assert t.count("<h1>") == 1 and ENV["SMTP_PASSWORD"] not in t
    ids = re.findall(r'\sid="([^"]+)"', t)
    assert len(ids) == len(set(ids)), [i for i in ids if ids.count(i) > 1]


def _form_fields(t: str, form_id: str) -> tuple[str, dict]:
    """The action and the named inputs of one form on a page, as a browser would submit them."""
    start = t.index(f'id="{form_id}"')
    form = t[t.rindex("<form", 0, start):t.index("</form>", start)]
    action = re.search(r'action="([^"]+)"', form).group(1)
    fields = {}
    for tag in re.findall(r"<input\b[^>]*>", form):
        name = re.search(r'\sname="([^"]*)"', tag)
        if name:
            value = re.search(r'\svalue="([^"]*)"', tag)
            fields[name.group(1)] = value.group(1) if value else ""
    return action, fields


def test_site_already_down_closes_the_report_through_its_reject_form(world, client):
    # last in the module: it marks the phishing site taken down (and puts it back at the end)
    rep = reports_of(client, world["phish"])
    draft = rep["hosting_abuse"]
    assert draft["status"] == "pending_review"
    form = next(r for r in rep.values() if r["kind"] == "manual" and r["status"] == "pending_review")
    sql(client, "UPDATE domains SET takedown_at = now() - interval '2 days' WHERE id = %s", (world["phish"],))
    try:
        rid = draft["id"]
        t = get(client, f"/reports/{rid}").text
        _no_inline_code(t)
        nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
        # the next step closes it (not the ink button, asks first, key a) by submitting the Draft panel's own
        # reject form; Save draft is no longer the next step: it is a white button in the draft
        assert "Close this report" in nxt and "The site was already taken down" in nxt and "btn--primary" not in nxt
        assert re.search(rf'<button type="submit" form="reject-{rid}" class="btn btn--danger" data-shortcut="a"[^>]*'
                         r'data-confirm="Close this report\?"', nxt)
        assert re.search(r'<button type="submit" class="btn"\s+data-shortcut="s"[^>]*>Save draft', t)
        action, fields = _form_fields(t, f"reject-{rid}")
        assert action == f"/reports/{rid}/reject"
        assert fields == {"back": "detail", "note": "Site already taken down"}
        # what the browser posts for that button: the existing route, the same-origin check, the reason recorded
        bad = {"sec-fetch-site": "cross-site", "origin": "https://evil.example"}
        assert post(client, action, fields, f"/reports/{rid}", headers=bad).status_code == 403
        assert one(client, "SELECT status FROM reports WHERE id = %s", (rid,))["status"] == "pending_review"
        assert redirect(post(client, action, fields, f"/reports/{rid}"), f"/reports/{rid}")["msg"] == "rejected"
        r = one(client, "SELECT status, error FROM reports WHERE id = %s", (rid,))
        assert r["status"] == "rejected" and r["error"] == f"rejected by {REVIEWER}: Site already taken down"
        # a web form for the same site: the same step, the official form and Mark as done stay, as white buttons
        t = get(client, f"/reports/{form['id']}").text
        nxt = t[t.index('class="rq-next'):t.index('class="grid-aside')]
        assert "Close this report" in nxt and "To file it anyway, use the web form below." in nxt
        work = t[t.index('class="grid-aside'):t.index('id="p-evidence-h"')]
        assert "btn--primary" not in work and "Mark as done" in work and "Open the official form" in work
        # the queue says the same, and lists the open web form's reject form with the reason filled in
        q = get(client, "/reports").text
        item = _item(q, form["id"])
        assert "Close it: site already down" in item and 'value="Site already taken down"' in item
    finally:
        sql(client, "UPDATE domains SET takedown_at = NULL WHERE id = %s", (world["phish"],))

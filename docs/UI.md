# LookalikeLog dashboard UI

Black and white, with one orange used sparingly. One white window sits on a grey page: a light grey sidebar, a
hairline, the main area. Cards are white with a thin edge, rows are light grey strips, numbers are small. A reviewer
uses it over a private network (a tailnet, say) from a laptop and a phone. This file is the contract for anyone
building a page: principles, tokens, the window, components (each with its macro), data contracts and the JS API.
Pictures of the main pages are in [`docs/images/`](images/), for example [overview.webp](images/overview.webp) and
[review-queue.webp](images/review-queue.webp).

| File | What |
|---|---|
| `lookalikelog/web/templates/base.html` | the window: icon sprite, sidebar (brand, search, nav, health, AI spend), phone bar and menu sheet, main area, toasts |
| `lookalikelog/web/templates/_brand_mark.html` | the logo mark (two upright strokes, an l and an i, with an orange dot on the i), included twice by base.html; see [The logo mark](#the-logo-mark) |
| `lookalikelog/web/static/mark.svg` | the same drawing on its ink tile, the browser-tab icon |
| `lookalikelog/web/templates/_ui.html` | Jinja macros for every component: `{% import "_ui.html" as ui %}` |
| `lookalikelog/web/static/app.css` | font, tokens, window, components, historical class names |
| `lookalikelog/web/static/app.js` | `window.CC`: shortcuts, dialogs, toasts, tooltips, lightbox, fetch, polling, health, canvas helpers |
| `lookalikelog/web/static/fonts/Inter-latin.woff2` | the one bundled font (variable weight; SIL OFL 1.1, licence in `Inter-OFL.txt`) |
| `lookalikelog/web/common.py` | the health line, nav groups, number and chart geometry, `asset()`, filters `ago iso utc compact resample` |
| `_row.html`, `ops_macros.html`, `reports_macros.html` | macros shared by the triage, operations and reports pages |
| `overview.css/js`, `triage.css/js`, `reports.css/js`, `ops.css/js` | one stylesheet and script per page group |

## Principles

1. **Black and white carry the structure.** White surfaces, hairlines, greys for what is quiet, ink (near-black) for
   what is strong. Spacing and weight do the work, not boxes inside boxes.
2. **Orange is a trace.** It says "look here" (high tier, phishing, live, something failed) as a dot, a glyph, a
   hairline or a 2 px edge. Never a fill behind content, never a button, almost never text. If a screen has more than a
   handful of orange marks outside the terrain, some of them mean nothing.
3. **Numbers are small.** A headline number is 20 px at most, in a small tile, in one row of at most six. What it
   counts exactly goes in the tooltip, not in a second line.
4. **One ink button a view**: the next step. Everything else is white with a hairline, or quiet.
5. **Rows are strips**: light grey, 8 px corners, 4 px of air between them, no lines.
6. **Colour is never the only signal.** Every tone comes with a glyph, an icon or a word.
7. **Only floating things have a deep shadow** (the button row, toasts, dialogs); the window and the current tab have a
   hairline one. No gradients, translucency or glows; the
   terrain's soft haze is the one exception.
8. **Plain words.** Sentence case, specific. Buttons say what they do ("Confirm phishing"). No all-caps labels, no
   arrows in button text. An empty state says what happens next.

## The logo mark

The mark is two upright strokes side by side: a tall l and a short i, in white on an ink tile, with an orange dot on
the i. They are the pair of letters that lookalike domains swap. In the dashboard it is 28 px and stands to the left of
the name, in the sidebar and in the phone bar; the collapsed sidebar shows it without the name.

- `_brand_mark.html` and `static/mark.svg` are one drawing on a 32 by 32 grid. Change both together, and the logo files
  `docs/images/logo-light.svg` and `logo-dark.svg` (the mark with the name, for light and dark pages).
- **It is never a status sign.** Do not use it as a badge, a bullet, a loading sign or a marker for a hit, and do not
  change its colours to show a state. Its orange dot belongs to the drawing. It does not mean "look here".
- It is decorative: `aria-hidden`, inside a link whose label is "LookalikeLog overview".

## Hard rules

- **CSP** (every response, `app.CSP`): `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self';
  connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. So no
  `style="..."`, no `<style>`, no inline `<script>`, no `on*=` attributes: the browser drops them silently. Use classes,
  `data-*` and a file in `static/`. SVG takes presentation attributes (`width="42"`) or classes. Scripts may set
  positions through the CSSOM (`el.style.left = x + 'px'`), never `setAttribute('style', ...)`.
- **No external assets.** CSS `url()` may only point at `data:`, a `#fragment` of the same document or `fonts/...`.
- **Autoescape stays on. Never `|safe` or `Markup`.** Hostnames, page titles, URLs, AI text, certificate issuers and
  chat titles come from attackers. In JS, text goes in with `CC.el(..., {text})` or `textContent`, never `innerHTML`.
- **A reported or phishing URL is never a link.** Use `ui.url_text(u)`. Links go to dashboard paths and to the official
  report forms only. `CC.el` and `CC.badge` refuse an `href` that is not a same-origin path.
- **Every page and action works without JS.** JS adds shortcuts, polling, relative times, dialogs, tooltips, canvas
  drawing and copy buttons. A canvas needs a server-rendered fallback. A control that does nothing without JS is
  `class="js-only" hidden`.
- Keep every route, form action, field name and POST meaning. Every POST handler calls `same_origin(request)` first.
- Meet the accessibility floor at the end of this file.

`tests/test_web.py` checks the CSP, escaping and asset rules over every template and static file;
`tests/test_ui_shell.py` checks the palette (contrast, the orange rule, retired tokens) over every stylesheet.

## Tokens (`:root` in app.css)

Contrast is WCAG 2.1, on white / on `--surface-2`.

| Token | Value | Use |
|---|---|---|
| `--bg` | `#e9e9eb` | the page behind the window |
| `--frame` | `#f7f7f8` | the sidebar |
| `--surface` | `#ffffff` | main area, cards, controls |
| `--surface-2` | `#f7f7f8` | strips, wells, read-only fields |
| `--surface-3` | `#f1f1f3` | hover, tracks, chips |
| `--surface-4` | `#e9e9ec` | current nav item, pills, hover on a strip |
| `--line`, `--line-2` | `#ebebee`, `#dcdde1` | card edges and hairlines; button edges and separators that should be seen |
| `--control` | `#8a8c92` | field outlines, 3.4 / 3.1 |
| `--ink`, `--ink-2` | `#0c0d10`, `#2a2c31` | the primary button and the strongest marks, 19.4 / 18.2; hover on ink, 14.0 / 13.1 |
| `--text` | `#111214` | text, 18.7 / 17.5 |
| `--muted` | `#63656b` | secondary text, 5.8 / 5.4 (4.8 on `--surface-4` and on `--bg`) |
| `--faint` | `#a3a5aa` | ticks, dotted lines, idle glyphs, 2.5 / 2.3: **never text** |
| `--on-ink` | `#ffffff` | text on ink, 19.4 |
| `--accent` | `#e65200` | the orange, 3.8 / 3.5 (3.1 on a pill, 5.2 on ink): **marks only, never text** |
| `--accent-ink` | `#b34200` | orange as text, rare, 5.7 / 5.3 (4.7 on a pill) |
| `--accent-line` | `rgba(230,82,0,.42)` | the ring around an orange dot |
| `--focus` | `#0c0d10` | focus rings |
| `--dm-0` to `--dm-4` | `#e4e4e8` to `#0c0d10` | dot fields, empty to full |

**Tone slots** hold the colour of a glyph or mark. Their names, and the class names built on them (`pill--teal`,
`badge--red`, `kpi--green`), are historical and say nothing about the colour:

| Slot | Colour | Means |
|---|---|---|
| `--red` | `--accent` | danger: phishing, high tier, failed |
| `--amber` | `--ink` | needs a look |
| `--teal` | `--ink` | live data, fine |
| `--violet` | `--ink` | AI |
| `--green` | `#7b7d83`, 4.1 / 3.8 | protected, benign, done |
| `--grey` | `#86888e`, 3.5 / 3.3 | unknown, not judged |

- **Type**: `--font` is Inter, weights 400, 500 and 600. Names in other scripts fall back to the system font. Figures
  are tabular only where they are compared (`.num`, tiles, counts, `time`): Inter's tabular set also widens the hyphen,
  which would pull a domain name apart. `--mono` is for code, addresses, URLs and exact spellings. Body 13 px, labels
  and table heads 12, panel titles 14/600, section heads 15/600, `h1` 22/500 (20 on phones), headline numbers 20/600.
  Nothing that is read is smaller than 11 px. The scale is `--fs-11 12 13 14 15 18 22`.
- **Shape**: `--radius-sm` 8 (buttons, fields, strips), `--radius` 10 (number tiles), `--radius-lg` 12 (panels),
  `--radius-xl` 16 (window, dialogs), `--radius-pill`. `--shadow-pop` is for floating layers only.
- **Space**: `--gap` 12, `--pad-x` 24 (20 between 900 and 1199 px, 16 on phones), `--frame-pad` 12 (0 on phones),
  `--side-w` 236, `--rail-w` 64, `--page-w` 1760. `--top-h` is the space above sticky things (12; 60 on phones): use
  `top: calc(var(--top-h) + N)`.

In a script read a token with `CC.token('--accent')` instead of copying its value.

## The window (base.html)

```
<html class="rail"?>               "rail" when the cookie cc_rail is 1, set by the server, so nothing jumps
<svg class="sprite">               icon symbols #i-* and the hatch pattern #cc-hatch
<div class="app">                  grid: sidebar | main
  header.mobilebar                 under 900 px: brand, .health-pip, a.menu-btn[data-menu-toggle] (href="#cc-nav")
  aside.sidebar#cc-nav
    .side-head > a.brand           to /
    form.search-pill.side-search   GET /domains?q=, the field / focuses
    nav.side-nav                   Monitor, Respond, Pipeline: names for screen readers, hairlines between
      a.nav-link[.is-active]       icon, label, queue count or chord hint; aria-current, data-chord, data-label
    section.side-health            .health-sum and ul#cc-status: one line a service, then the AI spend card
    .side-tools                    shortcuts help, "Times are UTC", rail toggle
    a.sheet-close                  closes the menu sheet without JS
  a.drawer-scrim                   under 900 px: dims the page behind the open sheet
  main#main                        .flash-area, then the page
<div class="toasts" id="cc-toasts" aria-live="polite">
```

| Width | Layout |
|---|---|
| 1200 px and up | full sidebar, or the 64 px icon rail if the user collapsed it |
| 900 to 1199 px | always the rail, so split views keep their width |
| under 900 px | a bar (brand, health dot, Menu); the sidebar is a sheet from the left |

In the rail, labels become tooltips (CSS, from `data-label`), the queue count a ring on its icon (an orange dot when
high tier waits), and search a button that opens into a field on focus. Health becomes one sign: a dot when all is
well, a ring when a state is unknown, an orange square when something needs attention, with a tooltip that names it. The
sheet opens without JS through `:target`; with JS it takes the focus, locks the page scroll and closes on Esc or a click
outside. In a window under 760 px tall the health list shows only what needs attention, plus the AI spend.

Blocks: `title` (`LookalikeLog · Review queue`), `body`, `flash`, `head` (a page stylesheet, `{{ asset('x.css') }}`),
`scripts` (a page script with `defer`, after app.js), `body_class`, `page_id` (becomes `data-page`). `asset("name")`
returns `/static/name?v=<content hash>`.

The prefix `cc` in `window.CC`, `#cc-nav`, the `cc_rail` cookie and other names comes from an earlier name of the
project. It stays, because the scripts, the templates and the tests all use it.

Nav entries are `(path, label)` in `NAV`; modules append theirs. `common.py` maps a path to its group (`NAV_GROUPS`),
sidebar label (`NAV_LABEL`), icon (`NAV_ICON`) and two-key shortcut (`NAV_CHORDS`: `g o` overview, `g r` review, `g d`
domains, `g p` reports, `g b` blocklist, `g t` takedowns, `g a` AI). An unlisted path lands in the last group with a dot
icon. `/domain/<id>` belongs to Domains, `/live/...` to the Overview.

### Health

`common.status_line()` (a template global) returns the cached state. A middleware refreshes it before a page GET when
it is older than 15 s: one query, 2.5 s timeout, and any failure gives "unknown", never a 500. `GET /api/status` returns
the same dict (`no-store`); app.js polls it every 15 s and updates the list, the queue count, the spend meter and the
summary.

```python
{"ok": bool, "reason": str, "checked_at": iso,
 "certs_per_min": int|None, "stream": "live|silent|stale|unknown", "heartbeat_age_s": int|None,
 "stream_silent_s": int|None,                                      # since the last certificate, or since ingest started
 "open_review": int|None, "open_high": int|None,
 "worker": "ok|stale|unknown", "worker_age_s": int|None,
 "fetcher": "ok|down|off|error|stale|unknown", "fetcher_detail": str,
 "vpn": "ok|off|unknown", "vpn_country": str|None,                 # the egress IP is never shown
 "ai": "ok|warn|over|off|unknown", "ai_spent_today": float|None, "ai_daily_cap": float|None, "ai_pct": int|None,
 "segments": [{"key", "label", "value", "tone", "glyph", "title", "href"}]}   # ct queue worker fetcher vpn ai
```

`common.status_summary(st)` is the one-line summary ("All systems normal", "2 need attention", "Some states unknown",
"Status unknown"); app.js mirrors it. It is about the services only: **the `queue` segment is left out** (a full queue
is work, not a fault), and the list hides it because the nav shows the count. A service switched off on purpose (muted,
its value starts with "off") is left out too. When something needs attention, `detail`
names it ("CT stream: stalled") for the tooltips and the label of the health sign. Markup, kept for app.js and the
tests:
`ul#cc-status > li.seg.seg--<tone>[data-status-key] > .seg-in > .seg-label + .seg-glyph + .seg-value`; `ai` adds
`svg.seg-meter`. A page that shows the same numbers listens with `CC.on('status', fn)` instead of polling.

## Components

`{% import "_ui.html" as ui %}` once per template. Every value is escaped. Signatures are written with their defaults.

### Icons and kinds

`ui.icon(name, class_="")` is decorative (`aria-hidden`): put the meaning in text or an `aria-label`. In JS
`CC.icon(name, cls)`. Solid marks: `shield danger alert unknown ai live done report dot`. Line icons: `search keyboard
sidebar expand dots sliders menu close chevron-down chevron-up chevron-left chevron-right clock layers filter pause play
refresh plus minus check pulse list grid calendar arrow-up eye copy`. Sections: `overview inbox globe send ban flag
spark database chat`.

Badges, tiles, dot-grid markers and tooltips share one set of **kinds** (`KIND` in _ui.html, `CC.KIND` in app.js):
`protected` (shield), `danger` (triangle), `alert` (!), `unknown` (x), `ai` (spark), `live` (dot in a ring), `done`
(check), `report` (sheet).

### Page head

```jinja
{% call ui.page_head("Reports", sub="2 confirmed domains have no reports yet.", icon="send", count=7, count_tone="amber") %}
  {{ ui.link_button("Review the first draft", "#r12", kind="primary") }}
{% endcall %}
```

`page_head(title, sub=None, back=None, back_label=None, icon=None, count=None, count_tone=None)`: the section's icon, the
one `<h1>`, an optional count behind a dot (ink; orange with `amber` or `red`, grey with `muted`), actions on the right.
`sub` is one line for a fact or a state the page does not show elsewhere, never a sentence about what the page is.
`back` adds a link above the title. Without actions, leave out `{% call %}`.

### Numbers

```jinja
<div class="kcards">
  {{ ui.kpi_card("Hits, 24 h", "766", desc="New lookalike domains, last 24 hours", foot="258 review", id="s-hits",
                 series=ter.spark | resample(24), chart_label="Hits per hour, last 24 hours", href="/live/list") }}
</div>
```

`kpi_card(label, value, total=None, desc=None, delta=None, delta_tone="muted", foot=None, series=None, chart_label=None,
tone="accent", highlight=False, href=None, id=None, class_="", min_points=3)` is the number tile. The label must stand on
its own. `desc` is the full sentence: the tooltip, and hidden text for screen readers. `foot` and `delta` are a few words
beside the number. `series` draws a 52 px trend line, unless fewer than `min_points` values are non-zero.
`highlight=True` puts the orange dot before the label: one tile a row, only while the number needs a look. `tone` and
`delta_tone` only add a class. Keep labels unique on a page: the tests find a tile by its label.

- `stat(value, total=None, label=None, sub=None, id=None, tone=None, size="md", href=None)`: the same without a box, for
  a page head or a panel. `md` is 20 px, `sm` 15. No page uses it now.
- `kpi(label, value, id=None, tone=None, hint=None, href=None, glyph=None, total=None)` in `{% call ui.kpis() %}`: a
  plain tile with fixed markup (`.n`, then `.l`).
- `tile(kind, label, value, total=None, caption=None, href=None, id=None)` in a `.tiles` box: one category as a strip.

### Panels and layout

`{% call ui.panel(title=None, id=None, sub=None, level=2, flush=False, class_="", more_href=None, more_label=None) %}`: a
white card with a 14 px title, a muted `sub` and an optional quiet link on the right. `flush=True` gives a table the full
width. A panel inside a panel becomes a grey well. Grids: `.grid-2`, `.grid-3`, `.grid-aside` (2 to 1), `.stack`, `.row`;
inside them the gap is the only space between panels. A title over several panels is
`<div class="section-head"><h2>...</h2><span class="chip">12</span></div>`.

### Charts

SVG or CSS, ink on white; the latest or the important value is orange. Each is `role="img"` with the numbers in its
label.

| Macro | What |
|---|---|
| `area_chart(values, label=None, tone="accent", id=None, class_="", end_dot=True, w=120, h=40)` | a thin smooth line (monotone, so it never overshoots) with an orange end dot, over a faint diagonal hatch (`#cc-hatch`). `label=None` makes it decorative |
| `sparkline(values, label, kind="bars", start=None, end=None, tone="teal", show_max=True, id=None, class_="", unit="")` | `bars`, `peaks`, `line` or `area` with a dotted baseline, "max N" and tick labels. `tone="red"` makes the peak bar orange |
| `dot_grid(rows, label, cols=None, class_="")` | one row a stage, one dot a bucket: size and grey say how much, darker is more. A `danger` marker is a ringed orange dot, other markers are their icon |
| `gauge(value, total, label, shown=None, shown_total=None, tone=None, sub=None, id=None, href=None, size="")` | a 270 degree ink arc with an orange point, 84 px (`sm` 64, `lg` 104) |
| `meter(value, max=100, label="", tone=None)` | a 3 px bar, orange from 90 % |
| `dot_matrix(m, label=...)` | 24 rows of 60 minutes from `common.dot_matrix()`; no page uses it now |

`dot_grid` rows are `[{"label", "total", "cells": [{"level": 0-4 or None, "title": str, "marker": None or a kind}]}]`;
`None` is a bucket that has not happened yet. Squeeze a long series first: `values | resample(24)` sums the buckets,
`resample(24, "mean")` averages them.

### Tables

```jinja
{% call ui.table(["Seen", "Tier", ("Score", "num"), "Hostname"], label="Review queue", rows=True, class_="table--cards") %}
  {% for r in rows %}<tr data-href="/domain/{{ r.id }}">...</tr>
  {% else %}{{ ui.empty_row(4, "Nothing waits for review.", "/domains", "Browse all domains") }}{% endfor %}
{% endcall %}
```

`table(headers, label=None, id=None, tall=False, rows=False, class_="")`: grey strips under small grey heads. `label`
makes the scroll box a focusable region, `tall` caps it at 72vh under sticky heads, `rows` turns on `j` `k` `o` over
`tr[data-href]`. Cell classes: `.num .nowrap .actions .dom`. With `table--cards` each row becomes a card under 600 px:
give cells a `data-label`, and `.card-title`, `.card-wide` or `.actions` to span the card. Without it a wide table
scrolls inside its own box.

### Pills and badges

A pill is a small grey chip with a word; only its glyph carries the tone.

| Macro | Values |
|---|---|
| `tier_pill(tier)` | high ▲ (orange), review ◆, watch ○ (plain muted text) |
| `status_pill(status)` | open ○ (outline), confirmed phishing ✕ (orange), false positive ✓, benign ✓ |
| `verdict_pill(verdict, confidence=None)` | "AI phishing 97%" ■ (orange), suspicious ▲, benign ✓, parked –, error !; without a verdict, muted text |
| `live_pill(state)` | live ● (orange), down ○, no DNS ○, blocked ▲, not checked ?. Pass `r \| current_state`, never `r.live_state`: that stays `live` when the name is gone (lookalikelog/liveness.py) |
| `health_pill(state, text=None)` | ok, warn, down, off, unknown |
| `pill(text, tone="muted", glyph=None, title=None)` | tones `teal green amber red violet muted outline` |

`badge(kind, label, href=None, tip=None, id=None, size="", class_="", data={})` is a round mark, 28 px (`sm` 22, `lg` 36;
34 on touch). `danger` is ink with a white triangle, the rest white with an ink or grey icon. `label` is its name, `tip`
(default: the label) its tooltip. `.pin` centres a badge on a point of a `.hero-stage`. `tip(text, kind=None, class_="")`
is a label drawn in place.

### Buttons and controls

```jinja
{{ ui.button("Close report", kind="danger", shortcut="a", confirm="Close this report?", confirm_ok="Close report",
             confirm_detail="It will not be sent.") }}
```

| Kind | Look | For |
|---|---|---|
| `primary` | ink | the next step, one a view |
| `""` | white, hairline | everything else |
| `danger` | white with an orange dot; ink with the dot in its confirm dialog, or when it is also the next step (`btn btn--primary btn--danger`, as on "Confirm phishing") | destructive, or "this is phishing" |
| `quiet` | text only | minor actions inside content |

- `button(label, kind="", name=None, value=None, type="submit", formaction=None, disabled=False, confirm=None,
  confirm_ok=None, confirm_detail=None, shortcut=None, id=None, small=False, title=None)`
- `link_button(label, href, kind="", small=False, shortcut=None)`
- `post_button(action, label, fields={}, kind="", confirm=None, confirm_ok=None, confirm_detail=None, small=False,
  shortcut=None)`: a one-button POST form.
- `icon_button(icon_name, label, href=None, type="button", name=None, value=None, pressed=None, id=None, class_="",
  data={}, shortcut=None, js_only=False, size="", text=None, disabled=False)`: 32 px (`sm` 28, `lg` 40; 40 on
  touch). `label` is the name and the tooltip, `text` a short visible word. `pressed=True/False` makes a toggle; pressed
  is ink.
- `{% call ui.fab_row(label="Controls", class_="") %}`: round buttons in a floating row on the bottom edge of a `.hero`,
  with `<span class="fab-sep" aria-hidden="true"></span>` between groups.
- `segmented(items, active=None, label="View", class_="")` and `tabs(items, active=None, label="Sections", class_="")`: a
  grey track, the current one white. Items are `(href, label)` or `(href, label, count)`. `#id` links in `tabs` become
  in-page tabs with JS; without it they are jump links and every panel shows.

On submit, app.js marks the pressed button `.is-loading` and ignores a second submit (opt out with `data-no-busy` on the
form).

**Confirm dialog**: `confirm=` on a button, or `confirm_attrs(message, ok=None, tone="danger", detail=None)` on hand-made
markup. With JS a dialog asks first and the form goes out with the same submitter. Without JS the button posts at once,
so use it only where that is acceptable.

### Filters and forms

- `{% call ui.filter_bar(action="", label="Filters", apply="Apply", class_="") %}` is a GET form around
  `filter_pill(label, name, options, selected="", id=None, any_label=None)`. The Apply button is there on purpose:
  submitting on change would reload while a keyboard user steps through the options.
- `search_pill(name="q", value="", label="Search", placeholder=None, action=None, id=None, shortcut=None)` is its own GET
  form.
- `field(label, name, value="", type="text", id=None, placeholder=None, hint=None, maxlength=None, required=False,
  autocomplete="off", search=False, shortcut=None, class_="")`,
  `select_field(label, name, options, selected="", id=None, hint=None, any_label=None, class_="")`,
  `textarea_field(label, name, value="", rows=6, id=None, hint=None, maxlength=None, readonly=False, class_="")`. Options
  are values or `(value, label)` pairs. White fields with a 3:1 outline (filter selects keep the light
  hairline: their words and the caret mark them); textareas are monospace.
- The decision form keeps a disabled, hidden first submit button, so Enter in the note never decides.

### Everything else

- `{% call ui.kv() %}{% call ui.kv_item("Registrar") %}...{% endcall %}{% endcall %}`: a key-value list.
- `empty(title, text=None, href=None, action=None)`, `empty_row(cols, text, href=None, action=None)`.
- `flash(message, tone="ok")`: ok ✓, info ●, warn ▲, error ■ (`role="alert"`); warn and error get a 2 px orange edge.
- `dom(host, unicode=None, href=None, exact=False)`: a domain. An IDN adds "displays as ..."; `exact=True` is monospace,
  for look-alike letters. `url_text(u)`: a URL as text, never a link.
- `ago(ts, fallback="-")`: a `<time>` with the UTC time as its title, refreshed live. `kbd(keys)`.
  `copy_button(text=None, target=None, label="Copy")`.
- `shot(page_id, alt, caption=None, profile=None)`: a screenshot that opens in the lightbox (a plain link without JS).
- `class="cursor"` adds a pulsing orange dot after a caption; `<span class="live-dot"></span>` is a still one.
- Historical class names that still work: `.card .cards .kpi .grid2 .flex .scroll .banner .msg .warn`, `button.primary`,
  `form.inline`, `details.draft`, and bare `table`, `pre` and `textarea`.

## JavaScript API (`window.CC`)

app.js loads with `defer` on every page; page scripts run after it. Plain ES2017, no framework.

| Call | Does |
|---|---|
| `CC.ready(fn)`, `CC.$(sel, root)`, `CC.$$(sel, root)` | DOM ready, one element, an array of them |
| `CC.el(tag, attrs, ...children)` | an element; strings become text. `attrs`: `class`, `text`, `dataset`, `on: {click: fn}`. Throws on `on*` and on an `href`, `src` or `action` that is not a same-origin path |
| `CC.icon(name, cls)`, `CC.badge(kind, label, {href, tip, size, class})`, `CC.KIND` | the same markup as the macros; `tip` may be lines (title first) |
| `CC.tooltip.show(anchor, content, {kind})`, `.hide()`, `.anchor` | the one tooltip. `anchor`: an element or `{x, y}`; `content`: a string, a node or lines |
| `CC.getJSON(path)`, `CC.post(path, data, {submitter, accept})` | same-origin fetch; rejects with `err.status` (and `err.detail`) |
| `CC.poll(pathOrFn, ms, onData, {immediate, onError})` | no overlap, pauses in hidden tabs, backs off after errors. Returns `{stop(), now()}` |
| `CC.toast(text, tone, ms)` | `ok`, `warn` or `error`; `ms=0` keeps it |
| `CC.confirm({title, message, detail, ok, cancel, tone})` | a `Promise<boolean>` from a modal dialog |
| `CC.busy(button, on)`, `CC.copy(text)`, `CC.lightbox(src, caption, list)` | loading state, clipboard with a toast, lightbox |
| `CC.shortcut(keys, label, handler, {group})`, `CC.shortcuts()`, `CC.openHelp()` | `"j"`, `"?"` or a chord `"g r"`; off while typing and while a dialog is open. Returns an unregister function |
| `CC.rows.next()`, `.prev()`, `.open()`; `CC.menu.open()`, `.close()`, `.toggle()` | the row cursor; the phone menu sheet |
| `CC.canvasDPR(canvas, w, h, maxDpr)`, `CC.observeSize(el, fn)`, `CC.loop(fn)` | a sharp canvas in CSS pixels, resize events, an animation loop with `start() stop() running()` |
| `CC.reducedMotion()`, `CC.onMotionChange(fn)`, `CC.token(name)` | the motion preference and its changes; a token's value |
| `CC.compact(n)`, `CC.fmtInt(n)`, `CC.relTime(root)`, `CC.formatAgo(date)`, `CC.data(id)`, `CC.isLocalPath(u)` | formatting, JSON from a data block, the link check |
| `CC.on(name, fn)`, `CC.emit(name, detail)`, `CC.status`, `CC.statusPoll` | `cc:<name>` events on `document`; `status` fires after each poll |

| Attribute | Effect, without page JS |
|---|---|
| `data-tip` (with `data-tip-sub`, `data-tip-kind`) | tooltip on hover and keyboard focus |
| `data-shortcut` (with `data-shortcut-label`) | the key clicks the control or focuses the field; listed in the `?` help |
| `data-confirm` (with `-ok`, `-detail`, `-title`, `-tone`) | confirm dialog on a submit button or form |
| `tbody[data-rows]` with `tr[data-href]` | `j`, `k`, `o` |
| `a[data-lightbox][data-caption]`, `data-copy`, `data-copy-target` | lightbox, copy |
| `nav.tabs[data-tabs]`, `.js-only[hidden]`, `data-search`, `form[data-no-busy]` | in-page tabs, revealed by JS, the field `/` focuses, no loading state |

Global keys: `?` help, `/` search, the `g` chords, Esc. Use `j k o` on lists and `c f b n [ ]` on a domain.

## Pages

Every page opens with `ui.page_head`, then the row of numbers it is about, then panels. Here is what each page is for and
the contracts other code relies on.

### Overview (`/`, pages_live.py, overview.html/css/js)

Routes: `/`, `/live/list`, `/api/live/summary`, `/api/live/terrain?window=`, `/api/live/pipeline?window=`,
`/api/live/minute?at=`, `/api/recent?after_id=`. pages_live replaces app.py's `/` in place; app.py's own handler still
renders the template with only `stats` and `rows`, which gives three tiles and the feed.

**Windows**: `?window=6h|24h|7d`, default 24h; unknown values fall back to it. The window ends at the next bucket
boundary, so buckets follow the clock: terrain columns of 3, 5 or 30 minutes, pipeline buckets of 15 minutes, an hour or
6 hours.

Top to bottom: the head (certificate rate `#s-certs`, the window, "Open the review queue"), five number tiles, the
terrain beside hits by brand, the pipeline beside AI verdicts, the live feed. Under 1000 px it is one column.

| Tile id | Counts | Note beside it | Links to |
|---|---|---|---|
| `s-hits` | hits in the window | review tier ones | `/live/list?window=` |
| `k-high` | high tier hits in the window | the busiest bucket | `/live/list?tier=high&window=` |
| `k-queue` | open in the queue now; the orange dot while high tier waits | high tier ones | `/review` |
| `k-live` | pages up now that the AI calls phishing | pages judged, all time | `/live/list?show=live-phishing` |
| `k-reports` | reports waiting for you | failed ones | `/reports` |

overview.js finds a tile by these ids and writes its value and its `.kcard-note`, so keep ids, classes and wording in
step with the template (`tests/test_ui_overview.py` compares them).

**Threat terrain** (`#terrain[data-terrain]` with `data-src`, `data-busiest`, `data-window-label`) is the one large
visual of the dashboard. Time runs left to right, the domain-name score from 40 at the bottom to 100 at the top.

- *Data*: `GET /api/live/terrain?window=` (`no-store`, cached 20 s a window). `levels` is 31 rows of one character a
  column (`0` to `z`): a Gaussian-smoothed density of stored hits on an absolute scale, `1 - exp(-d / 2.5)`, so one hit
  always shows and a busy hour never hides a quiet one. With it come `cells` (exact counts), `cpm` (certificates a
  minute), `buckets`, `marks` (notable domains), `now_col`, `review_at` and `high_at`.
- *Drawing* (overview.js): a grid of small dots, about 3.6 px apart (3.8 on a narrower stage, 4.2 on phones), in
  whole device pixels so the columns are even. A faint grey
  field follows the certificate rate. Where hits cluster the dots grow and darken: greys for watch, up to ink for
  review, and **only the high tier, the crest, is orange**, with a soft haze that breathes slowly. Dotted grey lines
  mark the bands, with the chips "High 75+" and "Review 60+"; a dashed orange line marks now. The dot colours are RGB
  triples at the top of the terrain code: keep them in step with the tokens.
- *Pins*: notable domains as badges, at most 12 (8 on small or touch screens, 6 on phones), kept apart and off the chips. A pin
  that has to move stays inside its own tier's band.
- *Reading it*: hover reads out the hits and certificates there; a click on a past column with hits opens
  `/live/list?hour=`. The floating row has the window (a link), the layers (`[data-layer=hits|certs|marks]`), the tier
  filter (`#tf-tier`), pause (`#tf-pause`, `p`) and the list. Phones leave out the two dot layers and put the row under
  the dots.
- *Fallback*: without JS or a canvas, `#terrain-svg` (from `terrain_svg()`) shows the same field, coarser, with linked
  marks. The canvas stays `hidden` until data arrives; `.is-live` on the stage then hides the SVG.
- *Motion*: the haze stops under reduced motion, in hidden tabs and off screen.

**Hits by brand** (`#p-brands`): the top 10 with high, review and all hits, each linking to `/live/list?brand=&window=`.

**Pipeline by stage** (`#pipeline`): a `ui.dot_grid` of seven stages from `domain_events`, and the same numbers as a
table under it. One orange ring at most: the bucket in which the AI found the most phishing. Every dot's title has its
counts.

**AI verdicts** (`#verdicts`): review and high tier hits as one split bar and four rows (`#t-phishing`,
`#t-suspicious`, `#t-cleared`, `#t-unjudged`). `#ov-ai-state` says when AI is off or the cap is reached.

**Live hits** (`#live-hits`): `#feed[data-max-id][data-src]` with `li.fl.fl--<tier>[data-id][data-tier][data-t]`.
`feed_line()` in the template and `feedLine()` in overview.js write the same markup. Every tier, newest first, 200 lines
at most; the tier filter is kept in `localStorage`.

**Scores** are always "name score / combined": the name score muted (`.sc-name`), then the combined one after a slash
(`.sc-final`), with a hidden "combined" for screen readers and a column head that says so. "62 / 70" is not a fraction,
so a card, which has no column head, writes "70 name 62" instead (overview.css).

**Polling**: terrain 60 s (with its two tiles), summary 30 s, feed 10 s; `p` or the pause button stops all three. A
number that changes shows orange for a moment.

**`/live/list`** (`LIST_TEMPLATE` in pages_live.py) is the list behind every number:
`show=live-phishing|confirmed-week|taken-down`, `tier=high|review|watch|flagged`, `verdict=` (a verdict, `none`,
`cleared` or `unjudged`), `brand=`, `window=6h|24h|7d|30d`, `at=` (a minute), `hour=`. Unknown values are ignored. At
most 300 rows. Under 900 px each row is a card of two or three lines that opens the domain wherever it is pressed.

### Review queue (`/review`, app.py, review.html, `_row.html`, triage.css/js)

Deciding on the open domains of the review and high tiers, one after the other: the queue on the left, the case (what is
known of the selected domain) and the decision on the right.

Routes: `/review?tier=&brand=&live=&ai=&sort=&id=` (unknown values are ignored, at most 300 rows),
`GET /review/evidence/<id>` (the case alone, `no-store`, the same markup as on the page) and
POST `/domain/<id>/status` (`status`, `note`). `sort` is `priority` (high tier first, then the score), `score` or
`newest`. `id` selects a domain, also one that is not in the queue.

**Head**: the number of open domains, then three quick filters with their counts: High tier, Live pages, AI phishing.
Each switches on and off by itself and keeps the other filters; one that is on is a white segment with a cross. All
filters and the order are in a sheet under the Filters button. The button names what is set beyond the quick filters
("Filters: review tier, anz, newest first"), so nothing narrows or reorders the queue unseen. Under 600 px it shows how
many instead. "Clear" is there only while something is set.

**Queue**: two lines a row (`queue_row`). First the hostname, with the part before the registered domain in grey
(`host_name`). Then the brand and the age, the AI verdict (or the page state when there is none) and the score. The
tooltip and hidden text say all of it: tier, page, verdict, how sure the AI is, which score.
In the default order "High tier" and "Review tier" are headings over their domains. In another order a high tier row
has a small orange mark instead. Under a tier filter there is neither.

**Case** (`evidence_pane`), top to bottom:

| Part | Says |
|---|---|
| name | the hostname in monospace, its registered domain in bold, a copy button for the registered domain, "and 4 more". "Displayed as" for an international name. "Seen as" for a hostname that is not under the registered domain; the title is then the registered domain alone |
| sentence | the AI verdict and how sure it is, what the page asks for and how we know (form, AI or both), the brand it imitates. Under it the AI's explanation, or what is missing and why |
| picture | the newest screenshot, its page title, age and final URL in full, as text. The mobile one beside or under it |
| facts | Score (`combined` or `name only`), Tier, Page, Brand, First seen, Blocklist, and "If confirmed": what the blocklist would list, in the order of `blocklist.skip_reason` |
| lines that open | "Why it scored 95" (`name 81, page and AI +14`), "Hostnames seen" (`2, in 5 sightings`), "AI name triage". The result stands on the line, the detail opens, one at a time |
| decision | a note, False positive, Benign / parked, and Confirm phishing, the one ink button, which asks first |

- Without a screenshot there is no empty box: what the name scored for stands in its place, open.
- Page is `live`, `down`, `no DNS` or `blocked` once the fetcher has an answer. A page that was live and whose name is
  gone since is `does not resolve, was live before`; one taken down while its name still resolves is `taken down, was
  live before`. Without an answer it says what is known:
  `not looked up yet`, `lookup failed`, `does not resolve`, `not visited yet`, `fetch failed` or `loaded`. It never says
  "not checked".
- A decided domain says who decided what and when, above the note. It offers Reopen and the other decisions, and the
  marks in its case are ink, not orange.
- An official domain cannot be confirmed: the button is disabled and a line says why. The server refuses it too.

**Layout**: from 900 px the head, the queue and the decision stay in place, the picture takes the height that is left,
and an opened line lies over the case, so nothing moves. Under 900 px it is one column: the case, then the queue, with the
decision fixed to the bottom edge.

**Keys**: `j k [ ]` move, `c f b` decide, `n` goes to the note, `o` opens the domain page, `u` takes back the last
decision for 12 seconds. Esc closes an open line or the filter sheet.

**Without JS** a row opens `/domain/<id>`, the filters are a GET form and the decision is a POST form.

triage.js fetches the case, sanitises it and swaps it in. It relies on these hooks (`tests/test_ui_triage.py` looks for
each of them in the rendered page):

| Hook | For |
|---|---|
| `[data-triage][data-total]`, `[data-pane]`, `#evidence[data-domain-id]` | the screen, the place of the case, the case |
| `tbody[data-queue] > tr[data-id]`, `a.q-link[data-select][data-flags]` | the rows; the address of a row and the quick filters it counts in (`high live ai`) |
| `[data-head-stats][data-high][data-live][data-ai]` with `.stat-val`, `[data-queue-count]`, `.page-count` | the counts, kept right after a decision |
| `form[data-decision][data-domain]`, `button[name=status]`, `[data-note]`, `[data-ev-flash]`, `.decision-official` | the decision, its note, the message when it was not saved, the note on an official domain |
| `details[data-fold]`, `details[data-filters]` | a line that stays open on the next domain; the filter sheet |
| `.case-body--shot`, `.case-pic`, `.case-bar`, `img.shot` | measured to fit the picture: `--r1 --r2 --bar --pic-w` go to triage.css |

### The other pages

| Page | For | Contracts |
|---|---|---|
| `/domain/<id>` (app.py, domain.html, triage.*) | everything known about one domain, and the same decision | the same POST; blocklist exclude and include; keys through `data-shortcut`; `[` and `]` step through the queue |
| `/domains` (app.py, domains.html, triage.*) | searching and sorting every stored domain | query `q tier status brand page sort dir`, 200 a page. "Open" counts every tier, so it is larger than the review queue |
| `/reports`, `/reports/<id>` (pages_reports.py, reports_*.html, reports.*) | sending the abuse reports: what needs you first, then sending, sent, closed and setup. One closed strip per draft and per domain with forms; lists fold after 20 rows; a JS-only filter. On a report `a` is always the next step's button: for a site already taken down that is Close report, and the draft or form below stays usable | POST `/reports/create/<domain_id>` and `/reports/<id>/save`, `approve`, `sent`, `reject`, `retry` (a hidden `back` returns to the detail page); tabs by `#id`; `#r<id>` opens an item |
| `/blocklist` (pages_blocklist.py, blocklist_index.html) | what the files list and why, and taking a name out | GET `/blocklist/files/<name>`; POST `/blocklist/rebuild`, `/blocklist/<id>/exclude` (`note`), `/blocklist/<id>/include` |
| `/takedown` (pages_takedown.py, takedown_stats.html) | how fast registrars and hosts act, and what is still up | `scope=confirmed` or `tracked`, which matches `/live/list?show=taken-down` |
| `/ai` (pages_ai.py, ai_overview.html) | spend against the caps, calls and failures | `limit`, 10 to 500 |
| `/czds` (pages_czds.py, czds_index.html) | zone downloads and what they found first | GET only; setup steps lead until credentials are set |
| `/bot` (pages_bot.py, bot_index.html) | approving chats, and what people forward | POST `/bot/chat/<id>/status` (`status` allowed, blocked or pending); setup steps lead until a token is set |

The operations pages share ops.css and ops.js: `input[data-filter-for="<tbody id>"]` filters a table as you type
(`[data-filter-problems]` keeps `tr[data-problem]`, `[data-filter-count]` says how many show), and `[data-copy-path]`
copies a full address. A table with class `ops-short` shows its first ten rows; `ops.show_all(<tbody id>, n, "domains")`
under it is a plain link to the tbody, so ops.css opens the rest through `:target` without JS, and ops.js opens and
closes it in place. A filter always searches every row, and print shows every row the filter left.

Wide tables turn into cards before they would scroll sideways: below 1024 px on the operations pages, below 1000 px on
Reports and Domains, below 900 px on `/live/list`, below 600 px for any other `table--cards` (app.css).

## Adding a page

1. Write `lookalikelog/web/pages_<name>.py` with `register(app, templates, nav)`: append `(path, label)` to `nav`, add the
   routes, and list the module in `register_module_routes()` in app.py. Give the path a group, label, icon and chord in
   `common.py`.
2. The template extends `base.html`, imports `_ui.html`, opens with `ui.page_head` (the same icon as the nav) and uses
   the macros before any new CSS. One ink button, one row of small numbers.
3. New styles go in a page stylesheet and use tokens only: no raw hues, no second accent. New scripts use `CC` and work
   on top of a page that is complete without them.
4. Do the empty state, the error state and the phone layout (390 and 360 px) at the same time as the page.
5. Test that it renders on an empty and on a seeded database, escapes hostile text, keeps the CSP and reads right without
   JS. `tests/test_web.py` and `tests/test_ui_shell.py` pick up new templates and stylesheets on their own.

### Drawing a canvas

```js
CC.ready(function () {
  var stage = CC.$('.hero-stage'), canvas = CC.$('canvas', stage);
  if (!canvas.getContext) { return; }                      // the server-rendered fallback stays
  CC.getJSON(stage.dataset.src).then(function (data) {
    CC.observeSize(stage, function () {
      var c = CC.canvasDPR(canvas);                        // c.ctx in CSS pixels, c.w x c.h
      c.ctx.clearRect(0, 0, c.w, c.h);
      // draw data here
    });
  });
});
```

Show a readout with `CC.tooltip.show({x: e.clientX, y: e.clientY}, [host, details], {kind: 'danger'})`. Hosts in the
payload are attacker-controlled: they reach the page as text only, and links are built from numeric ids.

## Accessibility

- Text 4.5:1; outlines and marks that carry meaning on their own 3:1. `--accent` and `--faint` are never text.
- One `<h1>` a page, landmarks, a `<label>` on every field, a 2 px ink `:focus-visible` ring everywhere.
- Every chart states its numbers in its `aria-label`, or is `aria-hidden` because the text beside it does.
- Live regions are polite (`#cc-toasts`, the feed's state); errors use `role="alert"`.
- Usable from 360 px with no sideways page scroll. Under 900 px and on touch screens, controls are about 40 px tall
  (buttons, icon buttons, fields, filter pills, nav links, panel links), and the search field uses 16 px text so iOS does
  not zoom in.
- Motion answers an action (a dialog, a toast, a changed number) or marks something live. `prefers-reduced-motion` turns
  all CSS animation off; a canvas checks `CC.reducedMotion()` itself.

# LookalikeLog architecture and module contracts

This page is for people who change the code. It says which part does what, which part may write which data,
and the rules that every part keeps. For a first overview read [HOW-IT-WORKS.md](HOW-IT-WORKS.md); for the
isolation of the page fetcher read [SAFETY.md](SAFETY.md) and [FETCHER.md](FETCHER.md).

LookalikeLog finds phishing domains that imitate Australian organisations, mainly from new TLS certificates in
Certificate Transparency (CT) logs. It opens the suspicious pages in an isolated browser and helps a person
get them blocked and taken down.

```
CT logs ──► certstream (Go, 127.0.0.1:8431) ──► ingest ──► scoring ──► Postgres `domains`
CZDS zone files (new names only) ───────────────────────────┤               │
Telegram bot (forwarded messages) ──────────────────────────┘               │
                                                                            ▼
worker jobs:  enrich        DNS, RDAP and network (ASN) lookups, re-check schedule, takedown detection
              fetch  ──HTTP──► fetcher (Playwright) in the VPN container's network ──► internet, VPN only
              judge         AI page check, final_score
              report        drafts and automated channels, rate-limited
              blocklist     hosts, AdGuard, dnsmasq, unbound, RPZ, plain list and JSON files
              czds          daily comparison of zone files
              retention     deletes old screenshots and page files
              housekeeping  deletes old check results and stale domains
web           dashboard (FastAPI, 127.0.0.1:8430; other devices through a private proxy such as `tailscale serve`)
```

RDAP is the registries' lookup service for domain registration data. CZDS is ICANN's service for zone files,
the daily lists of all names under a top-level domain. An ASN is the number of the network that hosts an
address.

## Ground rules (all modules)

- **Only the fetcher contacts suspicious hosts**, and only through the VPN. No other code may open an HTTP or
  TCP connection to a flagged domain or its IP addresses. DNS lookups go to public resolvers (`DNS_RESOLVERS`,
  default 1.1.1.1 and 9.9.9.10, both unfiltered), RDAP goes to the registries of domain names and IP
  addresses, and the lookup from IP address to ASN goes to Team Cymru's DNS service.
- **No automated `.au` lookups.** auDA, the `.au` registry, forbids automated WHOIS and RDAP queries. The code
  never sends one. A person looks up the registrar by hand on <https://whois.auda.org.au/>.
- **Page content is hostile input.** Never render fetched HTML in the dashboard. Serve screenshots only as
  images, with a restrictive CSP (content security policy). Text from pages goes to the AI marked as untrusted
  data.
- **Nothing listens on a public address.** The dashboard, the CT stream server and the published container
  ports use 127.0.0.1. `WEB_HOST` can change the dashboard's address; keep it inside a private network.
- **False positives are the main risk.** In the default mode (`REPORTING_MODE=review`) nothing is reported
  until a person confirms the domain. Confirming it queues the Netcraft report, if `REPORTER_EMAIL` is set,
  and creates drafts or form items for the other channels. Only `REPORTING_MODE=auto` reports domains that
  nobody reviewed, and only under the conditions in step 5 below. All sending is rate-limited.
- **Cost cap.** All AI calls go through `lookalikelog.ai`, which enforces `AI_DAILY_BUDGET_USD` and
  `AI_MONTHLY_BUDGET_USD` with the `ai_calls` table.
- **Keep memory low.** The system should fit on a small server next to other services. Every container has a
  `mem_limit`; together, fetcher and bot included, they add up to less than 4 GB. Postgres is not part of
  that.

## Code layout

| Path | Owner | What |
|---|---|---|
| `lookalikelog/config.py` | core | `settings()` from the environment. A module that needs a new setting reads `os.environ` in its own file and documents it. |
| `lookalikelog/db.py` | core | `await db.pool()` (psycopg 3 async pool, dict rows, autocommit), `connect_sync()`, `jsonb()`, `add_event(conn, domain_id, kind, detail)`, `kv_get`, `kv_set`, `migrate()` |
| `lookalikelog/scoring.py` | core | `default_watchlist().score_hostname(host) -> Hit \| None`; `Watchlist.brands[brand_id].name` and `.official_domains` |
| `lookalikelog/store.py` | core | `await store_hit(conn, hit, source, issuer, ct_log) -> (domain_id, inserted)` |
| `lookalikelog/liveness.py` | core | the one rule for "is this page still live": `LIVE_SQL`, `is_live(row)`, `current_state(row)` (see below) |
| `lookalikelog/worker.py` | core | `Job(name, interval, run, initial_delay=5, enabled_by_default=True)`. A module puts `JOB = Job(...)` in `lookalikelog/jobs/<name>.py`. `run(ctx)` gets `JobContext(settings, log, state)` and returns a small dict that is stored in `kv` as `job:<name>` |
| `lookalikelog/web/common.py` | core | `templates`, `fetchall`, `fetchone`, `reviewer(request)`, `allowed_hosts()`, `host_allowed()`, `origin_allowed()`, the navigation list `templates.env.globals["nav"]`, and `same_origin(request)`. Call `same_origin` on every POST: it refuses a Host outside `WEB_ALLOWED_HOSTS` (default: loopback plus `WEB_PUBLIC_HOSTNAME`) and every POST that a browser sent from another site. A middleware refuses every request whose Host is not allowed (DNS rebinding). |
| `lookalikelog/web/pages_<mod>.py` | module | `def register(app, templates, nav)`: adds routes and calls `nav.append((path, label))`. Templates are `lookalikelog/web/templates/<mod>_*.html` and extend `base.html`. [UI.md](UI.md) has the components. |
| `lookalikelog/ai/api.py` | ai | the public AI functions (see the docstrings). Other modules import only this file. |
| `lookalikelog/confidence.py` | ai | `compute_final_score(domain, page, ai) -> (int, reasons)` and `snapshot_on_domain(page, registered_domain)`. `NO_EVIDENCE_CAP = 89`: without a loaded snapshot **on the domain itself** that asks for credentials, plus an AI phishing verdict, `final_score` never goes above 89, whatever the settings. The lowest scores for the blocklist and for automatic reports are 90 or more and rely on this. |
| `lookalikelog/fetch_client.py` | fetch | the worker's client for the fetcher API |
| `fetcher/` | fetch | the fetcher image and `fetcher/compose.yaml` (the VPN and the fetcher). `vpn.env.example` and `scripts/verify-sandbox.sh`, the isolation test, belong to it too. |
| `migrations/NNN_<mod>.sql` | module | number ranges: 010 enrich, 020 fetch, 030 ai, 040 reporting, 050 blocklist, 060 czds, 070 bot, 080 and up core. Additive only: new tables, `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`. |
| `tests/test_<mod>.py` | module | pytest. They must run without a network or a database (mock them). Tests that need Postgres are in `tests/integration/`. |

[CONTRIBUTING.md](../.github/CONTRIBUTING.md) has the full table of modules, files and tests. If a change
touches another module's files or core files, say so in the pull request. To add a package, edit
`requirements.in`, regenerate `requirements.txt` with the command at the top of that file, and say why in the
pull request.

## Database

`domains` (`migrations/001_init.sql`) has one row per registrable domain: the part of a name that a person can
register, worked out with the Public Suffix List, its private section included. Who writes which columns:

| Columns | Written by |
|---|---|
| identity, `score`, `tier`, `reasons`, `hostnames`, `sightings`, `first_seen`, `last_seen`, `issuer`, `ct_log`, `source` | ingest, czds and bot, through `store_hit` (the `rescore` command updates the score columns) |
| `status`, `status_changed_at`, `status_by`, `notes` | the dashboard, so a person, only. `open`, `confirmed`, `false_positive`, `benign` |
| `dns_state`, `ips`, `asn`, `as_name`, `ip_country`, `registrar*`, `hosting_abuse_email`, `rdap_status`, `registered_at`, `enriched_at`, `next_check_at`, `check_count`, `takedown_at`, `takedown_signal` | enrich |
| `live_state`, `first_live_at`, `last_live_at`, `page_score` | fetch |
| `ai_verdict`, `ai_confidence`, `ai_brand`, `final_score` | ai (the judge job) |
| `reported_at` | reporting |
| `blocklisted`, `blocklist_expires_at` | blocklist |

`store_hit` also brings the next check forward, extends the watch window and clears `takedown_at` when a new
certificate appears.

`live_state` is what the fetcher saw on its last visit, and it visits only names that resolve and have no
takedown. A page that was live keeps `live` for good once its name is gone. Never count, filter or show it on
its own. `lookalikelog/liveness.py` has the rule, the same one the blocklist uses: `LIVE_SQL` in a query,
`is_live(row)` and `current_state(row)` for a row (`r | current_state` in a template). A name that is gone
(`nxdomain`), or a takedown after the last live check, is not live. The column is not corrected, because
enrich reads `down` as a takedown signal (`http_gone`).

Tiers come from the domain-name score: `watch` 40 to 59, `review` 60 to 74, `high` 75 and up (the defaults of
`STORE_THRESHOLD`, `REVIEW_THRESHOLD` and `HIGH_THRESHOLD`). The re-check window `watch_until` ends 14 days
after the last certificate (`WATCH_DAYS`).

`domain_events.kind` is the timeline of a domain. Values in use: `first_seen`, `reappeared`, `status`,
`dns_resolves`, `nxdomain`, `went_live`, `page_down`, `taken_down`, `ai_verdict`, `ai_triage`, `final_score`,
`reported`, `blocklisted`, `unblocklisted`, `blocklist_excluded`, `blocklist_included`, `czds_new_delegation`
and `bot_forward`.

Other tables: `checks`, `pages`, `ai_calls`, `reports` (one row per domain and channel), `report_attempts`,
`ingest_stats`, `czds_zones`, `czds_runs`, `bot_chats`, `bot_messages` and `kv`.

## Pipeline order for one domain

1. **Stored** by ingest, czds or the bot, when the domain-name score is 40 or more. The first check is due at
   once.
2. **enrich**: DNS, RDAP and ASN. It also sets the next check, with growing gaps over the watch window.
3. **fetch**: for names that resolve and are in tier review or high, or confirmed. The fetcher takes a mobile
   snapshot each time and adds a desktop one in the first round. This writes `pages`, `live_state` and
   `page_score`.
4. **judge**: the AI checks the page, if there is an API key and budget left, and the `ai_*` columns are
   written. `final_score` is recomputed with `confidence.py` whenever one of its inputs changes, also without
   AI.
5. **report**, in one of two cases:
   - a person confirmed the domain (`status = confirmed`): the Netcraft report is queued, everything else
     becomes a draft or a form to fill in by hand ([REPORTING.md](REPORTING.md));
   - `REPORTING_MODE=auto` and nobody decided yet: only the Netcraft report, and only when `final_score` is at
     least `max(90, AUTO_REPORT_MIN_FINAL_SCORE)`, the AI says phishing (confidence 0.7 or more), the newest
     snapshot on the domain itself asks for a password, a one-time code or card details, and
     `scripts/verify-sandbox.sh` passed in the last 30 days.
6. **blocklist**: confirmed domains, and open ones with a `final_score` of at least
   `max(90, BLOCKLIST_MIN_FINAL_SCORE)` and an AI phishing verdict (0.7 or more). So a domain can be listed
   before a person has looked at it. The files stay on the server unless you publish them.
   - Never listed: `false_positive`, `benign`, official domains, and domains that a reviewer excluded.
   - Domains found through CZDS are held back unless `BLOCKLIST_CZDS_TERMS_OK=yes`.
   - Only the hostnames seen are listed, without their parent domain, in three cases: the brand is only in a
     subdomain; the registered domain is a shared platform; or nobody reviewed it and it was registered more
     than 365 days before it was first seen. The domain page shows which case applies before a reviewer
     confirms.
   - Entries expire after `BLOCKLIST_DAYS` (90), unless the site is still live.
7. **Takedown**: enrich keeps checking domains that are confirmed, reported or judged phishing, every hour for
   up to `ENRICH_TRACK_DAYS` (30). It records `takedown_at` when the name no longer exists (NXDOMAIN), the
   registry put it on hold, or the fetcher saw the page go away.

# Reporting

LookalikeLog reports phishing domains so that they get blocked and taken down. The main risk is a false
report: it can take down the website of an honest business. So by default nothing is reported until a person
confirms a domain.

Confirming is also the decision to report. After it:

- **Netcraft** gets its report automatically, without a second check. Netcraft is a company that gets phishing
  sites blocked and removed, and its interface accepts automated reports. This needs `REPORTER_EMAIL`, which
  is empty at first.
- **Everything else is a draft.** E-mails and web forms wait on the `/reports` page. A person checks each one
  and sends it.

All outgoing reports are limited in number per hour.

![Reports page with made-up data: number tiles for e-mail drafts, web forms and sent reports, and a list of e-mail drafts to hosting providers, registrars and brands, each with a Review button.](images/reports.webp)

*The reports page. The domains in the picture are made up.*

- [Modes](#modes)
- [Channels](#channels)
- [What happens to a domain](#what-happens-to-a-domain)
- [What a report contains](#what-a-report-contains)
- [Rate limits and retries](#rate-limits-and-retries)
- [Settings](#settings)
- [Turning reporting on, step by step](#turning-reporting-on-step-by-step)
- [For developers](#for-developers)

## Modes

Set `REPORTING_MODE` in `.env`.

| Mode | What happens |
|---|---|
| `off` | The worker creates nothing and sends nothing. You can still create drafts on the dashboard and send them yourself. |
| `review` (default) | Only domains that a person **confirmed** are reported. The Netcraft report is queued and sent without another check, if `REPORTER_EMAIL` is set. E-mails and web forms are drafts on `/reports`. |
| `auto` | As `review`. In addition, domains that **nobody has reviewed** are reported to Netcraft if they meet every rule below. Their e-mails and web forms are made only after a person confirms the domain. |

Any other value counts as `review`, and the dashboard shows a warning.

### Rules for automatic reports

These rules are for domains that nobody has reviewed, in mode `auto`. All of them must hold. They are checked
when the report is planned, and again just before it is sent.

- The domain is open: not marked as false positive or benign, and not taken down.
- The combined score is at least `AUTO_REPORT_MIN_FINAL_SCORE` (90). The program never goes below 90, whatever
  the setting says. A value above 100 turns automatic reports off.
- The AI verdict is phishing, with a confidence of at least 0.7.
- The **newest** page snapshot loaded, and it asks for a password, a one-time code or card details on the
  domain itself. A form on another site, after a redirect, does not count.
- The isolation test of the page fetcher passed in the last 30 days. `scripts/verify-sandbox.sh` writes
  `data/sandbox_verified.json` when every check passes, and deletes it when one fails.
- It is not a `.gov.au` domain and not an official domain of a brand on the watchlist.

The combined score (`final_score` in the code) adds the page and the AI verdict to the name score. It stops at
89 without both an AI phishing verdict and a page that asks for a password, a code or card details. So a
suspicious name alone can never cause a report.

## Channels

| Channel (`reports.channel`) | Kind | Sent by | Why | How to enable |
|---|---|---|---|---|
| `netcraft` | API | worker, automatically | The only free channel built for automated phishing reports that our research found (Netcraft Report API v3). | Set `REPORTER_EMAIL`. The API needs it and sends the result of the analysis there. Use a role mailbox on a domain you own: reporters with free mail addresses get results later, and anonymous reports get no credit. Try `NETCRAFT_TEST=true` first (see below). `NETCRAFT_ENABLED=false` turns the channel off. |
| `registrar_abuse` | e-mail draft | a person (SMTP or own mail program) | Registrars must act on abuse reports (ICANN RAA 3.18.1 and 3.18.2; .au Licensing Rules 2.11.16, 2.11.17 and 2.16.3). | Always drafted. The address comes from RDAP, the public registration data. **For `.au` there is no address**: auDA's WHOIS Policy 5.1 forbids automated look-ups. Look up "Registrar Abuse Contact Email" by hand at https://whois.auda.org.au/ and type it in. |
| `hosting_abuse` | e-mail draft | a person | The network that hosts the page can remove it. These contacts can be wrong, and can even belong to the operator of the site. | Drafted when the IP address or the hosting contact is known and the site is not behind Cloudflare. For Cloudflare, the form below is used. |
| `brand:<brand_id>` | e-mail draft | a person | The imitated brand's own mailbox for scam reports, **only if it was verified** on the brand's official page. The e-mail says at the start that it reports a website, and that nobody received a message. | Automatic for the 27 watchlist entries with a verified mailbox. Centrelink and Medicare use the mailbox of Services Australia. Australia Post asks for no screenshots, so none is attached. |
| `brand_form:<brand_id>` | web form | a person | Brands that have only a web form: Linkt (it needs an image, so download the JPEG), Vodafone and AGL. | On by default. Remove `brand_form` from `REPORT_MANUAL_CHANNELS` to stop it. |
| `scamwatch` | web form | a person | Scamwatch passes scam websites to the takedown service of the National Anti-Scam Centre. The form has a CAPTCHA. Never include personal details. | On by default. |
| `google_safe_browsing` | web form | a person | Google's warning list for browsers. It has no interface for automated reports that we can use. | On by default. |
| `microsoft_smartscreen` | web form | a person | Microsoft's warning list. A guest form with a CAPTCHA. | On by default. |
| `cloudflare_abuse_form` | web form | a person | For sites behind Cloudflare. Your name, e-mail address and the URLs may be passed on to third parties. | On by default, only for sites behind Cloudflare. |
| `auda_dns_abuse` | web form | a person | The general form of auDA, the `.au` administrator. auDA names it as the way to report DNS abuse. | On by default, only for `.au` domains. |
| `reportcyber` | web form | a person | ReportCyber is for victims who report a crime to the police, not for reports about other people's websites. | Off. Add `reportcyber` to `REPORT_MANUAL_CHANNELS` if you want it on the list. |
| `apwg_report` | web form | a person | The form of the Anti-Phishing Working Group is made for people who forward a message they received. | Off. Add `apwg_report` to `REPORT_MANUAL_CHANNELS`. |

**Abuse addresses that may be the attacker's are never used.** A report sent there would warn the attacker,
and show them the evidence and your address. LookalikeLog does not fill in an abuse address that is:

- on the reported domain itself, such as `abuse@<the phishing domain>`, or on one of its subdomains
- on another domain that LookalikeLog has stored as open or confirmed

The draft then has no recipient and shows a red warning. It gets no mail link, **Approve and send** refuses
such an address, and the worker skips an e-mail that is already queued to one. Shared platforms such as
`weebly.com` and `wix.com` are the exception: there the phishing site belongs to one customer, so the address
of the platform is right. The list is `SHARED_PLATFORMS` in `lookalikelog/blocklist.py`.

### Channels that are not used

The dashboard lists these too.

- Spamhaus Submission Portal API: it is not clear if it accepts phishing, and how its rule against bots
  applies.
- APWG eCrime eXchange: for paying members only.
- Cloudflare Abuse Reports API: needs a special permission on a Cloudflare account.
- Google Web Risk Submission API: closed to new contracts.
- PhishTank: new users cannot register.
- ASD Cyber Threat Intelligence Sharing: for approved partners only.
- Microsoft Graph `urlThreatSubmission`: a test version for an organisation's own accounts.
- URLhaus: does not accept phishing.
- ACMA spam forwarding: only for messages that you received yourself.
- auDA complaint: only after the registrar has had 30 days. Send it by hand.
- Automated `.au` WHOIS and RDAP look-ups: forbidden by auDA.

The research of November 2026 found no Australian channel that accepts automated reports from third parties,
so every Australian channel is a draft. `NETCRAFT_API_KEY` is not used either: the Netcraft report interface
takes no key.

## What happens to a domain

1. **A person confirms it.** Within about a minute the worker creates one report for each channel that
   applies: Netcraft in the queue, e-mails and web forms as drafts. **Create reports** on `/reports` does the
   same at once. There is never more than one report for each domain and channel.
2. **Netcraft is sent** by the worker within the rate limit. Until then you can stop it with **Cancel** on
   `/reports`. If `REPORTER_EMAIL` is empty, there is no Netcraft report. If you set it later, the worker also
   reports the domains that were confirmed in the last 30 days (`REPORT_LOOKBACK_DAYS`) and are not taken
   down.
3. **E-mail drafts** start from a template. If AI is on, an AI draft replaces the template text, and
   LookalikeLog always adds its own disclosure and signature. Change anything you like; a later AI draft never
   replaces your changes. Then choose one:
   - **Approve and send (SMTP)**, if SMTP is set up and the domain is still confirmed. The worker sends it
     within the rate limit, with the screenshot as a JPEG unless the recipient asks for none.
   - **Open in my mail client**, or copy the text. Send it yourself, then press **Mark as sent**.
4. **Web forms:** open the official link, copy the prepared fields, submit the form, and press **Mark as
   done**.
5. **Reject draft** or **Not applicable** closes an item for good. It is not created again.
6. If the domain is later marked as false positive or benign, everything that still waits for it is skipped.

A domain counts as reported after the first report is sent, or after you mark an e-mail or a form as done.
Each one is written to the history of the domain.

Every 6 hours the worker asks Netcraft for the state of each submission, until it is final or 30 days old. The
state is shown on `/reports`.

**Test submissions.** With `NETCRAFT_TEST=true`, reports go to Netcraft's development address. They do not
count as reports: the item is closed with the note "test submission (NETCRAFT_TEST)". When you remove the
setting, the worker queues those domains for the real address. That covers confirmed domains within
`REPORT_LOOKBACK_DAYS`, and unreviewed domains that still meet every rule for automatic reports. For older
ones, use **Retry** on `/reports`.

## What a report contains

An e-mail report is made from these facts:

- what was seen, and when
- the URLs from the snapshots that are the evidence. They must be on a hostname that appeared in a certificate
  for this domain. So a phishing page that redirects to the real brand cannot get the brand reported. A page on a
  hacked business site that sends visitors to the business's own home page cannot get that home page reported.
  If there is no usable snapshot, the report names the home page of up to five hostnames that were seen for
  this domain, or of the domain itself
- when the domain was first seen in the Certificate Transparency logs, and the name of the log
- the fields that the page asks for, the time of the snapshot and the browser profile. The text says "from an
  Australian network" only if the snapshot used the VPN address that the isolation test checked
- the certificate issuer, the registration date and the registrar
- the IP addresses and the network
- the screenshot, unless the recipient asks for none
- the imitated brand and its official site

E-mail reports also say how the site was found, whether a person reviewed it, and that the report is made in
good faith. They ask the recipient to say so if the site is legitimate.

The Netcraft report and the prepared texts for web forms are shorter: the URL, the imitated brand, what the
page asks for, when it was found and whether a person confirmed it. The Netcraft report also has the
screenshot, if there is one. The Microsoft form gets only the URLs, the threat type and the language.

All reports use neutral words such as "appears to impersonate". The name of the reviewer is never included.

## Rate limits and retries

- `REPORT_RATE_PER_HOUR` (10) limits all attempts to send a report, failed ones included.
- `REPORT_CHANNEL_MIN_INTERVAL_S` (60) is the shortest time between two reports on the same channel.
- Over the limit, reports **wait**. Nothing is dropped. If a service answers "too many requests" (HTTP 429),
  its channel pauses for the time the service asks for, or 15 minutes.
- Other failures are tried again after 5 minutes, 15 minutes, 1 hour and 3 hours. After 5 attempts
  (`REPORT_MAX_ATTEMPTS`) the report is marked as failed. With a higher limit, the later waits are 12 hours.
  Permanent errors, such as a refused login or address, fail at once. You can retry a failed report on the
  dashboard.
- A queued report whose channel is no longer set up waits, and is checked again every 15 minutes.
- If the worker stops in the middle of sending, nobody knows if the report arrived. After 15 minutes it
  becomes `failed` with the note that the outcome is unknown. It is never sent again by itself. Look in the
  Netcraft results or in your mailbox, and use **Retry** only if it did not go out.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `REPORTING_MODE` | `review` | `off`, `review` or `auto` |
| `AUTO_REPORT_MIN_FINAL_SCORE` | 90 | combined score needed for automatic reports; never below 90, and above 100 turns them off |
| `REPORT_RATE_PER_HOUR` | 10 | limit for all reports together; 0 holds everything |
| `REPORTER_EMAIL` | empty | your contact address. Without it nothing goes to Netcraft, and drafts ask you to add contact details |
| `REPORTER_NAME` | `LookalikeLog` | name in the signature |
| `REPORT_CHANNEL_MIN_INTERVAL_S` | 60 | seconds between two reports on one channel |
| `REPORT_MAX_ATTEMPTS` | 5 | attempts before a report is marked as failed |
| `REPORT_LOOKBACK_DAYS` | 30 | the worker creates reports for a confirmed domain this many days after the decision |
| `REPORT_AI_DRAFTS` | `true` | AI text for e-mail drafts, within the AI spending limits |
| `REPORT_AI_DRAFTS_PER_RUN` | 3 | AI drafts in one run of the job |
| `REPORT_MANUAL_CHANNELS` | all except `reportcyber` and `apwg_report` | list of web-form channels, separated by commas, plus `brand_form` |
| `NETCRAFT_ENABLED` | `true` | `false` turns Netcraft off |
| `NETCRAFT_TEST` | `false` | `true` sends to Netcraft's development address |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | empty | mail server for approved drafts; off unless **all five** are set |

After a change, run `docker compose up -d --force-recreate worker web`.

**About SMTP.** Port 465 uses TLS from the start. On any other port the server must offer STARTTLS, or nothing
is sent. Certificates are checked. `SMTP_FROM` is the sender and `REPORTER_EMAIL` the reply address. Some mail
servers write the public IP address of your machine into the message headers, where every recipient can read
it. Use a provider that does not, or send the drafts from your own mail program.

## Turning reporting on, step by step

1. Use the default mode for some days with `REPORTER_EMAIL` empty, and check your own decisions.
2. Create a role mailbox on a domain you own, such as `reports@<your domain>`. Do not use a personal address.
3. Set `NETCRAFT_TEST=true` and `REPORTER_EMAIL` together, and recreate `worker` and `web`. Every domain
   confirmed in the last 30 days now goes to the test address once. `/reports` shows these items as test
   submissions.
4. Remove `NETCRAFT_TEST` and recreate the services. The same domains are now reported for real.
5. Optional: set the five `SMTP_...` settings, so that the worker can send the e-mail drafts that you approve.
6. Use `auto` only if the isolation test of the page fetcher passes every week, and you have seen in `review`
   mode that high scores are right. The [timer](SELF-HOSTING.md#systemd-timers) runs the test for you.

## For developers

- The code is in `lookalikelog/reporting/`. The job `report` (`lookalikelog/jobs/report.py`) runs every 60
  seconds, and `lookalikelog/web/pages_reports.py` is the dashboard page.
- The channels come from the research in `docs/research/au-reporting.*` and `docs/research/intl-reporting.*`.
  `tests/test_reporting.py` compares `lookalikelog/reporting/channels.py` with those files, so that they stay
  the same.
- The tables are in `migrations/040_reporting.sql`. A report is `pending_review` (waits for a person),
  `approved` (queued), `sending`, `sent`, `failed`, `rejected` or `skipped` (no longer qualifies).
  `report_attempts` records every attempt to send a report; rows older than 180 days are deleted. Answers are in
  `reports.response`, and the Netcraft ID or the mail's Message-ID is in `reports.external_id`.
- The limit of 90 is fixed in `lookalikelog/reporting/conf.py` (`HARD_MIN_AUTO_SCORE`). It depends on
  `NO_EVIDENCE_CAP` (89) in `lookalikelog/confidence.py`.
- Check the brand pages in `au-reporting.yaml` again every quarter. Update that file and then `channels.py`;
  the tests fail until both agree.
- Open questions: auDA (a small number of RDAP look-ups for abuse reports), Netcraft (rate limits and a
  `source` ID), the National Anti-Scam Centre (sharing data with researchers) and ASD (partner status).

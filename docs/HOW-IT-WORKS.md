# How LookalikeLog works

LookalikeLog looks for phishing sites: web pages that copy a bank, a government service or a shop to steal
passwords and card details. It watches for new website names that imitate Australian organisations, opens the
suspicious ones in an isolated browser, and shows the evidence to a person, who decides what happens next.

This page explains each step, the scores, the work of a reviewer, and what the program cannot see. For the
safety rules, read [SAFETY.md](SAFETY.md). For the code, read [ARCHITECTURE.md](ARCHITECTURE.md).

- [Why certificates](#why-certificates)
- [What it does](#what-it-does)
- [Step by step](#step-by-step)
- [Tiers and scores](#tiers-and-scores)
- [What a reviewer does](#what-a-reviewer-does)
- [Known gaps](#known-gaps)

## Why certificates

A website needs a TLS certificate to use HTTPS, the padlock in the browser. Major browsers only accept a
certificate that has been recorded in Certificate Transparency (CT) logs. These logs are public lists that
anyone can read. So nearly every certificate that works in a browser can be found there, with the hostnames it
was issued for.

This makes the logs a useful early signal. A name such as `mybank-login.example` can appear in a log soon
after its certificate is issued, before anybody has reported the site. The logs are free to read, and reading
them does not touch the suspicious site.

A certificate proves very little by itself. It does not say that a site is dangerous, and it does not show the
page. That is why a name is only the first step here.

## What it does

- **Who it protects.** A watchlist of 87 organisations and services used in Australia: banks, government,
  superannuation (pension) funds, phone companies, shops, post, toll roads, energy, transport, insurance,
  payments and others.
- **Who gets reports.** Netcraft (a company that gets phishing sites blocked and removed), domain registrars,
  hosting providers, brands and Australian reporting channels.
- **Which blocklists it writes.** Files for hosts files, AdGuard Home, Pi-hole, dnsmasq, Unbound and RPZ (a
  blocklist format for DNS servers), plus a plain list and JSON.
- **What it measures.** When a site disappears, and how long each registrar and hosting network took.
- **What is optional.** The isolated browser behind a VPN, and the AI model, which has a daily and a monthly
  spending cap. Two more sources of names are optional too: ICANN zone files (CZDS, see [CZDS.md](CZDS.md))
  and suspicious messages that people forward to a Telegram bot. All of these are off until you set them up.

## Step by step

```mermaid
flowchart TB
    CT["CT logs"] --> CS["certstream<br/>local websocket"]
    CS --> ING["ingest and<br/>name score"]
    CZDS["CZDS zone files<br/>optional"] --> ING
    BOT["Telegram forwards<br/>optional"] --> ING
    ING --> DB[("Postgres")]
    DB --> EN["enrich<br/>DNS, registration, hosting"]
    EN --> FE["fetch job"]
    FE -->|"HTTP and token"| FT["fetcher<br/>isolated Chromium"]
    FT -->|"VPN tunnel only"| NET(("suspicious<br/>site"))
    FE --> JU["AI verdict and<br/>combined score"]
    JU --> RV{"human review<br/>dashboard"}
    RV -->|"confirmed"| REP["Netcraft report<br/>and drafts"]
    RV -->|"confirmed"| BL["blocklist files"]
    JU -->|"not reviewed: score 90+<br/>and AI phishing 0.7+"| BL
    JU -.->|"auto mode only,<br/>strict rules"| NC["Netcraft report"]
    EN --> TD["takedown timing"]
```

1. **Read the logs.** `certstream-server-go`, a separate open-source program, follows the CT logs. By default
   it uses Google's public list of logs. It passes new entries to LookalikeLog on the same machine.
2. **Score the name.** Each hostname is compared with the watchlist. Names below 40 points are dropped. The
   rest are stored, one row for each registered domain, with the reasons for every point.
3. **Collect facts.** The enrich job asks public DNS resolvers where the domain points. It asks RDAP, the
   public registration data service, who the registrar is. It also finds the hosting network and its abuse
   contact. It never connects to the domain itself. Registration data for `.au` names is not looked up at all,
   because auDA, which manages `.au`, does not allow automated queries.
4. **Open the page.** The fetcher opens the home page of open or confirmed domains in the review and high
   tiers, once their name works in DNS. It runs in a container that can only reach the internet through a VPN.
   The first visit uses a mobile and a desktop browser profile. Later visits follow after about 1, 6 and 24
   hours, then daily while the domain is watched.
5. **Ask the AI model.** The model gets a screenshot and facts about the page. It answers with a verdict
   (phishing, suspicious, benign, parked or error), how sure it is from 0 to 1, the imitated brand, what the
   page asks for and a short explanation.
6. **Combine the evidence.** The name score, the page and the AI verdict give one combined score. See
   [Tiers and scores](#tiers-and-scores).
7. **A person decides.** The review queue lists open domains in the review and high tiers, the high tier
   first. See [What a reviewer does](#what-a-reviewer-does).
8. **Report.** In the default mode, reports are made only for domains that a person confirmed. The Netcraft
   report is then sent by the program, if `REPORTER_EMAIL` is set. Everything else is a draft or a checklist
   for a person. [SAFETY.md](SAFETY.md#what-is-sent-and-when) has the exact rules.
9. **Block.** The blocklist contains confirmed domains. It also contains domains that nobody has reviewed yet,
   if their combined score is 90 or more and the AI model said phishing with a confidence of 0.7 or more.
   Sometimes only the exact hostnames are listed, so that an honest site is not blocked: when the brand name is
   only in a subdomain, when the site is on a shared hosting platform, or when nobody has reviewed the domain
   and it was registered more than a year before it was first seen here. An entry is removed 90 days after it
   was listed or last seen online, whichever is later (`BLOCKLIST_DAYS`). Domains found only through CZDS and
   domains that you exclude are left out. The files stay on your machine unless you publish them yourself.
10. **Time the takedown.** Domains that are confirmed, reported or judged as phishing by the AI model are
    checked every hour for 30 days, and their pages every 2 hours if the fetcher is running. A site counts as
    taken down when its name no longer exists or its page is gone, two checks in a row, or when the registrar
    or registry puts the domain on hold.

A domain is watched for 14 days after its last new certificate. If a site comes back with a new certificate
after a takedown, tracking starts again.

## Tiers and scores

There are two scores. The **name score** uses only the hostname. The **combined score** adds what the page
shows and what the AI model says.

### The name score and the tiers

| Name score | Tier | What happens |
|---|---|---|
| 0 to 39 | none | Not stored. |
| 40 to 59 | watch | Stored and checked in DNS. Not in the review queue, and normally not opened. |
| 60 to 74 | review | In the review queue. The page is opened and sent to the AI model, if those parts are on. |
| 75 to 100 | high | The same, at the top of the queue. |

Points come from signs such as these:

- a brand name in the registered domain (45 points) or only in a subdomain (35 points);
- a spelling that is one letter away from a brand, letters from other alphabets that look the same, or digits
  and letter pairs used as letters (`0` for `o`, `rn` for `m`);
- bait words such as "login" or "verify", up to 25 points in total;
- Australian words in the name, or a domain ending that is often abused;
- a brand's real domain written inside a longer name.

Short brand names such as `anz` or `ato` only count together with a bait word or an Australian word, because
the same letters appear in many harmless names. The brands' official domains in the watchlist and all
`.gov.au` names are never flagged.

The limits 40, 60 and 75 are the defaults of `STORE_THRESHOLD`, `REVIEW_THRESHOLD` and `HIGH_THRESHOLD`. The
watchlist is [config/watchlist.yaml](../config/watchlist.yaml).

### The combined score

The combined score starts with the name score. The main changes are:

| Evidence | Points |
|---|---|
| Page asks for a password | +15 |
| Page asks for card details | +15 |
| Page asks for a one-time code | +10 |
| These three together | at most +25 |
| Page text names the brand that the domain imitates | +8 |
| A form sends its data to another domain | +5 |
| Overall rating of the page, from its forms and text | -10 to +10 |
| Page has no form and names no brand | -10 |
| Site redirects to a brand's official site | -5 |
| AI verdict "phishing" | up to +15 |
| AI verdict "suspicious" | up to +5 |
| AI verdict "parked" | down to -25 |
| AI verdict "benign" | down to -30 |
| AI model names the same brand as the watchlist | +5 |

The points of the AI verdict are multiplied by its confidence, from 0 to 1. The domain page lists every reason
with its points.

### Why 90 is special

A score of 90 or more needs two independent signs:

1. the domain's own page asks for a password, a one-time code or card details, **and**
2. the AI model says phishing with a confidence of 0.7 or more.

If one of them is missing, the combined score stops at 89. No setting raises this limit. So a suspicious name
alone can never reach 90, and neither can the opinion of the AI model alone. Unreviewed domains only get onto
the blocklist, or into an automatic report, from 90 points.

There is also a limit in the other direction. If a page with a brand-like name asks for passwords, card
details or identity details, the words "benign" or "parked" from the AI model cannot by themselves push the
score below 70, or below the score it had before the verdict if that was lower. This limits the damage when a
page fools the model.

## What a reviewer does

![Domain page in the dashboard, with sample data: combined score 100, the steps from the CT log to the takedown, the decision buttons, a screenshot of a sample sign-in page and the AI verdict](images/domain.webp)

*The page of one domain, after it was confirmed, reported and taken down. The domain and the screenshot are
sample data.*

The reviewer opens the next domain in the queue and checks:

- **The screenshot.** Does the page copy the look of an organisation? Does it ask for something secret?
- **The name.** The page shows the exact spelling and why the name was flagged.
- **The AI verdict.** It is a second opinion with a short explanation. It can be wrong.
- **The facts.** Registrar, hosting network, certificate, dates and earlier snapshots. A real business with a
  similar name often has an older domain and its own content.

Then the reviewer chooses one of these:

| Decision | Use it when | What follows |
|---|---|---|
| **Confirm phishing** | You have seen enough evidence that the site imitates somebody to deceive people. | The domain normally goes onto the blocklist. The Netcraft report is sent, if reporting is set up. Drafts for the other channels appear on the Reports page. The evidence is kept. |
| **False positive** | The name looked suspicious, but the site is legitimate. | Off the blocklist. Waiting reports are stopped. Page and DNS checks stop. |
| **Benign / parked** | The site is harmless, empty or for sale. | The same as a false positive. |
| **Reopen** | An earlier decision was wrong or the site has changed. | The domain is open again. |

A note can be saved with each decision. When you are not sure, leave the domain open. It stays in the queue,
and a later snapshot may show more.

A confirmation has effects outside your machine. Before you confirm the first domain, please read
[what is sent, and when](SAFETY.md#what-is-sent-and-when).

## Known gaps

LookalikeLog is alpha software, and it finds only a part of all phishing. "Not flagged" never means "safe".

- **Hacked websites.** A phishing page on a path of an existing site, such as `someplumber.example/bank/`,
  needs no new certificate. Nothing new appears in the logs.
- **Shared hosting names.** Some platforms use one wildcard certificate for all their customers, for example
  `*.pages.dev`. The name of a single customer site then does not appear in the logs.
- **Names without a brand.** Only names that contain or resemble a brand on the watchlist are found. A
  phishing site with a random name is missed, and so is every brand that is not on the list.
- **Home page only.** The fetcher opens the home page, not deeper links. A phishing page that only works with the
  full link from an SMS stays hidden.
- **Hiding.** Many phishing pages show a harmless page to VPN and data centre addresses, to visitors from
  other countries or to automated browsers. A blank page, a CAPTCHA or a redirect to the real brand is
  therefore not proof that a site is harmless.
- **New `.au` domains.** The zone files in CZDS do not include `.au`. A new `.au` name is only found when it
  gets a certificate or somebody forwards it to the bot.
- **Gaps in the stream.** If the ingest program restarts while the database is down, the hits waiting in
  memory are lost. They are not read again from the logs.
- **Mistakes.** Both the name score and the AI model can be wrong in both directions. That is why a person
  makes the decision.

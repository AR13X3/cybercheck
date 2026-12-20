<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img src="docs/images/logo-light.svg" width="320" alt="LookalikeLog">
</picture>

# Finds phishing sites that copy Australian brands

LookalikeLog watches the public logs of new TLS certificates (every `https` site needs one) for names that
imitate Australian banks, government services, delivery companies, toll roads and others.

It opens suspicious pages in an isolated browser, asks an AI model what the page imitates, and gives a person
the evidence to confirm it, report it and block it.

[![CI status](https://github.com/AR13X3/lookalikelog/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AR13X3/lookalikelog/actions/workflows/ci.yml?query=branch%3Amain) [![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-5c6069)](LICENSE) [![Python 3.13](https://img.shields.io/badge/python-3.13-5c6069)](Dockerfile) [![Status: alpha](https://img.shields.io/badge/status-alpha-5c6069)](#limits-and-responsible-use)

<img src="docs/images/review-queue.webp" width="100%" alt="Review queue with made-up data. On the left, a list of suspicious domains with their scores. On the right, one case: a sample myGov sign-in page, the AI verdict 'Phishing, 96% sure', and buttons to confirm phishing or reject it.">

*The review queue. All data is made up: names that end in `.example` are reserved, and nobody can register them.*

Built with Python, FastAPI, PostgreSQL, Docker, Playwright (which controls the Chromium browser) and the Claude
API. More than 1,700 unit tests and 250 integration tests run on every pull request.

## How it works

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works-light.svg" width="100%" alt="Diagram of the six steps: new certificates, name score, look-up, isolated browser, AI verdict, a person decides. Only the isolated browser reaches the suspicious site, through a VPN. By default, reports come only after the person's decision. The blocklist has two sources: the person's decision, and a high score together with an AI phishing verdict.">
</picture></p>

1. **New certificates.** LookalikeLog reads new names live from the public Certificate Transparency (CT) logs.
2. **Name score.** It compares each name with a list of 87 organisations and services used in Australia, and
   gives it 0 to 100 points. Names below 40 are dropped.
3. **Look-up.** It looks up the registration and hosting of the domain, without contacting the site.
4. **Isolated browser.** From 60 points, it opens the page through a VPN and takes phone and desktop screenshots.
5. **AI verdict.** Claude, an AI model from Anthropic, says what the page imitates and what it asks for.
6. **A person decides.** Confirming a domain puts it on the blocklist (local files) and prepares the reports.

The page and the AI verdict turn the name score into a combined score. From 90 points, a domain can go on the
blocklist even before a person reviews it. More: [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

## Built to fail safely

- Only the isolated browser (the "fetcher") opens suspicious sites. If the VPN drops, it cannot reach any site.
- [A script](scripts/verify-sandbox.sh) tests this, also with the VPN stopped: see [docs/SAFETY.md](docs/SAFETY.md).
- Page content is treated as hostile: the dashboard never shows a site's HTML, and the AI gets no tools.
- The blocklist takes an unreviewed domain only if its page asks for secrets and the AI model says phishing.
- By default, nothing is reported until a person confirms the domain. Then one report can go out directly, to
  the anti-phishing service Netcraft, if you have set a reporter address. The rest are drafts and web forms.
- `.au` registration data is never looked up automatically, because the `.au` administrator forbids it.

## Screens

<img src="docs/images/overview.webp" width="100%" alt="Overview page with made-up data: five small number tiles, a dotted heat map of hits by time and score, and a table of hits by brand.">

*The overview on a computer and on a phone, and the review queue. All data is made up. [More pictures](docs/images/).*

<p align="center"><img src="docs/images/overview-phone.webp" width="270" alt="The overview on a phone, with made-up data: number tiles above the heat map.">&nbsp;&nbsp;
  <img src="docs/images/review-phone.webp" width="270" alt="The review queue on a phone, with made-up data: the AI verdict, a sample myGov sign-in page and the decision buttons."></p>

## Quick start

You need Linux, git, openssl, Docker with Compose 2.24 or newer, about 2 GB of free memory, and three free ports:
8430, 8431 and 5432 (for the PostgreSQL 17 database that these commands start).

```bash
git clone https://github.com/AR13X3/lookalikelog.git && cd lookalikelog
cp .env.example .env && chmod 600 .env     # settings and secrets: keep this file private
mkdir -p data/certstream                   # if your user id is not 1000, see step 3 in docs/FIRST-RUN.md
PGPASS="$(openssl rand -hex 24)"           # a random database password, written into .env
sed -i "s|^DATABASE_URL=.*|DATABASE_URL=postgresql://lookalikelog:${PGPASS}@127.0.0.1:5432/lookalikelog|" .env
docker run -d --name lookalikelog-db --restart unless-stopped -p 127.0.0.1:5432:5432 --memory 512m \
  --log-opt max-size=10m --log-opt max-file=3 -e POSTGRES_USER=lookalikelog -e POSTGRES_PASSWORD="$PGPASS" \
  -v lookalikelog-db:/var/lib/postgresql/data postgres:17
docker compose run --rm certstream create-index   # start at the newest certificates, not at the oldest
docker compose up -d --build
```

Then open `http://127.0.0.1:8430` on the same machine. **The dashboard has no login. Never put it on the internet.**
It now lists new names with their scores. Screenshots need a VPN, and AI verdicts on them also need an Anthropic
API key: see the [full guide](docs/FIRST-RUN.md). By default, AI spending stops at US$1.60 a day and US$48 a month.

## Limits and responsible use

This is alpha software, and it finds only a part of all phishing. "Not flagged" never means "safe".

- It finds only names that contain or resemble a brand on its list. A phishing site with a random name is missed.
- A fake page on a hacked site, or on a platform with one certificate for all its sites, often stays unseen.
- Some phishing pages hide from VPN addresses. A blank, parked or decoy page is inconclusive, not safe.

Use it to protect people. A wrong report can take down an honest site, so check the evidence before you confirm.

## Documentation

| Document | What is in it |
|---|---|
| [How it works](docs/HOW-IT-WORKS.md) | each step in detail, and what it cannot see |
| [Safety](docs/SAFETY.md) | isolation, hostile content, reporting rules, responsible use |
| [First run](docs/FIRST-RUN.md) | the full install guide |
| [Self-hosting](docs/SELF-HOSTING.md) | running it long term |
| [Reporting](docs/REPORTING.md) | who gets reports, and when |
| [Architecture](docs/ARCHITECTURE.md) | modules, jobs and database |
| [All documents](docs/README.md) | the full list, with the page fetcher, the zone files and the research notes |

## Team and contributing

Creator and maintainer: [@AR13X3](https://github.com/AR13X3). Partner: [@Dwarm-A](https://github.com/Dwarm-A).

Contributions are welcome. Please read the [contributing guide](.github/CONTRIBUTING.md) and the
[code of conduct](.github/CODE_OF_CONDUCT.md). Please report security problems [privately](.github/SECURITY.md).

## Licence

[AGPL-3.0](LICENSE), copyright (C) 2026 the LookalikeLog contributors. If you run a changed version as a service
for other people, you must offer them its source code. The Inter font has its own licence, the
[SIL Open Font License](lookalikelog/web/static/fonts/Inter-OFL.txt). LookalikeLog was formerly called CyberCheck.

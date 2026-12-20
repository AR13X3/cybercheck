# First run: from nothing to a working dashboard

This is the full installation guide. Steps 1 to 5 give you the core: LookalikeLog reads new TLS certificates
from the public Certificate Transparency (CT) logs, scores the names in them, looks up DNS and registration
details, and shows the results in a dashboard. The parts after that are optional, and you can add them later.

Did you already run the [quick start](../README.md#quick-start) in the README? Then steps 1 to 4 are done. Go on
with step 5. Do not run step 2 again: it would write a new password into `.env` that the database does not know.

In the default settings nothing is reported to anyone until a person confirms a domain, and the Netcraft
report also needs an e-mail address that you set yourself.

- [What you need](#what-you-need)
- [1. Get the code and create the settings file](#1-get-the-code-and-create-the-settings-file)
- [2. Set up Postgres](#2-set-up-postgres)
- [3. Create the data folder and the start position](#3-create-the-data-folder-and-the-start-position)
- [4. Start the core services](#4-start-the-core-services)
- [5. Open the dashboard](#5-open-the-dashboard)
- [Optional: the page fetcher behind a VPN](#optional-the-page-fetcher-behind-a-vpn)
- [Optional: the AI judge](#optional-the-ai-judge)
- [Optional: the Telegram bot](#optional-the-telegram-bot)
- [Optional: new domains from ICANN zone files](#optional-new-domains-from-icann-zone-files)
- [Review before you report](#review-before-you-report)
- [Changing settings later](#changing-settings-later)
- [Useful commands](#useful-commands)
- [If something does not work](#if-something-does-not-work)

When it runs, read [SELF-HOSTING.md](SELF-HOSTING.md) for long-term operation: remote access, timers,
monitoring, backups and updates.

## What you need

- A Linux machine with Docker Engine and the Docker Compose plugin 2.24 or newer (`docker compose version`
  shows it). The core services use the host's network directly, so Docker Desktop on macOS or Windows is not a
  good fit.
- A normal user who may run `docker` (a member of the `docker` group), plus `sudo` for a few steps.
- `git`, `openssl`, `curl` and, for the AI key script, `python3`.
- Memory: the limits of the four core containers add up to about 1.7 GB. Postgres from step 2 adds up to 0.5
  GB, and the optional fetcher with its VPN up to 1.8 GB.
- Free ports on `127.0.0.1`: 8430 (dashboard), 8431 (certificate stream), 5432 (Postgres, if you start it in
  step 2) and 8432 (page fetcher, optional).

LookalikeLog needs outbound internet access and no inbound ports. Everything listens on `127.0.0.1` only.

## 1. Get the code and create the settings file

```bash
git clone https://github.com/AR13X3/lookalikelog.git
cd lookalikelog
cp .env.example .env
chmod 600 .env
```

All settings are in `.env`, with a comment for each one. The file will hold passwords and keys, so keep it
private. `.env`, `vpn.env` and `data/` are in `.gitignore`: never commit them.

Run every command in this guide from this folder.

## 2. Set up Postgres

LookalikeLog needs its own database on PostgreSQL 17. It uses no extensions. Choose A or B.

**A. Start a new Postgres in a container.** This makes a random password, writes it into `.env` and starts a
Postgres that only this machine can reach:

```bash
PGPASS="$(openssl rand -hex 24)"
sed -i "s|^DATABASE_URL=.*|DATABASE_URL=postgresql://lookalikelog:${PGPASS}@127.0.0.1:5432/lookalikelog|" .env
docker run -d --name lookalikelog-db --restart unless-stopped \
  -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=lookalikelog -e POSTGRES_DB=lookalikelog -e POSTGRES_PASSWORD="$PGPASS" \
  -v lookalikelog-db:/var/lib/postgresql/data \
  --memory 512m --log-opt max-size=10m --log-opt max-file=3 \
  postgres:17
unset PGPASS
```

The data is in the Docker volume `lookalikelog-db`. Postgres reads the password only when it creates that
volume.

**B. Use a Postgres server you already have.** Create a separate login and database. Do not give LookalikeLog
an admin login.

```sql
CREATE ROLE lookalikelog LOGIN PASSWORD '<random password>';
CREATE DATABASE lookalikelog OWNER lookalikelog;
REVOKE ALL ON DATABASE lookalikelog FROM PUBLIC;
```

Then set the address in `.env`:

```
DATABASE_URL=postgresql://lookalikelog:<password>@<host>:5432/lookalikelog
```

The core services use the host's network, so `127.0.0.1` means the machine itself. For a server on another
machine or a managed database, add `?sslmode=require` to the end (or `verify-full` with your provider's CA
certificate).

You do not create any tables. The services do that when they start.

## 3. Create the data folder and the start position

```bash
mkdir -p data/certstream
```

Do this before the first start. If the folder is missing, Docker creates it as `root`, and the containers
cannot write to it.

The core containers run as user and group 1000 (`user:` in `docker-compose.yml`; this replaces the user set in
the `Dockerfile`). On many single-user Linux machines that is your own user. Check with `id -u`. If it prints
another number, give the folder to user 1000 and keep write access for your own group:

```bash
sudo chown -R 1000:"$(id -g)" data
sudo chmod g+w data
```

Then save the current position of every CT log:

```bash
docker compose run --rm certstream create-index
ls data/certstream/ct_index.json     # the file must exist before you go on
```

Without this file, the stream starts at the first entry of every log. That is a very large download of old
certificates.

## 4. Start the core services

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f ingest
```

`docker compose ps` should list four running services:

| Service | What it does |
|---|---|
| `certstream` | follows the CT logs and serves them as a local stream on port 8431 |
| `ingest` | scores every hostname in the stream and stores the suspicious ones |
| `worker` | background jobs: DNS and registration lookups, reports, blocklist and clean-up |
| `web` | the dashboard |

The `ingest` log shows `connected`, and then a line with `NEW` for each new domain that it stores. Press
Ctrl+C to leave the log; the services keep running.

## 5. Open the dashboard

On the machine itself, open <http://127.0.0.1:8430>. From another computer, use an SSH tunnel, and then open
the same address there:

```bash
ssh -L 8430:127.0.0.1:8430 <user>@<host>
```

The dashboard has **no login of its own**. Never publish it on the internet. For regular access from other
devices, see [Reaching the dashboard](SELF-HOSTING.md#reaching-the-dashboard).

Two health checks tell you that the services work. Give them a minute or two after the start:

```bash
curl http://127.0.0.1:8430/healthz          # {"ok":true,...} when ingest runs and certificates arrive
curl http://127.0.0.1:8430/healthz/worker   # {"ok":true,...} when the background jobs run
```

The Overview page shows how many certificates arrive. If that number stays at 0, look at the logs of
`certstream` and `ingest`. `/healthz` allows 5 minutes for the first certificate and then answers 503.

The core is complete. You can already review domains by name. Screenshots need the page fetcher, and AI
verdicts on those screenshots need the fetcher and an AI key.

## Optional: the page fetcher behind a VPN

The page fetcher opens suspicious pages in an isolated Chromium browser and takes screenshots. It is the only
part that ever connects to a suspicious site, and it can reach the internet only through a VPN container
(gluetun).

1. **Choose a VPN with an exit in Australia.** Some phishing sites show nothing, or a harmless page, to
   visitors from other countries. By default the fetcher refuses to work from an exit outside Australia.
   `vpn.env.example` has ready blocks for Mullvad, ProtonVPN (paid plan) and a server of your own.
   [SELF-HOSTING.md](SELF-HOSTING.md#the-vpn-for-the-page-fetcher) compares them and has the steps for your
   own server.

2. **Create the secrets.** The first command makes the token between the worker and the fetcher, and the last
   one makes the key for the VPN container's control interface:

   ```bash
   sed -i "s|^FETCHER_TOKEN=.*|FETCHER_TOKEN=$(openssl rand -hex 24)|" .env
   cp vpn.env.example vpn.env
   chmod 600 vpn.env
   sed -i "s|^GLUETUN_API_KEY=.*|GLUETUN_API_KEY=$(openssl rand -hex 24)|" vpn.env
   ```

   Then open `vpn.env` in an editor and fill in **one** provider block. The Mullvad block is active in the
   example. Delete it if you use another provider.

3. **Add the host firewall rules.** They stop anything on the fetcher's network from opening a connection to
   this machine:

   ```bash
   ./scripts/host-firewall.sh            # only prints the rules
   ./scripts/host-firewall.sh --apply    # applies them, with sudo
   ```

   The first time, the script warns that the bridge `ccvpn0` does not exist yet. That is fine: the next step
   creates it. The rules are lost at a reboot. To keep them, install the
   [systemd timer](SELF-HOSTING.md#systemd-timers).

4. **Start the VPN and the fetcher.** Give both settings files. Then recreate `worker` and `web`, so that they
   read the new token:

   ```bash
   docker compose --env-file .env --env-file vpn.env --profile fetch up -d --build
   docker compose up -d --force-recreate worker web
   ```

5. **Prove that it is isolated:**

   ```bash
   ./scripts/verify-sandbox.sh
   ```

   No line may say `[FAIL]`, and the last line must start with `All checks passed`. The script stops the VPN
   for a minute or two to prove that nothing leaves without it. If a check fails, stop the fetcher and read
   [FETCHER.md](FETCHER.md):

   ```bash
   docker compose --profile fetch stop vpn fetcher
   ```

Now LookalikeLog takes snapshots of domains that resolve in DNS and have a name score of 60 or more. Open one
of them on the `/domains` page to see its screenshots.

## Optional: the AI judge

An AI model (Anthropic Claude) looks at a screenshot of each suspicious page and says what the page imitates and
what it asks for. The same domain is normally judged at most once in 12 hours. You need an Anthropic API key,
and you pay Anthropic for each call. The screenshot and facts from the page, including some of its text, are
sent to Anthropic.

```bash
./scripts/set-ai-key.sh                             # asks for the key and does not show it
docker compose up -d --force-recreate worker web
```

- Spending stops at `AI_DAILY_BUDGET_USD` (1.60) and `AI_MONTHLY_BUDGET_USD` (48). Change both in `.env` to
  suit you. See [Costs](SELF-HOSTING.md#costs).
- Open `/ai` on the dashboard to see each call, its cost and the spend so far.
- Without the page fetcher there are no screenshots to judge. The AI then only checks names: an open domain in
  the review or high tier that still has no snapshot two hours after it was first seen gets one cheap check by
  name. These checks use at most a quarter of the daily budget.
- If the model declines a request, Anthropic may run it again on an older Opus model. Set `AI_FALLBACKS=off`
  in `.env` to turn that off.

## Optional: the Telegram bot

People can forward a suspicious message to the bot, and it answers whether the links in it look like a scam.
It does not open the links itself.

1. Create a bot with BotFather in Telegram, and put its token in `.env` as `TELEGRAM_BOT_TOKEN`.
2. Start the bot:

   ```bash
   docker compose --profile bot up -d
   ```

3. Write to the bot from the chat you want to use. New chats must be approved: open `/bot` on the dashboard
   and press **Allow this chat**.

Each chat can make 20 checks a day (`BOT_DAILY_LIMIT_PER_CHAT`). If AI is on, the text of a forwarded message
can be sent to Anthropic for a short explanation, at most 5 times a day for each chat
(`BOT_AI_DAILY_LIMIT_PER_CHAT`).

## Optional: new domains from ICANN zone files

ICANN's Centralized Zone Data Service (CZDS) gives approved users a daily list of all domains under endings
such as `.top` or `.xyz`. It can show a new domain that has no certificate yet. You have to apply for access,
and the terms are strict. Follow [CZDS.md](CZDS.md).

## Review before you report

A false report can take down a real small business's website. Spend the first days only looking.

- Open `/review` and choose **Confirm phishing**, **False positive** or **Benign / parked** for each domain.
  You can add a note.
- Before you confirm, read what the page says about the blocklist: it lists either the whole domain, or only
  the hostnames that were seen. The second case is for shared hosting and for sites that may have been hacked.
  The official domains of the brands on the watchlist cannot be confirmed.
- **Confirming a domain is also the decision to report it.** Within about a minute the worker drafts the
  e-mails and web forms on `/reports`, where you check and send each one yourself. If `REPORTER_EMAIL` is set,
  the worker also sends a report to Netcraft, without asking again.
- `REPORTER_EMAIL` is empty at first, so nothing goes to Netcraft. Read [REPORTING.md](REPORTING.md) before
  you set it: domains confirmed in the 30 days before are then reported too.
- Keep `REPORTING_MODE=review` until you trust the results. The other modes are `off` and `auto`.
- The blocklist files in `data/blocklist/` contain confirmed domains, and also open domains with a combined score
  of 90 or more and an AI phishing verdict. They stay on your machine unless you
  [publish them](SELF-HOSTING.md#publishing-the-blocklist).

## Changing settings later

The containers read `.env` only when they are created. After a change, recreate the services that use the
setting:

```bash
docker compose up -d --force-recreate worker web            # AI, reporting, dashboard
docker compose up -d --force-recreate ingest worker web     # score thresholds
docker compose --profile bot up -d --force-recreate bot     # Telegram bot, also after a new AI key or threshold
```

For `FETCHER_TOKEN`, any `FETCH_...` setting or a change in `vpn.env`, run both commands from step 4 of
[the page fetcher](#optional-the-page-fetcher-behind-a-vpn) again, and then the isolation test. The test does
not read `.env`. If your VPN exit is not in Australia, give the test the country as well. Use the full English
name, as in `.env`:

```bash
./scripts/verify-sandbox.sh                                          # exit in Australia
FETCH_EXPECTED_COUNTRY="New Zealand" ./scripts/verify-sandbox.sh     # exit in another country
```

After a change in `config/watchlist.yaml`, restart the services that score names, and then score the stored
domains again:

```bash
docker compose restart ingest worker web
docker compose --profile bot restart bot                     # only with the Telegram bot
docker compose run --rm --no-deps ingest rescore --dry-run   # shows what would change
docker compose run --rm --no-deps ingest rescore
```

`rescore` covers open domains only. It deletes those that no longer match the watchlist, unless they already
have a page snapshot or a report.

## Useful commands

```bash
docker compose run --rm --no-deps ingest score commbank-login.top         # score one name
docker compose run --rm --no-deps ingest score --all example.com          # also show names that score too low
docker compose logs --tail 100 worker                                     # recent messages of the background jobs
docker compose down                                                       # stop and remove the core containers
```

`score` prints the score, the tier, the brand and the reasons. It only looks at the name and never contacts
the domain.

## If something does not work

| What you see | What to check |
|---|---|
| `certstream` keeps restarting, or the log of a service says `Permission denied` | The owner of `data/` ([step 3](#3-create-the-data-folder-and-the-start-position)). |
| `certstream` downloads a lot, and the hits are old domains | There was no start position. Run `docker compose stop certstream`, delete `data/certstream/ct_index.json`, and repeat the last part of [step 3](#3-create-the-data-folder-and-the-start-position). Then run `docker compose up -d`. |
| `ingest` cannot connect to port 5432 | Is Postgres running (`docker ps`)? Is `DATABASE_URL` right? If the volume already existed, Postgres still uses the password it was created with. |
| The browser shows "Host ... is not an address of this dashboard" | You opened it under a name it does not know. Set `WEB_PUBLIC_HOSTNAME` ([Reaching the dashboard](SELF-HOSTING.md#reaching-the-dashboard)). |
| The `fetcher` container does not start | It waits until the VPN is healthy. Look at `docker compose --profile fetch logs vpn`, and check the provider block in `vpn.env`. |
| The AI page says that AI is off or not available | `ANTHROPIC_API_KEY` is empty, or `worker` and `web` were not recreated after you set it. |

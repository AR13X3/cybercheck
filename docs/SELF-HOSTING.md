# Self-hosting: running LookalikeLog long term

This guide is about keeping an installation running: access, backups, updates, timers, monitoring and costs.
[FIRST-RUN.md](FIRST-RUN.md) has the installation itself. Run all commands from the folder of your checkout.

- [Files and users](#files-and-users)
- [Reaching the dashboard](#reaching-the-dashboard)
- [The VPN for the page fetcher](#the-vpn-for-the-page-fetcher)
- [Systemd timers](#systemd-timers)
- [Monitoring](#monitoring)
- [Backups](#backups)
- [Updating](#updating)
- [Publishing the blocklist](#publishing-the-blocklist)
- [Costs](#costs)
- [Upgrading from CyberCheck](#upgrading-from-cybercheck)

## Files and users

| Path | What is in it | Notes |
|---|---|---|
| `.env` | settings and secrets of the app | Keep it at mode 600. Based on `.env.example`. |
| `vpn.env` | VPN credentials and the key of the VPN container's control interface | Keep it at mode 600. Based on `vpn.env.example`. |
| `config/watchlist.yaml` | brands, keywords and official domains | Mounted read-only into the containers. |
| `data/` | screenshots, HTML snapshots, blocklist files, the position in the CT logs, CZDS name lists | The core containers run as user 1000 and must be able to write here. |

`.env`, `vpn.env` and `data/` are in `.gitignore`.

The tables are created and upgraded when `ingest`, `worker` or `bot` starts. You can also do it by hand:

```bash
docker compose run --rm --no-deps ingest migrate
```

## Reaching the dashboard

The dashboard listens on `127.0.0.1:8430` and has **no login of its own**. Everyone who can open it can
confirm domains and send reports. Never put it on the internet, and do not change its address to `0.0.0.0`.

- **On the machine itself:** open `http://127.0.0.1:8430`.
- **With an SSH tunnel:** run `ssh -L 8430:127.0.0.1:8430 <user>@<host>` on your own computer, and open
  `http://127.0.0.1:8430` there.
- **With Tailscale** (a private network between your own devices, optional): `tailscale serve` can offer the
  dashboard with HTTPS inside your private network only.

  ```bash
  tailscale serve --bg --https=8430 http://127.0.0.1:8430
  ```

  Then set `WEB_PUBLIC_HOSTNAME=<machine name>.<your tailnet>.ts.net` in `.env` and recreate the dashboard
  with `docker compose up -d --force-recreate web`. Do **not** use Tailscale Funnel: it makes the dashboard
  public.

The dashboard refuses a request under a host name that it does not know. This blocks DNS rebinding, an attack
where a web page tricks your browser into talking to a local service. `WEB_PUBLIC_HOSTNAME` adds names to the
list. `WEB_ALLOWED_HOSTS` replaces the whole list, so use it only if you need full control.

With `tailscale serve`, the dashboard records the Tailscale login of the person who made each decision. In the
other two cases it records `local`.

## The VPN for the page fetcher

Only the page fetcher connects to suspicious sites, and only through the VPN container. Choose an exit in
**Australia**: some phishing sites show nothing to visitors from other countries. All commercial VPN exits and
all rented servers have addresses that belong to data centres, and some sites hide from those too. The page
check marks a blank, parked or decoy page as inconclusive. The AI model may still call it parked or benign,
which lowers the score. So do not read such a page as proof that the site is safe.

### Option A: a commercial VPN

`vpn.env.example` has ready blocks for Mullvad and for ProtonVPN, which needs a paid plan for an Australian
server. Fill in one block and delete the others. The VPN container is
[gluetun](https://github.com/qdm12/gluetun); it supports more providers, and its documentation lists the names
of their settings.

### Option B: your own server as the exit

`scripts/vps-wireguard-setup.sh` turns a fresh Ubuntu 24.04 server into a WireGuard exit. It forwards traffic
from the tunnel to the internet only. Private, link-local and cloud metadata addresses, and new connections
from the tunnel to the server itself, are dropped. From the internet, only SSH (port 22) and UDP port 51820
stay open. Open UDP 51820 in your provider's firewall as well.

The script replaces all firewall rules of that server, so use a server that does nothing else. It does not
change the SSH settings: turn off password login yourself.

1. Create `vpn.env` and set `GLUETUN_API_KEY` as in
   [FIRST-RUN.md](FIRST-RUN.md#optional-the-page-fetcher-behind-a-vpn).
2. Delete the Mullvad block from `vpn.env` and add these lines:

   ```
   VPN_SERVICE_PROVIDER=custom
   VPN_TYPE=wireguard
   WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL=25s
   ```

3. Run the script over SSH from the LookalikeLog machine. It prints the other `WIREGUARD_...` lines, one of
   them a private key, so send its output straight into the file:

   ```bash
   ssh -i ~/.ssh/<your key> <user>@<server address> 'sudo bash -s' < scripts/vps-wireguard-setup.sh >> vpn.env
   ```

You can run the script again; it keeps the existing keys. Then it adds the same lines to `vpn.env` a second
time, so delete the doubles. Keep the server patched, and do not connect it to a private network.

### After any change

After a change to the VPN, the fetcher or the firewall, start the stack again and repeat the isolation test:

```bash
docker compose --env-file .env --env-file vpn.env --profile fetch up -d --build
./scripts/verify-sandbox.sh
```

[FETCHER.md](FETCHER.md) describes what is isolated, what the test checks, and what to do when a check fails.

## Systemd timers

Two timers keep the fetcher safe over time. You need them only if you run the page fetcher.

**Host firewall.** The rules from `scripts/host-firewall.sh --apply` are lost at a reboot. This installs a
copy that belongs to `root`, and a timer that sets the rules again at boot and every 15 minutes:

```bash
sudo ./deploy/install-host-firewall.sh
```

**Weekly isolation test.** This runs `scripts/verify-sandbox.sh` once a week. Install it as your normal user,
not with `sudo`. The user must be allowed to run `docker`.

```bash
./deploy/install-verify-sandbox.sh
sudo loginctl enable-linger "$USER"     # keeps the timer running while you are logged out
```

The test stops page fetching for a minute or two. It starts on Sunday at about 16:40 UTC, which is night in
eastern Australia. For another time, change `OnCalendar=` in
`deploy/systemd/lookalikelog-verify-sandbox.timer` before you install it.

The test does not read `.env` and expects an exit in Australia. For another country, run
`systemctl --user edit lookalikelog-verify-sandbox.service` and add these lines, with the same name as in `.env`:

```ini
[Service]
Environment="FETCH_EXPECTED_COUNTRY=New Zealand"
```

If a check fails, the script deletes `data/sandbox_verified.json`. Then `/healthz/sandbox` reports an error,
and automatic reports stop until the test passes again. The timer keeps the path of your checkout, so install
it again if you move the folder.

## Monitoring

The dashboard has four addresses for an uptime monitor such as Uptime Kuma. Each one answers 200 when all is
well and 503 when it is not. They need no token and show no secrets.

| Address | Healthy when |
|---|---|
| `/healthz` | `ingest` wrote to the database in the last 3 minutes, and a certificate arrived in the last 5 minutes |
| `/healthz/worker` | a background job reported in the last 10 minutes |
| `/healthz/fetcher` | the page fetcher answers, the VPN is up and the exit is in the expected country |
| `/healthz/sandbox` | the isolation test passed in the last 9 days |

Without the page fetcher the last two always answer 503, so do not monitor them.

After a start, `ingest` has 5 minutes to receive its first certificate before `/healthz` turns to 503. The answer
says which part to look at: `ingest_heartbeat_age_s` above 180 means `ingest`, and `stream_silent_s` above 300 means
that no certificates arrive, so look at the logs of `certstream`. The sidebar of the dashboard uses the same limits.

Also watch the free disk space. Compose builds container names from the folder name: in a folder called
`lookalikelog` they are `lookalikelog-ingest-1`, `lookalikelog-web-1` and so on.

## Backups

- **Back up the database regularly.** It holds every decision, every report and the takedown history. With the
  Postgres container from the installation guide:

  ```bash
  ( umask 077; docker exec lookalikelog-db pg_dump -U lookalikelog -Fc lookalikelog > ~/lookalikelog-$(date +%F).dump )
  ```

  The brackets and `umask 077` make the file readable only for you. To restore it, stop the services that use
  the database, and start them again afterwards:

  ```bash
  docker compose --profile bot stop ingest worker web bot
  docker exec -i lookalikelog-db pg_restore -U lookalikelog -d lookalikelog --clean --if-exists < ~/<file>.dump
  docker compose up -d
  docker compose --profile bot up -d     # only with the Telegram bot
  ```

- **Back up `.env` and `vpn.env`** to a safe place. They contain secrets.
- **Back up `data/screenshots/` and `data/html/`** if you want to keep the page snapshots. LookalikeLog
  deletes them after 60 days (`SCREENSHOT_RETENTION_DAYS`), except for those marked as evidence.
- **`data/certstream/ct_index.json`** holds the position in the CT logs. If it is lost, create it again before
  you start `certstream`, as in
  [step 3 of the installation](FIRST-RUN.md#3-create-the-data-folder-and-the-start-position). Otherwise the
  stream starts at the first entry of every log.
- **Never back up `data/czds/`.** The terms of ICANN's zone file service limit what you may keep (see
  [CZDS.md](CZDS.md)). If the folder is lost, the next run starts again from a new base.

## Updating

Make a database backup first. Then:

```bash
git pull
docker compose up -d --build
```

Changes to the tables are made when the services start. If you use the optional parts, update them too:

```bash
docker compose --profile bot up -d --build
docker compose --env-file .env --env-file vpn.env --profile fetch up -d --build
./scripts/verify-sandbox.sh
```

If you edit files in the checkout, you can build the app from committed files only:

```bash
git archive HEAD | docker build -q -t lookalikelog-app:local - && \
  docker compose up -d --no-build --force-recreate ingest worker web
```

A new major version of Postgres cannot read the files of an older one. Stay on `postgres:17`, or move the data
with a dump and a restore.

## Publishing the blocklist

The worker builds the blocklist files in `data/blocklist/` and never publishes them.
`scripts/publish-blocklist.sh` copies them into a git repository of yours, commits them and pushes. That makes
the list public, so decide on the terms first. The script refuses to run until you have:

- set `BLOCKLIST_LICENSE` in `.env` and recreated `worker` and `web`, so that the files state a licence
- made a separate repository for the list, and cloned it to this machine

```bash
BLOCKLIST_PUBLISH_CONFIRMED=yes BLOCKLIST_GIT_DIR=/path/to/blocklist-repo ./scripts/publish-blocklist.sh
```

Remember that the files also contain domains that no person has reviewed, if their combined score is 90 or more
and the AI model calls them phishing.

## Costs

LookalikeLog needs no paid service. These optional parts can cost money:

- **AI.** You pay Anthropic for each call. Before each call, LookalikeLog reserves a high estimate of its cost
  against two limits: `AI_DAILY_BUDGET_USD` (1.60) and `AI_MONTHLY_BUDGET_USD` (48). The database keeps the
  count, so several processes cannot overspend together. At a limit, AI calls stop until the next day or month
  (UTC), and everything else keeps working. Checks by name alone use at most a quarter of the daily limit. The
  `/ai` page shows the cost of each call.
- **VPN.** A subscription, or a small server if you run your own exit.

Also plan for **disk space**. Screenshots and HTML snapshots grow with the number of domains. Below 10 GB of
free space (`FETCH_MIN_FREE_GB`) no new snapshot files are written. ICANN zone files, if you use them, need
several GB while they are processed.

## Upgrading from CyberCheck

The project was called CyberCheck before. An existing installation keeps its data, but some names have
changed. Do the steps in this order.

**What you must not change.** Your database, its login and its Docker volume keep their old names
(`cybercheck`, `cybercheck-db`), and `DATABASE_URL` in `.env` stays as it is. Do not run the `docker run`
command of the installation guide: it would create a second, empty database. `CYBERCHECK_DATA_DIR` still
works, so you do not have to rename it. If `LOOKALIKELOG_DATA_DIR` is set too, the new name wins.

**Keep the folder name.** Docker Compose uses the name of the folder as the project name. Update the checkout
that you have, and do not make a second one beside it: both would want the same ports.

1. Make a database backup. If you do not use the Postgres container, use the tool of your own server.

   ```bash
   ( umask 077; docker exec cybercheck-db pg_dump -U cybercheck -Fc cybercheck > ~/cybercheck-before-rename.dump )
   ```

2. Set the new address of the repository and get the new code:

   ```bash
   git remote set-url origin https://github.com/AR13X3/lookalikelog.git
   git pull
   ```

3. Build the new images while the old containers still run. This keeps the break short.

   ```bash
   docker compose build
   docker compose --env-file .env --env-file vpn.env --profile fetch build    # only with the page fetcher
   ```

4. Open `.env` and look for comments behind empty settings. Older versions of `.env.example` had them, for
   example `REPORTER_EMAIL=   # role mailbox ...`, and Docker Compose can read such a comment as the value.
   Delete these comments. If `FETCHER_TOKEN` had one and you use the page fetcher, set a new token, because the
   comment is public:

   ```bash
   sed -i "s|^FETCHER_TOKEN=.*|FETCHER_TOKEN=$(openssl rand -hex 24)|" .env
   ```

5. Start the new version. Compose replaces the old containers.

   ```bash
   docker compose up -d
   docker compose --profile bot up -d                                          # only with the Telegram bot
   docker compose --env-file .env --env-file vpn.env --profile fetch up -d     # only with the page fetcher
   ```

6. With the page fetcher, install the timers again if you used them, and repeat the isolation test. The two
   install scripts remove the old `cybercheck-...` units themselves.

   ```bash
   sudo ./deploy/install-host-firewall.sh
   ./deploy/install-verify-sandbox.sh
   ./scripts/verify-sandbox.sh
   ```

7. Check the services. Allow two minutes after the start. Then look at the number of certificates on the
   Overview page.

   ```bash
   curl http://127.0.0.1:8430/healthz
   curl http://127.0.0.1:8430/healthz/worker
   ```

8. Check the blocklist files. Their title has changed, so the worker writes them again at the next build,
   within about ten minutes. You can also press **Rebuild now** on `/blocklist`. Until then
   `scripts/publish-blocklist.sh` refuses the old files.

   ```bash
   head -1 data/blocklist/hosts.txt     # must contain "LookalikeLog"
   ```

9. When everything works, remove the old images:

   ```bash
   docker image rm cybercheck-app:local cybercheck-fetcher:local
   ```

**If you want to rename the folder,** stop the containers under the old name first. Leave out the fetcher or
bot options if you do not use those parts. Then rename the folder, start again as in step 5, and run
`./deploy/install-verify-sandbox.sh` again, because the timer keeps the old path.

```bash
docker compose --env-file .env --env-file vpn.env --profile fetch --profile bot down
```

**Other things to check:**

- Your own scripts that call `python -m cybercheck`, or that use the image name `cybercheck-app:local`, need
  the new names `lookalikelog` and `lookalikelog-app:local`.
- Report drafts that were written before the upgrade keep the old name in their text. Edit them before you
  send them.
- If `.env` sets `REPORTER_NAME`, that name stays in new reports. Without it the name is now `LookalikeLog`.
- The display name of a Telegram bot is set in BotFather, so change it there.

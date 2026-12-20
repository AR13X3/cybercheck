# The page fetcher

The fetcher opens suspicious pages in an isolated browser and takes screenshots. It is the **only** part of
LookalikeLog that connects to a suspicious site, and it can reach the internet only through a VPN. All other
parts talk to public DNS resolvers, registration databases and the fetcher's local API, never to a suspicious
site.

This document is for people who want to know exactly how that works, or who have to fix it.
[SAFETY.md](SAFETY.md) has the short version.

```
worker --HTTP + token--> 127.0.0.1:8432 --> fetcher (Playwright, Chromium)
                                              |  shares the network of the VPN container
                                              v
                                            vpn (gluetun) --WireGuard tunnel--> VPN exit --> internet
                                              control server on 127.0.0.1:8000, needs a key
```

- [1. Set-up](#1-set-up)
- [2. What is isolated, and how](#2-what-is-isolated-and-how)
- [3. The isolation test](#3-the-isolation-test)
- [4. The fetcher API](#4-the-fetcher-api)
- [5. The worker side](#5-the-worker-side)
- [6. Settings](#6-settings)
- [7. Known limits](#7-known-limits)

## 1. Set-up

The steps are in [FIRST-RUN.md](FIRST-RUN.md#optional-the-page-fetcher-behind-a-vpn), and the choice of a VPN
is in [SELF-HOSTING.md](SELF-HOSTING.md#the-vpn-for-the-page-fetcher). Some background:

- The files are in `fetcher/`, plus `vpn.env` in the main folder. The two base images are fixed by digest:
  gluetun `v3.41.3` and Playwright `python:v1.65.2-noble`.
- The two containers are in the Compose profile `fetch`, so a plain `docker compose up` never starts them. Run
  Compose from the main folder, because the path of the seccomp profile is relative to it.
- Start the stack with both settings files (`--env-file .env --env-file vpn.env`). The fetcher container gets
  its values from them by name, and nothing else. If a secret is missing, the fetcher starts but refuses to
  work.
- `FETCHER_TOKEN` must have at least 16 characters. `GLUETUN_API_KEY` must have at least 16 as well (use 32 or
  more), and only letters and digits, because it is placed inside a JSON value.

## 2. What is isolated, and how

### Network

This is the most important barrier.

- The fetcher has no network of its own (`network_mode: service:vpn`). It shares the network of the VPN
  container, and its only way out is the tunnel. gluetun has a kill switch: its firewall drops all outgoing
  traffic that does not use the tunnel.
- gluetun leaves two gaps, and `fetcher/post-rules.txt` closes them. It rejects **new** connections, on any
  network interface, to the container's own Docker network (its gateway is the host) and to addresses that are
  not public: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (also used by Tailscale),
  `169.254.0.0/16` (cloud metadata), `0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15` and `224.0.0.0/3`. Answers
  to requests from the host still pass, so the API works.
- `scripts/host-firewall.sh` adds the second half on the host. It drops new connections that come from the
  bridge `ccvpn0`. Its two rules go to the top of the `INPUT` chain, so that an earlier general rule cannot
  cancel them.
- If one of the rules in `post-rules.txt` cannot be loaded, gluetun opens its firewall and **stops**. The
  fetcher starts only when gluetun is healthy, so it does not start then.
- If gluetun restarts by itself, the fetcher is left in the old network, where nothing can be reached. After
  300 seconds without the control server it stops, and Docker starts it again in the new network.
- IPv6 is off in the shared network.
- WebRTC, a browser feature for calls that can bypass a proxy, may only use a proxy. There is none, so it has
  no way out.

### DNS

DNS questions go through gluetun, encrypted, to Cloudflare (1.1.1.1) and Google (8.8.8.8). These two resolvers
do not filter, and gluetun's own blocklists are off. This matters: a filtering resolver answers "does not
exist" for known phishing domains, and LookalikeLog would then record a takedown that never happened.
`verify-sandbox.sh` fails if another kind of resolver is configured.

gluetun also refuses DNS answers that point to private addresses. `DNS_BLOCK_IP_PREFIXES` adds `100.64.0.0/10`
and `0.0.0.0/8` to its list.

### The check before each fetch

gluetun has a control server on `127.0.0.1:8000`, inside the shared network. By default some of its commands
need no login, so a page could restart the VPN with a simple image tag. LookalikeLog sets a key for every
command.

Before each fetch the fetcher asks this control server for the state of the VPN, and keeps the answer for 60
seconds. It refuses to fetch, with the answer 503, if one of these is true:

- the key is missing or too short, or the control server also answers without it
- the VPN is not running, or its public address is not known
- the exit country is not `FETCH_EXPECTED_COUNTRY` (`AU` if it is not set; an empty value turns off this one
  check)

### Container

- It runs as the user `pwuser`, with all Linux capabilities (special system rights) removed and
  `no-new-privileges`.
- The file system is read-only. `/tmp` and the home folder are in memory.
- Limits: 1.5 GB of memory, no swap, 512 processes.
- The seccomp profile `fetcher/seccomp.json` blocks dangerous system calls. See
  [Known limits](#7-known-limits).
- Its environment has the fetcher's token, the key of the control server and a few `FETCH_...` settings. It
  never gets the database address, the AI key or the VPN keys.

### Browser

- Chromium's own sandbox is on. The fetcher never falls back to `--no-sandbox`.
- Each fetch has a fresh browser context, so nothing is kept between pages. Service workers, downloads and
  permissions are off, and dialogs are closed.
- Only `http` and `https` pages are opened. Requests to `localhost`, or to an IP address that is not public,
  are stopped in the browser too, also when they are written in an unusual way such as `127.1` or
  `0x7f000001`.
- A page has 25 seconds to load, and the whole fetch stops after 45 seconds. Two pages are fetched at the same
  time. The browser is replaced after 200 pages or after a crash.
- The mobile profile is an Android phone (Pixel 7). The desktop profile is Chrome on Windows at 1366 x 768.
  Both use Australian English and the time zone of Sydney.
- The fetcher stores nothing. It returns JSON, and the worker stores the result.

### API

The API is published on `127.0.0.1:8432` only. Every request needs the token. Requests with an `Origin` header
are refused, because browsers add it and the worker does not. These two checks also protect the API from the
page itself, which runs in the same network.

## 3. The isolation test

```bash
./scripts/verify-sandbox.sh
```

Run it after the first start, and after each change to the VPN, the images or the firewall. It tests the
running containers, and it checks that:

- the fetcher runs as a normal user, and none of the app's secrets or VPN keys are in its environment
- its traffic leaves from the VPN exit, which is not the public address of the host, and is in the expected
  country. If the host cannot find its own public address, give it with `HOME_IP=...`
- DNS is only gluetun's, with resolvers that do not filter, and IPv6 is off
- these cannot be reached: the router and the address of the host, common private addresses, Docker's default
  bridge and the VPN bridge (with the Postgres and SSH ports), and the cloud metadata address. The Tailscale
  address of the host is also tested, if there is one
- the control server refuses requests without the key
- the firewall drops by default in both directions, and the rules for the six most important networks are
  loaded: the container's own network, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and
  `169.254.0.0/16`
- the API can fetch a normal page, and no Chromium process runs with `--no-sandbox`
- the **kill switch** works: the script stops the VPN, checks that nothing gets out and that the API answers
  503, and starts the VPN again

Page fetching stops for a minute or two during the test. When every check passes, the script writes
`data/sandbox_verified.json`. When one fails, it deletes that file. Automatic reports need the file, at most
30 days old. The [weekly timer](SELF-HOSTING.md#systemd-timers) keeps it fresh.

The script does **not** look at the removed capabilities, the read-only file system, the seccomp profile or
the firewall rules on the host. `tests/test_fetch.py` checks the first three in the configuration files, not
in running containers.

**If a check fails,** stop the fetcher until you know why:

```bash
docker compose --profile fetch stop vpn fetcher
docker compose --profile fetch logs --tail 100 vpn fetcher
```

## 4. The fetcher API

| Request | Answer |
|---|---|
| `GET /health` | `ok`, `vpn_running`, `egress_ip`, `egress_country`, `browser_ok`, `error`. The status is 200 only when `ok` is true, and 503 otherwise. |
| `POST /fetch` with `url` and `profile` (`mobile` or `desktop`) | `ok`, `final_url`, `http_status`, `redirect_chain`, `title`, `html`, `text_excerpt`, `screenshot_webp_b64`, `forms`, `egress_ip`, `egress_country`, `timings`, `error`, `fetcher_error` |

`/fetch` answers 503 in three cases. The worker then records nothing.

- The check of the VPN fails.
- Chromium cannot be started. A start that takes longer than 40 seconds counts as a failure. After three
  failures in a row the fetcher stops, and Docker starts it again. A lasting problem then shows as a container
  that keeps restarting, never as false results.
- A page could not be opened, and a new check shows that the VPN stopped or changed its exit at that moment.

Forms are read from at most 10 frames of a page, with at most 50 forms and 500 fields. Input fields outside a
form are returned as a form with the method `script`, because many phishing pages send their data with
JavaScript.

All text in an answer comes from the page, which may try to break the program that reads it. So the fetcher
builds every value again in Python, removes control characters, and cuts the HTML at 2 MB and the whole answer
at 8 MB.

## 5. The worker side

**When the fetcher is not available.** `lookalikelog/fetch_client.py` treats an unreachable fetcher, a 503 and
a refused token in the same way: the job stops and changes nothing. If only one request fails, the worker asks
`/health` again. If the fetcher is healthy, the failure is stored for that domain with `fetcher_error: true`.
Such a result never counts as "the site is down", because that would look like a takedown.

**The `fetch` job** runs every 30 seconds.

- It takes open domains that resolve in DNS and are in the review or high tier, or have a name score of at
  least `FETCH_MIN_SCORE`. Confirmed domains are taken with any score. Domains that are already taken down are
  left out.
- The first fetch is as soon as possible. The next ones are after 1, 6 and 24 hours, and then daily while the
  domain is watched (14 days). Domains that are confirmed, reported or judged as phishing by the AI model are
  fetched every 2 hours, for 30 days.
- It opens `https://<hostname>/`, and `http://` if that fails. The first round uses the mobile and the desktop
  profile, later rounds only the mobile one.
- A domain is marked as down only after two failed rounds at least 15 minutes apart, and only if it was live
  before.
- If the fetcher itself fails in a whole round, the job tries again after 30 minutes, and then waits longer
  each time, up to 6 hours.
- Below `FETCH_MIN_FREE_GB` of free disk space, no screenshot or HTML file is written. The rest of the result
  is still stored.

**The `retention` job** runs every 6 hours. It deletes screenshots and HTML files after
`SCREENSHOT_RETENTION_DAYS`, except those of confirmed domains, which are marked as evidence. If a domain is
later moved to another status, the mark ends after 7 days. Once a day the job also removes files that no
database row uses.

## 6. Settings

| Setting | Default | Read by | Set it in |
|---|---|---|---|
| `FETCHER_TOKEN` | none, required | fetcher, worker, dashboard | `.env` |
| `GLUETUN_API_KEY` | none, required | VPN container, fetcher | `vpn.env` |
| `FETCHER_URL` | `http://127.0.0.1:8432` | worker, dashboard | `.env` |
| `FETCH_MIN_SCORE` | 60 | worker | `.env` |
| `FETCH_CONCURRENCY` | 2 (at most 4 in the fetcher) | worker, fetcher | `.env` |
| `FETCH_EXPECTED_COUNTRY` | `AU`. For another country, its full English name, such as `New Zealand`. An empty value turns the check off | fetcher, isolation test | `.env`; the test reads only its [shell](FIRST-RUN.md#changing-settings-later) |
| `FETCH_MAX_PAGES` | 200 | fetcher | `.env` |
| `FETCH_BATCH` | 20 domains in one run | worker | `.env` |
| `FETCH_TRACK_INTERVAL_H` | 2 | worker | `.env` |
| `FETCH_MIN_FREE_GB` | 10; 0 turns it off | worker | `.env` |
| `SCREENSHOT_RETENTION_DAYS` | 60 | worker | `.env` |
| `RETENTION_BATCH` | 500 | worker | `.env` |
| `FETCH_WATCHDOG_S` | 300; 0 turns it off | fetcher | `fetcher/compose.yaml` (it is not passed on from `.env`) |

After a change, recreate the containers as described in [FIRST-RUN.md](FIRST-RUN.md#changing-settings-later).

## 7. Known limits

- **Hiding.** Phishing pages can choose what they show by address, country and device, or put a CAPTCHA first.
  A snapshot that is blank, parked, behind a CAPTCHA or redirected to the real brand is marked as
  **inconclusive**. The AI model may still call it parked or benign, so this is not proof that the site is safe.
- **Data-centre addresses.** The exits of commercial VPNs and rented servers are easy to recognise, and some
  pages show them nothing.
- **Slow sites.** A site that does not load within 25 seconds counts as a failed fetch. So a very slow site
  can be marked as down while it is still live. If two checks in a row then see it as down, a takedown is
  recorded.
- **Local names.** gluetun sends names that look local (one word, `.local`, `.lan`) to Docker's own resolver.
  Nobody can register such names. If you want to be sure that no question leaves outside the tunnel, watch the
  host's network with `tcpdump`.
- **A shared kernel.** A container is not a virtual machine. A serious flaw in both Chromium and the Linux
  kernel could let a page escape.

### Why there is an own seccomp profile

A seccomp profile is a list of the system calls that a program may use. Docker's default profile blocks the
calls that Chromium needs for its own sandbox, unless the container has a strong capability. The fetcher has
no capabilities, so under the default profile Chromium stops instead of running without a sandbox.

`fetcher/seccomp.json` therefore allows those calls and blocks others. It is a list of forbidden calls, while
Docker's profile is a list of allowed ones, so it is less strict for rare system calls. That is the price for
Chromium's sandbox. It blocks:

- loading kernel modules, mounting file systems and `pivot_root`
- kernel keyrings, `bpf`, `perf_event_open`, `ptrace`, `process_vm_*`, `io_uring` and `userfaultfd`
- setting the clock, swap, `reboot` and `kexec`
- network socket types that Chromium, Node and Python do not need, such as `AF_PACKET`, `AF_ALG` and
  `AF_VSOCK`, and the netlink types for firewall and IPsec settings
- 32-bit system calls, which could otherwise go around these rules

Two things stay open: `NETLINK_ROUTE`, which Chromium needs, and `personality()`, which Docker's profile
limits.

This was tested on Ubuntu 26.04 on 16 November 2026. Chromium's page `chrome://sandbox` reported "You are
adequately sandboxed", no process had `--no-sandbox`, and the blocked socket types were refused. If a later
kernel, Docker or AppArmor version makes Chromium print "No usable sandbox", every fetch fails and so does the
isolation test. Fix the AppArmor or seccomp side then. Do not turn the sandbox off.

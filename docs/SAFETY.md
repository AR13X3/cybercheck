# Safety and responsible use

LookalikeLog does two things that can cause harm if they go wrong. It opens hostile web pages, and it sends
reports that can take a website offline. This page explains how the program limits both risks, what it sends
to other people and when, and what you, the operator, must do yourself.

- [Safety design](#safety-design)
- [What the sandbox test checks](#what-the-sandbox-test-checks)
- [What is sent, and when](#what-is-sent-and-when)
- [What other services receive](#what-other-services-receive)
- [Rules of the data sources](#rules-of-the-data-sources)
- [Responsible use](#responsible-use)

## Safety design

### Only one part opens suspicious pages

The fetcher is the only part of LookalikeLog that connects to a suspicious site. Every other part works with
public DNS resolvers, registration databases and the stored results. The fetcher is off until you start it.

- **Network.** The fetcher container has no network of its own. It uses the network of a VPN container, so its
  traffic can only leave through the VPN tunnel. If the tunnel stops, a kill switch (a firewall rule that
  drops everything else) blocks all traffic. More rules reject new connections to private addresses: your
  local network, other containers, the host machine and cloud metadata services. IPv6 is off.
- **Closed by default.** Before each fetch, the fetcher looks at a check that is at most one minute old: the
  VPN is running, its public address is known and is in the expected country (Australia by default), and the
  VPN control server asks for its key. If one of these fails, no page is opened.
- **Container.** It runs as a normal user without Linux capabilities (special system rights), with a read-only
  file system, limits on memory and processes, and a seccomp profile, which blocks dangerous system calls.
- **Browser.** Chromium's own sandbox stays on. Each fetch gets a fresh browser context. Downloads, service
  workers and permissions are off.
- **Secrets.** The fetcher gets its own token and the key of the VPN control server. It does not get the
  database password, the AI key or your VPN keys.
- **Access.** Its API is published on `127.0.0.1` only, which means that only the same machine can reach it.
  It needs a token and refuses requests that come from a web page.

[FETCHER.md](FETCHER.md) describes each of these in detail.

A second layer is optional: `scripts/host-firewall.sh` adds matching firewall rules on the host. It only shows
them until you run it with `--apply`. The rules are lost at a restart. On a machine with systemd,
`deploy/install-host-firewall.sh` adds them again at every boot: see
[SELF-HOSTING.md](SELF-HOSTING.md#systemd-timers). To see whether the isolation works on your machine, run the
[sandbox test](#what-the-sandbox-test-checks) and repeat it regularly.

No sandbox is perfect. A container shares the kernel of its host, so a serious flaw in both Chromium and the
kernel could let a page escape. Do not run LookalikeLog on a machine that holds important private data.

### The dashboard shows evidence as text and pictures

- Addresses of suspicious sites are shown as text, never as links.
- Pages are shown as screenshots. The stored HTML is never displayed.
- Text from a page is escaped, and the dashboard's security policy blocks inline scripts and scripts from
  other sites.
- Requests from other websites that try to change something are refused.

**The dashboard has no login.** Anybody who can open it can confirm domains and send reports. It listens on
`127.0.0.1` by default. Do not put it on the public internet. [SELF-HOSTING.md](SELF-HOSTING.md) explains how
to reach it safely from another device.

### The AI model can advise, but not act

A phishing page can contain text that tries to give orders to an AI model. This is called prompt injection.

- Page text is marked as untrusted data, and the model is told never to follow instructions in it.
- The model has no tools. It can only return an answer in a fixed format. It cannot open, send or change
  anything by itself.
- Its verdict alone can never bring a domain to 90 points, and "benign" alone cannot hide a brand-like page
  that asks for passwords. See [Why 90 is special](HOW-IT-WORKS.md#why-90-is-special).
- Spending is limited. A high estimate of the cost is reserved before each call. The default caps are 1.60 US
  dollars a day and 48 US dollars a month.

### Evidence is not kept for ever

Screenshots and HTML are deleted after 60 days, unless the domain is confirmed as phishing. The Telegram bot
does not store the text of messages, and it never opens links. After 30 days it deletes its list of the
addresses that each chat sent, and chats that you never approved. For approved and blocked chats it keeps the
name of the chat or person, the username and counters.

## What the sandbox test checks

`scripts/verify-sandbox.sh` tests the running containers from the host. Run it after the first start, after
every update of the containers and after every VPN change. It checks that:

- the fetcher runs as a normal user, and no application secrets or VPN keys are in its environment;
- its traffic leaves from the VPN address, not from the host's own public address, and from the expected
  country;
- DNS questions go through the VPN container to resolvers that do not filter, and IPv6 is off;
- the local network, the host, the database, SSH, Docker's own networks and the cloud metadata address cannot
  be reached. Tailscale addresses are tested too, if Tailscale is installed;
- the VPN control server refuses requests without a key;
- the firewall rules in the VPN container are loaded;
- a normal page can be fetched, and no Chromium process runs without its sandbox;
- the kill switch works. The script stops the VPN for a moment, checks that nothing gets out and that the
  fetcher refuses to work, and starts the VPN again.

If every check passes, the script writes `data/sandbox_verified.json` with the date. If one fails, it deletes
this file. Automatic reports need the file, and it must be at most 30 days old. On a machine with systemd,
`deploy/install-verify-sandbox.sh` sets up a weekly run.

The script does **not** check everything. It does not test the dropped capabilities, the read-only file
system, the seccomp profile or the firewall rules on the host. The project's tests check that the first three
are set in [fetcher/compose.yaml](../fetcher/compose.yaml), but they do not look at your running containers.

## What is sent, and when

`REPORTING_MODE` controls the reports. The default is `review`.

| Mode | What the program sends by itself |
|---|---|
| `off` | Nothing. |
| `review` (default) | The Netcraft report for each domain that a person confirmed. |
| `auto` | The same, plus Netcraft reports for unreviewed domains that pass all the rules below. |

### Confirming a domain sends a report

**In the modes `review` and `auto`, the Netcraft report is sent without another question when you confirm a
domain and `REPORTER_EMAIL` is set.** Without `REPORTER_EMAIL`, nothing goes to Netcraft. To switch off only
this channel, set `NETCRAFT_ENABLED=false`.

Everything else waits for a person, in every mode:

- **Emails** to the registrar, the hosting provider and the brand are drafts. The AI model may write the text.
  You check the text and the address, then approve the draft or send it from your own mail program. An
  approved draft is sent only if you have set up a mail server (SMTP).
- **Web forms**, such as Scamwatch, Google Safe Browsing or Microsoft SmartScreen, are a checklist. You fill
  them in by hand.

### Rules for automatic reports

In `auto` mode, a domain that nobody has reviewed is reported to Netcraft only if all of this is true:

- it is still open and not taken down;
- its combined score is 90 or more. `AUTO_REPORT_MIN_FINAL_SCORE` can raise this limit, but never lower it;
- the AI model says phishing with a confidence of 0.7 or more;
- the newest snapshot loaded on the domain itself and asks for a password, a one-time code or card details;
- the sandbox test passed in the last 30 days;
- it is not a `.gov.au` name and not an official domain of a brand on the watchlist.

The program checks these rules when it plans the report and again just before it sends it.

### Limits for all reports

- At most 10 reports an hour by default, with at least 60 seconds between two on the same channel.
- Official brand domains are never reported.
- If you mark a domain as a false positive or benign, its waiting reports are stopped. A report that has
  already been sent cannot be called back.
- An abuse address is not used if it is on the reported domain, or on another domain that LookalikeLog tracks
  as suspicious. Otherwise the report could go to the attacker.

[REPORTING.md](REPORTING.md) lists every channel and setting.

### The blocklist stays on your machine

The program writes the blocklist files to `data/blocklist` and does not publish them. The list can contain
domains that no person has reviewed, if they have 90 points or more and an AI phishing verdict of 0.7 or more.
You can exclude any domain on the Blocklist page. If you share the list, you are responsible for its mistakes,
so offer a way to report them. `scripts/publish-blocklist.sh` refuses to run until you set
`BLOCKLIST_PUBLISH_CONFIRMED=yes` and choose a licence for the list.

## What other services receive

| Service | What it receives | When |
|---|---|---|
| Public DNS resolvers, registration databases, Team Cymru's network lookup | Names or IP addresses of stored domains | Always |
| The suspicious site | A visit from the VPN address | Fetcher on |
| Anthropic (AI model) | Screenshots, facts and text from the page, names of domains without a page, facts for email drafts, text of messages sent to the bot | AI key set |
| Netcraft | Web addresses, a short reason, the screenshot and `REPORTER_EMAIL` | See [above](#what-is-sent-and-when) |
| Telegram | The bot's messages and replies | Bot set up |

Use a role mailbox for `REPORTER_EMAIL`, not your private address. If you run the bot for other people, tell
them that the text of their messages goes to an AI service.

## Rules of the data sources

**`.au` registration data.** auDA, which manages `.au`, does not allow automated queries of its registration
data. LookalikeLog makes none. If you need the registrar of a `.au` domain, look it up by hand at
[whois.auda.org.au](https://whois.auda.org.au). Please do not add an automatic lookup.

**CZDS zone files.** If you use this optional source, you accept ICANN's terms with your own account. The
program helps: it downloads each zone at most once in 24 hours, keeps two lists for each zone, deletes the raw
files, does not publish the zone data, and keeps names found only through CZDS off the blocklist by default.
The rest is your duty:

- do not share your login or the zone data;
- do not include `data/czds` in backups;
- do not use the data for marketing or to contact registrants in bulk;
- set `BLOCKLIST_CZDS_TERMS_OK=yes` only after you have read the terms and [CZDS.md](CZDS.md).

## Responsible use

LookalikeLog is made to protect people and the organisations that are imitated.

Do not use the program or its data to:

- find targets, or build or test phishing pages;
- harass or expose the people who registered a domain;
- send reports that nobody has checked, outside the strict rules for automatic reports above.

**Be careful with every report.** A wrong report can take the website and the email of a small, honest
business offline. Look at the evidence before you confirm. A similar name is not enough. When you are not
sure, leave the domain open or ask the brand.

You are responsible for how you run it. Follow the terms of each data source, the rules of each reporting
channel and the law where you live.

If you find a security problem in LookalikeLog itself, please report it privately, as described in the
[security policy](../.github/SECURITY.md).

# Research notes

These notes are the background for design decisions in LookalikeLog. They record what was found in official
documents, terms of use and source code before a part was built, and where each fact came from.

They are not a manual. To install or use the program, start at the [documentation index](../README.md).

**All five topics were checked on 15 November 2026.** Addresses, prices, versions and rules change, so check
the source again before you rely on a detail.

| Topic | Notes | Data | What it covers |
|---|---|---|---|
| Reporting in Australia | [au-reporting.md](au-reporting.md) | [au-reporting.yaml](au-reporting.yaml) | Government channels, the `.au` registry rules and the scam mailboxes of brands |
| Reporting worldwide | [intl-reporting.md](intl-reporting.md) | [intl-reporting.yaml](intl-reporting.yaml) | Netcraft, Google, Microsoft, Cloudflare, registrars, hosting providers and lookup services |
| Australian brands | [au-watchlist.md](au-watchlist.md) | [au-watchlist.yaml](au-watchlist.yaml) | Brands that are often imitated, their official domains and common bait words |
| Zone files | [czds.md](czds.md) | [czds.yaml](czds.yaml) | How ICANN's CZDS service works, its terms and the size of the files |
| Page sandbox | [sandbox.md](sandbox.md) | [sandbox.yaml](sandbox.yaml) | The VPN container, Playwright and the isolation of Chromium |

## Before you edit a file here

- **`au-reporting.yaml` and `intl-reporting.yaml` are read by tests.** `tests/test_reporting.py` compares them
  with the reporting channels in `lookalikelog/reporting/channels.py`. If an address or a channel changes,
  change both places in the same commit, and note the source and the new date.
- The program itself reads none of these files. The other three `.yaml` files are not used by the tests
  either.
- The watchlist in use is [config/watchlist.yaml](../../config/watchlist.yaml). It has more brands than the
  notes here. To add a brand, change that file and follow the
  [contributing guide](../../.github/CONTRIBUTING.md).

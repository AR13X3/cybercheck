"""Is a domain's page still live? The one rule behind the blocklist, the dashboard's counts, filters and rows, and the bot.

domains.live_state is the fetcher's own record: what it saw on its last visit. It visits only names that resolve and
have no takedown, so a page that was live keeps live_state = 'live' for good once its name is gone or a takedown is
recorded. The column is deliberately not corrected: enrich reads 'down' as "the fetcher saw the page gone", one of its
takedown signals, and a name that comes back must not need a correction undone. Readers use these instead:

- is_live(row): for a row that has LIVE_COLS
- LIVE_SQL: the same rule as a condition on `domains` (never NULL, so NOT (...) is its exact opposite)
- current_state(row): the state to show, live_state unless that says live and the page no longer is
"""
from __future__ import annotations

# the columns is_live() and current_state() read
LIVE_COLS = "live_state, last_live_at, dns_state, takedown_at"

# Keep in step with is_live() below; tests/integration/test_it_liveness.py runs both over every combination.
LIVE_SQL = ("(live_state = 'live' AND dns_state IS DISTINCT FROM 'nxdomain' AND last_live_at IS NOT NULL "
            "AND (takedown_at IS NULL OR takedown_at < last_live_at))")


def is_live(row: dict) -> bool:
    """The fetcher saw it live and nothing since says it is gone."""
    takedown, last_live = row.get("takedown_at"), row.get("last_live_at")
    if row.get("live_state") != "live" or row.get("dns_state") == "nxdomain" or last_live is None:
        return False
    return not (takedown and takedown >= last_live)


def current_state(row: dict) -> str | None:
    """live_state as it stands now: 'no_dns' for a page that was live and whose name is gone, 'down' for one that was
    live and was taken down since."""
    state = row.get("live_state")
    if state != "live" or is_live(row):
        return state
    if row.get("dns_state") == "nxdomain":
        return "no_dns"
    return "down" if row.get("takedown_at") else "unknown"

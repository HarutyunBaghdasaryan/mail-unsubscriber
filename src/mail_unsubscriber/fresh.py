"""Fresh data right before an unsubscribe (REQUIREMENTS R8): read new emails since the last scan,
then re-check the chosen senders' own emails (moved to Spam? deleted?). Shared by the CLI and MCP.
Raises auth.SignInNeeded or providers.ProviderError; nothing is sent here.
"""

from __future__ import annotations

from . import journal, sync
from .selection import Filters, select


def fresh_scan(name: str, acct: dict, provider, filters: Filters, progress=None, log=None) -> dict:
    stored = sync.load(name)
    days = stored["days"] if stored else 30
    msgs, _ = sync.sync(name, acct, provider, days, full=False, progress=progress)
    scan = sync.build_scan(name, acct, msgs, days)
    cand, _ = select(scan["decisions"], filters, journal.kept(name), set(journal.unsubscribed(name)))
    if cand:
        if log:
            log(f"Re-checking {len(cand)} sender(s) on current data...")
        msgs = sync.recheck(name, provider, [sync.from_dict(d) for d in sync.load(name)["messages"]],
                            {d["sender"] for d in cand})
        scan = sync.build_scan(name, acct, msgs, days)
    return scan

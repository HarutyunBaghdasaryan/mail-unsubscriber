"""The unsubscribe flow (REQUIREMENTS R0, R6-R10). All side effects are injected so tests can prove
nothing is sent without: gate pass (scan) + fresh scan + user's yes + OS confirmation.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from . import journal
from .netguard import Blocked
from .selection import Filters, select

MAX_PER_RUN = 200
MAX_PER_AGENT_RUN = 100
MAX_SCAN_AGE = timedelta(hours=1)


def run(
    account: str,
    scan: dict,
    filters: Filters,
    *,
    ask: Callable[[str], str],
    confirm: Callable[[list[str]], bool],
    post: Callable[[str], int],
    one_by_one: bool = False,
    now: datetime | None = None,
    out: Callable[[str], None] = print,
) -> int:
    now = now or datetime.now(timezone.utc)
    scanned = datetime.fromisoformat(scan["scanned_at"])
    if now - scanned > MAX_SCAN_AGE:
        out(f"The last scan is from {scanned:%Y-%m-%d %H:%M} UTC (older than 1 hour). Run `unsub scan` first.")
        return 1
    candidates, skipped = select(scan["decisions"], filters, journal.kept(account), set(journal.unsubscribed(account)))
    if skipped:
        out(f"Skipped {len(skipped)} matching sender(s) that are not safe or not eligible:")
        for d, why in skipped[:20]:
            out(f"  - {d['sender']}: {why}")
    if not candidates:
        out("Nothing to unsubscribe for this selection.")
        return 0
    candidates = candidates[:MAX_PER_RUN]
    out(f"\n{len(candidates)} sender(s) can be unsubscribed (checked: authenticated, signed one-click):")
    for i, d in enumerate(candidates, 1):
        out(f"  {i:>3}. {d['sender']:<45} {d['count']:>4} emails  {d.get('gmail_category') or '-':<11} via {d.get('unsub_host')}")

    chosen: list[dict] = []
    if one_by_one:
        for d in candidates:
            a = ask(f"Unsubscribe from {d['sender']}? [y/N/k=keep/q] ").strip().lower()
            if a == "q":
                break
            if a == "k":
                journal.add(account, d["sender"], "kept")
            elif a == "y":
                chosen.append(d)
    else:
        a = ask(f"\nType 'yes' to unsubscribe from all {len(candidates)} sender(s) listed above: ").strip().lower()
        if a == "yes":
            chosen = candidates
    if not chosen:
        out("Nothing confirmed. Nothing was sent.")
        return 0
    if not confirm([d["sender"] for d in chosen]):
        out("Not confirmed with Touch ID / password. Nothing was sent.")
        return 1

    results = send(account, chosen, post)
    for r in results:
        out(f"  ✓ {r['sender']} ({r['status']})" if r["ok"] else f"  x {r['sender']}: {r['error']} ({r['hint']})")
    ok = sum(r["ok"] for r in results)
    failed = len(results) - ok
    out(f"\nDone: {ok} unsubscribed, {failed} failed.")
    if failed:
        out("Failed senders stay on the list: finish them as the hint says, or run the same command again later.")
    return 0 if failed == 0 else 1


def hint(host: str | None, status: int | None, blocked: bool = False) -> str:
    """One plain next step for a failed unsubscribe (shown to people and agents)."""
    if blocked:
        return "no answer or blocked: try again later"
    if host and (host == "substack.com" or host.endswith(".substack.com")):
        return "Substack: turn it off at substack.com/settings"
    if status is not None and 300 <= status < 400:
        return "redirect: finish with the unsubscribe link in the email"
    return "refused: use the unsubscribe link in the email"


def send(account: str, chosen: list[dict], post: Callable[[str], int]) -> list[dict]:
    """POST the one-click unsubscribe for each chosen sender and write the journal. No checks here:
    callers only pass senders that already passed the gate, the fresh scan and the person's confirmation."""
    results = []
    for d in chosen:
        host = urlsplit(d["unsub_url"]).hostname
        try:
            status = post(d["unsub_url"])
        except Blocked as e:
            journal.add(account, d["sender"], "failed", host, str(e))
            results.append({"sender": d["sender"], "ok": False, "status": None,
                            "error": f"blocked ({e})", "hint": hint(host, None, blocked=True)})
            continue
        if 200 <= status < 300:
            journal.add(account, d["sender"], "unsubscribed", host, status)
            results.append({"sender": d["sender"], "ok": True, "status": status})
        else:
            journal.add(account, d["sender"], "failed", host, status)
            results.append({"sender": d["sender"], "ok": False, "status": status,
                            "error": f"HTTP {status}", "hint": hint(host, status)})
    return results


def run_agent(
    account: str,
    scan: dict,
    senders: list[str],
    *,
    confirm: Callable[[list[str]], bool],
    post: Callable[[str], int],
    now: datetime | None = None,
) -> dict:
    """Agent route (MCP run_unsubscribe). The agent's client has already asked the person (approval card);
    here the person must still pass Touch ID / password. Only exact senders, only CAN_UNSUBSCRIBE in a
    fresh scan, at most MAX_PER_AGENT_RUN. Returns results; never raises for one sender's failure."""
    now = now or datetime.now(timezone.utc)
    wanted = {s.strip().lower() for s in senders if s and s.strip()}
    if not wanted:
        return {"error": "Give at least one sender address."}
    if len(wanted) > MAX_PER_AGENT_RUN:
        return {"error": f"At most {MAX_PER_AGENT_RUN} senders per run; split the list."}
    if now - datetime.fromisoformat(scan["scanned_at"]) > MAX_SCAN_AGE:
        return {"error": "Scan is older than 1 hour. Nothing was sent."}
    candidates, skipped = select(scan["decisions"], Filters(senders=wanted),
                                 journal.kept(account), set(journal.unsubscribed(account)))
    known = {d["sender"] for d in candidates} | {d["sender"] for d, _ in skipped}
    res = {
        "account": account,
        "skipped": [{"sender": d["sender"], "why": why} for d, why in skipped],
        "not_in_scan": sorted(wanted - known),
    }
    if not candidates:
        return {**res, "unsubscribed": [], "failed": [], "note": "Nothing to unsubscribe. Nothing was sent."}
    if not confirm([d["sender"] for d in candidates]):
        return {**res, "unsubscribed": [], "failed": [],
                "note": "Not confirmed with Touch ID / password. Nothing was sent."}
    results = send(account, candidates, post)
    return {**res,
            "unsubscribed": [r["sender"] for r in results if r["ok"]],
            "failed": [{k: r[k] for k in ("sender", "error", "hint")} for r in results if not r["ok"]]}

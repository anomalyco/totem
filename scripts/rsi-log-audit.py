#!/usr/bin/env python3
"""Audit a Wrath recorder for repeated writes, slow starts and missing HomeKit activity."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import sqlite3
import sys
from urllib.parse import quote

PAIRINGS = "homekit-bridge-pairings"
SECOND = 1_000_000_000


def top_schemas(db):
    now = int(datetime.now(timezone.utc).timestamp() * SECOND)
    counts = {period: Counter() for period in ("overall", "1h", "24h")}
    rows = db.execute("""
        SELECT schema_name, count(*), sum(timestamp_ns >= ?), sum(timestamp_ns >= ?)
        FROM recorded_events GROUP BY schema_name ORDER BY schema_name
    """, (now - 3600 * SECOND, now - 86400 * SECOND))
    for schema, *totals in rows:
        for period, total in zip(counts.values(), totals):
            if total:
                period[schema] = total
    return {key: dict(values.most_common(10)) for key, values in counts.items()}


def boot_bursts(db):
    """A boot has at least two distinct integration starts within one second."""
    bursts = []
    pending = {}
    rows = db.execute("""
        SELECT timestamp_ns, json_extract(event_json, '$.payload.id'),
               json_extract(event_json, '$.payload.state'),
               json_extract(event_json, '$.payload.since_ms')
        FROM recorded_events WHERE schema_name = 'integration.status@1'
        ORDER BY timestamp_ns, seq
    """)
    for timestamp, name, state, since in rows:
        # The board stamps each transition before the recorder receives the batch.
        ms = since if since is not None else timestamp // 1_000_000
        if state == "starting":
            if not bursts or ms - bursts[-1][0] >= 1000:
                bursts.append((ms, set(), {}))
            _, starts, elapsed = bursts[-1]
            starts.add(name)
            pending[name] = (ms, elapsed)
        elif name in pending:
            start, elapsed = pending.pop(name)
            if ms >= start:
                elapsed.setdefault(name, ms - start)
    return [(ms, elapsed) for ms, starts, elapsed in bursts if len(starts) >= 2]


def audit(db, limit, window):
    bursts = boot_bursts(db)
    vault = Counter()
    writes = Counter()
    index = -1
    for timestamp, name in db.execute("""
        SELECT timestamp_ns, json_extract(event_json, '$.payload.secret_name')
        FROM recorded_events WHERE schema_name = 'vault.secret.stored@1'
        ORDER BY timestamp_ns
    """):
        vault[name] += 1
        if name != PAIRINGS:
            continue
        ms = timestamp // 1_000_000
        # Assign overlapping windows to the most recent boot, once per write.
        while index + 1 < len(bursts) and bursts[index + 1][0] <= ms:
            index += 1
        if index >= 0 and ms - bursts[index][0] < window * 1000:
            writes[bursts[index][0]] += 1

    boots = []
    for ms, elapsed in reversed(bursts[-limit:]):
        slowest = dict(sorted(elapsed.items(), key=lambda item: -item[1]))
        boots.append({
            "timestamp": datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(timespec="milliseconds"),
            "pairing_writes": writes[ms],
            "integrations_ms": slowest,
            "over_500_ms": [name for name, duration in slowest.items() if duration > 500],
        })
    errors = db.execute("""
        SELECT path, json_extract(event_json, '$.payload.code') AS code, count(*) AS total
        FROM recorded_events WHERE schema_name = 'adapter.error@1'
        GROUP BY path, code ORDER BY total DESC, path, code
    """)
    # Keep days with no writes, without sorting the full event log by day.
    daily = dict(db.execute("""
        SELECT DISTINCT date(timestamp_ns / 1000000000, 'unixepoch') AS day, 0
        FROM recorded_events ORDER BY day
    """))
    daily.update(db.execute("""
        SELECT date(timestamp_ns / 1000000000, 'unixepoch') AS day, count(*)
        FROM recorded_events
        WHERE json_extract(event_json, '$.emitter') = '/adapters/homekit'
          AND json_extract(event_json, '$.kind.type') = 'request'
        GROUP BY day
    """))
    inside = sum(writes.values())
    return {
        "top_schemas": top_schemas(db),
        "vault_writes": dict(vault.most_common()),
        "pairing_writes": {"inside": inside, "outside": vault[PAIRINGS] - inside},
        "boot_window_secs": window,
        "boot_count": len(bursts),
        "boots": boots,
        "adapter_errors": [{"path": p, "code": c, "count": n} for p, c, n in errors],
        "homekit_requests_utc": daily,
    }


def print_report(report):
    for period, schemas in report["top_schemas"].items():
        print(f"Top schemas ({period}):", ", ".join(f"{s}: {n}" for s, n in schemas.items()))
    print("vault.secret.stored@1 by secret_name:")
    for name, count in report["vault_writes"].items():
        print(f"  {name}: {count}")
    writes = report["pairing_writes"]
    print(f"{PAIRINGS}: {writes['inside']} inside {report['boot_window_secs']} s boot windows,"
          f" {writes['outside']} outside (target: 0 inside on unchanged restarts)")
    print(f"Boots: {report['boot_count']} detected, newest first (* over 500 ms)")
    for boot in report["boots"]:
        print(f"  {boot['timestamp']}: {boot['pairing_writes']} pairing writes")
        print("   ", ", ".join(f"{name}: {ms} ms{'*' if name in boot['over_500_ms'] else ''}"
                               for name, ms in boot["integrations_ms"].items()))
    print("adapter.error@1 by path and code:")
    for error in report["adapter_errors"]:
        print(f"  {error['path']} {error['code']}: {error['count']}")
    print("HomeKit write requests by UTC day:")
    for day, count in report["homekit_requests_utc"].items():
        print(f"  {day}: {count}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default="/var/lib/wrath/recorder.db")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--boots", type=int, default=10, help="number of recent boots to show")
    parser.add_argument("--boot-window-secs", type=int, default=15)
    parser.add_argument("--strict", action="store_true",
                        help="fail on pairing writes or starts over 1000 ms at the latest boot")
    args = parser.parse_args()
    if args.boots < 1 or args.boot_window_secs < 1:
        parser.error("--boots and --boot-window-secs must be positive")
    try:
        db = sqlite3.connect(f"file:{quote(args.path)}?mode=ro", uri=True)
        try:
            db.execute("BEGIN")
            report = audit(db, args.boots, args.boot_window_secs)
        finally:
            db.close()
    except sqlite3.Error as error:
        print(f"Recorder audit failed: {error}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    if args.strict and report["boots"]:
        latest = report["boots"][0]
        if latest["pairing_writes"] or any(ms > 1000 for ms in latest["integrations_ms"].values()):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

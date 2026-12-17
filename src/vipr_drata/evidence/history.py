import os
import re
from datetime import date, timedelta

from ..db.queries import run_sql
from ..db.secrets import ConfigError
from ..etl.local import _read
from ..transform import _parse_ts

TABLE_NAME = re.compile(r"[A-Za-z0-9_.`-]+\Z")


def history_sql(table, days):
    if not TABLE_NAME.match(table or ""):
        raise ConfigError("invalid table name %r" % table)
    return ("SELECT CAST(__date AS STRING) AS batch_date, COUNT(DISTINCT asset_name) AS hosts_present, "
            "COUNT(DISTINCT CASE WHEN CAST(last_seen AS STRING) >= CAST(date_sub(CAST(__date AS DATE), 1) AS STRING) "
            "THEN asset_name END) AS hosts_observed FROM %s "
            "WHERE CAST(__date AS DATE) >= date_sub(current_date(), %d) GROUP BY CAST(__date AS STRING) ORDER BY batch_date"
            % (table, int(days)))


def _count(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def fetch_history(client, warehouse_id, table, days):
    rows = run_sql(client, warehouse_id, history_sql(table, days))
    return [{"batch_date": str(r["batch_date"])[:10], "hosts_present": _count(r.get("hosts_present")),
             "hosts_observed": _count(r.get("hosts_observed"))} for r in rows if r.get("batch_date")]


def aggregate(rows, now, days):
    cutoff = (now - timedelta(days=days)).date()
    by = {}
    for r in rows:
        batch = _parse_ts(r.get("__date"))
        host = str(r.get("asset_name") or "").strip()
        if batch is None or batch.date() < cutoff or not host:
            continue
        slot = by.setdefault(batch.date().isoformat(), ({}, set()))
        slot[0][host] = True
        seen = _parse_ts(r.get("last_seen"))
        if seen is not None and seen >= batch - timedelta(days=1):
            slot[1].add(host)
    return [{"batch_date": k, "hosts_present": len(v[0]), "hosts_observed": len(v[1])} for k, v in sorted(by.items())]


def local_history(directory, now, days):
    for ext in (".csv", ".json"):
        path = os.path.join(directory, "open_findings" + ext)
        if os.path.exists(path):
            return aggregate(_read(path), now, days)
    return None


def cadence(rows, now):
    if rows is None:
        return {"cadenceKnown": False}
    batches = {r["batch_date"] for r in rows}
    active = sorted(r["batch_date"] for r in rows if r["hosts_observed"] >= 1)
    known = len(batches) >= 2 and bool(active)
    out = {"cadenceKnown": known, "historyBatchDays": len(batches), "scanDaysCovered": len(active)}
    if known:
        days = [date.fromisoformat(d) for d in active] + [now.date()]
        out["longestGapDays"] = max((b - a).days for a, b in zip(days, days[1:]))
    return out

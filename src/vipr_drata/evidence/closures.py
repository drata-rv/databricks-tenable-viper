import os
import re

from ..db.queries import run_sql
from ..db.secrets import ConfigError
from ..etl.local import _read
from ..transform import _iso, _parse_ts, _sev

TABLE_NAME = re.compile(r"[A-Za-z0-9_.`-]+\Z")
DEFAULT_SUFFIX = "t_vipr_closed_last_24hr_findings"


def closed_table(env=os.environ):
    named = (env.get("EVIDENCE_CLOSED_TABLE") or "").strip()
    if named:
        return named
    bulk = (env.get("VIPR_FINDINGS_TABLE") or "").strip()
    return bulk.replace("t_vipr_all_findings", DEFAULT_SUFFIX) if "t_vipr_all_findings" in bulk else ""


def closed_sql(table, days):
    if not TABLE_NAME.match(table or ""):
        raise ConfigError("invalid table name %r" % table)
    return ("SELECT display_name, severity, first_seen, sla_date, closed_timestamp, CAST(__date AS STRING) AS batch_date FROM %s "
            "WHERE closed_timestamp IS NOT NULL AND CAST(__date AS DATE) >= date_sub(current_date(), %d)" % (table, int(days)))


def closed_findings(rows, known_ids=()):
    best = {}
    for r in rows:
        name = str(r.get("display_name") or "").strip()
        closed = _parse_ts(r.get("closed_timestamp"))
        if not name or closed is None or name in known_ids:
            continue
        if name not in best or closed < best[name][0]:
            best[name] = (closed, r)
    out = []
    for name, (closed, r) in sorted(best.items()):
        sla, first = _parse_ts(r.get("sla_date")), _parse_ts(r.get("first_seen"))
        out.append({"id": "closed:" + name, "displayId": name, "viprSeverity": _sev(r.get("severity")), "open": False, "ignored": False,
                    "closedAt": _iso(closed), "slaDate": _iso(sla), "firstSeen": _iso(first),
                    "closedAfterSla": None if sla is None else closed > sla, "inClosedTable": True})
    return out


def fetch_closed(client, warehouse_id, table, days):
    return run_sql(client, warehouse_id, closed_sql(table, days))


def local_closed(directory):
    for ext in (".csv", ".json"):
        path = os.path.join(directory, "closed_findings" + ext)
        if os.path.exists(path):
            return _read(path)
    return None

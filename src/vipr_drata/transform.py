import json
import re
from datetime import datetime, timedelta, timezone

from .db.queries import is_true

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


_SPARK_PAIR = re.compile(r"([^,{}]+?)\s*->\s*([^,}]*)")


def parse_map(v):
    if isinstance(v, dict):
        return v
    if v is None or v == "":
        return {}
    try:
        out = json.loads(v)
    except (ValueError, TypeError):
        s = str(v).strip()
        pairs = _SPARK_PAIR.findall(s) if s.startswith("{") and s.endswith("}") else []
        return {k.strip(): val.strip() for k, val in pairs} or None
    return out if isinstance(out, dict) else None


def _parse_map(v):
    return parse_map(v) or {}


def _parse_ts(v):
    s = "" if v is None else str(v).strip()
    if not s:
        return None
    try:
        if s.isdigit() and len(s) in (10, 13):
            return datetime.fromtimestamp(int(s) / (1000 if len(s) == 13 else 1), tz=timezone.utc)
        s = re.sub(r"\s*UTC$", "+00:00", s, flags=re.I).replace(" ", "T", 1).replace("Z", "+00:00")
        s = re.sub(r"\.(\d+)", lambda m: "." + m.group(1).ljust(6, "0")[:6], s, count=1)
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _iso(dt):
    return dt.replace(microsecond=0).isoformat() if dt else None


_SEV_ALIASES = {"informational": "info", "none": "info", "moderate": "medium", "important": "high"}


def _sev(v):
    if not v:
        return None
    v = str(v).strip().lower()
    v = _SEV_ALIASES.get(v, v)
    # unknown vocab (numeric codes, "unscored") is undetermined, not ranked
    return v if v in SEVERITY_ORDER else None


def _parse_list(v):
    if isinstance(v, list):
        return v
    if not v:
        return []
    try:
        out = json.loads(v)
        return out if isinstance(out, list) else [out]
    except (ValueError, TypeError):
        v = str(v).strip()
        if v.startswith("[") and v.endswith("]"):
            return [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
        return [v]


def _text(v):
    s = "" if v is None else str(v).strip()
    return None if s.lower() in ("", "null", "none") else s


def _tri(v):
    return None if v is None or v == "" else is_true(v)


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError, OverflowError):
        return None


def _num(v):
    try:
        out = float(v)
    except (TypeError, ValueError):
        return None
    return out if out == out and abs(out) != float("inf") else None


CVSS_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))


def cvss_severity(score):
    return None if score is None else next((name for floor, name in CVSS_BANDS if score >= floor), None)


def extract_daily_features(row, stale_days=7, now=None):
    now = now or datetime.now(timezone.utc)
    seen = _parse_ts(row.get("last_seen"))
    cvss = _num(row.get("max_open_cvss_score"))
    return {
        "display_id": _text(row.get("display_name")), "vipr_severity": _sev(row.get("severity")),
        "asset_name": _text(row.get("asset_name")), "asset_type": _text(row.get("asset_type")),
        "last_seen": _iso(seen), "first_seen": _iso(_parse_ts(row.get("first_seen"))),
        "days_since_seen": None if seen is None else (now - seen).days,
        "last_seen_stale": None if seen is None else (now - seen) > timedelta(days=stale_days),
        "sla_date": _parse_ts(row.get("sla_date")), "sla_days_remaining": _int(row.get("sla_days_remaining")),
        "ticket_key": _text(row.get("ticket_key")), "owning_team": _text(row.get("owning_team")),
        "software_name": _text(row.get("software_name")), "remediation_type": _text(row.get("remediation_type")),
        "risk_score": _int(row.get("risk_score")), "cvss_score": cvss, "cvss_severity": cvss_severity(cvss),
        "cve_count": _int(row.get("open_cves_count")),
        "has_owner": _text(row.get("remediation_owner")) is not None or _text(row.get("security_owner")) is not None,
    }


def scanner_severity(tool_severity, tool="tenable", scale=None):
    scale = scale or {}
    tool = (tool or "").strip().lower() or "tenable"
    vals = {_sev(scale.get(str(v).strip().lower(), v)) for k, v in _parse_map(tool_severity).items() if tool in k.lower()}
    return vals.pop() if len(vals) == 1 and None not in vals else None


def tool_severities(tool_severity):
    pairs = sorted((str(k).strip(), "null" if v is None else str(v).strip()) for k, v in _parse_map(tool_severity).items())
    text = ", ".join("%s=%s" % p for p in pairs)
    return (text[:997] + "...") if len(text) > 1000 else (text or None)


def extract_finding_features(finding, assets, now=None, scanner_tool="tenable", scanner_scale=None,
                             daily=None, daily_mode=False, stale_days=7, in_findings_table=True):
    now = now or datetime.now(timezone.utc)
    d = daily or {}
    vipr = _sev(finding.get("severity")) or d.get("vipr_severity")
    scan = scanner_severity(finding.get("tool_severity"), scanner_tool, scanner_scale)
    is_open = _tri(finding.get("open"))
    has_ticket = _tri(finding.get("has_ticket"))
    if daily_mode and daily is not None:
        # the daily load records a ticket key; either source naming a ticket counts
        has_ticket = bool(d.get("ticket_key")) or has_ticket is True
    sla = _parse_ts(finding.get("sla_date")) or d.get("sla_date")
    closed_at = _parse_ts(finding.get("closed_timestamp"))
    changed = None if vipr is None or scan is None else vipr != scan
    if is_open is None or (finding.get("sla_date") and sla is None):
        breached = None
    else:
        breached = bool(is_open and sla and sla < now)
    closed_late = (closed_at > sla) if (is_open is False and sla and closed_at) else None
    asset = assets[0] if len(assets) == 1 else None
    ignore = _parse_map(finding.get("ignored_info"))
    host = d.get("asset_name") or (asset_name(asset) if asset else None)
    seen = d.get("last_seen") or _iso(_parse_ts(finding.get("last_seen")))
    seen_dt = _parse_ts(seen)
    cvss_sev = d.get("cvss_severity")
    return {
        "id": finding.get("silk_id"),
        "display_id": finding.get("finding_display_id"),
        "name": finding.get("display_name"),
        "vipr_severity": vipr,
        "scanner_severity": scan,
        "tool_severities": tool_severities(finding.get("tool_severity")),
        "severity_changed": changed,
        "severity_direction": (
            None if not changed else
            ("downgraded" if SEVERITY_ORDER[vipr] < SEVERITY_ORDER[scan] else "upgraded")
        ),
        "open": is_open,
        "ignored": _tri(finding.get("is_ignored")),
        "ignored_type": _text(ignore.get("assignment_type")),
        "ignored_by": _text(ignore.get("assigned_by")),
        "ignored_has_rationale": _text(ignore.get("details")) is not None,
        "has_owner": (_text(finding.get("remediation_owner")) is not None or _text(finding.get("security_owner")) is not None
                      or bool(d.get("has_owner"))),
        "has_ticket": has_ticket,
        "missing_ticket": None if has_ticket is None or is_open is None else (is_open and not has_ticket),
        "sla_date": _iso(sla),
        "sla_breached": breached,
        "closed_after_sla": closed_late,
        "first_seen": _iso(_parse_ts(finding.get("first_seen"))) or d.get("first_seen"),
        "last_seen": seen,
        "days_since_seen": None if seen_dt is None else (now - seen_dt).days,
        "last_seen_stale": None if seen_dt is None else (now - seen_dt) > timedelta(days=stale_days),
        "closed_at": _iso(closed_at),
        "cves": _parse_list(finding.get("open_cves")),
        "cve_count": d.get("cve_count"),
        "asset_silk_id": finding.get("asset_silk_id"),
        "asset_resolved": host is not None,
        "asset_name": host,
        "daily_asset_name": d.get("asset_name"),
        "asset_type": d.get("asset_type") or (_text(asset.get("asset_type")) if asset else None),
        "sla_days_remaining": d.get("sla_days_remaining"),
        "ticket_key": d.get("ticket_key"), "owning_team": d.get("owning_team"),
        "software_name": d.get("software_name"), "remediation_type": d.get("remediation_type"),
        "risk_score": d.get("risk_score"), "cvss_score": d.get("cvss_score"), "cvss_severity": cvss_sev,
        "severity_below_cvss": None if vipr is None or cvss_sev is None else SEVERITY_ORDER[vipr] < SEVERITY_ORDER[cvss_sev],
        "severity_differs_cvss": None if vipr is None or cvss_sev is None else SEVERITY_ORDER[vipr] != SEVERITY_ORDER[cvss_sev],
        "in_daily_load": (daily is not None) if daily_mode else None,
        "in_findings_table": in_findings_table if daily_mode else None,
    }


GENERIC_HOSTNAMES = {"localhost", "localhost.localdomain", "ubuntu", "debian", "centos", "default",
                     "unknown", "host", "server", "windows", "linux", "android", "iphone"}


def _norm_mac(m):
    return "".join(ch for ch in str(m).lower() if ch in "0123456789abcdef")


def asset_name(asset):
    name = asset.get("name")
    if not is_empty_text(name):
        return str(name).strip()
    for h in _parse_list(asset.get("hostnames")):
        if not is_empty_text(h):
            return str(h).strip()
    return None


def is_empty_text(v):
    return v is None or str(v).strip().lower() in ("", "null", "-")


def index_tenable_assets(tenable_assets):
    idx = {"mac": {}, "host": {}, "rows": {}, "dup": set(), "claims": {}}
    for t in tenable_assets or []:
        tid = t.get("id")
        if not tid:
            continue
        if tid in idx["rows"]:
            # duplicate id in latest batch: undetermined, not last-row-wins
            idx["dup"].add(tid)
        idx["rows"][tid] = t
        for v in _parse_list(t.get("mac_addresses")):
            if _norm_mac(v):
                idx["mac"].setdefault(_norm_mac(v), set()).add(tid)
        for field in ("hostnames", "fqdns"):
            for v in _parse_list(t.get(field)):
                v = str(v).strip().lower()
                if v and v not in GENERIC_HOSTNAMES:
                    idx["host"].setdefault(v, set()).add(tid)
    return idx


def _candidates(asset, idx):
    macs, hosts = set(), set()
    for v in _parse_list(asset.get("mac_addresses")):
        macs |= idx["mac"].get(_norm_mac(v), set())
    for v in _parse_list(asset.get("hostnames")):
        hosts |= idx["host"].get(str(v).strip().lower(), set())
    return macs, hosts


def claim_tenable(assets, idx):
    for a in assets:
        macs, hosts = _candidates(a, idx)
        for tid in (macs or hosts):
            idx["claims"][tid] = idx["claims"].get(tid, 0) + 1


def match_tenable(asset, idx):
    if idx is None:
        return "not_configured", None
    if not idx["rows"]:
        # empty batch is not evidence of "unscanned"
        return "no_data", None
    macs, hosts = _candidates(asset, idx)
    if macs and hosts and macs != hosts and not (macs & hosts):
        return "ambiguous", None
    cands = macs or hosts
    if not cands:
        return "none", None
    if len(cands) > 1:
        return "ambiguous", None
    tid = next(iter(cands))
    if tid in idx["dup"] or idx["claims"].get(tid, 0) > 1:
        return "ambiguous", None
    return "matched", idx["rows"][tid]


def _tenable_fields(asset, stale_days, now, tenable_index):
    limit = timedelta(days=stale_days)
    status, trow = match_tenable(asset, tenable_index)
    t_scan = _parse_ts(trow.get("last_scan_time")) if trow else None
    return {
        "tenable_match": status,
        "tenable_last_scan": _iso(t_scan),
        "tenable_days_since_scan": (now - t_scan).days if t_scan else None,
        "tenable_scan_stale": None if t_scan is None else (now - t_scan) > limit,
        "tenable_last_auth_scan": _iso(_parse_ts(trow.get("last_authenticated_scan_date"))) if trow else None,
    }


def extract_asset_features(asset, stale_days=7, now=None, tenable_index=None):
    now = now or datetime.now(timezone.utc)
    limit = timedelta(days=stale_days)
    seen = _parse_ts(asset.get("last_seen"))
    days = (now - seen).days if seen else None
    return {
        **_tenable_fields(asset, stale_days, now, tenable_index),
        "id": asset.get("silk_id"),
        "name": asset_name(asset),
        "asset_type": asset.get("asset_type"),
        "is_active": _tri(asset.get("is_active")),
        "last_seen": _iso(seen),
        "days_since_seen": days,
        # Vipr last_seen is not scanner activity
        "vipr_last_seen_stale": None if seen is None else (now - seen) > limit,
        "open_findings_count": _int(asset.get("open_findings_count")),
    }


def extract_host_features(name, key, findings, asset, stale_days=7, now=None, tenable_index=None):
    # a host is what its open findings say: the asset table has no usable last_seen
    now = now or datetime.now(timezone.utc)
    seen = max((t for t in (_parse_ts(f.get("last_seen")) for f in findings) if t), default=None)
    row = asset or {}
    return {
        **_tenable_fields(asset or {"hostnames": [name]}, stale_days, now, tenable_index),
        "id": row.get("silk_id") or "host:" + key,
        "name": name,
        "asset_type": next((f["asset_type"] for f in findings if f.get("asset_type")), None) or _text(row.get("asset_type")),
        "is_active": _tri(row.get("is_active")),
        "last_seen": _iso(seen),
        "days_since_seen": None if seen is None else (now - seen).days,
        "vipr_last_seen_stale": None if seen is None else (now - seen) > timedelta(days=stale_days),
        "open_findings_count": len(findings),
        "open_critical_count": sum(1 for f in findings if f.get("vipr_severity") == "critical"),
        "open_high_count": sum(1 for f in findings if f.get("vipr_severity") == "high"),
        "sla_breached_count": sum(1 for f in findings if f.get("sla_breached") is True),
        "missing_ticket_count": sum(1 for f in findings if f.get("missing_ticket") is True),
        "asset_priority": _int(row.get("priority")), "asset_risk_score": _int(row.get("risk_score")),
    }


def derive_hosts(findings, assets_by_id, stale_days=7, now=None, tenable_index=None):
    live = [f for f in findings if f.get("open") is True and f.get("ignored") is not True]
    # the daily load names the host; a finding without a name takes the one its asset id carries elsewhere
    named = {}
    for f in live:
        if f.get("daily_asset_name") and f.get("asset_silk_id"):
            named.setdefault(f["asset_silk_id"], f["daily_asset_name"])
    groups, names = {}, {}
    for f in live:
        name = f.get("daily_asset_name") or named.get(f.get("asset_silk_id")) or f.get("asset_name")
        if name:
            groups.setdefault(name.strip().lower(), []).append(f)
            names.setdefault(name.strip().lower(), name)
    hosts = []
    for key in sorted(groups):
        grp = groups[key]
        for f in grp:  # a finding carries the name of the host that holds it
            f["asset_name"], f["asset_resolved"] = names[key], True
        ids = {f["asset_silk_id"] for f in grp if f.get("asset_silk_id")}
        rows = assets_by_id.get(next(iter(ids)), []) if len(ids) == 1 else []
        hosts.append(extract_host_features(names[key], key, grp, rows[0] if len(rows) == 1 else None,
                                           stale_days, now, tenable_index))
    return hosts


def format_finding_for_drata(f):
    return {
        "id": f["id"], "displayId": f["display_id"] or f["name"],
        "viprSeverity": f["vipr_severity"], "scannerSeverity": f["scanner_severity"],
        "toolSeverities": f["tool_severities"],
        "severityChanged": f["severity_changed"], "severityDirection": f["severity_direction"],
        "open": f["open"], "ignored": f["ignored"], "hasTicket": f["has_ticket"],
        "missingTicket": f["missing_ticket"], "slaDate": f["sla_date"],
        "slaBreached": f["sla_breached"], "closedAfterSla": f["closed_after_sla"], "firstSeen": f["first_seen"],
        "closedAt": f["closed_at"], "cves": f["cves"],
        "assetId": f["asset_silk_id"], "assetName": f["asset_name"],
        "ignoredType": f["ignored_type"], "ignoredBy": f["ignored_by"],
        "ignoredHasRationale": f["ignored_has_rationale"], "hasOwner": f["has_owner"],
        "lastSeen": f["last_seen"], "daysSinceSeen": f["days_since_seen"], "viprLastSeenStale": f["last_seen_stale"],
        "slaDaysRemaining": f["sla_days_remaining"], "riskScore": f["risk_score"], "cvssScore": f["cvss_score"],
        "cvssSeverity": f["cvss_severity"], "severityBelowCvss": f["severity_below_cvss"], "severityDiffersFromCvss": f["severity_differs_cvss"],
        "ticketKey": f["ticket_key"], "owningTeam": f["owning_team"], "softwareName": f["software_name"],
        "remediationType": f["remediation_type"], "assetType": f["asset_type"], "cveCount": f["cve_count"],
        "assetResolved": f["asset_resolved"], "inDailyLoad": f["in_daily_load"], "inFindingsTable": f["in_findings_table"],
    }


def format_asset_for_drata(a):
    return {
        "id": a["id"], "name": a["name"],
        "assetType": a["asset_type"],
        "isActive": a["is_active"], "lastSeen": a["last_seen"],
        "daysSinceSeen": a["days_since_seen"], "viprLastSeenStale": a["vipr_last_seen_stale"],
        "openFindingsCount": a["open_findings_count"],
        "hostOpenCriticalCount": a.get("open_critical_count"), "hostOpenHighCount": a.get("open_high_count"),
        "hostSlaBreachedCount": a.get("sla_breached_count"), "hostMissingTicketCount": a.get("missing_ticket_count"),
        "assetPriority": a.get("asset_priority"), "assetRiskScore": a.get("asset_risk_score"),
        "tenableMatch": a["tenable_match"], "tenableLastScan": a["tenable_last_scan"],
        "tenableDaysSinceScan": a["tenable_days_since_scan"], "tenableScanStale": a["tenable_scan_stale"],
        "tenableLastAuthenticatedScan": a["tenable_last_auth_scan"],
    }


def collapse_identical(rows):
    seen, out = set(), []
    for r in rows:
        k = json.dumps(r, sort_keys=True, default=str)
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out


def _split_duplicates(rows, key, label, rejected):
    groups = {}
    for r in rows:
        groups.setdefault(key(r), []).append(r)
    keep = []
    for k, grp in groups.items():
        distinct = {json.dumps(g, sort_keys=True, default=str) for g in grp}
        if not k or len(distinct) == 1:
            keep.append(grp[0]) if k else keep.extend(grp)
        else:
            rejected.extend({"resource": label + "s", "reason": "conflicting duplicate %s id in latest batch" % label, "record": g} for g in grp)
    return keep


def _daily_index(open_rows, rejected):
    usable = [r for r in open_rows if _tri(r.get("open")) is not False and _tri(r.get("ignored")) is not True]
    usable = _split_duplicates(usable, lambda r: _text(r.get("display_name")), "open finding", rejected)
    return {_text(r["display_name"]): r for r in usable if _text(r.get("display_name"))}


def _daily_only_row(did, row):
    return {"silk_id": did, "finding_display_id": did, "display_name": did, "severity": row.get("severity"),
            "open": "true", "is_ignored": "false", "sla_date": row.get("sla_date"), "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"), "remediation_owner": row.get("remediation_owner"),
            "security_owner": row.get("security_owner")}


def build_payloads(joined, assets, stale_days=7, now=None, tenable_assets=None, scanner_tool="tenable",
                   scanner_scale=None, open_rows=None):
    now = now or datetime.now(timezone.utc)
    rejected = []
    joined = _split_duplicates(joined, lambda j: j["finding"].get("silk_id"), "finding", rejected)
    assets = _split_duplicates(assets, lambda a: a.get("silk_id"), "asset", rejected)
    daily_mode = open_rows is not None
    daily = _daily_index(open_rows, rejected) if daily_mode else {}
    feats, matched = [], set()

    def add(finding, found, drow, in_table):
        dfeat = extract_daily_features(drow, stale_days, now) if drow else None
        feat = extract_finding_features(finding, found, now, scanner_tool, scanner_scale, daily=dfeat,
                                        daily_mode=daily_mode, stale_days=stale_days, in_findings_table=in_table)
        if not feat["id"]:
            rejected.append({"resource": "findings", "reason": "missing silk_id", "record": finding})
        else:
            feats.append(feat)

    for j in joined:
        f = j["finding"]
        did = next((d for d in (_text(f.get("finding_display_id")), _text(f.get("display_name"))) if d in daily), None)
        matched.add(did)
        add(f, j["assets"], daily.get(did), True)
    for did, row in daily.items():
        if did not in matched:
            add(_daily_only_row(did, row), [], row, False)
    tindex = index_tenable_assets(tenable_assets) if tenable_assets is not None else None
    if tindex is not None:
        claim_tenable([a for a in assets if a.get("silk_id")], tindex)
    if daily_mode:
        by_id = {}
        for a in assets:
            if a.get("silk_id"):
                by_id.setdefault(a["silk_id"], []).append(a)
        scans = [format_asset_for_drata(h) for h in derive_hosts(feats, by_id, stale_days, now, tindex)]
        return [format_finding_for_drata(f) for f in feats], scans, rejected
    findings = [format_finding_for_drata(f) for f in feats]
    scans = []
    for a in assets:
        feat = extract_asset_features(a, stale_days, now, tindex)
        if not feat["id"]:
            rejected.append({"resource": "assets", "reason": "missing silk_id", "record": a})
        else:
            scans.append(format_asset_for_drata(feat))
    return findings, scans, rejected

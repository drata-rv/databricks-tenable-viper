import json
import math
import re
import zlib
from collections import Counter
from datetime import timedelta

from .db.secrets import ConfigError
from .transform import _iso, _parse_ts

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
RECORD_PREFIX = "vipr"
DEFAULT_FINDING_PARTITIONS = {"critical": 1, "high": 2, "medium": 4, "low": 4, "info": 1, "unknown": 1}
DEFAULT_ASSET_PARTITIONS = 4
DEFAULT_ITEM_SEVERITIES = ("critical", "high")
DEFAULT_MAX_ITEM_RECORDS = 20_000
MAX_ITEM_RECORDS_LIMIT = 100_000
MAX_PARTITIONS = 256
MAX_RECORD_BYTES_LIMIT = 4_500_000
TRISTATE = ("open", "ignored", "hasTicket", "missingTicket", "slaBreached", "severityChanged", "closedAfterSla",
            "isActive", "viprLastSeenStale", "tenableScanStale", "severityBelowCvss", "severityDiffersFromCvss")
CVE_CAP = 25
MAX_IGNORE_RULES = 200
MAX_MANUAL_IGNORES = 1000
TEXT_CAP = 200
TEXT_KEYS = ("displayId", "assetName", "name", "assetId", "toolSeverities", "ticketKey", "owningTeam", "softwareName",
             "remediationType")
FINDING_KEYS = ("id", "displayId", "viprSeverity", "scannerSeverity", "severityChanged", "severityDirection",
                "toolSeverities", "open", "ignored", "hasTicket", "missingTicket", "slaDate", "slaBreached",
                "closedAfterSla", "firstSeen", "closedAt", "assetId", "assetName", "cves", "cveCount")
ITEM_FINDING_KEYS = FINDING_KEYS + (
    "lastSeen", "daysSinceSeen", "viprLastSeenStale", "slaDaysRemaining", "riskScore", "cvssScore", "cvssSeverity",
    "severityBelowCvss", "severityDiffersFromCvss", "ticketKey", "owningTeam", "softwareName", "remediationType", "assetType", "assetResolved",
    "inDailyLoad", "inFindingsTable", "hasOwner")
IGNORED_KEYS = ("id", "displayId", "viprSeverity", "open", "ignored", "firstSeen", "closedAt", "assetId", "assetName",
                "ignoredType", "ignoredBy", "ignoredHasRationale", "hasOwner")
ASSET_KEYS = ("id", "name", "assetType", "isActive", "lastSeen", "daysSinceSeen", "viprLastSeenStale",
              "openFindingsCount", "hostOpenCriticalCount", "hostOpenHighCount", "hostSlaBreachedCount",
              "hostMissingTicketCount", "assetPriority", "assetRiskScore", "tenableMatch", "tenableLastScan",
              "tenableDaysSinceScan", "tenableScanStale", "tenableLastAuthenticatedScan")


def partition_of(key, partitions):
    return zlib.crc32(str(key).encode("utf-8")) % partitions


def severity_of(item):
    sev = item.get("viprSeverity")
    return sev if sev in SEVERITIES[:-1] else "unknown"


def parse_finding_partitions(raw):
    out = dict(DEFAULT_FINDING_PARTITIONS)
    if raw is None or not str(raw).strip():
        return out
    try:
        given = json.loads(raw)
    except ValueError:
        given = None
    if not isinstance(given, dict) or any(k not in SEVERITIES for k in given):
        raise ConfigError("FINDING_PARTITIONS must be a JSON object with keys from %s" % ", ".join(SEVERITIES))
    for severity, n in given.items():
        if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_PARTITIONS:
            raise ConfigError("FINDING_PARTITIONS[%s] must be an integer from 1 to %d" % (severity, MAX_PARTITIONS))
        out[severity] = n
    return out


def parse_item_severities(raw):
    if raw is None or not str(raw).strip():
        return DEFAULT_ITEM_SEVERITIES
    given = tuple(v.strip().lower() for v in str(raw).split(",") if v.strip())
    if not given or any(v not in SEVERITIES for v in given):
        raise ConfigError("ITEM_SEVERITIES must be a comma-separated list from %s" % ", ".join(SEVERITIES))
    return tuple(sev for sev in SEVERITIES if sev in given)


def compact(item, keys):
    out = {k: item[k] for k in keys if k in item and (k in TRISTATE or item[k] not in (None, []))}
    for k in TEXT_KEYS:
        if isinstance(out.get(k), str) and len(out[k]) > TEXT_CAP:
            out[k] = out[k][:TEXT_CAP - 3] + "..."
    return out


def finding_item(f, keys=FINDING_KEYS):
    item = dict(f)
    cves = [str(c).strip() for c in (item.get("cves") or [])
            if isinstance(c, (str, int)) and not isinstance(c, bool) and str(c).strip().lower() not in ("", "null", "none")]
    item["cveCount"] = max(len(cves), item.get("cveCount") or 0)
    item["cves"] = cves[:CVE_CAP]
    return compact(item, keys)


def asset_item(a):
    return compact(a, ASSET_KEYS)


def size_of(record):
    return len(json.dumps(record, separators=(",", ":"), default=str).encode("utf-8"))


def source_as_of(rows):
    best = None
    for r in rows:
        d = _parse_ts(r.get("__date"))
        if d is None:
            continue
        try:
            hour = min(max(int(float(r.get("__hour") or 0)), 0), 23)
        except (ValueError, OverflowError):
            hour = 0
        t = d.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(hours=hour)
        best = t if best is None or t > best else best
    return best


def _count(items, key):
    return sum(1 for i in items if i.get(key) is True)


def finding_counts(findings):
    open_f = [f for f in findings if f.get("open") is True]
    return {
        "openFindingCount": len(open_f), "openSlaBreachedCount": _count(open_f, "slaBreached"),
        "openSlaUnknownCount": sum(1 for f in findings if f.get("open") is not False and f.get("slaBreached") is None),
        "openMissingTicketCount": _count(open_f, "missingTicket"),
        "openTicketUnknownCount": sum(1 for f in open_f if f.get("missingTicket") is None),
    }


def asset_counts(assets):
    return {
        "inactiveAssetCount": sum(1 for a in assets if a.get("isActive") is False),
        "staleAssetCount": _count(assets, "viprLastSeenStale"), "tenableStaleAssetCount": _count(assets, "tenableScanStale"),
        "tenableUnmatchedAssetCount": sum(1 for a in assets if a.get("tenableMatch") in ("none", "ambiguous")),
    }


def reconciliation_counts(findings):
    open_f = [f for f in findings if f.get("open") is True]
    return {
        "dailyLoadFindingCount": _count(findings, "inDailyLoad"),
        "openFindingsNotInDailyLoadCount": sum(1 for f in open_f if f.get("inDailyLoad") is False),
        "dailyLoadOnlyFindingCount": sum(1 for f in findings if f.get("inFindingsTable") is False),
        "findingsWithoutAssetCount": sum(1 for f in open_f if f.get("assetResolved") is False),
        "staleFindingCount": _count(open_f, "viprLastSeenStale"),
        "severityBelowCvssCount": _count(open_f, "severityBelowCvss"),
        "severityDiffersFromCvssCount": _count(open_f, "severityDiffersFromCvss"),
    }


def freshness(now, source_dates, max_source_age_days):
    dates = list(source_dates.values())
    oldest = None if not dates or any(d is None for d in dates) else min(dates)
    return {
        "generatedAt": _iso(now), "sourceAsOf": _iso(oldest),
        "sourceAgeDays": None if oldest is None else (now - oldest).days,
        "sourceFresh": None if oldest is None else (now - oldest) <= timedelta(days=max_source_age_days),
    }


def open_by_severity(findings):
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        if f.get("open") is True:
            counts[severity_of(f)] += 1
    return {"open%sFindingCount" % sev.capitalize(): n for sev, n in counts.items()}


def item_scope(item_findings, item_assets, keep_findings, keep_assets, severities, item_ignored=(), keep_ignored=()):
    return {
        "itemSeverities": ",".join(severities), "findingsInScopeCount": len(item_findings), "findingRecordCount": len(keep_findings),
        "hostsInScopeCount": len(item_assets), "assetRecordCount": len(keep_assets),
        "ignoredInScopeCount": len(item_ignored), "ignoredRecordCount": len(keep_ignored),
        "itemRecordsComplete": (len(item_findings) == len(keep_findings) and len(item_assets) == len(keep_assets)
                                and len(item_ignored) == len(keep_ignored)),
    }


def _summary(findings, assets, *, stamp, source_dates, finding_partitions, asset_partitions, closed_excluded, ignored_excluded,
             rejected, omitted=(0, 0, 0), full=None, scope=None):
    return {
        "id": "%s-summary" % RECORD_PREFIX, "recordType": "scanSummary", "displayName": "Vipr Scan Summary", **stamp,
        "findingsSourceAsOf": _iso(source_dates.get("findings")), "assetsSourceAsOf": _iso(source_dates.get("assets")),
        "tenableSourceAsOf": _iso(source_dates.get("tenable_assets")),
        "dailyLoadSourceAsOf": _iso(source_dates.get("open_findings")),
        "findingPartitionCount": sum(finding_partitions.values()), "assetPartitionCount": asset_partitions,
        "findingCount": len(findings), **finding_counts(findings),
        "severityChangedCount": _count(findings, "severityChanged"),
        "closedFindingsExcludedCount": closed_excluded, "ignoredFindingsExcludedCount": ignored_excluded,
        "rejectedCount": rejected,
        "findingRecordsOmittedCount": omitted[0], "assetRecordsOmittedCount": omitted[1],
        "ignoredRecordsOmittedCount": omitted[2],
        **reconciliation_counts(full if full is not None else findings), **open_by_severity(findings), **(scope or {}),
        "assetCount": len(assets), **asset_counts(assets),
    }


def auto_partitions(items, minimum, target_bytes, label="findings"):
    need = max(1, math.ceil(sum(size_of(i) + 1 for i in items) / target_bytes))
    n = 1
    while n < need:  # powers of two: counts change rarely between runs
        n *= 2
    if n > MAX_PARTITIONS:
        raise ConfigError("%s need %d partitions (limit %d): raise MAX_RECORD_BYTES or reduce the data" % (label, n, MAX_PARTITIONS))
    return max(minimum, n)


def _cap(text):
    text = text or "unnamed"
    return text if len(text) <= TEXT_CAP else text[:TEXT_CAP - 3] + "..."


def ignore_record(ignored, stamp):
    rules, manual = Counter(), []
    without_source = without_owner = by_rule = without_rationale = 0
    for f in ignored:
        by, kind = f.get("ignoredBy"), f.get("ignoredType")
        if not by and not kind:
            without_source += 1
            continue
        without_owner += not f.get("hasOwner")
        if kind == "automation_rule":
            by_rule += 1
            rules[_cap(by)] += 1
        else:
            without_rationale += not f.get("ignoredHasRationale")
            manual.append({"id": f["id"], "displayId": f.get("displayId"), "ignoredBy": _cap(by),
                           "hasRationale": bool(f.get("ignoredHasRationale")), "hasOwner": bool(f.get("hasOwner")),
                           "assetId": f.get("assetId")})
    return {
        "id": "%s-ignores" % RECORD_PREFIX, "recordType": "ignoreSummary", "displayName": "Vipr Ignored Findings", **stamp,
        "ignoredCount": len(ignored), "ignoredByRuleCount": by_rule, "ignoredManualCount": len(manual),
        "ignoredWithoutSourceCount": without_source, "ignoredWithoutOwnerCount": without_owner,
        "manualIgnoreWithoutRationaleCount": without_rationale,
        "ignoreRules": [{"name": n, "findingCount": c} for n, c in sorted(rules.items(), key=lambda x: (-x[1], x[0]))[:MAX_IGNORE_RULES]],
        "manualIgnores": sorted(manual, key=lambda m: m["id"])[:MAX_MANUAL_IGNORES],
    }


def item_key(item_id):
    return str(item_id).rsplit("____", 1)[-1]


def _slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(text or "")).strip("-")[:100]


def _record_id(kind, item, seen, name=None):
    # the name in the id is what a failing result shows first
    key = _slug(name) or item_key(item["id"])
    if (kind, key) in seen:
        key = "%s-%08x" % (key, zlib.crc32(str(item["id"]).encode("utf-8")))
    seen.add((kind, key))
    return "%s-%s-%s" % (RECORD_PREFIX, kind, key)


def finding_record(item, stamp, seen):
    sev = severity_of(item)
    host = item.get("assetName") or "no asset"
    body = {k: v for k, v in item.items() if k not in ("id", "viprSeverity")}
    return {"id": _record_id("finding", item, seen, item.get("displayId")), "recordType": "finding",
            "displayName": _cap("%s - %s - %s" % (item.get("displayId") or item_key(item["id"])[:12], sev.capitalize(), host)),
            "viprId": item["id"], "severity": sev, **stamp, **body}


def asset_record(item, stamp, seen):
    body = {("hostOpenFindingCount" if k == "openFindingsCount" else k): v for k, v in item.items() if k != "id"}
    return {"id": _record_id("asset", item, seen, item.get("name")), "recordType": "asset",
            "displayName": _cap("%s - %s" % (item.get("name") or item_key(item["id"])[:12], item.get("assetType") or "asset")),
            "viprId": item["id"], **stamp, **body}


def ignored_item(f):
    item = compact(dict(f), IGNORED_KEYS)
    by, kind = f.get("ignoredBy"), f.get("ignoredType")
    if by:
        item["ignoredBy"] = _cap(by)
    item["ignoreSourceRecorded"] = bool(by or kind)
    item["ignoredByPerson"] = bool(by or kind) and kind != "automation_rule"
    item["ignoredHasRationale"] = bool(f.get("ignoredHasRationale"))
    item["hasOwner"] = bool(f.get("hasOwner"))
    return item


def ignored_finding_record(item, stamp, seen):
    sev = severity_of(item)
    host = item.get("assetName") or "no asset"
    body = {k: v for k, v in item.items() if k not in ("id", "viprSeverity")}
    return {"id": _record_id("ignored", item, seen, item.get("displayId")), "recordType": "ignoredFinding",
            "displayName": _cap("%s - Ignored - %s - %s" % (item.get("displayId") or item_key(item["id"])[:12], sev.capitalize(), host)),
            "viprId": item["id"], "severity": sev, **stamp, **body}


def _ignore_gap(item):
    return (not item["ignoreSourceRecorded"]) or not item["hasOwner"] or (item["ignoredByPerson"] and not item["ignoredHasRationale"])


def select_item_ignored(items):
    return sorted(items, key=lambda i: (not _ignore_gap(i), SEVERITIES.index(severity_of(i)), i["id"]))


def _urgency(item):
    return (SEVERITIES.index(severity_of(item)), item.get("slaBreached") is not True, item.get("firstSeen") or "~", item["id"])


def select_item_findings(kept, severities):
    return sorted((f for f in kept if f.get("open") is True and severity_of(f) in severities), key=_urgency)


def _needs_attention(asset):
    return asset.get("viprLastSeenStale") is True or asset.get("isActive") is False or asset.get("tenableScanStale") is True


def select_item_assets(assets, findings):
    held = {f.get("assetId") for f in findings} - {None}
    held_names = {str(f["assetName"]).strip().lower() for f in findings if f.get("assetName")}
    chosen = [a for a in assets if _needs_attention(a) or a.get("hostSlaBreachedCount") or a["id"] in held
              or str(a.get("name") or "").strip().lower() in held_names]
    return sorted(chosen, key=lambda a: (not _needs_attention(a), a["id"]))


def _group(items, partitions):
    groups = [[] for _ in range(partitions)]
    for it in items:
        groups[partition_of(it["id"], partitions)].append(it)
    for grp in groups:
        grp.sort(key=lambda x: x["id"])
    return groups


def build_records(findings, assets, *, now, finding_partitions=None, asset_partitions=DEFAULT_ASSET_PARTITIONS,
                  closed_lookback_days=90, max_source_age_days=3, max_record_bytes=4_000_000, source_dates=None,
                  rejected=0, auto_size=False, item_severities=DEFAULT_ITEM_SEVERITIES, max_item_records=DEFAULT_MAX_ITEM_RECORDS):
    finding_partitions = dict(finding_partitions or DEFAULT_FINDING_PARTITIONS)
    if asset_partitions < 1 or any(n < 1 for n in finding_partitions.values()):
        raise ConfigError("partition counts must be >= 1")
    cutoff = now - timedelta(days=closed_lookback_days)
    kept, full, excluded, ignored = [], [], 0, []
    for f in findings:
        if f.get("ignored") is True:
            ignored.append(f)
            continue
        closed = _parse_ts(f.get("closedAt"))
        if f.get("open") is False and closed is not None and closed < cutoff:
            excluded += 1
        else:
            kept.append(finding_item(f))
            full.append(f)
    asset_items = [asset_item(a) for a in assets]
    by_severity = {sev: [] for sev in SEVERITIES}
    for it in kept:
        by_severity[severity_of(it)].append(it)
    if auto_size:
        target = max_record_bytes // 2
        finding_partitions = {sev: auto_partitions(by_severity[sev], finding_partitions.get(sev, 1), target, sev + " findings")
                              for sev in SEVERITIES}
        asset_partitions = auto_partitions(asset_items, asset_partitions, target, "assets")
    stamp = freshness(now, source_dates or {}, max_source_age_days)
    item_findings = select_item_findings(full, item_severities)
    item_assets = select_item_assets(asset_items, item_findings)
    keep_findings = item_findings[:max_item_records]
    keep_assets = item_assets[:max_item_records]
    item_ignored = select_item_ignored([ignored_item(f) for f in ignored])
    keep_ignored = item_ignored[:max_item_records]
    omitted = ((len(item_findings) - len(keep_findings), len(item_assets) - len(keep_assets),
                len(item_ignored) - len(keep_ignored)) if max_item_records else (0, 0, 0))
    records = [_summary(kept, asset_items, stamp=stamp, source_dates=source_dates or {},
                        finding_partitions=finding_partitions, asset_partitions=asset_partitions,
                        closed_excluded=excluded, ignored_excluded=len(ignored), rejected=rejected, omitted=omitted,
                        full=full, scope=item_scope(item_findings, item_assets, keep_findings, keep_assets, item_severities,
                                         item_ignored, keep_ignored)),
               ignore_record(ignored, stamp)]
    for sev in SEVERITIES:
        n = finding_partitions.get(sev, DEFAULT_FINDING_PARTITIONS[sev])
        for i, grp in enumerate(_group(by_severity[sev], n), 1):
            records.append({
                "id": "%s-findings-%s-%03d" % (RECORD_PREFIX, sev, i), "recordType": "findingPartition",
                "displayName": "Vipr Findings - %s - Partition %d of %d" % (sev.capitalize(), i, n),
                "severity": sev, **stamp, "partition": i, "partitionCount": n, "itemCount": len(grp),
                **finding_counts(grp), "findings": grp})
    for i, grp in enumerate(_group(asset_items, asset_partitions), 1):
        records.append({
            "id": "%s-assets-%03d" % (RECORD_PREFIX, i), "recordType": "assetPartition",
            "displayName": "Vipr Assets - Partition %d of %d" % (i, asset_partitions),
            **stamp, "partition": i, "partitionCount": asset_partitions, "itemCount": len(grp),
            **asset_counts(grp), "assets": grp})
    seen = set()
    records += [finding_record(finding_item(f, ITEM_FINDING_KEYS), stamp, seen) for f in keep_findings]
    records += [asset_record(a, stamp, seen) for a in keep_assets]
    records += [ignored_finding_record(i, stamp, seen) for i in keep_ignored]
    for r in records:  # Drata rejects bodies over 5 MB
        size = size_of(r)
        if size > max_record_bytes:
            current = r.get("partitionCount")
            if current is None:
                raise ConfigError("summary record is %.1f MB: raise MAX_RECORD_BYTES" % (size / 1e6))
            if auto_size:
                raise ConfigError("record %s is %.1f MB (limit %.1f MB) after auto-sizing: raise MAX_RECORD_BYTES (max %d)"
                                  % (r["id"], size / 1e6, max_record_bytes / 1e6, MAX_RECORD_BYTES_LIMIT))
            target = ("FINDING_PARTITIONS[%s]" % r["severity"]) if r["recordType"] == "findingPartition" else "ASSET_PARTITIONS"
            need = min(math.ceil(current * size / (max_record_bytes * 0.6)), MAX_PARTITIONS)
            raise ConfigError("record %s is %.1f MB (limit %.1f MB): raise %s from %d to at least %d"
                              % (r["id"], size / 1e6, max_record_bytes / 1e6, target, current, need))
    return records

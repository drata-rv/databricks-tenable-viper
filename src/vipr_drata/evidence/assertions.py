from collections import namedtuple
from datetime import timedelta

from ..batching import SEVERITIES, reconciliation_counts, severity_of
from ..transform import _iso, _parse_ts

Verdict = namedtuple("Verdict", "ok undetermined reason")
OK = Verdict(True, False, None)


def failed(reason):
    return Verdict(False, False, reason)


def undetermined(reason):
    return Verdict(False, True, reason)


def live(f):
    return f.get("open") is True and f.get("ignored") is not True


def sev_rank(f):
    return SEVERITIES.index(severity_of(f))


def span_days(later, earlier):
    a, b = _parse_ts(later) if isinstance(later, str) else later, _parse_ts(earlier) if isinstance(earlier, str) else earlier
    return None if a is None or b is None else (a - b).days


def day(value):
    return value[:10] if isinstance(value, str) else None


def closed_since(f, cutoff):
    closed = _parse_ts(f.get("closedAt"))
    return f.get("open") is False and closed is not None and closed >= cutoff


class Context:
    def __init__(self, now, policy, findings, hosts, stamp, history=None, rejected=0):
        self.now, self.policy, self.findings, self.hosts = now, policy, findings, hosts
        self.stamp, self.history, self.rejected = stamp, history or {}, rejected
        self.live = [f for f in findings if live(f)]

    def scoped(self, f):
        return severity_of(f) in self.policy.severities

    def scoped_either(self, f):
        return self.scoped(f) or f.get("scannerSeverity") in self.policy.severities


class Assertion:
    id = title = description = ""
    controls = ()
    kind = "finding"
    noun = "findings"
    allow_empty = False
    empty_reason = "nothing in scope"
    by_severity = True
    note = None

    def population(self, ctx):
        raise NotImplementedError

    def judge(self, item, ctx):
        raise NotImplementedError

    def row(self, item, ctx):
        return finding_row(item)

    def summary(self, item, ctx):
        return None

    def label(self, item):
        return item.get("displayId") or str(item.get("id"))[-12:]

    def item_id(self, item):
        return item["id"]

    def worst(self, item, ctx):
        return (sev_rank(item), item.get("firstSeen") or "~", item["id"])

    def strata(self, item):
        return severity_of(item)

    strata_order = staticmethod(SEVERITIES.index)

    def facts(self, items, ctx):
        return {}

    def gate(self, facts, ctx):
        return None


def finding_row(f):
    return {"itemId": f.get("displayId") or f["id"], "itemKind": "finding", "itemName": f.get("assetName"),
            "severity": severity_of(f), "scannerSeverity": f.get("scannerSeverity"), "severityChanged": f.get("severityChanged"),
            "hasOwner": f.get("hasOwner"), "owningTeam": f.get("owningTeam"), "ticketKey": f.get("ticketKey"),
            "hasTicket": f.get("hasTicket"), "slaDate": f.get("slaDate"), "firstSeen": f.get("firstSeen"),
            "lastSeen": f.get("lastSeen"), "closedAt": f.get("closedAt")}


def team(f):
    return f.get("owningTeam") or ("owner recorded" if f.get("hasOwner") else "no owner")


class ScanActivity(Assertion):
    id = "scan-activity"
    title = "Vulnerability scanning is active across hosts"
    description = "Verifies that vulnerability scanning is active across hosts that hold open findings in scope. Each item is one host, evaluated on its last observation date against the stale window. The run also evaluates the age of the newest observation and the longest gap between daily batches against the same window."
    controls = (("DCF-18", "Vulnerability Scans"), ("DCF-455", "Quarterly Internal Vulnerability Scans"))
    kind, noun, by_severity = "host", "hosts", False
    empty_reason = "no host holds an open finding in scope, so scanning cannot be evidenced"
    note = 'Needs the daily load: the host last-seen date is the newest observation of its open findings. When the daily table keeps earlier batches, the run summary also reports the scan days covered and the longest gap between them.'

    def population(self, ctx):
        names = {f.get("assetName") for f in ctx.live if ctx.scoped(f) and f.get("assetName")}
        return [h for h in ctx.hosts if h.get("name") in names]

    def label(self, h):
        return h.get("name") or str(h.get("id"))[-12:]

    def strata(self, h):
        return "host"

    strata_order = staticmethod(str)

    def judge(self, h, ctx):
        stale = h.get("viprLastSeenStale")
        if stale is None:
            return undetermined("no last-seen date")
        if stale:
            return failed("last seen %s days ago (limit %d)" % (h.get("daysSinceSeen"), ctx.policy.stale_days))
        return OK

    def row(self, h, ctx):
        return {"itemId": self.label(h), "itemKind": "host", "itemName": h.get("name"), "lastSeen": h.get("lastSeen"),
                "daysSinceSeen": h.get("daysSinceSeen"), "openFindingCount": h.get("openFindingsCount")}

    def summary(self, h, ctx):
        return "Last observed %s (%s days ago); %s open findings" % (day(h.get("lastSeen")), h.get("daysSinceSeen"),
                                                                    h.get("openFindingsCount"))

    def worst(self, h, ctx):
        days = h.get("daysSinceSeen")
        return (days is not None, -(days or 0), self.label(h))

    def facts(self, items, ctx):
        seen = [t for t in (_parse_ts(h.get("lastSeen")) for h in items) if t]
        newest = max(seen, default=None)
        return {"newestObservationAt": _iso(newest), "newestObservationAgeDays": None if newest is None else (ctx.now - newest).days,
                **ctx.history}

    def gate(self, facts, ctx):
        limit, age, gap = ctx.policy.stale_days, facts.get("newestObservationAgeDays"), facts.get("longestGapDays")
        if age is None:
            return "no observation date on any host"
        if age > limit:
            return "newest observation is %d days old (limit %d)" % (age, limit)
        if gap is not None and gap > limit:
            return "longest gap between scan days is %d days (limit %d)" % (gap, limit)
        return None


class FindingsPrioritized(Assertion):
    id = "findings-prioritized"
    title = "Open findings are prioritized with an owner and an SLA"
    description = "Verifies that open findings in scope are prioritized. Each item is one open finding, evaluated on whether a remediation owner and an SLA date are recorded."
    controls = (("DCF-23", "Security Issues are Prioritized"), ("DCF-20", "Name to confirm in tenant"),
                ("DCF-16", "Name to confirm in tenant"))
    empty_reason = "no open finding is in scope"

    def population(self, ctx):
        return [f for f in ctx.live if ctx.scoped(f)]

    def judge(self, f, ctx):
        gaps = [g for ok, g in ((f.get("hasOwner") is True, "no owner"), (bool(f.get("slaDate")), "no SLA date")) if not ok]
        return failed(" and ".join(gaps)) if gaps else OK

    def summary(self, f, ctx):
        scanner = f.get("scannerSeverity")
        return "Vipr %s%s; owner %s; SLA %s" % (severity_of(f), " (scanner %s)" % scanner if scanner else "", team(f), day(f.get("slaDate")))


class FindingsTicketed(Assertion):
    id = "findings-ticketed"
    title = "Open findings are tracked in tickets"
    description = "Verifies that open findings in scope are tracked in remediation tickets. Each item is one open finding, evaluated on whether it names a remediation ticket."
    controls = (("DCF-18", "Vulnerability Scans"), ("DCF-315", "Management of Security Vulnerabilities"))
    empty_reason = "no open finding is in scope"

    def population(self, ctx):
        return [f for f in ctx.live if ctx.scoped(f)]

    def judge(self, f, ctx):
        missing = f.get("missingTicket")
        if missing is None:
            return undetermined("ticket state unknown")
        return failed("no ticket") if missing else OK

    def summary(self, f, ctx):
        ticket = f.get("ticketKey") or ("recorded in the bulk table" if f.get("hasTicket") else "none")
        return "Ticket %s; first seen %s; SLA %s" % (ticket, day(f.get("firstSeen")), day(f.get("slaDate")))


class OpenWithinSla(Assertion):
    id = "open-within-sla"
    title = "Open findings are within their SLA"
    description = "Verifies that open findings in scope are within their SLA. Each item is one open finding, evaluated on its SLA date against the current date."
    controls = (("DCF-24", "SLA for Security Bugs"), ("DCF-677", "Name to confirm in tenant"),
                ("DCF-160", "Service Level Agreements (SLAs) for Security"), ("DCF-456", "Vulnerabilities Identified and Resolved"),
                ("DCF-18", "Vulnerability Scans"))
    empty_reason = "no open finding is in scope"

    def population(self, ctx):
        return [f for f in ctx.live if ctx.scoped(f)]

    def judge(self, f, ctx):
        breached = f.get("slaBreached")
        if breached is None:
            return undetermined("no SLA date")
        return failed("%s days past SLA" % self.overdue(f, ctx)) if breached else OK

    @staticmethod
    def overdue(f, ctx):
        return max(0, span_days(ctx.now, f.get("slaDate")) or 0)

    def row(self, f, ctx):
        row = finding_row(f)
        if f.get("slaBreached") is True:
            row["daysOverdue"] = self.overdue(f, ctx)
        return row

    def summary(self, f, ctx):
        remaining = f.get("slaDaysRemaining")
        return "Open since %s; SLA %s%s" % (day(f.get("firstSeen")), day(f.get("slaDate")),
                                           " (%s days remaining)" % remaining if remaining is not None else "")

    def worst(self, f, ctx):
        return (f.get("slaBreached") is not True, sev_rank(f), -self.overdue(f, ctx), f["id"])


class RemediationEvents(Assertion):
    id = "remediation-within-sla"
    title = "Findings are remediated within their SLA"
    description = "Verifies that findings closed in the window were closed within their SLA. Each item is one closed finding, evaluated on its closed date against its SLA date."
    controls = (("DCF-24", "SLA for Security Bugs"), ("DCF-160", "Service Level Agreements (SLAs) for Security"),
                ("DCF-456", "Vulnerabilities Identified and Resolved"))
    empty_reason = "no finding in scope was closed in the window, so remediation cannot be evidenced"
    note = 'Passes only when findings closed in the window. An empty window fails unless the assertion is listed in EVIDENCE_ALLOW_EMPTY.'

    def population(self, ctx):
        cutoff = ctx.now - timedelta(days=ctx.policy.window_days)
        return [f for f in ctx.findings if f.get("ignored") is not True and ctx.scoped(f) and closed_since(f, cutoff)]

    def judge(self, f, ctx):
        late = f.get("closedAfterSla")
        if late is None:
            return undetermined("no SLA date or closed date")
        return failed("closed %s days after SLA" % span_days(f.get("closedAt"), f.get("slaDate"))) if late else OK

    def row(self, f, ctx):
        row = finding_row(f)
        row["daysToClose"] = span_days(f.get("closedAt"), f.get("firstSeen"))
        if f.get("closedAfterSla") is True:
            row["daysOverdue"] = span_days(f.get("closedAt"), f.get("slaDate"))
        return row

    def summary(self, f, ctx):
        return "Found %s, closed %s, SLA %s" % (day(f.get("firstSeen")), day(f.get("closedAt")), day(f.get("slaDate")))

    def worst(self, f, ctx):
        return (f.get("closedAfterSla") is not True, sev_rank(f), -(span_days(f.get("closedAt"), f.get("slaDate")) or 0), f["id"])

    def facts(self, items, ctx):
        days = sorted(d for d in (span_days(f.get("closedAt"), f.get("firstSeen")) for f in items) if d is not None)
        return {"medianDaysToClose": days[len(days) // 2] if days else None}


class CriticalPatched(Assertion):
    id = "critical-patched-in-30-days"
    title = "Critical findings are remediated within the critical window"
    description = "Verifies that critical findings are remediated within the critical window. Each item is one critical finding, open or closed in the window, evaluated on the days from first seen to closed, or to today while open, against the critical limit."
    controls = (("DCF-297", "Critical Patches Installed"), ("DCF-24", "SLA for Security Bugs"))
    allow_empty = True
    empty_reason = "no critical finding is open or was closed in the window"
    note = 'An empty population passes: no critical finding exists to remediate. The test then has no rows and the run summary reports zero criticals in scope.'

    def population(self, ctx):
        cutoff = ctx.now - timedelta(days=ctx.policy.window_days)
        out = []
        for f in ctx.findings:
            if f.get("ignored") is True or severity_of(f) != "critical":
                continue
            if f.get("open") is True or closed_since(f, cutoff):
                out.append(f)
        return out

    def elapsed(self, f, ctx):
        first = _parse_ts(f.get("firstSeen"))
        end = ctx.now if f.get("open") is True else _parse_ts(f.get("closedAt"))
        return None if first is None or end is None else end - first

    def judge(self, f, ctx):
        spent = self.elapsed(f, ctx)
        if spent is None:
            return undetermined("no first-seen or closed date")
        limit = ctx.policy.critical_days
        if spent <= timedelta(days=limit):
            return OK
        return failed("%s after %d days (limit %d)" % ("still open" if f.get("open") is True else "closed", spent.days, limit))

    def row(self, f, ctx):
        row = finding_row(f)
        spent = self.elapsed(f, ctx)
        if spent is not None:
            row["daysOpen" if f.get("open") is True else "daysToClose"] = spent.days
            row["daysOverdue"] = max(0, spent.days - ctx.policy.critical_days) or None
        return row

    def summary(self, f, ctx):
        spent = self.elapsed(f, ctx)
        state = "open" if f.get("open") is True else "closed %s" % day(f.get("closedAt"))
        return "Critical, first seen %s, %s%s" % (day(f.get("firstSeen")), state, " after %d days" % spent.days if spent is not None else "")

    def worst(self, f, ctx):
        spent = self.elapsed(f, ctx)
        return (spent is not None, -(spent.days if spent is not None else 0), f["id"])

    def strata(self, f):
        return "open" if f.get("open") is True else "closed"

    strata_order = staticmethod(str)


class IgnoresGoverned(Assertion):
    id = "ignores-governed"
    title = "Ignored findings have a source, an owner and a rationale"
    description = "Verifies that ignored findings are governed. Each item is one ignored finding, evaluated on a recorded ignore source, a remediation owner and, for a manual ignore, a rationale."
    controls = (("DCF-15", "Name to confirm in tenant"), ("DCF-17", "Name to confirm in tenant"),
                ("DCF-183", "Vulnerability Management"))
    allow_empty = True
    empty_reason = "no finding is ignored"
    note = 'An empty population passes: there is nothing to govern.'

    def population(self, ctx):
        return [f for f in ctx.findings if f.get("ignored") is True and ctx.scoped_either(f)]

    @staticmethod
    def source(f):
        return bool(f.get("ignoredBy") or f.get("ignoredType"))

    def by_person(self, f):
        return self.source(f) and f.get("ignoredType") != "automation_rule"

    def judge(self, f, ctx):
        gaps = []
        if not self.source(f):
            gaps.append("no recorded source")
        if f.get("hasOwner") is not True:
            gaps.append("no owner")
        if self.by_person(f) and not f.get("ignoredHasRationale"):
            gaps.append("manual ignore without rationale")
        return failed(", ".join(gaps)) if gaps else OK

    def row(self, f, ctx):
        row = finding_row(f)
        person = self.by_person(f)
        row.update({"ignoredType": f.get("ignoredType"), "ignoredByPerson": person if self.source(f) else None,
                    "ignoredBy": None if person else f.get("ignoredBy"), "ignoredHasRationale": bool(f.get("ignoredHasRationale"))})
        return row

    def summary(self, f, ctx):
        who = "a person" if self.by_person(f) else ("rule %s" % f.get("ignoredBy") if f.get("ignoredBy") else "an unrecorded source")
        return "Ignored by %s; rationale %s; %s" % (who, "recorded" if f.get("ignoredHasRationale") else "not recorded", team(f))

    def worst(self, f, ctx):
        return (self.source(f), sev_rank(f), f["id"])

    def facts(self, items, ctx):
        by_person = sum(1 for f in items if self.by_person(f))
        return {"ignoredByPersonCount": by_person, "ignoredByRuleCount": sum(1 for f in items if self.source(f)) - by_person}


class SeverityGoverned(Assertion):
    id = "severity-deviations-governed"
    title = "Severity deviations have an owner and an SLA"
    description = "Verifies that severity deviations are governed. Each item is one open finding whose Vipr severity differs from the scanner rating or the CVSS band, evaluated on whether a remediation owner and an SLA date are recorded."
    controls = (("DCF-23", "Security Issues are Prioritized"), ("DCF-183", "Vulnerability Management"),
                ("DCF-24", "SLA for Security Bugs"))
    allow_empty = True
    empty_reason = "no open finding deviates from the scanner or CVSS rating"
    note = 'An empty population passes: there is nothing to govern. The scanner comparison needs SCANNER_TOOL.'

    def population(self, ctx):
        return [f for f in ctx.live if (f.get("severityChanged") is True or f.get("severityDiffersFromCvss") is True) and ctx.scoped_either(f)]

    def judge(self, f, ctx):
        gaps = [g for ok, g in ((f.get("hasOwner") is True, "no owner"), (bool(f.get("slaDate")), "no SLA date")) if not ok]
        return failed(" and ".join(gaps)) if gaps else OK

    def row(self, f, ctx):
        row = finding_row(f)
        row.update({"cvssSeverity": f.get("cvssSeverity"), "severityDirection": f.get("severityDirection")})
        return row

    def summary(self, f, ctx):
        return "Vipr %s, scanner %s, CVSS band %s; %s; SLA %s" % (severity_of(f), f.get("scannerSeverity") or "unknown",
                                                              f.get("cvssSeverity") or "unknown", team(f), day(f.get("slaDate")))


class DataReconciled(Assertion):
    id = "data-reconciled"
    title = "Source data is fresh and reconciles across tables"
    description = "Verifies that the source data is current and consistent. Each item is one open finding, evaluated on whether it carries a Vipr severity. The run also evaluates the age of the source tables and the count of rejected source rows."
    controls = (("DCF-18", "Vulnerability Scans"), ("DCF-456", "Vulnerabilities Identified and Resolved"))
    empty_reason = "no open finding was read from the source tables"
    note = 'Only this test checks freshness and the sync: it also fails when its record is older than 2 days. The others skip records older than 2 days, so a stopped sync leaves them with no results. Reconciliation gaps between tables are counted in the run summary and are not listed as findings.'

    def population(self, ctx):
        return ctx.live

    def judge(self, f, ctx):
        return failed("unknown severity") if severity_of(f) == "unknown" else OK

    def row(self, f, ctx):
        row = finding_row(f)
        row.update({"inDailyLoad": f.get("inDailyLoad"), "inFindingsTable": f.get("inFindingsTable"),
                    "assetResolved": f.get("assetResolved")})
        return row

    def summary(self, f, ctx):
        return "Severity %s; daily load %s; bulk table %s; host %s" % ((severity_of(f),) + tuple(
            "yes" if f.get(k) is not False else "no" for k in ("inDailyLoad", "inFindingsTable", "assetResolved")))

    def facts(self, items, ctx):
        counts = reconciliation_counts(items)
        return {"openFindingsNotInDailyLoadCount": counts["openFindingsNotInDailyLoadCount"],
                "dailyLoadOnlyFindingCount": counts["dailyLoadOnlyFindingCount"],
                "findingsWithoutAssetCount": counts["findingsWithoutAssetCount"],
                "unknownSeverityCount": sum(1 for f in items if severity_of(f) == "unknown"), "rejectedCount": ctx.rejected}

    def gate(self, facts, ctx):
        if ctx.stamp.get("sourceFresh") is not True:
            return "source data is stale or undated (age %s days)" % ctx.stamp.get("sourceAgeDays")
        return "%d source rows were rejected" % ctx.rejected if ctx.rejected else None


class FindingsReconciled(Assertion):
    id = "findings-reconciled"
    title = "Open findings reconcile between the bulk table and daily load"
    description = "Verifies that open findings reconcile between the bulk findings table and the daily load. Each item is one open finding, evaluated on its presence in both sources."
    controls = (("DCF-18", "Vulnerability Scans"), ("DCF-456", "Vulnerabilities Identified and Resolved"))
    empty_reason = "no open finding was read from the source tables"
    note = 'Needs the daily load: without it every finding is undetermined and the test fails.'

    def population(self, ctx):
        return ctx.live

    def judge(self, f, ctx):
        in_load, in_bulk = f.get("inDailyLoad"), f.get("inFindingsTable")
        if in_load is None or in_bulk is None:
            return undetermined("daily load not read")
        gaps = [g for ok, g in ((in_load, "not in the daily load"), (in_bulk, "not in the bulk table")) if not ok]
        return failed(" and ".join(gaps)) if gaps else OK

    def row(self, f, ctx):
        row = finding_row(f)
        row.update({"inDailyLoad": f.get("inDailyLoad"), "inFindingsTable": f.get("inFindingsTable")})
        return row

    def summary(self, f, ctx):
        return "Severity %s; daily load %s; bulk table %s" % ((severity_of(f),) + tuple(
            "yes" if f.get(k) is True else "no" if f.get(k) is False else "unknown" for k in ("inDailyLoad", "inFindingsTable")))


class FindingsMatchedToAssets(Assertion):
    id = "findings-matched-to-assets"
    title = "Open findings are matched to a host"
    description = "Verifies that open findings in scope are matched to hosts. Each item is one open finding, evaluated on whether it resolves to a host record."
    controls = (("DCF-20", "Name to confirm in tenant"), ("DCF-23", "Security Issues are Prioritized"),
                ("DCF-16", "Name to confirm in tenant"))
    empty_reason = "no open finding is in scope"

    def population(self, ctx):
        return [f for f in ctx.live if ctx.scoped(f)]

    def judge(self, f, ctx):
        resolved = f.get("assetResolved")
        if resolved is None:
            return undetermined("host match unknown")
        return OK if resolved else failed("no host record")

    def row(self, f, ctx):
        row = finding_row(f)
        row["assetResolved"] = f.get("assetResolved")
        return row

    def summary(self, f, ctx):
        return "Host %s; Vipr %s; owner %s" % (f.get("assetName") or "none", severity_of(f), team(f))


ASSERTIONS = (ScanActivity(), FindingsPrioritized(), FindingsTicketed(), OpenWithinSla(), RemediationEvents(), CriticalPatched(),
              IgnoresGoverned(), SeverityGoverned(), DataReconciled(), FindingsReconciled(), FindingsMatchedToAssets())
BY_ID = {a.id: a for a in ASSERTIONS}

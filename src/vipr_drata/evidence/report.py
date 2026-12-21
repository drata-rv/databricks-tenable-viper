from collections import Counter
from datetime import timedelta

from ..batching import SEVERITIES, severity_of
from ..transform import _parse_ts
from .assertions import BY_ID, closed_since


def source_profile(findings, now, window_days):
    cutoff = now - timedelta(days=window_days)
    rows, newest = {}, None
    for f in findings:
        c = rows.setdefault(severity_of(f), Counter())
        c["total"] += 1
        if f.get("ignored") is True:
            c["ignored"] += 1
            c["ignored_owner"] += 1 if f.get("hasOwner") is True else 0
        elif f.get("open") is True:
            c["open"] += 1
            c["open_owner"] += 1 if f.get("hasOwner") is True else 0
            c["open_sla"] += 1 if f.get("slaDate") else 0
            c["open_ticket"] += 1 if f.get("missingTicket") is False else 0
        elif f.get("open") is False:
            c["closed"] += 1
            c["closed_in_window"] += 1 if closed_since(f, cutoff) else 0
        else:
            c["open_unknown"] += 1
        closed = _parse_ts(f.get("closedAt"))
        newest = closed if closed is not None and (newest is None or closed > newest) else newest
    return {"rows": rows, "newest_closed": newest.date().isoformat() if newest else None}


def render_source(profile, window_days):
    head = ["", "## Source findings", "", "Counts of the rows the assertions read, by Vipr severity. Closed in window means closed in the "
            "last %d days. Newest closure: %s." % (window_days, profile["newest_closed"] or "none"), "",
            "| Severity | Total | Open | Closed | Closed in window | Ignored | Open flag unknown |", "|---|---|---|---|---|---|---|"]
    order = [s for s in SEVERITIES if s in profile["rows"]]
    for sev in order:
        c = profile["rows"][sev]
        head.append("| %s | %d | %d | %d | %d | %d | %d |" % (sev, c["total"], c["open"], c["closed"], c["closed_in_window"], c["ignored"], c["open_unknown"]))
    head += ["", "Open findings carrying each field, and ignored findings with an owner.", "",
             "| Severity | Open | With owner | With SLA date | With ticket | Ignored | Ignored with owner |", "|---|---|---|---|---|---|---|"]
    for sev in order:
        c = profile["rows"][sev]
        head.append("| %s | %d | %d | %d | %d | %d | %d |" % (sev, c["open"], c["open_owner"], c["open_sla"], c["open_ticket"], c["ignored"], c["ignored_owner"]))
    return head


def render_report(results, policy, stamp, profile=None):
    lines = ["# Vipr evidence run", "",
             "Generated %s. Sample seed %s, sample size %d, exception cap %d, window %d days, scope severities %s." % (
                 stamp.get("generatedAt"), policy.seed, policy.sample_size, policy.exception_cap, policy.window_days,
                 ", ".join(policy.severities)), "",
             "| Assertion | Controls | In scope | Compliant | Share | Target | Result | Sample | Listed |", "|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        a = BY_ID[r["assertion"]]
        share = "n/a" if r.get("pct") is None else "%.2f%%" % r["pct"]
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            a.id, ", ".join(c[0] for c in a.controls), r.get("population", 0), r.get("compliant", 0), share,
            "%.2f%%" % r["target"] if "target" in r else "n/a", "pass" if r.get("ok") else "FAIL", r.get("sample", 0), r.get("listed", 0)))
    if profile is not None:
        lines += render_source(profile, policy.window_days)
    failing = [r for r in results if not r.get("ok")]
    if failing:
        lines += ["", "## Failing", ""] + ["- %s: %s" % (r["assertion"], r.get("reason") or "evaluation error " + str(r.get("error"))) for r in failing]
    why = [r for r in results if r.get("reasonCounts")]
    if why:
        lines += ["", "## Why items fail", ""] + ["- %s: %s" % (r["assertion"], "; ".join("%s (%d)" % (k, n) for k, n in r["reasonCounts"])) for r in why]
    lines += ["", "## Method", "",
              "Each assertion judges every item in its population, so the verdict covers all the data. Drata receives item rows "
              "only: a seeded sample of compliant items and, when the assertion fails, one row per failing item up to the exception "
              "cap. Population, compliant count, share, target and checksum are in this report and in evidence_summary.json.", "",
              "Re-performance: the population checksum is the sum, modulo 2^64, of the first 16 hex digits of sha256(item id). The "
              "sample is stratified by severity and ordered by sha256(seed|assertion id|item id), smallest first.", ""]
    return "\n".join(lines)

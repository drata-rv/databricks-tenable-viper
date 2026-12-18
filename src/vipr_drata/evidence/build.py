import re
from collections import Counter, namedtuple

from .. import log
from ..batching import SEVERITIES, severity_of, size_of
from ..db.secrets import ConfigError
from . import METHOD_VERSION, RECORD_PREFIX
from .assertions import ASSERTIONS, Context
from .sampling import checksum, stratified

RECORD_TYPES = {"attestation": "evidenceAttestation", "sample": "evidenceSample", "exception": "evidenceException",
                "vacant": "evidenceVacant"}
MAX_RECORD_BYTES = 100_000
MAX_LISTED_EXCEPTIONS = 5000
Evidence = namedtuple("Evidence", "records results errors")


def cap(text, limit=200):
    return text if not isinstance(text, str) or len(text) <= limit else text[:limit - 3] + "..."


def clean(record):
    return {k: v for k, v in record.items() if v is not None}


def _id(assertion, kind, n=None):
    return "%s-%s-%s" % (RECORD_PREFIX, assertion.id, kind if n is None else "%s-%03d" % (kind, n))


def _common(assertion, kind, compliant, ctx):
    return {"recordType": RECORD_TYPES[kind], "recordKind": kind, "assertionId": assertion.id, "assertionTitle": assertion.title,
            "controls": ",".join(c[0] for c in assertion.controls), "compliant": compliant, **ctx.stamp,
            "evidencePeriod": ctx.now.date().isoformat(), "methodVersion": METHOD_VERSION}


def _severity_facts(items, bad_ids, assertion):
    out = {}
    for sev in SEVERITIES:
        group = [i for i in items if severity_of(i) == sev]
        out["%sCount" % sev] = len(group)
        out["%sExceptionCount" % sev] = sum(1 for i in group if assertion.item_id(i) in bad_ids)
    return out


def _method(ctx):
    return "sha256(seed|assertion|id) ascending, stratified, basis %s" % ctx.policy.sample_basis


def _target(ctx, assertion):
    return ctx.policy.target_for(assertion.id)


def _item_record(assertion, kind, n, item, verdict, ctx):
    row = assertion.row(item, ctx)
    parts = [assertion.label(item)]
    if assertion.kind == "finding":
        parts.append(severity_of(item).capitalize())
    if row.get("itemName") and assertion.kind == "finding":
        parts.append(row["itemName"])
    if kind == "exception":
        parts.append(verdict.reason)
    return clean({"id": _id(assertion, kind, n), "displayName": cap(" - ".join(str(p) for p in parts if p)) or "item",
                  **_common(assertion, kind, verdict.ok, ctx), "reason": cap(verdict.reason),
                  "evidenceSummary": cap(assertion.summary(item, ctx)), **row})


def build_assertion(assertion, ctx):
    policy = ctx.policy
    judged = [(item, assertion.judge(item, ctx)) for item in assertion.population(ctx)]
    n = len(judged)
    good = [(i, v) for i, v in judged if v.ok]
    bad = [(i, v) for i, v in judged if not v.ok]
    target = _target(ctx, assertion)
    allowed_empty = assertion.allow_empty or assertion.id in policy.allow_empty
    facts = assertion.facts([i for i, _ in judged], ctx)
    reasons = []
    if n == 0 and not allowed_empty:
        reasons.append(assertion.empty_reason)
    elif n and len(good) * 100.0 < target * n - 1e-9:
        reasons.append("%.2f%% compliant, target %.2f%% (%d of %d)" % (100.0 * len(good) / n, target, len(good), n))
    gate = assertion.gate(facts, ctx)
    if gate:
        reasons.append(gate)
    compliant = not reasons
    bad_ids = {assertion.item_id(i) for i, _ in bad}
    listed = sorted(bad, key=lambda iv: assertion.worst(iv[0], ctx))[:policy.exception_cap] if not compliant else []
    listed_ids = {assertion.item_id(i) for i, _ in listed}
    carrier = not compliant and not listed
    pool = good if policy.sample_basis == "compliant" else [iv for iv in judged if assertion.item_id(iv[0]) not in listed_ids]
    verdicts = {assertion.item_id(i): v for i, v in pool}
    sample = stratified([i for i, _ in pool], policy.sample_size, policy.seed, assertion.id, assertion.item_id,
                        assertion.strata, assertion.strata_order)
    pct = None if not n else round(100.0 * len(good) / n, 2)
    summary = ("%d %s in scope; %d compliant (%s%%); target %.2f%%; exceptions %d; sample %d, seed %s" %
               (n, assertion.noun, len(good), "n/a" if pct is None else "%.2f" % pct, target, len(bad), len(sample), policy.seed))
    attestation = {
        "id": _id(assertion, "attestation"), "displayName": cap("ATTESTATION - %s: %s" % (assertion.title, "; ".join(reasons) if carrier else
                                                   "no items in scope" if pct is None else
                                                   "%d of %d compliant (%.2f%%), target %.2f%%" % (len(good), n, pct, target))),
        **_common(assertion, "attestation", not carrier, ctx), "reason": cap("; ".join(reasons)) or None, "evidenceSummary": cap(summary),
        "populationCount": n, "compliantCount": len(good), "exceptionCount": len(bad),
        "undeterminedCount": sum(1 for _, v in bad if v.undetermined), "compliantPct": pct, "targetPct": target,
        "populationChecksum": checksum(assertion.item_id(i) for i, _ in judged), "sampleSize": len(sample),
        "sampleSeed": policy.seed, "sampleMethod": _method(ctx), "sampleBasis": policy.sample_basis,
        "exceptionsListed": len(listed), "windowDays": policy.window_days, "scopeSeverities": ",".join(policy.severities),
        **(_severity_facts([i for i, _ in judged], bad_ids, assertion) if assertion.by_severity else {}), **facts}
    records = [clean(attestation)]
    records += [_item_record(assertion, "sample", k, i, verdicts[assertion.item_id(i)], ctx) for k, i in enumerate(sample, 1)]
    records += [_item_record(assertion, "exception", k, i, v, ctx) for k, (i, v) in enumerate(listed, 1)]
    result = {"assertion": assertion.id, "population": n, "compliant": len(good), "exceptions": len(bad), "undetermined": attestation["undeterminedCount"],
              "pct": pct, "target": target, "ok": compliant, "reason": attestation["reason"], "sample": len(sample), "listed": len(listed),
              "reasonCounts": Counter(re.sub(r"\d+", "N", v.reason or "undetermined") for _, v in bad).most_common(5),
              "exceptionList": [{"assertionId": assertion.id, "itemId": assertion.label(i), "reason": v.reason}
                                for i, v in sorted(bad, key=lambda iv: assertion.worst(iv[0], ctx))[:MAX_LISTED_EXCEPTIONS]]}
    return records, result


def _error_record(assertion, ctx, error):
    reason = "evaluation error: %s" % type(error).__name__
    return clean({"id": _id(assertion, "attestation"), "displayName": cap("%s - not evaluated" % assertion.title),
                  **_common(assertion, "attestation", False, ctx), "reason": reason, "evidenceSummary": reason, "populationCount": 0})


def build_evidence(findings, hosts, *, now, policy, stamp, history=None, rejected=0, assertions=ASSERTIONS):
    ctx = Context(now, policy, findings, hosts, stamp, history, rejected)
    records, results, errors = [], [], []
    for assertion in assertions:
        try:
            recs, result = build_assertion(assertion, ctx)
        except Exception as e:
            log.error("evidence", "assertion.failed", assertion=assertion.id, error_type=type(e).__name__, detail=str(e)[:200])
            errors.append(assertion.id)
            recs, result = [_error_record(assertion, ctx, e)], {"assertion": assertion.id, "ok": False, "error": type(e).__name__,
                                                                 "population": 0, "exceptionList": []}
        records += recs
        results.append(result)
    for r in records:
        if size_of(r) > MAX_RECORD_BYTES:
            raise ConfigError("record %s is %d bytes (limit %d)" % (r["id"], size_of(r), MAX_RECORD_BYTES))
    return Evidence(records, results, errors)


def vacant_records(records, policy):
    stamp = {k: records[0][k] for k in ("generatedAt", "sourceAsOf", "sourceAgeDays", "sourceFresh", "evidencePeriod", "methodVersion")
             if k in records[0]}
    used = {r["id"] for r in records}
    out = []
    for a in ASSERTIONS:
        if not any(r["assertionId"] == a.id for r in records):
            continue
        for kind, count in (("sample", policy.sample_size), ("exception", policy.exception_cap)):
            for n in range(1, count + 1):
                if _id(a, kind, n) not in used:
                    out.append({"id": _id(a, kind, n), "displayName": "vacant slot", "recordType": RECORD_TYPES["vacant"],
                                "recordKind": "vacant", "assertionId": a.id, "compliant": True, **stamp})
    return out


def max_records(policy, assertions=ASSERTIONS):
    return len(assertions) * (1 + policy.sample_size + policy.exception_cap)

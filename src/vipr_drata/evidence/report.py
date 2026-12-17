from .assertions import BY_ID


def render_report(results, policy, stamp):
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
    failing = [r for r in results if not r.get("ok")]
    if failing:
        lines += ["", "## Failing", ""] + ["- %s: %s" % (r["assertion"], r.get("reason") or "evaluation error " + str(r.get("error"))) for r in failing]
    lines += ["", "## Method", "",
              "Each assertion judges every item in its population, so the verdict covers all the data. Drata receives one attestation "
              "record (population, compliant count, share, target, checksum), a seeded sample of occurrences, and, only when the "
              "assertion fails, the worst exceptions.", "",
              "Re-performance: the population checksum is the sum, modulo 2^64, of the first 16 hex digits of sha256(item id). The "
              "sample is stratified by severity and ordered by sha256(seed|assertion id|item id), smallest first.", ""]
    return "\n".join(lines)

import json
import pathlib
import sys
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))
import rules  # noqa: E402
from vipr_drata.batching import build_records  # noqa: E402
from vipr_drata.evidence.assertions import ASSERTIONS  # noqa: E402
from vipr_drata.evidence.schema import facts as evidence_facts  # noqa: E402

UI_ORDER = ["equal", "notEqual", "in", "notIn", "contains", "doesNotContain", "startsWith", "endsWith", "lessThan",
            "lessThanOrEqual", "greaterThan", "greaterThanOrEqual", "exist", "empty", "isBefore", "isAfter",
            "withinLastDays", "withinNextDays", "withinLastHours", "olderThanDays", "all", "any", "none", "notAll",
            "intersectsAny", "intersectsAll"]
RECORDS = (("scanSummary", "S"), ("ignoreSummary", "I"), ("findingPartition", "FP"), ("assetPartition", "AP"),
           ("finding", "F"), ("asset", "A"))


def fmt(node, depth=0):
    key = "all" if "all" in node else "any" if "any" in node else None
    if key is None:
        value = node.get("value")
        if isinstance(value, dict) and ("all" in value or "any" in value):
            head = json.dumps({k: v for k, v in node.items() if k != "value"}, separators=(",", ":"))
            return '%s,"value":%s}' % (head[:-1], fmt(value, depth))
        return json.dumps(node, separators=(",", ":"))
    pad = "  " * (depth + 1)
    body = ",\n".join(pad + fmt(c, depth + 1) for c in node[key])
    return '{"%s":[\n%s\n%s]}' % (key, body, "  " * depth)


def block(rule):
    return "```json\n%s\n```" % fmt(rule)


def type_label(prop):
    return " or ".join(sorted(t for t in rules.base_types(prop) if t != "null"))


def fact_tables(schema):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    records = build_records([{"id": "f", "viprSeverity": "high", "open": True}], [{"id": "a", "viprLastSeenStale": True}],
                            now=now, source_dates={"findings": now, "assets": now})
    props = schema["properties"]
    where = {}
    for rtype, letter in RECORDS:
        for k in next(r for r in records if r["recordType"] == rtype):
            where[k] = where.get(k, []) + [letter]
    out = ["Records: S scanSummary, I ignoreSummary, FP findingPartition, AP assetPartition, F finding, A asset.", "",
           "| Fact | Type | Records |", "|---|---|---|"]
    out += ["| `%s` | %s | %s |" % (k, type_label(props[k]), ", ".join(where[k])) for k in props if k in where]
    for arr in ("findings", "assets", "ignoreRules", "manualIgnores"):
        out += ["", "`%s[]` items (Advanced editor, nested rule):" % arr, "", "| Fact | Type |", "|---|---|"]
        out += ["| `%s` | %s |" % (k, type_label(v)) for k, v in props[arr]["items"]["properties"].items()]
    return "\n".join(out)


def operator_table():
    def ops(names):
        return ", ".join("`%s`" % o for o in UI_ORDER if o in names)
    return "\n".join([
        "| Field type | Operators |", "|---|---|",
        "| string | %s |" % ops(rules.STRING_OPS), "| number | %s |" % ops(rules.NUMBER_OPS),
        "| boolean | %s |" % ops(rules.BOOLEAN_OPS), "| array of objects | %s |" % ops(rules.ARRAY_OF_OBJECTS_OPS)])


def render():
    schema = json.load(open(HERE.parent / "schemas" / "vipr_unified.schema.json"))
    catalog = json.load(open(HERE / "catalog.json"))
    out = [(HERE / "intro.md").read_text().rstrip(), "", "## Facts", "", fact_tables(schema), "", "## Operators", "",
           operator_table(), "", (HERE / "operators.md").read_text().rstrip(), "", "## Tests", ""]
    for n, t in enumerate(catalog, 1):
        controls = "; ".join("%s %s" % (c["id"], c["name"]) for c in t["controls"]) or "None (diagnostic)"
        out += ["### %d. %s" % (n, t["name"]), "", "- Controls: %s" % controls, "- Editor: %s" % t["editor"],
                "- Description: %s" % t["description"]] + (["- Note: %s" % t["note"]] if t.get("note") else []) + ["", "Filtering criteria, Inclusion:", "", block(t["filter"]["evaluator"]), "",
                "Condition:", "", block(t["condition"]), ""]
    return "\n".join(out)


FRESH = {"fact": "generatedAt", "operator": "withinLastDays", "value": 2}
NOT_VACANT = {"fact": "recordKind", "operator": "notEqual", "value": "vacant"}


def evidence_catalog():
    tests = []
    for a in ASSERTIONS:
        own = a.id != "data-reconciled"
        tests.append({
            "id": a.id, "name": "Vipr Evidence - " + a.title, "editor": "Builder", "description": a.description,
            "controls": [{"id": c, "name": n} for c, n in a.controls],
            "filter": {"mode": "inclusion", "evaluator": {"all": [{"fact": "assertionId", "operator": "equal", "value": a.id}, NOT_VACANT]
                                                         + ([FRESH] if own else [])}},
            "condition": {"all": [{"fact": "compliant", "operator": "equal", "value": True}] + ([] if own else [FRESH])},
            "note": a.note})
    return tests


def render_evidence():
    kinds = {"string": "string", "boolean": "boolean", "integer": "number", "number": "number"}
    out = [(HERE / "evidence_intro.md").read_text().rstrip(), "", "## Facts", "", "| Fact | Type |", "|---|---|"]
    out += ["| `%s` | %s |" % (k, kinds[v]) for k, v in sorted(evidence_facts().items())]
    out += ["", "## Tests", ""]
    for n, t in enumerate(evidence_catalog(), 1):
        controls = "; ".join("%s %s" % (c["id"], c["name"]) for c in t["controls"])
        out += ["### %d. %s" % (n, t["name"]), "", "- Controls: %s" % controls, "- Editor: %s" % t["editor"],
                "- Description: %s" % t["description"]] + (["- Note: %s" % t["note"]] if t.get("note") else []) + [
               "", "Filtering criteria, Inclusion:", "", block(t["filter"]["evaluator"]), "", "Condition:", "", block(t["condition"]), ""]
    return "\n".join(out)


if __name__ == "__main__":
    (HERE / "README.md").write_text(render())
    (HERE / "evidence_catalog.json").write_text(json.dumps(evidence_catalog(), indent=2) + "\n")
    (HERE / "evidence.md").write_text(render_evidence())

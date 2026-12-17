import json
import pathlib
import sys

from ..batching import SEVERITIES

STRINGS = (
    "id recordType recordKind displayName assertionId assertionTitle controls reason evidenceSummary generatedAt sourceAsOf "
    "evidencePeriod methodVersion populationChecksum sampleSeed sampleMethod sampleBasis scopeSeverities newestObservationAt "
    "itemId itemKind itemName severity scannerSeverity severityDirection cvssSeverity owningTeam ticketKey slaDate firstSeen "
    "lastSeen closedAt ignoredType ignoredBy").split()
BOOLEANS = ("compliant sourceFresh cadenceKnown severityChanged hasOwner hasTicket ignoredByPerson ignoredHasRationale "
            "inDailyLoad inFindingsTable assetResolved").split()
INTEGERS = (
    "sourceAgeDays populationCount compliantCount exceptionCount undeterminedCount sampleSize exceptionsListed windowDays "
    "newestObservationAgeDays historyBatchDays scanDaysCovered longestGapDays medianDaysToClose "
    "openFindingsNotInDailyLoadCount dailyLoadOnlyFindingCount findingsWithoutAssetCount unknownSeverityCount rejectedCount "
    "ignoredByRuleCount ignoredByPersonCount daysOpen daysToClose daysOverdue daysSinceSeen openFindingCount").split()
INTEGERS += ["%s%s" % (sev, suffix) for sev in SEVERITIES for suffix in ("Count", "ExceptionCount")]
NUMBERS = ("compliantPct", "targetPct")
PATH = pathlib.Path(__file__).resolve().parents[3] / "schemas" / "vipr_evidence.schema.json"


def facts():
    out = {}
    for names, kind in ((STRINGS, "string"), (BOOLEANS, "boolean"), (INTEGERS, "integer"), (NUMBERS, "number")):
        out.update({n: kind for n in names})
    return out


REQUIRED = ["id", "recordType", "displayName"]


def build_schema():
    props = {n: {"type": t if n in REQUIRED else [t, "null"]} for n, t in sorted(facts().items())}
    return {"type": "object", "properties": props, "required": REQUIRED, "additionalProperties": True}


def render():
    return json.dumps(build_schema(), indent=2) + "\n"


if __name__ == "__main__":
    PATH.write_text(render())
    print("wrote", PATH, file=sys.stderr)

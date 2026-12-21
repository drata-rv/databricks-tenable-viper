import json
from dataclasses import dataclass, field

from ..batching import SEVERITIES
from ..db.secrets import ConfigError

DEFAULT_SEVERITIES = ("critical", "high")
SAMPLE_BASES = ("compliant", "all")
LIMITS = {"sample_size": (1, 100), "exception_cap": (0, 5000), "window_days": (1, 3650), "critical_days": (1, 3650),
          "stale_days": (0, 36500), "history_days": (2, 365), "max_records": (10, 50000)}


@dataclass(frozen=True)
class Policy:
    sample_size: int = 25
    exception_cap: int = 1000
    window_days: int = 90
    critical_days: int = 30
    stale_days: int = 7
    history_days: int = 30
    max_records: int = 12000
    severities: tuple = DEFAULT_SEVERITIES
    sample_basis: str = "compliant"
    seed: str = ""
    default_target: float = 100.0
    targets: dict = field(default_factory=dict)
    allow_empty: frozenset = frozenset()

    def target_for(self, assertion_id):
        return self.targets.get(assertion_id, self.default_target)


def parse_severities(raw):
    if raw is None or not str(raw).strip():
        return DEFAULT_SEVERITIES
    given = tuple(v.strip().lower() for v in str(raw).split(",") if v.strip())
    if not given or any(v not in SEVERITIES for v in given):
        raise ConfigError("EVIDENCE_SEVERITIES must be a comma-separated list from %s" % ", ".join(SEVERITIES))
    return tuple(sev for sev in SEVERITIES if sev in given)


def parse_targets(raw, known):
    if raw is None or not str(raw).strip():
        return {}
    try:
        given = json.loads(raw)
    except ValueError:
        given = None
    if not isinstance(given, dict):
        raise ConfigError("EVIDENCE_TARGETS must be a JSON object of assertion id to percent")
    for key, value in given.items():
        if key not in known:
            raise ConfigError("EVIDENCE_TARGETS names unknown assertion %r (known: %s)" % (key, ", ".join(sorted(known))))
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 100:
            raise ConfigError("EVIDENCE_TARGETS[%s] must be a number from 0 to 100" % key)
    return {k: float(v) for k, v in given.items()}


def parse_allow_empty(raw, known):
    names = frozenset(v.strip() for v in str(raw or "").split(",") if v.strip())
    unknown = sorted(names - set(known))
    if unknown:
        raise ConfigError("EVIDENCE_ALLOW_EMPTY names unknown assertion(s): " + ", ".join(unknown))
    return names


def parse_resource_map(raw, known):
    if raw is None or not str(raw).strip():
        return {}
    try:
        given = json.loads(raw)
    except ValueError:
        given = None
    if not isinstance(given, dict):
        raise ConfigError("EVIDENCE_RESOURCE_MAP must be a JSON object of assertion id to resource id")
    unknown, missing = sorted(set(given) - set(known)), sorted(set(known) - set(given))
    if unknown or missing:
        raise ConfigError("EVIDENCE_RESOURCE_MAP must name every assertion: unknown %s, missing %s" % (unknown or "none", missing or "none"))
    if any(isinstance(v, bool) or not isinstance(v, (int, str)) or not str(v).strip() for v in given.values()):
        raise ConfigError("EVIDENCE_RESOURCE_MAP values must be resource ids")
    return {k: str(v).strip() for k, v in given.items()}


def check_limits(policy):
    for name, (low, high) in LIMITS.items():
        value = getattr(policy, name)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ConfigError("%s must be an integer from %d to %d, got %r" % (name, low, high, value))
    if policy.sample_basis not in SAMPLE_BASES:
        raise ConfigError("EVIDENCE_SAMPLE_BASIS must be one of %s" % ", ".join(SAMPLE_BASES))
    if not 0 <= policy.default_target <= 100:
        raise ConfigError("default target must be from 0 to 100")
    return policy

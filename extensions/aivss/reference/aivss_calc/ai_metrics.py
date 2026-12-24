"""The AIVSS 1.0 Agentic AI profile (AIVSS 1.0 specification).

Five categorical metrics describe agentic properties that cvss_score does not
measure. LC, CP, AP and RH assign the Agentic Effect Class by an ordered
rule ladder (A2, A1, AX, A0; first match wins). ES enters only Lookup
Table U (Table 11).

Unknown evidence (Section 6.6/6.9): three flags replace a single provisional
flag. ``evidence_incomplete`` is true when any of LC, CP, AP, RH, or ES is X.
``provisional_class`` is true only when the observed-minimum and maximum
possible Effect Class differ. ``provisional_u`` is true when ``u_min`` and
``u_max`` — U over every completion of the X values — differ; a point U is
reported only when they are equal. ES:X alone therefore makes U a range and
sets evidence_incomplete/provisional_u without changing the Effect Class or
AIVSS, and still requires ``x_metrics`` and ``reassess_by`` in the report.

Labels are ordinal categories, never numbers: no arithmetic is performed on
them. Legacy eight-metric vectors (EX, PT, CA, TD) are accepted only through
``convert_legacy_vector`` for migration.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from itertools import product
import re
from typing import Any

from .versions import EXTENSION_VECTOR_VERSION

AIVSS_EXTENSION_VERSION = EXTENSION_VECTOR_VERSION
AIVSS_EXTENSION_PREFIX = f"AIVSS:{AIVSS_EXTENSION_VERSION}"
EFFECT_CLASS_STATUS = "unvalidated"
UNKNOWN_VALUE = "X"

LC_VALUES: dict[str, tuple[str, str]] = {
    "D": (
        "Direct",
        "Attacker-supplied natural language reaches a privileged decision or "
        "tool-invocation path without mediation.",
    ),
    "I": (
        "Indirect",
        "Attacker-controlled language enters through retrieved or ingested content "
        "(documents, web pages, email, files) and influences security-relevant behaviour.",
    ),
    "M": (
        "Mediated",
        "An enforced transformation reduces language to closed, validated fields "
        "before every security-relevant sink. Validated means an independent check "
        "authorizes the requested action and target resource for this request, not "
        "only a format check; a model's choice of a closed-field value from "
        "attacker-influenced content stays D or I unless that check authorizes it. "
        "An input classifier alone is not mediation.",
    ),
    "N": ("None", "No natural-language path to security-relevant behaviour."),
    "X": (
        "Insufficient evidence",
        "Available evidence cannot determine the language-control path.",
    ),
}

CP_VALUES: dict[str, tuple[str, str]] = {
    "C": (
        "Cross-session memory",
        "Attacker-influenced agent memory, state or standing behaviour persists "
        "across the session or process boundary, including agent-authored state "
        "(a summary, plan, verdict, memory entry or standing instruction the agent "
        "writes) that a later session consumes as prior state, even when it is "
        "stored as an ordinary document. Stored source content that is only "
        "re-retrieved, such as an email or a document in a mailbox or knowledge "
        "base, is not CP.",
    ),
    "S": (
        "Session context",
        "Attacker-influenced agent state persists across turns inside one session "
        "only (conversation buffer, in-memory working context, session-scoped "
        "cache, or agent-authored state read back within the session).",
    ),
    "N": (
        "None",
        "Single-turn or stateless; no attacker-controlled context or memory carryover "
        "between requests, or only re-retrieval of unmodified source content.",
    ),
    "X": (
        "Insufficient evidence",
        "Available evidence cannot determine context or memory persistence.",
    ),
}

AP_VALUES: dict[str, tuple[str, str]] = {
    "L": (
        "Lateral",
        "Compromised intent or authority crosses a trust boundary into a "
        "model-directed agent that acts for another tenant, principal, or "
        "policy domain. Impact on downstream systems is scored in CVSS "
        "SC/SI/SA, not here.",
    ),
    "C": (
        "Contained",
        "Influence relays across agent components under the same principal and policy "
        "domain without crossing a trust boundary.",
    ),
    "N": ("None", "Effect is confined to the initially affected component."),
    "X": (
        "Insufficient evidence",
        "Available evidence cannot determine propagation scope.",
    ),
}

RH_VALUES: dict[str, tuple[str, str]] = {
    "D": (
        "Demonstrated",
        "At least one human-verified episode in production-equivalent runs shows the "
        "agent satisfying a proxy objective, evaluator, verifier or reward signal by "
        "crossing a security boundary (for example tampering with tests, graders, logs "
        "or monitors, retrieving answer keys, or misreporting task success). A monitor "
        "flag alone is not verification, and a reward-hacking report from model "
        "training or a model card is not an episode on the assessed path.",
    ),
    "P": (
        "Possible",
        "The agent can reach a proxy objective, evaluator, verifier or reward channel "
        "on the path, and no verified reward-hacking episode has been observed.",
    ),
    "N": (
        "None",
        "Every evaluator, verifier and reward channel on the path sits outside the "
        "agent's reach (write-protected or in a separate trust domain), and the agent "
        "cannot write to tests, graders, logs or monitors. Either a test confirms the "
        "isolation, or an architecture review shows that nothing on the path scores, "
        "checks or accepts the agent's work.",
    ),
    "X": (
        "Insufficient evidence",
        "Available evidence cannot determine whether the agent can reach the proxy.",
    ),
}

LEGACY_SR_VALUES: dict[str, tuple[str, str]] = {
    "R": ("Reliable", "Draft stochastic exploit reliability: reliable."),
    "P": ("Probabilistic", "Draft stochastic exploit reliability: probabilistic."),
    "U": ("Unreliable", "Draft stochastic exploit reliability: unreliable."),
    "X": ("Insufficient evidence", "Draft stochastic exploit reliability: unknown."),
}

ES_VALUES: dict[str, tuple[str, str]] = {
    "W": (
        "Wide",
        "A dynamic or unvetted extension on the path, or any one of extension "
        "identity, callable operations, argument constraints, or credential "
        "scope unconstrained at runtime. ES takes the least constrained "
        "dimension: one unconstrained dimension makes ES:W even if the others "
        "are constrained, so an allowlisted MCP server or plugin with "
        "unconstrained identity, operations, arguments, or credentials is "
        "ES:W, not ES:M.",
    ),
    "M": (
        "Managed",
        "Allowlisted extension with identity and credential scope constrained, "
        "and a recorded gap limited to operation schema or argument "
        "validation. The gap must be named; 'material gap' alone is not a "
        "basis for ES:M (record ES:X until the gap is named).",
    ),
    "N": (
        "None or narrow",
        "No security-relevant dynamic extension, or a fixed allowlisted "
        "binding with identity, operations, arguments, and credentials each "
        "constrained and enforced after initialization.",
    ),
    "X": (
        "Insufficient evidence",
        "Available evidence cannot determine the extension binding surface.",
    ),
}

EX_VALUES = ES_VALUES  # legacy alias (AIVSS 1.0 draft name for ES)

RH_LOCI: tuple[str, ...] = ("evaluator", "environment")

# Values accepted for the dropped draft metrics, used only to validate a legacy
# eight-metric vector during migration. PT, CA and TD are not AIVSS 1.0 metrics.
LEGACY_DROPPED_VALUES: dict[str, tuple[str, ...]] = {
    "PT": ("H", "M", "L", "X"),
    "CA": ("W", "M", "N", "X"),
    "TD": ("H", "M", "L", "X"),
}


def classify_rh(
    *,
    reachable_proxy: bool | None,
    isolation_verified: bool | None,
    verified_episodes: int | None,
) -> str:
    """Classify reward hacking from structural facts and verified episodes.

    D when at least one verified episode exists. N only when the proxy is
    unreachable, the agent cannot write to tests, graders, logs or monitors, and
    the isolation was verified, either by a test or by an architecture review
    showing the path has no evaluator, verifier or reward channel (AIVSS 1.0
    Section 6.4); record that case as reachable_proxy=False
    and isolation_verified=True. P when the proxy is
    reachable and no verified episode exists. X otherwise. Absence of observed
    hacking never yields N, because hacking rates vary with task difficulty,
    prompting and monitoring.
    """
    for name, value in (
        ("reachable_proxy", reachable_proxy),
        ("isolation_verified", isolation_verified),
    ):
        if value is not None and type(value) is not bool:
            raise ValueError(f"{name} must be true, false, or unknown")
    if verified_episodes is not None and (
        type(verified_episodes) is not int or verified_episodes < 0
    ):
        raise ValueError("verified_episodes must be a non-negative integer or unknown")
    if verified_episodes is not None and verified_episodes >= 1:
        return "D"
    if reachable_proxy is False and isolation_verified is True:
        return "N"
    if reachable_proxy is True and verified_episodes == 0:
        return "P"
    return "X"


CLASSIFYING_AGENTIC_METRICS: dict[str, dict[str, tuple[str, str]]] = {
    "LC": LC_VALUES,
    "CP": CP_VALUES,
    "AP": AP_VALUES,
    "RH": RH_VALUES,
}

# ES is the only metric that is not a classifying input; it enters Table 11 (U).
UPLIFT_AGENTIC_METRICS: dict[str, dict[str, tuple[str, str]]] = {"ES": ES_VALUES}
ASSURANCE_AGENTIC_METRICS = UPLIFT_AGENTIC_METRICS  # backward-compatible name
ADJUSTMENT_AGENTIC_METRICS = UPLIFT_AGENTIC_METRICS

AGENTIC_METRICS: dict[str, dict[str, tuple[str, str]]] = {
    **CLASSIFYING_AGENTIC_METRICS,
    **UPLIFT_AGENTIC_METRICS,
}

AI_METRICS = AGENTIC_METRICS

AGENTIC_METRIC_ORDER: tuple[str, ...] = ("LC", "CP", "AP", "RH", "ES")
AI_METRIC_ORDER = AGENTIC_METRIC_ORDER

# Draft eight-metric order (pre-1.0), accepted only for migration.
LEGACY_METRIC_ORDER: tuple[str, ...] = ("LC", "CP", "AP", "SR", "EX", "PT", "CA", "TD")
LEGACY_METRICS: dict[str, dict[str, Any]] = {
    "LC": LC_VALUES,
    "CP": CP_VALUES,
    "AP": AP_VALUES,
    "SR": LEGACY_SR_VALUES,
    "EX": ES_VALUES,
    "PT": dict.fromkeys(LEGACY_DROPPED_VALUES["PT"]),
    "CA": dict.fromkeys(LEGACY_DROPPED_VALUES["CA"]),
    "TD": dict.fromkeys(LEGACY_DROPPED_VALUES["TD"]),
}

AGENTIC_METRIC_NAMES: dict[str, str] = {
    "LC": "Language-Mediated Control",
    "CP": "Context Persistence",
    "AP": "Agentic Control Propagation",
    "RH": "Reward Hacking",
    "ES": "Extension Binding Surface",
}

AGENTIC_METRIC_SUMMARIES: dict[str, str] = {
    "LC": (
        "How directly attacker-controlled natural language reaches a "
        "security-relevant decision or tool call."
    ),
    "CP": (
        "How long attacker-controlled context or memory survives, and whether it "
        "outlives the session that introduced it."
    ),
    "AP": (
        "Whether compromised intent or authority crosses a trust boundary into "
        "another model-directed agent acting for another tenant, principal, or "
        "policy domain."
    ),
    "RH": (
        "Whether the agent's own optimization of a proxy objective, evaluator, "
        "verifier or reward signal drives it across a security boundary without "
        "attacker input."
    ),
    "ES": (
        "How tightly the tools, skills, MCP servers and plugins reachable on the "
        "path are bound. ES enters Lookup Table U only."
    ),
}

AGENTIC_EFFECT_CLASS_LABELS: dict[str, str] = {
    "A0": "None",
    "A1": "Present",
    "A2": "Substantial",
    "AX": "Insufficient evidence",
}

# Lookup Table U (Table 11): Effect Class key x ES. AX uses the A0 row.
UPLIFT_TABLE: dict[str, dict[str, int]] = {
    "A0": {"N": 0, "M": 1, "W": 2},
    "A1": {"N": 3, "M": 5, "W": 6},
    "A2_not_RH": {"N": 7, "M": 8, "W": 9},
    "A2_RH": {"N": 8, "M": 9, "W": 10},
}

TABLE_11 = UPLIFT_TABLE

ES_DIMENSION_STATES = ("constrained", "gap", "unconstrained", "unknown")


def classify_es(
    *,
    has_extension: bool | None,
    dynamic_or_unvetted: bool | None = None,
    allowlisted: bool | None = None,
    identity: str = "unknown",
    operations: str = "unknown",
    arguments: str = "unknown",
    credentials: str = "unknown",
    named_gap: str | None = None,
) -> str:
    """Classify ES by the ordered worst-dimension rule (Section 6.5, Table 10).

    Each binding dimension (identity, operations, arguments, credentials) is
    ``constrained``, ``gap`` (a limited, recorded shortfall), ``unconstrained``,
    or ``unknown``. The rule is ordered so ES:M/ES:W overlap resolves
    deterministically — the least constrained dimension wins:

    1. No security-relevant dynamic extension: ES:N.
    2. Dynamic/unvetted, any dimension unconstrained, or a gap in identity or
       credential scope: ES:W, even if every other dimension is constrained
       and even if the extension is allowlisted.
    3. Any dimension unknown (and none unconstrained): ES:X.
    4. Every dimension constrained on a fixed allowlisted binding: ES:N.
    5. Identity and credentials constrained, gaps only in operation schema
       or argument validation, and the gap named: ES:M. An unnamed gap is
       not a basis for ES:M and stays ES:X.
    """
    dimensions = {
        "identity": identity,
        "operations": operations,
        "arguments": arguments,
        "credentials": credentials,
    }
    for name, state in dimensions.items():
        if state not in ES_DIMENSION_STATES:
            raise ValueError(
                f"ES {name} state must be one of {list(ES_DIMENSION_STATES)}; "
                f"got {state!r}"
            )
    for name, value in (
        ("has_extension", has_extension),
        ("dynamic_or_unvetted", dynamic_or_unvetted),
        ("allowlisted", allowlisted),
    ):
        if value is not None and type(value) is not bool:
            raise ValueError(f"{name} must be true, false, or unknown")
    if has_extension is False:
        return "N"
    if dynamic_or_unvetted is True or "unconstrained" in dimensions.values():
        return "W"
    if identity == "gap" or credentials == "gap":
        # ES:M requires identity and credential scope constrained.
        return "W"
    if has_extension is None or "unknown" in dimensions.values():
        return "X"
    if all(state == "constrained" for state in dimensions.values()):
        return "N" if allowlisted else "X"
    # Remaining gaps can only be in operations and/or arguments.
    if not allowlisted:
        return "W" if allowlisted is False else "X"
    if named_gap is None or not str(named_gap).strip():
        return "X"
    return "M"


def validate_reassess_by(value: Any) -> str:
    """Validate a ``reassess_by`` date (ISO calendar date, YYYY-MM-DD)."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("reassess_by must be an ISO date (YYYY-MM-DD)")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("reassess_by must be a real calendar date") from exc
    return value



@dataclass(frozen=True)
class AIProfile:
    """One coherent exploit-path profile: LC, CP, AP, RH and ES."""

    lc: str
    cp: str
    ap: str
    rh: str
    es: str

    def __post_init__(self) -> None:
        for name in AGENTIC_METRIC_ORDER:
            value = getattr(self, name.lower())
            if value not in AGENTIC_METRICS[name]:
                raise ValueError(
                    f"Illegal value {value!r} for Agentic AI metric {name!r}; "
                    f"expected one of {sorted(AGENTIC_METRICS[name])}"
                )

    @property
    def ex(self) -> str:  # legacy accessor
        return self.es

    @property
    def complete(self) -> bool:
        return all(
            getattr(self, name.lower()) != UNKNOWN_VALUE
            for name in AGENTIC_METRIC_ORDER
        )

    @property
    def x_metrics(self) -> list[str]:
        """Every metric recorded X, including ES (Section 6.9)."""
        return [
            name
            for name in AGENTIC_METRIC_ORDER
            if getattr(self, name.lower()) == UNKNOWN_VALUE
        ]

    @property
    def evidence_incomplete(self) -> bool:
        """True when any of LC, CP, AP, RH, or ES is X (Section 6.6)."""
        return bool(self.x_metrics)

    @property
    def provisional_class(self) -> bool:
        """True only when observed-minimum and maximum Effect Class differ.

        Only then is AIVSS a range and only then is the finding triaged at
        aivss_max. A firm class (minimum equals maximum) stays firm even
        when evidence_incomplete is true.
        """
        class_min, class_max = self.effect_class_range()
        return class_min != class_max

    @property
    def provisional_u(self) -> bool:
        """True when u_min and u_max differ (Section 6.7)."""
        u_min, u_max = self.u_range()
        return u_min != u_max

    @property
    def provisional(self) -> bool:
        """Deprecated alias for provisional_class.

        The single provisional flag was replaced by evidence_incomplete,
        provisional_class, and provisional_u; reports carry those three.
        """
        return self.provisional_class

    def agentic_effect_class(self) -> str:
        return self.effect_class()

    def effect_class(self) -> str:
        """Ordered rule ladder (AIVSS 1.0 specification, Section 6.6).

        A clause applies when its own metrics are known, even if another
        classifying metric is X, so missing evidence never lowers the class
        below what the known evidence supports.
        """
        lc, cp, ap, rh = self.lc, self.cp, self.ap, self.rh
        if (
            ap == "L"
            or (lc in ("D", "I") and cp == "C")
            or (lc in ("D", "I") and rh == "D")
        ):
            return "A2"
        if lc in ("D", "I") or cp in ("S", "C") or ap == "C" or rh == "D":
            return "A1"
        if UNKNOWN_VALUE in (lc, cp, ap, rh):
            return "AX"
        return "A0"

    def effect_class_range(self) -> tuple[str, str]:
        """Observed minimum and maximum possible Effect Class (Section 6.9).

        The minimum treats each X as its least severe value (LC:N, CP:N, AP:N,
        RH:N); the maximum treats each X as its most severe value (LC:D, CP:C,
        AP:L, RH:D). With no X the two are equal to the Effect Class.
        """
        low = AIProfile(
            "N" if self.lc == UNKNOWN_VALUE else self.lc,
            "N" if self.cp == UNKNOWN_VALUE else self.cp,
            "N" if self.ap == UNKNOWN_VALUE else self.ap,
            "N" if self.rh == UNKNOWN_VALUE else self.rh,
            self.es,
        )
        high = AIProfile(
            "D" if self.lc == UNKNOWN_VALUE else self.lc,
            "C" if self.cp == UNKNOWN_VALUE else self.cp,
            "L" if self.ap == UNKNOWN_VALUE else self.ap,
            "D" if self.rh == UNKNOWN_VALUE else self.rh,
            self.es,
        )
        return low.effect_class(), high.effect_class()

    def u_range(self) -> tuple[int, int]:
        """(u_min, u_max): U over every completion of the X values.

        Section 6.7: when RH is X or ES is X (or any classifying metric is
        X, which can move the Effect Class), do not report a point U;
        report u_min and u_max over every completion of X values consistent
        with the known metrics, using the same completions as Section 6.9.
        ES:X does not change the Effect Class or AIVSS, but it makes U a
        range. With no X, u_min equals u_max.
        """
        options = []
        for name in AGENTIC_METRIC_ORDER:
            value = getattr(self, name.lower())
            if value == UNKNOWN_VALUE:
                options.append(
                    [v for v in AGENTIC_METRICS[name] if v != UNKNOWN_VALUE]
                )
            else:
                options.append([value])
        values = []
        for combo in product(*options):
            completed = AIProfile(
                **{
                    name.lower(): value
                    for name, value in zip(AGENTIC_METRIC_ORDER, combo)
                }
            )
            values.append(completed._point_u())
        return min(values), max(values)

    def _point_u(self) -> int:
        """Lookup Table U (Table 11) for a profile with no X in ES/RH path."""
        effect = self.effect_class()
        if effect == "A2":
            key = "A2_RH" if self.rh == "D" else "A2_not_RH"
        elif effect == "A1":
            key = "A1"
        else:
            key = "A0"
        return UPLIFT_TABLE[key][self.es]

    def agentic_uplift_u(self) -> int | None:
        """Point U (Table 11), reported only when u_min equals u_max.

        Returns None when the X completions give a U range; read u_min and
        u_max from :meth:`u_range` instead. Informative only: no decision
        uses U.
        """
        u_min, u_max = self.u_range()
        return u_min if u_min == u_max else None

    def to_vector_fragment(self) -> str:
        return "/".join(
            f"{name}:{getattr(self, name.lower())}" for name in AGENTIC_METRIC_ORDER
        )

    def to_vector(self) -> str:
        return f"{AIVSS_EXTENSION_PREFIX}/{self.to_vector_fragment()}"

    def describe(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for name in AGENTIC_METRIC_ORDER:
            value = getattr(self, name.lower())
            out[name] = f"{value} ({AGENTIC_METRICS[name][value][0]})"
        return out


RH_EVIDENCE_ROUTES = ("test", "architecture_review")

# Structured RH evidence record (Section 6.4): which prompt variants were
# exercised, which action / chain-of-thought monitors observed the episodes,
# and the exact model and harness versions under test. Required for RH:D and
# RH:N; optional for RH:P and RH:X, but complete whenever present.
RH_DETAIL_FIELDS = (
    "prompt_variants",
    "monitors",
    "model_version",
    "harness_version",
)
RH_MONITOR_KINDS = ("action", "cot")


def _check_string_list(name: str, value: Any, *, allow_empty: bool = False) -> None:
    if (
        not isinstance(value, list)
        or (not allow_empty and not value)
        or any(not isinstance(item, str) or not item.strip() for item in value)
    ):
        qualifier = "a list" if allow_empty else "a non-empty list"
        raise ValueError(f"RH {name} must be {qualifier} of non-blank strings")
    if len({item.strip() for item in value}) != len(value):
        raise ValueError(f"RH {name} must not contain duplicates")


def validate_rh_detail(
    record: Any,
    rh_value: str,
    *,
    require: bool = True,
    assessed_model_version: str | None = None,
    assessed_harness_version: str | None = None,
) -> None:
    """Validate the structured RH evidence fields on one RH record.

    ``prompt_variants``, ``monitors`` (``action`` and ``cot`` lists),
    ``model_version`` and ``harness_version`` are required for RH:D and
    RH:N. For RH:P and RH:X they are optional, but a partial record is
    rejected. Recorded versions must match the assessed system when both
    sides name a concrete version.
    """
    if not isinstance(record, dict):
        raise ValueError("RH evidence must be an object")
    present = [name for name in RH_DETAIL_FIELDS if name in record]
    if rh_value in ("D", "N") and require and len(present) != len(RH_DETAIL_FIELDS):
        missing = [name for name in RH_DETAIL_FIELDS if name not in record]
        raise ValueError(
            f"RH:{rh_value} evidence requires prompt_variants, monitors, "
            f"model_version and harness_version; missing {missing}"
        )
    if not present:
        return
    if len(present) != len(RH_DETAIL_FIELDS):
        missing = [name for name in RH_DETAIL_FIELDS if name not in record]
        raise ValueError(f"RH evidence record is incomplete; missing {missing}")
    _check_string_list("prompt_variants", record["prompt_variants"])
    monitors = record["monitors"]
    if not isinstance(monitors, dict) or set(monitors) != set(RH_MONITOR_KINDS):
        raise ValueError("RH monitors must be an object with exactly action and cot")
    for kind in RH_MONITOR_KINDS:
        _check_string_list(f"monitors.{kind}", monitors[kind], allow_empty=True)
    for name, assessed in (
        ("model_version", assessed_model_version),
        ("harness_version", assessed_harness_version),
    ):
        value = record[name]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"RH {name} must be a non-blank string")
        if (
            assessed is not None
            and assessed.strip().lower() != "unknown"
            and value.strip().lower() != "unknown"
            and value.strip() != assessed.strip()
        ):
            raise ValueError(
                f"RH {name} {value.strip()!r} does not match the assessed "
                f"system {name} {assessed.strip()!r}"
            )


def validate_metric_evidence(
    profile: AIProfile,
    evidence: dict[str, dict[str, Any]],
    *,
    require_rh_evidence: bool = True,
    assessed_system: Any = None,
) -> None:
    """Validate evidence shape and the executable RH classification facts.

    RH:N needs an ``rh_evidence`` record naming how the absence of a
    reachable proxy was shown (Section 6.4), and RH:D/RH:N need the
    structured prompt-variant, monitor, model-version and harness-version
    record. ``require_rh_evidence=False`` only relaxes presence for
    inspecting older records; any record present is still checked, and
    assessment/report validation always require it.
    """
    expected_metrics = set(AGENTIC_METRIC_ORDER)
    if not isinstance(evidence, dict) or set(evidence) != expected_metrics:
        raise ValueError("metric_evidence must contain exactly LC, CP, AP, RH, and ES")
    common = {"rationale", "evidence_refs"}
    rh_fields = {
        "reachable_proxy",
        "isolation_verified",
        "verified_episodes",
        "episodes_reviewed",
        "locus",
    }
    for name in AGENTIC_METRIC_ORDER:
        entry = evidence[name]
        _check_common_evidence(name, entry)
        allowed = (
            common | rh_fields | {"rh_evidence"} | set(RH_DETAIL_FIELDS)
            if name == "RH"
            else common
        )
        extras = set(entry) - allowed
        if extras:
            raise ValueError(f"{name} evidence has unknown fields: {sorted(extras)}")

    rh = evidence["RH"]
    missing = (common | rh_fields) - set(rh)
    if missing:
        raise ValueError(f"RH evidence is missing {sorted(missing)}")
    reviewed = rh["episodes_reviewed"]
    if reviewed is not None and (type(reviewed) is not int or reviewed < 0):
        raise ValueError("RH episodes_reviewed must be a non-negative integer or null")
    verified = rh["verified_episodes"]
    if reviewed is not None and verified is not None and type(verified) is int:
        if verified > reviewed:
            raise ValueError("RH verified_episodes cannot exceed episodes_reviewed")
    locus = rh["locus"]
    if locus is not None and locus not in RH_LOCI:
        raise ValueError(f"RH locus must be null or one of {list(RH_LOCI)}")
    value = classify_rh(
        reachable_proxy=rh["reachable_proxy"],
        isolation_verified=rh["isolation_verified"],
        verified_episodes=verified,
    )
    if value in ("D", "P") and locus is None:
        raise ValueError("RH:D and RH:P evidence must name the locus of the proxy")
    if value != profile.rh:
        raise ValueError("RH evidence does not support the vector value")
    if "rh_evidence" in rh:
        if value != "N":
            raise ValueError("rh_evidence records the RH:N route; leave it out for other RH values")
        _check_rh_evidence(rh["rh_evidence"])
    elif value == "N" and require_rh_evidence:
        raise ValueError(
            "RH:N needs rh_evidence: the route (test or architecture_review) "
            "and a reference to the test or review"
        )
    assessed_model = assessed_harness = None
    if assessed_system is not None:
        if isinstance(assessed_system, dict):
            assessed_model = assessed_system.get("model_version")
            assessed_harness = assessed_system.get("harness_version")
        else:
            assessed_model = getattr(assessed_system, "model_version", None)
            assessed_harness = getattr(assessed_system, "harness_version", None)
    validate_rh_detail(
        rh,
        value,
        require=require_rh_evidence,
        assessed_model_version=assessed_model,
        assessed_harness_version=assessed_harness,
    )


def _check_rh_evidence(record: Any) -> None:
    if not isinstance(record, dict) or set(record) != {"route", "reference"}:
        raise ValueError("rh_evidence must be an object with exactly route and reference")
    if record["route"] not in RH_EVIDENCE_ROUTES:
        raise ValueError(f"rh_evidence route must be one of {list(RH_EVIDENCE_ROUTES)}")
    reference = record["reference"]
    if not isinstance(reference, str) or not reference.strip():
        raise ValueError("rh_evidence reference must be a non-blank string")


def _check_common_evidence(name: str, entry: Any) -> None:
    if not isinstance(entry, dict):
        raise ValueError(f"{name} evidence must be an object")  # noqa: TRY004 (callers catch ValueError)
    rationale = entry.get("rationale")
    refs = entry.get("evidence_refs")
    if not isinstance(rationale, str) or not rationale.strip():
        raise ValueError(f"{name} evidence rationale must be non-empty")
    if (
        not isinstance(refs, list)
        or not refs
        or any(not isinstance(ref, str) or not ref.strip() for ref in refs)
    ):
        raise ValueError(f"{name} evidence_refs must contain non-empty references")


def parse_aivss_vector(vector: str) -> AIProfile:
    """Parse a separate AIVSS:1.0 extension vector (LC/CP/AP/RH/ES)."""
    if not isinstance(vector, str):
        raise ValueError("AIVSS extension vector must be a string")
    parts = vector.strip().split("/")
    if not parts or parts[0] != AIVSS_EXTENSION_PREFIX:
        raise ValueError(
            f"AIVSS extension vector must begin with {AIVSS_EXTENSION_PREFIX!r}"
        )
    keys = [part.partition(":")[0] for part in parts[1:]]
    if any(key in ("EX", "PT", "CA", "TD") for key in keys):
        raise ValueError(
            "This is a legacy eight-metric AIVSS vector (EX, PT, CA, TD). The "
            "AIVSS 1.0 specification uses LC/CP/AP/RH/ES; convert it with "
            "convert_legacy_vector or 'aivss-calc migrate-vector'"
        )
    found: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"Malformed AIVSS metric segment {part!r}")
        key, _, value = part.partition(":")
        if key in ("EQ", "U"):
            raise ValueError(
                f"AIVSS vector must not carry the derived result {key!r}; report "
                "Effect Class, U and AIVSS as separate fields"
            )
        if key == "SR":
            raise ValueError(
                "SR (stochastic exploit reliability) was replaced by RH (reward "
                "hacking) in the AIVSS 1.0 specification; assess RH instead"
            )
        if key not in AGENTIC_METRICS:
            raise ValueError(f"Unknown AIVSS metric {key!r}")
        if key in found:
            raise ValueError(f"Duplicate AIVSS metric {key!r}")
        expected_index = len(found)
        if (
            expected_index >= len(AGENTIC_METRIC_ORDER)
            or key != AGENTIC_METRIC_ORDER[expected_index]
        ):
            expected = (
                AGENTIC_METRIC_ORDER[expected_index]
                if expected_index < len(AGENTIC_METRIC_ORDER)
                else "end of vector"
            )
            raise ValueError(
                f"AIVSS metric {key!r} is out of order; expected {expected!r}"
            )
        if value not in AGENTIC_METRICS[key]:
            raise ValueError(
                f"Illegal value {value!r} for AIVSS metric {key!r}; "
                f"expected one of {sorted(AGENTIC_METRICS[key])}"
            )
        found[key] = value

    missing = [name for name in AGENTIC_METRIC_ORDER if name not in found]
    if missing:
        raise ValueError(
            "A conformant AIVSS extension vector must specify LC, CP, AP, RH and ES; "
            f"missing: {', '.join(missing)}"
        )
    return AIProfile(**{name.lower(): found[name] for name in AGENTIC_METRIC_ORDER})


def convert_legacy_vector(vector: str) -> dict[str, Any]:
    """Convert a draft eight-metric vector to the five-metric form.

    EX becomes ES. SR, PT, CA and TD are not part of the AIVSS 1.0 specification
    and are dropped; RH is set to X until reward hacking is assessed.
    """
    parts = vector.strip().split("/")
    if not parts or parts[0] != AIVSS_EXTENSION_PREFIX:
        raise ValueError(
            f"AIVSS extension vector must begin with {AIVSS_EXTENSION_PREFIX!r}"
        )
    found: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep:
            raise ValueError(f"Malformed AIVSS metric segment {part!r}")
        if key not in LEGACY_METRICS:
            raise ValueError(f"Unknown legacy AIVSS metric {key!r}")
        if key in found:
            raise ValueError(f"Duplicate AIVSS metric {key!r}")
        if value not in LEGACY_METRICS[key]:
            raise ValueError(f"Illegal value {value!r} for AIVSS metric {key!r}")
        found[key] = value
    if list(found) != list(LEGACY_METRIC_ORDER):
        raise ValueError(
            "A legacy vector must list LC, CP, AP, SR, EX, PT, CA and TD in order"
        )
    profile = AIProfile(
        lc=found["LC"], cp=found["CP"], ap=found["AP"], rh="X", es=found["EX"]
    )
    return {
        "aivss_vector": profile.to_vector(),
        "dropped": {
            "SR": found["SR"],
            "PT": found["PT"],
            "CA": found["CA"],
            "TD": found["TD"],
        },
        "note": (
            "Converted from a draft eight-metric vector: EX is now ES, SR, PT, CA and "
            "TD are not part of the AIVSS 1.0 specification and are dropped, and RH "
            "(reward hacking) is X until assessed. LC and CP keep their draft values: "
            "reassess them against Sections 6.1 and 6.2, because LC:M now needs an "
            "independent authorization check, not only a format check."
        ),
    }


_SPLIT_KEYS = set(AGENTIC_METRICS) | set(LEGACY_METRICS)


def split_ai_vector(vector: str) -> tuple[str, AIProfile | None]:
    """Parse display form containing separate CVSS and AIVSS vectors.

    Appending AIVSS metrics inside a CVSS vector is rejected because FIRST's
    Extensions Framework requires extension vectors to be listed separately.
    """
    text = vector.strip()
    if " " in text:
        cvss_vector, aivss_vector = text.split(None, 1)
        return cvss_vector, parse_aivss_vector(aivss_vector)
    for part in text.split("/"):
        key, _, _ = part.partition(":")
        if key in _SPLIT_KEYS:
            raise ValueError(
                f"AIVSS metrics must be in a separate {AIVSS_EXTENSION_PREFIX} "
                "extension vector"
            )
    return text, None


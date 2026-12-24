"""Assembles a complete AIVSS 1.0 assessment report."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import re
from typing import Any

from .ai_metrics import (
    AGENTIC_METRIC_ORDER,
    AGENTIC_METRICS,
    AGENTIC_EFFECT_CLASS_LABELS,
    AIProfile,
    EFFECT_CLASS_STATUS,
    parse_aivss_vector,
    split_ai_vector,
    validate_metric_evidence,
    validate_reassess_by,
)
from .cvss_score import score_cvss
from .lookup import AIVSS_BASIS, aivss_lookup, boundary_adjacent_aivss, cvss_nomenclature
from .decision import ExploitationEvidence, decide, normalize_cve_id
from .exploit_maturity import (
    check_exploitation_record,
    evidence_from_payload,
    apply_exploit_maturity,
    check_vector_exploit_maturity,
    resolve_exploit_maturity,
)
from .macrovector import macrovector, parse_cvss_vector
from .priority import compute_priority
from .records import (
    AssessedSystem,
    LifecycleContext,
    aggregate_lifecycle_gate,
    evaluate_lifecycle_gate,
    normalize_assessed_system,
    normalize_lifecycle,
    roll_up_reports,
)
from .taxonomy import normalize_risk_category
from .versions import (
    CALCULATOR_VERSION,
    REPORT_SCHEMA_VERSION,
    RUBRIC_VERSION,
    SPEC_VERSION,
)

VALID_ASSESSOR_KINDS = frozenset({"human", "scanner", "llm_assisted", "imported"})

UNKNOWN_EXPOSURE_SOURCE = (
    "Unknown exposure treated as internal (CISA BOD 26-04 implementation guidance)"
)


@dataclass
class Provenance:
    assessor: str | None = None
    assessor_kind: str = "human"
    tool: str | None = None
    tool_version: str | None = None
    assessed_at: str | None = None
    # A model-assigned assessment (metrics assigned by a model rather than a
    # human) must be flagged and human-confirmed before it can pass a gate.
    model_assigned: bool = False
    human_confirmed: bool = False
    human_confirmed_by: str | None = None
    human_confirmed_at: str | None = None

    def __post_init__(self) -> None:
        if self.assessor_kind not in VALID_ASSESSOR_KINDS:
            raise ValueError(
                f"assessor_kind must be one of {sorted(VALID_ASSESSOR_KINDS)}; "
                f"got {self.assessor_kind!r}"
            )
        for name in ("assessor", "tool", "tool_version", "human_confirmed_by"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{name} must be a non-empty string or omitted")
        for name in ("model_assigned", "human_confirmed"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be true or false")
        if self.assessor_kind == "llm_assisted" and not self.model_assigned:
            raise ValueError(
                "assessor_kind llm_assisted is model-assigned: set model_assigned true"
            )
        if self.human_confirmed:
            if self.human_confirmed_by is None:
                raise ValueError(
                    "human_confirmed_by is required when human_confirmed is true"
                )
            self._check_timestamp("human_confirmed_at", self.human_confirmed_at)
        elif self.human_confirmed_by is not None or self.human_confirmed_at is not None:
            raise ValueError(
                "human_confirmed_by/at must be omitted until human_confirmed is true"
            )
        if self.assessed_at is not None:
            self._check_timestamp("assessed_at", self.assessed_at)

    @staticmethod
    def _check_timestamp(name: str, value: str | None) -> None:
        if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
            r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
            value,
        ):
            raise ValueError(f"{name} must be an RFC 3339 timestamp")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{name} must be an RFC 3339 timestamp") from exc
        if parsed.tzinfo is None:
            raise ValueError(
                f"{name} must include time and UTC offset in RFC 3339 format"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessor": self.assessor,
            "assessor_kind": self.assessor_kind,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "assessed_at": self.assessed_at,
            "model_assigned": self.model_assigned,
            "human_confirmed": self.human_confirmed,
            "human_confirmed_by": self.human_confirmed_by,
            "human_confirmed_at": self.human_confirmed_at,
        }


@dataclass
class OrgContext:
    """Optional, organization-internal priority inputs. All fields are required."""

    business_criticality: str
    reach: str
    likelihood: float


@dataclass
class Assessment:
    finding_id: str
    cvss_vector: str
    asi_category: str
    title: str | None = None
    summary: str | None = None
    aivss_vector: str | None = None
    ai_profile: AIProfile | None = None
    agentic_applicability: dict[str, Any] = field(default_factory=dict)
    metric_evidence: dict[str, dict[str, Any]] = field(default_factory=dict)
    path_id: str | None = None
    # None means no exploitation evidence was recorded. An ExploitationEvidence
    # with every field false records a completed ladder (rung 4, E:U).
    evidence: ExploitationEvidence | None = None
    org_context: OrgContext | None = None
    provenance: Provenance = field(default_factory=Provenance)
    publicly_exposed: bool | None = None
    publicly_exposed_source: str | None = None
    decision_data_observed_at: str | None = None
    cve_id: str | None = None
    fceb_bod_2604_scope: bool = False
    automatable: bool | None = None
    technical_impact: str | None = None
    vulnrichment_automatable: bool | None = None
    vulnrichment_technical_impact: str | None = None
    reassess_by: str | None = None
    include_decision: bool = True
    include_priority: bool = False
    taxonomy_metadata: dict[str, Any] | None = None
    exploit_maturity_unresolved: bool = False
    # Required in every report; explicit "unknown" fields when unavailable.
    assessed_system: AssessedSystem | dict[str, Any] = field(
        default_factory=AssessedSystem.unknown
    )
    lifecycle: LifecycleContext | dict[str, Any] = field(
        default_factory=LifecycleContext
    )


def assessment_from_payload(payload: dict[str, Any]) -> Assessment:
    """Build an Assessment from an input-schema-conforming mapping."""
    org = payload.get("org_context")
    return Assessment(
        finding_id=payload["finding_id"],
        path_id=payload["path_id"],
        title=payload.get("title"),
        summary=payload.get("summary"),
        cvss_vector=payload["cvss_vector"],
        aivss_vector=payload.get("aivss_vector"),
        asi_category=payload["risk_category"],
        agentic_applicability=dict(payload["agentic_applicability"]),
        metric_evidence=dict(payload.get("metric_evidence") or {}),
        evidence=evidence_from_payload(payload),
        org_context=OrgContext(**org) if org else None,
        provenance=Provenance(**dict(payload.get("provenance", {}))),
        publicly_exposed=payload.get("publicly_exposed"),
        publicly_exposed_source=payload.get("publicly_exposed_source"),
        decision_data_observed_at=payload.get("decision_data_observed_at"),
        cve_id=payload.get("cve_id"),
        fceb_bod_2604_scope=payload.get("fceb_bod_2604_scope", False),
        automatable=payload.get("automatable"),
        technical_impact=payload.get("technical_impact"),
        vulnrichment_automatable=payload.get("vulnrichment_automatable"),
        vulnrichment_technical_impact=payload.get("vulnrichment_technical_impact"),
        reassess_by=payload.get("reassess_by"),
        include_decision=payload.get("include_decision", True),
        include_priority=payload.get("include_priority", False),
        taxonomy_metadata=(
            dict(payload["taxonomy_metadata"])
            if payload.get("taxonomy_metadata") is not None
            else None
        ),
        exploit_maturity_unresolved=payload.get("exploit_maturity_unresolved", False),
        assessed_system=payload["assessed_system"],
        lifecycle=payload.get("lifecycle") or {},
    )


def assess(a: Assessment) -> dict[str, Any]:
    """Produce a schema-conforming AIVSS 1.0 report for one exploit path.

    Conformance Level 1 requires the Agentic AI Profile (LC, CP, AP, RH, ES)
    and resolves Exploit Maturity (E) from the evidence ladder before
    cvss_score is computed. AIVSS is read from Lookup Table AIVSS (Table 12)
    and is never lower than cvss_score. When any metric is X
    (evidence_incomplete, including ES:X), x_metrics and reassess_by are
    required (Sections 6.6, 6.9, 9.1).
    """
    if not isinstance(a.finding_id, str) or not a.finding_id.strip():
        raise ValueError("finding_id is required")
    if not isinstance(a.path_id, str) or not a.path_id.strip():
        raise ValueError("path_id is required to identify one coherent exploit path")
    if a.finding_id != a.finding_id.strip() or a.path_id != a.path_id.strip():
        raise ValueError(
            "finding_id and path_id must not contain surrounding whitespace"
        )
    for name in ("title", "summary"):
        value = getattr(a, name)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ValueError(f"{name} must be a non-empty string or omitted")
    for name in (
        "fceb_bod_2604_scope",
        "include_decision",
        "include_priority",
        "exploit_maturity_unresolved",
    ):
        if type(getattr(a, name)) is not bool:
            raise ValueError(f"{name} must be true or false")
    if not isinstance(a.metric_evidence, dict):
        raise ValueError("metric_evidence must be an object")
    applicability = a.agentic_applicability
    if not isinstance(applicability, dict) or set(applicability) != {
        "model_directed_goal_pursuit",
        "action_selection_or_sequencing",
        "rationale",
        "evidence_refs",
    }:
        raise ValueError("agentic_applicability must contain the four required fields")
    for name in (
        "model_directed_goal_pursuit",
        "action_selection_or_sequencing",
    ):
        if type(applicability[name]) is not bool:
            raise ValueError(f"agentic_applicability.{name} must be true or false")
        if not applicability[name]:
            raise ValueError(
                "AIVSS is not applicable unless the assessed system performs "
                "model-directed goal pursuit and action selection or sequencing "
                "(AIVSS 1.0 Section 3.4); score the finding with CVSS v4.0 alone"
            )
    if (
        not isinstance(applicability["rationale"], str)
        or not applicability["rationale"].strip()
        or not isinstance(applicability["evidence_refs"], list)
        or not applicability["evidence_refs"]
        or any(
            not isinstance(ref, str) or not ref.strip()
            for ref in applicability["evidence_refs"]
        )
    ):
        raise ValueError(
            "agentic_applicability requires a non-empty rationale and evidence_refs"
        )
    if not isinstance(a.provenance, Provenance):
        raise ValueError("provenance must be a Provenance record")

    cvss_only, embedded = split_ai_vector(a.cvss_vector)
    profile_sources = sum(
        source is not None for source in (embedded, a.aivss_vector, a.ai_profile)
    )
    if profile_sources > 1:
        raise ValueError(
            "Provide the AIVSS profile exactly once: aivss_vector, ai_profile, "
            "or two-vector display form"
        )
    profile = (
        a.ai_profile
        if a.ai_profile is not None
        else parse_aivss_vector(a.aivss_vector)
        if a.aivss_vector is not None
        else embedded
    )
    if profile is None:
        raise ValueError(
            "Conformance Level 1 requires an Agentic AI Profile "
            "(aivss_vector or ai_profile with LC, CP, AP, RH and ES)"
        )
    assessed_system = normalize_assessed_system(a.assessed_system)
    lifecycle = normalize_lifecycle(a.lifecycle)
    validate_metric_evidence(
        profile, a.metric_evidence, assessed_system=assessed_system
    )
    if profile.evidence_incomplete:
        if a.reassess_by is None:
            raise ValueError(
                "reassess_by is required when evidence is incomplete "
                f"(x_metrics: {', '.join(profile.x_metrics)}); record every X "
                "metric and a date to re-assess (AIVSS 1.0 Sections 6.9, 9.1)"
            )
        validate_reassess_by(a.reassess_by)
    elif a.reassess_by is not None:
        validate_reassess_by(a.reassess_by)
    if a.provenance.assessed_at is None:
        raise ValueError(
            "provenance.assessed_at is required as an RFC 3339 evidence timestamp"
        )

    # (1) Resolve Exploit Maturity before severity interpolation.
    cve_id = normalize_cve_id(a.cve_id)
    check_exploitation_record(
        a.evidence, unresolved=a.exploit_maturity_unresolved, cve_id=cve_id
    )
    evidence = a.evidence if a.evidence is not None else ExploitationEvidence()
    maturity = resolve_exploit_maturity(
        evidence, unresolved=a.exploit_maturity_unresolved
    )
    check_vector_exploit_maturity(cvss_only, str(maturity["e"]))
    resolved_vector = apply_exploit_maturity(cvss_only, str(maturity["e"]))
    metrics = parse_cvss_vector(resolved_vector)
    mv = macrovector(metrics)
    cvss_score = score_cvss(resolved_vector)

    # (2)-(4) Effect Class by the ordered ladder, then the lookup tables.
    ai_class = profile.effect_class()
    uplift = profile.agentic_uplift_u()
    u_min, u_max = profile.u_range()
    lookup = aivss_lookup(cvss_score, ai_class)
    class_min, class_max = profile.effect_class_range()
    aivss_min = aivss_lookup(cvss_score, class_min)["aivss"]
    aivss_max = aivss_lookup(cvss_score, class_max)["aivss"]

    risk_category = normalize_risk_category(a.asi_category, a.taxonomy_metadata)

    report: dict[str, Any] = {
        "aivss_version": SPEC_VERSION,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "rubric_version": RUBRIC_VERSION,
        "calculator_version": CALCULATOR_VERSION,
        "specification_status": "v1",
        "finding_id": a.finding_id,
        "path_id": a.path_id,
        "risk_category": risk_category,
        "agentic_applicability": dict(applicability),
        "assessed_system": assessed_system.to_dict(),
        "lifecycle": lifecycle.to_dict(),
        "cvss": {
            "vector": resolved_vector,
            "macrovector": mv,
            "cvss_score": cvss_score,
            "exploit_maturity": {
                "e": maturity["e"],
                "rung": maturity["rung"],
                "rationale": maturity["rationale"],
                "state": maturity["state"],
                "authoritative": maturity["authoritative"],
                "epss": maturity["epss"],
                "epss_date": maturity["epss_date"],
                "input_vector": cvss_only,
                **({"source": maturity["source"]} if "source" in maturity else {}),
            },
        },
        "agentic_ai_profile": {
            "vector": profile.to_vector(),
            "metrics": {
                name: {
                    "value": getattr(profile, name.lower()),
                    "label": AGENTIC_METRICS[name][getattr(profile, name.lower())][0],
                    "evidence": dict(a.metric_evidence[name]),
                }
                for name in AGENTIC_METRIC_ORDER
            },
            "complete": profile.complete,
            "evidence_incomplete": profile.evidence_incomplete,
            "provisional_class": profile.provisional_class,
            "provisional_u": profile.provisional_u,
            "x_metrics": profile.x_metrics,
            "reassess_by": a.reassess_by,
            "agentic_effect_class": ai_class,
            "agentic_effect_class_label": AGENTIC_EFFECT_CLASS_LABELS[ai_class],
            "agentic_effect_class_status": EFFECT_CLASS_STATUS,
            "agentic_uplift_u": uplift,
            "u_min": u_min,
            "u_max": u_max,
            "agentic_effect_class_min": class_min,
            "agentic_effect_class_max": class_max,
        },
        "scores": {
            "cvss_score": cvss_score,
            "cvss_nomenclature": cvss_nomenclature(metrics),
            "cvss_band": lookup["cvss_band"],
            "agentic_effect_class": ai_class,
            "evidence_incomplete": profile.evidence_incomplete,
            "provisional_class": profile.provisional_class,
            "provisional_u": profile.provisional_u,
            "agentic_uplift_u": uplift,
            "u_min": u_min,
            "u_max": u_max,
            "boundary_adjacent_aivss": boundary_adjacent_aivss(cvss_score, ai_class),
            "aivss": lookup["aivss"],
            "aivss_min": aivss_min,
            "aivss_max": aivss_max,
            "aivss_band": lookup["aivss_band"],
            "table_cell": lookup["table_cell"],
            "rule": lookup["rule"],
            "status": "normative",
            "basis": AIVSS_BASIS,
        },
        "provenance": a.provenance.to_dict(),
    }
    report["lifecycle_gate"] = evaluate_lifecycle_gate(
        lifecycle=lifecycle,
        evidence_incomplete=profile.evidence_incomplete,
        provisional_class=profile.provisional_class,
        provisional_u=profile.provisional_u,
        model_assigned=a.provenance.model_assigned,
        human_confirmed=a.provenance.human_confirmed,
        assessed_system=assessed_system,
    )
    report["finding_roll_up"] = roll_up_reports([report])
    report["finding_aivss_max"] = report["finding_roll_up"]["finding_aivss_max"]
    if a.title is not None:
        report["title"] = a.title
    if a.summary is not None:
        report["summary"] = a.summary
    if cve_id is not None:
        report["cve_id"] = cve_id

    if a.include_decision:
        # CISA makes a best-effort exposure determination and otherwise treats
        # the asset as internal. Treating unknown exposure as exposed is an
        # organizational policy and must be supplied explicitly.
        publicly_exposed = a.publicly_exposed
        publicly_exposed_source = a.publicly_exposed_source
        if publicly_exposed is None:
            publicly_exposed = False
            publicly_exposed_source = publicly_exposed_source or UNKNOWN_EXPOSURE_SOURCE
        if a.decision_data_observed_at is None:
            raise ValueError(
                "decision_data_observed_at is required when include_decision is true"
            )
        report["decision"] = decide(
            evidence=evidence,
            publicly_exposed=publicly_exposed,
            publicly_exposed_source=publicly_exposed_source,
            decision_data_observed_at=a.decision_data_observed_at,
            agentic_effect_class=ai_class,
            automatable=a.automatable,
            technical_impact=a.technical_impact,
            cve_id=cve_id,
            fceb_bod_2604_scope=a.fceb_bod_2604_scope,
            vulnrichment_automatable=a.vulnrichment_automatable,
            vulnrichment_technical_impact=a.vulnrichment_technical_impact,
        )

    if a.include_priority:
        if a.org_context is None:
            raise ValueError("org_context is required when include_priority is true")
        report["priority"] = compute_priority(
            severity=cvss_score,
            business_criticality=a.org_context.business_criticality,
            reach=a.org_context.reach,
            likelihood=a.org_context.likelihood,
        )

    return report


def roll_up_finding(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Roll path reports up to ``finding_aivss_max`` (see records.roll_up_reports)."""
    return roll_up_reports(reports)


def assess_finding(assessments: list[Assessment]) -> dict[str, Any]:
    """Assess every exploit path of one finding and roll them up.

    Returns the finding report: ``finding_aivss_max`` and
    ``selected_path_id`` from the roll-up (largest path ``aivss_max``, ties
    by higher ``cvss_score`` then smallest ``path_id``), the aggregate
    lifecycle gate (a provisional path never passes), and the full path
    reports, each carrying the same multi-path ``finding_roll_up``.
    """
    if not assessments:
        raise ValueError("assess_finding requires at least one exploit path")
    reports = [assess(item) for item in assessments]
    roll_up = roll_up_reports(reports)
    for report in reports:
        report["finding_roll_up"] = roll_up
        report["finding_aivss_max"] = roll_up["finding_aivss_max"]
    return {
        "aivss_version": SPEC_VERSION,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "rubric_version": RUBRIC_VERSION,
        "calculator_version": CALCULATOR_VERSION,
        "specification_status": "v1",
        "finding_id": roll_up["finding_id"],
        "finding_aivss_max": roll_up["finding_aivss_max"],
        "selected_path_id": roll_up["selected_path_id"],
        "path_count": roll_up["path_count"],
        "finding_roll_up": roll_up,
        "lifecycle_gate": aggregate_lifecycle_gate(reports),
        "paths": reports,
    }

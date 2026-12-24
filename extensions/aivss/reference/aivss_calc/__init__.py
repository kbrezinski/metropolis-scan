"""AIVSS 1.0 reference calculator.

cvss_score remains independently reproducible and is displayed with the
FIRST nomenclature for the groups assessed (CVSS-B/BT/BE/BTE). AIVSS 1.0
adds a five-metric agentic profile (LC, CP, AP, RH, ES), derives an Agentic
Effect Class (A0, A1, A2, AX) and reads the AIVSS score from the published
lookup table (Table 12 of the specification).
"""

from .ai_metrics import (
    AGENTIC_EFFECT_CLASS_LABELS,
    AI_METRIC_ORDER,
    AI_METRICS,
    AIProfile,
    classify_es,
    classify_rh,
    convert_legacy_vector,
    parse_aivss_vector,
    split_ai_vector,
    validate_metric_evidence,
    validate_rh_detail,
)
from .lookup import (
    AIVSS_BASIS,
    TABLE_6,
    TABLE_12,
    aivss_lookup,
    boundary_adjacent_aivss,
    cvss_nomenclature,
)
from .assessment import (
    Assessment,
    OrgContext,
    Provenance,
    assess,
    assess_finding,
    assessment_from_payload,
    roll_up_finding,
)
from .records import (
    AssessedSystem,
    LifecycleContext,
    evaluate_lifecycle_gate,
)
from .decision import (
    BOD_2604_TABLE,
    TIMELINE_LABELS,
    ExploitationEvidence,
    bod_timeline,
    decide,
)
from .cvss_score import score_cvss, score_cvss_bte
from .macrovector import macrovector, macrovector_score, parse_cvss_vector
from .priority import compute_priority, priority_band
from .taxonomy import (
    ASI_TOP_10,
    MAESTRO_EXTENDED_ID,
    V08_CATEGORY_CROSSWALK,
    normalize_asi,
    normalize_risk_category,
)
from .exploit_maturity import apply_exploit_maturity, resolve_exploit_maturity
from .versions import CALCULATOR_VERSION, SPEC_VERSION

__version__ = CALCULATOR_VERSION

__all__ = [
    "AIProfile",
    "AIVSS_BASIS",
    "AGENTIC_EFFECT_CLASS_LABELS",
    "AI_METRICS",
    "AI_METRIC_ORDER",
    "ASI_TOP_10",
    "Assessment",
    "LifecycleContext",
    "AssessedSystem",
    "BOD_2604_TABLE",
    "ExploitationEvidence",
    "MAESTRO_EXTENDED_ID",
    "OrgContext",
    "Provenance",
    "SPEC_VERSION",
    "TABLE_6",
    "TABLE_12",
    "TIMELINE_LABELS",
    "V08_CATEGORY_CROSSWALK",
    "__version__",
    "aivss_lookup",
    "boundary_adjacent_aivss",
    "apply_exploit_maturity",
    "assess",
    "assess_finding",
    "evaluate_lifecycle_gate",
    "roll_up_finding",
    "assessment_from_payload",
    "bod_timeline",
    "classify_es",
    "classify_rh",
    "compute_priority",
    "convert_legacy_vector",
    "cvss_nomenclature",
    "decide",
    "macrovector",
    "macrovector_score",
    "normalize_asi",
    "normalize_risk_category",
    "parse_cvss_vector",
    "priority_band",
    "resolve_exploit_maturity",
    "score_cvss",
    "score_cvss_bte",
    "parse_aivss_vector",
    "split_ai_vector",
    "validate_metric_evidence",
    "validate_rh_detail",
]

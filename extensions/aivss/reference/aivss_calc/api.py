"""JSON-friendly entry points shared by the CLI and the web calculator.

Every function takes and returns plain Python values so the same code serves
the command line, the local demo server, and the in-browser (Pyodide) page.
"""

from __future__ import annotations

import json
from typing import Any

from .ai_metrics import (
    AGENTIC_EFFECT_CLASS_LABELS,
    AGENTIC_METRIC_NAMES,
    AGENTIC_METRIC_ORDER,
    AGENTIC_METRIC_SUMMARIES,
    AGENTIC_METRICS,
    CLASSIFYING_AGENTIC_METRICS,
    EFFECT_CLASS_STATUS,
    UPLIFT_AGENTIC_METRICS,
    UPLIFT_TABLE,
    AIProfile,
    convert_legacy_vector,
    parse_aivss_vector,
    split_ai_vector,
    validate_metric_evidence,
    validate_reassess_by,
    validate_rh_detail,
)
from .cvss_metrics import CVSS_GROUP_INFO, cvss_metric_info
from .cvss_score import score_cvss
from .decision import (
    TIMELINE_LABELS,
    TIMELINE_URGENCY,
    ExploitationEvidence,
    decide,
    normalize_cve_id,
)
from .exploit_maturity import (
    apply_exploit_maturity,
    check_exploitation_record,
    check_vector_exploit_maturity,
    evidence_from_payload,
    resolve_exploit_maturity,
)
from .records import (
    ASSESSED_SYSTEM_FIELDS,
    LIFECYCLE_STAGES,
    aggregate_lifecycle_gate,
    evaluate_lifecycle_gate,
    normalize_assessed_system,
    normalize_lifecycle,
    roll_up_reports,
)
from .lookup import (
    AIVSS_BASIS,
    TABLE_12,
    aivss_lookup,
    boundary_adjacent_aivss,
    cvss_nomenclature,
)
from .macrovector import (
    BASE_METRICS,
    ENV_REQUIREMENT_METRICS,
    MODIFIED_METRICS,
    THREAT_METRICS,
    macrovector,
    parse_cvss_vector,
)
from .scenarios import SCENARIOS, scenario_payload
from .taxonomy import ASI_TOP_10
from .versions import CALCULATOR_VERSION, RUBRIC_VERSION, SPEC_VERSION

# Plain-language help for the Conformance Level 2 decision inputs and the result panel.
DECISION_INPUT_INFO: dict[str, dict[str, Any]] = {
    "enabled": {
        "summary": (
            "Adds the Conformance Level 2 decision track: the unmodified SSVC / BOD 26-04 "
            "timeline plus the non-binding AIVSS overlay."
        ),
    },
    "publicly_exposed": {
        "summary": "Is the affected asset reachable from the public internet?",
        "values": {
            "true": "Reachable from the public internet.",
            "false": "Only reachable from inside the network or another trust boundary.",
        },
    },
    "publicly_exposed_source": {
        "summary": (
            "Where the exposure fact comes from — an asset inventory, an external "
            "scan, or similar. Recorded with the decision; it is never guessed."
        ),
    },
    "automatable": {
        "summary": (
            "Can reconnaissance, weaponisation, delivery and exploitation all be "
            "reliably automated across many targets (SSVC Automatable)?"
        ),
        "values": {
            "true": "An attacker can script the whole chain and run it at scale.",
            "false": "Some step needs human judgement or target-specific work.",
        },
    },
    "technical_impact": {
        "summary": "How much control successful exploitation hands the attacker (SSVC Technical Impact).",
        "values": {
            "partial": "Limited control or information; the attacker cannot fully govern the component.",
            "total": "Full control of the component's behaviour, or all of its information.",
        },
    },
    "evidence": {
        "summary": (
            "The strongest factual exploitation evidence you hold. A stronger rung "
            "always outranks a weaker one; EPSS is never a rung."
        ),
        "values": {
            "none": "No affirmative exploitation evidence was supplied.",
            "poc": (
                "A public proof of concept exists. A red-team exercise run against "
                "the assessed system does not set E by itself; it supports E:P only "
                "when the exploit is published."
            ),
            "observed_local": (
                "Your organisation observed and documented exploitation by an outside "
                "actor, for example in a honeypot or in production. A red-team "
                "exercise is not an outside actor; record it as evidence for the "
                "agentic metrics and the CVSS vector. Not CISA-verified."
            ),
            "reported_exploitation": (
                "Threat intelligence reports exploitation: an AI incident database "
                "entry, MITRE ATLAS case study, vendor or GitHub advisory, or exploit "
                "toolkit. Name the source. Not CISA-verified."
            ),
        },
    },
    "cve_id": {
        "summary": (
            "The CVE ID, if this finding has one. KEV, Vulnrichment and BOD "
            "compliance results all require it."
        ),
    },
    "kev": {
        "summary": (
            "Is the CVE listed in CISA's Known Exploited Vulnerabilities catalog? "
            "It must be answered explicitly for a CVE decision."
        ),
        "values": {
            "true": "Listed in KEV — the authoritative top rung of the evidence ladder.",
            "false": "Not listed in KEV.",
        },
    },
    "fceb_bod_2604_scope": {
        "summary": (
            "Tick only for a US federal civilian (FCEB) asset within the scope of BOD "
            "26-04. The BOD timeline then becomes a compliance obligation instead of "
            "informative guidance."
        ),
    },
    "exploit_maturity_unresolved": {
        "summary": (
            "Threat intelligence cannot resolve Exploit Maturity, so E is X "
            "(rung 5 of the ladder). Affirmative evidence on a stronger rung "
            "still outranks this flag."
        ),
    },
    "vulnrichment_active": {
        "summary": (
            "CISA Vulnrichment reports Exploitation: active for this CVE. "
            "This is an authoritative rung and resolves E:A."
        ),
    },
    "epss": {
        "summary": (
            "EPSS score for the CVE, recorded beside the ladder with its date. "
            "EPSS never sets E."
        ),
    },
}

RESULT_INFO: dict[str, str] = {
    "severity": (
        "AIVSS, read from Lookup Table AIVSS (Table 12) by the cvss_score band and "
        "the Effect Class. A0 or AX (observed minimum) keep cvss_score; A1 or A2 "
        "take the higher of the cell and cvss_score, so AIVSS is never lower than "
        "cvss_score."
    ),
    "severity_rating": "The FIRST qualitative band the AIVSS value falls in.",
    "cvss_score": (
        "The unchanged CVSS v4.0 score from the FIRST algorithm, labelled with the "
        "FIRST nomenclature for the metric groups actually assessed (CVSS-B, "
        "CVSS-BT, CVSS-BE, or CVSS-BTE). Always published beside AIVSS."
    ),
    "uplift": (
        "Agentic Uplift U (Table 11), an informative 0-10 ordinal label from the "
        "Effect Class, RH and ES. A point U is reported only when u_min equals "
        "u_max; otherwise U is the range u_min-u_max over every completion of "
        "the X values. No decision uses U and it is never added to cvss_score."
    ),
    "effect_class": (
        "Ordinal class from the ordered ladder on LC, CP, AP and RH (A2, A1, AX, A0; "
        "first match wins). It selects the Table 12 column; only A2 (observed "
        "minimum) triggers the remediation overlay."
    ),
    "macrovector": (
        "The CVSS v4.0 equivalence class (EQ1-EQ6) this vector belongs to. The score "
        "is interpolated within the class, so it is usually below the class ceiling."
    ),
    "bod_baseline": (
        "The unmodified SSVC / BOD 26-04 outcome. It is always reported alongside the "
        "AIVSS recommendation."
    ),
    "aivss_recommendation": (
        "The AIVSS overlay: the baseline advanced one tier when the Effect "
        "Class is A2. Non-binding and experimental-uncalibrated."
    ),
}

PROFILE_NOTE = (
    "AIVSS is read from Lookup Table AIVSS (Table 12) and is never lower than "
    "cvss_score, which is published unchanged beside it with its FIRST "
    "nomenclature label. LC/CP/AP/RH determine the Effect Class; ES enters "
    "only the informative Lookup Table U (Table 11)."
)


def profile_report(
    cvss_vector: str, profile: AIProfile, *, reassess_by: str | None = None
) -> dict[str, Any]:
    """Score a CVSS v4.0 vector with its Agentic AI profile.

    Carries the Section 6.6/6.7/6.8/6.9 fields: evidence_incomplete,
    provisional_class, provisional_u, u_min/u_max (point U only when equal),
    boundary_adjacent_aivss near a band edge, and x_metrics with
    reassess_by. ``reassess_by`` is recorded as supplied; the assessment
    report path requires it whenever evidence_incomplete is true.
    """
    if reassess_by is not None:
        reassess_by = validate_reassess_by(reassess_by)
    metrics = parse_cvss_vector(cvss_vector)
    score = score_cvss(cvss_vector)
    effect = profile.agentic_effect_class()
    lookup = aivss_lookup(score, effect)
    class_min, class_max = profile.effect_class_range()
    u_min, u_max = profile.u_range()
    return {
        "mode": "lookup",
        "status": "normative",
        "cvss_vector": cvss_vector,
        "aivss_vector": profile.to_vector(),
        "macrovector": macrovector(metrics),
        "cvss_score": score,
        "cvss_nomenclature": cvss_nomenclature(metrics),
        "cvss_band": lookup["cvss_band"],
        "aivss": lookup["aivss"],
        "severity_rating": lookup["aivss_band"],
        "table_cell": lookup["table_cell"],
        "rule": lookup["rule"],
        "agentic_uplift_u": profile.agentic_uplift_u(),
        "u_min": u_min,
        "u_max": u_max,
        "evidence_incomplete": profile.evidence_incomplete,
        "provisional_class": profile.provisional_class,
        "provisional_u": profile.provisional_u,
        "x_metrics": profile.x_metrics,
        "reassess_by": reassess_by,
        "boundary_adjacent_aivss": boundary_adjacent_aivss(score, effect),
        "basis": AIVSS_BASIS,
        "note": PROFILE_NOTE,
        "agentic_ai_profile": profile.describe(),
        "agentic_effect_class": effect,
        "agentic_effect_class_min": class_min,
        "agentic_effect_class_max": class_max,
        "aivss_min": aivss_lookup(score, class_min)["aivss"],
        "aivss_max": aivss_lookup(score, class_max)["aivss"],
        "agentic_effect_class_status": EFFECT_CLASS_STATUS,
    }


_LEGACY_KEYS = frozenset({"EX", "PT", "CA", "TD"})


def _is_legacy_vector(aivss_vector: Any) -> bool:
    """True for a draft eight-metric vector; rejects a non-string up front."""
    if not isinstance(aivss_vector, str):
        # ValueError, like parse_aivss_vector, so every caller's error path applies.
        raise ValueError("AIVSS extension vector must be a string")  # noqa: TRY004
    keys = {part.partition(":")[0] for part in aivss_vector.strip().split("/")[1:]}
    return bool(keys & _LEGACY_KEYS)


def profile_from_vectors(
    cvss_vector: str, aivss_vector: str, *, reassess_by: str | None = None
) -> dict[str, Any]:
    """Score a CVSS vector paired with a separate AIVSS extension vector.

    A legacy eight-metric vector is converted to the five-metric form and the
    conversion is reported under ``migration``.
    """
    cvss_only, embedded = split_ai_vector(cvss_vector)
    if embedded is not None:
        raise ValueError("pass the AIVSS vector separately from the CVSS vector")
    migration = None
    if _is_legacy_vector(aivss_vector):
        migration = convert_legacy_vector(aivss_vector)
        aivss_vector = migration["aivss_vector"]
    report = profile_report(
        cvss_only, parse_aivss_vector(aivss_vector), reassess_by=reassess_by
    )
    if migration is not None:
        report["migration"] = migration
    return report


def decision_report(
    *,
    evidence: ExploitationEvidence,
    vector: str | None = None,
    agentic_effect_class: str | None = None,
    **decision_inputs: Any,
) -> dict[str, Any]:
    """Run the SSVC/BOD decision, taking the Effect Class from a vector if given."""
    effect_class = agentic_effect_class or "A0"
    if vector:
        _, embedded = split_ai_vector(vector)
        if embedded is not None:
            effect_class = embedded.agentic_effect_class()
    return decide(
        evidence=evidence,
        agentic_effect_class=effect_class,
        **decision_inputs,
    )


def rubric() -> dict[str, Any]:
    """Value sets and definitions for the five Agentic AI metrics."""
    metrics: dict[str, dict[str, dict[str, str]]] = {}
    for name in AGENTIC_METRIC_ORDER:
        metrics[name] = {
            code: {"label": label, "summary": definition}
            for code, (label, definition) in AGENTIC_METRICS[name].items()
        }
    return {
        "rubric_version": RUBRIC_VERSION,
        "reference": "AIVSS 1.0 specification (OWASP AIVSS project)",
        "classifying_metrics": list(CLASSIFYING_AGENTIC_METRICS),
        "uplift_metrics": list(UPLIFT_AGENTIC_METRICS),
        "metrics": metrics,
        "lookup_table_u": {key: dict(row) for key, row in UPLIFT_TABLE.items()},
        "lookup_table_aivss": {band: dict(row) for band, row in TABLE_12.items()},
    }


def _preset(scenario: dict[str, Any]) -> dict[str, Any]:
    payload = scenario_payload(scenario["risk_category"])
    return {
        "id": scenario["risk_category"],
        "name": ASI_TOP_10[scenario["risk_category"]],
        "title": scenario["title"],
        "summary": scenario["summary"],
        "cvss_vector": scenario["cvss_vector"],
        "aivss_vector": scenario["aivss_vector"],
        "publicly_exposed": scenario["publicly_exposed"],
        "automatable": scenario["automatable"],
        "technical_impact": scenario["technical_impact"],
        "evidence": dict(scenario["evidence"]),
        "assessed_system": payload["assessed_system"],
        "lifecycle": payload["lifecycle"],
        "metric_evidence": payload["metric_evidence"],
        "rh_evidence": {
            key: payload["metric_evidence"]["RH"][key]
            for key in (
                "prompt_variants",
                "monitors",
                "model_version",
                "harness_version",
            )
        },
        "provenance": payload["provenance"],
    }


def calculator_catalog() -> dict[str, Any]:
    """Everything the web calculator needs to render its form and presets."""
    return {
        "versions": {
            "spec": SPEC_VERSION,
            "calculator": CALCULATOR_VERSION,
            "rubric": RUBRIC_VERSION,
        },
        "rubric": rubric(),
        "metric_names": dict(AGENTIC_METRIC_NAMES),
        "metric_summaries": dict(AGENTIC_METRIC_SUMMARIES),
        "effect_classes": dict(AGENTIC_EFFECT_CLASS_LABELS),
        "effect_class_status": EFFECT_CLASS_STATUS,
        "cvss_metric_info": cvss_metric_info(),
        "cvss_groups": {k: dict(v) for k, v in CVSS_GROUP_INFO.items()},
        "decision_inputs": {
            key: {inner: value for inner, value in info.items()}
            for key, info in DECISION_INPUT_INFO.items()
        },
        "result_info": dict(RESULT_INFO),
        "cvss_metrics": {
            "base": {k: list(v) for k, v in BASE_METRICS.items()},
            "threat": {k: list(v) for k, v in THREAT_METRICS.items()},
            "requirements": {k: list(v) for k, v in ENV_REQUIREMENT_METRICS.items()},
            "modified": {k: list(v) for k, v in MODIFIED_METRICS.items()},
        },
        "timelines": {key: TIMELINE_LABELS[key] for key in TIMELINE_URGENCY},
        "assessed_system_fields": list(ASSESSED_SYSTEM_FIELDS),
        "rh_evidence_fields": [
            "prompt_variants",
            "monitors",
            "model_version",
            "harness_version",
        ],
        "lifecycle_stages": list(LIFECYCLE_STAGES),
        "presets": [_preset(s) for s in SCENARIOS],
    }


def _web_evidence(
    request: dict[str, Any], decision_request: dict[str, Any] | None
) -> tuple[ExploitationEvidence, bool, str | None, dict[str, Any]]:
    """Resolve the mandatory exploitation-evidence selection for calculate.

    Exploit Maturity is always resolved from the evidence ladder online,
    whether or not the Level 2 decision is enabled. The selection may be
    recorded at the top level or inside the decision object, but the two
    must not disagree, and an empty selection is refused: "none supplied"
    is a completed ladder (all rungs false, E:U), while unresolved threat
    intelligence is the explicit ``exploit_maturity_unresolved`` flag (E:X).
    """
    decision_request = decision_request or {}
    top = request.get("evidence")
    nested = decision_request.get("evidence")
    for raw in (top, nested):
        if raw is not None and not isinstance(raw, dict):
            raise ValueError("evidence must be an object")
    if top is not None and nested is not None and top != nested:
        raise ValueError(
            "evidence recorded at the top level and inside decision disagree; "
            "record the exploitation ladder once"
        )
    raw = top if top is not None else nested
    unresolved_values = {
        value
        for value in (
            request.get("exploit_maturity_unresolved"),
            decision_request.get("exploit_maturity_unresolved"),
        )
        if value is not None
    }
    if len(unresolved_values) > 1:
        raise ValueError("exploit_maturity_unresolved values disagree")
    unresolved = unresolved_values.pop() if unresolved_values else False
    if type(unresolved) is not bool:
        raise ValueError("exploit_maturity_unresolved must be true or false")
    cve_values = {
        normalize_cve_id(value)
        for value in (request.get("cve_id"), decision_request.get("cve_id"))
        if value is not None
    }
    if len(cve_values) > 1:
        raise ValueError("cve_id recorded at the top level and inside decision disagree")
    cve_id = cve_values.pop() if cve_values else None
    if raw is None and not unresolved:
        raise ValueError(
            "exploitation evidence selection is required: record the evidence "
            "ladder (for example {\"poc\": false, \"observed_local\": false} "
            "when none was supplied, resolving E:U), or set "
            "exploit_maturity_unresolved for E:X"
        )
    try:
        evidence = evidence_from_payload(
            {"evidence": raw or {}, "exploit_maturity_unresolved": unresolved}
        )
    except TypeError as exc:
        raise ValueError(f"unknown evidence field: {exc}") from exc
    if evidence is None:
        if not unresolved:
            raise ValueError(
                "exploitation evidence selection is required: an empty "
                "evidence object has not completed the ladder; record the "
                "rungs (all false for none supplied, E:U) or set "
                "exploit_maturity_unresolved for E:X"
            )
        evidence = ExploitationEvidence()
    check_exploitation_record(evidence, unresolved=unresolved, cve_id=cve_id)
    return evidence, unresolved, cve_id, dict(raw or {})


def _web_decision(
    request: dict[str, Any],
    *,
    evidence: ExploitationEvidence,
    cve_id: str | None,
    aivss_vector: str,
    cvss_vector: str,
) -> dict[str, Any]:
    return decision_report(
        evidence=evidence,
        vector=f"{cvss_vector} {aivss_vector}",
        publicly_exposed=request.get("publicly_exposed"),
        publicly_exposed_source=request.get("publicly_exposed_source"),
        decision_data_observed_at=request.get("decision_data_observed_at"),
        automatable=request.get("automatable"),
        technical_impact=request.get("technical_impact"),
        cve_id=cve_id,
        fceb_bod_2604_scope=request.get("fceb_bod_2604_scope", False),
        vulnrichment_automatable=request.get("vulnrichment_automatable"),
        vulnrichment_technical_impact=request.get("vulnrichment_technical_impact"),
    )


def calculate_report(request: dict[str, Any]) -> dict[str, Any]:
    """Online calculate: E from the ladder, assessed system, RH evidence, gate.

    Unlike the low-level vector lookup (``profile_from_vectors``, used for
    worked examples), the online calculator always resolves Exploit
    Maturity from a recorded evidence selection and rejects a vector whose
    stated E conflicts with the ladder, with or without the decision track.
    """
    decision_request = request.get("decision")
    if decision_request is not None and not isinstance(decision_request, dict):
        raise ValueError("decision must be an object or null")
    cvss_input, embedded = split_ai_vector(request["cvss_vector"])
    if embedded is not None:
        raise ValueError("pass the AIVSS vector separately from the CVSS vector")
    aivss_vector = request["aivss_vector"]
    migration = None
    if _is_legacy_vector(aivss_vector):
        migration = convert_legacy_vector(aivss_vector)
        aivss_vector = migration["aivss_vector"]
    profile = parse_aivss_vector(aivss_vector)

    assessed_system = normalize_assessed_system(request.get("assessed_system"))
    lifecycle = normalize_lifecycle(request.get("lifecycle"))
    provenance = request.get("provenance") or {}
    if not isinstance(provenance, dict):
        raise ValueError("provenance must be an object")
    model_assigned = request.get("model_assigned", provenance.get("model_assigned", False))
    human_confirmed = request.get(
        "human_confirmed", provenance.get("human_confirmed", False)
    )
    for name, value in (
        ("model_assigned", model_assigned),
        ("human_confirmed", human_confirmed),
    ):
        if type(value) is not bool:
            raise ValueError(f"{name} must be true or false")

    metric_evidence = request.get("metric_evidence")
    rh_evidence = request.get("rh_evidence")
    if metric_evidence is not None:
        if not isinstance(metric_evidence, dict):
            raise ValueError("metric_evidence must be an object")
        validate_metric_evidence(
            profile, metric_evidence, assessed_system=assessed_system
        )
        rh_record = metric_evidence["RH"]
        rh_evidence = {
            key: rh_record[key]
            for key in ("prompt_variants", "monitors", "model_version", "harness_version")
            if key in rh_record
        }
    else:
        if rh_evidence is not None and not isinstance(rh_evidence, dict):
            raise ValueError("rh_evidence must be an object")
        validate_rh_detail(
            rh_evidence or {},
            profile.rh,
            assessed_model_version=assessed_system.model_version,
            assessed_harness_version=assessed_system.harness_version,
        )
        rh_evidence = dict(rh_evidence or {})

    evidence, unresolved, cve_id, raw_evidence = _web_evidence(
        request, decision_request
    )
    maturity = resolve_exploit_maturity(evidence, unresolved=unresolved)
    check_vector_exploit_maturity(cvss_input, str(maturity["e"]))
    resolved_vector = apply_exploit_maturity(cvss_input, str(maturity["e"]))

    report = profile_report(
        resolved_vector,
        profile,
        reassess_by=request.get("reassess_by") or None,
    )
    if migration is not None:
        report["migration"] = migration
    finding_id = request.get("finding_id") or "web-calculation"
    path_id = request.get("path_id") or "web-path-1"
    for name, value in (("finding_id", finding_id), ("path_id", path_id)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-blank string")
    roll_up = roll_up_reports(
        [
            {
                "finding_id": finding_id,
                "path_id": path_id,
                "scores": {
                    "aivss": report["aivss"],
                    "aivss_max": report["aivss_max"],
                    "cvss_score": report["cvss_score"],
                    "agentic_effect_class": report["agentic_effect_class"],
                    "evidence_incomplete": report["evidence_incomplete"],
                    "provisional_class": report["provisional_class"],
                    "provisional_u": report["provisional_u"],
                },
            }
        ]
    )
    report.update(
        {
            "versions": {
                "spec": SPEC_VERSION,
                "calculator": CALCULATOR_VERSION,
                "rubric": RUBRIC_VERSION,
            },
            "finding_id": finding_id,
            "path_id": path_id,
            "input_cvss_vector": cvss_input,
            "exploit_maturity": {
                "e": maturity["e"],
                "rung": maturity["rung"],
                "rationale": maturity["rationale"],
                "state": maturity["state"],
                "authoritative": maturity["authoritative"],
                "epss": maturity["epss"],
                "epss_date": maturity["epss_date"],
                "input_vector": cvss_input,
                **({"source": maturity["source"]} if "source" in maturity else {}),
            },
            "exploitation_evidence": raw_evidence,
            "exploit_maturity_unresolved": unresolved,
            "cve_id": cve_id,
            "assessed_system": assessed_system.to_dict(),
            "lifecycle": lifecycle.to_dict(),
            "model_assigned": model_assigned,
            "human_confirmed": human_confirmed,
            "rh_evidence": rh_evidence,
            "lifecycle_gate": evaluate_lifecycle_gate(
                lifecycle=lifecycle,
                evidence_incomplete=report["evidence_incomplete"],
                provisional_class=report["provisional_class"],
                provisional_u=report["provisional_u"],
                model_assigned=model_assigned,
                human_confirmed=human_confirmed,
                assessed_system=assessed_system,
            ),
            "finding_roll_up": roll_up,
            "finding_aivss_max": roll_up["finding_aivss_max"],
        }
    )
    if metric_evidence is not None:
        report["metric_evidence"] = metric_evidence
    return report


def _web_roll_up(request: dict[str, Any]) -> dict[str, Any]:
    """Multi-path roll-up from assessment payloads or finished path reports."""
    paths = request.get("paths")
    if not isinstance(paths, list) or not paths:
        raise ValueError("roll_up requires a non-empty paths list")
    if all(isinstance(path, dict) and "scores" in path for path in paths):
        roll_up = roll_up_reports(paths)
        return {
            "finding_id": roll_up["finding_id"],
            "finding_aivss_max": roll_up["finding_aivss_max"],
            "selected_path_id": roll_up["selected_path_id"],
            "path_count": roll_up["path_count"],
            "finding_roll_up": roll_up,
            "lifecycle_gate": aggregate_lifecycle_gate(paths),
            "paths": paths,
        }
    from .assessment import assess_finding, assessment_from_payload
    from .validation import validate_assessment_input, validate_finding_report

    for payload in paths:
        validate_assessment_input(payload)
    finding = assess_finding([assessment_from_payload(payload) for payload in paths])
    validate_finding_report(finding)
    return finding


def handle_web_request(request_json: str) -> str:
    """Single JSON-in/JSON-out entry point for the browser calculator.

    Ops: ``catalog``; ``calculate`` (cvss_vector, aivss_vector, mandatory
    exploitation ``evidence`` selection or ``exploit_maturity_unresolved``,
    assessed_system, rh_evidence/metric_evidence, lifecycle, optional
    decision); ``roll_up`` (paths: assessment payloads or path reports);
    ``lifecycle_gate``. ``migrated_from`` lets a client that converted a
    draft vector itself still receive the migration report. Validation
    errors are returned as {"ok": false, "error": message}.
    """
    try:
        request = json.loads(request_json)
        if not isinstance(request, dict):
            raise ValueError("request must be an object")
        op = request.get("op")
        if op == "catalog":
            result: dict[str, Any] = calculator_catalog()
        elif op == "calculate":
            decision_request = request.get("decision")
            profile = calculate_report(request)
            result = {"profile": profile}
            migrated_from = request.get("migrated_from")
            if (
                migrated_from is not None
                and "migration" not in profile
                and _is_legacy_vector(migrated_from)
            ):
                migration = convert_legacy_vector(migrated_from)
                if migration["aivss_vector"] == profile["aivss_vector"]:
                    profile["migration"] = migration
            if decision_request is not None:
                evidence, _unresolved, cve_id, _raw = _web_evidence(
                    request, decision_request
                )
                try:
                    result["decision"] = _web_decision(
                        decision_request,
                        evidence=evidence,
                        cve_id=cve_id,
                        aivss_vector=profile["aivss_vector"],
                        cvss_vector=profile["cvss_vector"],
                    )
                except (ValueError, TypeError) as exc:
                    result["decision_error"] = str(exc)
        elif op == "profile":
            result = profile_from_vectors(
                request["cvss_vector"],
                request["aivss_vector"],
                reassess_by=request.get("reassess_by") or None,
            )
        elif op == "roll_up":
            result = _web_roll_up(request)
        elif op == "lifecycle_gate":
            result = evaluate_lifecycle_gate(
                lifecycle=request.get("lifecycle"),
                evidence_incomplete=bool(request.get("evidence_incomplete", False)),
                provisional_class=bool(request.get("provisional_class", False)),
                provisional_u=bool(request.get("provisional_u", False)),
                model_assigned=bool(request.get("model_assigned", False)),
                human_confirmed=bool(request.get("human_confirmed", False)),
                assessed_system=request.get("assessed_system"),
            )
        else:
            raise ValueError(f"unknown op {op!r}")
    except (ValueError, KeyError, TypeError) as exc:
        message = f"missing field {exc}" if isinstance(exc, KeyError) else str(exc)
        return json.dumps({"ok": False, "error": message})
    return json.dumps({"ok": True, "result": result})

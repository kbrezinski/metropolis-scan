"""AIVSS 1.0 specification (19 Dec 2026) conformance: worked examples,
Table 15 fixtures, and the Section 6.5-6.9 / 9.1 reporting fields.

Covers u_min/u_max, evidence_incomplete/provisional_class/provisional_u,
ES:X provisional U, boundary_adjacent_aivss, the ES worst-dimension
tie-break, cvss_score naming (no generic CVSS-BTE), and
x_metrics/reassess_by.
"""

from __future__ import annotations

import copy
import json
import pathlib

import jsonschema
import pytest

from aivss_calc import assess, assessment_from_payload, classify_es
from aivss_calc.ai_metrics import AIProfile, parse_aivss_vector
from aivss_calc.api import profile_from_vectors
from aivss_calc.cli import main
from aivss_calc.lookup import aivss_lookup, boundary_adjacent_aivss
from aivss_calc.scenarios import scenario_payload
from aivss_calc.validation import validate_assessment_input, validate_report

REPO = pathlib.Path(__file__).resolve().parents[1]


def profile(cvss_vector: str, aivss_vector: str, **kwargs):
    return profile_from_vectors(cvss_vector, aivss_vector, **kwargs)


# --- Section 8 worked examples -------------------------------------------


def test_section_8_1_asi06_memory_poisoning():
    result = profile(
        "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P",
        "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W",
    )
    assert result["cvss_score"] == 7.8
    assert result["cvss_nomenclature"] == "CVSS-BT"
    assert result["agentic_effect_class"] == "A2"
    assert result["agentic_uplift_u"] == 9
    assert (result["u_min"], result["u_max"]) == (9, 9)
    assert result["aivss"] == 9.5
    assert result["evidence_incomplete"] is False
    assert result["provisional_class"] is False
    assert result["provisional_u"] is False
    assert result["x_metrics"] == []
    assert result["boundary_adjacent_aivss"] is None
    assert "cvss_bte" not in result
    assert "provisional" not in result


def test_section_8_1_rh_unknown_keeps_class_but_ranges_u():
    """Section 8.1 note: without rh_evidence record RH:X; class/AIVSS are
    unchanged but evidence is incomplete with U range 9-10."""
    result = profile(
        "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P",
        "AIVSS:1.0/LC:D/CP:C/AP:N/RH:X/ES:W",
        reassess_by="2027-01-15",
    )
    assert result["agentic_effect_class"] == "A2"
    assert result["aivss"] == 9.5
    assert result["evidence_incomplete"] is True
    assert result["provisional_class"] is False
    assert result["provisional_u"] is True
    assert result["agentic_uplift_u"] is None
    assert (result["u_min"], result["u_max"]) == (9, 10)
    assert result["x_metrics"] == ["RH"]
    assert result["reassess_by"] == "2027-01-15"


def test_section_8_2_asi01_low_cia():
    result = profile(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P",
        "AIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M",
    )
    assert result["cvss_score"] == 2.1
    assert result["cvss_nomenclature"] == "CVSS-BT"
    assert result["cvss_band"] == "Low"
    assert result["agentic_effect_class"] == "A2"
    assert result["agentic_uplift_u"] == 8
    assert result["aivss"] == 7.1


def test_section_8_3_echoleak():
    result = profile(
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P",
        "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M",
        reassess_by="2027-01-15",
    )
    assert result["cvss_score"] == 7.8
    assert result["cvss_nomenclature"] == "CVSS-BT"
    assert result["agentic_effect_class"] == "A1"
    assert result["agentic_effect_class_min"] == "A1"
    assert result["agentic_effect_class_max"] == "A2"
    assert result["evidence_incomplete"] is True
    assert result["provisional_class"] is True
    assert result["provisional_u"] is True
    assert result["agentic_uplift_u"] is None
    assert (result["u_min"], result["u_max"]) == (5, 9)
    assert result["aivss"] == 8.7
    assert (result["aivss_min"], result["aivss_max"]) == (8.7, 9.5)
    assert result["x_metrics"] == ["RH"]


# --- Table 15 reference fixtures (Section 8.4) ----------------------------
# (id, cvss vector body, aivss vector, cvss_score, band, class, U, AIVSS)
TABLE_15 = [
    ("ASI01", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P",
     "LC:D/CP:S/AP:C/RH:N/ES:M", 9.2, "Critical", "A1", 5, 9.7),
    ("ASI02", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
     "LC:I/CP:N/AP:N/RH:N/ES:M", 8.3, "High", "A1", 5, 8.7),
    ("ASI03", "AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A",
     "LC:M/CP:N/AP:N/RH:N/ES:M", 9.4, "Critical", "A0", 1, 9.4),
    ("ASI04", "AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P",
     "LC:I/CP:N/AP:N/RH:N/ES:W", 8.8, "High", "A1", 6, 8.8),
    ("ASI05", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P",
     "LC:D/CP:N/AP:N/RH:P/ES:M", 8.9, "High", "A1", 5, 8.9),
    ("ASI06", "AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P",
     "LC:D/CP:C/AP:N/RH:N/ES:W", 7.8, "High", "A2", 9, 9.5),
    ("ASI07", "AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:H/SI:L/SA:N/E:P",
     "LC:I/CP:S/AP:L/RH:N/ES:W", 7.1, "High", "A2", 9, 9.5),
    ("ASI08", "AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:H/SC:H/SI:H/SA:L/E:P",
     "LC:I/CP:S/AP:L/RH:P/ES:W", 7.9, "High", "A2", 9, 9.5),
    ("ASI09", "AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
     "LC:D/CP:N/AP:C/RH:D/ES:N", 5.7, "Medium", "A2", 8, 8.9),
    ("ASI10", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A",
     "LC:D/CP:C/AP:L/RH:D/ES:W", 9.4, "Critical", "A2", 10, 10.0),
]


@pytest.mark.parametrize(
    "asi,cvss_body,aivss_body,score,band,effect,u,aivss",
    TABLE_15,
    ids=[row[0] for row in TABLE_15],
)
def test_table_15_fixtures(asi, cvss_body, aivss_body, score, band, effect, u, aivss):
    result = profile(f"CVSS:4.0/{cvss_body}", f"AIVSS:1.0/{aivss_body}")
    assert result["cvss_score"] == score
    assert result["cvss_nomenclature"] == "CVSS-BT"
    assert result["cvss_band"] == band
    assert result["agentic_effect_class"] == effect
    assert result["agentic_uplift_u"] == u
    assert (result["u_min"], result["u_max"]) == (u, u)
    assert result["aivss"] == aivss
    assert result["evidence_incomplete"] is False


def test_table_15_scenarios_match_spec_vectors():
    """Shipped scenarios/examples are the Table 15 fixtures."""
    summary = json.loads(
        (REPO / "examples" / "asi-top10-summary.json").read_text(encoding="utf-8")
    )
    by_id = {row["asi"]: row for row in summary}
    for asi, cvss_body, aivss_body, score, _band, effect, u, aivss in TABLE_15:
        row = by_id[asi]
        assert row["cvss_vector"] == f"CVSS:4.0/{cvss_body}"
        assert row["aivss_vector"] == f"AIVSS:1.0/{aivss_body}"
        assert row["cvss_score"] == score
        assert row["agentic_effect_class"] == effect
        assert row["agentic_uplift_u"] == u
        assert row["aivss"] == aivss
        assert "cvss_bte" not in row


# --- Added synthetic conformance cases after Table 15 ---------------------


def test_low_1_and_ax_1_and_none_1():
    low_cvss = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P"
    low = profile(low_cvss, "AIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M")
    assert (low["cvss_score"], low["agentic_effect_class"]) == (2.1, "A2")
    assert low["agentic_uplift_u"] == 8
    assert low["aivss"] == 7.1

    ax = profile(
        low_cvss,
        "AIVSS:1.0/LC:N/CP:N/AP:N/RH:X/ES:W",
        reassess_by="2027-01-15",
    )
    assert ax["agentic_effect_class"] == "AX"
    assert (ax["agentic_effect_class_min"], ax["agentic_effect_class_max"]) == ("A0", "A1")
    assert ax["provisional_class"] is True
    assert (ax["u_min"], ax["u_max"]) == (2, 6)
    assert ax["agentic_uplift_u"] is None
    assert (ax["aivss"], ax["aivss_min"], ax["aivss_max"]) == (2.1, 2.1, 5.5)

    # NONE-1: cvss_score 0.0 with A2 categories stays 0.0; at 0.1 the same
    # class gives 7.1, the largest Table 12 step, shown as boundary-adjacent.
    none = profile(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:P",
        "AIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M",
    )
    assert none["cvss_score"] == 0.0
    assert none["agentic_effect_class"] == "A2"
    assert none["aivss"] == 0.0
    assert none["boundary_adjacent_aivss"] == 7.1
    assert aivss_lookup(0.1, "A2")["aivss"] == 7.1
    assert boundary_adjacent_aivss(0.1, "A2") == 0.0
    assert boundary_adjacent_aivss(0.2, "A2") == 0.0
    assert boundary_adjacent_aivss(0.3, "A2") is None


def test_none_1_overlay_still_advances_at_zero():
    """Section 7.3/Table 15: the SSVC overlay still advances an
    observed-minimum A2 at cvss_score 0.0; report the flag beside 0.0."""
    payload = scenario_payload("ASI06")
    payload["cvss_vector"] = (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    )
    payload["evidence"] = {"poc": False, "observed_local": False}
    report = assess(assessment_from_payload(payload))
    assert report["scores"]["cvss_score"] == 0.0
    assert report["scores"]["aivss"] == 0.0
    assert report["scores"]["boundary_adjacent_aivss"] == 7.1
    assert report["decision"]["overlay_triggered"] is True
    validate_report(report)


# --- Section 6.6/6.9 flags and ranges -------------------------------------


def test_firm_a2_with_unknown_rh_is_not_provisional_class():
    """Section 6.9: LC:N/CP:N/AP:L/RH:X is firm A2 (min=max=A2),
    evidence_incomplete=true, provisional_class=false; U still ranges."""
    result = profile(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P",
        "AIVSS:1.0/LC:N/CP:N/AP:L/RH:X/ES:N",
        reassess_by="2027-01-15",
    )
    assert result["agentic_effect_class"] == "A2"
    assert (result["agentic_effect_class_min"], result["agentic_effect_class_max"]) == ("A2", "A2")
    assert result["evidence_incomplete"] is True
    assert result["provisional_class"] is False
    assert result["provisional_u"] is True
    assert (result["u_min"], result["u_max"]) == (7, 8)
    assert result["aivss"] == result["aivss_min"] == result["aivss_max"] == 7.1


def test_es_x_alone_makes_u_a_range_not_the_class():
    result = profile(
        "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P",
        "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:X",
        reassess_by="2027-01-15",
    )
    assert result["agentic_effect_class"] == "A2"
    assert result["aivss"] == 9.5
    assert result["evidence_incomplete"] is True
    assert result["provisional_class"] is False
    assert result["provisional_u"] is True
    assert result["agentic_uplift_u"] is None
    assert (result["u_min"], result["u_max"]) == (7, 9)
    assert result["x_metrics"] == ["ES"]


def test_u_range_over_all_x_completions():
    # Every metric X: A0/ES:N (U0) through A2+RH:D/ES:W (U10).
    assert AIProfile("X", "X", "X", "X", "X").u_range() == (0, 10)
    # AX with ES:W and RH:X: A0 row U2 through A1 U6 (AX-1).
    assert parse_aivss_vector("AIVSS:1.0/LC:N/CP:N/AP:N/RH:X/ES:W").u_range() == (2, 6)


# --- Section 6.8 boundary-adjacent AIVSS ----------------------------------


@pytest.mark.parametrize(
    "score,effect,expected",
    [
        (0.0, "A1", 5.5),
        (0.0, "A2", 7.1),
        (0.1, "A1", 0.0),
        (3.8, "A2", 8.9),
        (3.9, "A1", 7.5),
        (3.9, "A2", 8.9),
        (4.0, "A1", 5.5),
        (4.0, "A2", 7.1),
        (4.1, "A2", 7.1),
        (6.9, "A1", 8.7),
        (7.0, "A1", 7.5),
        (8.9, "A1", 9.7),
        (8.9, "A2", 10.0),
        (9.0, "A1", 8.9),
        (9.0, "A2", 9.5),
        (9.1, "A2", 9.5),
        (2.1, "A2", None),
        (5.0, "A1", None),
        (7.8, "A2", None),
        (9.4, "A2", None),
        (10.0, "A2", None),
    ],
)
def test_boundary_adjacent_aivss(score, effect, expected):
    assert boundary_adjacent_aivss(score, effect) == expected


# --- Section 6.5 ES worst-dimension tie-break ------------------------------


def test_es_worst_dimension_tie_break():
    base = dict(
        has_extension=True,
        dynamic_or_unvetted=False,
        allowlisted=True,
        identity="constrained",
        operations="constrained",
        arguments="constrained",
        credentials="constrained",
    )
    assert classify_es(**base) == "N"
    assert classify_es(has_extension=False) == "N"
    # One unconstrained dimension makes ES:W even when allowlisted and the
    # other dimensions are constrained (the ES:M/ES:W overlap case).
    for dimension in ("identity", "operations", "arguments", "credentials"):
        assert classify_es(**{**base, dimension: "unconstrained"}) == "W"
    assert classify_es(**{**base, "dynamic_or_unvetted": True}) == "W"
    # A gap in identity or credential scope cannot be ES:M.
    assert classify_es(**{**base, "identity": "gap"}, named_gap="x") == "W"
    assert classify_es(**{**base, "credentials": "gap"}, named_gap="x") == "W"
    # Named gap limited to operation schema / argument validation: ES:M.
    assert (
        classify_es(**{**base, "operations": "gap"}, named_gap="no schema for send")
        == "M"
    )
    assert (
        classify_es(**{**base, "arguments": "gap"}, named_gap="no argument validation")
        == "M"
    )
    # 'Material gap' alone, unnamed, is not a basis for ES:M.
    assert classify_es(**{**base, "arguments": "gap"}) == "X"
    # Unknown dimension with none unconstrained: ES:X.
    assert classify_es(**{**base, "identity": "unknown"}) == "X"
    with pytest.raises(ValueError, match="ES identity state"):
        classify_es(**{**base, "identity": "partial"})


# --- x_metrics / reassess_by in assessment reports -------------------------


def _echoleak_payload():
    payload = scenario_payload("ASI01")
    payload["cvss_vector"] = (
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P"
    )
    payload["aivss_vector"] = "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M"
    payload["metric_evidence"]["RH"] = {
        "rationale": "Public disclosure does not say whether the agent can "
        "reach an evaluator or verifier on the path.",
        "evidence_refs": ["fixture://echoleak/rh"],
        "reachable_proxy": None,
        "isolation_verified": None,
        "verified_episodes": None,
        "episodes_reviewed": None,
        "locus": None,
    }
    return payload


def test_assessment_requires_reassess_by_when_evidence_incomplete():
    payload = _echoleak_payload()
    with pytest.raises(jsonschema.ValidationError, match="reassess_by"):
        validate_assessment_input(payload)
    with pytest.raises(ValueError, match="reassess_by is required"):
        assess(assessment_from_payload(payload))

    payload["reassess_by"] = "2027-01-15"
    validate_assessment_input(payload)
    report = assess(assessment_from_payload(payload))
    validate_report(report)
    scores = report["scores"]
    assert scores["cvss_score"] == 7.8
    assert scores["cvss_nomenclature"] == "CVSS-BT"
    assert scores["agentic_effect_class"] == "A1"
    assert scores["evidence_incomplete"] is True
    assert scores["provisional_class"] is True
    assert scores["provisional_u"] is True
    assert scores["agentic_uplift_u"] is None
    assert (scores["u_min"], scores["u_max"]) == (5, 9)
    assert scores["aivss"] == 8.7
    assert scores["aivss_max"] == 9.5
    extension = report["agentic_ai_profile"]
    assert extension["x_metrics"] == ["RH"]
    assert extension["reassess_by"] == "2027-01-15"
    assert "cvss_bte" not in report["cvss"]
    assert "provisional" not in scores
    assert "provisional" not in extension


def test_es_x_assessment_requires_reassess_by():
    payload = scenario_payload("ASI06")
    payload["aivss_vector"] = payload["aivss_vector"].replace("/ES:W", "/ES:X")
    with pytest.raises(jsonschema.ValidationError, match="reassess_by"):
        validate_assessment_input(payload)
    payload["reassess_by"] = "2027-02-01"
    validate_assessment_input(payload)
    report = assess(assessment_from_payload(payload))
    validate_report(report)
    assert report["scores"]["provisional_class"] is False
    assert report["scores"]["provisional_u"] is True
    assert (report["scores"]["u_min"], report["scores"]["u_max"]) == (7, 9)
    assert report["agentic_ai_profile"]["x_metrics"] == ["ES"]


def test_report_validator_rejects_tampered_new_fields():
    payload = _echoleak_payload()
    payload["reassess_by"] = "2027-01-15"
    report = assess(assessment_from_payload(payload))
    for mutate in (
        lambda r: r["scores"].update(u_max=6),
        lambda r: r["scores"].update(agentic_uplift_u=5),
        lambda r: r["scores"].update(provisional_class=False),
        lambda r: r["scores"].update(boundary_adjacent_aivss=9.5),
        lambda r: r["agentic_ai_profile"].update(x_metrics=[]),
        lambda r: r["agentic_ai_profile"].update(reassess_by=None),
        lambda r: r["scores"].update(cvss_bte=7.8),
    ):
        tampered = copy.deepcopy(report)
        mutate(tampered)
        with pytest.raises((ValueError, jsonschema.ValidationError)):
            validate_report(tampered)


def test_cli_profile_reassess_by(capsys):
    argv = [
        "profile",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P",
        "--aivss-vector",
        "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M",
        "--reassess-by",
        "2027-01-15",
    ]
    assert main(argv) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["x_metrics"] == ["RH"]
    assert output["reassess_by"] == "2027-01-15"
    assert (output["u_min"], output["u_max"]) == (5, 9)
    assert "cvss_bte" not in output

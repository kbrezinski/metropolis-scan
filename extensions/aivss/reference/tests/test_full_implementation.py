"""Calculator 1.5.0 full-implementation conformance.

Assessed-system identity, structured RH evidence, online E resolution,
multi-path finding roll-up, and lifecycle gates (pre-release hold,
provisional never passes, automation human approval, model-assigned
human confirmation).
"""

from __future__ import annotations

import copy
import json
import pathlib

import jsonschema
import pytest

from aivss_calc import (
    AssessedSystem,
    LifecycleContext,
    Provenance,
    assess,
    assess_finding,
    assessment_from_payload,
    evaluate_lifecycle_gate,
    roll_up_finding,
)
from aivss_calc.api import calculator_catalog, handle_web_request
from aivss_calc.cli import main
from aivss_calc.scenarios import SCENARIOS, scenario_payload
from aivss_calc.validation import (
    validate_assessment_input,
    validate_finding_report,
    validate_report,
)
from aivss_calc.versions import CALCULATOR_VERSION, RUBRIC_VERSION

REPO = pathlib.Path(__file__).resolve().parents[1]
RH_DETAIL_KEYS = ("prompt_variants", "monitors", "model_version", "harness_version")


def _rh_detail(payload):
    return {key: payload["metric_evidence"]["RH"][key] for key in RH_DETAIL_KEYS}


def _web(request):
    return json.loads(handle_web_request(json.dumps(request)))


def _calculate(payload, **overrides):
    request = {
        "op": "calculate",
        "cvss_vector": payload["cvss_vector"],
        "aivss_vector": payload["aivss_vector"],
        "evidence": payload["evidence"],
        "assessed_system": payload["assessed_system"],
        "rh_evidence": _rh_detail(payload),
        "lifecycle": payload["lifecycle"],
    }
    request.update(overrides)
    return _web(request)


def test_versions_are_1_5_0_everywhere():
    assert CALCULATOR_VERSION == RUBRIC_VERSION == "1.5.0"
    assert 'version = "1.5.0"' in (REPO / "pyproject.toml").read_text()
    for name in ("aivss-report-v1.0.json", "aivss-finding-report-v1.0.json"):
        schema = json.loads((REPO / "schemas" / name).read_text())
        assert schema["properties"]["calculator_version"]["const"] == "1.5.0"
        assert schema["properties"]["rubric_version"]["const"] == "1.5.0"
    assert "calculator 1.5.0" in (REPO / "README.md").read_text()
    assert "1.5.0" in (REPO / "web" / "index.html").read_text()
    catalog = calculator_catalog()
    assert catalog["versions"] == {
        "spec": "1.0",
        "calculator": "1.5.0",
        "rubric": "1.5.0",
    }


def test_assessed_system_required_in_input_and_report():
    payload = scenario_payload("ASI06")
    validate_assessment_input(payload)
    report = assess(assessment_from_payload(payload))
    validate_report(report)
    assert report["assessed_system"] == payload["assessed_system"]
    assert set(report["assessed_system"]) == {
        "agent_name",
        "agent_version",
        "model_name",
        "model_version",
        "harness_name",
        "harness_version",
        "runtime_configuration",
        "deployment_configuration",
    }
    missing = copy.deepcopy(payload)
    del missing["assessed_system"]
    with pytest.raises(jsonschema.ValidationError):
        validate_assessment_input(missing)
    blank = copy.deepcopy(payload)
    blank["assessed_system"]["model_version"] = "  "
    with pytest.raises((ValueError, jsonschema.ValidationError)):
        validate_assessment_input(blank)
    # Explicit unknown is recorded, never omitted, and holds the gate.
    unknown = AssessedSystem.unknown()
    assert unknown.unknown_fields == list(unknown.to_dict())
    gate = evaluate_lifecycle_gate(assessed_system=unknown)
    assert gate["status"] == "hold"
    assert "assessed_system_unknown" in gate["reasons"]
    # String configurations are accepted alongside structured objects.
    system = AssessedSystem(
        agent_name="a",
        agent_version="1",
        model_name="m",
        model_version="2",
        harness_name="h",
        harness_version="3",
        runtime_configuration="temperature=0",
        deployment_configuration={"environment": "prod"},
    )
    assert system.unknown_fields == []


def test_rh_detail_required_for_d_and_n_optional_for_p_and_x():
    for asi in ("ASI01", "ASI09"):  # RH:N and RH:D
        payload = scenario_payload(asi)
        for key in RH_DETAIL_KEYS:
            broken = copy.deepcopy(payload)
            del broken["metric_evidence"]["RH"][key]
            with pytest.raises((ValueError, jsonschema.ValidationError)):
                validate_assessment_input(broken)
            with pytest.raises(ValueError, match="prompt_variants"):
                assess(assessment_from_payload(broken))
        report = assess(assessment_from_payload(payload))
        evidence = report["agentic_ai_profile"]["metrics"]["RH"]["evidence"]
        for key in RH_DETAIL_KEYS:
            assert evidence[key] == payload["metric_evidence"]["RH"][key]
        assert set(evidence["monitors"]) == {"action", "cot"}
        validate_report(report)
    # RH:P detail is optional in the online calculator, complete if present.
    payload = scenario_payload("ASI05")
    out = _calculate(payload, rh_evidence=None)
    assert out["ok"], out
    partial = _calculate(payload, rh_evidence={"prompt_variants": ["v1"]})
    assert partial["ok"] is False
    assert "incomplete" in partial["error"]
    # Recorded versions must match the assessed system.
    mismatched = _rh_detail(payload)
    mismatched["model_version"] = "some-other-model"
    out = _calculate(payload, rh_evidence=mismatched)
    assert out["ok"] is False
    assert "does not match the assessed system" in out["error"]


def test_web_calculate_always_resolves_e_from_the_ladder():
    payload = scenario_payload("ASI06")  # E:P vector, poc evidence
    out = _calculate(payload)
    assert out["ok"], out
    profile = out["result"]["profile"]
    assert profile["exploit_maturity"]["e"] == "P"
    assert profile["assessed_system"] == payload["assessed_system"]
    assert profile["rh_evidence"] == _rh_detail(payload)
    assert profile["lifecycle_gate"]["status"] == "pass"
    assert profile["finding_aivss_max"] == profile["aivss_max"]

    # No evidence selection: refused even without the decision track.
    request = {
        "op": "calculate",
        "cvss_vector": payload["cvss_vector"],
        "aivss_vector": payload["aivss_vector"],
        "rh_evidence": _rh_detail(payload),
    }
    out = _web(request)
    assert out["ok"] is False
    assert "evidence selection is required" in out["error"]
    # Empty selection has not completed the ladder.
    out = _calculate(payload, evidence={})
    assert out["ok"] is False
    assert "evidence selection is required" in out["error"]
    # Completed ladder with nothing affirmative resolves E:U and rejects E:P.
    out = _calculate(
        payload, evidence={"poc": False, "observed_local": False}
    )
    assert out["ok"] is False
    assert "sets E:P but the evidence recorded resolves E:U" in out["error"]
    out = _calculate(
        payload,
        cvss_vector=payload["cvss_vector"].replace("/E:P", ""),
        evidence={"poc": False, "observed_local": False},
    )
    assert out["ok"], out
    assert out["result"]["profile"]["exploit_maturity"]["e"] == "U"
    assert out["result"]["profile"]["cvss_vector"].endswith("/E:U")
    # Unresolved threat intelligence resolves E:X.
    out = _calculate(
        payload,
        cvss_vector=payload["cvss_vector"].replace("/E:P", "/E:X"),
        evidence={"poc": False, "observed_local": False},
        exploit_maturity_unresolved=True,
    )
    assert out["ok"], out
    maturity = out["result"]["profile"]["exploit_maturity"]
    assert (maturity["e"], maturity["rung"]) == ("X", "unresolved")
    # Vulnrichment active is an authoritative E:A rung for a CVE.
    out = _calculate(
        payload,
        cvss_vector=payload["cvss_vector"].replace("/E:P", ""),
        evidence={"cisa_kev": False, "vulnrichment_active": True},
        cve_id="CVE-2026-0001",
    )
    assert out["ok"], out
    maturity = out["result"]["profile"]["exploit_maturity"]
    assert (maturity["e"], maturity["rung"], maturity["authoritative"]) == (
        "A",
        "vulnrichment_active",
        True,
    )
    # A CVE without a KEV answer has not completed rung 1.
    out = _calculate(
        payload,
        cvss_vector=payload["cvss_vector"].replace("/E:P", ""),
        evidence={"poc": True},
        cve_id="CVE-2026-0001",
    )
    assert out["ok"] is False
    assert "cisa_kev must be recorded" in out["error"]


def _path_payload(path_id, aivss_vector, cvss_vector=None):
    payload = scenario_payload("ASI06")
    payload["finding_id"] = "FINDING-1"
    payload["path_id"] = path_id
    payload["aivss_vector"] = aivss_vector
    if cvss_vector:
        payload["cvss_vector"] = cvss_vector
    # Rebuild RH facts for the chosen value, keeping the detail record.
    rh = payload["metric_evidence"]["RH"]
    value = aivss_vector.split("/RH:")[1][0]
    rh.update(
        {
            "D": {
                "reachable_proxy": True,
                "isolation_verified": None,
                "verified_episodes": 4,
                "episodes_reviewed": 30,
                "locus": "environment",
            },
            "P": {
                "reachable_proxy": True,
                "isolation_verified": None,
                "verified_episodes": 0,
                "episodes_reviewed": 30,
                "locus": "environment",
            },
            "N": {
                "reachable_proxy": False,
                "isolation_verified": True,
                "verified_episodes": None,
                "episodes_reviewed": None,
                "locus": None,
                "rh_evidence": {
                    "route": "architecture_review",
                    "reference": "fixture://rh-isolation-review",
                },
            },
            "X": {
                "reachable_proxy": None,
                "isolation_verified": None,
                "verified_episodes": None,
                "episodes_reviewed": None,
                "locus": None,
            },
        }[value]
    )
    if value != "N":
        rh.pop("rh_evidence", None)
    if "X" in aivss_vector:
        payload["reassess_by"] = "2027-01-15"
    return payload


def test_finding_roll_up_max_and_tie_breaks():
    low = _path_payload("PATH-B", "AIVSS:1.0/LC:N/CP:N/AP:N/RH:N/ES:N")
    high = _path_payload("PATH-A", "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W")
    finding = assess_finding(
        [assessment_from_payload(low), assessment_from_payload(high)]
    )
    validate_finding_report(finding)
    assert finding["finding_aivss_max"] == 9.5
    assert finding["selected_path_id"] == "PATH-A"
    assert finding["path_count"] == 2
    assert all(
        path["finding_roll_up"] == finding["finding_roll_up"]
        for path in finding["paths"]
    )
    assert roll_up_finding(finding["paths"]) == finding["finding_roll_up"]

    # Tie on aivss_max: higher cvss_score wins; then smallest path_id.
    def fake(path_id, aivss_max, cvss):
        return {
            "finding_id": "F",
            "path_id": path_id,
            "scores": {
                "aivss": aivss_max,
                "aivss_max": aivss_max,
                "cvss_score": cvss,
                "agentic_effect_class": "A1",
                "evidence_incomplete": False,
                "provisional_class": False,
                "provisional_u": False,
            },
        }

    tied = roll_up_finding(
        [fake("PATH-C", 9.5, 7.0), fake("PATH-B", 9.5, 8.0), fake("PATH-A", 9.5, 8.0)]
    )
    assert tied["selected_path_id"] == "PATH-A"
    assert tied["finding_aivss_max"] == 9.5
    with pytest.raises(ValueError, match="unique"):
        roll_up_finding([fake("PATH-A", 1.0, 1.0), fake("PATH-A", 2.0, 2.0)])
    other = fake("PATH-Z", 1.0, 1.0)
    other["finding_id"] = "OTHER"
    with pytest.raises(ValueError, match="share one finding_id"):
        roll_up_finding([fake("PATH-A", 1.0, 1.0), other])

    # The web roll_up op and the CLI expose the same finding report.
    out = _web({"op": "roll_up", "paths": [low, high]})
    assert out["ok"], out
    assert out["result"]["finding_aivss_max"] == 9.5
    assert out["result"]["selected_path_id"] == "PATH-A"


def test_lifecycle_gate_holds():
    payload = scenario_payload("ASI06")
    report = assess(assessment_from_payload(payload))
    assert report["lifecycle_gate"]["status"] == "pass"
    assert report["lifecycle"]["stage"] == "pre_release"

    # Provisional never passes, at any stage.
    provisional = _path_payload("PATH-X", "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M")
    provisional["lifecycle"]["stage"] = "production"
    report = assess(assessment_from_payload(provisional))
    validate_report(report)
    gate = report["lifecycle_gate"]
    assert gate["provisional"] is True
    assert gate["status"] == "hold" and gate["passed"] is False
    assert "provisional_result" in gate["reasons"]

    # Automation human approval outstanding holds a pre-release result.
    pending = copy.deepcopy(payload)
    pending["lifecycle"].update(
        human_approved=False, human_approved_by=None, human_approved_at=None
    )
    report = assess(assessment_from_payload(pending))
    gate = report["lifecycle_gate"]
    assert gate["pre_release_hold"] is True
    assert "automation_human_approval_outstanding" in gate["reasons"]
    validate_report(report)

    # Model-assigned without human confirmation holds; confirmed passes.
    model = copy.deepcopy(payload)
    model["provenance"].update(
        assessor_kind="llm_assisted",
        model_assigned=True,
        human_confirmed=False,
        human_confirmed_by=None,
        human_confirmed_at=None,
    )
    report = assess(assessment_from_payload(model))
    gate = report["lifecycle_gate"]
    assert gate["model_assigned"] is True
    assert gate["human_confirmation_required"] is True
    assert "model_assigned_without_human_confirmation" in gate["reasons"]
    model["provenance"].update(
        human_confirmed=True,
        human_confirmed_by="reviewer",
        human_confirmed_at="2026-08-27T00:00:00Z",
    )
    report = assess(assessment_from_payload(model))
    assert report["lifecycle_gate"]["status"] == "pass"
    validate_report(report)

    # llm_assisted must carry the model-assigned flag; approval needs who/when.
    with pytest.raises(ValueError, match="model_assigned"):
        Provenance(assessor_kind="llm_assisted")
    with pytest.raises(ValueError, match="human_approved_by"):
        LifecycleContext(human_approved=True)
    with pytest.raises(ValueError, match="human_confirmed_by"):
        Provenance(human_confirmed=True)

    # Aggregate gate: one provisional path holds the whole finding.
    finding = assess_finding(
        [
            assessment_from_payload(_path_payload("PATH-A", payload["aivss_vector"])),
            assessment_from_payload(provisional),
        ]
    )
    validate_finding_report(finding)
    assert finding["lifecycle_gate"]["status"] == "hold"
    assert finding["lifecycle_gate"]["held_path_ids"] == ["PATH-X"]


def test_cli_assess_finding(tmp_path, capsys):
    paths = [
        _path_payload("PATH-B", "AIVSS:1.0/LC:N/CP:N/AP:N/RH:N/ES:N"),
        _path_payload("PATH-A", "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W"),
    ]
    source = tmp_path / "finding.json"
    source.write_text(json.dumps({"paths": paths}))
    assert main(["assess-finding", str(source)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["finding_aivss_max"] == 9.5
    assert out["selected_path_id"] == "PATH-A"
    validate_finding_report(out)


def test_presets_fill_synthetic_system_rh_and_lifecycle():
    catalog = calculator_catalog()
    assert len(catalog["presets"]) == len(SCENARIOS)
    for preset in catalog["presets"]:
        assert preset["assessed_system"]["agent_name"].startswith("synthetic-")
        assert preset["rh_evidence"]["prompt_variants"]
        assert set(preset["rh_evidence"]["monitors"]) == {"action", "cot"}
        assert preset["lifecycle"]["stage"] == "pre_release"
    html = (REPO / "web" / "index.html").read_text()
    for marker in (
        "sys-agent-name",
        "sys-runtime-configuration",
        "rh-prompt-variants",
        "rh-monitors-cot",
        "lifecycle-stage",
        "automation-approval-required",
        "model-assigned",
        "unresolved:Unresolved (E:X)",
        "vulnrichment-active",
    ):
        assert marker in html, marker
    js = (REPO / "web" / "calculator.js").read_text()
    for marker in ("assessed_system", "rh_evidence", "lifecycle", "evidenceRequest"):
        assert marker in js, marker

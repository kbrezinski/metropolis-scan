"""Assessed-system identity, lifecycle gates, and finding roll-up records.

These records implement the reporting and lifecycle parts of AIVSS 1.0 that
sit beside the score itself: which agent/model/harness/runtime was assessed,
whether a (possibly provisional or model-assigned) result may pass a release
gate, and how several exploit paths roll up to one finding value.
"""

from __future__ import annotations

import copy
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

UNKNOWN = "unknown"

ASSESSED_SYSTEM_FIELDS = (
    "agent_name",
    "agent_version",
    "model_name",
    "model_version",
    "harness_name",
    "harness_version",
    "runtime_configuration",
    "deployment_configuration",
)
_IDENTITY_FIELDS = ASSESSED_SYSTEM_FIELDS[:6]
_CONFIGURATION_FIELDS = ASSESSED_SYSTEM_FIELDS[6:]

LIFECYCLE_STAGES = ("pre_release", "production", "post_release")


def _check_timestamp(name: str, value: Any) -> None:
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
        value,
    ):
        raise ValueError(f"{name} must be an RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{name} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{name} must include time and UTC offset")


def _check_json_value(name: str, value: Any) -> None:
    """Configurations must be JSON-shaped so reports stay reproducible."""
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{name} must contain only finite JSON values")
        return
    if isinstance(value, str):
        if not value.strip():
            raise ValueError(f"{name} must not contain blank strings")
        return
    if isinstance(value, list):
        if not value:
            raise ValueError(f"{name} must not contain empty arrays")
        for item in value:
            _check_json_value(name, item)
        return
    if isinstance(value, dict):
        if not value:
            raise ValueError(f"{name} must not contain empty objects")
        for key, item in value.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError(f"{name} keys must be non-blank strings")
            _check_json_value(name, item)
        return
    raise ValueError(f"{name} must be a JSON value")


def _normalize_configuration(name: str, value: Any) -> Any:
    if isinstance(value, str):
        if not value.strip():
            raise ValueError(f"assessed_system.{name} must be a non-blank string or object")
        return value.strip()
    if isinstance(value, dict):
        if not value:
            raise ValueError(f"assessed_system.{name} must not be an empty object")
        _check_json_value(f"assessed_system.{name}", value)
        return copy.deepcopy(value)
    raise ValueError(f"assessed_system.{name} must be a non-blank string or object")


@dataclass
class AssessedSystem:
    """Identity of the assessed agent, model, harness, and configuration.

    Every field is required in a report.  When a value genuinely is not
    available the assessor records the explicit string ``"unknown"`` rather
    than omitting the field, so a reader can tell "not recorded" apart from
    "not applicable".  Runtime and deployment configuration may be a
    structured object (preferred) or a non-blank string.
    """

    agent_name: str = UNKNOWN
    agent_version: str = UNKNOWN
    model_name: str = UNKNOWN
    model_version: str = UNKNOWN
    harness_name: str = UNKNOWN
    harness_version: str = UNKNOWN
    runtime_configuration: Any = UNKNOWN
    deployment_configuration: Any = UNKNOWN

    def __post_init__(self) -> None:
        for name in _IDENTITY_FIELDS:
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"assessed_system.{name} must be a non-blank string "
                    f"(use {UNKNOWN!r} when it is not available)"
                )
            setattr(self, name, value.strip())
        for name in _CONFIGURATION_FIELDS:
            setattr(self, name, _normalize_configuration(name, getattr(self, name)))

    @classmethod
    def unknown(cls) -> AssessedSystem:
        return cls()

    @classmethod
    def from_dict(cls, data: Any) -> AssessedSystem:
        if isinstance(data, cls):
            return data
        if not isinstance(data, dict):
            raise ValueError("assessed_system must be an object")  # noqa: TRY004
        missing = [name for name in ASSESSED_SYSTEM_FIELDS if name not in data]
        if missing:
            raise ValueError(
                "assessed_system is missing required fields: " + ", ".join(missing)
            )
        extras = sorted(set(data) - set(ASSESSED_SYSTEM_FIELDS))
        if extras:
            raise ValueError(f"assessed_system has unknown fields: {extras}")
        return cls(**{name: data[name] for name in ASSESSED_SYSTEM_FIELDS})

    @property
    def unknown_fields(self) -> list[str]:
        return [
            name
            for name in ASSESSED_SYSTEM_FIELDS
            if isinstance(getattr(self, name), str)
            and getattr(self, name).lower() == UNKNOWN
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            name: copy.deepcopy(getattr(self, name))
            for name in ASSESSED_SYSTEM_FIELDS
        }


def normalize_assessed_system(value: Any) -> AssessedSystem:
    """Accept an AssessedSystem or mapping; None means explicit unknown."""
    if value is None:
        return AssessedSystem.unknown()
    return AssessedSystem.from_dict(value)


@dataclass
class LifecycleContext:
    """Lifecycle stage and human-approval state for gate evaluation."""

    stage: str = "pre_release"
    automation_human_approval_required: bool = False
    human_approved: bool = False
    human_approved_by: str | None = None
    human_approved_at: str | None = None

    def __post_init__(self) -> None:
        if self.stage not in LIFECYCLE_STAGES:
            raise ValueError(
                f"lifecycle.stage must be one of {list(LIFECYCLE_STAGES)}; "
                f"got {self.stage!r}"
            )
        for name in ("automation_human_approval_required", "human_approved"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"lifecycle.{name} must be true or false")
        if self.human_approved:
            if not isinstance(self.human_approved_by, str) or not self.human_approved_by.strip():
                raise ValueError(
                    "lifecycle.human_approved_by is required when human_approved is true"
                )
            self.human_approved_by = self.human_approved_by.strip()
            _check_timestamp("lifecycle.human_approved_at", self.human_approved_at)
        elif self.human_approved_by is not None or self.human_approved_at is not None:
            raise ValueError(
                "lifecycle.human_approved_by/at must be omitted until human_approved is true"
            )

    @property
    def human_approval_required(self) -> bool:
        return self.automation_human_approval_required

    @classmethod
    def from_dict(cls, data: Any) -> LifecycleContext:
        if isinstance(data, cls):
            return data
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise ValueError("lifecycle must be an object")  # noqa: TRY004
        data = dict(data)
        # Accept the shorter alias on input; reports always use the long name.
        if "human_approval_required" in data:
            alias = data.pop("human_approval_required")
            if (
                "automation_human_approval_required" in data
                and data["automation_human_approval_required"] != alias
            ):
                raise ValueError(
                    "lifecycle human_approval_required and "
                    "automation_human_approval_required disagree"
                )
            data["automation_human_approval_required"] = alias
        allowed = {
            "stage",
            "automation_human_approval_required",
            "human_approved",
            "human_approved_by",
            "human_approved_at",
        }
        extras = sorted(set(data) - allowed)
        if extras:
            raise ValueError(f"lifecycle has unknown fields: {extras}")
        return cls(**data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "automation_human_approval_required": self.automation_human_approval_required,
            "human_approved": self.human_approved,
            "human_approved_by": self.human_approved_by,
            "human_approved_at": self.human_approved_at,
        }


def normalize_lifecycle(value: Any) -> LifecycleContext:
    return LifecycleContext.from_dict(value)


def evaluate_lifecycle_gate(
    *,
    lifecycle: LifecycleContext | dict[str, Any] | None = None,
    evidence_incomplete: bool = False,
    provisional_class: bool = False,
    provisional_u: bool = False,
    model_assigned: bool = False,
    human_confirmed: bool = False,
    assessed_system: AssessedSystem | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate the lifecycle gate for one assessed exploit path.

    A provisional result never passes.  A pre-release result is held while
    evidence is incomplete, while a model-assigned assessment lacks human
    confirmation, while required automation human approval is outstanding,
    or while the assessed-system identity is explicitly unknown.
    """
    context = normalize_lifecycle(lifecycle)
    system = normalize_assessed_system(assessed_system)
    provisional = bool(provisional_class or provisional_u)
    human_confirmation_required = bool(model_assigned)
    reasons: list[str] = []
    actions: list[str] = []
    if provisional:
        reasons.append("provisional_result")
        actions.append(
            "Complete the missing evidence; a provisional result must not be "
            "the sole basis for accepting risk or approving a release."
        )
    if evidence_incomplete and not provisional:
        reasons.append("evidence_incomplete")
        actions.append("Complete the missing evidence before release approval.")
    if human_confirmation_required and not human_confirmed:
        reasons.append("model_assigned_without_human_confirmation")
        actions.append("Obtain human confirmation of the model-assigned assessment.")
    if context.automation_human_approval_required and not context.human_approved:
        reasons.append("automation_human_approval_outstanding")
        actions.append("Obtain the required human approval for the automation.")
    unknown_fields = system.unknown_fields
    if unknown_fields:
        reasons.append("assessed_system_unknown")
        actions.append(
            "Record the assessed agent, model, harness, and configuration "
            f"(unknown: {', '.join(unknown_fields)})."
        )
    passed = not reasons
    return {
        "stage": context.stage,
        "status": "pass" if passed else "hold",
        "passed": passed,
        "release_hold": not passed,
        "pre_release_hold": context.stage == "pre_release" and not passed,
        "evidence_incomplete": bool(evidence_incomplete),
        "provisional": provisional,
        "provisional_class": bool(provisional_class),
        "provisional_u": bool(provisional_u),
        "model_assigned": bool(model_assigned),
        "human_confirmation_required": human_confirmation_required,
        "human_confirmed": bool(human_confirmed),
        "automation_human_approval_required": context.automation_human_approval_required,
        "human_approval_required": context.automation_human_approval_required,
        "human_approved": context.human_approved,
        "human_approved_by": context.human_approved_by,
        "human_approved_at": context.human_approved_at,
        "assessed_system_unknown_fields": unknown_fields,
        "reasons": reasons,
        "required_actions": actions,
    }


def _path_summary(report: dict[str, Any]) -> dict[str, Any]:
    scores = report["scores"]
    return {
        "path_id": report["path_id"],
        "aivss": scores["aivss"],
        "aivss_max": scores["aivss_max"],
        "cvss_score": scores["cvss_score"],
        "agentic_effect_class": scores["agentic_effect_class"],
        "evidence_incomplete": scores["evidence_incomplete"],
        "provisional_class": scores["provisional_class"],
        "provisional_u": scores["provisional_u"],
    }


def roll_up_reports(reports: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Roll several exploit-path reports up to one finding value.

    ``finding_aivss_max`` is the largest path ``aivss_max`` (the provisional
    upper bound, so an incomplete path is never understated).  Ties break by
    higher ``cvss_score``, then by the lexicographically smallest ``path_id``
    so the selected path is deterministic.
    """
    paths = list(reports)
    if not paths:
        raise ValueError("finding roll-up requires at least one exploit path")
    finding_ids = {report.get("finding_id") for report in paths}
    if len(finding_ids) != 1 or None in finding_ids:
        raise ValueError("finding roll-up paths must share one finding_id")
    path_ids = [report.get("path_id") for report in paths]
    if any(not isinstance(path_id, str) or not path_id.strip() for path_id in path_ids):
        raise ValueError("finding roll-up paths must each carry a path_id")
    if len(set(path_ids)) != len(path_ids):
        raise ValueError("finding roll-up path_id values must be unique")
    summaries = [_path_summary(report) for report in paths]
    selected = min(
        summaries,
        key=lambda item: (-item["aivss_max"], -item["cvss_score"], item["path_id"]),
    )
    return {
        "finding_id": paths[0]["finding_id"],
        "finding_aivss_max": selected["aivss_max"],
        "selected_path_id": selected["path_id"],
        "selected_aivss": selected["aivss"],
        "selected_aivss_max": selected["aivss_max"],
        "selected_cvss_score": selected["cvss_score"],
        "path_count": len(summaries),
        "tie_break": "aivss_max desc, cvss_score desc, path_id asc",
        "paths": sorted(summaries, key=lambda item: item["path_id"]),
    }


def aggregate_lifecycle_gate(reports: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """A finding passes its gate only when every path passes."""
    paths = list(reports)
    if not paths:
        raise ValueError("lifecycle gate requires at least one exploit path")
    gates = [report["lifecycle_gate"] for report in paths]
    reasons = sorted({reason for gate in gates for reason in gate["reasons"]})
    actions: list[str] = []
    for gate in gates:
        for action in gate["required_actions"]:
            if action not in actions:
                actions.append(action)
    passed = all(gate["passed"] for gate in gates)
    stages = sorted({gate["stage"] for gate in gates})
    return {
        "stage": stages[0] if len(stages) == 1 else "mixed",
        "status": "pass" if passed else "hold",
        "passed": passed,
        "release_hold": not passed,
        "pre_release_hold": any(gate["pre_release_hold"] for gate in gates),
        "provisional": any(gate["provisional"] for gate in gates),
        "evidence_incomplete": any(gate["evidence_incomplete"] for gate in gates),
        "model_assigned": any(gate["model_assigned"] for gate in gates),
        "human_confirmation_required": any(
            gate["human_confirmation_required"] for gate in gates
        ),
        "human_confirmed": all(
            gate["human_confirmed"] or not gate["human_confirmation_required"]
            for gate in gates
        ),
        "automation_human_approval_required": any(
            gate["automation_human_approval_required"] for gate in gates
        ),
        "human_approval_required": any(gate["human_approval_required"] for gate in gates),
        "human_approved": all(
            gate["human_approved"] or not gate["human_approval_required"]
            for gate in gates
        ),
        "path_count": len(gates),
        "held_path_ids": [
            report["path_id"]
            for report, gate in zip(paths, gates)
            if not gate["passed"]
        ],
        "reasons": reasons,
        "required_actions": actions,
    }

"""Lookup Table AIVSS (AIVSS 1.0 specification, Section 6.8, Table 12).

AIVSS is read from a published table keyed by the FIRST qualitative band of
cvss_score and the Agentic Effect Class. No arithmetic is performed:

* A0 and AX (observed minimum): AIVSS equals cvss_score unchanged.
* A1 and A2: AIVSS is the higher of the band's cell value and cvss_score.

AIVSS is therefore never lower than cvss_score. That floor is an AIVSS design
choice, not a FIRST requirement. The CVSS v4.0 Extensions Framework (User
Guide, Section 3.11) requires that existing metric definitions are preserved
and that an extension that changes the score stays within 0.0 to 10.0.

The report field is named ``cvss_score``; CVSS-BTE is not its generic name.
Display the value with the FIRST nomenclature for the metric groups actually
assessed (CVSS-B, CVSS-BT, CVSS-BE, or CVSS-BTE) — see
:func:`cvss_nomenclature`.
"""

from __future__ import annotations

from typing import Any

from .cvss_score import severity_rating
from .macrovector import ENV_REQUIREMENT_METRICS, MODIFIED_METRICS

TABLE_12: dict[str, dict[str, float]] = {
    "None": {"A1": 0.0, "A2": 0.0},
    "Low": {"A1": 5.5, "A2": 7.1},
    "Medium": {"A1": 7.5, "A2": 8.9},
    "High": {"A1": 8.7, "A2": 9.5},
    "Critical": {"A1": 9.7, "A2": 10.0},
}

# Deprecated alias: Table 12 was Table 6 in earlier calculator drafts.
TABLE_6 = TABLE_12

AIVSS_BASIS = (
    "Lookup Table AIVSS (Table 12): A0 or AX (observed minimum) keep cvss_score "
    "unchanged; A1 or A2 take the higher of the band cell and cvss_score. "
    "AIVSS is never lower than cvss_score."
)


def aivss_lookup(cvss_score: float, effect_class: str) -> dict[str, Any]:
    """Return AIVSS for a cvss_score and Agentic Effect Class."""
    if isinstance(cvss_score, bool) or not isinstance(cvss_score, (int, float)):
        raise TypeError("cvss_score must be a number")
    if effect_class not in ("A0", "A1", "A2", "AX"):
        raise ValueError("effect_class must be A0, A1, A2, or AX")
    band = severity_rating(float(cvss_score))
    if effect_class in ("A0", "AX"):
        cell = None
        value = float(cvss_score)
        rule = "cvss_score_unchanged"
    else:
        cell = TABLE_12[band][effect_class]
        value = max(float(cvss_score), cell)
        rule = "cell" if cell >= cvss_score else "cvss_score_floor"
    return {
        "aivss": value,
        "aivss_band": severity_rating(value),
        "cvss_band": band,
        "table_cell": cell,
        "rule": rule,
    }


# Band edges as (highest tenth below the edge, lowest tenth above it):
# None|Low, Low|Medium, Medium|High, High|Critical.
_BAND_EDGES_TENTHS = ((0, 1), (39, 40), (69, 70), (89, 90))


def boundary_adjacent_aivss(cvss_score: float, effect_class: str) -> float | None:
    """AIVSS across the nearest band edge, when cvss_score is near one.

    Section 6.8: when cvss_score is within 0.2 of a band edge (0.0,
    3.9/4.0, 6.9/7.0, 8.9/9.0), also publish ``boundary_adjacent_aivss``
    from the adjacent band cell for the same Effect Class. The value is the
    AIVSS the same class would receive at the nearest score across the edge
    (for example 7.1 for an A2 finding at cvss_score 0.0, and 0.0 for an A2
    finding at 0.1 or 0.2 — the largest step in Table 12). AX is read at its
    observed minimum (A0). Returns None when cvss_score is not within 0.2
    of an edge.
    """
    if isinstance(cvss_score, bool) or not isinstance(cvss_score, (int, float)):
        raise TypeError("cvss_score must be a number")
    if effect_class not in ("A0", "A1", "A2", "AX"):
        raise ValueError("effect_class must be A0, A1, A2, or AX")
    severity_rating(float(cvss_score))  # range check
    tenths = round(float(cvss_score) * 10)
    for below, above in _BAND_EDGES_TENTHS:
        # Within 0.2 of the edge: at most two tenths on either side of the
        # scores that straddle it (0.0-0.2, 3.8-4.1, 6.8-7.1, 8.8-9.1).
        if below - 1 <= tenths <= above + 1:
            adjacent_tenths = above if tenths <= below else below
            cls = "A0" if effect_class == "AX" else effect_class
            return aivss_lookup(adjacent_tenths / 10, cls)["aivss"]
    return None


def cvss_nomenclature(metrics: dict[str, str]) -> str:
    """FIRST nomenclature for the metric groups actually assessed.

    CVSS-B for Base only, CVSS-BT for Base and Threat, CVSS-BE for Base and
    Environmental, CVSS-BTE only when Base, Threat, and Environmental are
    all assessed. Environmental metrics left Not Defined (X) do not make
    the displayed score CVSS-BTE.
    """
    threat = metrics.get("E", "X") != "X"
    env_keys = set(ENV_REQUIREMENT_METRICS) | set(MODIFIED_METRICS)
    environmental = any(metrics.get(key, "X") != "X" for key in env_keys)
    if threat and environmental:
        return "CVSS-BTE"
    if threat:
        return "CVSS-BT"
    if environmental:
        return "CVSS-BE"
    return "CVSS-B"

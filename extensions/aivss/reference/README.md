# OWASP AIVSS 1.0 reference calculator (source)

This directory is the source for the OWASP AIVSS 1.0 reference calculator
published at https://aivss.owasp.org/calculator/. Calculator 1.5.0,
rubric 1.5.0. The specification document is the single source of truth;
this README records the calculator architecture and use, and the code
implements the specification in full.

## Architecture

One Python package, `aivss_calc`, is the only scoring implementation. The
command line, the local demo server, and the browser page all run it, so
results cannot drift between surfaces:

- `ai_metrics.py` — the five Agentic AI metrics (LC, CP, AP, RH, ES), the
  ordered Effect Class ladder (A2, A1, AX, A0), Lookup Table U (Table 11),
  X-metric handling (`evidence_incomplete`, `provisional_class`,
  `provisional_u`, `u_min`/`u_max`, `x_metrics`, `reassess_by`), ES
  worst-dimension classification (`classify_es`), and metric-evidence
  validation, including the structured RH evidence record.
- `exploit_maturity.py` + `decision.py` — the Section 7.1 exploitation
  evidence ladder (CISA KEV, Vulnrichment active, reported exploitation,
  observed locally, public proof of concept, completed ladder with none
  supplied, unresolved) that resolves CVSS Exploit Maturity (E) before
  scoring, and the Conformance Level 2 SSVC / BOD 26-04 decision with the
  non-binding A2 overlay. EPSS is recorded beside the ladder and never
  sets E.
- `assessment.py` — assembles one exploit-path report (`assess`), the
  multi-path finding report (`assess_finding`), and provenance, including
  the `model_assigned` flag and human-confirmation fields.
- `records.py` — the assessed-system identity record (agent, model,
  harness, runtime and deployment configuration), the lifecycle context
  and gate evaluation, and the finding roll-up.
- `validation.py` — JSON Schema plus cross-field semantic validation for
  assessment inputs, path reports, and finding reports.
- `api.py` — JSON entry points shared by the CLI and the browser:
  `catalog`, `calculate`, `profile` (vector lookup for worked examples),
  `roll_up`, and `lifecycle_gate`.
- `scenarios.py` — the ten OWASP ASI reference scenarios (Table 15
  fixtures) with synthetic assessed-system, RH-evidence, lifecycle, and
  provenance records. The shipped examples in `examples/` are generated
  from this catalog.
- `web/` — the browser form. `web/engine.js` loads the same `aivss_calc`
  package as a zip (`py/aivss_calc.zip`, built by `web_bundle.py`) into
  Pyodide and calls `handle_web_request`; `web/calculator.js` owns form
  state, presets, share-link URL parameters, and result rendering. All
  scoring stays in Python.
- `schemas/` — `aivss-assessment-input-v1.0.json`,
  `aivss-report-v1.0.json`, and `aivss-finding-report-v1.0.json`.
- `scripts/build_static_site.py` — builds the published static site
  (page, example data, Python bundle) into an output directory; the
  result replaces `../calculator`.

## How to use

Install and test:

```bash
pip install -e .
PYTHONPATH=. python3 -m pytest -q
```

Score one finding from a JSON assessment input (see
`examples/asi06-example.json` for the full input shape) and print the
Section 9.1 report:

```bash
aivss-calc assess examples/asi06-example.json
```

Score every exploit path of one finding and roll them up. The input is a
JSON list of assessment inputs, or an object with a `paths` list:

```bash
aivss-calc assess-finding finding.json
```

Other commands: `profile` (vector lookup; add evidence flags such as
`--poc`, `--kev`, or `--exploit-maturity-unresolved` to resolve E from
the ladder), `decide` (SSVC / BOD 26-04 decision), `rubric`, `taxonomy`,
`migrate-vector`, `priority`, `verify`, and `demo` (local dashboard
server). The browser calculator at the published URL offers the same
calculation with presets and share links; share links carry the vectors,
evidence selection, assessed system, RH evidence, and lifecycle inputs.

Rebuild the published site from this directory:

```bash
PYTHONPATH=. python3 scripts/build_static_site.py _site /calculator/
rm -rf _site/assets _site/slides.html
```

Then replace `../calculator` with the contents of `_site`. Regenerate the
examples with `PYTHONPATH=. python3 examples/generate_asi_examples.py`.

## Specification conformance (calculator 1.5.0)

The calculator implements the AIVSS 1.0 (19 Dec 2026) specification in
full:

- Reports carry the Section 9.1 fields: `cvss_score` with
  `cvss_nomenclature` (CVSS-B/BT/BE/BTE for the groups assessed;
  CVSS-BTE is not the generic name), `evidence_incomplete`,
  `provisional_class`, `provisional_u`, `u_min`/`u_max` (point U only
  when equal, including the ES:X range), `boundary_adjacent_aivss`
  within 0.2 of a band edge, and `x_metrics` with `reassess_by`
  (required whenever evidence is incomplete). ES classification follows
  the Section 6.5 worst-dimension tie-break (`classify_es`). The shipped
  ASI scenarios are the Table 15 reference fixtures.
- Every report carries a required `assessed_system` object:
  `agent_name`, `agent_version`, `model_name`, `model_version`,
  `harness_name`, `harness_version`, `runtime_configuration`, and
  `deployment_configuration` (structured object or string). A value that
  is not available is recorded as the explicit string `unknown`, never
  omitted. The input schema, Assessment API, examples, and web form
  (including share links and JSON output) all carry the same fields;
  presets fill synthetic values.
- RH evidence is a structured record in `metric_evidence.RH`:
  `prompt_variants`, `monitors` with `action` and `cot` lists,
  `model_version`, and `harness_version`, beside the classification
  facts and, for RH:N, the `rh_evidence` route record. The record is
  required for RH:D and RH:N and optional for RH:P and RH:X (complete
  whenever present), in the schemas, validation, examples, and web form.
  Recorded model and harness versions must match the assessed system.
- Exploit Maturity is always resolved from the evidence ladder before
  scoring, in assessments and in the online calculator, with or without
  the remediation timeline. The online calculator requires an evidence
  selection: none supplied is a completed ladder (E:U), unresolved
  threat intelligence is `exploit_maturity_unresolved` (E:X), and KEV,
  Vulnrichment active, reported exploitation, observed exploitation,
  and public proof of concept resolve E:A or E:P by rung. A vector whose
  stated E conflicts with the ladder is rejected.
- Several exploit paths roll up to one finding: `finding_aivss_max` is
  the largest path `aivss_max`, ties break by higher `cvss_score` then
  smallest `path_id`, and the selected path is named. Available as
  `assess_finding` / `roll_up_finding`, the `assess-finding` CLI
  command, the web `roll_up` op, and the finding-report schema. Each
  path report also carries its `finding_roll_up` and
  `finding_aivss_max`.
- Every report carries a `lifecycle` context and an evaluated
  `lifecycle_gate`. A provisional result never passes. A pre-release
  result is held (`pre_release_hold`) while evidence is incomplete, a
  model-assigned assessment (`provenance.model_assigned`) lacks human
  confirmation (`human_confirmed`, `human_confirmed_by`,
  `human_confirmed_at`), required automation human approval
  (`automation_human_approval_required`, `human_approved`,
  `human_approved_by`, `human_approved_at`) is outstanding, or the
  assessed-system identity is unknown. A finding passes only when every
  path passes.

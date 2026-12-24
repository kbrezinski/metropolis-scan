import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { FindingEvidenceView } from "./finding-evidence-view.tsx";

const finding = {
  id: "1", vulnclass: "configuration", severity: "medium", status: "pending",
  summary: "fixture", evidence: "Configuration reviewed", ts: "2026-12-22T12:00:00Z",
};

test("renders recorded activity and AIVSS review status with escaped source text", () => {
  const html = renderToStaticMarkup(React.createElement(FindingEvidenceView, { finding: {
    ...finding,
    activity_evidence: [{ activity_id: 17, kind: "tool_output", quote: "<script>alert(1)</script>",
      tool: "metropolis_aivss_assess", worker: "worker", source_created_at: finding.ts,
      source_sha256: "a".repeat(64), status: "source_matched",
      calculator_record: { finding_id: "fixture", path_id: "fixture-1", cvss_score: 7.8,
        aivss: 9.5, aivss_min: 9.5, aivss_max: 9.5, agentic_effect_class: "A2",
        evidence_incomplete: false, provisional_class: false, model_assigned: true,
        human_confirmed: false, calculator_version: "1.5.0", specification_version: "1.0" },
    }],
  }}));
  assert.match(html, /Recorded source evidence/);
  assert.match(html, /AIVSS calculator record/);
  assert.match(html, /Human confirmation pending/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>alert/);
});

test("legacy findings render without the activity section", () => {
  const html = renderToStaticMarkup(React.createElement(FindingEvidenceView, { finding }));
  assert.doesNotMatch(html, /Recorded source evidence/);
});

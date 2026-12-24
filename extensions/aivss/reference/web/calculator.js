// Interactive AIVSS calculator: metric form, presets, share links, results.
// All scoring is delegated to window.AivssEngine (the Python reference code).
// Text is always inserted with textContent, never as HTML.
(function () {
  const BASE_GROUPS = [
    ["Exploitability", ["AV", "AC", "AT", "PR", "UI"]],
    ["Vulnerable system impact", ["VC", "VI", "VA"]],
    ["Subsequent system impact", ["SC", "SI", "SA"]],
  ];
  const DECISION_BASIS = {
    cisa_bod_26_04: "BOD 26-04 compliance deadline",
    informative_bod_26_04_cve_guidance: "BOD 26-04 guidance for a CVE (informative)",
    informative_bod_26_04_analogy: "BOD 26-04 analogy for a non-CVE finding (informative)",
  };
  // Plain-language hints for the most common incomplete-input errors.
  const DECISION_HINTS = [
    ["publicly_exposed must be", "Choose whether the asset is publicly exposed."],
    ["publicly_exposed_source must be", "Enter where the exposure information comes from."],
    ["cisa_kev must be explicitly", "Answer whether the CVE is listed in CISA KEV."],
    ["KEV-listed CVEs require", "Choose Automatable and Technical impact (the CISA Vulnrichment values)."],
    ["automatable is required", "Choose whether exploitation is automatable."],
    ["technical_impact is required", "Choose the technical impact."],
    ["reported_exploitation_source is required", "Name the threat intelligence source that reports the exploitation."],
  ];
  const DECISION_KEYS = {
    publicly_exposed: "pe",
    automatable: "au",
    technical_impact: "ti",
  };
  const EVIDENCE_CHOICES = [
    "none",
    "poc",
    "observed_local",
    "reported_exploitation",
    "unresolved",
  ];
  const SYSTEM_FIELDS = [
    ["agent_name", "sys-agent-name", "an"],
    ["agent_version", "sys-agent-version", "av"],
    ["model_name", "sys-model-name", "mn"],
    ["model_version", "sys-model-version", "mv"],
    ["harness_name", "sys-harness-name", "hn"],
    ["harness_version", "sys-harness-version", "hv"],
    ["runtime_configuration", "sys-runtime-configuration", "rc"],
    ["deployment_configuration", "sys-deployment-configuration", "dc"],
  ];

  const $ = (id) => document.getElementById(id);
  const state = {
    cvss: {},
    supplemental: [],
    aivss: {},
    legacyVector: null,
    decision: emptyDecision(),
    evidence: emptyEvidence(),
    assessed: emptyAssessed(),
    rh: emptyRh(),
    lifecycle: emptyLifecycle(),
    modelAssigned: false,
    humanConfirmed: false,
    presetId: null,
    edited: false,
  };
  let catalog = null;
  let calcSeq = 0;
  let calcTimer = null;

  function emptyDecision() {
    return {
      enabled: false,
      publicly_exposed: null,
      automatable: null,
      technical_impact: null,
      source: "",
      fceb: false,
    };
  }

  function emptyEvidence() {
    return {
      selection: "none",
      source: "",
      kev: null,
      vulnrichmentActive: false,
      cve: "",
      epss: "",
      epssDate: "",
    };
  }

  function emptyAssessed() {
    return Object.fromEntries(SYSTEM_FIELDS.map(([field]) => [field, "unknown"]));
  }

  function emptyRh() {
    return {
      promptVariants: "",
      actionMonitors: "",
      cotMonitors: "",
      modelVersion: "unknown",
      harnessVersion: "unknown",
    };
  }

  function emptyLifecycle() {
    return {
      stage: "pre_release",
      approvalRequired: false,
      humanApproved: false,
      approvedBy: "",
      approvedAt: "",
    };
  }

  function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null) continue;
      if (key === "class") node.className = value;
      else if (key === "hint") window.AivssHints.attach(node, value);
      else if (key === "text") node.textContent = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value);
    }
    for (const child of children) {
      if (child !== null && child !== undefined) {
        node.append(child instanceof Node ? child : String(child));
      }
    }
    return node;
  }

  // ── CVSS metric metadata ──
  function cvssOrder() {
    const m = catalog.cvss_metrics;
    return [m.base, m.threat, m.requirements, m.modified].flatMap(Object.keys);
  }

  function cvssInfo(metric) {
    return catalog.cvss_metric_info[metric];
  }

  function isBase(metric) {
    return Boolean(catalog.cvss_metrics.base[metric]);
  }

  // ── Vectors ──
  function cvssVector() {
    const parts = cvssOrder()
      .filter((metric) => state.cvss[metric] && (isBase(metric) || state.cvss[metric] !== "X"))
      .map((metric) => `${metric}:${state.cvss[metric]}`);
    return ["CVSS:4.0", ...parts, ...state.supplemental].join("/");
  }

  function agenticOrder() {
    return [...catalog.rubric.classifying_metrics, ...catalog.rubric.uplift_metrics];
  }

  function aivssVector() {
    const order = agenticOrder();
    const parts = order.map((metric) => `${metric}:${state.aivss[metric] ?? "?"}`);
    return [`AIVSS:${catalog.versions.spec}`, ...parts].join("/");
  }

  function parseVector(text, prefix) {
    const parts = text.trim().split("/");
    if (parts[0] !== prefix) throw new Error(`Vector must begin with ${prefix}`);
    return parts.slice(1).map((part) => {
      const [key, value] = part.split(":");
      return [key, value];
    });
  }

  function applyVectors(cvssText, aivssText) {
    const known = new Set(cvssOrder());
    state.cvss = {};
    state.supplemental = [];
    for (const [key, value] of parseVector(cvssText, "CVSS:4.0")) {
      if (known.has(key)) state.cvss[key] = value;
      else state.supplemental.push(`${key}:${value}`);
    }
    // A draft eight-metric vector is mapped to the five-metric form: EX becomes
    // ES, and SR, PT, CA and TD are dropped.
    const parsed = Object.fromEntries(parseVector(aivssText, `AIVSS:${catalog.versions.spec}`));
    const legacy = ["EX", "PT", "CA", "TD"].some((key) => key in parsed);
    // Keep the draft vector so the engine can report the migration it implies.
    state.legacyVector = legacy ? aivssText.trim() : null;
    if (legacy) {
      if (parsed.EX && !parsed.ES) parsed.ES = parsed.EX;
    }
    state.aivss = Object.fromEntries(
      agenticOrder().filter((m) => parsed[m]).map((m) => [m, parsed[m]]),
    );
  }

  function missingMetrics() {
    const base = Object.keys(catalog.cvss_metrics.base).filter((m) => !state.cvss[m]);
    const aivss = agenticOrder().filter((m) => !state.aivss[m]);
    return { base, aivss };
  }

  // ── Form rendering ──
  function optionButton(label, code, pressed, hint, onClick) {
    return el(
      "button",
      {
        type: "button",
        class: "opt",
        "aria-pressed": String(pressed),
        hint,
        onclick: onClick,
      },
      el("span", { class: "opt-label", text: label }),
      el("span", { class: "opt-code", text: code }),
    );
  }

  function metricGroup({ name, code, summary, options, description }) {
    return el(
      "div",
      { class: "metric-group" },
      el(
        "span",
        { class: "metric-name", hint: summary },
        name,
        " ",
        el("abbr", { text: code }),
      ),
      el("div", { class: "options", role: "group", "aria-label": name }, ...options),
      description ? el("p", { class: "metric-desc", text: description }) : null,
    );
  }

  function cvssGroup(metric) {
    const info = cvssInfo(metric);
    // Optional groups show "Not Defined" (X) as selected until a value is picked.
    const current = state.cvss[metric] ?? (isBase(metric) ? null : "X");
    const options = Object.entries(info.values).map(([code, value]) =>
      optionButton(value.label, code, current === code, value.summary, () => {
        state.cvss[metric] = code;
        changed();
      }),
    );
    return metricGroup({
      name: info.name,
      code: metric,
      summary: info.summary,
      options,
      description: current ? info.values[current].summary : "Not selected yet.",
    });
  }

  function aivssGroup(metric) {
    const values = catalog.rubric.metrics[metric];
    const selected = state.aivss[metric];
    const options = Object.entries(values).map(([code, info]) =>
      optionButton(info.label, code, selected === code, info.summary, () => {
        state.aivss[metric] = code;
        changed();
      }),
    );
    return metricGroup({
      name: catalog.metric_names[metric],
      code: metric,
      summary: catalog.metric_summaries[metric],
      options,
      description: selected && values[selected] ? values[selected].summary : "Not selected yet.",
    });
  }

  function subgroup(title, metrics, render) {
    return el(
      "div",
      { class: "metric-subgroup" },
      el("h4", { class: "subgroup-title", text: title }),
      ...metrics.map(render),
    );
  }

  function panelNote(containerId, text) {
    const container = $(containerId);
    const panel = container.parentElement;
    let note = panel.querySelector(".panel-note.group-note");
    if (!note) {
      note = el("p", { class: "panel-note group-note" });
      panel.insertBefore(note, container);
    }
    note.textContent = text;
  }

  function renderForm() {
    const m = catalog.cvss_metrics;
    panelNote("cvss-base", catalog.cvss_groups.base.summary);
    panelNote("cvss-threat", catalog.cvss_groups.threat.summary);
    panelNote("cvss-env", catalog.cvss_groups.environmental.summary);
    $("cvss-base").replaceChildren(
      ...BASE_GROUPS.map(([title, metrics]) => subgroup(title, metrics, cvssGroup)),
    );
    $("cvss-threat").replaceChildren(...Object.keys(m.threat).map(cvssGroup));
    const modified = Object.keys(m.modified);
    $("cvss-env").replaceChildren(
      subgroup("Security requirements", Object.keys(m.requirements), cvssGroup),
      subgroup("Modified exploitability", modified.slice(0, 5), cvssGroup),
      subgroup("Modified vulnerable system impact", modified.slice(5, 8), cvssGroup),
      subgroup("Modified subsequent system impact", modified.slice(8), cvssGroup),
    );
    $("aivss-classifying").replaceChildren(...catalog.rubric.classifying_metrics.map(aivssGroup));
    $("aivss-uplift").replaceChildren(...catalog.rubric.uplift_metrics.map(aivssGroup));
    renderDecisionForm();
    renderEvidenceForm();
    renderAssessedForm();
    renderRhForm();
    renderLifecycleForm();
    renderPresets();
    $("cvss-input").value = cvssVector();
    $("aivss-input").value = aivssVector();
  }

  function renderDecisionForm() {
    const d = state.decision;
    $("decision-enabled").checked = d.enabled;
    $("decision-fields").hidden = !d.enabled;
    $("exposure-source").value = d.source;
    $("fceb-scope").checked = d.fceb;
    for (const container of document.querySelectorAll("[data-decision]")) {
      const key = container.dataset.decision;
      const info = catalog.decision_inputs[key] ?? {};
      const choices = container.dataset.choices.split(",").map((c) => c.split(":"));
      container.replaceChildren(
        ...choices.map(([value, label]) =>
          el(
            "button",
            {
              type: "button",
              class: "opt",
              "aria-pressed": String(d[key] === value),
              hint: info.values?.[value],
              onclick: () => {
                d[key] = d[key] === value ? null : value;
                changed();
              },
            },
            el("span", { class: "opt-label", text: label }),
          ),
        ),
      );
      const group = container.closest(".metric-group");
      const name = group.querySelector(".metric-name");
      if (info.summary) window.AivssHints.attach(name, info.summary);
      let description = group.querySelector(".metric-desc");
      if (!description) {
        description = el("p", { class: "metric-desc" });
        group.append(description);
      }
      description.textContent = info.values?.[d[key]] ?? "Not selected yet.";
    }
  }


  function choiceButtons(container, choices, current, onPick, hints = {}) {
    container.replaceChildren(
      ...choices.map(([value, label]) =>
        el(
          "button",
          {
            type: "button",
            class: "opt",
            "aria-pressed": String(current === value),
            hint: hints[value],
            onclick: () => onPick(value),
          },
          el("span", { class: "opt-label", text: label }),
        ),
      ),
    );
  }

  function renderEvidenceForm() {
    const e = state.evidence;
    const container = document.querySelector("[data-evidence-choice]");
    const choices = container.dataset.choices.split(",").map((c) => c.split(":"));
    const hints = catalog.decision_inputs.evidence.values;
    choiceButtons(container, choices, e.selection, (value) => {
      e.selection = value;
      changed();
    }, hints);
    $("ev-source-field").hidden = e.selection !== "reported_exploitation";
    if (document.activeElement !== $("ev-source")) $("ev-source").value = e.source;
    if (document.activeElement !== $("cve-id")) $("cve-id").value = e.cve;
    if (document.activeElement !== $("epss")) $("epss").value = e.epss;
    if (document.activeElement !== $("epss-date")) $("epss-date").value = e.epssDate;
    $("vulnrichment-active").checked = e.vulnrichmentActive;
    const kev = document.querySelector("[data-kev]");
    choiceButtons(
      kev,
      kev.dataset.choices.split(",").map((c) => c.split(":")),
      e.kev,
      (value) => {
        e.kev = e.kev === value ? null : value;
        changed();
      },
      catalog.decision_inputs.kev.values,
    );
    if (e.cve || e.kev !== null || e.vulnrichmentActive || e.epss) {
      $("cve-details").open = true;
    }
  }

  function renderAssessedForm() {
    for (const [field, id] of SYSTEM_FIELDS) {
      const input = $(id);
      if (document.activeElement !== input) input.value = state.assessed[field];
    }
  }

  function renderRhForm() {
    const fields = [
      ["rh-prompt-variants", state.rh.promptVariants],
      ["rh-monitors-action", state.rh.actionMonitors],
      ["rh-monitors-cot", state.rh.cotMonitors],
      ["rh-model-version", state.rh.modelVersion],
      ["rh-harness-version", state.rh.harnessVersion],
    ];
    for (const [id, value] of fields) {
      if (document.activeElement !== $(id)) $(id).value = value;
    }
  }

  function renderLifecycleForm() {
    const l = state.lifecycle;
    $("lifecycle-stage").value = l.stage;
    $("automation-approval-required").checked = l.approvalRequired;
    $("human-approved").checked = l.humanApproved;
    $("human-approval-fields").hidden = !l.humanApproved;
    if (document.activeElement !== $("human-approved-by")) {
      $("human-approved-by").value = l.approvedBy;
    }
    if (document.activeElement !== $("human-approved-at")) {
      $("human-approved-at").value = l.approvedAt;
    }
    $("model-assigned").checked = state.modelAssigned;
    $("human-confirmed").checked = state.humanConfirmed;
  }

  function renderPresets() {
    const active = state.edited ? null : state.presetId;
    $("preset-list").replaceChildren(
      ...catalog.presets.map((preset) =>
        el(
          "button",
          {
            type: "button",
            class: "preset",
            "aria-pressed": String(preset.id === active),
            hint: `${preset.name} — ${preset.title}`,
            onclick: () => loadPreset(preset.id),
          },
          el("span", { class: "preset-id", text: preset.id }),
          el("span", { class: "preset-name", text: preset.name }),
        ),
      ),
    );
    const status = $("preset-status");
    const preset = catalog.presets.find((p) => p.id === state.presetId);
    if (!preset) status.textContent = state.edited ? "Custom finding" : "";
    else if (state.edited) status.textContent = `Custom — edited from ${preset.id}`;
    else status.textContent = `${preset.id}: ${preset.title}`;
  }

  // ── State changes ──
  function changed({ fromPreset = false } = {}) {
    if (!fromPreset) state.edited = true;
    renderForm();
    writeUrl();
    scheduleCalculate();
  }

  function loadPreset(id) {
    const preset = catalog.presets.find((p) => p.id === id);
    if (!preset) return;
    applyVectors(preset.cvss_vector, preset.aivss_vector);
    const selection =
      ["reported_exploitation", "observed_local", "poc"].find(
        (k) => preset.evidence[k] === true,
      ) || "none";
    state.evidence = {
      ...emptyEvidence(),
      selection,
      source: preset.evidence.reported_exploitation_source || "",
    };
    state.decision = {
      ...emptyDecision(),
      enabled: true,
      publicly_exposed: String(preset.publicly_exposed),
      automatable: String(preset.automatable),
      technical_impact: preset.technical_impact,
      source: "synthetic deployment inventory fixture",
    };
    state.assessed = Object.fromEntries(
      SYSTEM_FIELDS.map(([field]) => [
        field,
        typeof preset.assessed_system[field] === "string"
          ? preset.assessed_system[field]
          : JSON.stringify(preset.assessed_system[field], null, 2),
      ]),
    );
    state.rh = {
      promptVariants: preset.rh_evidence.prompt_variants.join("\n"),
      actionMonitors: preset.rh_evidence.monitors.action.join("\n"),
      cotMonitors: preset.rh_evidence.monitors.cot.join("\n"),
      modelVersion: preset.rh_evidence.model_version,
      harnessVersion: preset.rh_evidence.harness_version,
    };
    state.lifecycle = {
      stage: preset.lifecycle.stage,
      approvalRequired: preset.lifecycle.automation_human_approval_required,
      humanApproved: preset.lifecycle.human_approved,
      approvedBy: preset.lifecycle.human_approved_by || "",
      approvedAt: preset.lifecycle.human_approved_at || "",
    };
    state.modelAssigned = Boolean(preset.provenance.model_assigned);
    state.humanConfirmed = Boolean(preset.provenance.human_confirmed);
    state.presetId = id;
    state.edited = false;
    hideError("vector-error");
    changed({ fromPreset: true });
  }

  function writeUrl() {
    const params = new URLSearchParams();
    if (state.presetId && !state.edited) {
      params.set("example", state.presetId);
    } else {
      params.set("cvss", cvssVector());
      params.set("aivss", aivssVector());
      const d = state.decision;
      const e = state.evidence;
      params.set("ev", e.selection);
      if (e.selection === "reported_exploitation" && e.source) params.set("evs", e.source);
      if (e.cve) params.set("cve", e.cve);
      if (e.kev !== null) params.set("kev", e.kev);
      if (e.vulnrichmentActive) params.set("vuln", "1");
      if (e.epss) params.set("epss", e.epss);
      if (e.epssDate) params.set("epssd", e.epssDate);
      for (const [field, , short] of SYSTEM_FIELDS) {
        if (state.assessed[field] && state.assessed[field] !== "unknown") {
          params.set(short, state.assessed[field]);
        }
      }
      if (state.rh.promptVariants) params.set("rhpv", state.rh.promptVariants);
      if (state.rh.actionMonitors) params.set("rhma", state.rh.actionMonitors);
      if (state.rh.cotMonitors) params.set("rhmc", state.rh.cotMonitors);
      if (state.rh.modelVersion !== "unknown") params.set("rhmv", state.rh.modelVersion);
      if (state.rh.harnessVersion !== "unknown") params.set("rhhv", state.rh.harnessVersion);
      const l = state.lifecycle;
      if (l.stage !== "pre_release") params.set("stage", l.stage);
      if (l.approvalRequired) params.set("apreq", "1");
      if (l.humanApproved) {
        params.set("happr", "1");
        if (l.approvedBy) params.set("hapby", l.approvedBy);
        if (l.approvedAt) params.set("hapat", l.approvedAt);
      }
      if (state.modelAssigned) params.set("massigned", "1");
      if (state.humanConfirmed) params.set("hconf", "1");
      if (d.enabled) {
        params.set("rt", "1");
        for (const [key, short] of Object.entries(DECISION_KEYS)) {
          if (d[key] !== null) params.set(short, d[key]);
        }
        if (d.source) params.set("src", d.source);
        if (d.fceb) params.set("fceb", "1");
      }
    }
    const query = params.toString().replace(/%2F/g, "/").replace(/%3A/g, ":");
    history.replaceState(null, "", `${location.pathname}?${query}${location.hash}`);
  }

  function readUrl() {
    const params = new URLSearchParams(location.search);
    const example = params.get("example");
    if (example && catalog.presets.some((p) => p.id === example.toUpperCase())) {
      loadPreset(example.toUpperCase());
      return true;
    }
    if (!params.get("cvss") || !params.get("aivss")) return false;
    try {
      applyVectors(params.get("cvss"), params.get("aivss"));
    } catch (err) {
      showError("vector-error", `Could not load vectors from the link: ${err.message}`);
      return false;
    }
    const d = emptyDecision();
    d.enabled = params.get("rt") === "1";
    for (const [key, short] of Object.entries(DECISION_KEYS)) {
      if (params.has(short)) d[key] = params.get(short);
    }
    d.source = params.get("src") || "";
    d.fceb = params.get("fceb") === "1";
    state.decision = d;
    const e = emptyEvidence();
    e.selection = EVIDENCE_CHOICES.includes(params.get("ev")) ? params.get("ev") : "none";
    e.source = params.get("evs") || "";
    e.cve = params.get("cve") || "";
    e.kev = params.get("kev");
    e.vulnrichmentActive = params.get("vuln") === "1";
    e.epss = params.get("epss") || "";
    e.epssDate = params.get("epssd") || "";
    state.evidence = e;
    state.assessed = emptyAssessed();
    for (const [field, , short] of SYSTEM_FIELDS) {
      if (params.has(short)) state.assessed[field] = params.get(short);
    }
    state.rh = {
      promptVariants: params.get("rhpv") || "",
      actionMonitors: params.get("rhma") || "",
      cotMonitors: params.get("rhmc") || "",
      modelVersion: params.get("rhmv") || "unknown",
      harnessVersion: params.get("rhhv") || "unknown",
    };
    state.lifecycle = {
      stage: params.get("stage") || "pre_release",
      approvalRequired: params.get("apreq") === "1",
      humanApproved: params.get("happr") === "1",
      approvedBy: params.get("hapby") || "",
      approvedAt: params.get("hapat") || "",
    };
    state.modelAssigned = params.get("massigned") === "1";
    state.humanConfirmed = params.get("hconf") === "1";
    state.presetId = null;
    state.edited = true;
    changed();
    return true;
  }

  // ── Calculation ──
  function decisionRequest() {
    const d = state.decision;
    if (!d.enabled) return null;
    const bool = (value) => (value === null ? null : value === "true");
    const hasCve = state.evidence.cve.trim() !== "";
    const request = {
      publicly_exposed: bool(d.publicly_exposed),
      publicly_exposed_source: d.source.trim() || null,
      decision_data_observed_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
    };
    if (hasCve) request.fceb_bod_2604_scope = d.fceb;
    if (hasCve && state.evidence.kev === "true") {
      request.vulnrichment_automatable = bool(d.automatable);
      request.vulnrichment_technical_impact = d.technical_impact;
    } else {
      request.automatable = bool(d.automatable);
      request.technical_impact = d.technical_impact;
    }
    return request;
  }

  function evidenceRequest() {
    const e = state.evidence;
    const evidence = {
      poc: e.selection === "poc",
      observed_local: e.selection === "observed_local",
      reported_exploitation: e.selection === "reported_exploitation",
      vulnrichment_active: e.vulnrichmentActive,
    };
    if (e.selection === "reported_exploitation") {
      evidence.reported_exploitation_source = e.source.trim() || null;
    }
    if (e.cve.trim() && e.kev !== null) evidence.cisa_kev = e.kev === "true";
    if (e.epss !== "") {
      evidence.epss = Number(e.epss);
      evidence.epss_date = e.epssDate || null;
    }
    return evidence;
  }

  function parseConfiguration(text) {
    const trimmed = (text || "").trim();
    if (!trimmed) return "unknown";
    if (trimmed.startsWith("{")) {
      try {
        return JSON.parse(trimmed);
      } catch {
        return trimmed;
      }
    }
    return trimmed;
  }

  function assessedRequest() {
    const out = {};
    for (const [field] of SYSTEM_FIELDS) {
      const value = state.assessed[field];
      out[field] =
        field.endsWith("_configuration")
          ? parseConfiguration(value)
          : (value || "").trim() || "unknown";
    }
    return out;
  }

  function splitLines(text) {
    return (text || "")
      .split(/[\n,]/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  function rhRequest() {
    const rh = state.rh;
    const record = {
      prompt_variants: splitLines(rh.promptVariants),
      monitors: {
        action: splitLines(rh.actionMonitors),
        cot: splitLines(rh.cotMonitors),
      },
      model_version: rh.modelVersion.trim() || "unknown",
      harness_version: rh.harnessVersion.trim() || "unknown",
    };
    const empty =
      !record.prompt_variants.length &&
      !record.monitors.action.length &&
      !record.monitors.cot.length &&
      record.model_version === "unknown" &&
      record.harness_version === "unknown";
    return empty && !["D", "N"].includes(state.aivss.RH) ? null : record;
  }

  function lifecycleRequest() {
    const l = state.lifecycle;
    const out = {
      stage: l.stage,
      automation_human_approval_required: l.approvalRequired,
      human_approved: l.humanApproved,
    };
    if (l.humanApproved) {
      out.human_approved_by = l.approvedBy.trim() || null;
      out.human_approved_at = l.approvedAt.trim() || null;
    }
    return out;
  }

  function scheduleCalculate() {
    clearTimeout(calcTimer);
    calcTimer = setTimeout(calculate, 60);
  }

  async function calculate() {
    const seq = ++calcSeq;
    const missing = missingMetrics();
    const problems = [];
    if (missing.base.length) problems.push(`CVSS Base metrics: ${missing.base.join(", ")}`);
    if (missing.aivss.length) problems.push(`Agentic AI metrics: ${missing.aivss.join(", ")}`);
    if (problems.length) {
      $("result").hidden = true;
      showError("result-error", `Select the remaining metrics — ${problems.join("; ")}.`);
      return;
    }
    let result;
    try {
      result = await window.AivssEngine.calculate({
        cvss_vector: cvssVector(),
        aivss_vector: aivssVector(),
        migrated_from: state.legacyVector,
        reassess_by: $("reassess-by").value || null,
        evidence: evidenceRequest(),
        exploit_maturity_unresolved: state.evidence.selection === "unresolved",
        cve_id: state.evidence.cve.trim() || null,
        assessed_system: assessedRequest(),
        rh_evidence: rhRequest(),
        lifecycle: lifecycleRequest(),
        model_assigned: state.modelAssigned,
        human_confirmed: state.humanConfirmed,
        decision: decisionRequest(),
      });
    } catch (err) {
      if (seq !== calcSeq) return;
      $("result").hidden = true;
      showError("result-error", err.message);
      return;
    }
    if (seq !== calcSeq) return;
    hideError("result-error");
    renderResult(result);
  }

  function renderResult(result) {
    const p = result.profile;
    $("result").hidden = false;
    $("result-score").textContent = p.aivss.toFixed(1);
    const rating = $("result-rating");
    rating.textContent = p.severity_rating;
    rating.className = `rating rating-${p.severity_rating.toLowerCase()}`;
    $("result-bar").style.width = `${p.aivss * 10}%`;
    const cls = $("result-class");
    cls.textContent = p.agentic_effect_class;
    cls.className = `class-pill class-${p.agentic_effect_class}`;
    $("result-class-label").textContent = catalog.effect_classes[p.agentic_effect_class];
    $("result-class-status").textContent =
      `Effect Class status: ${p.agentic_effect_class_status}. It selects the Table 12 column; ` +
      `AIVSS is never lower than ${p.cvss_nomenclature} (${ruleText(p.rule)}).`;
    $("result-cvss-label").textContent = p.cvss_nomenclature;
    $("result-cvss").textContent = p.cvss_score.toFixed(1);
    $("result-cvss-band").textContent = p.cvss_band;
    $("result-u").textContent = p.u_min === p.u_max ? p.u_min : `${p.u_min}–${p.u_max}`;
    const boundary = $("result-boundary");
    boundary.hidden = p.boundary_adjacent_aivss == null;
    boundary.textContent = p.boundary_adjacent_aivss == null
      ? ""
      : `Boundary-adjacent: cvss_score is within 0.2 of a band edge; across ` +
        `the edge the same Effect Class gives AIVSS ` +
        `${p.boundary_adjacent_aivss.toFixed(1)} (boundary_adjacent_aivss).`;
    const provisional = $("result-provisional");
    provisional.hidden = !p.evidence_incomplete;
    provisional.textContent = p.evidence_incomplete
      ? `Evidence incomplete: ${p.x_metrics.join(", ")} is X (insufficient ` +
        `evidence). ` +
        (p.provisional_class
          ? `The Effect Class is provisional (${p.agentic_effect_class_min}–` +
            `${p.agentic_effect_class_max}); AIVSS can range from ` +
            `${p.aivss_min.toFixed(1)} to ${p.aivss_max.toFixed(1)} — triage ` +
            `at ${p.aivss_max.toFixed(1)} until the evidence completes. `
          : `The Effect Class (${p.agentic_effect_class}) and AIVSS ` +
            `(${p.aivss.toFixed(1)}) are firm: the missing evidence cannot ` +
            `change them. `) +
        (p.provisional_u
          ? `U is provisional: report the range ${p.u_min}–${p.u_max}, not a ` +
            `point U. `
          : `U is ${p.u_min}. `) +
        (p.reassess_by
          ? `Re-assess by ${p.reassess_by}. `
          : "Record a re-assess-by date; a report with X metrics requires " +
            "x_metrics and reassess_by. ") +
        "A provisional-class result must not be the sole basis for " +
        "accepting risk or approving a release."
      : "";
    const migration = $("result-migration");
    migration.hidden = !p.migration;
    migration.textContent = p.migration ? p.migration.note : "";
    $("result-e").textContent = `E:${p.exploit_maturity.e}`;
    $("result-e-rung").textContent =
      `${p.exploit_maturity.rung} — ${p.exploit_maturity.rationale}`;
    $("result-gate").textContent =
      `${p.lifecycle_gate.status}${p.lifecycle_gate.release_hold ? " (release hold)" : ""}`;
    $("result-gate-note").textContent = p.lifecycle_gate.passed
      ? `Lifecycle gate (${p.lifecycle_gate.stage}) passes. Finding roll-up: ` +
        `finding_aivss_max ${p.finding_aivss_max.toFixed(1)} from ${p.finding_roll_up.selected_path_id}.`
      : `Lifecycle gate (${p.lifecycle_gate.stage}) holds: ` +
        `${p.lifecycle_gate.reasons.join(", ")}. ${p.lifecycle_gate.required_actions.join(" ")}`;
    $("result-system").textContent =
      `Assessed system: ${p.assessed_system.agent_name} ${p.assessed_system.agent_version} · ` +
      `${p.assessed_system.model_name} ${p.assessed_system.model_version} · ` +
      `${p.assessed_system.harness_name} ${p.assessed_system.harness_version}. ` +
      `Calculator ${p.versions.calculator}, rubric ${p.versions.rubric}.`;
    $("result-macrovector").textContent = p.macrovector;
    $("out-cvss").textContent = p.cvss_vector;
    $("out-aivss").textContent = p.aivss_vector;
    renderDecision(result);
    $("result-json").textContent = JSON.stringify(result, null, 2);
  }

  function ruleText(rule) {
    if (rule === "cell") return "the Table 12 cell applies";
    if (rule === "cvss_score_floor") return "the cvss_score floor applies";
    return "A0 or AX (observed minimum) keep cvss_score unchanged";
  }

  function decisionHint(message) {
    const hint = DECISION_HINTS.find(([prefix]) => message.startsWith(prefix));
    return hint ? hint[1] : `Inputs incomplete: ${message}`;
  }

  function fact(label, hint, ...value) {
    return el(
      "div",
      { class: "decision-row" },
      el("dt", { text: label, hint }),
      el("dd", {}, ...value),
    );
  }

  function renderDecision(result) {
    const box = $("decision-result");
    if (!state.decision.enabled) {
      box.replaceChildren(
        el("p", { class: "muted small", text: "Enable the remediation timeline to add the Conformance Level 2 SSVC / BOD 26-04 decision." }),
      );
      return;
    }
    if (result.decision_error) {
      box.replaceChildren(
        el("h4", { class: "decision-title", text: "Remediation timeline" }),
        el("p", { class: "inline-error", text: decisionHint(result.decision_error) }),
      );
      return;
    }
    const d = result.decision;
    const baselineKey = d.bod_2604_timeline || d.bod_2604_guidance_timeline || d.bod_2604_analogy_timeline;
    const baselineLabel = d.bod_2604_label || d.bod_2604_guidance_label || d.bod_2604_analogy_label;
    let overlay;
    if (!d.aivss_recommended_timeline) {
      overlay = `Not computed (${d.overlay_status}).`;
    } else if (d.overlay_status === "provisional") {
      overlay = "Provisional: the Effect Class is AX, so the A2 overlay cannot trigger.";
    } else if (d.escalated) {
      overlay = "Escalated one tier because the Effect Class is A2.";
    } else if (d.overlay_triggered) {
      overlay = "A2 overlay triggered, but the baseline is already at the 3-day ceiling.";
    } else if (result.profile.provisional_class && result.profile.agentic_effect_class_max === "A2") {
      overlay =
        `No escalation at ${result.profile.agentic_effect_class}, but the Effect Class is ` +
        (baselineKey === "3D" || baselineKey === "3DF"
          ? "provisional and can reach A2. The baseline is already at the 3-day ceiling, so A2 would not change the timeline."
          : "provisional and can reach A2, which would add one tier.");
    } else {
      overlay = "No escalation (Effect Class is not A2).";
    }
    const rows = [
      fact(
        "BOD 26-04 baseline",
        catalog.result_info.bod_baseline,
        el("span", { class: "timeline-key", text: baselineKey }),
        ` ${baselineLabel}`,
        el("span", { class: "muted small block", text: DECISION_BASIS[d.decision_basis] || d.decision_basis }),
      ),
      fact(
        "AIVSS recommendation",
        catalog.result_info.aivss_recommendation,
        d.aivss_recommended_timeline
          ? el("span", { class: "timeline-key accent", text: d.aivss_recommended_timeline })
          : null,
        d.aivss_recommended_timeline ? ` ${d.aivss_recommended_label}` : null,
        el("span", { class: "muted small block", text: `${overlay} Overlay status: ${d.overlay_status}.` }),
      ),
      fact(
        "Exploitation evidence",
        catalog.decision_inputs.evidence.summary,
        `${result.profile.exploit_maturity.rationale} (E:${result.profile.exploit_maturity.e})`,
        d.exploitation.source
          ? el("span", { class: "muted small block", text: `Source: ${d.exploitation.source}` })
          : null,
      ),
    ];
    const notes = [el("p", { class: "muted small", text: d.note })];
    if (d.missing_metadata_faq_applied) {
      notes.push(
        el("p", {
          class: "muted small",
          text: "CISA's missing-metadata rule was applied: Automatable no and Technical Impact total.",
        }),
      );
    }
    const tableId = d.ssvc?.decision_table || d.bod_2604_decision_table;
    if (tableId) {
      const source = d.ssvc?.decision_table_source || d.bod_2604_model_source;
      notes.push(
        el(
          "p",
          { class: "muted small" },
          "Decision table: ",
          source
            ? el("a", { href: source, target: "_blank", rel: "noopener" }, el("code", { text: tableId }))
            : el("code", { text: tableId }),
          " (CERT/CC SSVC, CISA BOD 26-04).",
        ),
      );
    }
    box.replaceChildren(
      el("h4", { class: "decision-title", text: "Remediation timeline" }),
      el("dl", { class: "decision-facts" }, ...rows),
      ...notes,
    );
  }

  // ── Small helpers ──
  function showError(id, message) {
    const node = $(id);
    node.textContent = message;
    node.hidden = false;
  }

  function hideError(id) {
    $(id).hidden = true;
  }

  async function copyText(text, button) {
    try {
      await navigator.clipboard.writeText(text);
      const original = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = original; }, 1500);
    } catch {
      window.prompt("Copy this:", text);
    }
  }

  function applyStaticHints() {
    const inputs = catalog.decision_inputs;
    const results = catalog.result_info;
    const hint = (selector, text) => {
      window.AivssHints.attach(document.querySelector(selector), text);
    };
    hint("#decision-enabled ~ span", inputs.enabled.summary);
    hint("#exposure-source", inputs.publicly_exposed_source.summary);
    hint('label:has(> #exposure-source) .field-label', inputs.publicly_exposed_source.summary);
    hint("#ev-source", inputs.evidence.values.reported_exploitation);
    hint('label:has(> #ev-source) .field-label', inputs.evidence.values.reported_exploitation);
    hint("#cve-id", inputs.cve_id.summary);
    hint('label:has(> #cve-id) .field-label', inputs.cve_id.summary);
    hint("#fceb-scope ~ span", inputs.fceb_bod_2604_scope.summary);
    hint(".result-card .score-label", results.severity);
    hint("#result-rating", results.severity_rating);
    hint(".result-facts div:nth-child(1) dt", results.effect_class);
    hint(".result-facts div:nth-child(2) dt", results.cvss_score);
    hint(".result-facts div:nth-child(3) dt", results.uplift);
    hint(".result-facts div:nth-child(6) dt", results.macrovector);
    hint("#result-class", results.effect_class);
    hint("#result-macrovector", results.macrovector);
  }

  function bindStaticControls() {
    $("vector-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const cvss = $("cvss-input").value.trim();
      const aivss = $("aivss-input").value.trim();
      try {
        await window.AivssEngine.profile({ cvss_vector: cvss, aivss_vector: aivss });
        applyVectors(cvss, aivss);
      } catch (err) {
        showError("vector-error", err.message);
        return;
      }
      hideError("vector-error");
      state.presetId = null;
      changed();
    });
    $("reassess-by").addEventListener("change", () => {
      state.edited = true;
      renderPresets();
      scheduleCalculate();
    });
    $("decision-enabled").addEventListener("change", (event) => {
      state.decision.enabled = event.target.checked;
      changed();
    });
    $("fceb-scope").addEventListener("change", (event) => {
      state.decision.fceb = event.target.checked;
      changed();
    });
    const textBinding = (id, apply) => {
      $(id).addEventListener("input", (event) => {
        apply(event.target.value);
        state.edited = true;
        renderPresets();
        writeUrl();
        scheduleCalculate();
      });
    };
    textBinding("exposure-source", (v) => { state.decision.source = v; });
    textBinding("ev-source", (v) => { state.evidence.source = v; });
    textBinding("cve-id", (v) => { state.evidence.cve = v; });
    textBinding("epss", (v) => { state.evidence.epss = v; });
    textBinding("epss-date", (v) => { state.evidence.epssDate = v; });
    for (const [field, id] of SYSTEM_FIELDS) {
      textBinding(id, (v) => { state.assessed[field] = v; });
    }
    textBinding("rh-prompt-variants", (v) => { state.rh.promptVariants = v; });
    textBinding("rh-monitors-action", (v) => { state.rh.actionMonitors = v; });
    textBinding("rh-monitors-cot", (v) => { state.rh.cotMonitors = v; });
    textBinding("rh-model-version", (v) => { state.rh.modelVersion = v; });
    textBinding("rh-harness-version", (v) => { state.rh.harnessVersion = v; });
    textBinding("human-approved-by", (v) => { state.lifecycle.approvedBy = v; });
    textBinding("human-approved-at", (v) => { state.lifecycle.approvedAt = v; });
    const toggleBinding = (id, apply) => {
      $(id).addEventListener("change", (event) => {
        apply(event.target.checked);
        changed();
      });
    };
    toggleBinding("vulnrichment-active", (v) => { state.evidence.vulnrichmentActive = v; });
    toggleBinding("automation-approval-required", (v) => { state.lifecycle.approvalRequired = v; });
    toggleBinding("human-approved", (v) => { state.lifecycle.humanApproved = v; });
    toggleBinding("model-assigned", (v) => { state.modelAssigned = v; });
    toggleBinding("human-confirmed", (v) => { state.humanConfirmed = v; });
    $("lifecycle-stage").addEventListener("change", (event) => {
      state.lifecycle.stage = event.target.value;
      changed();
    });
    document.querySelectorAll("[data-copy]").forEach((button) => {
      button.addEventListener("click", () => copyText($(button.dataset.copy).textContent, button));
    });
    $("share-link").addEventListener("click", (event) => {
      const url = new URL(location.href);
      url.hash = "";
      copyText(url.toString(), event.currentTarget);
    });
  }

  async function init() {
    bindStaticControls();
    const status = $("engine-status");
    try {
      const engine = await window.AivssEngine.ready((message) => { status.textContent = message; });
      catalog = engine.catalog;
      applyStaticHints();
    } catch (err) {
      status.textContent = "";
      showError(
        "result-error",
        `The calculator runtime could not load (${err.message}). It needs internet access to fetch Pyodide; the CLI works offline.`,
      );
      $("preset-status").textContent = "Unavailable";
      return;
    }
    status.hidden = true;
    if (!readUrl()) loadPreset(catalog.presets[0].id);
  }

  window.AivssCalculator = {
    async openExample(id) {
      await window.AivssEngine.ready();
      if (!catalog) return;
      loadPreset(id);
      $("calculator").scrollIntoView({ behavior: "smooth" });
    },
  };

  init();
})();

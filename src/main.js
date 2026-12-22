// Browser controller for StatutoryRights Desk (Origin 2) standalone public console.
// Connects zero-key explorer, deadline calculator, Zero-PII rejection test, 5-line peer
// integration composer, <claim-lens-badge>, and official runtime engine.trace listener.
import {
  CLAIM_TRACK_META,
  DEFAULT_PUBLIC_ORIGIN,
  DeskState,
  buildPeerSnippets,
} from "./desk-state.js";

function formatDeadlinePillList(rule) {
  const pills = [];
  const hours = rule.structuredRule?.deadlinesHours || {};
  const days = rule.structuredRule?.deadlinesDays || {};
  const months = rule.structuredRule?.deadlinesMonths || {};
  const years = rule.structuredRule?.deadlinesYears || {};
  for (const [key, val] of Object.entries(hours)) {
    pills.push(`${key}: ${val}h`);
  }
  for (const [key, val] of Object.entries(days)) {
    pills.push(`${key}: ${val}d`);
  }
  for (const [key, val] of Object.entries(months)) {
    pills.push(`${key}: ${val}mo`);
  }
  for (const [key, val] of Object.entries(years)) {
    pills.push(`${key}: ${val}yr`);
  }
  return pills;
}

function el(tag, className, textContent) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (textContent !== undefined) node.textContent = textContent;
  return node;
}

class StatutoryDeskApp {
  constructor() {
    const params = new URLSearchParams(window.location.search);
    const auditDateParam = params.get("auditDate") || undefined;
    const initialJurisdiction = params.get("jurisdiction");
    this.activeJurisdiction =
      initialJurisdiction === "US-FED" || initialJurisdiction === "CN-NFRA"
        ? initialJurisdiction
        : "ALL";
    this.snippetMode = "hocon";
    this.state = new DeskState({ auditDate: auditDateParam });
    this.meta = this.state.getJurisdictionsMeta();
    this.snippets = buildPeerSnippets(window.location.origin || DEFAULT_PUBLIC_ORIGIN);
    this.traceBound = false;
  }

  mount() {
    this.renderProvenance();
    this.bindExplorer();
    this.bindDeadlines();
    this.bindPeerComposer();
    this.bindTraceControls();
    this.bindRuntimeTrace();

    // Initial deterministic renders (zero key required)
    const initialLookup = this.state.queryRules({ jurisdiction: this.activeJurisdiction });
    this.renderLookupOutput(initialLookup.result);
    this.applyDeadlinePreset("usEr");
    this.renderSnippet();
    this.renderTraceStream();
    this.syncBadge("protected");
  }

  renderProvenance() {
    const originNode = document.getElementById("prov-origin");
    const corpusNode = document.getElementById("prov-corpus");
    const shaNode = document.getElementById("prov-sha");
    if (originNode) {
      originNode.textContent = window.location.origin || DEFAULT_PUBLIC_ORIGIN;
      originNode.title = originNode.textContent;
    }
    if (corpusNode) {
      const total = this.meta.jurisdictions.reduce((sum, item) => sum + item.ruleCount, 0);
      const us = this.meta.jurisdictions.find((j) => j.code === "US-FED")?.ruleCount ?? 0;
      const cn = this.meta.jurisdictions.find((j) => j.code === "CN-NFRA")?.ruleCount ?? 0;
      corpusNode.textContent = `v${this.meta.corpusVersion} · ${total} Rules (${us} US / ${cn} CN)`;
    }
    if (shaNode) {
      shaNode.textContent = this.meta.corpusSha256.slice(0, 16);
      shaNode.title = `SHA-256: ${this.meta.corpusSha256}`;
    }
  }

  syncBadge(status = "protected") {
    const badge = document.getElementById("desk-airlock-badge");
    if (!badge || typeof badge.updateTelemetry !== "function") return;
    const isNarrow = window.innerWidth <= 520;
    badge.updateTelemetry({
      status,
      theme: "cyan",
      compact: isNarrow,
      piiMasked: this.state.piiBlockedCount,
      ipiBlocked: this.state.piiBlockedCount,
      rawPiiBytes: 0,
      receiptHash: isNarrow ? "" : this.meta.corpusSha256.slice(0, 12),
      originLabel: isNarrow
        ? '0 B PII · STATELESS · callerOrigins: ["*"]'
        : '0 B PII · STATELESS READ-ONLY · callerOrigins: ["*"]',
    });
  }

  bindExplorer() {
    const pills = document.querySelectorAll("[data-jurisdiction-pill]");
    const categorySelect = document.getElementById("filter-category");
    const keywordInput = document.getElementById("filter-keyword");
    const form = document.getElementById("explorer-form");
    const piiProbeBtn = document.getElementById("btn-pii-probe");
    const cnAuditBtn = document.getElementById("btn-cn-audit");

    const updatePillActive = () => {
      for (const btn of pills) {
        const isCurrent = btn.getAttribute("data-jurisdiction-pill") === this.activeJurisdiction;
        btn.classList.toggle("active", isCurrent);
        btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
      }
    };

    for (const btn of pills) {
      btn.addEventListener("click", () => {
        this.activeJurisdiction = btn.getAttribute("data-jurisdiction-pill") || "ALL";
        updatePillActive();
        this.executeLookup();
      });
    }

    if (categorySelect) {
      categorySelect.addEventListener("change", () => this.executeLookup());
    }

    if (form) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        this.executeLookup();
      });
    }

    if (piiProbeBtn) {
      piiProbeBtn.addEventListener("click", () => {
        const { result } = this.state.runRawPiiRejectionProbe();
        this.renderAlertPanel("crimson", "ZERO-PII GUARD TRIGGERED · RAW SSN PROBE REJECTED", result);
        this.renderTraceStream();
        this.syncBadge("blocked");
      });
    }

    if (cnAuditBtn) {
      cnAuditBtn.addEventListener("click", () => {
        this.activeJurisdiction = "CN-NFRA";
        updatePillActive();
        if (categorySelect) categorySelect.value = "SHORT_TERM_RENEWAL";
        if (keywordInput) keywordInput.value = "";
        const { result } = this.state.runCnShortTermComplianceProbe();
        this.renderLookupOutput(result);
        if (result.complianceAssessment) {
          this.renderAlertPanel(
            "crimson",
            "CN SHORT-TERM COMPLIANCE AUDIT · 银保监办发〔2021〕7号 VIOLATION DETECTED",
            result.complianceAssessment,
          );
        }
        this.renderTraceStream();
        this.syncBadge("protected");
      });
    }

    updatePillActive();
  }

  executeLookup() {
    const category = document.getElementById("filter-category")?.value || "";
    const keyword = document.getElementById("filter-keyword")?.value || "";
    const { result } = this.state.queryRules({
      jurisdiction: this.activeJurisdiction,
      category,
      keyword,
    });
    if (!result.ok) {
      const tone = Array.isArray(result.blockedCategories) && result.blockedCategories.length
        ? "crimson"
        : "amber";
      const heading = tone === "crimson"
        ? "ZERO-PII GUARD TRIGGERED · QUERY REFUSED WITHOUT ECHOING INPUT"
        : "QUERY REFUSED";
      this.renderAlertPanel(tone, heading, result);
      this.syncBadge(tone === "crimson" ? "blocked" : "caution");
    } else {
      this.hideAlertPanel();
      this.renderLookupOutput(result);
      this.syncBadge("protected");
    }
    this.renderTraceStream();
  }

  renderAlertPanel(tone, title, payload) {
    const panel = document.getElementById("probe-alert");
    if (!panel) return;
    panel.hidden = false;
    panel.className = `alert-panel ${tone}`;
    panel.replaceChildren();

    const head = el("div", "alert-head");
    head.append(
      el("span", "alert-title", title),
      el("span", "chip " + tone, tone === "crimson" ? "0 B ECHOED" : "REFUSED"),
    );

    const pre = el("pre", "alert-json", JSON.stringify(payload, null, 2));
    panel.append(head, pre);
  }

  hideAlertPanel() {
    const panel = document.getElementById("probe-alert");
    if (panel) {
      panel.hidden = true;
      panel.replaceChildren();
    }
  }

  renderLookupOutput(result) {
    const list = document.getElementById("rule-list");
    const countNode = document.getElementById("rule-count-label");
    if (!list) return;

    const rules = Array.isArray(result?.rules) ? result.rules : [];
    if (countNode) {
      countNode.textContent = `${rules.length} verified record${rules.length === 1 ? "" : "s"} · piiCheck: CLEAN`;
    }

    list.replaceChildren();
    if (rules.length === 0) {
      list.append(
        el(
          "p",
          "rule-summary",
          "No statutory rules matched this jurisdiction/category/keyword filter. Clear filters to view all 6 verified records.",
        ),
      );
      return;
    }

    for (const rule of rules) {
      const row = el("article", "rule-row");
      row.setAttribute("data-rule-id", rule.ruleId);

      const meta = el("div", "rule-meta");
      meta.append(
        el("span", "chip cyan", rule.jurisdiction),
        el("span", "chip", rule.category),
        el("span", "chip emerald", rule.quotePolicy),
        el("span", "chip", `eff. ${rule.effectiveDate}`),
      );

      const citation = el("h3", "rule-citation", rule.citation);
      const title = el("p", "rule-official-title", `${rule.ruleId} — ${rule.officialTitle}`);
      const summary = el("p", "rule-summary", rule.operationalSummary);

      const metrics = el("div", "rule-metrics");
      for (const pillText of formatDeadlinePillList(rule)) {
        metrics.append(el("span", "chip", pillText));
      }

      const footer = el("div", "rule-footer");
      const links = el("div", "source-links");
      const primaryLink = el("a", "source-link", `Official Source -> ${new URL(rule.primarySourceUrl).hostname}`);
      primaryLink.href = rule.primarySourceUrl;
      primaryLink.target = "_blank";
      primaryLink.rel = "noopener noreferrer";
      links.append(primaryLink);

      if (Array.isArray(rule.companionUrls) && rule.companionUrls.length > 0) {
        const secondaryLink = el("a", "source-link", `Companion -> ${new URL(rule.companionUrls[0]).hostname}`);
        secondaryLink.href = rule.companionUrls[0];
        secondaryLink.target = "_blank";
        secondaryLink.rel = "noopener noreferrer";
        links.append(secondaryLink);
      }
      footer.append(links);

      const details = el("details", "rule-details");
      const summaryToggle = el("summary", "", "Inspect structured rules, prohibitions & verification gate");
      const body = el("div", "rule-details-body");

      const rightsCol = el("div");
      rightsCol.append(el("h4", "", "Consumer Rights"));
      const rightsList = el("ul");
      for (const item of rule.structuredRule?.consumerRights || []) {
        rightsList.append(el("li", "", item));
      }
      rightsCol.append(rightsList);

      const prohibCol = el("div");
      prohibCol.append(el("h4", "", "Prohibited Practices"));
      const prohibList = el("ul");
      for (const item of rule.structuredRule?.prohibitedPractices || []) {
        prohibList.append(el("li", "", item));
      }
      prohibCol.append(prohibList);

      const note = el("p", "rule-note", rule.verbatimCrossCheckNote);
      body.append(rightsCol, prohibCol, note);
      details.append(summaryToggle, body);

      row.append(meta, citation, title, summary);
      if (metrics.childElementCount > 0) {
        row.append(metrics);
      }
      row.append(footer, details);
      list.append(row);
    }
  }

  bindDeadlines() {
    const jurSelect = document.getElementById("dl-jurisdiction");
    const typeSelect = document.getElementById("dl-claim-type");
    const form = document.getElementById("deadline-form");
    const presetButtons = document.querySelectorAll("[data-deadline-preset]");

    const syncClaimTypeOptions = (jurisdiction, preferredType) => {
      if (!typeSelect) return;
      const allowed = CLAIM_TRACK_META.filter((item) => item.jurisdiction === jurisdiction);
      typeSelect.replaceChildren();
      for (const item of allowed) {
        const option = new Option(item.label, item.id);
        typeSelect.append(option);
      }
      if (preferredType && allowed.some((item) => item.id === preferredType)) {
        typeSelect.value = preferredType;
      } else if (allowed[0]) {
        typeSelect.value = allowed[0].id;
      }
    };

    if (jurSelect) {
      jurSelect.addEventListener("change", () => {
        syncClaimTypeOptions(jurSelect.value);
      });
    }

    for (const btn of presetButtons) {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-deadline-preset") || "usEr";
        this.applyDeadlinePreset(key);
      });
    }

    if (form) {
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        this.executeDeadlineCheck();
      });
    }

    this._syncClaimTypeOptions = syncClaimTypeOptions;
  }

  applyDeadlinePreset(presetKey) {
    const preset = this.state.getPresetDates(presetKey);
    const jurSelect = document.getElementById("dl-jurisdiction");
    const detInput = document.getElementById("dl-determination-date");
    const auditInput = document.getElementById("dl-audit-date");
    const urgentBox = document.getElementById("dl-urgent");

    if (jurSelect) jurSelect.value = preset.jurisdiction;
    if (this._syncClaimTypeOptions) {
      this._syncClaimTypeOptions(preset.jurisdiction, preset.claimType);
    }
    if (detInput) detInput.value = preset.determinationDate;
    if (auditInput) auditInput.value = preset.auditDate;
    if (urgentBox) urgentBox.checked = Boolean(preset.urgent);

    this.executeDeadlineCheck();
  }

  executeDeadlineCheck() {
    const jurisdiction = document.getElementById("dl-jurisdiction")?.value || "US-FED";
    const claimType = document.getElementById("dl-claim-type")?.value || "er-surprise-eob";
    const determinationDate = document.getElementById("dl-determination-date")?.value || "";
    const auditDate = document.getElementById("dl-audit-date")?.value || this.state.auditDate;
    const urgent = Boolean(document.getElementById("dl-urgent")?.checked);

    const { result } = this.state.computeDeadlines({
      jurisdiction,
      claimType,
      determinationDate,
      auditDate,
      urgent,
    });
    this.renderDeadlineResult(result);
    this.renderTraceStream();
  }

  renderDeadlineResult(result) {
    const container = document.getElementById("deadline-results");
    if (!container) return;
    container.replaceChildren();

    if (!result || !result.ok) {
      const err = el("div", "alert-panel amber");
      err.append(
        el("span", "alert-title", "DEADLINE CHECK REFUSED"),
        el("pre", "alert-json", JSON.stringify(result, null, 2)),
      );
      container.append(err);
      return;
    }

    for (const track of result.tracks) {
      const row = el("div", `track-row status-${track.status}`);
      const head = el("div", "track-head");
      head.append(el("span", "track-name", track.trackName));

      const statusTone =
        track.status === "CRITICAL_72H"
          ? "amber"
          : track.status === "OVERDUE" || track.status === "EXPIRED"
            ? "crimson"
            : "emerald";
      head.append(el("span", `chip ${statusTone}`, track.status));

      const metrics = el("div", "track-metrics");
      const mDeadline = el("span");
      mDeadline.append("Deadline: ", el("strong", "", track.deadlineIso));
      const mRemain = el("span");
      if (track.overdueDays > 0) {
        mRemain.append("Overdue: ", el("strong", "", `+${track.overdueDays}d`));
      } else if (track.status === "CRITICAL_72H") {
        mRemain.append("Window: ", el("strong", "", `<= ${track.remainingHours}h`));
      } else {
        mRemain.append("Remaining: ", el("strong", "", `${track.remainingDays}d (${track.remainingHours}h)`));
      }
      const mCite = el("span", "", track.citation);
      metrics.append(mDeadline, mRemain, mCite);

      row.append(head, metrics);
      if (track.note) {
        row.append(el("p", "track-note", track.note));
      }
      container.append(row);
    }
  }

  bindPeerComposer() {
    const modeButtons = document.querySelectorAll("[data-snippet-mode]");
    const copyBtn = document.getElementById("btn-copy-snippet");
    const copyStatus = document.getElementById("copy-status");

    for (const btn of modeButtons) {
      btn.addEventListener("click", () => {
        this.snippetMode = btn.getAttribute("data-snippet-mode") || "hocon";
        for (const item of modeButtons) {
          const active = item.getAttribute("data-snippet-mode") === this.snippetMode;
          item.classList.toggle("active", active);
          item.setAttribute("aria-pressed", active ? "true" : "false");
        }
        this.renderSnippet();
      });
    }

    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        const text =
          this.snippetMode === "manifest"
            ? this.snippets.manifestSnippet
            : this.snippets.hoconFiveLine;
        try {
          if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            await navigator.clipboard.writeText(text);
          }
          if (copyStatus) {
            copyStatus.textContent = "Copied 5-line peer integration snippet to clipboard.";
          }
        } catch {
          if (copyStatus) {
            copyStatus.textContent = "Select snippet text above to copy (clipboard API restricted).";
          }
        }
      });
    }

    const netUrlEl = document.getElementById("bridge-network-url");
    if (netUrlEl) {
      netUrlEl.textContent = this.snippets.networkUrl;
    }
  }

  renderSnippet() {
    const codeNode = document.getElementById("peer-snippet-code");
    if (!codeNode) return;
    codeNode.textContent =
      this.snippetMode === "manifest"
        ? this.snippets.manifestSnippet
        : this.snippets.hoconFiveLine;
  }

  bindTraceControls() {
    const clearBtn = document.getElementById("btn-clear-trace");
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        this.state.clearTraces();
        this.renderTraceStream();
      });
    }
  }

  bindRuntimeTrace() {
    const attach = (traceBus) => {
      if (!traceBus || this.traceBound || typeof traceBus.addEventListener !== "function") return;
      this.traceBound = true;
      traceBus.addEventListener("event", (event) => {
        const recorded = this.state.recordRuntimeTraceEvent(event.detail);
        if (recorded) {
          this.renderTraceStream();
          this.syncBadge("protected");
        }
      });
    };

    if (window.__nsweb?.trace) {
      attach(window.__nsweb.trace);
    }
    window.addEventListener("statutory-desk:runtime-ready", (event) => {
      attach(event.detail?.trace || event.detail?.engine?.trace);
    });
  }

  renderTraceStream() {
    const stream = document.getElementById("trace-stream");
    const totalEl = document.getElementById("stat-total");
    const cleanEl = document.getElementById("stat-clean");
    const blockedEl = document.getElementById("stat-blocked");

    if (totalEl) totalEl.textContent = String(this.state.totalInvocations);
    if (cleanEl) cleanEl.textContent = String(this.state.cleanInvocations);
    if (blockedEl) blockedEl.textContent = String(this.state.piiBlockedCount);

    if (!stream) return;
    stream.replaceChildren();

    if (this.state.traces.length === 0) {
      stream.append(el("p", "rule-note", "No trace events yet. Query a statutory rule or trigger a probe."));
      return;
    }

    for (const entry of this.state.traces) {
      const row = el("div", `trace-row status-${entry.status}`);
      row.append(
        el("span", "trace-dt", entry.deltaLabel),
        el("span", "trace-src", entry.source),
        el("span", "trace-detail", `${entry.tool} — ${entry.detail}`),
        el("span", `trace-badge ${entry.status}`, entry.status),
      );
      stream.append(row);
    }
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  const bootDesk = () => {
    const app = new StatutoryDeskApp();
    window.__statutoryDeskApp = app;
    app.mount();
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootDesk, { once: true });
  } else {
    bootDesk();
  }
}

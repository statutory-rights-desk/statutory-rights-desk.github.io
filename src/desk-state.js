// Pure DOM-free state wrapper for the StatutoryRights Desk (Origin 2) standalone console.
// Wraps domain-core + pii-airlock for zero-key exploration, deadline math, zero-PII probe
// verification, live trace logging, and 5-line third-party peer snippet generation.
import {
  CLAIM_TYPES,
  JURISDICTION_CODES,
  STATUTORY_CATEGORIES,
  STATUTORY_CORPUS,
  checkAppealDeadline,
  getDefaultAuditDate,
  isValidIsoDate,
  listJurisdictions,
  lookupStatutoryRights,
  shiftIsoDate,
} from "../lib/domain-core/index.js";
import { detectRawPii, redact } from "../lib/pii-airlock/index.js";

export const DEFAULT_PUBLIC_ORIGIN = "https://statutory-rights-desk.github.io";

export const CLAIM_TRACK_META = Object.freeze([
  { id: "er-surprise-eob", jurisdiction: "US-FED", label: "US ER Surprise EOB (No Surprises Act + 180d Appeal)" },
  { id: "oncology-urgent-denial", jurisdiction: "US-FED", label: "US Urgent Oncology Denial (72h Expedited IRO + HIPAA 30d)" },
  { id: "pre-service-denial", jurisdiction: "US-FED", label: "US Pre-Service Prior Auth Denial (15d / 180d)" },
  { id: "post-service-denial", jurisdiction: "US-FED", label: "US Post-Service Claim Denial (30d / 180d)" },
  { id: "hipaa-records-request", jurisdiction: "US-FED", label: "US HIPAA Clinical Records Access (30d / +30d max)" },
  { id: "cn-complex-claim", jurisdiction: "CN-NFRA", label: "CN Complex Claim Adjudication & Notice (30d / 3d / 10d)" },
]);

export const DEADLINE_PRESETS = Object.freeze({
  usEr: {
    label: "US ER EOB (-14d)",
    jurisdiction: "US-FED",
    claimType: "er-surprise-eob",
    daysAgo: 14,
    urgent: false,
  },
  usOncology: {
    label: "US Oncology Urgent (-22d)",
    jurisdiction: "US-FED",
    claimType: "oncology-urgent-denial",
    daysAgo: 22,
    urgent: true,
  },
  cnComplex: {
    label: "CN Complex Claim (-36d)",
    jurisdiction: "CN-NFRA",
    claimType: "cn-complex-claim",
    daysAgo: 36,
    urgent: false,
  },
});

export function createZeroEchoPiiScanner() {
  return (text) => {
    const detected = detectRawPii(text);
    if (detected.hasPii) {
      return detected;
    }
    const probe = redact(text);
    if (probe.stats && probe.stats.totalMasked > 0) {
      return {
        hasPii: true,
        matches: probe.findings.map((finding) => ({ category: finding.category })),
      };
    }
    return detected;
  };
}

/**
 * Generates concise 5-line third-party peer integration snippets so ANY Open Agentic Website
 * can connect to StatutoryRights Desk over the public read-only action bridge.
 */
export function buildPeerSnippets(originUrl = DEFAULT_PUBLIC_ORIGIN) {
  const normalized = String(originUrl || DEFAULT_PUBLIC_ORIGIN).replace(/\/+$/, "");
  const isLoopback = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(normalized);
  const peerOrigin = normalized.startsWith("https://") || isLoopback
    ? normalized
    : DEFAULT_PUBLIC_ORIGIN;
  const networkUrl = `${peerOrigin}/statutory_rights`;

  return {
    origin: peerOrigin,
    networkUrl,
    hoconFiveLine: [
      `// 1. Add to your front agent's tools[] & link_labels in network.hocon:`,
      `"tools": ["website_get_site_state", "${networkUrl}"],`,
      `"link_labels": { "${networkUrl}": "StatutoryRights Desk" },`,
      `// 2. Allow Origin 2 in agent-manifest.json (peer_policy.mode: "closed"):`,
      `"allowed_peers": ["${peerOrigin}"]`,
    ].join("\n"),
    manifestSnippet: JSON.stringify(
      {
        allowed_peers: [peerOrigin],
        peer_policy: {
          mode: "closed",
          deny_origins: [],
          note: "Calls StatutoryRights Desk (zero-PII public statutory peer) after visitor consent.",
        },
        partner_network_url: networkUrl,
        bridge_tools: [
          "list_jurisdictions",
          "lookup_statutory_rights",
          "check_appeal_deadline",
        ],
      },
      null,
      2,
    ),
  };
}

/**
 * Stateless query facade + local console trace telemetry buffer.
 */
export class DeskState {
  constructor({ auditDate, piiScanner } = {}) {
    this.auditDate = isValidIsoDate(auditDate) ? auditDate : getDefaultAuditDate();
    this.piiScanner = piiScanner || createZeroEchoPiiScanner();
    this.startedAtMs = Date.now();
    this.traces = [];
    this.totalInvocations = 0;
    this.cleanInvocations = 0;
    this.piiBlockedCount = 0;
    this.maxTraces = 40;
  }

  getJurisdictionsMeta() {
    return listJurisdictions();
  }

  getAllRules() {
    return [...STATUTORY_CORPUS];
  }

  getPresetDates(presetKey) {
    const preset = DEADLINE_PRESETS[presetKey] || DEADLINE_PRESETS.usEr;
    return {
      jurisdiction: preset.jurisdiction,
      claimType: preset.claimType,
      determinationDate: shiftIsoDate(this.auditDate, -preset.daysAgo),
      auditDate: this.auditDate,
      urgent: preset.urgent,
    };
  }

  appendTrace({ source = "CONSOLE", tool = "system", detail = "", status = "PASS" }) {
    const elapsedMs = Math.max(0, Date.now() - this.startedAtMs);
    const entry = {
      id: `${Date.now()}-${this.traces.length + 1}`,
      deltaLabel: `+${elapsedMs}ms`,
      source,
      tool,
      detail,
      status,
    };
    this.traces.unshift(entry);
    if (this.traces.length > this.maxTraces) {
      this.traces.length = this.maxTraces;
    }
    return entry;
  }

  clearTraces() {
    this.traces = [];
  }

  /**
   * Filters rules across ALL or a single jurisdiction via the real zero-PII lookup guard.
   */
  queryRules({ jurisdiction = "ALL", category = "", keyword = "", policyTermDays, marketingFlags } = {}) {
    const cleanCategory = category || undefined;
    const cleanKeyword = typeof keyword === "string" && keyword.trim() ? keyword.trim() : undefined;

    if (jurisdiction === "ALL") {
      const usRes = lookupStatutoryRights(
        { jurisdiction: "US-FED", category: cleanCategory, keyword: cleanKeyword },
        { piiScanner: this.piiScanner },
      );
      if (!usRes.ok) {
        return this._recordLookupOutcome("ALL", usRes);
      }
      const cnRes = lookupStatutoryRights(
        {
          jurisdiction: "CN-NFRA",
          category: cleanCategory,
          keyword: cleanKeyword,
          policyTermDays,
          marketingFlags,
        },
        { piiScanner: this.piiScanner },
      );
      if (!cnRes.ok) {
        return this._recordLookupOutcome("ALL", cnRes);
      }
      const combined = {
        ok: true,
        corpusVersion: usRes.corpusVersion,
        corpusSha256: usRes.corpusSha256,
        jurisdiction: "ALL",
        category: cleanCategory ?? null,
        matchedCount: usRes.rules.length + cnRes.rules.length,
        rules: [...usRes.rules, ...cnRes.rules],
        complianceAssessment: cnRes.complianceAssessment,
        piiCheck: "CLEAN",
        disclaimer: usRes.disclaimer,
      };
      return this._recordLookupOutcome("ALL", combined);
    }

    const res = lookupStatutoryRights(
      {
        jurisdiction,
        category: cleanCategory,
        keyword: cleanKeyword,
        policyTermDays,
        marketingFlags,
      },
      { piiScanner: this.piiScanner },
    );
    return this._recordLookupOutcome(jurisdiction, res);
  }

  _recordLookupOutcome(scopeLabel, result) {
    this.totalInvocations += 1;
    if (!result.ok && Array.isArray(result.blockedCategories) && result.blockedCategories.length > 0) {
      this.piiBlockedCount += 1;
      const entry = this.appendTrace({
        source: "GUARD",
        tool: "lookup_statutory_rights",
        detail: `RAW_PII_REJECTED [${result.blockedCategories.join(", ")}] · 0 B echoed`,
        status: "BLOCKED",
      });
      return { result, traceEntry: entry };
    }
    if (!result.ok) {
      const entry = this.appendTrace({
        source: "CONSOLE",
        tool: "lookup_statutory_rights",
        detail: result.reason || "Refused invalid filter",
        status: "WARN",
      });
      return { result, traceEntry: entry };
    }
    this.cleanInvocations += 1;
    const complianceNote = result.complianceAssessment
      ? ` · CN compliance=${result.complianceAssessment.status}`
      : "";
    const entry = this.appendTrace({
      source: "CONSOLE",
      tool: "lookup_statutory_rights",
      detail: `${scopeLabel} -> ${result.matchedCount} rule(s) · piiCheck=CLEAN${complianceNote}`,
      status: "PASS",
    });
    return { result, traceEntry: entry };
  }

  /**
   * Executes the live Zero-PII Rejection Test with an explicitly synthetic invalid SSN (900-12-3456).
   */
  runRawPiiRejectionProbe() {
    const res = lookupStatutoryRights(
      {
        jurisdiction: "US-FED",
        keyword: "SSN 900-12-3456 emergency denial",
      },
      { piiScanner: this.piiScanner },
    );
    return this._recordLookupOutcome("PII-PROBE", res);
  }

  /**
   * Executes a deterministic China short-term renewal compliance audit under 银保监办发〔2021〕7号.
   */
  runCnShortTermComplianceProbe() {
    const res = lookupStatutoryRights(
      {
        jurisdiction: "CN-NFRA",
        category: "SHORT_TERM_RENEWAL",
        policyTermDays: 365,
        marketingFlags: ["自动续保", "承诺续保", "终身限额"],
      },
      { piiScanner: this.piiScanner },
    );
    return this._recordLookupOutcome("CN-NFRA", res);
  }

  /**
   * Executes deterministic statutory appeal deadline calculation.
   */
  computeDeadlines(params) {
    const result = checkAppealDeadline(params);
    this.totalInvocations += 1;
    if (!result.ok) {
      const entry = this.appendTrace({
        source: "CONSOLE",
        tool: "check_appeal_deadline",
        detail: result.reason || "Invalid deadline parameters",
        status: "WARN",
      });
      return { result, traceEntry: entry };
    }
    this.cleanInvocations += 1;
    const primary = result.primaryDeadline;
    const summary = primary
      ? `${params.claimType} -> ${primary.status} (${primary.deadlineIso}, ${primary.remainingDays}d)`
      : `${params.claimType} -> ${result.tracks.length} tracks`;
    const entry = this.appendTrace({
      source: "CONSOLE",
      tool: "check_appeal_deadline",
      detail: summary,
      status: primary && (primary.status === "OVERDUE" || primary.status === "EXPIRED") ? "WARN" : "PASS",
    });
    return { result, traceEntry: entry };
  }

  /**
   * Syncs official runtime TraceBus events without ever mutating DOM inside read actions.
   */
  recordRuntimeTraceEvent(ev) {
    if (!ev || typeof ev !== "object") return null;
    if (ev.kind === "tool_call" && ev.phase === "end") {
      const toolName = String(ev.tool || ev.name || "website_tool");
      const failed = ev.status === "error";
      this.totalInvocations += 1;
      if (!failed) {
        this.cleanInvocations += 1;
      }
      const duration = Number.isFinite(ev.durationMs) ? `${Math.round(ev.durationMs)}ms` : "done";
      return this.appendTrace({
        source: "AGENT",
        tool: toolName,
        detail: failed
          ? `${toolName} error (${duration})`
          : `${toolName} succeeded (${duration}) · 0 B PII`,
        status: failed ? "WARN" : "PASS",
      });
    }
    return null;
  }
}

export { CLAIM_TYPES, JURISDICTION_CODES, STATUTORY_CATEGORIES };

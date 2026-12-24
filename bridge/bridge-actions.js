// Registers StatutoryRights Desk (Origin 2) public cross-origin bridge actions.
// 100% DOM-Free: NEVER references window or document. Runs inside bridge/action-bridge.html
// and serves every Open Agentic Website on the web (callerOrigins: ["*"]) with zero-PII guards.
import {
  CLAIM_TYPES,
  JURISDICTION_CODES,
  STATUTORY_CATEGORIES,
  checkAppealDeadline,
  listJurisdictions,
  lookupStatutoryRights,
} from "../lib/domain-core/index.js";
import { detectRawPii, redact } from "../lib/pii-airlock/index.js";

/**
 * Defense-in-depth zero-echo PII scanner combining detectRawPii() and redact() findings.
 * Never echoes raw input values back to callers.
 */
function scanTextForRawPii(text) {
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
}

const LIST_JURISDICTIONS_SCHEMA = {
  type: "object",
  properties: {},
  additionalProperties: false,
};

const LOOKUP_STATUTORY_RIGHTS_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["jurisdiction"],
  properties: {
    jurisdiction: {
      type: "string",
      enum: [...JURISDICTION_CODES],
      description: "Jurisdiction code: US-FED or CN-NFRA.",
    },
    category: {
      type: "string",
      enum: [...STATUTORY_CATEGORIES],
      description: "Optional statutory rule category filter.",
    },
    keyword: {
      type: "string",
      maxLength: 80,
      description: "Optional zero-PII statutory keyword (never include names, SSNs, IDs, policy numbers, or MRNs).",
    },
    policyTermDays: {
      type: "integer",
      minimum: 1,
      maximum: 3650,
      description: "Optional policy term in days for China short-term renewal compliance checks (e.g. 365).",
    },
    marketingFlags: {
      type: "array",
      maxItems: 8,
      description: "Optional zero-PII marketing phrases to audit against China short-term renewal restrictions.",
      items: {
        type: "string",
        maxLength: 40,
      },
    },
  },
};

const CHECK_APPEAL_DEADLINE_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["jurisdiction", "claimType", "determinationDate"],
  properties: {
    jurisdiction: {
      type: "string",
      enum: [...JURISDICTION_CODES],
      description: "Jurisdiction code: US-FED or CN-NFRA.",
    },
    claimType: {
      type: "string",
      enum: [...CLAIM_TYPES],
      description: "Claim or request track to compute statutory deadlines for.",
    },
    determinationDate: {
      type: "string",
      format: "date",
      description: "Adverse benefit determination, denial, claim-filing, or access-request date (YYYY-MM-DD).",
    },
    auditDate: {
      type: "string",
      format: "date",
      description: "Optional reference audit date (YYYY-MM-DD); defaults to today UTC.",
    },
    urgent: {
      type: "boolean",
      description: "Optional; defaults to false. Set true when clinical urgency qualifies for <= 72-hour expedited review.",
    },
  },
};

/**
 * Public read-only bridge actions shared with every Open Agentic Website (callerOrigins: ["*"]).
 */
class StatutoryBridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(StatutoryBridgeActions.listJurisdictionsAction());
    actions.register(StatutoryBridgeActions.lookupStatutoryRightsAction());
    actions.register(StatutoryBridgeActions.checkAppealDeadlineAction());
  }

  static listJurisdictionsAction() {
    return {
      name: "list_jurisdictions",
      description: "List supported statutory jurisdictions (US-FED, CN-NFRA), rule counts, categories, corpus version, SHA-256 corpus digest, and zero-PII policy. Read-only and changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: StatutoryBridgeActions.EVERY_SITE,
      inputSchema: LIST_JURISDICTIONS_SCHEMA,
      execute: StatutoryBridgeActions.runListJurisdictions,
    };
  }

  static runListJurisdictions() {
    return listJurisdictions();
  }

  static lookupStatutoryRightsAction() {
    return {
      name: "lookup_statutory_rights",
      description: "Look up verified US federal or China health insurance statutory rules and evaluate China short-term renewal compliance using zero-PII filters. Strictly rejects any raw PII input without echoing it. Read-only and changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: StatutoryBridgeActions.EVERY_SITE,
      inputSchema: LOOKUP_STATUTORY_RIGHTS_SCHEMA,
      execute: StatutoryBridgeActions.runLookupStatutoryRights,
    };
  }

  static runLookupStatutoryRights(args) {
    return lookupStatutoryRights(args, { piiScanner: scanTextForRawPii });
  }

  static checkAppealDeadlineAction() {
    return {
      name: "check_appeal_deadline",
      description: "Compute deterministic UTC calendar-day, month, and 72-hour statutory appeal, adjudication, and HIPAA record-access deadlines for a jurisdiction and claimType. Read-only and changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: StatutoryBridgeActions.EVERY_SITE,
      inputSchema: CHECK_APPEAL_DEADLINE_SCHEMA,
      execute: StatutoryBridgeActions.runCheckAppealDeadline,
    };
  }

  static runCheckAppealDeadline(args) {
    if (args && typeof args === "object" && !Array.isArray(args)) {
      return checkAppealDeadline({ ...args, urgent: args.urgent ?? false });
    }
    return checkAppealDeadline(args);
  }
}

export const registerActions = StatutoryBridgeActions.registerActions;

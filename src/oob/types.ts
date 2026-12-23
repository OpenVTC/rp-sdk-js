/**
 * Local wire types for the `auth/oob/*` Trust Task family (base design
 * section 10, plus contract C5).
 *
 * TODO: replace with generated trust-tasks types once `dtgwg-trust-tasks-tf`
 * publishes the `auth/oob/*` bindings.
 */

// TODO: replace with generated trust-tasks types
export const OOB_TYPE_BASE = "https://trusttasks.org/spec/auth/oob";

/**
 * The one version of each task this SDK speaks. These are the versions
 * Appendix J of the VTI spec lists as the minimum for an identity at key
 * assurance level 2 or 3: the service's step 1 and step 2 responses
 * (`claim/0.4`, `prove/0.6`) and the member's grant (`grant/0.5`, carried in
 * `respond/0.5`) are all signed for `authentication`, by an `operational` key
 * (VTI-KEY-087 to VTI-KEY-089); `redeem/0.7` answers "not yet" with a next
 * step and a decline with a response (VTI-OPS-030). Earlier versions are not
 * served: each one before these requires an `assertionMethod` proof on step 1,
 * step 2 or the grant, which a level-2 or level-3 identity cannot make
 * (VTI-KEY-087, and `respond/0.5` service item 2).
 */
// TODO: replace with generated trust-tasks types
export const OOB_TYPES = {
  request: `${OOB_TYPE_BASE}/request/0.3`,
  claim: `${OOB_TYPE_BASE}/claim/0.4`,
  prove: `${OOB_TYPE_BASE}/prove/0.6`,
  identify: `${OOB_TYPE_BASE}/identify/0.2`,
  respond: `${OOB_TYPE_BASE}/respond/0.5`,
  grant: `${OOB_TYPE_BASE}/grant/0.5`,
  redeem: `${OOB_TYPE_BASE}/redeem/0.7`,
  cancel: `${OOB_TYPE_BASE}/cancel/0.1`,
} as const;

/** The framework error document type the VTC answers refusals with. */
export const TRUST_TASK_ERROR_TYPE =
  "https://trusttasks.org/spec/trust-task-error/0.5";

/**
 * The framework's next-step document: `redeem/0.7` answers a poll before
 * approval with one, not with an error.
 */
export const TRUST_TASK_NEXT_STEP_TYPE =
  "https://trusttasks.org/spec/trust-task-next-step/0.1";

export type OobTask = keyof typeof OOB_TYPES;

/** The only purpose this SDK serves; `deviceEnrol` is refused. */
// TODO: replace with generated trust-tasks types
export type OobPurpose = "login";
// TODO: replace with generated trust-tasks types
export type OobMode = "scan";

/** A signed Trust-Task document as it travels on the wire. */
// TODO: replace with generated trust-tasks types
export interface OobDocument<P = unknown> {
  id: string;
  type: string;
  issuer: string;
  recipient?: string;
  issuedAt?: string;
  expiresAt?: string;
  threadId?: string;
  parentThreadId?: string;
  payload: P;
  proof?: {
    type: string;
    cryptosuite: string;
    verificationMethod: string;
    proofPurpose: string;
    created?: string;
    proofValue: string;
  };
}

// TODO: replace with generated trust-tasks types
export interface RequestPayload {
  purpose: OobPurpose;
  mode: OobMode;
}

/**
 * `claimClosesAt` is an RFC 3339 date-time (`request/0.2` on); the starter
 * converts it to the integer epoch seconds of the link's `_exp`.
 */
// TODO: replace with generated trust-tasks types
export interface RequestResponse {
  requestId: string;
  claimClosesAt: string;
  ext?: Record<string, unknown>;
}

// TODO: replace with generated trust-tasks types
export interface ClaimPayload {
  requestId: string;
}

// TODO: replace with generated trust-tasks types
export interface Step1Response {
  requestId: string;
  service: { did: string; name: string };
  origin: string;
  purpose: OobPurpose;
  /** RFC 3339 date-time (`claim/0.2` on). */
  decisionClosesAt: string;
}

// TODO: replace with generated trust-tasks types
export interface IdentifyPayload {
  requestId: string;
  approverKey: string;
  enteredNumber: string;
}

// TODO: replace with generated trust-tasks types
export interface ProvePayload {
  identify: OobDocument<IdentifyPayload>;
}

// TODO: replace with generated trust-tasks types
export interface Step2Response extends Step1Response {
  sessionKey: string;
  requester: {
    location: string;
    browser: string;
    os: string;
    createdAt: string;
    sameNetwork: boolean | "unknown";
  };
  identifiedAs: string;
}

// TODO: replace with generated trust-tasks types
export type GrantDecision = "approve" | "decline";

// TODO: replace with generated trust-tasks types
export interface GrantPayload {
  requestId: string;
  purpose: OobPurpose;
  decision: GrantDecision;
  sessionKey: string;
  approverKey: string;
  origin: string;
  /** Multibase (`z` or `u`) sha2-256 multihash. */
  contextDigest: string;
  /** RFC 3339 date-time; required for `login`. */
  sessionEndsAt: string;
  /**
   * Task families the starter key may sign for as the member. Present only
   * when step 2 offered it; the reference service offers none.
   */
  signingScope?: string[];
}

// TODO: replace with generated trust-tasks types
export interface RespondPayload {
  grant: OobDocument<GrantPayload>;
}

// TODO: replace with generated trust-tasks types
export interface RedeemPayload {
  requestId: string;
}

/**
 * What a successful `redeem` returns in its body. Session material travels as
 * HttpOnly cookies, never here.
 */
// TODO: replace with generated trust-tasks types
export interface RedeemResponse {
  subject: string;
  displayName: string;
  /** RFC 3339 date-time. */
  sessionEndsAt: string;
  amr: string[];
  /**
   * Service extensions under reverse-DNS namespaces. A bearer-token service
   * (such as DID hosting, `com.affinidi.did-hosting`) returns its tokens to
   * the starter here (C9).
   */
  ext?: Record<string, unknown>;
}

/**
 * A `redeem` answer for a request that will not be approved (`redeem/0.5`
 * on). `reason` is only ever beside `declined`, and only for a decline made
 * after the person approved (`redeem/0.7` service item 3b).
 */
// TODO: replace with generated trust-tasks types
export interface RedeemStateResponse {
  state: "declined" | "cancelled";
  reason?: "notAdministrator";
}

/** The `hint` of the next step a held redeem is answered with. */
// TODO: replace with generated trust-tasks types
export interface RedeemPendingHint {
  state: "pending" | "claimed" | "identified";
  matchNumber?: string;
}

/** The payload of a `trust-task-next-step/0.1` document. */
// TODO: replace with generated trust-tasks types
export interface NextStepPayload {
  expects: { typeUri: string; reason?: string; hint?: unknown }[];
  continuation?: "resubmit" | "proceed";
  inResponseTo?: { typeUri: string; id?: string };
  message?: string;
}

// TODO: replace with generated trust-tasks types
export interface RespondResponse {
  status: "approved" | "declined";
}

// TODO: replace with generated trust-tasks types
export interface CancelResponse {
  status: "cancelled";
}

// TODO: replace with generated trust-tasks types
export interface CancelPayload {
  requestId: string;
}

/** Request states (base design 7.2). */
export type OobRequestState =
  | "pending"
  | "claimed"
  | "identified"
  | "approved"
  | "consumed"
  | "declined"
  | "cancelled"
  | "expired";

/**
 * Machine-readable error codes: `auth/oob:*` for the family, and
 * `auth/oob/<task>:*` for codes one task declares (CONVENTIONS.md section 6).
 * `malformedRequest` is the framework's own code.
 */
// TODO: replace with generated trust-tasks types
export const OOB_ERRORS = {
  keyUnsupported: "auth/oob:keyUnsupported",
  rateLimited: "auth/oob:rateLimited",
  requestNotFound: "auth/oob:requestNotFound",
  requestExpired: "auth/oob:requestExpired",
  notClaimant: "auth/oob:notClaimant",
  notStarter: "auth/oob:notStarter",
  notAuthorized: "auth/oob:notAuthorized",
  alreadyDecided: "auth/oob:alreadyDecided",
  purposeUnsupported: "auth/oob/request:purposeUnsupported",
  modeUnsupported: "auth/oob/request:modeUnsupported",
  alreadyClaimed: "auth/oob/claim:alreadyClaimed",
  numberMismatch: "auth/oob/prove:numberMismatch",
  contextMismatch: "auth/oob/respond:contextMismatch",
  malformedRequest: "malformedRequest",
  /** A family task of a version this SDK does not serve. */
  unsupportedVersion: "unsupportedVersion",
} as const;

export type OobErrorCode = (typeof OOB_ERRORS)[keyof typeof OOB_ERRORS];

/** `^[0-9]{2}$`: `matchNumber` and `enteredNumber` for `login` (C9). */
export function isMatchNumber(v: unknown): v is string {
  return typeof v === "string" && /^[0-9]{2}$/.test(v);
}

const RFC3339 =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

/** Epoch ms of an RFC 3339 date-time, the form every instant takes on the wire, or NaN. */
export function parseRfc3339(v: unknown): number {
  return typeof v === "string" && RFC3339.test(v) ? Date.parse(v) : NaN;
}

/** The payload of a `trust-task-error` document. */
export interface TrustTaskErrorPayload {
  code: string;
  message?: string;
  details?: Record<string, unknown>;
}

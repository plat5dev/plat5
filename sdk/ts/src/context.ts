import {
  PLANE_OPERATOR,
  normalizeHeaderEntries,
  type HeaderInput,
  type Verified,
} from "./signing.js";

export const HEADER_MEMBER_ID = "X-Plat5-Member-Id";
export const HEADER_USER_ID = "X-Plat5-User-Id";
export const HEADER_OPERATOR_ID = "X-Plat5-Operator-Id";

export interface Plat5Context {
  requestId?: string;
  memberId?: string;
  userId?: string;
  operatorId?: string;
  /** Node IDs keyed by snake_case kind name (e.g. `organization`, `project`, `cost_center`). */
  nodes: Record<string, string>;
  verified?: Verified | null;
}

const RESERVED_SEGMENTS = new Set([
  "member",
  "user",
  "operator",
  "signature",
  "audit",
  "credential",
]);

const FORBIDDEN_OBJECT_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

/**
 * Formats a snake_case kind slug into its `X-Plat5-<Kind>-Id` header name
 * (e.g. `"cost_center"` -> `"X-Plat5-Cost-Center-Id"`).
 */
export function kindHeaderName(kind: string): string {
  const title = kind
    .split("_")
    .map((part) => (part.length > 0 ? part[0]!.toUpperCase() + part.slice(1) : ""))
    .join("-");
  return `X-Plat5-${title}-Id`;
}

function parseNodeKindHeader(lowerName: string): string | null {
  const prefix = "x-plat5-";
  const suffix = "-id";
  if (
    !lowerName.startsWith(prefix) ||
    !lowerName.endsWith(suffix) ||
    lowerName.length <= prefix.length + suffix.length
  ) {
    return null;
  }
  const middle = lowerName.slice(prefix.length, lowerName.length - suffix.length);
  if (
    RESERVED_SEGMENTS.has(middle) ||
    middle.startsWith("audit-") ||
    middle.startsWith("credential-") ||
    middle.startsWith("allowed-") ||
    middle.startsWith("signature-")
  ) {
    return null;
  }
  const kind = middle.replaceAll("-", "_");
  if (FORBIDDEN_OBJECT_KEYS.has(kind)) {
    return null;
  }
  return kind;
}

/**
 * Extracts Plat5 identity, tenant node chain, and correlation headers from a
 * Fetch `Headers`, Node `IncomingMessage.headers`, or `[name, value][]` array.
 *
 * When `verified` is present with a non-operator plane (e.g. `"customer"`),
 * `operatorId` is omitted so customer-plane requests cannot spoof operator identity.
 */
export function extractPlat5Context(
  headers: HeaderInput,
  verified?: Verified | null,
): Plat5Context {
  const ctx: Plat5Context = {
    nodes: Object.create(null) as Record<string, string>,
  };
  if (verified !== undefined) {
    ctx.verified = verified;
  }

  for (const { name, value } of normalizeHeaderEntries(headers)) {
    const low = name.toLowerCase();
    const trimmed = value.trim();

    if (low === "x-request-id") {
      if (trimmed && ctx.requestId === undefined) ctx.requestId = trimmed;
      continue;
    }
    if (low === "x-plat5-member-id") {
      if (trimmed && ctx.memberId === undefined) ctx.memberId = trimmed;
      continue;
    }
    if (low === "x-plat5-user-id") {
      if (trimmed && ctx.userId === undefined) ctx.userId = trimmed;
      continue;
    }
    if (low === "x-plat5-operator-id") {
      if (trimmed && ctx.operatorId === undefined) ctx.operatorId = trimmed;
      continue;
    }

    const kind = parseNodeKindHeader(low);
    if (kind && trimmed && ctx.nodes[kind] === undefined) {
      ctx.nodes[kind] = trimmed;
    }
  }

  if (verified != null && verified.plane !== PLANE_OPERATOR) {
    delete ctx.operatorId;
  }

  return ctx;
}

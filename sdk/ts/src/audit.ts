export const HEADER_AUDIT_DETAILS = "X-Plat5-Audit-Details";
export const HEADER_AUDIT_CREATED = "X-Plat5-Audit-Created";
export const HEADER_AUDIT_NODES = "X-Plat5-Audit-Nodes";
export const HEADER_AUDIT_MEMBER = "X-Plat5-Audit-Member";

/** Gateway byte cap (4096 bytes) for X-Plat5-Audit-Details. */
export const MAX_AUDIT_DETAILS_BYTES = 4096;
/** Gateway byte cap (128 bytes) for audit ID headers. */
export const MAX_AUDIT_ID_BYTES = 128;
/** Gateway cap (32 IDs) for X-Plat5-Audit-Nodes. */
export const MAX_AUDIT_NODES = 32;

export type MutableHeaders = Headers | Record<string, string>;

function setHeader(target: MutableHeaders, name: string, value: string): void {
  if (target instanceof Headers) {
    target.set(name, value);
  } else {
    target[name] = value;
  }
}

/**
 * Serializes `details` as a single visible-ASCII JSON object within
 * `MAX_AUDIT_DETAILS_BYTES` (4096 bytes). Characters outside visible ASCII
 * (`0x20..0x7e`) are escaped as `\uXXXX` (including UTF-16 surrogate pairs
 * for non-BMP code points such as emoji).
 */
export function encodeAuditDetails(details: Record<string, unknown>): string {
  if (
    typeof details !== "object" ||
    details === null ||
    Array.isArray(details)
  ) {
    throw new Error("audit details must be a single JSON object");
  }
  const raw = JSON.stringify(details);
  if (typeof raw !== "string" || !raw.startsWith("{") || !raw.endsWith("}")) {
    throw new Error("audit details must serialize to a JSON object");
  }

  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += raw[i]!;
    } else {
      out += "\\u" + code.toString(16).padStart(4, "0");
    }
  }
  if (out.length > MAX_AUDIT_DETAILS_BYTES) {
    throw new Error(
      `audit details are ${out.length} bytes, over ${MAX_AUDIT_DETAILS_BYTES}`,
    );
  }
  return out;
}

/**
 * Validates an audit ID: 1..128 bytes of visible ASCII (`0x21..0x7e`) without `/`.
 */
export function validateAuditId(id: string): void {
  if (id.length === 0 || id.length > MAX_AUDIT_ID_BYTES) {
    throw new Error(
      `audit id must be 1..${MAX_AUDIT_ID_BYTES} bytes of visible ASCII without '/'`,
    );
  }
  for (let i = 0; i < id.length; i++) {
    const code = id.charCodeAt(i);
    if (code < 0x21 || code > 0x7e || code === 0x2f /* / */) {
      throw new Error(
        `audit id must be 1..${MAX_AUDIT_ID_BYTES} bytes of visible ASCII without '/'`,
      );
    }
  }
}

export interface AuditHeadersInput {
  details?: Record<string, unknown>;
  created?: string;
  /** Named node chain (root first, 1..32 IDs) for audited user routes. Must be paired with `member`. */
  nodes?: readonly string[];
  /** Member ID in the named tree for audited user routes. Must be paired with `nodes`. */
  member?: string;
}

/**
 * Validates and sets `X-Plat5-Audit-*` headers atomically on `headers`.
 * If any field is invalid, throws without modifying `headers`.
 */
export function setAuditHeaders(
  headers: MutableHeaders,
  input: AuditHeadersInput,
): void {
  let encodedDetails: string | undefined;
  if (input.details !== undefined) {
    encodedDetails = encodeAuditDetails(input.details);
  }
  if (input.created !== undefined) {
    validateAuditId(input.created);
  }

  const hasNodes = input.nodes !== undefined;
  const hasMember = input.member !== undefined;
  if (hasNodes !== hasMember) {
    throw new Error(
      "audit nodes and member must be provided together (both or neither)",
    );
  }
  let joinedNodes: string | undefined;
  if (hasNodes && hasMember) {
    const nodeIds = input.nodes!;
    if (nodeIds.length === 0 || nodeIds.length > MAX_AUDIT_NODES) {
      throw new Error(`audit nodes must contain 1..${MAX_AUDIT_NODES} node ids`);
    }
    for (const id of nodeIds) {
      validateAuditId(id);
      if (id.includes(",")) {
        throw new Error("audit node id must not contain ','");
      }
    }
    validateAuditId(input.member!);
    joinedNodes = nodeIds.join(",");
  }

  if (encodedDetails !== undefined) {
    setHeader(headers, HEADER_AUDIT_DETAILS, encodedDetails);
  }
  if (input.created !== undefined) {
    setHeader(headers, HEADER_AUDIT_CREATED, input.created);
  }
  if (joinedNodes !== undefined && input.member !== undefined) {
    setHeader(headers, HEADER_AUDIT_NODES, joinedNodes);
    setHeader(headers, HEADER_AUDIT_MEMBER, input.member);
  }
}

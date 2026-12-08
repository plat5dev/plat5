import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";

export const HEADER_SIGNATURE = "X-Plat5-Signature";
export const HEADER_CONTENT_DIGEST = "Content-Digest";
export const HEADER_REQUEST_ID = "X-Request-ID";
export const SIGNATURE_VERSION = "v2";

export const PLANE_CUSTOMER = "customer" as const;
export const PLANE_OPERATOR = "operator" as const;

export const DEFAULT_MAX_SKEW_SECONDS = 60;

/**
 * Maximum body size (64 KiB) for which the gateway buffers and computes
 * RFC 9530 Content-Digest by default. When requireBodyDigest is enabled,
 * bodies <= MAX_DIGEST_BODY_BYTES (including 0-byte empty bodies) MUST carry
 * a valid Content-Digest; whenever Content-Digest is present it is ALWAYS
 * verified against the full body regardless of size.
 */
export const MAX_DIGEST_BODY_BYTES = 65536;

/**
 * Default request body buffering limit (1 MiB) for verifyRequest on Request
 * objects when Content-Digest is present.
 */
export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;

export type Plane = typeof PLANE_CUSTOMER | typeof PLANE_OPERATOR;

export interface SigningHeader {
  name: string;
  value: string;
}

export type HeaderInput =
  | Headers
  | ReadonlyArray<readonly [string, string]>
  | ReadonlyArray<SigningHeader>
  | Record<string, string | readonly string[] | undefined>;

export type PublicKeyRingInput =
  | Map<string, Uint8Array>
  | Record<string, Uint8Array | string>
  | string;

export type SignatureErrorCode =
  | "MISSING_SIGNATURE"
  | "INVALID_SIGNATURE"
  | "UNKNOWN_KEY"
  | "EXPIRED_SIGNATURE"
  | "AUTHORITY_MISMATCH"
  | "DIGEST_MISMATCH"
  | "MISSING_DIGEST"
  | "DUPLICATE_HEADER"
  | "BODY_TOO_LARGE"
  | "WRONG_PLANE";

export class Plat5SignatureError extends Error {
  readonly code: SignatureErrorCode;
  readonly status: number;

  constructor(code: SignatureErrorCode, message: string, status?: number) {
    super(message);
    this.name = "Plat5SignatureError";
    this.code = code;
    this.status =
      status ??
      (code === "WRONG_PLANE" ? 403 : code === "BODY_TOO_LARGE" ? 413 : 401);
  }
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from(
  "302e020100300506032b657004220420",
  "hex",
);
const ED25519_KEY_BYTES = 32;
const ED25519_SIG_BYTES = 64;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const KID_RE = /^[A-Za-z0-9._-]{1,64}$/;

function toBytes(data: Uint8Array | string | undefined): Buffer {
  if (data === undefined) {
    return Buffer.alloc(0);
  }
  if (typeof data === "string") {
    return Buffer.from(data, "utf8");
  }
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

function decodeBase64UrlNoPadStrict(raw: string, expectedBytes: number): Buffer {
  if (!BASE64URL_RE.test(raw)) {
    throw new Error("must be base64url without padding");
  }
  const decoded = Buffer.from(raw, "base64url");
  if (decoded.length !== expectedBytes) {
    throw new Error(`must decode to ${expectedBytes} bytes, got ${decoded.length}`);
  }
  if (decoded.toString("base64url") !== raw) {
    throw new Error("non-canonical base64url encoding");
  }
  return decoded;
}

function publicKeyObjectFromRaw(rawPub: Uint8Array): KeyObject {
  const buf = toBytes(rawPub);
  if (buf.length !== ED25519_KEY_BYTES) {
    throw new Error(`public key must be ${ED25519_KEY_BYTES} bytes, got ${buf.length}`);
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, buf]);
  return createPublicKey({ key: spki, format: "der", type: "spki" });
}

function privateKeyObjectFromSeed(seed: Uint8Array): KeyObject {
  const buf = toBytes(seed);
  if (buf.length !== ED25519_KEY_BYTES) {
    throw new Error(`seed must be ${ED25519_KEY_BYTES} bytes, got ${buf.length}`);
  }
  const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, buf]);
  return createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
}

/** Computes RFC 9530 SHA-256 Content-Digest: `sha-256=:<standard_base64>:`. */
export function contentDigest(body: Uint8Array | string): string {
  const sum = createHash("sha256").update(toBytes(body)).digest("base64");
  return `sha-256=:${sum}:`;
}

/** Derives the deterministic 16-char lowercase hex kid from a 32-byte Ed25519 public key. */
export function defaultKid(publicKey: Uint8Array): string {
  return createHash("sha256")
    .update(toBytes(publicKey))
    .digest("hex")
    .slice(0, 16);
}

/** Validates that kid is 1..64 ASCII chars of `[A-Za-z0-9._-]`. */
export function validateKid(kid: string): void {
  if (!KID_RE.test(kid)) {
    throw new Error(
      "kid must be 1 to 64 ASCII characters of [A-Za-z0-9._-]",
    );
  }
}

/** Validates that plane is `"customer"` or `"operator"`. */
export function validatePlane(plane: string): asserts plane is Plane {
  if (plane !== PLANE_CUSTOMER && plane !== PLANE_OPERATOR) {
    throw new Error(
      `plane must be "${PLANE_CUSTOMER}" or "${PLANE_OPERATOR}", got "${plane}"`,
    );
  }
}

/** Derives default kid and raw/base64url public key from a base64url-no-pad 32-byte seed. */
export function publicKeyFromSeed(seedB64Url: string): {
  kid: string;
  publicKey: string;
  rawPublicKey: Uint8Array;
} {
  const seed = decodeBase64UrlNoPadStrict(seedB64Url.trim(), ED25519_KEY_BYTES);
  const priv = privateKeyObjectFromSeed(seed);
  const spki = createPublicKey(priv).export({ format: "der", type: "spki" });
  const rawPub = new Uint8Array(spki.subarray(ED25519_SPKI_PREFIX.length));
  return {
    kid: defaultKid(rawPub),
    publicKey: Buffer.from(rawPub).toString("base64url"),
    rawPublicKey: rawPub,
  };
}

/**
 * Parses a comma-separated list of `<kid>=<base64url_pubkey>` or bare
 * `<base64url_pubkey>` (deriving defaultKid) into a `Map<kid, Uint8Array>`.
 */
export function parsePublicKeys(raw: string): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  const trimmed = raw.trim();
  if (!trimmed) {
    return out;
  }
  for (const part of trimmed.split(",")) {
    const item = part.trim();
    if (!item) {
      continue;
    }
    const eq = item.indexOf("=");
    let kid = "";
    let b64 = item;
    if (eq !== -1) {
      kid = item.slice(0, eq).trim();
      b64 = item.slice(eq + 1).trim();
      validateKid(kid);
    }
    const pub = decodeBase64UrlNoPadStrict(b64, ED25519_KEY_BYTES);
    if (!kid) {
      kid = defaultKid(pub);
    }
    if (out.has(kid)) {
      throw new Error(`duplicate signing key id "${kid}"`);
    }
    out.set(kid, new Uint8Array(pub));
  }
  return out;
}

/**
 * Parses a comma-separated list of lowercase `host[:port]` authorities
 * (e.g. `"identity:3000,identity.internal:3000"`).
 */
export function parseAuthorities(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of trimmed.split(",")) {
    const a = item.trim().toLowerCase();
    if (!a) {
      continue;
    }
    for (let i = 0; i < a.length; i++) {
      const code = a.charCodeAt(i);
      if (
        code <= 0x20 ||
        code >= 0x7f ||
        code === 0x2f /* / */ ||
        code === 0x3f /* ? */ ||
        code === 0x23 /* # */ ||
        code === 0x40 /* @ */
      ) {
        throw new Error(
          `invalid authority "${item}": want host[:port] without scheme, path, or whitespace`,
        );
      }
    }
    if (!seen.has(a)) {
      seen.add(a);
      out.push(a);
    }
  }
  return out;
}

function compareUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

/**
 * Converts Node's `http.IncomingMessage.rawHeaders` flat `[name, value, ...]`
 * array into `[name, value][]` header pairs, preserving duplicate headers as
 * distinct entries.
 *
 * Note: Fetch `Headers` and Node `req.headers` comma-join (or overwrite)
 * duplicate headers before verification sees them. Prefer `fromRawHeaders(req.rawHeaders)`
 * on Node HTTP servers so duplicate `X-Plat5-Signature`, `Content-Digest`,
 * `X-Request-ID`, and repeated `X-Plat5-*` headers are preserved accurately.
 */
export function fromRawHeaders(
  rawHeaders: readonly string[],
): [string, string][] {
  if (rawHeaders.length % 2 !== 0) {
    throw new Error("rawHeaders must contain an even number of elements");
  }
  const out: [string, string][] = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    out.push([rawHeaders[i]!, rawHeaders[i + 1]!]);
  }
  return out;
}

export function normalizeHeaderEntries(
  headers: HeaderInput | undefined,
): SigningHeader[] {
  if (!headers) {
    return [];
  }
  const out: SigningHeader[] = [];
  if (headers instanceof Headers) {
    headers.forEach((value, name) => {
      out.push({ name, value });
    });
    return out;
  }
  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (Array.isArray(item)) {
        out.push({ name: String(item[0]), value: String(item[1]) });
      } else {
        const hdr = item as SigningHeader;
        out.push({ name: hdr.name, value: hdr.value });
      }
    }
    return out;
  }
  for (const [name, rawVal] of Object.entries(headers)) {
    if (rawVal === undefined) {
      continue;
    }
    if (Array.isArray(rawVal)) {
      for (const v of rawVal) {
        out.push({ name, value: v });
      }
    } else {
      out.push({ name, value: rawVal as string });
    }
  }
  return out;
}

export interface CanonicalPayloadInput {
  plane: Plane;
  kid: string;
  timestamp: number;
  authority: string;
  method: string;
  pathAndQuery: string;
  requestId?: string;
  contentDigest?: string;
  headers?: HeaderInput;
}

/**
 * Builds the exact UTF-8 byte sequence signed by X-Plat5-Signature v2,
 * sorting `x-plat5-*` headers by UTF-8 byte order of `(lowercase-name, value)`.
 */
export function canonicalPayload(input: CanonicalPayloadInput): string {
  const entries = normalizeHeaderEntries(input.headers);
  const filtered: SigningHeader[] = [];
  for (const h of entries) {
    const low = h.name.toLowerCase();
    if (low.startsWith("x-plat5-") && low !== "x-plat5-signature") {
      filtered.push({ name: low, value: h.value });
    }
  }
  filtered.sort((a, b) => {
    const byName = compareUtf8(a.name, b.name);
    return byName !== 0 ? byName : compareUtf8(a.value, b.value);
  });

  const lines = [
    SIGNATURE_VERSION,
    input.plane,
    input.kid,
    String(input.timestamp),
    input.authority.trim().toLowerCase(),
    input.method.toUpperCase(),
    input.pathAndQuery,
    input.requestId ?? "",
    input.contentDigest ?? "",
  ];
  let out = lines.join("\n") + "\n";
  for (const h of filtered) {
    out += `${h.name}:${h.value}\n`;
  }
  return out;
}

export interface SignerConfig {
  plane: Plane;
  seed: string;
  kid?: string;
}

export interface Signer {
  readonly plane: Plane;
  readonly kid: string;
  readonly publicKey: Uint8Array;
  readonly publicKeyBase64Url: string;
  sign(input: Omit<CanonicalPayloadInput, "plane" | "kid">): string;
}

/** Creates an Ed25519 X-Plat5-Signature v2 signer from a base64url-no-pad 32-byte seed. */
export function createSignerFromSeed(config: SignerConfig): Signer {
  validatePlane(config.plane);
  const seed = decodeBase64UrlNoPadStrict(config.seed.trim(), ED25519_KEY_BYTES);
  const priv = privateKeyObjectFromSeed(seed);
  const spki = createPublicKey(priv).export({ format: "der", type: "spki" });
  const rawPub = new Uint8Array(spki.subarray(ED25519_SPKI_PREFIX.length));
  const kid = config.kid !== undefined && config.kid.trim() !== ""
    ? config.kid.trim()
    : defaultKid(rawPub);
  validateKid(kid);

  return {
    plane: config.plane,
    kid,
    publicKey: rawPub,
    publicKeyBase64Url: Buffer.from(rawPub).toString("base64url"),
    sign(input) {
      const payload = canonicalPayload({
        ...input,
        plane: config.plane,
        kid,
      });
      const sig = cryptoSign(null, Buffer.from(payload, "utf8"), priv);
      return `${SIGNATURE_VERSION},plane=${config.plane},kid=${kid},t=${input.timestamp},sig=${sig.toString("base64url")}`;
    },
  };
}

export interface SignRequestInput {
  signer?: Signer;
  plane?: Plane;
  seed?: string;
  kid?: string;
  authority: string;
  method: string;
  pathAndQuery: string;
  requestId?: string;
  body?: Uint8Array | string;
  /**
   * Explicit Content-Digest override. When omitted, Content-Digest is computed
   * automatically whenever `body.byteLength <= MAX_DIGEST_BODY_BYTES` (including
   * 0-byte empty bodies).
   */
  contentDigest?: string;
  headers?: HeaderInput;
  timestamp?: number;
}

export interface SignedRequestHeaders {
  signature: string;
  contentDigest: string;
  headers: Record<string, string>;
}

/**
 * Signs a request using X-Plat5-Signature v2 and (when `body.byteLength <=
 * MAX_DIGEST_BODY_BYTES`, including empty bodies) computes RFC 9530 SHA-256
 * Content-Digest. If `requestId` is omitted, extracts `X-Request-ID`
 * case-insensitively from `headers` when present.
 */
export function signRequest(input: SignRequestInput): SignedRequestHeaders {
  const signer =
    input.signer ??
    (() => {
      if (!input.plane || !input.seed) {
        throw new Error("signRequest requires either signer or (plane and seed)");
      }
      return createSignerFromSeed({
        plane: input.plane,
        seed: input.seed,
        kid: input.kid,
      });
    })();

  const bodyBytes = toBytes(input.body);
  let digest = input.contentDigest;
  if (digest === undefined) {
    digest =
      bodyBytes.length <= MAX_DIGEST_BODY_BYTES
        ? contentDigest(bodyBytes)
        : "";
  }
  let requestId = input.requestId;
  if (requestId === undefined && input.headers !== undefined) {
    for (const h of normalizeHeaderEntries(input.headers)) {
      if (h.name.toLowerCase() === "x-request-id") {
        requestId = h.value;
        break;
      }
    }
  }
  const timestamp = input.timestamp ?? Math.floor(Date.now() / 1000);
  const signature = signer.sign({
    timestamp,
    authority: input.authority,
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    requestId: requestId ?? "",
    contentDigest: digest,
    headers: input.headers,
  });

  const outHeaders: Record<string, string> = {
    [HEADER_SIGNATURE]: signature,
  };
  if (digest) {
    outHeaders[HEADER_CONTENT_DIGEST] = digest;
  }
  return { signature, contentDigest: digest, headers: outHeaders };
}

export interface VerifierConfig {
  customerKeys?: PublicKeyRingInput;
  operatorKeys?: PublicKeyRingInput;
  expectedAuthorities?: readonly string[] | string;
  maxSkewSeconds?: number;
  /** Require Content-Digest when `body.byteLength <= MAX_DIGEST_BODY_BYTES` (including empty bodies). Defaults to `true`. */
  requireBodyDigest?: boolean;
  /**
   * Enforce that every request carries a valid signature (fail closed).
   * When `false` (staged rollout), present signatures are still verified while
   * unsigned requests pass through returning `null` from `verifyRequest`.
   * Defaults to `true` in `createVerifier` and `false` in `createVerifierFromEnv`.
   */
  requireSignature?: boolean;
  now?: () => number;
}

export interface VerifyInput {
  method: string;
  pathAndQuery: string;
  authority: string;
  requestId?: string;
  signatureHeader?: string;
  contentDigest?: string;
  body?: Uint8Array | string;
  headers?: HeaderInput;
}

export interface VerifyRequestInput {
  method: string;
  pathAndQuery: string;
  authority: string;
  headers: HeaderInput;
  body?: Uint8Array | string;
}

export interface VerifyRequestOptions {
  body?: Uint8Array | string;
  maxBodyBytes?: number;
  requireSignature?: boolean;
}

export interface Verified {
  plane: Plane;
  kid: string;
  timestamp: number;
}

export interface Verifier {
  readonly enabled: boolean;
  readonly requireSignature: boolean;
  verify(input: VerifyInput): Verified;
  verifyRequest(
    request: Request | VerifyRequestInput,
    options?: VerifyRequestOptions,
  ): Promise<Verified | null>;
}

function parseKeyRingInput(
  input: PublicKeyRingInput | undefined,
): Map<string, KeyObject> {
  const out = new Map<string, KeyObject>();
  if (!input) {
    return out;
  }
  if (typeof input === "string") {
    for (const [kid, raw] of parsePublicKeys(input)) {
      out.set(kid, publicKeyObjectFromRaw(raw));
    }
    return out;
  }
  if (input instanceof Map) {
    for (const [kid, raw] of input) {
      validateKid(kid);
      out.set(kid, publicKeyObjectFromRaw(raw));
    }
    return out;
  }
  for (const [kid, val] of Object.entries(input)) {
    validateKid(kid);
    const raw =
      typeof val === "string"
        ? decodeBase64UrlNoPadStrict(val.trim(), ED25519_KEY_BYTES)
        : toBytes(val);
    out.set(kid, publicKeyObjectFromRaw(raw));
  }
  return out;
}

function parseSignatureHeader(raw: string): {
  plane: Plane;
  kid: string;
  timestamp: number;
  signature: Buffer;
} {
  const trimmed = raw.trim();
  const parts = trimmed.split(",");
  if (parts.length !== 5 || parts[0] !== SIGNATURE_VERSION) {
    if (/,\s*v2,/.test(trimmed)) {
      throw new Plat5SignatureError(
        "DUPLICATE_HEADER",
        "duplicate X-Plat5-Signature header",
      );
    }
    throw new Plat5SignatureError(
      "INVALID_SIGNATURE",
      "invalid X-Plat5-Signature header",
    );
  }
  const seen = new Set<string>();
  let plane: Plane | undefined;
  let kid: string | undefined;
  let timestamp: number | undefined;
  let signature: Buffer | undefined;

  for (const part of parts.slice(1)) {
    const eq = part.indexOf("=");
    if (eq === -1) {
      throw new Plat5SignatureError(
        "INVALID_SIGNATURE",
        "invalid X-Plat5-Signature field",
      );
    }
    const k = part.slice(0, eq);
    const val = part.slice(eq + 1);
    if (seen.has(k)) {
      throw new Plat5SignatureError(
        "INVALID_SIGNATURE",
        `duplicate X-Plat5-Signature field "${k}"`,
      );
    }
    seen.add(k);

    switch (k) {
      case "plane": {
        if (val !== PLANE_CUSTOMER && val !== PLANE_OPERATOR) {
          throw new Plat5SignatureError(
            "INVALID_SIGNATURE",
            "invalid X-Plat5-Signature plane",
          );
        }
        plane = val;
        break;
      }
      case "kid": {
        if (!KID_RE.test(val)) {
          throw new Plat5SignatureError(
            "INVALID_SIGNATURE",
            "invalid X-Plat5-Signature kid",
          );
        }
        kid = val;
        break;
      }
      case "t": {
        if (!/^[1-9][0-9]*$/.test(val)) {
          throw new Plat5SignatureError(
            "INVALID_SIGNATURE",
            "invalid X-Plat5-Signature timestamp",
          );
        }
        const parsed = Number(val);
        if (!Number.isSafeInteger(parsed) || parsed <= 0) {
          throw new Plat5SignatureError(
            "INVALID_SIGNATURE",
            "invalid X-Plat5-Signature timestamp",
          );
        }
        timestamp = parsed;
        break;
      }
      case "sig": {
        try {
          signature = decodeBase64UrlNoPadStrict(val, ED25519_SIG_BYTES);
        } catch {
          throw new Plat5SignatureError(
            "INVALID_SIGNATURE",
            "invalid X-Plat5-Signature sig",
          );
        }
        break;
      }
      default:
        throw new Plat5SignatureError(
          "INVALID_SIGNATURE",
          `unknown X-Plat5-Signature field "${k}"`,
        );
    }
  }

  if (!plane || !kid || timestamp === undefined || !signature) {
    throw new Plat5SignatureError(
      "INVALID_SIGNATURE",
      "incomplete X-Plat5-Signature header",
    );
  }
  return { plane, kid, timestamp, signature };
}

async function readRequestBodyBounded(
  request: Request,
  maxBodyBytes: number,
): Promise<Buffer> {
  if (!request.body) {
    return Buffer.alloc(0);
  }
  const cloned = request.clone();
  if (!cloned.body) {
    return Buffer.alloc(0);
  }
  const reader = cloned.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let finished = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        finished = true;
        break;
      }
      if (value) {
        total += value.byteLength;
        if (total > maxBodyBytes) {
          // Do not await reader.cancel() on a request.clone() tee branch: per
          // WHATWG ReadableStream tee semantics, branch2.cancel() marks branch2
          // canceled synchronously (preventing further buffering) while its
          // returned promise only settles after branch1 (request.body) closes
          // or cancels.
          void reader.cancel().catch(() => {});
          finished = true;
          throw new Plat5SignatureError(
            "BODY_TOO_LARGE",
            `request body exceeds ${maxBodyBytes} bytes`,
          );
        }
        chunks.push(value);
      }
    }
  } catch (err) {
    if (!finished) {
      void reader.cancel().catch(() => {});
    }
    throw err;
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

async function peekRequestBodyExceeds(
  request: Request,
  limitBytes: number,
): Promise<boolean> {
  if (!request.body) {
    return false;
  }
  const cloned = request.clone();
  if (!cloned.body) {
    return false;
  }
  const reader = cloned.body.getReader();
  let total = 0;
  let finished = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        finished = true;
        return false;
      }
      if (value) {
        total += value.byteLength;
        if (total > limitBytes) {
          // Mark the cloned tee branch canceled synchronously without awaiting
          // (see note in readRequestBodyBounded) so the original request.body
          // remains streamable without deadlocking.
          void reader.cancel().catch(() => {});
          finished = true;
          return true;
        }
      }
    }
  } catch (err) {
    if (!finished) {
      void reader.cancel().catch(() => {});
    }
    throw err;
  } finally {
    reader.releaseLock();
  }
}

interface InternalVerifier {
  readonly requireBodyDigest: boolean;
  verifyHeaders(input: Omit<VerifyInput, "body">): {
    verified: Verified;
    digest: string;
  };
  verifyBodyDigest(digest: string, bodyBytes: Buffer): void;
}

const INTERNAL_VERIFIERS = new WeakMap<Verifier, InternalVerifier>();

/** Creates an X-Plat5-Signature v2 verifier with isolated customer/operator key rings. */
export function createVerifier(config: VerifierConfig): Verifier {
  const customerKeys = parseKeyRingInput(config.customerKeys);
  const operatorKeys = parseKeyRingInput(config.operatorKeys);
  const authorities = new Set<string>();
  if (typeof config.expectedAuthorities === "string") {
    for (const a of parseAuthorities(config.expectedAuthorities)) {
      authorities.add(a);
    }
  } else if (config.expectedAuthorities) {
    for (const raw of config.expectedAuthorities) {
      for (const a of parseAuthorities(raw)) {
        authorities.add(a);
      }
    }
  }
  const maxSkewSeconds =
    config.maxSkewSeconds !== undefined && config.maxSkewSeconds > 0
      ? Math.floor(config.maxSkewSeconds)
      : DEFAULT_MAX_SKEW_SECONDS;
  const requireBodyDigest = config.requireBodyDigest ?? true;
  const requireSignature = config.requireSignature ?? true;
  const nowFn = config.now ?? (() => Math.floor(Date.now() / 1000));
  const enabled = customerKeys.size > 0 || operatorKeys.size > 0;

  function verifyHeaders(input: Omit<VerifyInput, "body">): {
    verified: Verified;
    digest: string;
  } {
    const sigRaw = input.signatureHeader?.trim() ?? "";
    if (!sigRaw) {
      throw new Plat5SignatureError(
        "MISSING_SIGNATURE",
        "missing X-Plat5-Signature header",
      );
    }
    const { plane, kid, timestamp, signature } = parseSignatureHeader(sigRaw);
    const keyObj =
      plane === PLANE_CUSTOMER ? customerKeys.get(kid) : operatorKeys.get(kid);
    if (!keyObj) {
      throw new Plat5SignatureError(
        "UNKNOWN_KEY",
        "unknown signing key or wrong plane",
      );
    }

    const nowSec = Math.floor(nowFn());
    if (Math.abs(nowSec - timestamp) > maxSkewSeconds) {
      throw new Plat5SignatureError(
        "EXPIRED_SIGNATURE",
        "signature timestamp outside allowed skew",
      );
    }

    const auth = input.authority.trim().toLowerCase();
    if (!auth || (authorities.size > 0 && !authorities.has(auth))) {
      throw new Plat5SignatureError(
        "AUTHORITY_MISMATCH",
        "request authority not allowed",
      );
    }

    const digest = input.contentDigest?.trim() ?? "";
    if (digest.includes(",")) {
      throw new Plat5SignatureError(
        "DUPLICATE_HEADER",
        "duplicate Content-Digest header",
      );
    }

    const payload = canonicalPayload({
      plane,
      kid,
      timestamp,
      authority: auth,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      requestId: input.requestId ?? "",
      contentDigest: digest,
      headers: input.headers,
    });
    const ok = cryptoVerify(
      null,
      Buffer.from(payload, "utf8"),
      keyObj,
      signature,
    );
    if (!ok) {
      throw new Plat5SignatureError(
        "INVALID_SIGNATURE",
        "invalid X-Plat5-Signature",
      );
    }
    return { verified: { plane, kid, timestamp }, digest };
  }

  function verifyBodyDigest(digest: string, bodyBytes: Buffer): void {
    if (digest) {
      const expected = contentDigest(bodyBytes);
      const actualBuf = Buffer.from(digest, "utf8");
      const expectedBuf = Buffer.from(expected, "utf8");
      if (
        actualBuf.length !== expectedBuf.length ||
        !timingSafeEqual(actualBuf, expectedBuf)
      ) {
        throw new Plat5SignatureError(
          "DIGEST_MISMATCH",
          "Content-Digest mismatch",
        );
      }
    } else if (requireBodyDigest && bodyBytes.length <= MAX_DIGEST_BODY_BYTES) {
      throw new Plat5SignatureError(
        "MISSING_DIGEST",
        "missing Content-Digest for body <= 64 KiB",
      );
    }
  }

  function verify(input: VerifyInput): Verified {
    const { verified, digest } = verifyHeaders(input);
    verifyBodyDigest(digest, toBytes(input.body));
    return verified;
  }

  const verifier: Verifier = {
    enabled,
    requireSignature,
    verify,
    async verifyRequest(request, options) {
      return verifyRequest(verifier, request, options);
    },
  };
  INTERNAL_VERIFIERS.set(verifier, {
    requireBodyDigest,
    verifyHeaders,
    verifyBodyDigest,
  });
  return verifier;
}

/**
 * Builds a Verifier from standard Plat5 environment variables:
 *   - `UPSTREAM_SIGNING_PUBLIC_KEYS`
 *   - `OPERATOR_SIGNING_PUBLIC_KEYS`
 *   - `UPSTREAM_SIGNING_AUTHORITIES`
 *   - `REQUIRE_UPSTREAM_SIGNATURE` (`"true"`/`"1"` or `"false"`/`"0"`, default `false`)
 */
export function createVerifierFromEnv(
  env: Record<string, string | undefined> = process.env,
): Verifier {
  const customerKeys = parsePublicKeys(env.UPSTREAM_SIGNING_PUBLIC_KEYS ?? "");
  const operatorKeys = parsePublicKeys(env.OPERATOR_SIGNING_PUBLIC_KEYS ?? "");
  const expectedAuthorities = parseAuthorities(
    env.UPSTREAM_SIGNING_AUTHORITIES ?? "",
  );
  const rawReq = (env.REQUIRE_UPSTREAM_SIGNATURE ?? "").trim().toLowerCase();
  let requireSignature = false;
  if (rawReq === "true" || rawReq === "1") {
    requireSignature = true;
  } else if (rawReq !== "" && rawReq !== "false" && rawReq !== "0") {
    throw new Error(
      `REQUIRE_UPSTREAM_SIGNATURE="${rawReq}": want true or false`,
    );
  }
  if (requireSignature && customerKeys.size === 0 && operatorKeys.size === 0) {
    throw new Error(
      "REQUIRE_UPSTREAM_SIGNATURE=true requires UPSTREAM_SIGNING_PUBLIC_KEYS or OPERATOR_SIGNING_PUBLIC_KEYS",
    );
  }
  return createVerifier({
    customerKeys,
    operatorKeys,
    expectedAuthorities,
    requireBodyDigest: true,
    requireSignature,
  });
}

/**
 * Verifies a Web `Request` (cloning before reading body up to `maxBodyBytes`,
 * default 1 MiB) or a `VerifyRequestInput` object.
 *
 * Returns `Verified` when signed and valid, or `null` when `requireSignature`
 * is `false` (staged rollout) and no `X-Plat5-Signature` header is present.
 * Always throws `Plat5SignatureError` on invalid signatures or duplicate
 * signature-bound headers.
 */
export async function verifyRequest(
  verifier: Verifier,
  request: Request | VerifyRequestInput,
  options: VerifyRequestOptions = {},
): Promise<Verified | null> {
  const requireSig = options.requireSignature ?? verifier.requireSignature;
  if (!verifier.enabled) {
    if (requireSig) {
      throw new Plat5SignatureError(
        "UNKNOWN_KEY",
        "signature verification required but no public keys are configured",
      );
    }
    return null;
  }

  let method: string;
  let pathAndQuery: string;
  let authority: string;
  let headerInput: HeaderInput;
  let explicitBody = options.body;

  if (request instanceof Request) {
    const parsedUrl = new URL(request.url);
    method = request.method;
    pathAndQuery = parsedUrl.pathname + parsedUrl.search;
    authority = request.headers.get("host") ?? parsedUrl.host;
    headerInput = request.headers;
  } else {
    method = request.method;
    pathAndQuery = request.pathAndQuery;
    authority = request.authority;
    headerInput = request.headers;
    if (explicitBody === undefined) {
      explicitBody = request.body;
    }
  }

  const entries = normalizeHeaderEntries(headerInput);
  let sigCount = 0;
  let digestCount = 0;
  let reqIdCount = 0;
  let sigHdr = "";
  let digestHdr = "";
  let reqIdHdr = "";

  for (const h of entries) {
    const low = h.name.toLowerCase();
    if (low === "x-plat5-signature") {
      sigCount++;
      sigHdr = h.value;
    } else if (low === "content-digest") {
      digestCount++;
      digestHdr = h.value;
    } else if (low === "x-request-id") {
      reqIdCount++;
      reqIdHdr = h.value;
    }
  }

  if (!requireSig && sigCount === 0) {
    return null;
  }
  if (sigCount === 0) {
    throw new Plat5SignatureError(
      "MISSING_SIGNATURE",
      "missing X-Plat5-Signature header",
    );
  }
  if (sigCount > 1 || digestCount > 1 || reqIdCount > 1) {
    throw new Plat5SignatureError(
      "DUPLICATE_HEADER",
      "duplicate signature-bound header",
    );
  }

  const internal = INTERNAL_VERIFIERS.get(verifier);
  if (internal) {
    // Validate signature header, plane/key, timestamp skew, duplicates,
    // expectedAuthorities, and Ed25519 signature BEFORE cloning/reading body.
    const { verified, digest } = internal.verifyHeaders({
      method,
      pathAndQuery,
      authority,
      requestId: reqIdHdr,
      signatureHeader: sigHdr,
      contentDigest: digestHdr,
      headers: entries,
    });

    if (explicitBody !== undefined) {
      internal.verifyBodyDigest(digest, toBytes(explicitBody));
      return verified;
    }
    if (!(request instanceof Request)) {
      internal.verifyBodyDigest(digest, Buffer.alloc(0));
      return verified;
    }

    if (digest) {
      const maxBodyBytes =
        options.maxBodyBytes !== undefined && options.maxBodyBytes > 0
          ? options.maxBodyBytes
          : DEFAULT_MAX_BODY_BYTES;
      const bodyBytes = await readRequestBodyBounded(request, maxBodyBytes);
      internal.verifyBodyDigest(digest, bodyBytes);
      return verified;
    }

    if (!internal.requireBodyDigest) {
      return verified;
    }

    const exceedsMaxDigestBody = await peekRequestBodyExceeds(
      request,
      MAX_DIGEST_BODY_BYTES,
    );
    if (!exceedsMaxDigestBody) {
      throw new Plat5SignatureError(
        "MISSING_DIGEST",
        "missing Content-Digest for body <= 64 KiB",
      );
    }
    return verified;
  }

  // Fallback for custom Verifier implementations not created via createVerifier.
  let bodyBytes: Uint8Array | string;
  if (explicitBody !== undefined) {
    bodyBytes = explicitBody;
  } else if (request instanceof Request) {
    const maxBodyBytes =
      options.maxBodyBytes !== undefined && options.maxBodyBytes > 0
        ? options.maxBodyBytes
        : DEFAULT_MAX_BODY_BYTES;
    bodyBytes = await readRequestBodyBounded(request, maxBodyBytes);
  } else {
    bodyBytes = new Uint8Array(0);
  }

  return verifier.verify({
    method,
    pathAndQuery,
    authority,
    requestId: reqIdHdr,
    signatureHeader: sigHdr,
    contentDigest: digestHdr,
    body: bodyBytes,
    headers: entries,
  });
}

/**
 * Enforces that a verified request originated on `plane` (`"customer"` or
 * `"operator"`). Throws `Plat5SignatureError("WRONG_PLANE", ..., 403)` when
 * `verified` is null/undefined or its plane does not match.
 */
export function requirePlane(
  verified: Verified | null | undefined,
  plane: Plane,
): Verified {
  if (!verified || verified.plane !== plane) {
    throw new Plat5SignatureError(
      "WRONG_PLANE",
      `request must be signed by plane "${plane}"`,
      403,
    );
  }
  return verified;
}

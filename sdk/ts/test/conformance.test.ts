import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  HEADER_CONTENT_DIGEST,
  HEADER_REQUEST_ID,
  HEADER_SIGNATURE,
  MAX_DIGEST_BODY_BYTES,
  Plat5SignatureError,
  canonicalPayload,
  contentDigest,
  createSignerFromSeed,
  createVerifier,
  fromRawHeaders,
  parsePublicKeys,
  publicKeyFromSeed,
  signRequest,
  verifyRequest,
  type Plane,
  type SignatureErrorCode,
  type SigningHeader,
} from "../src/index.js";

interface KeySpec {
  plane: Plane;
  seed_b64url: string;
  public_key_b64url: string;
  kid: string;
  default_kid: string;
}

interface BodyRepeat {
  byte: string;
  count: number;
}

interface SigningFixture {
  keys: Record<string, KeySpec>;
  content_digests: Array<{
    name: string;
    body_utf8?: string;
    body_repeat?: BodyRepeat;
    expected: string;
  }>;
  valid_cases: Array<{
    name: string;
    key: string;
    use_default_kid?: boolean;
    plane: Plane;
    timestamp: number;
    now: number;
    max_skew_seconds: number;
    expected_authorities: string[];
    require_body_digest: boolean;
    authority: string;
    method: string;
    path_and_query: string;
    request_id: string;
    body_utf8?: string;
    body_repeat?: BodyRepeat;
    include_content_digest: boolean;
    headers: SigningHeader[];
    ignored_canonical_headers?: SigningHeader[];
    expected_content_digest: string;
    expected_canonical_payload: string;
    expected_signature: string;
  }>;
  invalid_cases: Array<{
    name: string;
    expected_error: SignatureErrorCode;
    customer_keys: string[];
    operator_keys: string[];
    expected_authorities: string[];
    max_skew_seconds: number;
    require_body_digest: boolean;
    now: number;
    authority: string;
    method: string;
    path_and_query: string;
    request_id: string;
    body_utf8?: string;
    body_repeat?: BodyRepeat;
    signature_headers: string[];
    content_digest_headers: string[];
    request_id_headers: string[];
    headers: SigningHeader[];
  }>;
}

function resolveBody(utf8?: string, rep?: BodyRepeat): Uint8Array {
  if (rep) {
    return Buffer.alloc(rep.count, rep.byte, "utf8");
  }
  return Buffer.from(utf8 ?? "", "utf8");
}

const fixturePath = fileURLToPath(
  new URL("../../../testdata/conformance/signing_v2.json", import.meta.url),
);
const fx = JSON.parse(readFileSync(fixturePath, "utf8")) as SigningFixture;

describe("conformance: X-Plat5-Signature v2 (signing_v2.json)", () => {
  test("keys, default kid derivation, and parsePublicKeys match golden vectors", () => {
    for (const [name, ks] of Object.entries(fx.keys)) {
      const derived = publicKeyFromSeed(ks.seed_b64url);
      expect(derived.kid, `${name} default kid`).toBe(ks.default_kid);
      expect(derived.publicKey, `${name} public key`).toBe(ks.public_key_b64url);

      const parsed = parsePublicKeys(`${ks.kid}=${ks.public_key_b64url}`);
      expect(parsed.has(ks.kid), `${name} parsed kid`).toBe(true);
      expect(Buffer.from(parsed.get(ks.kid)!).toString("base64url")).toBe(
        ks.public_key_b64url,
      );
    }
  });

  test("RFC 9530 SHA-256 Content-Digest matches golden vectors", () => {
    for (const tc of fx.content_digests) {
      const body = resolveBody(tc.body_utf8, tc.body_repeat);
      expect(contentDigest(body), tc.name).toBe(tc.expected);
    }
  });

  for (const tc of fx.valid_cases) {
    test(`valid: ${tc.name}`, async () => {
      const ks = fx.keys[tc.key]!;
      const signer = createSignerFromSeed({
        plane: tc.plane,
        seed: ks.seed_b64url,
        kid: tc.use_default_kid ? undefined : ks.kid,
      });
      expect(signer.kid).toBe(ks.kid);

      const body = resolveBody(tc.body_utf8, tc.body_repeat);
      const digest = tc.include_content_digest ? contentDigest(body) : "";
      expect(digest).toBe(tc.expected_content_digest);

      const allHeaders: SigningHeader[] = [
        ...tc.headers,
        ...(tc.ignored_canonical_headers ?? []),
      ];

      const gotPayload = canonicalPayload({
        plane: tc.plane,
        kid: signer.kid,
        timestamp: tc.timestamp,
        authority: tc.authority,
        method: tc.method,
        pathAndQuery: tc.path_and_query,
        requestId: tc.request_id,
        contentDigest: digest,
        headers: allHeaders,
      });
      expect(gotPayload).toBe(tc.expected_canonical_payload);

      const gotSig = signer.sign({
        timestamp: tc.timestamp,
        authority: tc.authority,
        method: tc.method,
        pathAndQuery: tc.path_and_query,
        requestId: tc.request_id,
        contentDigest: digest,
        headers: allHeaders,
      });
      expect(gotSig).toBe(tc.expected_signature);

      // Verify signRequest helper produces identical output.
      const signed = signRequest({
        signer,
        authority: tc.authority,
        method: tc.method,
        pathAndQuery: tc.path_and_query,
        requestId: tc.request_id,
        body,
        contentDigest:
          tc.include_content_digest && body.byteLength > MAX_DIGEST_BODY_BYTES
            ? digest
            : undefined,
        headers: tc.headers,
        timestamp: tc.timestamp,
      });
      expect(signed.signature).toBe(tc.expected_signature);
      expect(signed.contentDigest).toBe(tc.expected_content_digest);

      const keyRing = { [ks.kid]: ks.public_key_b64url };
      const verifier = createVerifier({
        customerKeys: tc.plane === "customer" ? keyRing : undefined,
        operatorKeys: tc.plane === "operator" ? keyRing : undefined,
        expectedAuthorities: tc.expected_authorities,
        maxSkewSeconds: tc.max_skew_seconds,
        requireBodyDigest: tc.require_body_digest,
        requireSignature: true,
        now: () => tc.now,
      });

      const verified = verifier.verify({
        method: tc.method,
        pathAndQuery: tc.path_and_query,
        authority: tc.authority,
        requestId: tc.request_id,
        signatureHeader: tc.expected_signature,
        contentDigest: digest,
        body,
        headers: allHeaders,
      });
      expect(verified).toEqual({
        plane: tc.plane,
        kid: ks.kid,
        timestamp: tc.timestamp,
      });

      const reqHeaders: Array<readonly [string, string]> = tc.headers.map(
        (h) => [h.name, h.value] as const,
      );
      if (tc.request_id) {
        reqHeaders.push([HEADER_REQUEST_ID, tc.request_id]);
      }
      if (digest) {
        reqHeaders.push([HEADER_CONTENT_DIGEST, digest]);
      }
      reqHeaders.push([HEADER_SIGNATURE, tc.expected_signature]);

      const verifiedReq = await verifyRequest(verifier, {
        method: tc.method,
        pathAndQuery: tc.path_and_query,
        authority: tc.authority,
        headers: reqHeaders,
        body,
      });
      expect(verifiedReq).toEqual({
        plane: tc.plane,
        kid: ks.kid,
        timestamp: tc.timestamp,
      });

      // Verify via Node-style flat rawHeaders helper.
      const flatRaw: string[] = [];
      for (const [k, v] of reqHeaders) {
        flatRaw.push(k, v);
      }
      const verifiedRaw = await verifyRequest(verifier, {
        method: tc.method,
        pathAndQuery: tc.path_and_query,
        authority: tc.authority,
        headers: fromRawHeaders(flatRaw),
        body,
      });
      expect(verifiedRaw).toEqual({
        plane: tc.plane,
        kid: ks.kid,
        timestamp: tc.timestamp,
      });

      // Exercise Web Request end-to-end when headers are Fetch ByteString-compatible
      // and have unique names (Fetch Headers comma-joins duplicate names and rejects > 0xFF).
      const seenHeaderNames = new Set<string>();
      let webHeadersCompatible = true;
      for (const [k, v] of reqHeaders) {
        const low = k.toLowerCase();
        if (seenHeaderNames.has(low)) {
          webHeadersCompatible = false;
          break;
        }
        seenHeaderNames.add(low);
        for (let i = 0; i < v.length; i++) {
          if (v.charCodeAt(i) > 0xff) {
            webHeadersCompatible = false;
            break;
          }
        }
      }
      if (webHeadersCompatible) {
        const webHeaders = new Headers();
        webHeaders.set("Host", tc.authority);
        for (const [k, v] of reqHeaders) {
          webHeaders.append(k, v);
        }
        const upperMethod = tc.method.toUpperCase();
        const webReq = new Request(`http://${tc.authority}${tc.path_and_query}`, {
          method: upperMethod,
          headers: webHeaders,
          body:
            upperMethod === "GET" || upperMethod === "HEAD" ? undefined : body,
        });
        const verifiedWeb = await verifyRequest(verifier, webReq);
        expect(verifiedWeb).toEqual({
          plane: tc.plane,
          kid: ks.kid,
          timestamp: tc.timestamp,
        });
        const readBack = new Uint8Array(await webReq.arrayBuffer());
        expect(Buffer.compare(Buffer.from(readBack), Buffer.from(body))).toBe(0);
      }
    });
  }

  for (const tc of fx.invalid_cases) {
    test(`invalid: ${tc.name} -> ${tc.expected_error}`, async () => {
      const custRing: Record<string, string> = {};
      for (const name of tc.customer_keys) {
        const ks = fx.keys[name]!;
        custRing[ks.kid] = ks.public_key_b64url;
      }
      const opRing: Record<string, string> = {};
      for (const name of tc.operator_keys) {
        const ks = fx.keys[name]!;
        opRing[ks.kid] = ks.public_key_b64url;
      }
      const verifier = createVerifier({
        customerKeys: custRing,
        operatorKeys: opRing,
        expectedAuthorities: tc.expected_authorities,
        maxSkewSeconds: tc.max_skew_seconds,
        requireBodyDigest: tc.require_body_digest,
        requireSignature: true,
        now: () => tc.now,
      });

      const body = resolveBody(tc.body_utf8, tc.body_repeat);
      const reqHeaders: Array<readonly [string, string]> = tc.headers.map(
        (h) => [h.name, h.value] as const,
      );
      for (const sig of tc.signature_headers) {
        reqHeaders.push([HEADER_SIGNATURE, sig]);
      }
      for (const dig of tc.content_digest_headers) {
        reqHeaders.push([HEADER_CONTENT_DIGEST, dig]);
      }
      for (const rid of tc.request_id_headers) {
        reqHeaders.push([HEADER_REQUEST_ID, rid]);
      }

      let caught: unknown;
      try {
        await verifyRequest(verifier, {
          method: tc.method,
          pathAndQuery: tc.path_and_query,
          authority: tc.authority,
          headers: reqHeaders,
          body,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Plat5SignatureError);
      expect((caught as Plat5SignatureError).code).toBe(tc.expected_error);

      // Verify via Node-style flat rawHeaders helper (preserves duplicate X-Request-ID too).
      const flatRaw: string[] = [];
      for (const [k, v] of reqHeaders) {
        flatRaw.push(k, v);
      }
      let caughtRaw: unknown;
      try {
        await verifyRequest(verifier, {
          method: tc.method,
          pathAndQuery: tc.path_and_query,
          authority: tc.authority,
          headers: fromRawHeaders(flatRaw),
          body,
        });
      } catch (err) {
        caughtRaw = err;
      }
      expect(caughtRaw).toBeInstanceOf(Plat5SignatureError);
      expect((caughtRaw as Plat5SignatureError).code).toBe(tc.expected_error);

      // Also exercise Web Request (skipping duplicate X-Request-ID, which Fetch Headers comma-joins
      // before verifyRequest can see two separate entries).
      if (tc.request_id_headers.length <= 1) {
        const webHeaders = new Headers();
        webHeaders.set("Host", tc.authority);
        for (const [k, v] of reqHeaders) {
          webHeaders.append(k, v);
        }
        const upperMethod = tc.method.toUpperCase();
        const webReq = new Request(`http://${tc.authority}${tc.path_and_query}`, {
          method: upperMethod,
          headers: webHeaders,
          body:
            upperMethod === "GET" || upperMethod === "HEAD" ? undefined : body,
        });
        let caughtWeb: unknown;
        try {
          await verifyRequest(verifier, webReq);
        } catch (err) {
          caughtWeb = err;
        }
        expect(caughtWeb).toBeInstanceOf(Plat5SignatureError);
        expect((caughtWeb as Plat5SignatureError).code).toBe(tc.expected_error);
      }
    });
  }
});

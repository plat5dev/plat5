import { describe, expect, test } from "bun:test";
import {
  CursorAheadError,
  HEADER_AUDIT_CREATED,
  HEADER_AUDIT_DETAILS,
  HEADER_AUDIT_MEMBER,
  HEADER_AUDIT_NODES,
  HEADER_CONTENT_DIGEST,
  HEADER_REQUEST_ID,
  HEADER_SIGNATURE,
  LifecycleHttpError,
  MAX_DIGEST_BODY_BYTES,
  PLANE_CUSTOMER,
  PLANE_OPERATOR,
  Plat5SignatureError,
  canonicalPayload,
  contentDigest,
  createSignerFromSeed,
  createVerifier,
  createVerifierFromEnv,
  encodeAuditDetails,
  extractPlat5Context,
  fetchLifecyclePage,
  followLifecycleEvents,
  fromRawHeaders,
  kindHeaderName,
  parseAuthorities,
  parsePublicKeys,
  publicKeyFromSeed,
  requirePlane,
  setAuditHeaders,
  signRequest,
  verifyRequest,
  type CursorResetInfo,
  type LifecycleEvent,
} from "../src/index.js";

function seedB64(byteVal: number): string {
  return Buffer.alloc(32, byteVal).toString("base64url");
}

describe("signing v2, plane isolation, authorities, and Content-Digest", () => {
  test("canonical payload and RFC 9530 Content-Digest match Go & Rust byte-for-byte", () => {
    expect(contentDigest("")).toBe(
      "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
    );
    expect(contentDigest("hello")).toBe(
      "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:",
    );

    const digest = contentDigest('{"name":"Acme"}');
    const payload = canonicalPayload({
      plane: PLANE_CUSTOMER,
      kid: "k-2026-11",
      timestamp: 1700000000,
      authority: "Identity.Internal:3000",
      method: "post",
      pathAndQuery: "/projects/01jbx/plans?limit=10",
      requestId: "550e8400-e29b-41d4-a716-446655440000",
      contentDigest: digest,
      headers: [
        ["X-Plat5-Project-Id", "01jbx"],
        ["X-Plat5-Signature", "should-be-ignored"],
        ["X-Plat5-Organization-Id", "01jbw"],
        ["X-Plat5-Member-Id", "01jby"],
        ["X-Other", "ignored"],
      ],
    });
    expect(payload).toBe(
      "v2\n" +
        "customer\n" +
        "k-2026-11\n" +
        "1700000000\n" +
        "identity.internal:3000\n" +
        "POST\n" +
        "/projects/01jbx/plans?limit=10\n" +
        "550e8400-e29b-41d4-a716-446655440000\n" +
        `${digest}\n` +
        "x-plat5-member-id:01jby\n" +
        "x-plat5-organization-id:01jbw\n" +
        "x-plat5-project-id:01jbx\n",
    );
  });

  test("canonical payload sorts x-plat5-* headers by UTF-8 byte order (not UTF-16 code units)", () => {
    // U+E000 is 0xEE 0x80 0x80 in UTF-8, U+10000 is 0xF0 0x90 0x80 0x80 in UTF-8.
    // In UTF-16 code units, "\u{10000}" (0xD800) < "\uE000" (0xE000), opposite to UTF-8!
    const uE000 = "\uE000";
    const u10000 = "\u{10000}";
    expect(u10000 < uE000).toBe(true); // sanity check UTF-16 divergence

    const payload = canonicalPayload({
      plane: PLANE_CUSTOMER,
      kid: "k1",
      timestamp: 1700000000,
      authority: "api:3000",
      method: "GET",
      pathAndQuery: "/x",
      headers: [
        ["X-Plat5-Custom-Id", u10000],
        ["X-Plat5-Custom-Id", uE000],
      ],
    });
    const idxE000 = payload.indexOf(`x-plat5-custom-id:${uE000}\n`);
    const idx10000 = payload.indexOf(`x-plat5-custom-id:${u10000}\n`);
    expect(idxE000).toBeGreaterThan(-1);
    expect(idx10000).toBeGreaterThan(idxE000);
  });

  test("round-trip customer & operator signing, cross-plane rejection, authorities, and skew", async () => {
    const custSeed = seedB64(7);
    const opSeed = seedB64(9);
    const custInfo = publicKeyFromSeed(custSeed);
    const opInfo = publicKeyFromSeed(opSeed);
    expect(custInfo.kid).toHaveLength(16);

    const fixedNow = 1700000000;
    const verifier = createVerifier({
      customerKeys: `cust-1=${custInfo.publicKey}`,
      operatorKeys: `op-1=${opInfo.publicKey}`,
      expectedAuthorities: ["Identity:3000", "identity.internal:3000"],
      requireBodyDigest: true,
      requireSignature: true,
      now: () => fixedNow,
    });

    const body = '{"name":"Acme"}';
    const signed = signRequest({
      plane: PLANE_CUSTOMER,
      seed: custSeed,
      kid: "cust-1",
      timestamp: fixedNow,
      authority: "identity:3000",
      method: "POST",
      pathAndQuery: "/nodes/01ORG?x=1",
      requestId: "req-1",
      body,
      headers: {
        "X-Plat5-Organization-Id": "01ORG",
        "X-Plat5-Member-Id": "01MEM",
      },
    });

    // Verify via Web Request AND confirm request body remains readable afterwards!
    const req = new Request("http://IDENTITY:3000/nodes/01ORG?x=1", {
      method: "POST",
      headers: {
        Host: "IDENTITY:3000",
        [HEADER_REQUEST_ID]: "req-1",
        "X-Plat5-Organization-Id": "01ORG",
        "X-Plat5-Member-Id": "01MEM",
        ...signed.headers,
      },
      body,
    });
    const verified = await verifyRequest(verifier, req);
    expect(verified).toEqual({
      plane: PLANE_CUSTOMER,
      kid: "cust-1",
      timestamp: fixedNow,
    });
    expect(await req.text()).toBe(body);

    // Operator round-trip succeeds.
    const opSigned = signRequest({
      plane: PLANE_OPERATOR,
      seed: opSeed,
      kid: "op-1",
      timestamp: fixedNow,
      authority: "identity.internal:3000",
      method: "GET",
      pathAndQuery: "/nodes/01ORG",
      requestId: "req-2",
      headers: { "X-Plat5-Operator-Id": "op-usr-1" },
    });
    const opVerified = await verifyRequest(verifier, {
      method: "GET",
      pathAndQuery: "/nodes/01ORG",
      authority: "identity.internal:3000",
      headers: {
        [HEADER_REQUEST_ID]: "req-2",
        "X-Plat5-Operator-Id": "op-usr-1",
        ...opSigned.headers,
      },
    });
    expect(opVerified).toEqual({
      plane: PLANE_OPERATOR,
      kid: "op-1",
      timestamp: fixedNow,
    });
    expect(requirePlane(opVerified, PLANE_OPERATOR)).toEqual(opVerified);
    expect(() => requirePlane(verified, PLANE_OPERATOR)).toThrow(
      Plat5SignatureError,
    );
    try {
      requirePlane(verified, PLANE_OPERATOR);
    } catch (e) {
      expect((e as Plat5SignatureError).code).toBe("WRONG_PLANE");
      expect((e as Plat5SignatureError).status).toBe(403);
    }

    // Cross-plane rejection: customer seed signing as plane=operator MUST fail with UNKNOWN_KEY.
    const evilOp = signRequest({
      plane: PLANE_OPERATOR,
      seed: custSeed,
      kid: "cust-1",
      timestamp: fixedNow,
      authority: "identity:3000",
      method: "GET",
      pathAndQuery: "/nodes/01ORG",
      requestId: "req-3",
    });
    await expect(
      verifyRequest(verifier, {
        method: "GET",
        pathAndQuery: "/nodes/01ORG",
        authority: "identity:3000",
        headers: { [HEADER_REQUEST_ID]: "req-3", ...evilOp.headers },
      }),
    ).rejects.toMatchObject({ code: "UNKNOWN_KEY", status: 401 });

    // Authority replay to disallowed host MUST fail with AUTHORITY_MISMATCH.
    const wrongAuth = signRequest({
      plane: PLANE_CUSTOMER,
      seed: custSeed,
      kid: "cust-1",
      timestamp: fixedNow,
      authority: "audit:3002",
      method: "GET",
      pathAndQuery: "/nodes/01ORG",
      requestId: "req-4",
    });
    await expect(
      verifyRequest(verifier, {
        method: "GET",
        pathAndQuery: "/nodes/01ORG",
        authority: "audit:3002",
        headers: { [HEADER_REQUEST_ID]: "req-4", ...wrongAuth.headers },
      }),
    ).rejects.toMatchObject({ code: "AUTHORITY_MISMATCH", status: 401 });

    // Expired timestamp outside ±60s MUST fail with EXPIRED_SIGNATURE.
    const expired = signRequest({
      plane: PLANE_CUSTOMER,
      seed: custSeed,
      kid: "cust-1",
      timestamp: fixedNow - 61,
      authority: "identity:3000",
      method: "GET",
      pathAndQuery: "/nodes/01ORG",
      requestId: "req-5",
    });
    await expect(
      verifyRequest(verifier, {
        method: "GET",
        pathAndQuery: "/nodes/01ORG",
        authority: "identity:3000",
        headers: { [HEADER_REQUEST_ID]: "req-5", ...expired.headers },
      }),
    ).rejects.toMatchObject({ code: "EXPIRED_SIGNATURE", status: 401 });

    // v1 downgrade rejected.
    await expect(
      verifyRequest(verifier, {
        method: "GET",
        pathAndQuery: "/nodes/01ORG",
        authority: "identity:3000",
        headers: {
          [HEADER_REQUEST_ID]: "req-6",
          [HEADER_SIGNATURE]: "v1,kid=cust-1,t=1700000000,sig=AAAA",
        },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNATURE", status: 401 });
  });

  test("Content-Digest 64 KiB boundary, large body verification, tampering, and duplicate headers", async () => {
    expect(MAX_DIGEST_BODY_BYTES).toBe(65536);
    const seed = seedB64(11);
    const signer = createSignerFromSeed({
      plane: PLANE_CUSTOMER,
      seed,
      kid: "k1",
    });
    const now = 1700000000;
    const verifier = createVerifier({
      customerKeys: new Map([["k1", signer.publicKey]]),
      requireBodyDigest: true,
      now: () => now,
    });

    // 0-byte empty body without Content-Digest MUST be rejected with MISSING_DIGEST.
    const sigEmptyNoDigest = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/action",
      requestId: "req-empty",
      contentDigest: "",
    });
    expect(sigEmptyNoDigest.contentDigest).toBe("");
    await expect(
      verifyRequest(verifier, {
        method: "POST",
        pathAndQuery: "/action",
        authority: "api:3000",
        headers: { [HEADER_REQUEST_ID]: "req-empty", ...sigEmptyNoDigest.headers },
      }),
    ).rejects.toMatchObject({ code: "MISSING_DIGEST" });

    // signRequest automatically emits Content-Digest on empty body AND extracts X-Request-ID from headers.
    const sigEmptyAuto = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "GET",
      pathAndQuery: "/ping",
      headers: [["x-request-id", "req-from-hdr"]],
    });
    expect(sigEmptyAuto.contentDigest).toBe(contentDigest(""));
    expect(sigEmptyAuto.headers[HEADER_CONTENT_DIGEST]).toBe(contentDigest(""));
    await expect(
      verifyRequest(verifier, {
        method: "GET",
        pathAndQuery: "/ping",
        authority: "api:3000",
        headers: [
          ["x-request-id", "req-from-hdr"],
          [HEADER_CONTENT_DIGEST, sigEmptyAuto.contentDigest],
          [HEADER_SIGNATURE, sigEmptyAuto.signature],
        ],
      }),
    ).resolves.toMatchObject({ plane: PLANE_CUSTOMER, kid: "k1" });

    // Exact 64 KiB without Content-Digest MUST be rejected with MISSING_DIGEST.
    const exact64K = Buffer.alloc(MAX_DIGEST_BODY_BYTES, 0x61);
    const sigNoDigest = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/items",
      requestId: "req-64k",
      body: exact64K,
      contentDigest: "",
    });
    await expect(
      verifyRequest(verifier, {
        method: "POST",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: { [HEADER_REQUEST_ID]: "req-64k", ...sigNoDigest.headers },
        body: exact64K,
      }),
    ).rejects.toMatchObject({ code: "MISSING_DIGEST" });

    // 64 KiB + 1 byte without Content-Digest is allowed when signed with empty digest.
    const over64K = Buffer.alloc(MAX_DIGEST_BODY_BYTES + 1, 0x62);
    const sigOverNoDigest = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/items",
      requestId: "req-over",
      body: over64K,
    });
    expect(sigOverNoDigest.contentDigest).toBe("");
    await expect(
      verifyRequest(verifier, {
        method: "POST",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: { [HEADER_REQUEST_ID]: "req-over", ...sigOverNoDigest.headers },
        body: over64K,
      }),
    ).resolves.toMatchObject({ plane: PLANE_CUSTOMER, kid: "k1" });

    // 64 KiB + 1 byte WITH Content-Digest verifies full SHA-256 and catches last-byte tamper.
    const overDigest = contentDigest(over64K);
    const sigOverWithDigest = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/items",
      requestId: "req-over-d",
      body: over64K,
      contentDigest: overDigest,
    });
    await expect(
      verifyRequest(verifier, {
        method: "POST",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: {
          [HEADER_REQUEST_ID]: "req-over-d",
          ...sigOverWithDigest.headers,
        },
        body: over64K,
      }),
    ).resolves.toMatchObject({ plane: PLANE_CUSTOMER, kid: "k1" });

    const tampered = Buffer.from(over64K);
    tampered[tampered.length - 1] = 0x7a;
    await expect(
      verifyRequest(verifier, {
        method: "POST",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: {
          [HEADER_REQUEST_ID]: "req-over-d",
          ...sigOverWithDigest.headers,
        },
        body: tampered,
      }),
    ).rejects.toMatchObject({ code: "DIGEST_MISMATCH" });

    // Duplicate X-Plat5-Signature / Content-Digest / X-Request-ID rejected with DUPLICATE_HEADER.
    const smallBody = '{"ok":true}';
    const smallSigned = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/items",
      requestId: "req-dup",
      body: smallBody,
    });
    for (const dupHeader of [
      HEADER_SIGNATURE,
      HEADER_CONTENT_DIGEST,
      HEADER_REQUEST_ID,
    ]) {
      const baseEntries: Array<[string, string]> = [
        [HEADER_REQUEST_ID, "req-dup"],
        [HEADER_CONTENT_DIGEST, smallSigned.contentDigest],
        [HEADER_SIGNATURE, smallSigned.signature],
        [dupHeader, "second-value"],
      ];
      await expect(
        verifyRequest(verifier, {
          method: "POST",
          pathAndQuery: "/items",
          authority: "api:3000",
          headers: baseEntries,
          body: smallBody,
        }),
      ).rejects.toMatchObject({ code: "DUPLICATE_HEADER" });
    }
  });

  test("createVerifierFromEnv and staged rollout (requireSignature=false vs true)", async () => {
    const seed = seedB64(21);
    const { kid, publicKey } = publicKeyFromSeed(seed);
    expect(parsePublicKeys(publicKey).has(kid)).toBe(true);
    expect(parseAuthorities(" Api:3000, api.internal:3000, api:3000 ")).toEqual([
      "api:3000",
      "api.internal:3000",
    ]);
    expect(() => parseAuthorities("https://api:3000")).toThrow();

    // REQUIRE_UPSTREAM_SIGNATURE=true without keys MUST throw.
    expect(() =>
      createVerifierFromEnv({ REQUIRE_UPSTREAM_SIGNATURE: "true" }),
    ).toThrow();
    expect(() =>
      createVerifierFromEnv({ REQUIRE_UPSTREAM_SIGNATURE: "maybe" }),
    ).toThrow();

    // Staged rollout (REQUIRE_UPSTREAM_SIGNATURE unset -> false): unsigned returns null, invalid throws, valid verifies.
    const staged = createVerifierFromEnv({
      UPSTREAM_SIGNING_PUBLIC_KEYS: publicKey,
      UPSTREAM_SIGNING_AUTHORITIES: "api:3000",
    });
    expect(staged.enabled).toBe(true);
    expect(staged.requireSignature).toBe(false);

    await expect(
      verifyRequest(staged, {
        method: "GET",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: {},
      }),
    ).resolves.toBeNull();

    await expect(
      verifyRequest(staged, {
        method: "GET",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: {
          [HEADER_SIGNATURE]: "v2,plane=customer,kid=bad,t=1700000000,sig=bad",
        },
      }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNATURE" });

    const validNow = signRequest({
      plane: PLANE_CUSTOMER,
      seed,
      authority: "api:3000",
      method: "GET",
      pathAndQuery: "/items",
      requestId: "req-live",
    });
    await expect(
      verifyRequest(staged, {
        method: "GET",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: { [HEADER_REQUEST_ID]: "req-live", ...validNow.headers },
      }),
    ).resolves.toMatchObject({ plane: PLANE_CUSTOMER, kid });

    // Enforced mode rejects unsigned requests.
    const enforced = createVerifierFromEnv({
      UPSTREAM_SIGNING_PUBLIC_KEYS: publicKey,
      REQUIRE_UPSTREAM_SIGNATURE: "true",
    });
    expect(enforced.requireSignature).toBe(true);
    await expect(
      verifyRequest(enforced, {
        method: "GET",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: {},
      }),
    ).rejects.toMatchObject({ code: "MISSING_SIGNATURE", status: 401 });
  });

  test("pre-body validation avoids reading body on invalid sig, streams >64KiB without 413, and fromRawHeaders preserves duplicates", async () => {
    const seed = seedB64(31);
    const signer = createSignerFromSeed({
      plane: PLANE_CUSTOMER,
      seed,
      kid: "k1",
    });
    const now = 1700000000;
    const verifier = createVerifier({
      customerKeys: new Map([["k1", signer.publicKey]]),
      expectedAuthorities: ["api:3000"],
      now: () => now,
    });

    // 1. Unauthenticated / invalid signature MUST NOT clone or read a single byte from the stream.
    let pulledInvalid = 0;
    const neverReadStream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          pulledInvalid++;
          controller.enqueue(Buffer.alloc(1024, 0x61));
          controller.close();
        },
      },
      { highWaterMark: 0 },
    );
    const forgedSig = `v2,plane=customer,kid=k1,t=${now},sig=${Buffer.alloc(64, 1).toString("base64url")}`;
    const invalidReq = new Request("http://api:3000/upload", {
      method: "POST",
      headers: {
        Host: "api:3000",
        [HEADER_SIGNATURE]: forgedSig,
        [HEADER_CONTENT_DIGEST]: contentDigest("fake"),
      },
      body: neverReadStream,
      duplex: "half",
    } as RequestInit);
    let clonedInvalid = false;
    const origInvalidClone = invalidReq.clone.bind(invalidReq);
    invalidReq.clone = () => {
      clonedInvalid = true;
      return origInvalidClone();
    };
    await expect(
      verifyRequest(verifier, invalidReq, { maxBodyBytes: 128 }),
    ).rejects.toMatchObject({ code: "INVALID_SIGNATURE", status: 401 });
    expect(clonedInvalid).toBe(false);
    expect(pulledInvalid).toBe(0);
    expect(invalidReq.bodyUsed).toBe(false);

    // 2. Streaming > maxBodyBytes (256 KiB with maxBodyBytes=128) WITHOUT Content-Digest
    // peeks <= 64 KiB + 1 chunk, cancels the clone cleanly, succeeds without 413,
    // and preserves the entire original stream readable byte-for-byte.
    const totalChunks = 16; // 16 * 16 KiB = 256 KiB > 64 KiB
    const chunkSize = 16 * 1024;
    const fullExpected = Buffer.alloc(totalChunks * chunkSize);
    for (let i = 0; i < totalChunks; i++) {
      fullExpected.fill(0x41 + i, i * chunkSize, (i + 1) * chunkSize);
    }
    let chunkIdx = 0;
    const bigStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (chunkIdx >= totalChunks) {
          controller.close();
          return;
        }
        const start = chunkIdx * chunkSize;
        chunkIdx++;
        controller.enqueue(fullExpected.subarray(start, start + chunkSize));
      },
    });
    const streamSig = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/blobs",
      requestId: "req-stream",
      body: fullExpected, // > 64 KiB -> auto omits Content-Digest
    });
    expect(streamSig.contentDigest).toBe("");
    const streamReq = new Request("http://api:3000/blobs", {
      method: "POST",
      headers: {
        Host: "api:3000",
        [HEADER_REQUEST_ID]: "req-stream",
        ...streamSig.headers,
      },
      body: bigStream,
      duplex: "half",
    } as RequestInit);
    const verifiedStream = await verifyRequest(verifier, streamReq, {
      maxBodyBytes: 128,
    });
    expect(verifiedStream).toEqual({
      plane: PLANE_CUSTOMER,
      kid: "k1",
      timestamp: now,
    });
    const downstreamBytes = Buffer.from(await streamReq.arrayBuffer());
    expect(Buffer.compare(downstreamBytes, fullExpected)).toBe(0);

    // 3. When requireBodyDigest is false and Content-Digest is absent, body is never cloned or read.
    const verifierNoDigest = createVerifier({
      customerKeys: new Map([["k1", signer.publicKey]]),
      expectedAuthorities: ["api:3000"],
      requireBodyDigest: false,
      now: () => now,
    });
    let pulledDisabled = 0;
    const untouchedStream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          pulledDisabled++;
          controller.enqueue(Buffer.from("stream-body"));
          controller.close();
        },
      },
      { highWaterMark: 0 },
    );
    const sigDisabled = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/raw",
      contentDigest: "",
    });
    const reqDisabled = new Request("http://api:3000/raw", {
      method: "POST",
      headers: { Host: "api:3000", ...sigDisabled.headers },
      body: untouchedStream,
      duplex: "half",
    } as RequestInit);
    let clonedDisabled = false;
    const origDisabledClone = reqDisabled.clone.bind(reqDisabled);
    reqDisabled.clone = () => {
      clonedDisabled = true;
      return origDisabledClone();
    };
    await expect(
      verifyRequest(verifierNoDigest, reqDisabled),
    ).resolves.toMatchObject({ plane: PLANE_CUSTOMER, kid: "k1" });
    expect(clonedDisabled).toBe(false);
    expect(pulledDisabled).toBe(0);
    expect(await reqDisabled.text()).toBe("stream-body");

    // 4. Streaming Request WITH Content-Digest exceeding maxBodyBytes throws 413 without deadlocking.
    const oversizedPayload = Buffer.alloc(512, 0x78);
    let sentOversized = false;
    const oversizedStream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          if (sentOversized) {
            controller.close();
            return;
          }
          sentOversized = true;
          controller.enqueue(oversizedPayload);
        },
      },
      { highWaterMark: 0 },
    );
    const oversizedSig = signRequest({
      signer,
      timestamp: now,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/limited",
      body: oversizedPayload,
    });
    const oversizedReq = new Request("http://api:3000/limited", {
      method: "POST",
      headers: { Host: "api:3000", ...oversizedSig.headers },
      body: oversizedStream,
      duplex: "half",
    } as RequestInit);
    await expect(
      verifyRequest(verifier, oversizedReq, { maxBodyBytes: 128 }),
    ).rejects.toMatchObject({ code: "BODY_TOO_LARGE", status: 413 });
    await oversizedReq.body?.cancel();

    // 5. fromRawHeaders converts Node IncomingMessage.rawHeaders and rejects odd lengths.
    expect(
      fromRawHeaders([
        "X-Request-ID",
        "req-1",
        "X-Request-ID",
        "req-2",
        "X-Plat5-Tag",
        "a",
      ]),
    ).toEqual([
      ["X-Request-ID", "req-1"],
      ["X-Request-ID", "req-2"],
      ["X-Plat5-Tag", "a"],
    ]);
    expect(() => fromRawHeaders(["X-Request-ID"])).toThrow();
  });
});

describe("extractPlat5Context", () => {
  test("extracts identity, null-prototype nodes, excludes reserved headers, and strips operatorId off non-operator planes", () => {
    const headers = new Headers({
      "X-Request-ID": "req-42",
      "X-Plat5-Member-Id": "01MEM",
      "X-Plat5-User-Id": "01USR",
      "X-Plat5-Operator-Id": "01OPR",
      "X-Plat5-Organization-Id": "01ORG",
      "X-Plat5-Project-Id": "01PRJ",
      "X-Plat5-Cost-Center-Id": "01CC",
      "X-Plat5-ToString-Id": "01TS",
      "X-Plat5-Signature": "v2,plane=customer,kid=k,t=1,sig=abc",
      "X-Plat5-Audit-Created": "01NEW",
      "X-Plat5-Audit-Member-Id": "exclude",
      "X-Plat5-Credential-Id": "exclude",
      "X-Plat5-Allowed-Roots-Id": "exclude",
      "X-Plat5-Signature-Id": "exclude",
    });
    const custVerified = {
      plane: PLANE_CUSTOMER,
      kid: "k1",
      timestamp: 1700000000,
    };
    const ctx = extractPlat5Context(headers, custVerified);
    expect(Object.getPrototypeOf(ctx.nodes)).toBeNull();
    expect("toString" in ctx.nodes).toBe(false);
    expect("valueOf" in ctx.nodes).toBe(false);
    expect(ctx.requestId).toBe("req-42");
    expect(ctx.memberId).toBe("01MEM");
    expect(ctx.userId).toBe("01USR");
    // Customer-plane verified request MUST NOT carry operatorId!
    expect(ctx.operatorId).toBeUndefined();
    expect("operatorId" in ctx).toBe(false);
    expect(ctx.verified).toEqual(custVerified);
    expect({ ...ctx.nodes }).toEqual({
      organization: "01ORG",
      project: "01PRJ",
      cost_center: "01CC",
      tostring: "01TS",
    });

    // Operator-plane verified request preserves operatorId.
    const opVerified = {
      plane: PLANE_OPERATOR,
      kid: "op1",
      timestamp: 1700000000,
    };
    const opCtx = extractPlat5Context(headers, opVerified);
    expect(opCtx.operatorId).toBe("01OPR");

    // Unverified header-only extraction preserves operatorId.
    const unverifiedCtx = extractPlat5Context(headers);
    expect(unverifiedCtx.operatorId).toBe("01OPR");

    expect(kindHeaderName("cost_center")).toBe("X-Plat5-Cost-Center-Id");
  });
});

describe("audit headers encoding & validation", () => {
  test("encodeAuditDetails escapes non-ASCII, non-BMP emoji surrogates, DEL, and enforces 4096B cap", () => {
    const input = {
      title: "Café 🚀 <a & b>",
      del: "\x7f",
      control: "line1\nline2",
    };
    const encoded = encodeAuditDetails(input);
    expect(encoded).toContain("\\u00e9");
    expect(encoded).toContain("\\ud83d\\ude80");
    expect(encoded).toContain("\\u007f");
    expect(encoded).toContain("<a & b>");
    for (let i = 0; i < encoded.length; i++) {
      const c = encoded.charCodeAt(i);
      expect(c).toBeGreaterThanOrEqual(0x20);
      expect(c).toBeLessThanOrEqual(0x7e);
    }
    expect(JSON.parse(encoded)).toEqual(input);

    // Non-object rejected.
    expect(() => encodeAuditDetails(null as unknown as Record<string, unknown>)).toThrow();
    expect(() => encodeAuditDetails(["a"] as unknown as Record<string, unknown>)).toThrow();

    // > 4096 bytes rejected.
    expect(() =>
      encodeAuditDetails({ big: "🚀".repeat(400) }),
    ).toThrow(/over 4096/);
  });

  test("setAuditHeaders validates created ID and named nodes atomically", () => {
    const headers = new Headers();
    setAuditHeaders(headers, {
      details: { status: { from: "open", to: "done" } },
      created: "01jbx12345",
      nodes: ["01ORG", "01PRJ"],
      member: "01MEM",
    });
    expect(headers.get(HEADER_AUDIT_DETAILS)).toBe(
      '{"status":{"from":"open","to":"done"}}',
    );
    expect(headers.get(HEADER_AUDIT_CREATED)).toBe("01jbx12345");
    expect(headers.get(HEADER_AUDIT_NODES)).toBe("01ORG,01PRJ");
    expect(headers.get(HEADER_AUDIT_MEMBER)).toBe("01MEM");

    // Atomic validation: invalid created ID must not write valid details.
    const untouched = new Headers();
    expect(() =>
      setAuditHeaders(untouched, {
        details: { ok: true },
        created: "bad/id",
      }),
    ).toThrow();
    expect(untouched.get(HEADER_AUDIT_DETAILS)).toBeNull();
    expect(untouched.get(HEADER_AUDIT_CREATED)).toBeNull();

    // Half-pair (nodes without member) rejected.
    expect(() =>
      setAuditHeaders(new Headers(), { nodes: ["01ORG"] }),
    ).toThrow();

    // Over 32 nodes or comma inside node ID rejected.
    expect(() =>
      setAuditHeaders(new Headers(), {
        nodes: Array.from({ length: 33 }, () => "01NODE"),
        member: "01MEM",
      }),
    ).toThrow();
    expect(() =>
      setAuditHeaders(new Headers(), {
        nodes: ["01A,01B"],
        member: "01MEM",
      }),
    ).toThrow();
  });
});

describe("followLifecycleEvents", () => {
  test("handles 200, 204, 409 CURSOR_AHEAD reset, types/limit query params, and AbortSignal", async () => {
    const seenUrls: string[] = [];
    let call = 0;

    const mockFetch: typeof globalThis.fetch = async (input) => {
      seenUrls.push(String(input));
      call++;
      if (call === 1) {
        return new Response(
          JSON.stringify({
            events: [
              {
                id: "tl1:10:1",
                type: "node.purged",
                kind: "project",
                node_id: "01PRJ1",
                root_id: "01ORG1",
                occurred_at: "2026-10-27T09:14:03Z",
              },
              {
                id: "tl1:11:2",
                type: "user.deleted",
                user_id: "01USR1",
                occurred_at: "2026-10-27T09:15:00Z",
              },
            ],
            has_more: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (call === 2) {
        return new Response(null, { status: 204 });
      }
      if (call === 3) {
        return new Response(
          JSON.stringify({
            error: {
              type: "invalid_request_error",
              code: "CURSOR_AHEAD",
              message: "Cursor timeline mismatch.",
              details: { reason: "timeline_mismatch", timeline: "tl2" },
            },
          }),
          { status: 409, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          events: [
            {
              id: "tl2:1:1",
              type: "node.purged",
              kind: "project",
              node_id: "01PRJ2",
              root_id: "01ORG1",
              occurred_at: "2026-10-27T10:00:00Z",
            },
          ],
          has_more: false,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const controller = new AbortController();
    const received: LifecycleEvent[] = [];
    const resets: CursorResetInfo[] = [];

    await followLifecycleEvents({
      identityInternalUrl: "http://identity:3001/",
      types: ["node.purged", "user.deleted"],
      limit: 50,
      retryDelayMs: 10,
      signal: controller.signal,
      fetch: mockFetch,
      onReset: (info) => {
        resets.push(info);
      },
      onEvents: (events) => {
        received.push(...events);
        if (received.length >= 3) {
          controller.abort();
        }
      },
    });

    expect(received.map((e) => e.id)).toEqual([
      "tl1:10:1",
      "tl1:11:2",
      "tl2:1:1",
    ]);
    expect(resets).toEqual([
      {
        previousCursor: "tl1:11:2",
        reason: "timeline_mismatch",
        timeline: "tl2",
      },
    ]);
    expect(seenUrls).toHaveLength(4);
    expect(seenUrls[0]).toBe(
      "http://identity:3001/internal/events?limit=50&types=node.purged%2Cuser.deleted",
    );
    expect(seenUrls[1]).toBe(
      "http://identity:3001/internal/events?after=tl1%3A11%3A2&limit=50&types=node.purged%2Cuser.deleted",
    );
    expect(seenUrls[2]).toBe(
      "http://identity:3001/internal/events?after=tl1%3A11%3A2&limit=50&types=node.purged%2Cuser.deleted",
    );
    expect(seenUrls[3]).toBe(
      "http://identity:3001/internal/events?limit=50&types=node.purged%2Cuser.deleted",
    );

    // Sanity check CursorAheadError shape directly.
    const err = new CursorAheadError("ahead");
    expect(err.status).toBe(409);
    expect(err.code).toBe("CURSOR_AHEAD");
  });

  test("cross-language golden vector, body limit, fail-closed empty verifier, and transient retry", async () => {
    const golden = signRequest({
      plane: PLANE_CUSTOMER,
      seed: seedB64(7),
      kid: "k-1",
      timestamp: 1700000042,
      authority: "identity:3000",
      method: "POST",
      pathAndQuery: "/projects/01jbx/items?active=true",
      requestId: "req-123",
      body: "payload",
      headers: [
        ["X-Plat5-Project-Id", "01jbx"],
        ["X-Plat5-Member-Id", "01jby"],
      ],
    });
    expect(golden.contentDigest).toBe(
      "sha-256=:I59Z7VXnN8dxR89VrQwbAwttfudIp0JpUvm4UtWpNeU=:",
    );
    expect(golden.signature).toBe(
      "v2,plane=customer,kid=k-1,t=1700000042,sig=gETm5GKgur1JXl_AskQxX_JqRVfA5HaUsxUXIHmNT2xcRjOUiVd7hvTONEbS9sIWLoCdnxt_-YTD48Ml13cNDw",
    );

    // Fail-closed when requireSignature=true and no keys configured.
    const emptyEnforced = createVerifier({ requireSignature: true });
    await expect(
      verifyRequest(emptyEnforced, {
        method: "GET",
        pathAndQuery: "/items",
        authority: "api:3000",
        headers: {},
      }),
    ).rejects.toMatchObject({ code: "UNKNOWN_KEY", status: 401 });

    // Oversized Request body exceeds maxBodyBytes -> 413 BODY_TOO_LARGE.
    const signer = createSignerFromSeed({
      plane: PLANE_CUSTOMER,
      seed: seedB64(7),
      kid: "k-1",
    });
    const verifier = createVerifier({
      customerKeys: new Map([["k-1", signer.publicKey]]),
      now: () => 1700000042,
    });
    const bigBody = "x".repeat(200);
    const bigSig = signRequest({
      signer,
      timestamp: 1700000042,
      authority: "api:3000",
      method: "POST",
      pathAndQuery: "/items",
      body: bigBody,
    });
    const bigReq = new Request("http://api:3000/items", {
      method: "POST",
      headers: { Host: "api:3000", ...bigSig.headers },
      body: bigBody,
    });
    await expect(
      verifyRequest(verifier, bigReq, { maxBodyBytes: 128 }),
    ).rejects.toMatchObject({ code: "BODY_TOO_LARGE", status: 413 });

    // requirePlane rejects null verified with 403.
    expect(() => requirePlane(null, PLANE_OPERATOR)).toThrow(Plat5SignatureError);

    // Transient 503 triggers onError then recovers cleanly.
    let attempt = 0;
    const errors: unknown[] = [];
    const received: LifecycleEvent[] = [];
    const controller = new AbortController();
    await followLifecycleEvents({
      identityInternalUrl: "http://identity:3001",
      retryDelayMs: 5,
      signal: controller.signal,
      fetch: async () => {
        attempt++;
        if (attempt === 1) {
          return new Response(
            JSON.stringify({
              error: { code: "SERVICE_UNAVAILABLE", message: "db down" },
            }),
            { status: 503 },
          );
        }
        return new Response(
          JSON.stringify({
            events: [
              {
                id: "tl1:1:1",
                type: "user.deleted",
                user_id: "01USR",
                occurred_at: "2026-10-27T10:00:00Z",
              },
            ],
            has_more: false,
          }),
          { status: 200 },
        );
      },
      onError: (err) => {
        errors.push(err);
      },
      onEvents: (events) => {
        received.push(...events);
        controller.abort();
      },
    });
    expect(errors).toHaveLength(1);
    expect(received.map((e) => e.id)).toEqual(["tl1:1:1"]);
  });

  test("lifecycle hardening: body timeout, creator_member_id/request_id, non-CURSOR_AHEAD 409, empty id, and spin-loop backoff", async () => {
    // 1. Timeout covers stalled response body read (not just fetch headers).
    const stalledStream = new ReadableStream<Uint8Array>({
      start() {
        // intentionally never enqueues or closes
      },
    });
    const t0 = Date.now();
    await expect(
      fetchLifecyclePage({
        identityInternalUrl: "http://identity:3001",
        timeoutMs: 35,
        fetch: async () => new Response(stalledStream, { status: 200 }),
      }),
    ).rejects.toThrow(/timed out/);
    expect(Date.now() - t0).toBeLessThan(1000);

    // 2. Decodes creator_member_id and request_id on LifecycleEvent.
    const page = await fetchLifecyclePage({
      identityInternalUrl: "http://identity:3001",
      fetch: async () =>
        new Response(
          JSON.stringify({
            events: [
              {
                id: "tl1:5:1",
                type: "node.created",
                kind: "project",
                node_id: "01PRJ",
                creator_member_id: "01CREATOR",
                request_id: "req-life-1",
                occurred_at: "2026-10-27T10:00:00Z",
              },
            ],
            has_more: false,
          }),
          { status: 200 },
        ),
    });
    expect(page.events[0]?.creator_member_id).toBe("01CREATOR");
    expect(page.events[0]?.request_id).toBe("req-life-1");

    // 3. Proxy HTML 409 and non-CURSOR_AHEAD JSON 409 throw LifecycleHttpError (NOT CursorAheadError)
    // and MUST NOT wipe persisted cursor in followLifecycleEvents.
    await expect(
      fetchLifecyclePage({
        identityInternalUrl: "http://identity:3001",
        fetch: async () =>
          new Response("<html>409 Conflict</html>", {
            status: 409,
            headers: { "Content-Type": "text/html" },
          }),
      }),
    ).rejects.toBeInstanceOf(LifecycleHttpError);

    let conflictCalls = 0;
    const seenAfterParams: Array<string | null> = [];
    let resets = 0;
    const html409Ctrl = new AbortController();
    await followLifecycleEvents({
      identityInternalUrl: "http://identity:3001",
      after: "tl1:9:1",
      retryDelayMs: 5,
      signal: html409Ctrl.signal,
      fetch: async (input) => {
        seenAfterParams.push(new URL(String(input)).searchParams.get("after"));
        conflictCalls++;
        if (conflictCalls === 1) {
          return new Response("<html>proxy 409</html>", { status: 409 });
        }
        return new Response(
          JSON.stringify({
            events: [
              {
                id: "tl1:10:1",
                type: "user.deleted",
                occurred_at: "2026-10-27T10:00:00Z",
              },
            ],
            has_more: false,
          }),
          { status: 200 },
        );
      },
      onReset: () => {
        resets++;
      },
      onEvents: () => {
        html409Ctrl.abort();
      },
    });
    expect(resets).toBe(0);
    expect(seenAfterParams).toEqual(["tl1:9:1", "tl1:9:1"]);

    // 4. Rejects events with empty id.
    await expect(
      fetchLifecyclePage({
        identityInternalUrl: "http://identity:3001",
        fetch: async () =>
          new Response(
            JSON.stringify({
              events: [{ id: "", type: "user.deleted", occurred_at: "2026-10-27T10:00:00Z" }],
              has_more: false,
            }),
            { status: 200 },
          ),
      }),
    ).rejects.toThrow(/missing id/);

    // 5. Empty-cursor 409 CURSOR_AHEAD backs off by retryDelayMs instead of tight spinning.
    const spin409Ctrl = new AbortController();
    let spinResets = 0;
    const start409 = Date.now();
    await followLifecycleEvents({
      identityInternalUrl: "http://identity:3001",
      retryDelayMs: 35,
      signal: spin409Ctrl.signal,
      fetch: async () =>
        new Response(
          JSON.stringify({ error: { code: "CURSOR_AHEAD", details: { reason: "ahead" } } }),
          { status: 409 },
        ),
      onReset: () => {
        spinResets++;
        if (spinResets >= 2) {
          spin409Ctrl.abort();
        }
      },
      onEvents: () => {},
    });
    expect(Date.now() - start409).toBeGreaterThanOrEqual(25);

    // 6. Fast empty 200 / 204 backs off by min(250, retryDelayMs).
    const spin204Ctrl = new AbortController();
    let emptyPolls = 0;
    const start204 = Date.now();
    await followLifecycleEvents({
      identityInternalUrl: "http://identity:3001",
      retryDelayMs: 30,
      signal: spin204Ctrl.signal,
      fetch: async () => {
        emptyPolls++;
        if (emptyPolls === 1) {
          return new Response(null, { status: 204 });
        }
        if (emptyPolls === 2) {
          return new Response(JSON.stringify({ events: [], has_more: false }), {
            status: 200,
          });
        }
        spin204Ctrl.abort();
        return new Response(null, { status: 204 });
      },
      onEvents: () => {},
    });
    expect(Date.now() - start204).toBeGreaterThanOrEqual(45);
  });
});

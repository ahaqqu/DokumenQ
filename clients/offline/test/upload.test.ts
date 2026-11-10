// §5.3 — the failure-class table, row by row, plus §6 integrity checks on the
// 201 body and §5.1 reconcile decisions. Each status row is exercised both
// through the full engine flow and (where useful) through interpretResponse
// directly, so the mapping is pinned independently of the drain loop.
import { describe, expect, it } from "vite-plus/test";

import {
  BASE,
  StubAuthorizer,
  jsonResponse,
  makeBlob,
  opaqueResponse,
  settle,
  success201,
  testQueue,
  type TestQueue,
} from "./helpers.ts";
import { interpretResponse, normalizeMime, sanitizeFilename, sha256Hex } from "../src/upload.ts";

async function enqueueDoc(t: TestQueue, size = 100) {
  const view = await t.queue.enqueue({
    kind: "document",
    file: makeBlob("a".repeat(size)),
    mime: "application/pdf",
  });
  await settle();
  return view;
}

const envelope = (code: string, message: string, extra: Record<string, unknown> = {}) => ({
  error: { code, message, ...extra },
});

describe("§5.3 table — success rows", () => {
  it("201 + sha256 match → uploaded (via the 201 body, not an ETag, §6)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done"); // uploaded → done (no hooks)
    expect(item.committedAt).not.toBeNull();
    expect(item.failure).toBeNull();
  });

  it("201 + sha256 differs → permanent(sha256-mismatch); NEVER re-uploads (§5.3/§6)", async () => {
    const t = await testQueue({
      fetchHandler: () =>
        jsonResponse(201, {
          doc_id: "srv",
          sha256: "ff".repeat(32),
          size: 1,
          mime: "application/pdf",
        }),
    });
    await enqueueDoc(t);
    let item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "permanent", code: "sha256-mismatch" });

    const puts = t.fetch.callCount();
    await t.queue.sync(); // permanent items are not drained
    item = (await t.queue.items())[0]!;
    expect(item.failure?.code).toBe("sha256-mismatch");
    expect(t.fetch.callCount()).toBe(puts);
    expect(item.hasBlob).toBe(true); // blob retained (a sha-mismatch failure keeps it, §8)
  });

  it("201 with an unparseable body → retryable(server): the next attempt reconciles through the 409 (§6)", async () => {
    const t = await testQueue({
      fetchHandler: async (_input, _init, i) =>
        i === 0
          ? new Response("<html>gateway</html>", {
              status: 201,
              headers: { "content-type": "text/html" },
            })
          : jsonResponse(
              409,
              envelope("document_exists", "document already exists", {
                existing: { doc_id: "srv", size: 100, sha256: ITEM_SHA, mime: "application/pdf" },
              }),
            ),
    });
    await enqueueDoc(t);
    // attempt 1: unverifiable 201 → retryable server; attempt 2 (wakeup): 409 reconcile → committed
    t.clock.advance(2_000);
    await settle();
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
    expect(item.committedAt).not.toBeNull();
    expect(t.fetch.callCount()).toBe(2);
  });
});

const ITEM_SHA = await sha256Hex(await makeBlob("a".repeat(100)).arrayBuffer());

describe("§5.3 table — 409 reconcile (§5.1, API.md §3.3)", () => {
  async function conflictQueue(existingSha: string | null) {
    const t = await testQueue({
      fetchHandler: async () =>
        jsonResponse(
          409,
          envelope("document_exists", "document already exists", {
            existing:
              existingSha === null
                ? undefined
                : { doc_id: "srv-1", size: 100, sha256: existingSha, mime: "application/pdf" },
          }),
        ),
    });
    return { t };
  }

  it("409 + existing digest EQUAL → reconciled committed (advance as if the 201 had arrived)", async () => {
    const { t } = await conflictQueue(ITEM_SHA);
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
    expect(item.committedAt).not.toBeNull();
    expect(item.serverDocId).toBe(item.id); // stub echoes the queue id (canonical UUID lowercase)
    expect(item.failure).toBeNull();
    expect(item.hasBlob).toBe(false); // §8 — the committed path deletes the blob even on reconcile
    expect(t.fetch.callCount()).toBe(1); // exactly one PUT: the retried one, reconciled
  });

  it("409 + existing digest DIFFERENT → permanent(conflict); same key is never overwritten", async () => {
    const { t } = await conflictQueue("ee".repeat(32));
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "permanent", code: "conflict" });
    expect(t.fetch.callCount()).toBe(1); // one PUT, never a second bite
  });

  it("BARE 409 (no existing payload) → permanent(conflict): cross-app collision (API.md §3.3)", async () => {
    const { t } = await conflictQueue(null);
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "permanent", code: "conflict" });
    expect(item.failure?.message).toMatch(/cross-app/i);
    expect(t.fetch.callCount()).toBe(1);
  });
});

describe("§5.3 table — permanent/retryable/blocked rows", () => {
  it.each([
    [400, "bad_request", "permanent", "bad-request"],
    [415, "unsupported_media_type", "permanent", "unsupported-media-type"],
    [413, "payload_too_large", "blocked", "quota"],
  ] as const)("%i → %s (%s)", async (status, code, klass, engineCode) => {
    const t = await testQueue({
      fetchHandler: () => jsonResponse(status, envelope(code, "server says")),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: klass, code: engineCode });
    expect(item.failure?.message).toContain(String(status));
  });

  it("429 + Retry-After: honoured exactly (≥ 1 s), wins over the jitter curve (§5.3/§5.5)", async () => {
    const t = await testQueue({
      fetchHandler: () =>
        jsonResponse(429, envelope("rate_limited", "rate limit exceeded"), { "retry-after": "7" }),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "retryable", code: "rate-limited", retryAfter: 7 });
    expect(item.nextAttemptAt).toBe(t.clock.now() + 7_000); // Retry-After wins (§5.5)
    // a retry(id) clears the window for an explicit user retry
    const view = (await t.queue.items())[0]!;
    expect((await t.queue.retry(view.id)).accepted).toBe(true);
    const after = (await t.queue.items())[0]!;
    expect(after.nextAttemptAt).toBe(0); // cleared by the explicit user retry
  });

  it("429 without Retry-After defaults to the 1 s floor", async () => {
    const t = await testQueue({
      fetchHandler: () => jsonResponse(429, envelope("rate_limited", "rate limit exceeded")),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.nextAttemptAt).toBe(t.clock.now() + 1_000);
  });

  it.each([500, 503])(
    "%i → retryable(server) (§5.3: disk watermark / audit-write failure are transient)",
    async (status) => {
      const t = await testQueue({
        fetchHandler: () =>
          jsonResponse(status, envelope("service_unavailable", "temporarily unavailable")),
      });
      await enqueueDoc(t);
      const item = (await t.queue.items())[0]!;
      expect(item.state).toBe("failed");
      expect(item.failure).toMatchObject({ class: "retryable", code: "server" });
    },
  );

  it("an unexpected status (e.g. 405) is conservative retryable(server), never mis-classified", async () => {
    const t = await testQueue({ fetchHandler: () => new Response(null, { status: 405 }) });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "retryable", code: "server" });
  });
});

describe("§5.3 table — transport ambiguity rows", () => {
  it("404 → one fresh authorize + one immediate retry; success on the retry (§5.3 ambiguous row)", async () => {
    let succeed = false;
    const t = await testQueue({
      fetchHandler: (input, init) =>
        succeed
          ? success201()(input, init)
          : new Response(JSON.stringify(envelope("not_found", "document not found")), {
              status: 404,
            }),
    });
    const view = await enqueueDoc(t); // attempt 1: PUT 404 → refresh → PUT 404 again → retryable
    let item = (await t.queue.items())[0]!;
    expect(t.authorizer.calls).toHaveLength(2); // fresh authorize happened
    expect(t.fetch.callCount()).toBe(2); // immediate retry happened
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "retryable", code: "network" }); // NEVER permanent, never "gone"
    expect(item.failure?.message).toMatch(/fresh authorize/i);
    expect(item.attempts).toBe(1); // the refresh does NOT burn a second attempt

    succeed = true;
    t.clock.advance(1_000);
    await settle();
    item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
    expect(item.serverDocId).toBe(view.id);
  });

  it("fetch throws → retryable(network); a thrown fetch is NOT proof of offline (§5.3/§5.4)", async () => {
    const t = await testQueue({
      fetchHandler: () => Promise.reject(new TypeError("Failed to fetch")),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "retryable", code: "network" });
  });

  it("opaque/no-CORS response → retryable(network) (§5.3; the §12 preflight prerequisite case)", async () => {
    const t = await testQueue({ fetchHandler: () => opaqueResponse() });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "retryable", code: "network" });
  });

  it("PUT timeout (config.uploadTimeoutMs) → retryable(network), reconciles safely on retry", async () => {
    const t = await testQueue({
      config: { uploadTimeoutMs: 50 },
      fetchHandler: (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          const signal = init.signal as AbortSignal;
          signal.addEventListener("abort", () => reject(new Error("The operation was aborted")));
        }),
    });
    // enqueue (drain detached) → let the drain reach the PUT (abort timer armed)
    await t.queue.enqueue({
      kind: "document",
      file: makeBlob("a".repeat(100)),
      mime: "application/pdf",
    });
    await settle();
    t.clock.advance(100); // fires the abort inside the pending attempt
    await settle();
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "retryable", code: "network" });
    expect(item.failure?.message).toMatch(/timed out/i);
  });
});

describe("authorize-phase classification (§2.1/§7.2/§5.3)", () => {
  it("authorize throwing IdentityMismatchError (by name, cross-realm safe) → blocked(identity), no PUT", async () => {
    // A host in another module realm throws its own class instance — the
    // engine matches by name, so a plain Error with the right name suffices.
    const named = Object.assign(new Error("household mismatch"), { name: "IdentityMismatchError" });
    const t = await testQueue({
      authorizer: new StubAuthorizer(() => Promise.reject(named)),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "blocked", code: "identity" });
    expect(t.fetch.callCount()).toBe(0);
  });

  it("authorize throwing anything else → retryable(network) with backoff; no PUT", async () => {
    const t = await testQueue({
      authorizer: new StubAuthorizer(() => Promise.reject(new Error("authorize endpoint down"))),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "retryable", code: "network" });
    expect(t.fetch.callCount()).toBe(0);
    expect(item.failure?.message).toMatch(/authorize failed/);
  });

  it("signed URL from a foreign origin → permanent(origin-mismatch), request NEVER sent (§2.1)", async () => {
    const t = await testQueue({
      authorizer: new StubAuthorizer((op) => ({
        url: `https://evil.example.test/v1/o/${op.docId}?mac=SECRETMAC`,
        docId: op.docId,
      })),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "permanent", code: "origin-mismatch" });
    expect(t.fetch.callCount()).toBe(0);
    expect(item.failure?.message).toContain(BASE);
  });

  it("unparseable signed URL → permanent(origin-mismatch), request NEVER sent", async () => {
    const t = await testQueue({
      authorizer: new StubAuthorizer(() => ({ url: "not a url at all", docId: "x" })),
    });
    await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.failure).toMatchObject({ class: "permanent", code: "origin-mismatch" });
    expect(t.fetch.callCount()).toBe(0);
  });
});

describe("interpretResponse (§5.3 mapping pinned independent of the drain loop)", () => {
  const itemSha = "ab".repeat(32);
  const docId = "srv-1";

  it.each([
    [
      "201 match → committed",
      jsonResponse(201, { doc_id: docId, sha256: itemSha, size: 10, mime: "application/pdf" }),
      "committed",
    ],
    [
      "409 existing equal → committed via reconcile",
      jsonResponse(
        409,
        envelope("document_exists", "x", {
          existing: { doc_id: docId, size: 10, sha256: itemSha, mime: "application/pdf" },
        }),
      ),
      "committed",
    ],
    [
      "409 existing different → permanent conflict",
      jsonResponse(
        409,
        envelope("document_exists", "x", {
          existing: { doc_id: docId, size: 10, sha256: "cd".repeat(32), mime: "application/pdf" },
        }),
      ),
      "permanent",
    ],
    [
      "400 → permanent bad-request",
      jsonResponse(400, envelope("bad_request", "declared digest mismatch")),
      "permanent",
    ],
    [
      "413 → blocked quota",
      jsonResponse(413, envelope("payload_too_large", "quota exceeded")),
      "blocked",
    ],
    [
      "415 → permanent unsupported-media-type",
      jsonResponse(415, envelope("unsupported_media_type", "sniff mismatch")),
      "permanent",
    ],
    ["500 → retryable server", jsonResponse(500, envelope("internal_error", "boom")), "retryable"],
  ])("%s", async (_name, response, klass) => {
    const outcome = await interpretResponse(response, itemSha, docId);
    if (klass === "committed") expect(outcome.kind).toBe("committed");
    else expect(outcome.kind === "failed" && outcome.failure.class).toBe(klass);
  });

  it("digest comparison is case-insensitive (server answers lowercase hex, API.md §3.3)", async () => {
    const outcome = await interpretResponse(
      jsonResponse(201, {
        doc_id: docId,
        sha256: "AB".repeat(32),
        size: 10,
        mime: "application/pdf",
      }),
      "ab".repeat(32),
      docId,
    );
    expect(outcome.kind).toBe("committed");
  });
});

describe("mime + filename helpers (§12, API.md §9.7)", () => {
  it("normalizeMime covers the server allowlist aliases", () => {
    expect(normalizeMime("IMAGE/JPG")).toBe("image/jpeg");
    expect(normalizeMime(" image/png ")).toBe("image/png");
    expect(normalizeMime("text/plain;charset=UTF-8")).toBe("text/plain");
    expect(normalizeMime("application/x-heic")).toBe("application/x-heic"); // not on the allowlist → 415/schema
  });

  it("sanitizeFilename never yields quotes, backslashes, control chars, or path separators", () => {
    // basename after the LAST separator ('/'), then strip control chars
    expect(sanitizeFilename('a"b\\c/d\te')).toBe("de");
    expect(sanitizeFilename("日本語.pdf")).toBe(".pdf"); // dots are printable; non-ASCII stripped
    expect(sanitizeFilename("x".repeat(200))).toHaveLength(128);
  });
});

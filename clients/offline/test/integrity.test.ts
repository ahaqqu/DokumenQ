// §6 integrity (single re-verify, 201-body verification) and the §2
// non-negotiable boundary: no credentials/tokens/pre-signed URLs ever
// persisted or logged; config carrying credential-shaped material fails
// loudly at construction.
import { afterEach, describe, expect, it, vi } from "vite-plus/test";

import {
  BASE,
  jsonResponse,
  makeBlob,
  reopenQueue,
  settle,
  testQueue,
  type TestQueue,
} from "./helpers.ts";
import { createOfflineQueue } from "../src/index.ts";
import { ConfigError } from "../src/config.ts";
import { sha256Hex } from "../src/upload.ts";
import type { QueueItem } from "../src/types.ts";

/** The §4 field set — the engine persists EXACTLY these fields, nothing else. */
const SCHEMA_FIELDS = new Set([
  "id",
  "serverDocId",
  "ownerKey",
  "kind",
  "blob",
  "mime",
  "filename",
  "sha256",
  "bytes",
  "metadata",
  "state",
  "failure",
  "attempts",
  "nextAttemptAt",
  "createdAt",
  "committedAt",
  "syncedAt",
  "protocolVersion",
]);

async function enqueueDoc(t: TestQueue, size = 100) {
  const view = await t.queue.enqueue({
    kind: "document",
    file: makeBlob("a".repeat(size)),
    mime: "application/pdf",
  });
  await settle();
  return view;
}

describe("§6 — sha256 computed at enqueue, re-verified ONCE before the first attempt", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("digest calls: 1 at enqueue + 1 at first attempt; a retry adds NO re-hash (battery/CPU rule, §6)", async () => {
    const digestSpy = vi.spyOn(crypto.subtle, "digest");
    let succeed = false;
    const t = await testQueue({
      fetchHandler: () =>
        succeed
          ? new Response(JSON.stringify({ doc_id: "srv", sha256: "x", size: 1, mime: "m" }), {
              status: 201,
            })
          : Promise.reject(new TypeError("offline-ish")),
    });
    await enqueueDoc(t); // enqueue hash + first-attempt re-verify
    expect(digestSpy).toHaveBeenCalledTimes(2);
    expect((await t.queue.items())[0]!.state).toBe("failed"); // attempt 1 failed (retryable)

    succeed = true;
    t.clock.advance(1_000); // backoff elapses → retry attempt (NO re-verify)
    await settle();
    expect((await t.queue.items())[0]!.state).toBe("failed"); // sha 'x' mismatches → permanent, fine for this test's counting
    expect(digestSpy).toHaveBeenCalledTimes(2); // unchanged: the retry did not re-hash
  });

  it("the single re-verify catches blob corruption before ANY network call (§6/§8)", async () => {
    const t = await testQueue();
    const view = await enqueueDoc(t);
    // corrupt the blob between enqueue and the first attempt, as a restart
    // would load it from storage: same id, same size, DIFFERENT bytes
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    await t.storage.put({
      ...raw,
      blob: makeBlob("b".repeat(100)),
      state: "queued",
      failure: null,
      committedAt: null,
      serverDocId: null,
      syncedAt: null,
      attempts: 0,
    });
    const queue2 = await reopenQueue(t);
    const digestSpy = vi.spyOn(crypto.subtle, "digest");
    const authorizeBefore = t.authorizer.calls.length;
    const putBefore = t.fetch.callCount();

    await queue2.sync();
    const item = (await queue2.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "permanent", code: "blob-missing" });
    expect(item.failure?.message).toMatch(/does not match the recorded digest/);
    expect(digestSpy).toHaveBeenCalledTimes(1); // the re-verify itself
    expect(t.authorizer.calls.length).toBe(authorizeBefore); // failed before authorize
    expect(t.fetch.callCount()).toBe(putBefore); // and before any PUT
    expect(view.sha256).not.toBeNull();
  });
});

describe("§6/§8 — eviction and unreadable blobs are permanent(blob-missing), never retried", () => {
  it.each([
    ["blob removed", (raw: QueueItem) => ({ ...raw, blob: null })],
    ["zero-length blob", (raw: QueueItem) => ({ ...raw, blob: new Blob([]) })],
    ["size mismatch", (raw: QueueItem) => ({ ...raw, blob: makeBlob("abc") })],
  ])(
    "%s → failed{permanent: blob-missing} at preparing, no network call",
    async (_name, mutate) => {
      const t = await testQueue();
      const view = await enqueueDoc(t);
      const raw = (await t.storage.loadAll())[0] as QueueItem;
      await t.storage.put({
        ...mutate(raw),
        state: "queued",
        failure: null,
        committedAt: null,
        serverDocId: null,
      });
      const queue2 = await reopenQueue(t);
      const authorizeBefore = t.authorizer.calls.length;
      const putBefore = t.fetch.callCount();
      await queue2.sync();
      const item = (await queue2.items())[0]!;
      expect(item.state).toBe("failed");
      expect(item.failure).toMatchObject({ class: "permanent", code: "blob-missing" });
      expect(t.authorizer.calls.length).toBe(authorizeBefore); // failed before any authorize
      expect(t.fetch.callCount()).toBe(putBefore); // and before any PUT
      expect(view.id).toBe(raw.id);
    },
  );

  it("a blob whose bytes cannot be read → permanent(blob-missing) (§8)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    const unreadable = {
      size: 100,
      arrayBuffer: () => Promise.reject(new Error("evicted")),
    } as unknown as Blob;
    await t.storage.put({
      ...raw,
      blob: unreadable,
      state: "queued",
      failure: null,
      committedAt: null,
      serverDocId: null,
    });
    const queue2 = await reopenQueue(t);
    const putBefore = t.fetch.callCount();
    await queue2.sync();
    const item = (await queue2.items())[0]!;
    expect(item.failure).toMatchObject({ class: "permanent", code: "blob-missing" });
    expect(t.fetch.callCount()).toBe(putBefore);
  });

  it("blob-missing items are NOT drained again (a retry would loop forever, §5.3)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    await t.storage.put({
      ...raw,
      blob: null,
      state: "queued",
      failure: null,
      committedAt: null,
      serverDocId: null,
    });
    const queue2 = await reopenQueue(t);
    await queue2.sync();
    expect((await queue2.items())[0]!.failure?.code).toBe("blob-missing");
    const putsAfterFirst = t.fetch.callCount();
    await queue2.sync();
    expect(t.fetch.callCount()).toBe(putsAfterFirst); // permanent items are never drained again
  });
});

describe("§2 non-negotiable boundary — the engine never holds credentials", () => {
  it("STORAGE SCAN: after a full cycle, records contain exactly the §4 fields and no credential material", async () => {
    const t = await testQueue(); // authorizer URL carries ?mac=SECRETMAC & token-ish params
    await enqueueDoc(t);
    await t.queue.enqueue({ kind: "receipt", file: makeBlob("b".repeat(5)), mime: "image/jpeg" });
    await settle();

    const records = (await t.storage.loadAll()) as QueueItem[];
    expect(records.length).toBe(2);
    for (const record of records) {
      for (const key of Object.keys(record)) {
        expect(SCHEMA_FIELDS.has(key)).toBe(true); // closed §4 schema — no smuggled fields
      }
      const serialized = JSON.stringify(record, (key, value) =>
        key === "blob" ? "[blob]" : value,
      );
      expect(serialized).not.toMatch(/mac=|Bearer|authorization|token|SECRETMAC|https?:\/\//i);
      expect(record.state).toBe("done");
    }
  });

  it("STORAGE SCAN: failure records never embed the signed URL or signature material", async () => {
    const t = await testQueue({
      fetchHandler: () =>
        jsonResponse(500, { error: { code: "internal_error", message: "node exploded" } }),
    });
    await enqueueDoc(t);
    const record = (await t.storage.loadAll())[0] as QueueItem;
    expect(record.failure).toMatchObject({ class: "retryable", code: "server" });
    const serialized = JSON.stringify(record, (key, value) => (key === "blob" ? "[blob]" : value));
    expect(serialized).not.toMatch(/mac=|Bearer|SECRETMAC|https?:\/\//i);
  });

  it("LOG SCAN: the engine never logs URLs, query strings, metadata, or file contents (§10)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    const fail = await testQueue();
    await fail.queue.enqueue({
      kind: "document",
      file: makeBlob("secret-content"),
      mime: "application/pdf",
      metadata: { pan: "4111-1111" },
    });
    await settle();

    for (const logger of [t.logger, fail.logger]) {
      for (const call of logger.calls) {
        const flat = JSON.stringify(call);
        expect(flat).not.toMatch(/mac=|Bearer|SECRETMAC|https?:\/\/|4111|secret-content/i);
      }
    }
  });

  it("EVENT SCAN: state-change views never carry the signed URL", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    for (const event of t.events) {
      expect(JSON.stringify(event)).not.toMatch(/mac=|SECRETMAC|https?:\/\//i);
    }
  });

  it("the engine calls the Authorizer, never POST /v1/authorize over the wire (§2)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    for (const call of t.fetch.calls) {
      expect(new URL(call.url).pathname).not.toBe("/v1/authorize");
      expect(new URL(call.url).pathname.startsWith("/v1/o/")).toBe(true);
    }
  });
});

describe("§2 — config carrying credentials fails loudly at construction", () => {
  const base = { baseUrl: BASE, maxUploadBytes: 1000 };

  it("rejects a credential-shaped config key (appToken)", async () => {
    const err = await createOfflineQueue({
      authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
      ownerKey: "h1",
      config: { ...base, appToken: "tok_secretvalue123" } as never,
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(ConfigError);
    expect((err as Error).message).toMatch(/never holds tokens|credentials/i);
    expect((err as Error).message).toMatch(/§2|OFFLINE-SYNC/);
  });

  it("rejects an authorization-header-shaped config key", async () => {
    await expect(
      createOfflineQueue({
        authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
        ownerKey: "h1",
        config: { ...base, Authorization: "Bearer eyJhbGciOi..." } as never,
      }),
    ).rejects.toThrow(/never holds tokens|credentials/i);
  });

  it("rejects credential-looking VALUES in known string fields", async () => {
    await expect(
      createOfflineQueue({
        authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
        ownerKey: "h1",
        config: { ...base, baseUrl: `${BASE}?mac=SECRETMAC` },
      }),
    ).rejects.toThrow(ConfigError);
  });

  it("rejects unknown config keys (closed shape), so nothing can be smuggled past validation", async () => {
    await expect(
      createOfflineQueue({
        authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
        ownerKey: "h1",
        config: { ...base, totallyInnocent: 1 } as never,
      }),
    ).rejects.toThrow(/unknown config key/);
  });

  it("rejects a non-http baseUrl and a baseUrl with userinfo", async () => {
    await expect(
      createOfflineQueue({
        authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
        ownerKey: "h1",
        config: { ...base, baseUrl: "ftp://dokumenq.example.test" },
      }),
    ).rejects.toThrow(/http\(s\)/);
    await expect(
      createOfflineQueue({
        authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
        ownerKey: "h1",
        config: { ...base, baseUrl: "https://user:pass@dokumenq.example.test" },
      }),
    ).rejects.toThrow(/userinfo/);
  });

  it("requires ownerKey (§7.2) and an authorizer (§2.1)", async () => {
    await expect(
      createOfflineQueue({
        authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
        ownerKey: "  ",
        config: base,
      }),
    ).rejects.toThrow(/ownerKey/);
    await expect(
      createOfflineQueue({
        authorizer: undefined as never,
        ownerKey: "h1",
        config: base,
      }),
    ).rejects.toThrow(/authorizer/);
  });

  it("rejects concurrency ≠ 1 in v1 (§5.5)", async () => {
    await expect(
      createOfflineQueue({
        authorizer: { authorize: async () => ({ url: `${BASE}/x`, docId: "d" }) },
        ownerKey: "h1",
        config: { ...base, concurrency: 4 },
      }),
    ).rejects.toThrow(/concurrency/);
  });
});

describe("digest hygiene", () => {
  it("sha256Hex is the lowercase-hex WebCrypto form the server signs/verifies", async () => {
    const hex = await sha256Hex(await makeBlob("hello").arrayBuffer());
    expect(hex).toMatch(/^[0-9a-f]{64}$/);
    expect(hex).toHaveLength(64);
  });
});

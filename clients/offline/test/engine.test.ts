// §5.2 state machine, §5.5 scheduling/backoff/cap, §5.6 quota blocked state,
// §7.2 identity fail-closed + suspend/resume. §5.3 status classification rows
// live in upload.test.ts; retention in queue.test.ts. The E1-A1 ownership
// guard (clear/discard during an in-flight attempt) and E1-B1 attempt
// exemption for blocked outcomes are pinned in the final describe blocks.
import { describe, expect, it } from "vite-plus/test";

import {
  BASE,
  FakeClock,
  StubAuthorizer,
  jsonResponse,
  makeBlob,
  reopenQueue,
  settle,
  signedPutUrl,
  success201,
  testQueue,
  type TestQueue,
} from "./helpers.ts";
import { IdentityMismatchError } from "../src/types.ts";
import { sha256Hex } from "../src/upload.ts";
import type { QueueItem } from "../src/types.ts";

async function enqueueDoc(t: TestQueue, size = 100) {
  const view = await t.queue.enqueue({
    kind: "document",
    file: makeBlob("a".repeat(size)),
    mime: "application/pdf",
  });
  await settle(); // let enqueue's detached drain finish (auto-drain on enqueue, §5.5)
  return view;
}

function transitionStates(t: TestQueue): string[] {
  return t.events
    .filter((e) => e.type === "transition" || e.type === "enqueue")
    .map((e) => e.item.state);
}

describe("happy path (§5.2 queued → preparing → uploading → uploaded → done)", () => {
  it("runs the full transition set, reads docId from the authorize response, deletes the blob after commit", async () => {
    // The stub deliberately echoes a docId that is NOT the queue id — the
    // engine must read docId from the response and never assume equality
    // (§2.1/§5.1). The URL targets the ECHOED id, like a real host's mint.
    const t = await testQueue({
      authorizer: new StubAuthorizer((op) => {
        const docId = `SRV-${op.docId.slice(0, 6)}`;
        return { url: signedPutUrl(docId), docId };
      }),
    });
    const view = await t.queue.enqueue({
      kind: "document",
      file: makeBlob("bytes-here"),
      mime: "application/pdf",
      filename: "receipt.pdf",
      metadata: { display: "My receipt" },
    });
    await settle();
    await t.queue.sync();

    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
    expect(item.serverDocId).toBe(`SRV-${view.id.slice(0, 6)}`); // from the RESPONSE, not the queue id
    expect(item.committedAt).not.toBeNull();
    expect(item.syncedAt).not.toBeNull();
    expect(item.failure).toBeNull();
    expect(item.hasBlob).toBe(false); // §8 — blob deleted immediately after commit

    // transition sequence (§5.2 diagram): enqueue event + four transitions
    expect(transitionStates(t)).toEqual(["queued", "preparing", "uploading", "uploaded", "done"]);

    // authorize op shape (§2.1): exactly the item's declared facts, ownerKey bound (§7.2)
    expect(t.authorizer.calls).toHaveLength(1);
    expect(t.authorizer.calls[0]).toEqual({
      method: "PUT",
      docId: view.id,
      ownerKey: "household:42",
      size: view.bytes,
      mime: "application/pdf",
      sha256: view.sha256,
    });

    // pinned request envelope (§2.1, DESIGN.md §2.6)
    const call = t.fetch.calls[0]!;
    expect(call.url).toBe(signedPutUrl(`SRV-${view.id.slice(0, 6)}`));
    expect(call.init.method).toBe("PUT");
    expect(call.init.mode).toBe("cors");
    expect(call.init.credentials).toBe("omit");
    expect(call.init.redirect).toBe("error");
    expect(call.init.referrerPolicy).toBe("no-referrer");
    expect(Object.keys(call.init.headers as object).sort()).toEqual([
      "content-disposition",
      "content-type",
    ]);
    expect((call.init.headers as Record<string, string>)["content-disposition"]).toBe(
      'attachment; filename="receipt.pdf"',
    );
    const body = new Uint8Array(call.init.body as ArrayBuffer);
    expect(await sha256Hex(body.buffer as ArrayBuffer)).toBe(view.sha256);
  });

  it("the engine never calls /v1/authorize itself and never touches any other DokumenQ surface (§2)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    await t.queue.sync();
    expect(t.fetch.callCount()).toBe(1);
    for (const call of t.fetch.calls) {
      const url = new URL(call.url);
      expect(url.origin).toBe(BASE);
      expect(url.pathname.startsWith("/v1/o/")).toBe(true);
    }
  });

  it("delivers onCommitted exactly once with the committed facts (§3 hooks, §5.2)", async () => {
    const seen: Array<{ state: string; hasBlob: boolean; serverDocId: string | null }> = [];
    const t = await testQueue({
      hooks: { onCommitted: async (item) => void seen.push({ ...item }) },
    });
    await enqueueDoc(t);
    await t.queue.sync();
    expect(seen).toHaveLength(1);
    expect(seen[0]!.state).toBe("uploaded"); // delivered at the uploaded state
    expect(seen[0]!.hasBlob).toBe(false);
    expect(seen[0]!.serverDocId).not.toBeNull();
  });

  it("without hooks, uploaded advances to done immediately (host has no record to create)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    await t.queue.sync();
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
    expect(item.syncedAt).not.toBeNull();
  });
});

describe("retryable failures + backoff (§5.5)", () => {
  it("fetch failure → failed{retryable: network}; no retry before nextAttemptAt; wakeup completes it", async () => {
    let succeed = false;
    const t = await testQueue({
      fetchHandler: (input, init) =>
        succeed ? success201()(input, init) : Promise.reject(new TypeError("fetch failed")),
    });
    const view = await enqueueDoc(t);

    let item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "retryable", code: "network" });
    expect(item.attempts).toBe(1);
    // full jitter with random()=0.5: delay = 0.5 * base(100) = 50ms
    expect(item.nextAttemptAt).toBe(t.clock.now() + 50);
    expect(t.clock.pendingCount()).toBe(1); // one wakeup timer scheduled (§5.5, no thundering herd)

    // re-entering sync before the backoff elapses does nothing
    await t.queue.sync();
    expect(t.fetch.callCount()).toBe(1);

    t.clock.advance(51);
    await settle();
    item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed"); // still failing while succeed === false
    expect(t.fetch.callCount()).toBe(2);
    expect(t.authorizer.calls).toHaveLength(2); // re-authorize per attempt (§5.5)

    succeed = true;
    t.clock.advance(2_000); // wakeup at backoff → attempt 3
    await settle();
    item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
    expect(item.id).toBe(view.id);
  });

  it("jitter is bounded by base * 2^(attempts-1) and capped at maxMs (§5.5)", async () => {
    const t = await testQueue({
      fetchHandler: () => jsonResponse(500, { error: { code: "internal_error", message: "boom" } }),
      config: { backoffBaseMs: 100, backoffMaxMs: 1_000, random: () => 1 },
    });
    await enqueueDoc(t);
    for (let round = 0; round < 7; round++) {
      const item = (await t.queue.items())[0]!;
      if (item.state === "failed" && item.failure?.class !== "retryable") break;
      const ceiling = Math.min(1_000, 100 * Math.pow(2, item.attempts - 1));
      expect(item.nextAttemptAt - t.clock.now()).toBe(ceiling); // random=1 → full ceiling
      t.clock.advance(ceiling + 1); // fires the wakeup timer → next attempt
      await settle();
    }
    const item = (await t.queue.items())[0]!;
    expect(item.attempts).toBeGreaterThanOrEqual(4); // curve grew: 100, 200, 400, 800, then capped 1000
    expect(item.failure?.code).toBe("server");
  });

  it("attempt cap (§5.5) → blocked(retry-exhausted), not permanent; retry(id) starts a fresh batch", async () => {
    let succeed = false;
    const t = await testQueue({
      fetchHandler: (input, init) =>
        succeed
          ? success201()(input, init)
          : jsonResponse(500, { error: { code: "internal_error", message: "x" } }),
      config: { backoffBaseMs: 1, backoffMaxMs: 2, random: () => 0 },
    });
    const view = await enqueueDoc(t); // attempt 1
    for (let i = 1; i < 8; i++) {
      t.clock.advance(10); // fires the wakeup (delay 0 → immediately due)
      await settle();
    }
    let item = (await t.queue.items())[0]!;
    expect(item.attempts).toBe(8);
    expect(t.fetch.callCount()).toBe(8);

    await t.queue.sync(); // the pass that discovers the exhaustion
    await settle();
    item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "blocked", code: "retry-exhausted" });
    expect(t.fetch.callCount()).toBe(8); // blocked items are not drained

    await t.queue.sync();
    expect(t.fetch.callCount()).toBe(8);

    // suspend so the retry's detached kick cannot race the bookkeeping assertion
    t.queue.suspend("test");
    const retry = await t.queue.retry(view.id);
    expect(retry.accepted).toBe(true);
    item = (await t.queue.items())[0]!;
    expect(item.attempts).toBe(0); // fresh batch (§5.3: user-initiated, not silent discard)
    expect(item.state).toBe("queued");

    succeed = true;
    t.queue.resume();
    await settle();
    item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
  });
});

describe("blocked states (§5.2/§5.3/§5.6/§7.2)", () => {
  it("413 at upload → blocked(quota): bytes and record retained; retry(id) after freeing space → done (§5.6)", async () => {
    let succeed = false;
    const t = await testQueue({
      fetchHandler: (input, init) =>
        succeed
          ? success201()(input, init)
          : jsonResponse(413, { error: { code: "payload_too_large", message: "quota exceeded" } }),
    });
    const view = await enqueueDoc(t);
    let item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "blocked", code: "quota" });
    expect(item.hasBlob).toBe(true); // bytes and record retained (§5.6)
    expect(item.committedAt).toBeNull();

    // NOT drained on later syncs
    const puts = t.fetch.callCount();
    await t.queue.sync();
    expect(t.fetch.callCount()).toBe(puts);

    expect((await t.queue.retry(view.id)).accepted).toBe(true);
    succeed = true;
    await settle(); // retry's own kick drains it
    item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
  });

  it("identity mismatch from the host → failed{blocked: identity}, never uploads (§7.2)", async () => {
    const authorizer = new StubAuthorizer(() =>
      Promise.reject(new IdentityMismatchError("household mismatch")),
    );
    const t = await testQueue({ authorizer });
    const view = await enqueueDoc(t);
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "blocked", code: "identity" });
    expect(t.fetch.callCount()).toBe(0); // NEVER uploads
    // the host UI can explain it: a state change was emitted
    expect(
      t.events.some((e) => e.type === "transition" && e.item.failure?.code === "identity"),
    ).toBe(true);

    // the user signs back in as the right owner → retry → upload succeeds
    authorizer.respond = (op) => ({ url: signedPutUrl(op.docId), docId: op.docId });
    expect((await t.queue.retry(view.id)).accepted).toBe(true);
    await settle();
    expect((await t.queue.items())[0]!.state).toBe("done");
  });

  it("a changed docId between attempts → blocked(reconcile-required), never a silent second document (§5.1)", async () => {
    let call = 0;
    const authorizer = new StubAuthorizer((op) => {
      call++;
      const docId = call === 1 ? op.docId : "fresh-ulid-0000000000000000000000";
      return { url: signedPutUrl(docId), docId };
    });
    const t = await testQueue({
      authorizer,
      fetchHandler: () => jsonResponse(500, { error: { code: "internal_error", message: "x" } }),
    });
    await enqueueDoc(t); // attempt 1: docId A recorded, PUT answers 500 (retryable)
    expect((await t.queue.items())[0]!.failure?.code).toBe("server");

    t.clock.advance(1_000);
    await settle(); // attempt 2: authorize returns B → engine refuses to PUT
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "blocked", code: "reconcile-required" });
    expect(t.fetch.callCount()).toBe(1); // the second PUT never happened
    expect(t.authorizer.calls).toHaveLength(2);
    expect(item.serverDocId).not.toBeNull();
  });
});

describe("suspend / resume (§7.2)", () => {
  it("suspend freezes syncing; enqueue still persists; resume drains", async () => {
    const t = await testQueue();
    t.queue.suspend("signed-out");
    const view = await t.queue.enqueue({
      kind: "document",
      file: makeBlob("a"),
      mime: "application/pdf",
    });
    await settle(); // enqueue's kick must no-op
    expect(t.authorizer.calls).toHaveLength(0);
    expect((await t.queue.items())[0]!.state).toBe("queued");

    t.queue.resume();
    await settle();
    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe("done");
    expect(item.id).toBe(view.id);
    expect(t.authorizer.calls).toHaveLength(1);
  });

  it("sync() is a no-op while suspended", async () => {
    const t = await testQueue();
    await t.queue.enqueue({ kind: "document", file: makeBlob("a"), mime: "application/pdf" });
    t.queue.suspend("signed-out");
    await t.queue.sync();
    expect(t.authorizer.calls).toHaveLength(0);
    expect(t.fetch.callCount()).toBe(0);
  });
});

describe("concurrency + commit delivery (§5.5, §5.2)", () => {
  it("concurrent sync() calls coalesce into one drain — one item in flight (§5.5)", async () => {
    const t = await testQueue();
    await t.queue.enqueue({ kind: "document", file: makeBlob("a"), mime: "application/pdf" });
    await settle();
    await Promise.all([t.queue.sync(), t.queue.sync(), t.queue.sync()]);
    expect(t.authorizer.calls).toHaveLength(1);
    expect(t.fetch.callCount()).toBe(1);
  });

  it("onCommitted rejection → failed{retryable: commit-failed}; redelivered WITHOUT re-uploading (at-least-once, §5.2)", async () => {
    let failCommit = true;
    let deliveries = 0;
    const t = await testQueue({
      hooks: {
        onCommitted: async () => {
          deliveries++;
          if (failCommit) throw new Error("host db down");
        },
      },
    });
    await enqueueDoc(t);
    let item = (await t.queue.items())[0]!;
    expect(item.state).toBe("failed");
    expect(item.failure).toMatchObject({ class: "retryable", code: "commit-failed" });
    expect(item.committedAt).not.toBeNull(); // bytes are safely in DokumenQ
    expect(deliveries).toBe(1);

    const authorizeCalls = t.authorizer.calls.length;
    const putCalls = t.fetch.callCount();
    t.clock.advance(1_000); // backoff elapses → wakeup → redelivery
    await settle();
    item = (await t.queue.items())[0]!;
    expect(deliveries).toBe(2);
    expect(t.authorizer.calls.length).toBe(authorizeCalls); // NO re-upload
    expect(t.fetch.callCount()).toBe(putCalls);
    expect(item.state).toBe("failed");

    failCommit = false;
    t.clock.advance(2_000);
    await settle();
    item = (await t.queue.items())[0]!;
    expect(deliveries).toBe(3);
    expect(item.state).toBe("done");
    expect(t.fetch.callCount()).toBe(putCalls);
  });

  it("commit redelivery survives a reopen — at-least-once across opens (§5.2)", async () => {
    let deliveries = 0;
    const t = await testQueue({
      hooks: {
        onCommitted: async () => {
          deliveries++;
          throw new Error("host db down");
        },
      },
    });
    await enqueueDoc(t);
    expect((await t.queue.items())[0]!.state).toBe("failed"); // commit-failed, committedAt set
    const authorizeCalls = t.authorizer.calls.length;

    // NOTE: two engine instances over one storage (the reopen) BOTH hold
    // commit redelivery duties on the shared clock — each delivers
    // at-least-once (§5.2). E2's leader election collapses this to ONE in the
    // coordinated case — pinned by the multitab suite's shared-lock tests;
    // the reopen fixtures here use isolated per-instance providers, so this
    // suite keeps pinning the per-instance recovery semantics.
    const queue2 = await reopenQueue(t, {
      hooks: {
        onCommitted: async () => {
          deliveries++;
        },
      },
    });
    t.clock.advance(1_000); // the commit-failure backoff must elapse first (§5.5)
    await queue2.sync();
    await settle();
    const items = await queue2.items();
    expect(deliveries).toBeGreaterThanOrEqual(2);
    expect(items[0]!.state).toBe("done");
    expect(t.authorizer.calls.length).toBe(authorizeCalls); // redelivery never re-uploads
  });

  it("an uploaded item interrupted before delivery is redelivered after reopen without any network call (§5.2)", async () => {
    const t = await testQueue();
    await enqueueDoc(t);
    // force the "crashed right after the 201" shape: state uploaded, syncedAt null
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    await t.storage.put({ ...raw, state: "uploaded", syncedAt: null });
    const queue2 = await reopenQueue(t);
    await queue2.sync();
    await settle();
    const item = (await queue2.items())[0]!;
    expect(item.state).toBe("done");
    expect(t.authorizer.calls).toHaveLength(1); // only the original attempt
    expect(t.fetch.callCount()).toBe(1);
  });
});

describe("retry(id) semantics (§5.2)", () => {
  it("permanent failures refuse retry; force re-runs enqueue checks before any network call", async () => {
    const t = await testQueue();
    const view = await enqueueDoc(t, 10_500); // oversize → permanent at enqueue
    expect((await t.queue.items())[0]!.failure?.code).toBe("oversize");

    const refused = await t.queue.retry(view.id);
    expect(refused.accepted).toBe(false);
    expect(refused.reason).toMatchObject({ class: "permanent", code: "oversize" });

    const stillOver = await t.queue.retry(view.id, { force: true });
    expect(stillOver.accepted).toBe(false); // check re-run against the SAME config
    expect(stillOver.reason).toMatchObject({ code: "oversize" });
    expect(t.authorizer.calls).toHaveLength(0); // no network call happened (§5.2)

    // raise the cap → force retry passes the ENQUEUE checks (host config change, §5.2);
    // but an oversize item's blob was never stored (§5.6), so the next preparing
    // phase classifies it blob-missing — re-capture is the only real fix (§8)
    const queue2 = await reopenQueue(t, { config: { maxUploadBytes: 20_000 } });
    const accepted = await queue2.retry(view.id, { force: true });
    expect(accepted.accepted).toBe(true);
    await queue2.sync();
    await settle();
    const item2 = (await queue2.items())[0]!;
    expect(item2.state).toBe("failed");
    expect(item2.failure).toMatchObject({ class: "permanent", code: "blob-missing" });
    expect(t.authorizer.calls).toHaveLength(0); // still no network call ever
  });

  it("force retry on a blob-missing item re-fails at preparing without any network call (§8: re-capture)", async () => {
    const t = await testQueue();
    const view = await enqueueDoc(t);
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    await t.storage.put({
      ...raw,
      blob: null,
      state: "failed",
      failure: { class: "permanent", code: "blob-missing", message: "x" },
      committedAt: null,
      serverDocId: null,
      syncedAt: null,
      attempts: 0,
    });
    const queue2 = await reopenQueue(t);
    const putBefore = t.fetch.callCount();
    const result = await queue2.retry(view.id, { force: true });
    expect(result.accepted).toBe(true); // enqueue checks pass — blob presence is a preparing-phase check (§5.2)
    await queue2.sync();
    await settle();
    const item2 = (await queue2.items())[0]!;
    expect(item2.state).toBe("failed");
    expect(item2.failure).toMatchObject({ class: "permanent", code: "blob-missing" });
    expect(t.fetch.callCount()).toBe(putBefore); // no network call (§8: a retry would loop forever)
  });

  it("retry on unknown id / non-failed states is refused with a reason", async () => {
    const t = await testQueue();
    expect((await t.queue.retry("missing")).accepted).toBe(false);
    const view = await enqueueDoc(t); // done after auto-drain
    const refused = await t.queue.retry(view.id);
    expect(refused.accepted).toBe(false);
    expect(refused.reason).toMatchObject({ code: "not-retriable" });
  });
});

describe("crash recovery (§5.2 mid-flight reset)", () => {
  it("items persisted mid-flight (preparing/uploading) reset to queued on load and re-run safely", async () => {
    const t = await testQueue();
    const view = await enqueueDoc(t);
    const raw = (await t.storage.loadAll())[0] as QueueItem;
    await t.storage.put({ ...raw, state: "uploading", failure: null });
    const queue2 = await reopenQueue(t);
    const item = (await queue2.items())[0]!;
    expect(item.state).toBe("queued"); // recovered at load
    await queue2.sync();
    await settle();
    expect((await queue2.items())[0]!.state).toBe("done");
    expect(t.authorizer.calls).toHaveLength(1);
    expect(view.id).toBe(raw.id);
  });
});

describe("E1-A1 — abandonment during in-flight attempts (ownership guard)", () => {
  /** A PUT that hangs until the test releases it. */
  function hangingPut() {
    const state: {
      resolve?: (r: Response) => void;
      reject?: (e: unknown) => void;
      input?: URL;
      init?: RequestInit;
    } = {};
    const handler = (input: URL, init: RequestInit): Promise<Response> =>
      new Promise<Response>((resolve, reject) => {
        state.resolve = resolve;
        state.reject = reject;
        state.input = input;
        state.init = init;
      });
    return { state, handler };
  }

  it("clear() during a hanging PUT → the committed outcome never resurrects the record", async () => {
    const put = hangingPut();
    const t = await testQueue({ fetchHandler: put.handler });
    await enqueueDoc(t); // drain reaches the hanging PUT
    expect((await t.queue.items())[0]!.state).toBe("uploading"); // attempt in flight

    await t.queue.clear(); // logout policy mid-attempt (§7.2)
    expect((await t.storage.loadAll()).length).toBe(0);

    // the PUT now resolves 201 — the bytes are in DokumenQ, but the engine
    // no longer represents the item: nothing may be written back or emitted
    const eventsBeforeResolve = t.events.length;
    put.state.resolve!(await success201()(put.state.input!, put.state.init!));
    await settle();

    expect((await t.storage.loadAll()).length).toBe(0); // was: 1 row back, state done
    expect((await t.queue.items()).length).toBe(0);
    expect(t.events.length).toBe(eventsBeforeResolve); // nothing surfaced for the orphaned record
    expect(t.clock.pendingCount()).toBe(0); // no wakeup armed for an orphaned record
  });

  it("discard() during a hanging PUT → the failure never resurrects record or blob; never re-uploads", async () => {
    const put = hangingPut();
    const t = await testQueue({ fetchHandler: put.handler });
    const view = await enqueueDoc(t); // hanging PUT
    expect((await t.queue.items())[0]!.state).toBe("uploading");

    expect(await t.queue.discard(view.id)).toBe(true); // §5.2: deletes record + blob
    expect((await t.storage.loadAll()).length).toBe(0);

    put.state.reject!(new TypeError("fetch failed")); // the attempt now fails
    await settle();

    // the retryable-network failure must NOT resurrect the discarded item
    expect((await t.storage.loadAll()).length).toBe(0); // was: failed{retryable} + blob back
    expect((await t.queue.items()).length).toBe(0);
    const resurrected = t.events.filter(
      (e) =>
        e.item.id === view.id &&
        (e.item.state === "failed" || e.item.state === "uploaded" || e.item.state === "done"),
    );
    expect(resurrected).toEqual([]); // nothing surfaced for the discarded id

    // and it is never uploaded again: no drainable record, no wakeup
    const putsBefore = t.fetch.callCount();
    await t.queue.sync();
    await settle();
    expect(t.fetch.callCount()).toBe(putsBefore);
    expect(t.clock.pendingCount()).toBe(0);
  });
});

describe("E1-B1 — blocked outcomes consume no attempt budget", () => {
  it("repeated manual retries of blocked(identity) keep the blocked reason — never reclassified", async () => {
    const t = await testQueue({
      authorizer: new StubAuthorizer(() => Promise.reject(new IdentityMismatchError("mismatch"))),
    });
    const view = await enqueueDoc(t); // attempt 1 → blocked(identity)
    expect((await t.queue.items())[0]!.failure).toMatchObject({
      class: "blocked",
      code: "identity",
    });

    // 10 rounds > maxAttempts (8): without the exemption this flips to retry-exhausted
    for (let round = 0; round < 10; round++) {
      const result = await t.queue.retry(view.id);
      expect(result.accepted).toBe(true);
      await settle();
      const item = (await t.queue.items())[0]!;
      expect(item.state).toBe("failed");
      expect(item.failure).toMatchObject({ class: "blocked", code: "identity" });
      expect(item.attempts).toBe(0); // blocked outcomes consume no attempt budget (§5.3)
    }
    expect(t.fetch.callCount()).toBe(0); // zero bytes ever moved
  });

  it("blocked(quota) survives repeated manual retries, then completes when the user frees space", async () => {
    let succeed = false;
    const t = await testQueue({
      fetchHandler: (input, init) =>
        succeed
          ? success201()(input, init)
          : jsonResponse(413, { error: { code: "payload_too_large", message: "quota exceeded" } }),
    });
    const view = await enqueueDoc(t); // 413 → blocked(quota)
    for (let round = 0; round < 5; round++) {
      expect((await t.queue.retry(view.id)).accepted).toBe(true);
      await settle();
      const item = (await t.queue.items())[0]!;
      expect(item.failure).toMatchObject({ class: "blocked", code: "quota" });
      expect(item.attempts).toBe(0);
    }
    succeed = true; // the user freed quota → retry → done
    expect((await t.queue.retry(view.id)).accepted).toBe(true);
    await settle();
    expect((await t.queue.items())[0]!.state).toBe("done");
  });
});

describe("queue-level clock wiring (§3 injectable clock)", () => {
  it("uses the injected clock for all timestamps", async () => {
    const clock = new FakeClock();
    const t = await testQueue({ clock });
    const view = await enqueueDoc(t);
    expect(view.createdAt).toBe(clock.now());
    const item = (await t.queue.items())[0]!;
    expect(item.committedAt).toBe(clock.now());
    expect(item.syncedAt).toBe(clock.now());
  });
});

// Trigger tests (docs/OFFLINE-SYNC.md §5.4, §5.5, §7.1, E2): Background Sync
// registration behind feature detection, the mandatory sync-on-open and
// sync-on-reconnect fallbacks, the cooldown-gated visibility trigger, and the
// §7.1 SW wake rule (the SW wakes a client; the leader does the work).
import { afterEach, describe, expect, it, vi } from "vite-plus/test";

import {
  BACKGROUND_SYNC_TAG,
  SW_WAKE_MESSAGE_TYPE,
  attachServiceWorkerWake,
  backgroundSyncSupported,
  createBackgroundSyncTrigger,
  createDefaultBackgroundSyncProvider,
  createDefaultConnectivityProvider,
  createDefaultVisibilityProvider,
  createVisibilityTrigger,
} from "../src/triggers.ts";
import { createOfflineQueue } from "../src/index.ts";
import { createMemoryStorage } from "../src/queue.ts";
import { sha256Hex } from "../src/upload.ts";
import {
  BASE,
  FakeClock,
  FakeLockProvider,
  FetchMock,
  RecordingLogger,
  StubAuthorizer,
  makeBlob,
  requestUrl,
  settle,
  success201,
  testQueue,
} from "./helpers.ts";
import type {
  BackgroundSyncProvider,
  ConnectivityProvider,
  QueueItem,
  VisibilityProvider,
} from "../src/types.ts";

const OFF = { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 0 };

// --------------------------------------------------------------- test fakes

class FakeConnectivity implements ConnectivityProvider {
  private readonly listeners = new Set<() => void>();
  onReachable(cb: () => void): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }
  emit(): void {
    // Handlers may unsubscribe themselves while we dispatch — snapshot first.
    // oxlint-disable-next-line unicorn/no-useless-spread
    for (const cb of [...this.listeners]) cb();
  }
}

class FakeVisibility implements VisibilityProvider {
  private readonly listeners = new Set<() => void>();
  onVisible(cb: () => void): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }
  emit(): void {
    // Handlers may unsubscribe themselves while we dispatch — snapshot first.
    // oxlint-disable-next-line unicorn/no-useless-spread
    for (const cb of [...this.listeners]) cb();
  }
}

class FakeBackgroundSync implements BackgroundSyncProvider {
  readonly tags: string[] = [];
  fail = false;
  async register(tag: string): Promise<boolean> {
    if (this.fail) return false;
    this.tags.push(tag);
    return true;
  }
}

class FakeWakeSource {
  readonly listeners = new Set<(event: { data?: unknown }) => void>();
  addEventListener(_type: "message", listener: (event: { data?: unknown }) => void): void {
    this.listeners.add(listener);
  }
  removeEventListener(_type: "message", listener: (event: { data?: unknown }) => void): void {
    this.listeners.delete(listener);
  }
  post(data: unknown): void {
    // A listener may detach itself while the event dispatches — snapshot first.
    // oxlint-disable-next-line unicorn/no-useless-spread
    for (const listener of [...this.listeners]) listener({ data });
  }
}

/** Seed one queued record directly into storage (bypasses enqueue's kick). */
async function seedQueued(
  storage: ReturnType<typeof createMemoryStorage>,
  clock: FakeClock,
  content: string,
): Promise<QueueItem> {
  await storage.open();
  const blob = makeBlob(content);
  const item: QueueItem = {
    id: crypto.randomUUID(),
    serverDocId: null,
    ownerKey: "household:42",
    kind: "document",
    blob,
    mime: "text/plain",
    filename: null,
    sha256: await sha256Hex(await blob.arrayBuffer()),
    bytes: blob.size,
    metadata: null,
    state: "queued",
    failure: null,
    attempts: 0,
    nextAttemptAt: 0,
    createdAt: clock.now(),
    committedAt: null,
    syncedAt: null,
    protocolVersion: 1,
  };
  await storage.put(item);
  return item;
}

// ------------------------------------------------------------------ tests

describe("sync-on-open (§5.4 mandatory fallback)", () => {
  it("drains pending work at creation without any explicit sync() call", async () => {
    const seed = await testQueue({
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    const item = await seed.queue.enqueue({
      kind: "document",
      file: makeBlob("offline capture"),
      mime: "text/plain",
    });
    await settle();
    void item;
    expect((await seed.queue.items())[0]!.state).toBe("failed"); // retryable, backoff pending
    seed.queue.suspend("seed frozen"); // freeze the seed engine: its wakeup must not re-arm or re-fail
    seed.clock.advance(2_000); // clear the backoff so the reopen pass is due
    // NOTE: the seed engine is NOT disposed — createMemoryStorage.close()
    // wipes the records, and the reopen must see them. Suspended + FakeClock
    // timers + an isolated lock registry keep it inert.

    // The app reopens (fresh page): the queue is created with syncOnOpen on.
    const fetch2 = new FetchMock(success201());
    const reopened = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: seed.storage,
      clock: seed.clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch2.impl,
      config: {
        baseUrl: BASE,
        maxUploadBytes: 10_000,
        backoff: { baseMs: 100, maxMs: 2_000 },
        triggers: { syncOnOpen: true, syncOnReconnect: false, visibilityCooldownMs: 0 },
      },
      providers: { locks: new FakeLockProvider(), broadcast: null },
    });
    await settle();
    const items = await reopened.items();
    expect(items[0]!.id).toBe(item.id);
    expect(items[0]!.state).toBe("done"); // drained purely by the open trigger
    expect(fetch2.callCount()).toBe(1);
    await reopened.dispose();
  });

  it("does not drain when syncOnOpen is disabled (opt-out)", async () => {
    const seed = await testQueue({
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    await seed.queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    seed.queue.suspend("seed frozen"); // freeze the seed engine (its wakeup must not re-fail)
    seed.clock.advance(2_000);
    // No dispose: the memory storage must keep the record for the reopen.

    const fetch2 = new FetchMock(success201());
    const reopened = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: seed.storage,
      clock: seed.clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch2.impl,
      config: {
        baseUrl: BASE,
        maxUploadBytes: 10_000,
        backoff: { baseMs: 100, maxMs: 2_000 },
        triggers: { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 0 },
      },
      providers: { locks: new FakeLockProvider(), broadcast: null },
    });
    await settle();
    expect(fetch2.callCount()).toBe(0);
    expect((await reopened.items())[0]!.state).toBe("failed"); // untouched until an explicit sync
    await reopened.dispose();
  });
});

describe("sync-on-reconnect (§5.4 mandatory fallback — online hint + healthz probe)", () => {
  it("a reachable hint re-enters sync() and the pending item drains", async () => {
    const connectivity = new FakeConnectivity();
    let networkUp = false;
    const fetch = new FetchMock(async (input, init) => {
      if (!networkUp) throw new TypeError("offline");
      return success201()(input, init);
    });
    const clock = new FakeClock();
    const queue = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: createMemoryStorage(),
      clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch.impl,
      config: {
        baseUrl: BASE,
        maxUploadBytes: 10_000,
        backoff: { baseMs: 100, maxMs: 2_000 },
        triggers: { syncOnOpen: false, syncOnReconnect: true, visibilityCooldownMs: 0 },
      },
      providers: { locks: new FakeLockProvider(), broadcast: null, connectivity },
    });
    await queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect((await queue.items())[0]!.state).toBe("failed");

    // The network returns: flip the flag, let the §5.5 backoff elapse
    // (the curve resets on SUCCESS only, §5.5 — a reconnect hint never
    // clears it), then fire the reachability hint.
    networkUp = true;
    clock.advance(2_000);
    connectivity.emit();
    await settle();
    expect((await queue.items())[0]!.state).toBe("done");
    await queue.dispose();
  });

  it("the default connectivity provider probes /v1/healthz no-cors without credentials (§5.4)", async () => {
    const clock = new FakeClock();
    const logger = new RecordingLogger();
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fakeWindow = {
      listeners: new Set<() => void>(),
      addEventListener(_type: string, cb: () => void): void {
        this.listeners.add(cb);
      },
      removeEventListener(_type: string, cb: () => void): void {
        this.listeners.delete(cb);
      },
    };
    vi.stubGlobal("window", fakeWindow);
    vi.stubGlobal("fetch", async (input: URL | RequestInfo, init?: RequestInit) => {
      calls.push({ url: requestUrl(input), init: init ?? {} });
      return new Response("", { status: 200 }); // any opaque-ish success
    });
    try {
      const provider = createDefaultConnectivityProvider(new URL(BASE), clock, logger);
      expect(provider).not.toBeNull();
      const fired: number[] = [];
      const dispose = provider!.onReachable(() => fired.push(1));

      // Fire the browser "online" event → probe → cb.
      for (const cb of fakeWindow.listeners) cb();
      await settle();
      expect(calls).toHaveLength(1);
      expect(new URL(calls[0]!.url).pathname).toBe("/v1/healthz");
      expect(calls[0]!.init.mode).toBe("no-cors");
      expect(calls[0]!.init.credentials).toBe("omit");
      expect(new Headers(calls[0]!.init.headers).get("authorization")).toBeNull();
      expect(fired).toHaveLength(1);

      // A probe failure (no route) stays quiet — the attempt itself is the verdict.
      vi.stubGlobal("fetch", async () => {
        throw new TypeError("no route");
      });
      for (const cb of fakeWindow.listeners) cb();
      await settle();
      expect(fired).toHaveLength(1); // unchanged

      dispose();
      for (const cb of fakeWindow.listeners) cb();
      await settle();
      expect(calls).toHaveLength(1); // listener removed → the disposed probe never ran (the failing phase threw before counting)
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("visibility trigger + per-origin cooldown (§5.5)", () => {
  it("coalesces visible events within the cooldown window", () => {
    const clock = new FakeClock();
    const visibility = new FakeVisibility();
    const logger = new RecordingLogger();
    const provider = createDefaultVisibilityProvider(logger);
    expect(provider).toBeNull(); // Node has no document — the default is environment-gated

    const onVisible = createVisibilityTrigger(visibility, 5_000, clock);
    const fired: number[] = [];
    const dispose = onVisible(() => fired.push(clock.now()));

    visibility.emit(); // fires (first)
    clock.advance(1_000);
    visibility.emit(); // within the cooldown — dropped (§5.5 no thundering herd)
    clock.advance(3_000);
    visibility.emit(); // still within (4 s < 5 s) — dropped
    clock.advance(1_001);
    visibility.emit(); // 5.001 s since the last fire — fires
    expect(fired.length).toBe(2);

    dispose();
    visibility.emit();
    expect(fired.length).toBe(2); // listener removed
  });

  it("a visible event re-enters sync() and drains pending work", async () => {
    const visibility = new FakeVisibility();
    let networkUp = false;
    const fetch = new FetchMock(async (input, init) => {
      if (!networkUp) throw new TypeError("offline");
      return success201()(input, init);
    });
    const clock = new FakeClock();
    const queue = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: createMemoryStorage(),
      clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch.impl,
      config: {
        baseUrl: BASE,
        maxUploadBytes: 10_000,
        backoff: { baseMs: 100, maxMs: 2_000 },
        triggers: { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 5_000 },
      },
      providers: { locks: new FakeLockProvider(), broadcast: null, visibility },
    });
    await queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect((await queue.items())[0]!.state).toBe("failed");

    networkUp = true;
    clock.advance(2_000); // backoff elapses
    visibility.emit(); // user returns to the tab → trigger
    await settle();
    expect((await queue.items())[0]!.state).toBe("done");
    await queue.dispose();
  });
});

describe("Background Sync registration (§5.4/§7.1 — behind feature detection)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("is unavailable without a service worker container (registration skipped, no error)", async () => {
    expect(backgroundSyncSupported()).toBe(false); // bare Node
    expect(createDefaultBackgroundSyncProvider(new FakeClock(), new RecordingLogger())).toBeNull();

    const t = await testQueue(); // default providers → backgroundSync null in Node
    const before = t.fetch.callCount();
    await t.queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect(t.fetch.callCount()).toBe(before + 1); // unaffected
  });

  it("registers the engine tag after enqueue when the platform supports it", async () => {
    const registrations: string[] = [];
    const registration = {
      sync: {
        register: async (tag: string) => {
          registrations.push(tag);
        },
      },
    };
    const FakeSR = class FakeSR {};
    // The prototype check is `'sync' in ServiceWorkerRegistration.prototype`.
    (FakeSR.prototype as unknown as Record<string, unknown>).sync = {};
    vi.stubGlobal("ServiceWorkerRegistration", FakeSR);
    vi.stubGlobal("navigator", {
      serviceWorker: { ready: Promise.resolve(registration) },
    });
    expect(backgroundSyncSupported()).toBe(true);

    const provider = createDefaultBackgroundSyncProvider(new FakeClock(), new RecordingLogger());
    expect(provider).not.toBeNull();
    expect(await provider!.register(BACKGROUND_SYNC_TAG)).toBe(true);
    expect(registrations).toEqual([BACKGROUND_SYNC_TAG]);

    // End-to-end: the facade schedules registration on enqueue.
    const bg = new FakeBackgroundSync();
    const t = await testQueue({ providers: { backgroundSync: bg } });
    await t.queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect(bg.tags).toEqual([BACKGROUND_SYNC_TAG]);
  });

  it("a failing registration is fail-silent — the §5.4 fallbacks remain the guarantee", async () => {
    const bg = new FakeBackgroundSync();
    bg.fail = true;
    const t = await testQueue({ providers: { backgroundSync: bg } });
    await t.queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    expect(bg.tags).toHaveLength(0); // registration refused…
    expect(t.fetch.callCount()).toBe(1); // …and the drain happened anyway (sync-on-enqueue)
    expect((await t.queue.items())[0]!.state).toBe("done");
  });

  it("the trigger wiring is a no-op without a provider", () => {
    const schedule = createBackgroundSyncTrigger(null, new RecordingLogger());
    expect(() => schedule()).not.toThrow();
  });
});

describe("SW wake rule (§7.1 — the SW wakes a client; the leader does the work)", () => {
  it("the wake message re-enters sync(); other messages are ignored", async () => {
    const seed = await testQueue({
      fetchHandler: async () => {
        throw new TypeError("offline");
      },
    });
    await seed.queue.enqueue({ kind: "document", file: makeBlob("x"), mime: "text/plain" });
    await settle();
    seed.queue.suspend("seed frozen");
    seed.clock.advance(2_000);

    const fetch2 = new FetchMock(success201());
    const source = new FakeWakeSource();
    const reopened = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage: seed.storage,
      clock: seed.clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch2.impl,
      config: {
        baseUrl: BASE,
        maxUploadBytes: 10_000,
        backoff: { baseMs: 100, maxMs: 2_000 },
        triggers: { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 0 },
      },
      providers: { locks: new FakeLockProvider(), broadcast: null, serviceWorkerWake: source },
    });

    source.post({ type: "something-else" });
    await settle();
    expect(fetch2.callCount()).toBe(0); // not our message — no drain

    source.post({ type: SW_WAKE_MESSAGE_TYPE });
    await settle();
    expect(fetch2.callCount()).toBe(1); // the wake rule: leader drains
    expect((await reopened.items())[0]!.state).toBe("done");
    await reopened.dispose();
  });

  it("attachServiceWorkerWake returns a disposer and tolerates a missing source", async () => {
    expect(attachServiceWorkerWake(null as never)).toBeTypeOf("function"); // no source → noop disposer
    const t = await testQueue();
    const source = new FakeWakeSource();
    const dispose = attachServiceWorkerWake(t.queue, source);
    dispose();
    source.post({ type: SW_WAKE_MESSAGE_TYPE }); // after dispose — no effect
    await settle();
    expect(t.fetch.callCount()).toBe(0);
  });

  it("the intake is removed by dispose() — a wake after dispose never drains", async () => {
    const source = new FakeWakeSource();
    const clock = new FakeClock();
    const storage = createMemoryStorage();
    await seedQueued(storage, clock, "wake-me");
    const fetch = new FetchMock(success201());
    const queue = await createOfflineQueue({
      authorizer: new StubAuthorizer(),
      ownerKey: "household:42",
      storage,
      clock,
      logger: new RecordingLogger(),
      fetchImpl: fetch.impl,
      config: { baseUrl: BASE, maxUploadBytes: 10_000, triggers: OFF },
      providers: { locks: new FakeLockProvider(), broadcast: null, serviceWorkerWake: source },
    });
    await queue.dispose();

    source.post({ type: SW_WAKE_MESSAGE_TYPE });
    await settle();
    expect(fetch.callCount()).toBe(0); // disposed: the wake is inert (§7)
    expect(queue.status().disposed).toBe(true);
  });
});

describe("trigger config validation (§3 closed shape)", () => {
  it("rejects unknown triggers keys and wrong types loudly", async () => {
    await expect(
      createOfflineQueue({
        authorizer: new StubAuthorizer(),
        ownerKey: "h1",
        config: { baseUrl: BASE, maxUploadBytes: 1000, triggers: { nope: true } as never },
        providers: { locks: new FakeLockProvider(), broadcast: null },
      }),
    ).rejects.toThrow(/unknown config.triggers key/);

    await expect(
      createOfflineQueue({
        authorizer: new StubAuthorizer(),
        ownerKey: "h1",
        config: { baseUrl: BASE, maxUploadBytes: 1000, triggers: { syncOnOpen: "yes" } as never },
        providers: { locks: new FakeLockProvider(), broadcast: null },
      }),
    ).rejects.toThrow(/syncOnOpen must be a boolean/);

    await expect(
      createOfflineQueue({
        authorizer: new StubAuthorizer(),
        ownerKey: "h1",
        config: { baseUrl: BASE, maxUploadBytes: 1000, triggers: { visibilityCooldownMs: -1 } },
        providers: { locks: new FakeLockProvider(), broadcast: null },
      }),
    ).rejects.toThrow(/visibilityCooldownMs/);
  });

  it("visibilityCooldownMs 0 disables the visibility trigger", async () => {
    const visibility = new FakeVisibility();
    const t = await testQueue({
      providers: { visibility },
      config: { triggers: { visibilityCooldownMs: 0 } },
    });
    const before = t.fetch.callCount();
    visibility.emit();
    await settle();
    expect(t.fetch.callCount()).toBe(before); // trigger not installed
  });
});

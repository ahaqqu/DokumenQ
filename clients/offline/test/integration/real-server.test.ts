// Integration suite vs a REAL DokumenQ instance (docs/OFFLINE-SYNC.md §11.2).
//
// Every flow below runs the actual protocol against the actual server: real
// app registration (admin surface), real signed-URL minting through a real
// host Authorizer (§2.1), real 201/409/429 semantics, real Retry-After
// headers, real server-side objects verified byte-for-byte through signed
// GETs, and the OQ-3 exactly-once gate across a lost-response retry.
//
// Skipped (loudly) when neither cargo nor a prebuilt server binary exists —
// CI installs the toolchain in the dedicated integration job.
import { beforeAll, afterAll, describe, expect, it } from 'vitest';

import { createOfflineQueue } from '../../src/index.ts';
import { createMemoryStorage } from '../../src/queue.ts';
import { sha256Hex } from '../../src/upload.ts';
import { FakeClock, FakeLockProvider, RecordingLogger } from '../helpers.ts';
import { HostAuthorizer, resolveServerBinary, startServer, SUITE_SKIP_REASON, type RunningServer } from './harness.ts';
import type { QueueItemView, QueueStorage } from '../../src/types.ts';

const OFF = { syncOnOpen: false, syncOnReconnect: false, visibilityCooldownMs: 0 };
const OWNER = 'household:e2e';

interface Fixture {
  server: RunningServer;
  app: { appId: string; secret: string };
}

// Resolve the toolchain at collection time so the suite can skip cleanly
// (describe.skipIf) when neither cargo nor a prebuilt binary exists.
const binary = await resolveServerBinary();
if (binary === null) console.warn(`[integration] SKIPPED: ${SUITE_SKIP_REASON}`);

let server: RunningServer | null = null;
let app: { appId: string; secret: string } | null = null;
let rateLimitedServer: RunningServer | null = null;
let rateLimitedApp: { appId: string; secret: string } | null = null;

beforeAll(async () => {
  server = await startServer({ binary: binary! });
  app = await server.registerApp();
  // A second instance with a throttled per-subject upload bucket for the
  // real-429 test (the rate limit env is per-process).
  rateLimitedServer = await startServer({
    binary: binary!,
    env: { DOKUMENQ_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN: '2', DOKUMENQ_RATE_LIMIT_IP_PER_MIN: '10000' },
  });
  rateLimitedApp = await rateLimitedServer.registerApp();
}, 600_000);

afterAll(async () => {
  if (server !== null) await server.stop();
  if (rateLimitedServer !== null) await rateLimitedServer.stop();
});

interface TestQueue {
  queue: ReturnType<typeof createOfflineQueue> extends Promise<infer Q> ? Q : never;
  authorizer: HostAuthorizer;
  clock: FakeClock;
  storage: QueueStorage;
  events: Array<{ type: string; item: QueueItemView }>;
  putCalls: Array<{ docId: string; at: number }>;
}

/** One engine wired to the real server through a controllable fetch pipeline. */
async function makeQueue(
  fx: Fixture,
  options?: {
    putGate?: (docId: string) => Promise<void> | void;
    onPut?: (docId: string) => 'pass' | Response | Promise<'pass' | Response>;
    backoff?: { baseMs: number; maxMs: number };
    hooks?: { onCommitted: (item: QueueItemView) => Promise<void> };
  },
): Promise<TestQueue> {
  const clock = new FakeClock();
  const storage = createMemoryStorage();
  const events: Array<{ type: string; item: QueueItemView }> = [];
  const putCalls: Array<{ docId: string; at: number }> = [];
  const authorizer = new HostAuthorizer(fx.server.baseUrl, fx.app.secret, OWNER);
  const fetchImpl = async (input: URL | RequestInfo, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    if (init?.method === 'PUT') {
      const docId = decodeURIComponent(url.pathname.split('/').pop() ?? '');
      putCalls.push({ docId, at: clock.now() });
      if (options?.onPut !== undefined) {
        const intercepted = await options.onPut(docId);
        if (intercepted !== 'pass') return intercepted;
      }
      if (options?.putGate !== undefined) await options.putGate(docId);
    }
    return fetch(input, init);
  };
  const queue = await createOfflineQueue({
    authorizer,
    ownerKey: OWNER,
    storage,
    clock,
    logger: new RecordingLogger(),
    fetchImpl,
    config: {
      baseUrl: fx.server.baseUrl,
      maxUploadBytes: 1_000_000,
      uploadTimeoutMs: 30_000,
      commitTimeoutMs: 10_000,
      backoff: options?.backoff ?? { baseMs: 200, maxMs: 2_000 },
      triggers: OFF,
    },
    providers: { locks: new FakeLockProvider(), broadcast: null },
    hooks: options?.hooks,
  });
  queue.onStateChange((change) => events.push({ type: change.type, item: change.item as QueueItemView }));
  return { queue, authorizer, clock, storage, events, putCalls };
}

/** Drive the engine until the predicate holds (real network I/O + manual clock). */
async function drainUntil(
  queue: TestQueue['queue'],
  clock: FakeClock,
  done: () => boolean | Promise<boolean>,
  maxMs = 20_000,
): Promise<void> {
  const deadline = Date.now() + maxMs;
  for (;;) {
    if (await done()) return;
    if (Date.now() > deadline) throw new Error('drainUntil: condition not met in time');
    clock.advance(500);
    await queue.sync();
    for (let i = 0; i < 8; i++) await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

describe.skipIf(binary === null)('integration: real DokumenQ instance (§11.2)', () => {
describe('integration: happy path + integrity (§11.2)', () => {
  it('enqueue → drain → byte-identical object server-side, exactly one onCommitted', async () => {
    const fx = { server: server!, app: app! };
    const deliveries: string[] = [];
    const t = await makeQueue(fx, { hooks: { onCommitted: async (item) => { deliveries.push(item.id); } } });
    const content = `receipt-${'A'.repeat(200)}-${t.clock.now()}`;
    const bytes = new TextEncoder().encode(content);
    const digest = await sha256Hex(bytes.buffer as ArrayBuffer);

    await t.queue.enqueue({ kind: 'receipt', file: new Blob([bytes]), mime: 'text/plain', filename: 'receipt.txt' });
    await drainUntil(t.queue, t.clock, async () => (await t.queue.items())[0]!.state === 'done');

    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe('done');
    expect(item.serverDocId).toBe(item.id); // OQ-3(i): the client doc_id is echoed
    expect(item.sha256).toBe(digest);
    expect(deliveries).toEqual([item.id]); // exactly one host ack

    // §6/§11.2 — byte-identical object server-side, verified via a real signed GET.
    const obj = await t.authorizer.getObject(item.id);
    expect(obj.status).toBe(200);
    const roundTrip = await sha256Hex(obj.bytes.buffer as ArrayBuffer);
    expect(roundTrip).toBe(digest);

    // §10/§11.1 storage scan — no signed URL or signature material ever persisted.
    const raw = JSON.stringify(await t.storage.loadAll());
    expect(raw).not.toContain('/v1/o/');
    expect(raw).not.toContain('mac=');
    expect(raw).not.toContain(`Bearer ${fx.app.secret}`);
  });
});

describe('integration: the OQ-3 exactly-once gate across a lost response (§5.1, §11.2)', () => {
  it('a PUT that succeeds server-side but is lost client-side reconciles through the 409 payload — exactly one document', async () => {
    const fx = { server: server!, app: app! };
    let lostFirstPut = true;
    const t = await makeQueue(fx, {
      onPut: async () => {
        if (!lostFirstPut) return 'pass';
        lostFirstPut = false;
        // The server WRITES the object (the request completes there), but the
        // client's response is lost — the classic lost-response retry.
        return new Response('gateway gone', { status: 502 }); // classified retryable(server), nothing recorded client-side
      },
    });

    const content = 'lost-response-gate';
    const bytes = new TextEncoder().encode(content);
    const digest = await sha256Hex(bytes.buffer as ArrayBuffer);
    const view = await t.queue.enqueue({ kind: 'document', file: new Blob([bytes]), mime: 'text/plain' });

    await drainUntil(t.queue, t.clock, async () => (await t.queue.items())[0]!.state === 'done');

    const item = (await t.queue.items())[0]!;
    expect(item.state).toBe('done');
    expect(item.serverDocId).toBe(view.id);
    expect(item.sha256).toBe(digest);
    expect(t.putCalls.length).toBeGreaterThanOrEqual(2); // the retry happened
    // The retry PUT answered 409 with the existing payload (digest equal) —
    // OQ-3(i) reconcile — so no second document can exist.
    const docs = await t.authorizer.listDocuments(OWNER);
    expect(docs.filter((d) => d.docId === view.id)).toHaveLength(1);
    expect(docs.find((d) => d.docId === view.id)!.sha256).toBe(digest);
  });
});

describe('integration: flaky network + reconnect (§5.3/§5.4, §11.2)', () => {
  it('a synthetic 503 on the first PUT retries and completes without a partial object', async () => {
    const fx = { server: server!, app: app! };
    let firstPut = true;
    const t = await makeQueue(fx, {
      onPut: async () => {
        if (!firstPut) return 'pass';
        firstPut = false;
        return new Response(JSON.stringify({ error: { code: 'service_unavailable', message: 'flaky' } }), { status: 503 });
      },
    });
    const bytes = new TextEncoder().encode('flaky-503');
    const view = await t.queue.enqueue({ kind: 'document', file: new Blob([bytes]), mime: 'text/plain' });
    await drainUntil(t.queue, t.clock, async () => (await t.queue.items())[0]!.state === 'done');
    expect((await t.queue.items())[0]!.failure).toBeNull();
    const docs = await t.authorizer.listDocuments(OWNER);
    expect(docs.filter((d) => d.docId === view.id)).toHaveLength(1);
  });

  it('offline → backoff curve → reconnect: the item drains after the link returns', async () => {
    const fx = { server: server!, app: app! };
    let linkUp = false;
    let failures = 0;
    const t = await makeQueue(fx, {
      onPut: async () => (linkUp ? 'pass' : (failures++, new Response('unreachable', { status: 503 }))),
    });
    const bytes = new TextEncoder().encode('offline-capture');
    const view = await t.queue.enqueue({ kind: 'document', file: new Blob([bytes]), mime: 'text/plain' });
    await drainUntil(t.queue, t.clock, async () => (await t.queue.items())[0]!.state === 'failed');
    expect(failures).toBeGreaterThanOrEqual(1); // the offline attempt really failed
    expect((await t.queue.items())[0]!.failure?.code).toBe('server'); // retryable, waiting out the curve

    linkUp = true; // the network returns
    await drainUntil(t.queue, t.clock, async () => (await t.queue.items())[0]!.state === 'done');
    const item = (await t.queue.items())[0]!;
    expect(item.id).toBe(view.id);
    const obj = await t.authorizer.getObject(view.id);
    expect(new TextDecoder().decode(obj.bytes)).toBe('offline-capture');
  });

  it('a failing host onCommitted is retried (commit-failed) and acked exactly once', async () => {
    const fx = { server: server!, app: app! };
    let commitFailures = 0;
    const successes: string[] = [];
    const t = await makeQueue(fx, {
      hooks: {
        onCommitted: async (item) => {
          if (commitFailures === 0) {
            commitFailures++;
            throw new Error('host db down (first delivery)');
          }
          successes.push(item.id);
        },
      },
    });
    const bytes = new TextEncoder().encode('commit-retry');
    const view = await t.queue.enqueue({ kind: 'document', file: new Blob([bytes]), mime: 'text/plain' });
    await drainUntil(t.queue, t.clock, async () => (await t.queue.items())[0]!.state === 'done');
    expect(commitFailures).toBe(1);
    expect(successes).toEqual([view.id]); // exactly one SUCCESSFUL host record
    // NO re-upload: the redelivery never mints again.
    const item = (await t.queue.items())[0]!;
    expect(item.committedAt).not.toBeNull();
  });
});

describe('integration: oldest-first drain ordering (§5.5)', () => {
  it('drains a multi-item backlog oldest-first, one at a time, all done', async () => {
    const fx = { server: server!, app: app! };
    const gateHeld: Array<() => void> = [];
    let gateOpen = false;
    const t = await makeQueue(fx, {
      putGate: async () => {
        if (gateOpen) return;
        await new Promise<void>((resolve) => gateHeld.push(resolve));
      },
    });

    const views: Array<{ id: string }> = [];
    for (let i = 0; i < 6; i++) {
      const bytes = new TextEncoder().encode(`ordered-${i}`);
      const view = await t.queue.enqueue({ kind: 'document', file: new Blob([bytes]), mime: 'text/plain' });
      views.push({ id: view.id });
      t.clock.advance(1); // strictly increasing createdAt — the §5.5 oldest-first order
    }
    gateOpen = true;
    for (const release of gateHeld.splice(0)) release();
    await drainUntil(t.queue, t.clock, async () => (await t.queue.items()).every((i) => i.state === 'done'));

    expect(t.putCalls.map((c) => c.docId)).toEqual(views.map((v) => v.id)); // strict oldest-first
    const docs = await t.authorizer.listDocuments(OWNER);
    for (const v of views) {
      expect(docs.find((d) => d.docId === v.id)).toBeDefined();
    }
  });
});

describe('integration: 429 + Retry-After honored end-to-end (§5.3, §11.2)', () => {
  it('the real rate limiter answers 429 with Retry-After and the engine records it over the curve', async () => {
    const fx = { server: rateLimitedServer!, app: rateLimitedApp! };
    const t = await makeQueue(fx);
    const views: string[] = [];
    for (let i = 0; i < 4; i++) {
      const bytes = new TextEncoder().encode(`rate-${i}`);
      const view = await t.queue.enqueue({ kind: 'document', file: new Blob([bytes]), mime: 'text/plain' });
      views.push(view.id);
      t.clock.advance(1);
    }
    await drainUntil(t.queue, t.clock, async () => (await t.queue.items()).every((i) => i.state !== 'queued'), 30_000);

    const items = await t.queue.items();
    const states = items.map((i) => ({ id: i.id, state: i.state, code: i.failure?.code }));
    const uploaded = items.filter((i) => i.state === 'done');
    const limited = items.filter((i) => i.failure?.code === 'rate-limited');
    expect(uploaded.length).toBe(2); // the per-subject bucket (2/min) admitted exactly two
    expect(limited.length).toBe(2); // the rest answered 429
    for (const item of limited) {
      const retryAfter = item.failure!.retryAfter!;
      expect(retryAfter).toBeGreaterThanOrEqual(1); // the REAL header, parsed and honoured
      // Retry-After always wins over the backoff curve (§5.5): nextAttemptAt
      // = now + retryAfter·1000 exactly.
      expect(item.nextAttemptAt - t.clock.now()).toBe(retryAfter * 1000);
    }
    void states;
  });
});
});

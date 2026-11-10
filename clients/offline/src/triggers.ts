//! Sync triggers (docs/OFFLINE-SYNC.md §5.4, §5.5, §7.1): Background Sync
//! where supported, and the MANDATORY fallbacks — sync-on-open and
//! sync-on-reconnect (iOS Safari has no Background Sync; the Indonesian
//! family audience is split, so the fallback is not optional).
//!
//! §5.4 rules:
//! - `online`/`offline` events and `navigator.onLine` are HINTS only. The
//!   reconnect trigger fires one no-CORS `GET /v1/healthz` (unauthenticated,
//!   rate-limit exempt — API.md §5.1) as a reachability hint, whose opaque
//!   response cannot distinguish 200 from 503 — plus the authoritative
//!   verdict is always the upload attempt itself (§5.3). No credentials are
//!   ever attached (§2: no health checks that carry credentials).
//! - Triggers never upload anything themselves: they only re-enter
//!   `queue.sync()`, where the §7.1 leader gate decides who acts.
//! - §5.5: no thundering herd on visibility change — the visibility trigger
//!   coalesces through a per-origin cooldown.
//!
//! §7.1 SW wake rule: Background Sync fires the `sync` event in the SERVICE
//! WORKER, which is a second IndexedDB client and must not race a tab. The
//! SW therefore WAKES A CLIENT (`clients.matchAll` + `postMessage`) and the
//! leader does the work — the engine has no SW entrypoint. What the engine
//! provides is the page-side intake: `attachServiceWorkerWake` listens for
//! the engine's wake message and re-enters `queue.sync()`. The host's SW
//! glue posts `{ type: SW_WAKE_MESSAGE_TYPE }` to any client
//! (`clients.matchAll()` + `client.postMessage`) from its `sync` handler
//! (§12: the glue is host-implemented).

import type {
  BackgroundSyncProvider,
  Clock,
  ConnectivityProvider,
  Logger,
  OfflineQueue,
  VisibilityProvider,
} from "./types.ts";

/** §7.1 — the message the host's service-worker glue posts to wake a client. */
export const SW_WAKE_MESSAGE_TYPE = "dokumenq-offline-wake";

/** §7.1 — the Background Sync tag the engine registers (one-shot; repeated registrations coalesce). */
export const BACKGROUND_SYNC_TAG = "dokumenq-offline-sync";

/** Feature-detect Background Sync (§5.4): registration is behind detection, never assumed. */
export function backgroundSyncSupported(): boolean {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return false;
  if (typeof ServiceWorkerRegistration === "undefined") return false;
  // The canonical detection: the `sync` manager on the registration prototype.
  return "sync" in ServiceWorkerRegistration.prototype;
}

/** The `sync` manager shape (SyncManager is not in the DOM lib yet). */
interface SyncManagerLike {
  register(tag: string): Promise<void>;
}

/**
 * Default Background Sync provider (§5.4/§7.1): registers the engine's tag
 * on the active service-worker registration. Returns false (never throws)
 * when registration is unavailable, unsupported, or the page has no active
 * service worker — BG Sync is an optimization; the fallbacks are the
 * guarantee. `navigator.serviceWorker.ready` is raced against a short
 * timeout so a page without a registered SW does not hang the trigger.
 */
export function createDefaultBackgroundSyncProvider(
  clock: Clock,
  logger: Logger,
): BackgroundSyncProvider | null {
  if (!backgroundSyncSupported()) return null;
  const ready = (
    globalThis as { navigator?: { serviceWorker?: { ready: Promise<ServiceWorkerRegistration> } } }
  ).navigator?.serviceWorker?.ready;
  if (!ready) return null;
  return {
    async register(tag) {
      try {
        const timeout = new Promise<null>((resolve) =>
          clock.setTimeout(() => resolve(null), 3_000),
        );
        const registration = await Promise.race([ready, timeout]);
        const sync =
          registration === null
            ? undefined
            : (registration as unknown as { sync?: SyncManagerLike }).sync;
        if (sync === undefined || typeof sync.register !== "function") return false;
        await sync.register(tag);
        logger.debug("trigger.bg-sync-registered", { tag });
        return true;
      } catch (err) {
        logger.debug("trigger.bg-sync-unavailable", {
          error: err instanceof Error ? err.message : String(err),
        });
        return false;
      }
    },
  };
}

/** E2 (§5.4) — connectivity hints. The engine still trusts only the attempt itself. */
export function createDefaultConnectivityProvider(
  baseUrl: URL,
  clock: Clock,
  logger: Logger,
): ConnectivityProvider | null {
  if (typeof window === "undefined" || typeof window.addEventListener !== "function") return null;
  return {
    onReachable(cb) {
      let probing = false;
      const probe = async (): Promise<void> => {
        if (probing) return;
        probing = true;
        try {
          // §5.4 — one no-CORS GET /v1/healthz as a REACHABILITY hint only.
          // mode:'no-cors' makes the response opaque (it cannot distinguish
          // 200 from 503); a throw means no route to the service. No
          // credentials, no headers, nothing authed (§2).
          const controller = new AbortController();
          const timer = clock.setTimeout(() => controller.abort(), 4_000);
          try {
            await fetch(new URL("/v1/healthz", baseUrl).toString(), {
              method: "GET",
              mode: "no-cors",
              cache: "no-store",
              credentials: "omit",
              redirect: "error",
              referrerPolicy: "no-referrer",
              signal: controller.signal,
            });
            cb(); // opaque success — the network stack answered; the attempt decides the rest
          } finally {
            clock.clearTimeout(timer);
          }
        } catch {
          // Unreachable hint — stay quiet; the wakeup curve keeps retrying.
        } finally {
          probing = false;
        }
      };
      const onOnline = (): void => {
        logger.debug("trigger.online", {});
        void probe();
      };
      window.addEventListener("online", onOnline);
      return () => window.removeEventListener("online", onOnline);
    },
  };
}

/** E2 (§5.5) — visibility-change surface. The cooldown is applied by `createVisibilityTrigger`. */
export function createDefaultVisibilityProvider(logger: Logger): VisibilityProvider | null {
  if (typeof document === "undefined" || typeof document.addEventListener !== "function")
    return null;
  return {
    onVisible(cb) {
      const listener = (): void => {
        if (document.visibilityState !== "visible") return;
        logger.debug("trigger.visible", {});
        cb();
      };
      document.addEventListener("visibilitychange", listener);
      return () => document.removeEventListener("visibilitychange", listener);
    },
  };
}

/** E2 (§5.5) — cooldown-gated visibility wrapper shared by the default provider's consumers. */
export function createVisibilityTrigger(
  provider: VisibilityProvider,
  cooldownMs: number,
  clock: Clock,
): (cb: () => void) => () => void {
  return (cb) => {
    let lastFire = Number.NEGATIVE_INFINITY;
    return provider.onVisible(() => {
      const now = clock.now();
      if (now - lastFire < cooldownMs) return; // §5.5 — no thundering herd on visibility change
      lastFire = now;
      cb();
    });
  };
}

// ------------------------------------------------------- SW wake intake (§7.1)

/** The subset of `navigator.serviceWorker` the wake intake needs. */
export interface ServiceWorkerWakeSource {
  addEventListener(type: "message", listener: (event: { data?: unknown }) => void): void;
  removeEventListener(type: "message", listener: (event: { data?: unknown }) => void): void;
}

function defaultWakeSource(): ServiceWorkerWakeSource | null {
  const sw = (globalThis as { navigator?: { serviceWorker?: ServiceWorkerWakeSource } }).navigator
    ?.serviceWorker;
  return sw && typeof sw.addEventListener === "function" ? sw : null;
}

/**
 * §7.1 SW wake rule, page-side intake: the host's service-worker glue posts
 * `{ type: SW_WAKE_MESSAGE_TYPE }` to a client (from its Background Sync
 * handler, per §7.1 `clients.matchAll` + `postMessage`); this listener
 * forwards it to `queue.sync()` — the leader gate (§7.1) decides who acts.
 *
 * Returns a disposer. Auto-installed by `createOfflineQueue` unless the host
 * passes `providers.serviceWorkerWake: null`; a host with its own message
 * channel may also call `queue.sync()` directly instead.
 */
export function attachServiceWorkerWake(
  queue: OfflineQueue,
  source?: ServiceWorkerWakeSource | null,
): () => void {
  const target = source === undefined ? defaultWakeSource() : source;
  if (target === null) return () => {};
  const listener = (event: { data?: unknown }): void => {
    if (
      event?.data !== null &&
      typeof event?.data === "object" &&
      (event.data as Record<string, unknown>)["type"] === SW_WAKE_MESSAGE_TYPE
    ) {
      void queue.sync();
    }
  };
  target.addEventListener("message", listener);
  return () => target.removeEventListener("message", listener);
}

// ------------------------------------------------------------- BG Sync wiring

/**
 * E2 — schedule Background Sync after enqueue/retry (work exists). The
 * engine itself never imports browser APIs (§3 host-agnostic core): this is
 * the facade-side wiring, fail-silent because the §5.4 fallbacks are the
 * guarantee and BG Sync is the optimization.
 */
export function createBackgroundSyncTrigger(
  provider: BackgroundSyncProvider | null,
  logger: Logger,
): () => void {
  if (provider === null) return () => {};
  return () => {
    void provider.register(BACKGROUND_SYNC_TAG).then((registered) => {
      if (!registered) logger.debug("trigger.bg-sync-not-registered", {});
    });
  };
}

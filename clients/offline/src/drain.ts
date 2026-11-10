//! E2 (§5.5/§7.1) — the drain pass: the leader-gated unit of work every
//! trigger funnels into. One pass = win the per-origin leader gate → reload
//! storage (the source of truth at handover) → one attempt per due item,
//! oldest-first, each under the §7.1 per-item claim → release the claim when
//! idle (§7 drain-vs-idle). The engine owns the state machine; this module
//! owns the pass STRUCTURE through the narrow `DrainHost` seam.

import type { Logger, MultiTabCoordinator, MultiTabMode, QueueItem } from "./types.ts";

export interface DrainHost {
  /** Reload records from storage (§7.1: storage is the truth at handover). */
  reloadForPass(): Promise<void>;
  /** Pick the next due item (oldest-first; `visited` keeps one attempt per item per pass). */
  pickNext(visited?: ReadonlySet<string>): QueueItem | undefined;
  /** Run the item's work: upload attempt (queued/failed) or commit delivery (uploaded). */
  runItem(item: QueueItem): Promise<void>;
  /** Best-effort failure record for an engine bug — must never wedge the pass. */
  onItemError(item: QueueItem, err: unknown): Promise<void>;
  isSuspended(): boolean;
  isDisposed(): boolean;
  /** Epoch-mode claim loss check between items (§7.1). */
  stillLeading(): boolean;
  claimItem(id: string, body: () => Promise<void>): Promise<boolean>;
  /** Stand the (epoch) claim down when nothing is pending (§7 drain-vs-idle). */
  release(): Promise<void>;
  /** Earliest pending retry delay; Infinity when idle (§5.5). */
  earliestPendingMs(): number;
  coordinationMode: MultiTabMode;
  logger: Logger;
}

/**
 * One leader-gated pass. Resolves without running the body when another tab
 * leads (the §7.1 follower stand-down) and swallows start-up errors so a
 * detached trigger can never surface an unhandled rejection.
 */
export async function runLeaderPass(
  host: DrainHost,
  coordination: MultiTabCoordinator,
): Promise<void> {
  try {
    const leading = await coordination.runExclusively(async () => {
      await host.reloadForPass();
      await drainItems(host);
      // §7 drain-vs-idle: with nothing pending there is no reason to sit on
      // the (epoch-mode) claim — stand down and let the next trigger
      // re-elect. In Web Locks mode the lock is only ever held for the pass
      // itself (§7.1), so there is nothing to release. E2-A2: a queue that
      // was suspended mid-pass releases too — the finishing item settled and
      // a suspended instance must never keep the claim (it cannot act, and
      // its heartbeat would lock resumed followers out).
      if (!Number.isFinite(host.earliestPendingMs()) || host.isSuspended()) {
        await host.release();
      }
    });
    if (!leading) {
      // §7.1 follower stand-down — the leader's pass (which reloads
      // storage) picks this work up; our wakeup re-tries later.
      host.logger.debug("sync.stood-down", { mode: host.coordinationMode });
    }
  } catch (err) {
    // A pass that cannot even start (storage hiccup, lock provider error)
    // must never surface as an unhandled rejection from a detached trigger;
    // the wakeup re-enters.
    host.logger.error("sync.pass-error", {
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

/** One attempt per item per pass (§5.5: oldest-first, one item at a time). */
export async function drainItems(host: DrainHost): Promise<void> {
  // A failed item waits out its backoff — full jitter can be ~0, so the pass
  // must not re-pick what it just failed.
  const visited = new Set<string>();
  for (;;) {
    if (host.isDisposed()) break;
    if (host.isSuspended()) break; // §7.2 — freeze syncing; in-flight attempt finishes
    if (!host.stillLeading()) break; // epoch claim stolen mid-pass — stand down
    const item = host.pickNext(visited);
    if (item === undefined) break;
    visited.add(item.id);
    try {
      const claimed = await host.claimItem(item.id, () => host.runItem(item));
      if (!claimed) {
        // §7.1 — the per-item claim is held elsewhere (a foreign SW context,
        // or a claim lost between items): skip the item this pass; the next
        // pass (or the other holder) re-tries it.
        host.logger.debug("attempt.claim-contended", { itemId: item.id });
      }
    } catch (err) {
      // Defensive: an engine bug (or a closed storage under a detached
      // drain / late wakeup) must not wedge the drain or surface as an
      // unhandled rejection — the failure record is best-effort here.
      host.logger.error("attempt.internal-error", {
        itemId: item.id,
        error: err instanceof Error ? err.message : String(err),
      });
      try {
        await host.onItemError(item, err);
      } catch (persistErr) {
        host.logger.error("attempt.failure-persist-error", {
          itemId: item.id,
          error: persistErr instanceof Error ? persistErr.message : String(persistErr),
        });
      }
    }
  }
}

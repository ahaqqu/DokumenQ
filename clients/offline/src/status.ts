//! E2 (§5.2/§7) — the state query surface hosts need for blocked-state
//! display (quota, identity, unsupported-version) and multi-tab mode
//! surfacing (§7.1: "single-tab mode … surfaced"). Pure derivation from the
//! engine's in-memory records — no I/O, no storage reads.

import type {
  Clock,
  QueueFailure,
  QueueItem,
  QueueStatus,
} from './types.ts';
import { unsupportedVersionFailure } from './version.ts';

export interface StatusInputs {
  records: ReadonlyMap<string, QueueItem>;
  /** §9 — unknown-version records: surfaced blocked, never counted writable. */
  foreign: ReadonlyMap<string, QueueItem>;
  suspended: boolean;
  suspendedReason: string | null;
  disposed: boolean;
  multiTab: { mode: QueueStatus['multiTab']['mode']; leading: boolean };
  clock: Clock;
}

function isDrainable(item: QueueItem): boolean {
  return (
    item.state === 'queued' ||
    item.state === 'uploaded' ||
    (item.state === 'failed' && item.failure?.class === 'retryable')
  );
}

/** Derive the §5.2/§7 status snapshot (synchronous; engine-memory only). */
export function computeQueueStatus(inputs: StatusInputs): QueueStatus {
  const byState: QueueStatus['byState'] = {
    queued: 0,
    preparing: 0,
    uploading: 0,
    uploaded: 0,
    done: 0,
    failed: 0,
    foreign: inputs.foreign.size,
  };
  const blocked: Array<{ id: string; failure: QueueFailure }> = [];
  let nextAttemptAt: number | null = null;
  const now = inputs.clock.now();
  for (const item of inputs.records.values()) {
    byState[item.state] += 1;
    if (item.failure !== null && item.failure.class === 'blocked') {
      blocked.push({ id: item.id, failure: { ...item.failure } });
    }
    if (isDrainable(item) && (nextAttemptAt === null || item.nextAttemptAt < nextAttemptAt)) {
      nextAttemptAt = Math.max(item.nextAttemptAt, now);
    }
  }
  for (const item of inputs.foreign.values()) {
    // §9 — the in-memory blocked overlay for unknown-version records.
    blocked.push({ id: item.id, failure: unsupportedVersionFailure(item) });
  }
  return {
    suspended: inputs.suspended,
    suspendedReason: inputs.suspendedReason,
    disposed: inputs.disposed,
    multiTab: inputs.multiTab,
    total: inputs.records.size + inputs.foreign.size,
    byState,
    blocked,
    nextAttemptAt,
  };
}

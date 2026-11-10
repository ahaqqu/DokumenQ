//! E2 (§7.1) — the BroadcastChannel state mirror: protocol handling on both
//! sides. POSTING (leader → followers) carries the FULL record (blob
//! included — a structured clone is cheap) so a follower can adopt it
//! verbatim and a later handover reload stays exact. APPLYING (follower
//! intake) updates the in-memory view, re-emits the change to the host's
//! listeners, and kicks the drain for due records — mirroring only, it never
//! elects (§7.1).
//!
//! Loop prevention: an applied mirror never re-posts (the engine sets an
//! applying flag around application), and the platform never echoes a
//! message to its poster. Unknown-version records are never adopted (§9 —
//! never rewritten by an older engine), and malformed payloads were already
//! rejected by the provider's parse (multitab.ts).

import type {
  BroadcastProvider,
  Clock,
  MirrorMessage,
  QueueItem,
  QueueItemView,
  StateChange,
} from "./types.ts";
import { isKnownVersion } from "./version.ts";

/** What the mirror needs from the engine to apply a message (narrow seam). */
export interface MirrorSink {
  /** Replace/adopt the in-memory record for `id` (known-version records only). */
  adopt(item: QueueItem): boolean;
  /** Drop the in-memory record for `id` (returns the view it had, or null). */
  drop(id: string): QueueItemView | null;
  /** Drop every known record (a §7.2 clear on another tab). */
  dropAll(): void;
  /** Emit the change to host listeners (and NOT re-post it). */
  emit(change: StateChange): void;
  /** Kick the drain when an adopted record is due now (§5.5/§7.1). */
  kickIfDue(item: QueueItem): void;
  /** True after dispose() — a disposed engine applies and posts nothing. */
  isDisposed(): boolean;
  clock: Clock;
}

function isDue(item: QueueItem, now: number): boolean {
  const drainable =
    item.state === "queued" ||
    item.state === "uploaded" ||
    (item.state === "failed" && item.failure?.class === "retryable");
  return drainable && item.nextAttemptAt <= now;
}

/**
 * Apply one mirrored message to the sink. Returns true when the message was
 * applied (callers use this to scope the no-re-post flag).
 */
export function applyMirrorMessage(message: MirrorMessage, sink: MirrorSink): boolean {
  if (sink.isDisposed()) return false;
  switch (message.type) {
    case "record": {
      if (!isKnownVersion(message.item)) return false; // §9 — never adopt/rewrite unknown versions
      const known = sink.adopt(message.item);
      sink.emit({ type: known ? "transition" : "enqueue", item: viewOf(message.item) });
      // A mirrored due record must reach the drain even when our armed
      // wakeup is further out (the other tab's retry cleared backoff).
      if (isDue(message.item, sink.clock.now())) sink.kickIfDue(message.item);
      return true;
    }
    case "discarded": {
      const view = sink.drop(message.id);
      if (view === null) return false;
      sink.emit({ type: "discarded", item: { ...view, state: "discarded", hasBlob: false } });
      return true;
    }
    case "cleared": {
      // Another tab's clear() (§7.2 logout): drop the in-memory copies;
      // storage is already empty on the other side, and the next pass
      // reload would converge anyway.
      sink.dropAll();
      return true;
    }
  }
}

/** Build the transient discarded view (blob deleted with the record, §8). */
function viewOf(item: QueueItem): QueueItemView {
  const { blob: _blob, ...rest } = item;
  return { ...rest, hasBlob: item.blob !== null };
}

/** Post one engine-side state change to the mirror (full record for adoption). */
export function postChangeToMirror(
  broadcast: BroadcastProvider,
  change: StateChange,
  records: ReadonlyMap<string, QueueItem>,
): void {
  if (change.type === "discarded") {
    broadcast.post({ v: 1, type: "discarded", id: change.item.id });
    return;
  }
  const record = records.get(change.item.id);
  if (record !== undefined) {
    broadcast.post({ v: 1, type: "record", item: record });
  }
}

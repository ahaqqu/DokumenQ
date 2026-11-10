//! Queue identity (docs/OFFLINE-SYNC.md §4): the engine-generated UUID v4.
//! The host NEVER supplies ids (§3/§4) — the id is opaque queue identity and,
//! under OQ-3(i) (§5.1), also the client-chosen doc_id the server binds.

/** §4 — UUID v4 grammar (lowercase hex; the server canonicalizes to lowercase, API.md §4.1). */
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function newQueueId(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x40; // version 4
  bytes[8] = (bytes[8]! & 0x3f) | 0x80; // RFC 4122 variant
  const h = [...bytes].map((b) => b.toString(16).padStart(2, "0"));
  return `${h.slice(0, 4).join("")}-${h.slice(4, 6).join("")}-${h.slice(6, 8).join("")}-${h.slice(8, 10).join("")}-${h
    .slice(10, 16)
    .join("")}`;
}

export function isUuidV4(value: string): boolean {
  return UUID_V4.test(value);
}

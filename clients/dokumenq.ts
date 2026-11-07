/**
 * DokumenQ integration client (DESIGN.md §6: the ~100-line module any app
 * embeds). Server-side (Mode A): the app secret stays in the APP's secret
 * store — it is never sent to browsers and never leaves this module's
 * `secret` argument. The browser only ever receives short-TTL signed URLs.
 *
 * Responsibilities: the `authorize` call, URL handoff, `409` reconciliation
 * on a lost PUT response, and error mapping to a small typed union. No
 * registry caching, no ring awareness — the app never sees topology;
 * `/v1/authorize` is the only routing API (§6).
 *
 * Convention notes (docs/API.md):
 * - All app-token calls are `Authorization: Bearer <secret>`.
 * - Errors are `{ "error": "<message>" }`; this module maps STATUS → union,
 *   never message-parses.
 * - The service authorizes; the APP decides who may do what (§2.2). This
 *   module performs no authorization of its own.
 */

export type DokumenQMethod = "get" | "put";

export type DokumenQDisposition = "inline" | "attachment";

export interface DokumenQPutDescriptor {
  /** Exact byte length — signed into the URL and enforced at completion. */
  size: number;
  /** Declared mime — must be on the service allowlist (docs/API.md §3.3). */
  mime: string;
  /** Optional integrity pin: 64-hex sha256 of the exact bytes. */
  sha256?: string;
  /** Optional opaque collection label (e.g. "vault"). */
  collection?: string;
}

export interface DokumenQSignedUrl {
  url: string;
  docId: string;
  expiresAt: number;
  node: string;
}

export interface DokumenQDocument {
  id: string;
  collection: string | null;
  filename: string;
  mime: string;
  size: number;
  sha256: string;
  homeNode: string;
  createdAt: number;
}

export type DokumenQError =
  | { kind: "bad_request" } // 400 — fix the request
  | { kind: "unauthorized" } // 401 — app token invalid/revoked
  | { kind: "not_found" } // 404 — uniform; never reveals foreign/deleted docs
  | { kind: "unsupported_media_type" } // 415 — declaration or sniff mismatch
  | { kind: "conflict" } // 409 — replayed signed PUT (reconcile, §6)
  | { kind: "too_large" } // 413 — per-object cap or aggregate quota
  | { kind: "rate_limited"; retryAfterSeconds: number } // 429
  | { kind: "unavailable" } // 503 — fail-closed / watermark / degraded
  | { kind: "network" }; // fetch threw (offline, DNS, TLS)

/** Thrown by every method; `status` is the raw HTTP status when present. */
export class DokumenQError extends Error {
  constructor(
    public readonly detail:
      | Exclude<DokumenQError, { kind: "network" }>
      | { kind: "network" },
    public readonly status?: number,
  ) {
    super(`${detail.kind}${status !== undefined ? ` (http ${status})` : ""}`);
    this.name = "DokumenQError";
  }
}

export interface DokumenQClientOptions {
  /** e.g. "https://dokumenq.ahaqqu.com" — no trailing slash. */
  baseUrl: string;
  /** The app's bearer secret. Keep it server-side only (§1.1). */
  secret: string;
  /** Optional fetch override (tests, proxies). Defaults to globalThis.fetch. */
  fetchImpl?: typeof fetch;
}

export class DokumenQClient {
  private readonly baseUrl: string;
  private readonly secret: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: DokumenQClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.secret = options.secret;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  /**
   * Mints a short-TTL signed URL (§2.4). For `put`, the descriptor is
   * SIGNED into the URL and enforced at completion — the browser cannot
   * widen `size` or swap the mime. For `get`, pass an existing doc_id the
   * app owns; foreign or deleted ids answer the uniform 404.
   */
  async authorize(input: {
    method: DokumenQMethod;
    docId?: string;
    descriptor?: DokumenQPutDescriptor;
    subject: string;
    ttlSeconds?: number;
    disposition?: DokumenQDisposition;
  }): Promise<DokumenQSignedUrl> {
    const body: Record<string, unknown> = {
      method: input.method,
      subject: input.subject,
    };
    if (input.docId !== undefined) body.doc_id = input.docId;
    if (input.ttlSeconds !== undefined) body.ttl = input.ttlSeconds;
    if (input.disposition !== undefined) body.disposition = input.disposition;
    if (input.descriptor !== undefined) {
      body.size = input.descriptor.size;
      body.mime = input.descriptor.mime;
      if (input.descriptor.sha256 !== undefined) {
        body.sha256 = input.descriptor.sha256;
      }
      if (input.descriptor.collection !== undefined) {
        body.collection = input.descriptor.collection;
      }
    }
    const json = await this.request("POST", "/v1/authorize", body);
    return {
      url: json.url as string,
      docId: json.doc_id as string,
      expiresAt: json.expires_at as number,
      node: json.node as string,
    };
  }

  /**
   * Server-side upload (Mode A adapter path, §8 RumaQ swap). Returns the
   * created document's metadata. A `409` here after a timeout means the
   * PREVIOUS attempt committed — reconcile against `descriptor.sha256`
   * (GET the metadata; if the digest matches, the upload succeeded) instead
   * of retrying blindly: PUTs are create-only (§6).
   */
  async put(input: {
    subject: string;
    descriptor: DokumenQPutDescriptor;
    bytes: Uint8Array;
    filename?: string;
  }): Promise<DokumenQDocument> {
    const form = new FormData();
    form.set("subject", input.subject);
    if (input.descriptor.collection !== undefined) {
      form.set("collection", input.descriptor.collection);
    }
    if (input.descriptor.sha256 !== undefined) {
      form.set("sha256", input.descriptor.sha256);
    }
    form.set(
      "file",
      new Blob([input.bytes as BlobPart], { type: input.descriptor.mime }),
      input.filename ?? "upload.bin",
    );
    const json = await this.request("PUT", "/v1/documents", form);
    return toDocument(json);
  }

  /** Metadata (§6). Uniform 404 for unknown/foreign/deleted documents. */
  async get(docId: string): Promise<DokumenQDocument> {
    return toDocument(await this.request("GET", `/v1/documents/${docId}`));
  }

  /** Soft delete (§6): grace window per app; audited; the id stays taken. */
  async delete(docId: string): Promise<void> {
    await this.request("DELETE", `/v1/documents/${docId}`);
  }

  /**
   * Lists live documents, oldest first (§6). Pass `nextCursor` from the
   * previous page; the cursor is opaque.
   */
  async list(input?: {
    collection?: string;
    subject?: string;
    since?: number;
    limit?: number;
    nextCursor?: string;
  }): Promise<{ documents: DokumenQDocument[]; nextCursor?: string }> {
    const q = new URLSearchParams();
    if (input?.collection !== undefined) q.set("collection", input.collection);
    if (input?.subject !== undefined) q.set("subject", input.subject);
    if (input?.since !== undefined) q.set("since", String(input.since));
    if (input?.limit !== undefined) q.set("limit", String(input.limit));
    if (input?.nextCursor !== undefined) q.set("cursor", input.nextCursor);
    const json = await this.request(
      "GET",
      `/v1/documents${q.size ? `?${q}` : ""}`,
    );
    return {
      documents: (json.documents as unknown[]).map((d) =>
        toDocument(d as Record<string, unknown>),
      ),
      nextCursor: json.next_cursor as string | undefined,
    };
  }

  private async request(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<Record<string, unknown>> {
    const init: RequestInit = {
      method,
      headers: { authorization: `Bearer ${this.secret}` },
    };
    if (body instanceof FormData) {
      init.body = body; // fetch sets the multipart boundary itself
    } else if (body !== undefined) {
      init.headers = { ...init.headers, "content-type": "application/json" };
      init.body = JSON.stringify(body);
    }
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.baseUrl}${path}`, init);
    } catch {
      throw new DokumenQError({ kind: "network" });
    }
    if (!res.ok) {
      throw new DokumenQError(mapStatus(res.status, res), res.status);
    }
    if (res.status === 204) return {};
    return (await res.json()) as Record<string, unknown>;
  }
}

function toDocument(json: Record<string, unknown>): DokumenQDocument {
  return {
    id: json.id as string,
    collection: (json.collection as string | null) ?? null,
    filename: json.filename as string,
    mime: json.mime as string,
    size: json.size as number,
    sha256: json.sha256 as string,
    homeNode: json.home_node as string,
    createdAt: json.created_at as number,
  };
}

function mapStatus(
  status: number,
  res: Response,
): Exclude<DokumenQError, { kind: "network" }> {
  switch (status) {
    case 400:
      return { kind: "bad_request" };
    case 401:
      return { kind: "unauthorized" };
    case 404:
      return { kind: "not_found" };
    case 409:
      return { kind: "conflict" };
    case 413:
      return { kind: "too_large" };
    case 415:
      return { kind: "unsupported_media_type" };
    case 429:
      // The service sends `Retry-After` in seconds (docs/API.md §6); a
      // missing/unparsable header degrades to 0 (retry immediately).
      return {
        kind: "rate_limited",
        retryAfterSeconds: Number(res.headers.get("retry-after") ?? "") || 0,
      };
    default:
      return { kind: "unavailable" };
  }
}

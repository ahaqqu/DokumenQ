// Integration harness (docs/OFFLINE-SYNC.md §11.2 — "integration tests vs a
// real instance"): boots the REAL DokumenQ Rust server as a child process
// and drives the engine through its genuine HTTP contract — real signed-URL
// minting via `POST /v1/authorize`, real 201/409/429 responses, real
// `Retry-After` headers, real server-side object storage.
//
// The test's `Authorizer` is a REAL host implementation (§2.1): it calls
// `POST /v1/authorize` with the app token minted at registration (the same
// flow the app_registry test fixtures use: admin registration → authorize)
// and returns the signed URL + doc_id verbatim. The ENGINE still never sees
// a token — the app secret lives only in this file (§2 boundary).
//
// Binary resolution:
// 1. `DOKUMENQ_TEST_SERVER_BIN` — a prebuilt binary (CI builds once, then
//    reuses it across the suite);
// 2. `cargo build` in the repo root (the worktree this suite runs from).
//
// The suite SKIPS (with a clear reason) when neither cargo nor a prebuilt
// binary is available — unit lanes stay green everywhere; CI provides the
// toolchain in the dedicated integration job.
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, chmodSync, mkdirSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const SUITE_SKIP_REASON =
  "integration requires the Rust server: set DOKUMENQ_TEST_SERVER_BIN or install cargo";

export async function resolveServerBinary(): Promise<string | null> {
  const prebuilt = process.env["DOKUMENQ_TEST_SERVER_BIN"];
  if (prebuilt !== undefined && prebuilt !== "") return prebuilt;
  const cargo = await new Promise<string | null>((resolve) => {
    const child = spawn("cargo", ["--version"], { stdio: "ignore" });
    child.on("error", () => resolve(null));
    child.on("exit", (code) => resolve(code === 0 ? "cargo" : null));
  });
  if (cargo === null) return null;
  // cargo build in the repo root (test/integration → clients/offline → clients → repo root).
  const repoRoot = join(fileURLToPath(new URL("../../../../", import.meta.url)));
  await new Promise<void>((resolve, reject) => {
    const child = spawn("cargo", ["build", "--quiet"], {
      cwd: repoRoot,
      stdio: ["ignore", "inherit", "inherit"],
    });
    child.on("error", reject);
    child.on("exit", (code) =>
      code === 0 ? resolve() : reject(new Error(`cargo build failed (${code})`)),
    );
  });
  return join(repoRoot, "target", "debug", "dokumenq");
}

/** Grab a free loopback port the OS is not using right now. */
async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      server.close(() => (port > 0 ? resolve(port) : reject(new Error("no free port"))));
    });
  });
}

function randomToken(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface RegisteredApp {
  appId: string;
  secret: string;
}

export interface RunningServer {
  baseUrl: string;
  process: ChildProcess;
  dataRoot: string;
  /** Register a fresh app (admin surface) and return its credential pair. */
  registerApp(origin?: string): Promise<RegisteredApp>;
  /** Stop the process and remove the temp data root. */
  stop(): Promise<void>;
}

/** Boot one real server instance on a fresh port + data root. */
export async function startServer(options?: {
  /** Extra DOKUMENQ_* env (e.g. tuned rate limits for the 429 test). */
  env?: Record<string, string>;
  /** Reuse an already-resolved binary. */
  binary: string;
}): Promise<RunningServer> {
  const port = await freePort();
  const adminPort = await freePort();
  const dir = mkdtempSync(join(tmpdir(), "dokumenq-it-"));
  const dataRoot = join(dir, "root");
  const configDir = join(dataRoot, "config", "secrets");
  mkdirSync(configDir, { recursive: true });
  const signingKeyPath = join(configDir, "signing.key");
  const adminTokenPath = join(configDir, "admin.token");
  writeFileSync(signingKeyPath, randomToken(16), { mode: 0o600 }); // 32 hex bytes — §5.9 requires 0600
  writeFileSync(adminTokenPath, randomToken(16), { mode: 0o600 });
  chmodSync(signingKeyPath, 0o600);
  chmodSync(adminTokenPath, 0o600);
  const adminToken = (await import("node:fs")).readFileSync(adminTokenPath, "utf8").trim();

  const env: Record<string, string> = {
    DOKUMENQ_DATA_ROOT: dataRoot,
    DOKUMENQ_NODE_ID: "node-integration",
    DOKUMENQ_SIGNING_SECRET_FILE: signingKeyPath,
    DOKUMENQ_ADMIN_TOKEN_FILE: adminTokenPath,
    DOKUMENQ_BASE_URL: `http://127.0.0.1:${port}`,
    DOKUMENQ_LISTEN_ADDR: `127.0.0.1:${port}`,
    DOKUMENQ_ADMIN_LISTEN_ADDR: `127.0.0.1:${adminPort}`,
    // Keep the loop quiet; §5.9 fail-fast config still applies.
    DOKUMENQ_LOG_LEVEL: "warn",
    ...options?.env,
  };

  const child = spawn(options!.binary, [], { env, stdio: ["ignore", "inherit", "inherit"] });

  // Readiness: poll /v1/healthz (unauthenticated, API.md §5.1) until 200.
  const deadline = Date.now() + 60_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`server exited early (code ${child.exitCode})`);
    try {
      const res = await fetch(`http://127.0.0.1:${port}/v1/healthz`);
      if (res.status === 200) {
        ready = true;
        break;
      }
    } catch {
      // not up yet
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  if (!ready) {
    child.kill("SIGKILL");
    throw new Error("server did not become healthy within 60s");
  }

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    process: child,
    dataRoot,
    async registerApp(origin = "https://app.integration.test"): Promise<RegisteredApp> {
      const res = await fetch(`http://127.0.0.1:${adminPort}/v1/internal/admin/apps`, {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}`, "content-type": "application/json" },
        body: JSON.stringify({ allowed_origins: [origin], data_class: "general" }),
      });
      if (res.status !== 201) throw new Error(`app registration failed: ${res.status}`);
      const body = (await res.json()) as { app_id: string; secret: string };
      return { appId: body.app_id, secret: body.secret };
    },
    async stop(): Promise<void> {
      child.kill("SIGTERM");
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          resolve();
        }, 3_000);
        child.on("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/**
 * The §2.1 Authorizer as the HOST would implement it: a server-side call to
 * `POST /v1/authorize` with the app token, passing size/mime/sha256/ownerKey
 * so the signed URL binds them (API.md §3.2). Minted per attempt — the
 * engine calls this immediately before every PUT (§2.1).
 */
export class HostAuthorizer {
  readonly calls: Array<{ docId: string; size: number; mime: string; sha256: string }> = [];

  constructor(
    private readonly baseUrl: string,
    private readonly secret: string,
    public subject = "household:e2e",
    public transport: (input: string, init: RequestInit) => Promise<Response> = (i, r) =>
      fetch(i, r),
  ) {}

  async authorize(op: {
    docId: string;
    size: number;
    mime: string;
    sha256: string;
  }): Promise<{ url: string; docId: string }> {
    this.calls.push({ ...op });
    const res = await this.transport(`${this.baseUrl}/v1/authorize`, {
      method: "POST",
      headers: { authorization: `Bearer ${this.secret}`, "content-type": "application/json" },
      credentials: "omit",
      body: JSON.stringify({
        method: "put",
        doc_id: op.docId,
        subject: this.subject,
        size: op.size,
        mime: op.mime,
        sha256: op.sha256,
      }),
    });
    if (res.status !== 200) {
      const text = await res.text().catch(() => "");
      throw new Error(
        `authorize failed: ${res.status} ${text.slice(0, 120).replace(/https?:\/\/\S+/g, "[url]")}`,
      );
    }
    const body = (await res.json()) as { url: string; doc_id: string };
    return { url: body.url, docId: body.doc_id };
  }

  /** Test-side helper (the host may mint GETs; the ENGINE never does, §5.4). */
  async mintGet(docId: string): Promise<string> {
    const res = await this.transport(`${this.baseUrl}/v1/authorize`, {
      method: "POST",
      headers: { authorization: `Bearer ${this.secret}`, "content-type": "application/json" },
      body: JSON.stringify({ method: "get", doc_id: docId, subject: this.subject }),
    });
    if (res.status !== 200) throw new Error(`get mint failed: ${res.status}`);
    const body = (await res.json()) as { url: string };
    return body.url;
  }

  /** Fetch a stored object through a real signed GET (§11.2 byte-identical check). */
  async getObject(
    docId: string,
  ): Promise<{ status: number; bytes: Uint8Array; sha256: string | null }> {
    const url = await this.mintGet(docId);
    const res = await this.transport(url, { method: "GET", credentials: "omit" });
    const bytes = new Uint8Array(await res.arrayBuffer());
    return { status: res.status, bytes, sha256: res.headers.get("x-object-sha256") };
  }

  /** App-token list (API.md §4.3) — used for the exactly-one-document gate. */
  async listDocuments(subject: string): Promise<Array<{ docId: string; sha256: string }>> {
    const res = await this.transport(
      `${this.baseUrl}/v1/documents?subject=${encodeURIComponent(subject)}&limit=200`,
      {
        method: "GET",
        headers: { authorization: `Bearer ${this.secret}` },
      },
    );
    if (res.status !== 200) throw new Error(`list failed: ${res.status}`);
    const body = (await res.json()) as { documents?: Array<{ id: string; sha256: string }> };
    return (body.documents ?? []).map((d) => ({ docId: d.id, sha256: d.sha256 }));
  }
}

/** Flush real network I/O (the harness's settle equivalent). */
export async function waitFor(cond: () => Promise<boolean>, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await cond()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error("condition not met within timeout");
}

# DokumenQ client module

The ~100-line integration module any owner app embeds (DESIGN.md §6): the
`authorize` call, URL handoff to the browser, `409` reconciliation, and a
small typed error union. `clients/dokumenq.ts` has no dependencies and no
runtime assumptions beyond `fetch` + `FormData` (Workers, Bun, Node 18+).

## Integration in under an hour

1. **Register your app once** (operator action, admin listener — never
   proxied):

   ```sh
   curl -X POST 'http://127.0.0.1:8081/v1/internal/admin/apps' \
     -H 'Authorization: Bearer <ADMIN_TOKEN>' -H 'Content-Type: application/json' \
     -d '{"allowed_origins":["https://your.app"],"data_class":"general","max_upload_bytes":12582912}'
   ```

   The response's `secret` is the only plaintext ever — store it in YOUR
   app's secret store (RumaQ: Worker secret mechanics). For browsers doing
   `fetch`-based transfers (Mode B), register the app's origin in
   `allowed_origins`; the full contract is docs/API.md §3.2.

2. **Embed the module** and mint URLs server-side:

   ```ts
   import { DokumenQClient } from "./clients/dokumenq.ts";

   const dokumenq = new DokumenQClient({
     baseUrl: DOKUMENQ_BASE_URL, // your secret/env
     secret: DOKUMENQ_APP_SECRET, // your secret store
   });

   // Mode B (browser transfers directly): hand the browser the URL.
   const signed = await dokumenq.authorize({
     method: "put",
     descriptor: { size: bytes.byteLength, mime: "application/pdf" },
     subject: "household:42",
     disposition: "attachment",
   });
   await fetch(signed.url, {
     method: "PUT",
     headers: { "content-type": "application/pdf" },
     body: bytes,
   });

   // Mode A (server-side): the adapter path — put/get/delete over app tokens.
   const doc = await dokumenq.put({ subject: "household:42", descriptor, bytes });
   ```

3. **Reconcile `409`s, do not retry blindly.** PUTs are create-only (§6): a
   `DokumenQError({kind:"conflict"})` after a timeout means a previous attempt
   committed. GET the metadata and compare `sha256` against your declared
   digest; only mint a NEW doc if it truly failed.

## Rules the module already enforces for you

- The app secret never crosses into browser code — only signed URLs do.
- Signed URLs are the credential: minutes-scale TTL (≤ 300 s), method- and
  app-scoped, uniform 404 on every failure (docs/API.md §1.3).
- Never log full byte-path URLs (the query string is a live capability,
  §5.11) and never forward them to third parties.
- Status codes map to the typed union; the human `error` message is unstable.

## Not in the module (by design)

- Authorization: the APP decides who may access what (§2.2) — this module
  only talks to DokumenQ.
- Topology: no registry caching, no ring awareness; `/v1/authorize` is the
  only routing API.

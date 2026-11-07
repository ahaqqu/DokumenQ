# deploy/ — deployment contract reference files

These files are the **shape** of the host configuration (DESIGN.md §7.1/§7.4),
kept in-repo so review sees the full contract. They are NOT wired in from
here: host configuration (systemd, nginx, TLS, sudoers, env paths) goes
through [ahaqqu/vps](https://github.com/ahaqqu/vps) under a new top-level
`dokumenq/` directory — idempotent apply, no manual box edits, same review
discipline as every other host change (DokumenQ AGENTS.md).

| File | Role |
|---|---|
| `systemd/dokumenq.service` | Hardened unit (§7.1 amendment-1 floor: `ProtectSystem=strict`, `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`, `UMask=0077`, `MemoryMax=1G`), dedicated unprivileged `dokumenq` user, graceful SIGTERM drain, `LoadCredential=` secret delivery (§5.9) |
| `nginx/dokumenq.conf` | TLS vhost pinning the §7.4 directive table: streaming on both directions, `X-Forwarded-For $remote_addr` overwrite, query-free logs for `/v1/o/`, `404` for `/v1/internal/` + `/metrics`, no caching |

## Owner manual actions for the first deploy (recorded in the PR body, not executed here)

1. **(VPS, vps-repo PR)** Add the `dokumenq/` service directory in ahaqqu/vps:
   systemd unit from `deploy/systemd/dokumenq.service` (credential source
   files root-owned 0600 under `/etc/dokumenq/secrets/`), nginx vhost from
   `deploy/nginx/dokumenq.conf` (full-443 template shape, cert rendered),
   env file with names + non-secret values only (§7.3).
2. **(VPS)** Provision DNS `dokumenq` in Cloudflare **DNS-only** + certbot
   renewal for `dokumenq.ahaqqu.com` via the existing vps automation; update
   `ops/doctor.sh`'s NXDOMAIN check in the same PR (§7.4).
3. **(LAPTOP)** Build the release binary (`cargo build --release`) and ship
   it to the VPS as `/usr/local/bin/dokumenq` through the vps-repo deploy
   flow.
4. **(VPS)** Generate the synthetic-free secret files (signing key ≥ 32
   bytes, previous-epoch optional, subject-tag key, admin token) as root
   0600 — values never enter any repo, chat, or `.env` (§5.9).
5. **(VPS)** Register the first app via the admin listener
   (`POST /v1/internal/admin/apps`) — loopback only; record the app_id and
   hand the secret to the consuming app's secret store.
6. **(VPS, M2)** Provision the restic/R2 archival target for
   `{data_root}/snapshots/` + the data root (§5.6); until then the nightly
   archival loop logs `unconfigured` and snapshots stay local.

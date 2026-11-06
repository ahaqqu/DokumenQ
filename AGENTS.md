# Agent Instructions

- When chatting, always start by "Ryōkai Mas-sama"
- `docs/DESIGN.md` is the architecture source of truth — implementation PRs
  reference the sections they implement (§-links).
- **Secrets discipline (§5.9, owner-decreed §9 Q8):** signing secrets, app
  credentials and admin/cluster tokens NEVER enter any repo, chat, or test
  fixture. They exist only as root-owned 0600 **source** files deployed via
  ahaqqu/vps automation and delivered to the service through systemd
  `LoadCredential=` (`$CREDENTIALS_DIRECTORY`, §5.9/§5.12); they never live
  inside the data root, so a migration rsync or a restic snapshot can never
  carry them. A non-root service cannot read root-owned 0600 files directly —
  do not "fix" that by running the service as root. Never read or display
  `.env` files or secret files. Test fixtures are synthetic only.
- Rust service: `cargo fmt`, `cargo clippy -D warnings`, and `cargo test`
  must pass before any PR. Keep the HTTP/streaming layer thin
  (web-standard streams) so a runtime exit stays a port, not a rewrite.
- Never commit or push directly to `main` — PRs only; review + CI before merge.
- When a work unit is orchestrated by the manager, follow `/home/ahaqqu/Projects/RumaQ/.agents/skills/manager/SKILL.md` ([ahaqqu/RumaQ manager skill](https://github.com/ahaqqu/RumaQ/blob/main/.agents/skills/manager/SKILL.md)); this file wins on repo-specific rules.
- Host configuration (nginx, systemd units, TLS, sudoers) goes through
  [ahaqqu/vps](https://github.com/ahaqqu/vps) under `dokumenq/` — never edit
  the box directly or add a second apply path.
- The manifest DB (SQLite) and the object store are state, not code: never
  hand-edit state dirs; operational fixes go through runbooks.
- The audit log (§5.5) is append-only: no PR may add a path that mutates or
  deletes audit rows.
- Every signed-URL or auth change requires the §5 security-invariants
  checklist in the PR body.

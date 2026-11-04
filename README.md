# DokumenQ

DokumenQ is a standalone, self-hosted file/attachment service for the owner's apps: apps
authorize, DokumenQ serves. Calling apps keep their own users and access rules and mint
short-lived signed URLs; clients transfer bytes directly to/from DokumenQ (no app-side proxy
hop). Generic and multi-app (RumaQ's document vault is the first consumer), private-by-default,
content-addressed storage on plain files + a SQLite manifest, so the data root is
rsync-portable across VPS nodes. Charter and requirements: ahaqqu/RumaQ#391 — architecture in
[docs/DESIGN.md](docs/DESIGN.md).

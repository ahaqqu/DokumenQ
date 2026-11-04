//! DokumenQ — standalone self-hosted document/attachment service.
//!
//! "Apps authorize, DokumenQ serves" (DESIGN.md §2.2). `docs/DESIGN.md` is the
//! source of truth; module docs cite its §-numbers.

mod byte_endpoints;
mod canonical;
pub mod config;
pub mod error;
pub mod http;
pub mod manifest;
pub mod signing;
pub mod sniff;
pub mod storage;
pub mod util;

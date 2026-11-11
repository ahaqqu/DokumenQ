//! DokumenQ — standalone self-hosted document/attachment service.
//!
//! "Apps authorize, DokumenQ serves" (DESIGN.md §2.2). `docs/DESIGN.md` is the
//! source of truth; module docs cite its §-numbers.

mod admin_endpoints;
mod app_auth;
mod audit;
mod authorize;
mod byte_contract;
mod byte_endpoints;
mod canonical;
pub mod client_ip;
pub mod config;
pub mod cors;
mod documents;
pub mod error;
pub mod http;
pub mod manifest;
pub mod metrics;
pub mod rate_limit;
pub mod signing;
pub mod sniff;
pub mod storage;
mod upload;
pub mod util;

pub mod archive;
pub mod backup;

//! Backdit: Encrypted, tokenless peer-to-peer offsite backup storage daemon.
//!
//! This is the library crate that exposes public modules for the binary and tests.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
// Allow large error types - the redb transaction errors are ~160 bytes but
// the performance impact is minimal for this project.
#![allow(clippy::result_large_err)]
#![allow(clippy::type_complexity)]

pub mod account;
pub mod api;
pub mod autostart;
pub mod bandwidth;
pub mod common;
pub mod config;
pub mod controller;
pub mod device;
pub mod gc;
pub mod identity;
pub mod init;
pub mod metadata;
pub mod metrics;
pub mod network;
pub mod packs;
pub mod paths;
pub mod recovery;
pub(crate) mod repair_runtime;
pub mod security;
pub mod sentinel;
mod signatures;
pub mod storage;
#[cfg(target_os = "windows")]
pub mod tray;
pub mod vault;

pub mod runtime_config;
pub mod workers;

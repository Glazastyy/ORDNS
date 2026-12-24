//! Deterministic core of ORDNS (the paper's ORNS v0.1 experimental profile).
//!
//! This crate is compiled twice: natively, and (without the `host` feature)
//! into the zkVM guest that proves [`relation`]. Keeping one implementation
//! means the statement proved and the statement checked cannot drift apart.
#![forbid(unsafe_code)]

#[macro_use]
pub mod cbor;
pub mod error;
#[macro_use]
pub mod hash;
pub mod name;
#[cfg(feature = "host")]
pub mod rdata;
pub mod relation;
pub mod smt;
pub mod tvoprf;
pub mod types;

#[cfg(feature = "host")]
pub mod batch;
#[cfg(feature = "host")]
pub mod content;
#[cfg(feature = "host")]
pub mod dkg;
#[cfg(feature = "host")]
pub mod hierarchy;
#[cfg(feature = "host")]
pub mod log;
#[cfg(feature = "host")]
pub mod manifest;
#[cfg(feature = "host")]
pub mod publish;
#[cfg(feature = "host")]
pub mod record;
#[cfg(feature = "host")]
pub mod trie;

pub use error::{Error, Result};
pub use hash::Hash;

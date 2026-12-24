//! ORDNS network node and client.
//!
//! [`state`] and [`consensus`] are pure and deterministic; everything that
//! touches clocks, disks or sockets is layered on top of them.
#![forbid(unsafe_code)]

pub mod bridge;
pub mod cache;
pub mod ceremony;
pub mod client;
pub mod config;
pub mod consensus;
pub mod devnet;
pub mod domain;
pub mod doors;
pub mod import;
pub mod msg;
pub mod net;
pub mod node;
pub mod pir;
pub mod ports;
pub mod resolver;
pub mod roles;
pub mod secret;
pub mod setup;
pub mod state;
pub mod store;
pub mod stub;
pub mod tokens;
pub mod tsig;
pub mod zone;
pub mod zones;

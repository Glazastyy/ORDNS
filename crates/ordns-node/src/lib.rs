//! ORDNS network node and client.
//!
//! [`state`] and [`consensus`] are pure and deterministic; everything that
//! touches clocks, disks or sockets is layered on top of them.
#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod consensus;
pub mod devnet;
pub mod msg;
pub mod net;
pub mod node;
pub mod pir;
pub mod roles;
pub mod state;
pub mod store;
pub mod stub;
pub mod zone;

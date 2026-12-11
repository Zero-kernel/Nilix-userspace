//! Shared core library for Nilix hybrid userspace services and tools.
//!
//! Zero external crate dependencies: builds cleanly on both host Linux (`gnu`)
//! and Nilix target (`x86_64-unknown-linux-musl`, static or dynamic `ET_DYN`).

pub mod json;
pub mod protocol;
pub mod sys;
pub mod unit;

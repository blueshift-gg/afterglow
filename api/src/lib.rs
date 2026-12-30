//! afterglow-api: the read-only API of one Afterglow network. See
//! [`openapi`] for what it serves and where the data comes from.

pub mod chain;
pub mod config;
pub mod decode;
pub mod http;
pub mod indexer;
pub mod keys;
pub mod locked;
pub mod openapi;
pub mod pg;
pub mod store;
pub mod stream;

#[cfg(test)]
pub mod testutil;

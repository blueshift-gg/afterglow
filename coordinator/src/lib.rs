//! `afterglow-coordinator`: collects validators' Falcon-signed checkpoint
//! attestations, checks them against the registered Falcon keys and the
//! epoch stake set, and keeps candidates for 448 slots; with a payer
//! configured, finalizes them onchain, closes superseded quorums and submits
//! registrations and key actions for validators. In-memory and best effort.

pub mod chain;
pub mod config;
#[cfg(any(test, feature = "mock"))]
pub mod fake;
pub mod finalizer;
pub mod http;
pub mod ingest;
pub mod metrics;
pub mod openapi;
pub mod proxy;
pub mod purger;
pub mod ratelimit;
pub mod state;
pub mod stream;
pub mod submit;
#[cfg(test)]
mod tests;
pub mod tx;
pub mod verify;

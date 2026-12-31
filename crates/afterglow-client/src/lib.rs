//! Everything program-specific the Blueshift sidecar needs to talk to
//! `afterglow`: instruction builders, registration/rotation signing, batch
//! planning and TXv1 encoding.

pub mod falcon_key;
pub mod ix;
pub mod quorum;
pub mod registration;
pub mod tx;

#[cfg(test)]
mod tests;

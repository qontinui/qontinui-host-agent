//! Host capacity and load collection for the Qontinui host agent.
//!
//! This crate will read a machine's capacity (CPU cores, memory, swap, disk and
//! disk class) and its load and pressure, for reporting to coord's `computers`
//! model. It is a placeholder for now: the collector itself lands in a later
//! change.

/// The crate's own version, as built.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_is_the_workspace_version() {
        assert_eq!(VERSION, "0.1.0");
    }
}

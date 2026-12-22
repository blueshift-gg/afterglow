//! Load generator for the Afterglow aggregator: simulates a cluster of
//! validators that each sign every slot and submit through the real plugin
//! `Sender`, and measures whether the aggregator keeps up.

pub mod ids;
pub mod mockrpc;
pub mod prom;
pub mod run;
pub mod stats;

/// An aggregator config pointing at the loadgen's mock RPC.
pub fn aggregator_toml(
    genesis: &[u8; 32],
    rpc_url: &str,
    listen_addr: &str,
    database_url: &str,
    bundles_dir: &str,
) -> String {
    let q = |s: &str| serde_json::to_string(s).expect("string serializes");
    format!(
        "# Written by afterglow-loadgen; other keys take their defaults.\n\
         listen_addr = {}\n\
         database_url = {}\n\
         genesis_hash = {}\n\
         rpc_url = {}\n\n\
         [object_store]\n\
         kind = \"local\"\n\
         path = {}\n",
        q(listen_addr),
        q(database_url),
        q(&bs58::encode(genesis).into_string()),
        q(rpc_url),
        q(bundles_dir),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use afterglow_aggregator::config::{Config, ObjectStoreConfig};

    #[test]
    fn written_config_loads_in_the_aggregator() {
        let dir = std::env::temp_dir().join(format!("loadgen-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("aggregator.toml");
        let g = ids::genesis_hash(1);
        let text = aggregator_toml(
            &g,
            "http://127.0.0.1:18899",
            "127.0.0.1:18080",
            "postgres://afterglow@localhost:54329/postgres",
            "/tmp/b \"x\"",
        );
        std::fs::write(&path, text).unwrap();
        let c = Config::load(&path).unwrap();
        c.validate().unwrap();
        assert_eq!(c.genesis_hash, g);
        assert_eq!(c.rpc_url, "http://127.0.0.1:18899");
        assert_eq!(c.listen_addr, "127.0.0.1:18080");
        assert_eq!(
            c.object_store,
            ObjectStoreConfig::Local {
                path: "/tmp/b \"x\"".into()
            }
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn example_config_matches_seed_1() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/loadgen-aggregator.toml");
        let c = Config::load(&path).unwrap();
        c.validate().unwrap();
        assert_eq!(c.genesis_hash, ids::genesis_hash(1));
        assert_eq!(c.rpc_url, "http://127.0.0.1:18899");
        assert_eq!(c.listen_addr, "127.0.0.1:18080");
    }
}

//! Test fixture for the Agave v4.5.0-rc.1 solana-local-cluster crate.
use solana_core::validator::ValidatorConfig;
use solana_feature_gate_interface::{Feature, create_account};
use solana_keypair::write_keypair_file;
use solana_local_cluster::{
    integration_tests::ValidatorKeys,
    local_cluster::{ClusterConfig, LocalCluster},
    validator_configs::make_identical_validator_configs,
};
use solana_native_token::LAMPORTS_PER_SOL;
use solana_net_utils::SocketAddrSpace;
use solana_program_binaries::bpf_loader_program_account;
use solana_rent::Rent;
use solana_signer::Signer;
use std::{env, fs, path::PathBuf, thread, time::Duration};

fn main() {
    agave_logger::setup_with_default("warn,agave_votor=info,solana_runtime::bank=info");
    let dir = PathBuf::from(env::var_os("FARF_DIR").unwrap());
    let mut validator = ValidatorConfig::default_for_test();
    validator.wait_for_supermajority = Some(0);
    validator.rpc_config.enable_rpc_transaction_history = true;
    let mut config = ClusterConfig {
        validator_configs: make_identical_validator_configs(&validator, 4),
        validator_keys: Some((0..4).map(|_| (ValidatorKeys::new(), true)).collect()),
        node_stakes: vec![10_000 * LAMPORTS_PER_SOL; 4],
        slots_per_epoch: 512,
        stakers_slot_offset: 512,
        ..ClusterConfig::default()
    };
    if env::var_os("NONVOTING").is_some() {
        config.validator_configs[3].voting_disabled = true;
    }
    let identities: Vec<_> = config
        .validator_keys
        .as_ref()
        .unwrap()
        .iter()
        .map(|(keys, _)| keys.node_keypair.pubkey())
        .collect();
    // LocalCluster starts with free rent. Activate the standard rent
    // feature at the first epoch boundary before creating any PDAs.
    config.additional_accounts.push((
        agave_feature_set::set_lamports_per_byte_to_6960::id(),
        create_account(&Feature::default(), LAMPORTS_PER_SOL),
    ));
    for (id, path) in [
        (
            "Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ",
            env::args().nth(1).unwrap(),
        ),
        (
            "Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH",
            env::args().nth(2).unwrap(),
        ),
    ] {
        let (key, program) = bpf_loader_program_account(
            &id.parse().unwrap(),
            &fs::read(path).unwrap(),
            &Rent::default(),
        );
        config.additional_accounts.push((key, program.into()));
    }
    let cluster = LocalCluster::new(&mut config, SocketAddrSpace::Unspecified);
    write_keypair_file(&cluster.funding_keypair, dir.join("payer.json")).unwrap();
    let mut nodes = String::new();
    for (i, id) in identities.iter().enumerate() {
        let v = &cluster.validators[id];
        let info = &v.info;
        let vote = &info.voting_keypair;
        write_keypair_file(vote.as_ref(), dir.join(format!("vote-{i}.json"))).unwrap();
        let rpc = info.contact_info.rpc().unwrap();
        nodes.push_str(&format!(
            "{id} {} http://{rpc}\n",
            vote.pubkey()
        ));
    }
    fs::write(dir.join("nodes.tmp"), nodes).unwrap();
    fs::rename(dir.join("nodes.tmp"), dir.join("nodes")).unwrap();
    while !dir.join("stop").exists() {
        thread::sleep(Duration::from_secs(1));
    }
}

//! `init`: a working setup in one directory, from questions on a terminal or
//! from flags alone. It asks the operator's node which network it is on,
//! makes the Falcon key, writes the config, and registers the key if given
//! the voter's keypair. Everything is checked before anything is written, and
//! nothing that exists is ever overwritten.

use std::io::{BufRead, IsTerminal, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use afterglow_client::falcon_key::key_name;
use afterglow_client::registration::sign_register;
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use solana_pubkey::Pubkey;

use crate::commands::{
    fetch_genesis_hash, find_falcon_key, new_key, post_json, read_keypair, redact_url, rpc_call,
};
use crate::config::{default_metrics_bind, Client, Config};
use crate::signer::FalconKeypair;

/// The networks Blueshift runs a coordinator for, and their genesis hashes.
const NETWORKS: [(&str, &str); 4] = [
    ("mainnet", "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"),
    ("testnet", "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"),
    ("devnet", "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
    ("edgenet", "AE5oKD8UMTERYvmqBFaUepp6YFXUHzaeZfsxm4swKqFC"),
];
const DEFAULT_RPC: &str = "http://127.0.0.1:8899";
const VOTE_PROGRAM: &str = "Vote111111111111111111111111111111111111111";

#[derive(clap::Args, Debug, Clone)]
pub struct InitArgs {
    /// Where to put the config, the key and the sidecar's records. Created
    /// if missing.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// JSON-RPC URL of your own validator: what it calls finalized is what
    /// gets signed [default: http://127.0.0.1:8899].
    #[arg(long)]
    pub rpc: Option<String>,
    /// mainnet, testnet, devnet or edgenet. Only needed while the node is
    /// down: otherwise it says which one it is on.
    #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(NETWORKS.map(|n| n.0)))]
    pub network: Option<String>,
    /// Your vote account.
    #[arg(long)]
    pub vote: Option<Pubkey>,
    /// Coordinator URL [default: Blueshift's for the network].
    #[arg(long)]
    pub coordinator: Option<String>,
    /// Use this Falcon key file instead of making a new one.
    #[arg(long)]
    pub falcon: Option<PathBuf>,
    /// The vote account's authorized-voter keypair file: registers the key
    /// now. It is only read, to sign the registration.
    #[arg(long)]
    pub voter: Option<PathBuf>,
    /// Address for /health and /metrics.
    #[arg(long, default_value_t = default_metrics_bind())]
    pub metrics_bind: SocketAddr,
    /// Ask nothing: take the flags and defaults, and fail if something
    /// required is missing. Implied when stdin is not a terminal.
    #[arg(long, short)]
    pub yes: bool,
    /// Print the result as one JSON object on stdout. Implies --yes.
    #[arg(long)]
    pub json: bool,
}

/// What `init` did. `--json` prints it.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Done {
    pub config: PathBuf,
    pub falcon_key: PathBuf,
    /// The key's name, as `status` prints it.
    pub key_name: String,
    /// `None` on a network Blueshift runs no coordinator for.
    pub network: Option<&'static str>,
    pub coordinator: String,
    pub vote: String,
    /// Whether this key is the one registered onchain for the vote.
    pub registered: bool,
    /// Why registering did not finish, if it was asked for and did not.
    pub registration_error: Option<String>,
}

/// Asks one question: `(question, default)` to the answer, or the default if
/// it was left empty ("" if there is none).
pub type Ask<'a> = &'a mut dyn FnMut(&str, Option<&str>) -> Result<String>;

/// `init` as the command runs it.
pub async fn run(a: InitArgs, client: Client) -> Result<()> {
    let json = a.json;
    let done = if a.yes || a.json || !std::io::stdin().is_terminal() {
        init(a, client, None).await?
    } else {
        init(a, client, Some(&mut ask_terminal)).await?
    };
    if json {
        println!("{}", serde_json::to_string(&done)?);
    } else {
        print!("{}", next_steps(&done, client));
    }
    if let Some(e) = &done.registration_error {
        bail!("the setup was written, but the key is not registered: {e}");
    }
    Ok(())
}

fn ask_terminal(question: &str, default: Option<&str>) -> Result<String> {
    let mut err = std::io::stderr();
    match default {
        Some(d) => write!(err, "{question} [{d}]: ")?,
        None => write!(err, "{question}: ")?,
    }
    err.flush()?;
    let mut line = String::new();
    // End of input would otherwise be an empty answer, forever.
    ensure!(
        std::io::stdin().lock().read_line(&mut line)? > 0,
        "stopped: nothing was written"
    );
    let line = line.trim();
    Ok(if line.is_empty() {
        default.unwrap_or_default().into()
    } else {
        line.into()
    })
}

/// Sets up `a.dir`. With `ask`, what the flags leave out is asked for;
/// without, it is taken from the defaults or refused.
pub async fn init(a: InitArgs, client: Client, mut ask: Option<Ask<'_>>) -> Result<Done> {
    let config_path = a.dir.join(format!("{}.toml", client.name()));
    ensure!(
        !config_path.exists(),
        "{} exists: this directory is set up already (edit it, or use another --dir)",
        config_path.display()
    );

    // The node, and the network it is on.
    let rpc = match (&a.rpc, &mut ask) {
        (Some(r), _) => r.clone(),
        (None, Some(ask)) => ask("Your validator's own RPC URL", Some(DEFAULT_RPC))?,
        (None, None) => DEFAULT_RPC.into(),
    };
    own_node(&rpc)?;
    let node = fetch_genesis_hash(&rpc).await;
    let up = node.is_ok();
    let (network, genesis) = match node {
        Ok(g) => {
            let genesis = bs58::encode(g).into_string();
            let on = NETWORKS.into_iter().find(|n| n.1 == genesis);
            if let Some(want) = &a.network {
                ensure!(
                    on.is_some_and(|n| n.0 == want),
                    "--network is {want}, but the node at {} is on {}",
                    redact_url(&rpc),
                    on.map_or(genesis.as_str(), |n| n.0)
                );
            }
            (on.map(|n| n.0), genesis)
        }
        Err(e) => {
            let name = match (&a.network, &mut ask) {
                (Some(n), _) => n.clone(),
                (None, Some(ask)) => {
                    eprintln!("Your node did not answer ({e:#}).");
                    until(ask, "Network: mainnet, testnet, devnet or edgenet", |s| {
                        NETWORKS
                            .iter()
                            .any(|n| n.0 == s)
                            .then(|| s.to_string())
                            .context("not one of them")
                    })?
                }
                (None, None) => {
                    bail!("the node did not answer ({e:#}): start it, or set --network")
                }
            };
            let n = NETWORKS
                .into_iter()
                .find(|n| n.0 == name)
                .with_context(|| format!("unknown network {name}"))?;
            (Some(n.0), n.1.to_string())
        }
    };
    if up {
        eprintln!("Network: {} (from your node)", network.unwrap_or(&genesis));
    } else {
        eprintln!("The node is down, so the vote account and key were not checked against it.");
    }
    let coordinator = match (&a.coordinator, network) {
        (Some(c), _) => c.clone(),
        (None, Some(n)) => format!("https://{n}.afterglow.blueshift.gg"),
        (None, None) => bail!("no known coordinator for genesis hash {genesis}: set --coordinator"),
    };

    // The vote account, and the key it has already, if any.
    let vote = match (a.vote, &mut ask) {
        (Some(v), _) => v,
        (None, Some(ask)) => until(ask, "Your vote account", |s| {
            s.parse::<Pubkey>()
                .map_err(|_| anyhow::anyhow!("not an account address"))
        })?,
        (None, None) => bail!("set --vote to your vote account"),
    };
    let registered = if up {
        is_vote_account(&rpc, &vote).await?;
        find_falcon_key(&rpc, &vote).await?
    } else {
        None
    };
    let existing = match &a.falcon {
        Some(p) => {
            let p = p
                .canonicalize()
                .with_context(|| format!("reading {}", p.display()))?;
            let k = FalconKeypair::load(&p)?;
            Some((p, k))
        }
        None => None,
    };
    let is_registered = match (&registered, &existing) {
        (None, _) => false,
        (Some(st), Some((_, k))) if st.prepared_key == k.prepared()? => true,
        (Some(_), Some(_)) => bail!("another Falcon key than --falcon is registered for {vote}"),
        (Some(_), None) => {
            bail!("{vote} has a Falcon key already: give its file with --falcon")
        }
    };

    let voter = match (&a.voter, &mut ask) {
        (_, _) if is_registered => None,
        (Some(p), _) => Some(read_keypair(p)?),
        (None, Some(ask)) => until(
            ask,
            "Authorized-voter keypair file, to register now (empty: later)",
            |s| match s {
                "" => Ok(None),
                p => read_keypair(Path::new(p)).map(Some),
            },
        )?,
        (None, None) => None,
    };

    if let Some(ask) = &mut ask {
        eprintln!(
            "\nConfig:      {}\nFalcon key:  {}\nCoordinator: {coordinator}\nRegister:    {}\n",
            config_path.display(),
            existing.as_ref().map_or_else(
                || format!("a new one in {}", a.dir.display()),
                |(p, _)| p.display().to_string()
            ),
            match (is_registered, &voter) {
                (true, _) => "done already",
                (_, Some(_)) => "now",
                (_, None) => "later",
            }
        );
        let go = ask("Go ahead?", Some("yes"))?;
        ensure!(
            matches!(go.to_lowercase().as_str(), "y" | "yes"),
            "stopped: nothing was written"
        );
    }

    // Checked as `run` will, before anything is written.
    let mut cfg = Config {
        coordinator: coordinator.clone(),
        vote: vote.to_string(),
        falcon_key: PathBuf::new(),
        genesis_hash: genesis,
        rpc: Some(rpc),
        metrics_bind: a.metrics_bind,
    }
    .validate()?;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&a.dir)
        .with_context(|| format!("creating {}", a.dir.display()))?;
    // Absolute, so `run --config` works from any directory.
    let dir = a.dir.canonicalize()?;
    let config_path = dir.join(format!("{}.toml", client.name()));
    let (falcon_key, key) = match existing {
        Some(k) => k,
        None => {
            let p = new_key(Some(&dir))?;
            let k = FalconKeypair::load(&p)?;
            (p, k)
        }
    };
    cfg.falcon_key = falcon_key.clone();
    write_config(&config_path, &cfg)?;

    let mut done = Done {
        config: config_path,
        falcon_key,
        key_name: key_name(&key.public),
        network,
        coordinator,
        vote: vote.to_string(),
        registered: is_registered,
        registration_error: None,
    };
    if let Some(voter) = voter {
        eprintln!("Registering the key…");
        let reg = sign_register(&voter, vote, &key.public);
        match post_json(&done.coordinator, "/v1/registrations", &reg).await {
            Ok(r) => {
                let r: Value = serde_json::from_str(&r).unwrap_or_default();
                done.registered = r["confirmed"] == true;
                if !done.registered {
                    done.registration_error = Some(format!(
                        "transaction {} was sent but not confirmed; see `check`",
                        r["signature"]
                    ));
                }
            }
            Err(e) => done.registration_error = Some(format!("{e:#}")),
        }
    }
    Ok(done)
}

/// Asks until `parse` takes the answer.
fn until<T>(ask: &mut Ask<'_>, question: &str, parse: impl Fn(&str) -> Result<T>) -> Result<T> {
    loop {
        match parse(&ask(question, None)?) {
            Ok(v) => return Ok(v),
            Err(e) => eprintln!("{e:#}"),
        }
    }
}

/// Refuses the public RPCs: the sidecar signs what this node calls final.
fn own_node(rpc: &str) -> Result<()> {
    let url = reqwest::Url::parse(rpc)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .context("--rpc is not an http(s) URL")?;
    let host = url.host_str().context("--rpc has no host")?;
    ensure!(
        host != "solana.com" && !host.ends_with(".solana.com"),
        "{host} is a public RPC: use your own validator's, since the sidecar signs what it calls final"
    );
    let local = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !local {
        eprintln!(
            "Note: {host} must be your own validator. The sidecar signs what it calls final."
        );
    }
    Ok(())
}

async fn is_vote_account(rpc: &str, vote: &Pubkey) -> Result<()> {
    let params = json!([vote.to_string(), {"encoding": "base64",
        "dataSlice": {"offset": 0, "length": 0}, "commitment": "confirmed"}]);
    let v = rpc_call(rpc, "getAccountInfo", params).await?;
    let owner = v["value"]["owner"].as_str();
    ensure!(owner.is_some(), "{vote} does not exist on this network");
    ensure!(owner == Some(VOTE_PROGRAM), "{vote} is not a vote account");
    Ok(())
}

/// Writes `cfg` to a new file only its owner can read (`rpc` may hold an API
/// key).
fn write_config(path: &Path, cfg: &Config) -> Result<()> {
    let s = |v: &str| toml::Value::String(v.into()).to_string();
    let falcon_key = cfg.falcon_key.to_str().context("the path is not UTF-8")?;
    let text = format!(
        "# Written by `init`. The key's directory also holds the sidecar's slot record:\n\
         # keep them together, and never run two sidecars with one key.\n\
         coordinator = {}\n\
         vote = {}\n\
         falcon_key = {}\n\
         genesis_hash = {}\n\
         # Your own validator: what it calls finalized is what gets signed.\n\
         rpc = {}\n\
         # /health and /metrics.\n\
         metrics_bind = {}\n",
        s(&cfg.coordinator),
        s(&cfg.vote),
        s(falcon_key),
        s(&cfg.genesis_hash),
        s(cfg.rpc.as_deref().unwrap_or_default()),
        s(&cfg.metrics_bind.to_string()),
    );
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

fn next_steps(d: &Done, client: Client) -> String {
    let bin = client.binary();
    let (config, key) = (d.config.display(), d.falcon_key.display());
    let mut s =
        format!("\nReady: {config}\nBack up the Falcon key, and keep it secret: {key}\n\nNext:\n");
    if !d.registered {
        s += &format!(
            "  {bin} register --voter <authorized-voter.json> --vote {} --falcon {key} --coordinator {}\n",
            d.vote, d.coordinator
        );
    }
    s + &format!("  {bin} check --config {config}\n  {bin} run --config {config}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{falcon_key_account, serve};
    use axum::{http::StatusCode, routing::post, Json, Router};
    use solana_keypair::Keypair;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    const TESTNET: &str = NETWORKS[1].1;

    /// A node on `genesis` where `vote` is a vote account, holding the Falcon
    /// key `registered` if given.
    async fn node(genesis: &'static str, vote: Pubkey, registered: Option<Vec<u8>>) -> String {
        let key_address = afterglow_client::ix::falcon_key_address(&vote).to_string();
        let app = Router::new().route(
            "/",
            post(move |Json(call): Json<Value>| {
                let account = call["params"][0].as_str().unwrap_or_default();
                let result = match call["method"].as_str().unwrap() {
                    "getGenesisHash" => json!(genesis),
                    "getAccountInfo" if account == vote.to_string() => {
                        json!({"value": {"owner": VOTE_PROGRAM, "data": ["", "base64"]}})
                    }
                    "getAccountInfo" if account == key_address => json!({"value":
                        registered.as_ref().map(|pk| falcon_key_account(&vote, pk))}),
                    "getAccountInfo" if account == VOTE_PROGRAM => {
                        json!({"value": {"owner": "NativeLoader1111111111111111111111111111111"}})
                    }
                    "getAccountInfo" => json!({"value": null}),
                    m => panic!("{m}"),
                };
                async move { Json(json!({"jsonrpc": "2.0", "id": 1, "result": result})) }
            }),
        );
        serve(app).await
    }

    type Posts = Arc<Mutex<Vec<Value>>>;

    /// A coordinator that answers registrations with `status` and `body`.
    async fn coordinator(status: StatusCode, body: &'static str) -> (String, Posts) {
        let posts = Posts::default();
        let p = posts.clone();
        let app = Router::new().route(
            "/v1/registrations",
            post(move |Json(b): Json<Value>| {
                p.lock().unwrap().push(b);
                async move { (status, body) }
            }),
        );
        (serve(app).await, posts)
    }

    fn args(dir: &Path, rpc: &str, vote: Option<Pubkey>) -> InitArgs {
        InitArgs {
            dir: dir.join("afterglow"),
            rpc: Some(rpc.into()),
            network: None,
            vote,
            coordinator: None,
            falcon: None,
            voter: None,
            metrics_bind: default_metrics_bind(),
            yes: true,
            json: false,
        }
    }

    fn keypair_file(dir: &Path) -> PathBuf {
        let p = dir.join("voter.json");
        let k = Keypair::new().to_bytes().to_vec();
        std::fs::write(&p, serde_json::to_vec(&k).unwrap()).unwrap();
        p
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// The refusal, after which nothing may have been written.
    async fn refused(a: InitArgs) -> String {
        let dir = a.dir.clone();
        let e = init(a, Client::Agave, None).await.unwrap_err();
        assert!(!dir.exists(), "{e:#}");
        format!("{e:#}")
    }

    #[tokio::test]
    async fn flags_alone_set_up_a_directory_once() {
        let tmp = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let rpc = node(TESTNET, vote, None).await;
        let a = args(tmp.path(), &rpc, Some(vote));
        let d = init(a.clone(), Client::Agave, None).await.unwrap();
        assert_eq!(d.network, Some("testnet"));
        assert_eq!(d.coordinator, "https://testnet.afterglow.blueshift.gg");
        assert_eq!((d.registered, &d.registration_error), (false, &None));

        let text = std::fs::read_to_string(&d.config).unwrap();
        let t: toml::Table = text.parse().unwrap();
        assert_eq!(t["coordinator"].as_str(), Some(d.coordinator.as_str()));
        assert_eq!(t["vote"].as_str(), Some(vote.to_string().as_str()));
        assert_eq!(t["genesis_hash"].as_str(), Some(TESTNET));
        assert_eq!(t["rpc"].as_str(), Some(rpc.as_str()));
        assert_eq!(t["falcon_key"].as_str(), d.falcon_key.to_str());
        assert!(d.falcon_key.is_absolute() && d.config.is_absolute());
        let key = FalconKeypair::load(&d.falcon_key).unwrap();
        assert_eq!(key_name(&key.public), d.key_name);
        assert_eq!(
            [mode(&d.config), mode(&d.falcon_key), mode(&a.dir)],
            [0o600, 0o600, 0o700]
        );

        // Again: refused, with everything as it was.
        let e = init(a, Client::Agave, None).await.unwrap_err();
        assert!(e.to_string().contains("set up already"), "{e}");
        assert_eq!(std::fs::read_to_string(&d.config).unwrap(), text);
        assert_eq!(
            std::fs::read_dir(d.config.parent().unwrap())
                .unwrap()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn mistakes_are_refused_before_anything_is_written() {
        let tmp = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let rpc = node(TESTNET, vote, None).await;
        let good = args(tmp.path(), &rpc, Some(vote));
        let cases = [
            (args(tmp.path(), &rpc, None), "set --vote"),
            (
                args(tmp.path(), &rpc, Some(Pubkey::new_unique())),
                "does not exist",
            ),
            (
                args(tmp.path(), &rpc, Some(VOTE_PROGRAM.parse().unwrap())),
                "not a vote account",
            ),
            (
                args(tmp.path(), "https://api.testnet.solana.com", Some(vote)),
                "public RPC",
            ),
            (
                args(tmp.path(), "127.0.0.1:8899", Some(vote)),
                "not an http(s) URL",
            ),
            (
                args(tmp.path(), "http://127.0.0.1:1", Some(vote)),
                "set --network",
            ),
            (
                InitArgs {
                    network: Some("mainnet".into()),
                    ..good.clone()
                },
                "is on testnet",
            ),
            (
                InitArgs {
                    coordinator: Some("localhost:8080".into()),
                    ..good.clone()
                },
                "not an http(s) URL",
            ),
            (
                InitArgs {
                    voter: Some(tmp.path().join("none.json")),
                    ..good.clone()
                },
                "none.json",
            ),
        ];
        for (a, says) in cases {
            let e = refused(a).await;
            assert!(e.contains(says), "{says:?} in {e}");
        }
        // A cluster of one's own needs its own coordinator.
        let own = "11111111111111111111111111111111";
        let a = args(tmp.path(), &node(own, vote, None).await, Some(vote));
        assert!(refused(a.clone()).await.contains("set --coordinator"));
        let a = InitArgs {
            coordinator: Some("http://c".into()),
            ..a
        };
        assert_eq!(init(a, Client::Agave, None).await.unwrap().network, None);
    }

    #[tokio::test]
    async fn works_while_the_node_is_down_if_told_the_network() {
        let tmp = tempfile::tempdir().unwrap();
        let a = InitArgs {
            network: Some("devnet".into()),
            ..args(tmp.path(), "http://127.0.0.1:1", Some(Pubkey::new_unique()))
        };
        let d = init(a, Client::Agave, None).await.unwrap();
        assert_eq!(d.network, Some("devnet"));
    }

    /// A vote with a key already: only that key is any use.
    #[tokio::test]
    async fn a_registered_vote_needs_its_own_key() {
        let tmp = tempfile::tempdir().unwrap();
        let (ours, other) = (tmp.path().join("ours.json"), tmp.path().join("other.json"));
        new_key(Some(&ours)).unwrap();
        new_key(Some(&other)).unwrap();
        let pk = FalconKeypair::load(&ours).unwrap().public;
        let vote = Pubkey::new_unique();
        let a = args(tmp.path(), &node(TESTNET, vote, Some(pk)).await, Some(vote));
        assert!(refused(a.clone()).await.contains("--falcon"));
        let wrong = InitArgs {
            falcon: Some(other),
            ..a.clone()
        };
        assert!(refused(wrong).await.contains("another Falcon key"));
        let a = InitArgs {
            falcon: Some(ours.clone()),
            ..a
        };
        let d = init(a, Client::Agave, None).await.unwrap();
        assert!(d.registered);
        assert_eq!(d.falcon_key, ours.canonicalize().unwrap());
    }

    #[tokio::test]
    async fn registers_with_the_voter_and_says_if_it_did_not() {
        let tmp = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let rpc = node(TESTNET, vote, None).await;
        let voter = keypair_file(tmp.path());
        for (i, (status, body, registered, error)) in [
            (
                StatusCode::ACCEPTED,
                r#"{"signature":"s","confirmed":true}"#,
                true,
                None,
            ),
            (
                StatusCode::ACCEPTED,
                r#"{"signature":"s","confirmed":false}"#,
                false,
                Some("not confirmed"),
            ),
            (
                StatusCode::NOT_FOUND,
                r#"{"code":"NotStaked"}"#,
                false,
                Some("NotStaked"),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let (url, posts) = coordinator(status, body).await;
            let a = InitArgs {
                dir: tmp.path().join(i.to_string()),
                coordinator: Some(url),
                voter: Some(voter.clone()),
                ..args(tmp.path(), &rpc, Some(vote))
            };
            let d = init(a, Client::Agave, None).await.unwrap();
            assert_eq!(d.registered, registered);
            assert_eq!(d.registration_error.is_some(), error.is_some());
            if let (Some(e), Some(says)) = (&d.registration_error, error) {
                assert!(e.contains(says), "{e}");
            }
            assert!(d.config.exists());
            let posts = posts.lock().unwrap();
            assert_eq!(posts.len(), 1);
            assert_eq!(posts[0]["vote"], vote.to_string());
        }
    }

    #[tokio::test]
    async fn asks_for_what_the_flags_leave_out() {
        let tmp = tempfile::tempdir().unwrap();
        let vote = Pubkey::new_unique();
        let rpc = node(TESTNET, vote, None).await;
        let a = InitArgs {
            rpc: None,
            ..args(tmp.path(), "", None)
        };
        for go in ["no", "y"] {
            let mut answers = vec![
                ("RPC URL", rpc.clone()),
                ("vote account", "nonsense".into()),
                ("vote account", vote.to_string()),
                ("voter keypair", "/no/such/file".into()),
                ("voter keypair", String::new()),
                ("Go ahead", go.into()),
            ]
            .into_iter();
            let mut ask = |q: &str, _: Option<&str>| {
                let (about, answer) = answers.next().unwrap();
                assert!(q.replace('-', " ").contains(about), "{q}");
                Ok(answer)
            };
            let r = init(a.clone(), Client::Agave, Some(&mut ask)).await;
            assert_eq!(r.is_ok(), go == "y", "{r:?}");
            assert_eq!(a.dir.exists(), go == "y");
        }
    }
}

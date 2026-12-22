use afterglow_core::{
    api::{PATH_REGISTRATIONS, RegistrationRequest},
    crypto::AttestationSigner,
    keyfile,
    registration::Registration,
    token::ApiToken,
};
use assert_cmd::Command;
use solana_keypair::Keypair;
use solana_offchain_message::OffchainMessage;
use solana_signer::Signer;
use std::os::unix::fs::PermissionsExt;

fn cli() -> Command {
    Command::cargo_bin("afterglow").unwrap()
}

#[test]
fn keygen_creates_0600_file() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("k.key");
    let out = cli()
        .args(["keygen", "--out"])
        .arg(&p)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let seed = keyfile::load(&p).unwrap();
    let expected = base64_std(&AttestationSigner::from_seed(seed).public_key());
    assert_eq!(String::from_utf8(out).unwrap().trim(), expected);
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn setup() -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("k.key");
    let seed = keyfile::generate(&p).unwrap();
    (d, p, AttestationSigner::from_seed(seed).public_key())
}

fn message_for(
    pk: &[u8],
    api_token_sha256: [u8; 32],
    identity: &Keypair,
    genesis: [u8; 32],
    ts: u64,
) -> String {
    Registration {
        genesis_hash: genesis,
        identity: identity.pubkey().to_bytes(),
        mldsa44_public_key: pk.to_vec(),
        api_token_sha256,
        timestamp: ts,
    }
    .to_message()
}

#[test]
fn registration_message_matches_core() {
    let (_d, p, pk) = setup();
    let id = Keypair::new();
    let out = cli()
        .args(["registration-message", "--key"])
        .arg(&p)
        .args([
            "--identity",
            &id.pubkey().to_string(),
            "--genesis",
            &bs58::encode([7u8; 32]).into_string(),
            "--timestamp",
            "1766400000",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let token_sha = ApiToken::from_seed(&keyfile::load(&p).unwrap()).sha256();
    let expected = message_for(&pk, token_sha, &id, [7; 32], 1766400000);
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains(&format!(
            "\napi-token-sha256: {}\n",
            token_sha
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )));
    assert_eq!(out, expected);
}

fn sign(id: &Keypair, msg: &str) -> String {
    let om = OffchainMessage::new(0, msg.as_bytes()).unwrap();
    bs58::encode(om.sign(id).unwrap().as_ref()).into_string()
}

#[test]
fn register_rejects_bad_signature_without_network() {
    let (d, p, pk) = setup();
    let id = Keypair::new();
    let msg = message_for(&pk, [0; 32], &id, [7; 32], 1);
    let mf = d.path().join("m.txt");
    std::fs::write(&mf, &msg).unwrap();
    let other = Keypair::new();
    let mut server = mockito::Server::new();
    let m = server.mock("POST", PATH_REGISTRATIONS).expect(0).create();
    cli()
        .args(["register", "--key"])
        .arg(&p)
        .arg("--message-file")
        .arg(&mf)
        .args([
            "--signature",
            &sign(&other, &msg),
            "--aggregator",
            &server.url(),
        ])
        .assert()
        .code(1);
    m.assert();
}

#[test]
fn register_rejects_key_mismatch_without_network() {
    let (d, p, _pk) = setup();
    let id = Keypair::new();
    let msg = message_for(&[1, 2, 3], [0; 32], &id, [7; 32], 1);
    let mf = d.path().join("m.txt");
    std::fs::write(&mf, &msg).unwrap();
    let mut server = mockito::Server::new();
    let m = server.mock("POST", PATH_REGISTRATIONS).expect(0).create();
    cli()
        .args(["register", "--key"])
        .arg(&p)
        .arg("--message-file")
        .arg(&mf)
        .args([
            "--signature",
            &sign(&id, &msg),
            "--aggregator",
            &server.url(),
        ])
        .assert()
        .code(1);
    m.assert();
}

#[test]
fn register_posts_request() {
    let (d, p, pk) = setup();
    let id = Keypair::new();
    let msg = message_for(&pk, [0; 32], &id, [7; 32], 42);
    let mf = d.path().join("m.txt");
    // A trailing newline from an editor is tolerated.
    std::fs::write(&mf, format!("{msg}\n")).unwrap();
    let sig = sign(&id, &msg);
    let req = RegistrationRequest {
        message: msg.clone(),
        identity_signature: bs58::decode(&sig).into_vec().unwrap().try_into().unwrap(),
        mldsa44_public_key: pk,
    };
    let mut server = mockito::Server::new();
    let m = server
        .mock("POST", PATH_REGISTRATIONS)
        .match_body(mockito::Matcher::JsonString(
            serde_json::to_string(&req).unwrap(),
        ))
        .with_status(201)
        .with_body("{\"ok\":true}")
        .expect(1)
        .create();
    let out = cli()
        .args(["register", "--key"])
        .arg(&p)
        .arg("--message-file")
        .arg(&mf)
        .args(["--signature", &sig, "--aggregator", &server.url()])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert!(String::from_utf8(out).unwrap().contains("\"ok\":true"));
    m.assert();
}

#[test]
fn register_non_2xx_exits_1_with_body_on_stderr() {
    let (d, p, pk) = setup();
    let id = Keypair::new();
    let msg = message_for(&pk, [0; 32], &id, [7; 32], 42);
    let mf = d.path().join("m.txt");
    std::fs::write(&mf, &msg).unwrap();
    let mut server = mockito::Server::new();
    let _m = server
        .mock("POST", PATH_REGISTRATIONS)
        .with_status(409)
        .with_body("already registered")
        .create();
    let out = cli()
        .args(["register", "--key"])
        .arg(&p)
        .arg("--message-file")
        .arg(&mf)
        .args([
            "--signature",
            &sign(&id, &msg),
            "--aggregator",
            &server.url(),
        ])
        .assert()
        .code(1)
        .get_output()
        .stderr
        .clone();
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("already registered")
    );
}

/// Fixture produced with:
/// `solana sign-offchain-message -k <id.json> "$(cat solana_cli_message.txt)"` (solana-cli 4.4.1).
#[test]
fn real_solana_cli_signature_verifies() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap();
    let message = read("solana_cli_message.txt");
    let identity =
        afterglow_core::encoding::decode_b58_32(read("solana_cli_identity.txt").trim()).unwrap();
    let sig: [u8; 64] =
        afterglow_core::encoding::decode_b58::<64>(read("solana_cli_signature.txt").trim())
            .unwrap();
    assert!(afterglow_core::registration::verify_identity_signature(
        &message, &identity, &sig
    ));
    let mut tampered = message.clone();
    tampered.push('x');
    assert!(!afterglow_core::registration::verify_identity_signature(
        &tampered, &identity, &sig
    ));
}

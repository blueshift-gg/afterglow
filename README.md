# Afterglow

Afterglow is an Agave geyser plugin that makes a validator sign each finalized
block's `(slot, block_id, bank_hash)` with a post-quantum signature (ML-DSA-44)
and send it to an aggregator. A validator's ML-DSA key is bound to its Solana
identity by a one-time registration signed with the identity key.

Crates: `afterglow-core` (formats and crypto), `afterglow-plugin` (the geyser
plugin, `cdylib`), `afterglow-cli` (the `afterglow` operator tool).

## Build

```
cargo build --release -p afterglow-plugin   # target/release/libafterglow_plugin.so on Linux
cargo build --release -p afterglow-cli      # target/release/afterglow
```

The toolchain is pinned by `rust-toolchain.toml` (rustup installs it). TLS
uses rustls with `aws-lc-rs`, so the build compiles `aws-lc-sys`: a C
toolchain (`cc`) is required, and `cmake` if `aws-lc-sys` falls back to its
CMake build (unusual targets, or `AWS_LC_SYS_CMAKE_BUILDER=1`).

## Operator flow

Register (steps 1-4) before enabling the plugin (step 5): see the 4xx note
under *Requirements and behaviour*.

1. Generate the ML-DSA key file and note the public key it prints:

   ```
   afterglow keygen --out /etc/afterglow/afterglow.key
   ```

2. Build the registration message. It binds the genesis hash, your identity
   and the ML-DSA key (by SHA-256) together. Get the genesis hash from the
   target cluster with `solana genesis-hash --url <CLUSTER_RPC_URL>`:

   ```
   afterglow registration-message --key /etc/afterglow/afterglow.key \
     --identity <IDENTITY_PUBKEY> --genesis <GENESIS_HASH> > registration.txt
   ```

3. Sign it with the validator identity key as a Solana off-chain message
   (version 0, the default). The output is the base58 signature:

   ```
   solana sign-offchain-message -k /path/to/identity.json "$(cat registration.txt)"
   ```

   The message contains newlines, so it is signed as an off-chain message in
   UTF-8 format. A Ledger may require blind signing enabled for this.

4. Register with the aggregator. The CLI checks that the message matches your
   key file and that the signature verifies before sending anything:

   ```
   afterglow register --key /etc/afterglow/afterglow.key \
     --message-file registration.txt --signature <BASE58_SIGNATURE> \
     --aggregator https://aggregator.example.com
   ```

   Exit code 0 on a 2xx response (body printed to stdout); otherwise exit 1
   with the response body on stderr.

5. Add the plugin to the validator. Copy `examples/plugin-config.json`, set
   `libpath`, `aggregator_url`, `key_file`, `genesis_hash` and `identity`, then
   start the validator with:

   ```
   --geyser-plugin-config /path/to/plugin-config.json --rpc-port <PORT>
   ```

## Requirements and behaviour

- **`--rpc-port` is required.** Without it the validator emits no root
  notifications to plugins, so the plugin signs nothing. It logs a warning
  after 60 s of certificates with no roots.
- **ABI.** Geyser plugins are loaded as a Rust `cdylib` with no stable ABI.
  The plugin is built against Agave `v5.0.0-alpha.2`
  (`agave-geyser-plugin-interface =8.0.0`) with rustc 1.99.1 (pinned in
  `rust-toolchain.toml`). It must be built with the same rustc and the same
  interface version as the validator it is loaded into. It has not yet been
  run against a live cluster.
- **Config `identity` must equal the registered identity.** Every batch is
  sent under the config's `identity` and checked against the key registered
  for it; `genesis_hash` must be the same value used at registration.
- **4xx batches are dropped, not retried.** If the aggregator answers a batch
  with a 4xx other than 429 (for example because the identity is not
  registered yet), that batch is discarded and logged. 429, 5xx and transport
  errors are retried with backoff. So register before enabling the plugin.
- **Config limits.** Optional limits are checked on load: `max_tracked_slots`
  must be at least 64; `pair_timeout_ms`, `max_batch`, `flush_interval_ms`,
  `max_queued_attestations` and `event_channel_capacity` must be greater
  than 0.
- **Logging.** Logs go through the validator's logger (prefix `afterglow`).
  A stats summary is logged every 60 s when counters change.
- **Key file.** A raw 32-byte seed, mode `0600`. `keygen` creates it that way
  and refuses to overwrite; the plugin and CLI refuse to load a key file with
  any group or other permission bits.
- **Plugin config `name`.** Optional; Agave's plugin host reads it, the plugin
  ignores it. Unknown keys are otherwise rejected.
- **Certificate slots only.** Only slots for which a certificate is observed
  are signed. Gaps in the finalized slot list are expected. A signed block
  vouches for its ancestors, so consumers should not treat a missing
  attestation for a slot as a missing or invalid block.

## Development

```
cargo test --workspace
```

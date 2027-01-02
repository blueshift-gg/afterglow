# afterglow-agave

The [Afterglow](https://github.com/blueshift-gg/afterglow) sidecar for an Agave
validator. It signs your node's finalized checkpoints with a Falcon-512 key and
posts them to the Afterglow coordinator: post-quantum finality for Solana.

```sh
cargo install --locked afterglow-agave
mkdir afterglow && cd afterglow
afterglow-agave init      # asks for your node's RPC URL and vote account
afterglow-agave check
afterglow-agave run
```

Unix only. Running it as a hardened systemd service, and everything else:
[the repository's README](https://github.com/blueshift-gg/afterglow#install-and-run-systemd).

# afterglow-firedancer

The [Afterglow](https://github.com/blueshift-gg/afterglow) sidecar for a
Firedancer validator. It signs the checkpoints your node has rooted with a
Falcon-512 key and posts them to the Afterglow coordinator: post-quantum
finality for Solana.

```sh
cargo install --locked afterglow-firedancer
```

It reads them through `afterglow-fd-tap`, a small helper that has to be built
against the exact Firedancer commit your validator runs, so this crate alone is
not enough to run it. Set it up from
[the repository](https://github.com/blueshift-gg/afterglow#install-and-run-systemd).

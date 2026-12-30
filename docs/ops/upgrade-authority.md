# Upgrade authority: a proposal

**Status: undecided.** Nothing here has been run.

Today one key, `b1ueHzJnyya1EKZmCD33cSw3L5KZLNp177hJEmUS4oc`, can replace the
Afterglow program (`Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ`) on all four
clusters. Whoever holds it can rewrite every rule, including which checkpoints
count as final. It is also an Ed25519 key, so the attacker Afterglow is meant
to survive could forge it.

## Recommendation

1. **Before anyone relies on mainnet:** move the mainnet authority to a Squads
   multisig with a timelock. Leave the test clusters on `b1ue`.
2. **After the external audit and a soak period** (we suggest 3 months with no
   program change): make the program immutable.

Only the second step removes the quantum weakness. A multisig is still
Ed25519: it protects against a stolen or misused key, not a quantum attacker.

**Do the same for epoch-stakes** (`Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`).
Afterglow takes every validator's stake from it, so whoever can upgrade it can
invent a 60% majority. Freezing only Afterglow leaves that open.

## Options

| | Protects against | Does not protect against | Cost |
|---|---|---|---|
| Single key (today) | nothing | theft, coercion, mistakes, a quantum attacker | none; fastest fixes |
| Squads multisig | one stolen key, one person's mistake | enough members colluding; a quantum attacker | every upgrade needs several signers |
| + timelock | a silent upgrade: operators can see it and stop signing first | the same, but slower | urgent fixes wait out the delay too |
| Immutable | all of the above | bugs: they can never be fixed | a fix means a new program id, and every validator registers again |

## For you to decide

- Multisig members, and the threshold: ____ of ____
- Timelock: ____ (we suggest 48 hours, about two epochs)
- Soak period before freezing: ____
- Who holds the epoch-stakes authority, and does it follow the same path?

## Commands

Check the current authority:

```sh
solana program show Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ -u mainnet-beta
```

Move it to the multisig. Use the Squads **vault** address, not the multisig
account's address; SOL or authority sent to the latter may be unrecoverable. A
vault cannot co-sign this command, so the safety check has to be skipped:
have a second person confirm the address first, and rehearse the whole path,
including one upgrade through Squads, on devnet.

```sh
solana program set-upgrade-authority Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ \
  --upgrade-authority <b1ue.json> --new-upgrade-authority <SQUADS_VAULT> \
  --skip-new-upgrade-authority-signer-check -u mainnet-beta
```

Make it immutable. **This cannot be undone.** While `b1ue` still holds the
authority it is:

```sh
solana program set-upgrade-authority Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ \
  --upgrade-authority <b1ue.json> --final -u mainnet-beta
```

Once Squads holds it, the same change is a proposal in Squads.

Before freezing: the deployed bytes match a reproducible build of the audited
commit, the audit findings are closed, the IDL is published, and epoch-stakes
has been dealt with.

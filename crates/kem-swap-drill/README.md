# kem-swap-drill

How fast can senders stop using a broken KEM suite, under the suites draft's ERC-5564
profile? This drill measures it on a local chain, with every number taken from a run and
written to `bench/results/<date>-kem-swap-drill.json` (at this repository's root) with the
commit, the command, the inputs and a pass flag for every check.

It is an experiment (`experiment/kem-swap-drill`), not a library: it runs the stealth
address wallet of [kem-agi-4-privacy](https://github.com/4w44h9jckz-boop/kem-agi-4-privacy)
(`pqsap-wallet`, a git dependency pinned at `bee85d7`) and reimplements no suite.

## What it does

On a devnode (the Ethereum execution specification behind JSON-RPC, one block per
transaction), with the ERC-5564 announcer, the ERC-6538 registry and the suite canary
contract the wallet deploys:

| Phase | What happens |
|---|---|
| Setup | 100 receivers register. 90 list a breakable experimental suite first and X-Wing (`0x01`) second; 10 list only the experimental suite. Three posters each post a canary for it. |
| Steady state | Four senders pay all 100 receivers. Each sender takes the first suite in the receiver's list it knows and has not denied: the experimental suite. |
| Break | The attacker claims all three canaries. |
| Detection | After each claim, every sender's wallet reads the canary contract. Once every poster it trusts has a claimed canary, it adds the suite to its deny list (the N-poster rule). |
| Switch | Senders pay the 90 prepared receivers under X-Wing, with no transaction from those receivers and no change to any contract or to the wallet's code. They refuse the 10 unprepared receivers. Each of those registers X-Wing with one transaction and is then paid under it. |
| Harvest | The attacker reads every registry entry ever set and tries every listed key on every announcement through its oracle. |
| Baseline | Without agility, a fixed scheme (ERC-5564's scheme 1, or ERC-8441's 3) has one key type per entry. Leaving it needs a new scheme id, a wallet release and a new entry from every receiver. The drill posts those 100 entries under a stand-in id and counts the transactions. |
| Adding a suite | The drill counts the lines changed by the wallet commit that adds the experimental suite, and by the Lean specification's suite swap. It sorts them into wallet code, contracts, circuits and Lean. |

### The experimental suite and the break

The experimental suite is `0xf3`, a Diffie-Hellman KEM over secp256k1 (wallet feature
`drill`, module `wallet/src/suites/drill_secp256k1.rs`). The suites draft keeps
`0xf0`-`0xfe` for experiments that must not appear on public networks. `0xf0` is the delivery
simulation's, and `0xf1` and `0xf2` are Railgun's, so the drill takes `0xf3`. A
default build of the wallet does not know `0xf3`.

**The break is modelled.** The attacker gets a decapsulation oracle for `0xf3` only
(`src/oracle.rs`). The oracle answers decapsulation queries under `0xf3` for every key
made under it, and refuses every query under any other suite. Behind its interface it
holds the `0xf3` secret keys, handed to it as each key is made. That is the model's
stand-in for "this suite is broken". It is not an attack:

- It is **not a break of X-Wing**. The oracle holds no X-Wing key, refuses every X-Wing
  query (the record counts the refusals), and the attacker reads no X-Wing payment.
- It is **not a break of secp256k1 discrete logarithms**. Such a break would also give
  the attacker spending keys, which the ERC's spending schemes take from secp256k1
  (ERC section 10.8). The drill grants only `0xf3` decapsulation, so it measures what
  the attacker reads, not what it could steal.

## Checks and metrics

The record has a pass flag for each check under `run.checks`, and the metrics under
`metrics`:

| Metric | Expected |
|---|---|
| `blocks_last_canary_claim_to_first_xwing_payment` | 1: nothing has to happen on chain between the last claim and the first X-Wing payment. The devnode mines a block per transaction, so this counts transactions. Wallets that poll the canary contract on a schedule add their polling interval. |
| `seconds_last_canary_claim_to_first_xwing_payment` | wall clock on this machine, including the senders' canary reads |
| `receiver_txs_switch_prepared` / `_unprepared` | 0 / 10 |
| `contract_lines_changed`, `circuit_lines_changed` | 0: the commit adding the suite touches no contract or circuit, and the contracts' code hashes are unchanged during the switch |
| `wallet_lines_adding_suite`, `lean_lines_adding_suite` | from `git show --numstat` of `bee85d7` (wallet) and `75ec0de` (Lean: a fourth toy suite) |
| `payments_under_denied_suite_after_deny` | 0 |
| `payments_attacker_reads` | exactly the payments made under `0xf3` before the deny (100) |
| `baseline_receiver_txs` | 100 |

## Results

The run at `4ad502e` (clean tree, 268 s) is recorded in
[`bench/results/2026-12-03-kem-swap-drill.json`](../../bench/results/2026-12-03-kem-swap-drill.json).
All 17 checks pass.

| Metric | Measured |
|---|---|
| Blocks from the last canary claim to the deny / to the first X-Wing payment | 0 / 1 (0.668 s) |
| Receiver transactions in the switch: 90 prepared / 10 unprepared | 0 / 10 |
| Lines changed to add suite `0xf3`: wallet / contracts / circuits | 126 / 0 / 0 |
| Lines changed to add a suite to the Lean specification (`75ec0de`) | 19 |
| Contract code changed during the switch | no (code hashes as deployed) |
| Payments under `0xf3` after the deny | 0 |
| Payments the attacker reads (all made under `0xf3` before the deny, each linked to its receiver and note) | 100 of 100; X-Wing: 0 of 100 |
| Receiver transactions for the fixed-scheme baseline | 100 |

On this devnode, the 10 re-registrations of the switch used 41.6 M gas, and the baseline's 100
new entries used 456.4 M. The devnode charges EIP-8037 state gas, so these are not
mainnet figures, but the ratio is the one that matters: one entry per unprepared receiver
against one per receiver.

## Running it

The wallet builds FrodoKEM from liboqs 0.16.0 sources. It looks for them at
`/root/deps/liboqs-0.16.0`, or at `LIBOQS_SRC`; its `scripts/fetch-liboqs.sh` fetches them.
The devnode needs the Python environment that the wallet repository's `chain/setup.sh`
makes, at `/root/deps/venv`, or at `DEVNODE_PYTHON`. Then:

```bash
cd crates/kem-swap-drill && cargo run --release
```

- `PQSAP_CHAIN_DIR` overrides where `devnode.py` is found. The default is `chain/` in cargo's checkout of the wallet.
- `PQSAP_REPO` overrides where the drill reads the wallet's git history for the line counts. The default is the same checkout.
- `PQSAP_RUN_SEED` (64 hex digits) fixes the run's accounts and keys. Otherwise they are random and never printed.

`cargo test --release` runs the unit tests for the oracle and the line counts, without a
chain or network.

The crate is its own workspace, not a member of `crates/Cargo.toml`. Its build needs
liboqs sources, and its run needs a Python devnode, both outside this repository, so it
stays out of the workspace's `cargo check` and CI. It uses the workspace's clippy
configuration: `cargo clippy --all-targets -- -D warnings` passes.

## Licence

Upstream [ethereum/kohaku-rs](https://github.com/ethereum/kohaku-rs) is MIT-licensed:
its root `LICENSE` is the MIT licence, and `crates/Cargo.toml` sets `license = "MIT"`
for the workspace (checked at upstream `45006a4`). This fork's `master` (`e2c14ac`) has
no licence file or field. This crate declares `license = "MIT"` to match upstream and
adds no licence file. The wallet it depends on is Apache-2.0.

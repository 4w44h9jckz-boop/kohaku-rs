# kem-swap-drill

How fast can senders stop using a broken KEM suite, under the suites draft's ERC-5564
profile? This drill measures it on a local chain, with every number taken from a run and
written to `bench/results/<date>-kem-swap-drill.json` (at this repository's root) with the
commit, the command, the inputs and a pass flag for every check. Two parameters, the
blocks wallets take to ship the backup suite and the blocks between their canary reads, set
how many payments still go under the broken suite; a sweep over them is written to
`bench/results/<date>-kem-swap-drill-sweep.json`.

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
| Detection | Every sender's wallet reads the canary contract after every block, so after each claim (less often with `--read-interval`). Once every poster it trusts has a claimed canary, it adds the suite to its deny list (the N-poster rule). |
| Switch | Senders pay the 90 prepared receivers under X-Wing, with no transaction from those receivers and no change to any contract or to the wallet's code. They refuse the 10 unprepared receivers. Each of those registers X-Wing with one transaction and is then paid under it. |
| Harvest | The attacker reads every registry entry ever set and tries every listed key on every announcement through its oracle. |
| Baseline | Without agility, a fixed scheme (ERC-5564's scheme 1, or ERC-8441's 3) has one key type per entry. Leaving it needs a new scheme id, a wallet release and a new entry from every receiver. The drill posts those 100 entries under a stand-in id and counts the transactions. |
| Adding a suite | The drill counts the lines changed by the wallet commit that adds the experimental suite, and by the Lean specification's suite swap. It sorts them into wallet code, contracts, circuits and Lean. |

### The experimental suite and the break

The experimental suite is `0xf3`, a Diffie-Hellman KEM over secp256k1 (wallet feature
`drill`, module `wallet/src/suites/drill_secp256k1.rs`). The suites draft keeps
`0xf0`-`0xfe` for experiments that must not appear on public networks. The wallet's
repository uses `0xf1` and `0xf2` for Railgun, so the drill takes `0xf3`. A default
build of the wallet does not know `0xf3`.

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

## Ship delay and canary read interval

In the drill as first recorded, every sender reads the canary contract after every block
and its wallet already knows X-Wing, so the switch starts in the block after the last
claim. Two parameters stretch that timeline (`src/schedule.rs`), and a third says what a
sender does in between:

- `--ship-delay <blocks>` (default 0): the wallets that lack X-Wing ship it this many
  blocks after the last canary claim. These are the four senders' wallets and the 10
  unprepared receivers'. Until then the drill drops X-Wing from the entry a sender's
  wallet pays from, as a wallet that does not know the suite would, and an unprepared
  receiver cannot register it. One value applies to every such wallet, so the drill has
  no spread of release dates across wallets.
- `--read-interval <blocks>` (default 1): sender `s` reads the canary contract after
  every block `b` with `b mod k = floor(s * k / 4)`. With `k = 1` that is every block.
  Otherwise each sender reads once per interval, at offsets spread evenly over it, and
  the wait from the last claim to a sender's read depends on where the claim falls in
  its interval.
- `--until-shipped refuse|pay` (default `refuse`): what a sender does after its read and
  before X-Wing ships. `refuse` is the wallet's own rule. The read puts `0xf3` on the
  deny list, and with no other suite it knows, the wallet refuses to pay. `pay` is a
  wallet that acts on its reads only once X-Wing has shipped, and pays under `0xf3`
  until then. With no ship delay the two are the same run.

After the last claim, the senders go on paying the receivers in turn (receiver `i` by
sender `i mod 4`), one attempt per block as in the steady state, until every receiver
has been paid under X-Wing. A sender pays under the first suite in the entry that its
wallet knows and has not denied. When it refuses, it sends nothing, and the block holds
the receiver's X-Wing registration if the receiver is unprepared and its wallet has
shipped X-Wing. Otherwise the block is empty (the devnode's `evm_mine`). A refusal takes
its block as a payment would, so one sender's refusals do not speed up another's
payments, and the refused payment waits for the receiver's next turn. The payments under
`0xf3` after the last claim are then those each sender made before it acted on the claim.

With the defaults this is the drill as first recorded, block for block. An 18th check
runs only then. It compares the run with `bench/results/2026-12-03-kem-swap-drill.json`
and passes if the 17 checks with their details, the metrics, the line counts, and every
phase's blocks, payments and receiver transactions are the same. It leaves out
wall-clock seconds and gas. It also leaves out the contracts' code hashes. The
registry's code embeds its EIP-712 domain separator, which holds the registry's address,
and that address follows from the run's seed. Each run still checks its hashes against
those at deployment.

### Running a sweep

A comma-separated list for any parameter runs every combination. The drill builds the
setup and steady state once and runs each setting from there, reverting the devnode with
`evm_snapshot` and `evm_revert` so that every setting starts from the same chain, keys
and payments. It writes one record, `bench/results/<date>-kem-swap-drill-sweep.json`. A
sweep needs a fixed seed, which the record keeps under `inputs.seed`. The sweep below ran
as:

```bash
cd crates/kem-swap-drill && cargo run --release -- \
  --seed 0000000000000000000000000000000000000000000000000000000000000107 \
  --ship-delay 0,10,100 --read-interval 1,10,100 --until-shipped refuse,pay
```

`pay` with no ship delay is the `refuse` run, so it is left out, which leaves 15
settings. Each runs the whole drill from the break on, with its own checks (the 17, and
the 18th at the defaults). The record's `table` has a row per setting with:

- `payments`, `payments_under_broken_suite` and `share_under_broken_suite`, over the
  whole run, the 100 steady-state payments included
- `under_broken_suite_after_last_claim` and `share_after_last_claim_under_broken_suite`,
  over the payments made after the last claim
- `payments_attacker_reads`
- `receiver_txs_switch`, for the prepared and the unprepared receivers
- `refused_attempts`, the payment attempts the senders' wallets refused
- `blocks_after_last_claim`, to the backup shipping, to each sender's deny, to the first
  X-Wing payment and to the last receiver paid under X-Wing

A single run records the same fields under `exposure`.

## Checks and metrics

The record has a pass flag for each check under `run.checks`, and the metrics under
`metrics`. The expected values below are those at the defaults:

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

The run at `f681525` with `--profile` (clean tree, 287.4 s) is recorded in
[`bench/results/2026-12-17-kem-swap-drill.json`](../../bench/results/2026-12-17-kem-swap-drill.json).
All 18 checks pass, the 18th finding no difference from the first record. It runs under the wallet
repository's `checklist/experiments/profiles/kohaku-drill.json` (id `0xea1f404b...`), and that
repository's `checklist/experiments/check.py` reads its 200 announcements and 110 registry entries
under the profile as valid, and the baseline's 100 entries, under the stand-in scheme id, as
outside it.

### Sweep over the ship delay and the read interval

The sweep at `bf04163` (clean tree, 3073.9 s, seed `0x00...0107`) is recorded in
[`bench/results/2026-12-16-kem-swap-drill-sweep.json`](../../bench/results/2026-12-16-kem-swap-drill-sweep.json).
Every check passes in all 15 settings, and at the defaults the 18th check finds no
difference from the first record. Payments under `0xf3` include the 100 of the steady
state. In every setting the attacker reads each payment made under `0xf3` and none of the
100 under X-Wing.

| Until shipped | Ship delay | Read interval | Under `0xf3` / all payments | Under `0xf3` after the last claim / payments after it | Attacker reads | Receiver txs, prepared / unprepared | Refused attempts, prepared / unprepared | Blocks from the last claim to the last deny / first X-Wing payment / last receiver paid under X-Wing |
|---|---|---|---|---|---|---|---|---|
| refuse | 0 | 1 | 100 / 200 (50.0%) | 0 / 100 (0.0%) | 100 | 0 / 10 | 0 / 10 | 0 / 1 / 110 |
| refuse | 0 | 10 | 103 / 203 (50.7%) | 3 / 103 (2.9%) | 103 | 0 / 10 | 0 / 10 | 7 / 1 / 113 |
| refuse | 0 | 100 | 153 / 253 (60.5%) | 53 / 153 (34.6%) | 153 | 0 / 10 | 0 / 10 | 90 / 18 / 163 |
| refuse | 10 | 1 | 100 / 200 (50.0%) | 0 / 100 (0.0%) | 100 | 0 / 10 | 10 / 10 | 0 / 11 / 120 |
| refuse | 10 | 10 | 103 / 203 (50.7%) | 3 / 103 (2.9%) | 103 | 0 / 10 | 7 / 10 | 7 / 11 / 120 |
| refuse | 10 | 100 | 153 / 253 (60.5%) | 53 / 153 (34.6%) | 153 | 0 / 10 | 0 / 10 | 90 / 18 / 163 |
| refuse | 100 | 1 | 100 / 200 (50.0%) | 0 / 100 (0.0%) | 100 | 0 / 10 | 90 / 20 | 0 / 101 / 210 |
| refuse | 100 | 10 | 103 / 203 (50.7%) | 3 / 103 (2.9%) | 103 | 0 / 10 | 87 / 20 | 7 / 101 / 210 |
| refuse | 100 | 100 | 153 / 253 (60.5%) | 53 / 153 (34.6%) | 153 | 0 / 10 | 37 / 20 | 90 / 101 / 210 |
| pay | 10 | 1 | 110 / 210 (52.4%) | 10 / 110 (9.1%) | 110 | 0 / 10 | 0 / 10 | 10 / 11 / 120 |
| pay | 10 | 10 | 114 / 214 (53.3%) | 14 / 114 (12.3%) | 114 | 0 / 10 | 0 / 10 | 17 / 13 / 124 |
| pay | 10 | 100 | 153 / 253 (60.5%) | 53 / 153 (34.6%) | 153 | 0 / 10 | 0 / 10 | 90 / 18 / 163 |
| pay | 100 | 1 | 200 / 300 (66.7%) | 100 / 200 (50.0%) | 200 | 0 / 10 | 0 / 10 | 100 / 101 / 210 |
| pay | 100 | 10 | 203 / 303 (67.0%) | 103 / 203 (50.7%) | 203 | 0 / 10 | 0 / 10 | 107 / 101 / 213 |
| pay | 100 | 100 | 253 / 353 (71.7%) | 153 / 253 (60.5%) | 253 | 0 / 10 | 0 / 10 | 190 / 118 / 263 |

Ship delay and read interval are in blocks.

- under `refuse`, the payments under `0xf3` after the last claim follow the read interval
  alone. They are 0, 3 and 53 for a read every 1, 10 and 100 blocks, at every ship delay.
  A late backup shows up as refused payments and a later switch. With a read every block
  and the backup 100 blocks late, the senders refused 90 attempts to prepared receivers,
  and the last receiver was paid under X-Wing 210 blocks after the last claim, against 110
  with no delay.
- under `pay`, they follow whichever comes later, the backup or the read. With a read every
  block they are 10 and 100 for a backup 10 and 100 blocks late, and with the backup 100
  blocks late and a read every 100 blocks they are 153.
- the receivers send the same transactions in every setting, none from the 90 prepared and
  one each from the 10 unprepared.
- with a read every 100 blocks, the four senders deny 90, 15, 40 and 65 blocks after the
  last claim (under `pay` with the backup 100 blocks late, 190, 115, 140 and 165). They
  read after blocks whose number ends in 00, 25, 50 and 75, and the last claim is in
  block 210. A claim in another block would give other waits.
- the drill attempts one payment per block, so these counts hold at that rate.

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
- `PQSAP_RUN_SEED` (64 hex digits) fixes the run's accounts and keys. Otherwise they are random and never printed. `--seed` does the same and takes precedence. A fixed seed is recorded under `inputs.seed`.
- `--ship-delay`, `--read-interval` and `--until-shipped` set the timeline, and lists of values make a sweep (see [Ship delay and canary read interval](#ship-delay-and-canary-read-interval)).
- `--profile <file>` names the delivery profile the drill runs under, which is `checklist/experiments/profiles/kohaku-drill.json` in a checkout of the wallet's repository. A run of one setting then records the profile's path and id (keccak256 of the RFC 8785 encoding of its `profile` member, computed in `src/produced.rs`) under `profiles`, and every announcement and registry entry on the chain, of any scheme id, under `produced`, each with its phase and the verdict the drill expects. That repository's `checklist/experiments/check.py` reads them under the profile. A sweep does not record them.

The seed fixes the accounts and the receivers' keys. The canary keys and each payment's
encapsulation randomness still come from the operating system. They change bytes and gas
from run to run; the counts and blocks stay the same.

`cargo test --release` runs the unit tests for the oracle, the line counts and the
parameters' schedule, without a chain or network.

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

//! The KEM swap drill (see README.md). On a local chain with the ERC-5564 announcer,
//! the ERC-6538 registry and the suite canary contract: a hundred receivers, a
//! breakable experimental suite (0xf3) and X-Wing (0x01). Steady state, break,
//! detection, switch, harvest and a no-agility baseline, each measured from this run
//! and written to bench/results/<date>-kem-swap-drill.json with a pass flag per check.
//!
//! The break-to-switch timeline takes two parameters (src/schedule.rs): the blocks the
//! wallets take to ship the backup suite after the last claim, and the blocks between a
//! sender's canary reads. The defaults (no delay, a read after every block) are the
//! drill as first recorded. Given several values, the drill builds the steady state
//! once, runs every setting from it, and writes
//! bench/results/<date>-kem-swap-drill-sweep.json.

#![allow(
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    clippy::naive_bytecount
)]

mod lines;
mod oracle;
mod produced;
mod schedule;

use alloy_primitives::{Bytes, FixedBytes, U256};
use alloy_sol_types::{SolCall, SolEvent};
use k256::ProjectivePoint;
use oracle::BreakOracle;
use pqsap_wallet::chain::{self, Account, Rpc, hex0x, keccak, unhex};
use pqsap_wallet::demo::{self, Contracts, Devnode, ETHER, Run};
use pqsap_wallet::kem::sub_seed;
use pqsap_wallet::record;
use pqsap_wallet::spend::Address;
use pqsap_wallet::suite::{Envelope, Note, random_seed};
use pqsap_wallet::suites::{SUITES, by_id, drill_secp256k1::DRILL_SUITE};
use pqsap_wallet::wallet::{MetaAddress, PayError, Receiver, SCHEME_ID, Wallet};
use schedule::{Args, Clock, Params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use zeroize::Zeroize;

/// The surviving suite: X-Wing.
const XWING: u8 = 0x01;
const RECEIVERS: usize = 100;
/// Receivers that list X-Wing second, behind the experimental suite.
const PREPARED: usize = 90;
const POSTERS: usize = 3;
const SENDERS: usize = 4;
const AMOUNT: u128 = ETHER / 1000;
/// A stand-in id for the new fixed scheme the no-agility baseline needs (unassigned,
/// local only): "PQF2".
const REPLACEMENT_SCHEME: u64 = 0x5051_4632;
/// The wallet commit this crate builds (Cargo.toml's `rev`): the one that adds 0xf3.
const ADD_SUITE_COMMIT: &str = "bee85d7c1bbcfd47ded336c72bb116e5abd64e2b";
/// The Lean specification's suite swap: a fourth toy suite (toyC).
const LEAN_SWAP_COMMIT: &str = "75ec0dea56eef1f9e8e41130e8d2aef8b690e421";
/// The record the defaults must reproduce, and the commit it ran at.
const FIRST_RECORD: &str = "bench/results/2026-12-03-kem-swap-drill.json";
const FIRST_RECORD_COMMIT: &str = "4ad502e6121c52a0f0fdd90574bd6837f05e5ea3";
/// How many checks that record has.
const FIRST_RECORD_CHECKS: usize = 17;

/// A key some registry entry listed: its registrant, the key, and the entry's spending keys.
type ListedKey = (Address, Vec<u8>, Vec<(u8, ProjectivePoint)>);

struct Posted {
    id: u64,
    suite: u8,
    poster: Address,
    pk: Vec<u8>,
    ct: Vec<u8>,
}

/// A payment as the drill sent it, kept by block (one transaction per block).
#[derive(Clone)]
struct Paid {
    receiver: usize,
    suite: u8,
    note: Vec<u8>,
    stealth: Address,
}

fn topics(l: &Value) -> Vec<FixedBytes<32>> {
    l["topics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| FixedBytes::<32>::from_slice(&unhex(t.as_str().unwrap())))
        .collect()
}

fn data(l: &Value) -> Vec<u8> {
    unhex(l["data"].as_str().unwrap())
}

/// Every canary posted, read from the chain as the attacker reads it.
fn canaries_posted(rpc: &Rpc, c: &Contracts) -> Vec<Posted> {
    let topic0 = hex0x(demo::CanaryPosted::SIGNATURE_HASH.as_slice());
    rpc.logs(json!({"address": hex0x(&c.canary), "fromBlock": "0x0", "toBlock": "latest", "topics": [topic0]}))
        .iter()
        .map(|l| {
            let ev = demo::CanaryPosted::decode_raw_log(topics(l), &data(l)).unwrap();
            Posted { id: ev.id.to::<u64>(), suite: ev.suite, poster: demo::from_a(&ev.poster), pk: ev.publicKey.to_vec(), ct: ev.ciphertext.to_vec() }
        })
        .collect()
}

/// Every entry ever set under `scheme`, oldest first: (registrant, entry bytes).
fn registry_history(rpc: &Rpc, c: &Contracts, scheme: u64) -> Vec<(Address, Vec<u8>)> {
    let topic0 = hex0x(demo::StealthMetaAddressSet::SIGNATURE_HASH.as_slice());
    let scheme = hex0x(&U256::from(scheme).to_be_bytes::<32>());
    rpc.logs(json!({"address": hex0x(&c.registry), "fromBlock": "0x0", "toBlock": "latest", "topics": [topic0, null, scheme]}))
        .iter()
        .map(|l| {
            let ev = demo::StealthMetaAddressSet::decode_raw_log(topics(l), &data(l)).unwrap();
            (demo::from_a(&ev.registrant), ev.stealthMetaAddress.to_vec())
        })
        .collect()
}

fn entry_under(rpc: &Rpc, c: &Contracts, registrant: &Address, scheme: u64) -> Vec<u8> {
    let call = demo::stealthMetaAddressOfCall {
        registrant: demo::a(registrant),
        schemeId: U256::from(scheme),
    }
    .abi_encode();
    demo::stealthMetaAddressOfCall::abi_decode_returns(&rpc.eth_call(&c.registry, &call).unwrap())
        .unwrap()
        .to_vec()
}

fn code_hashes(rpc: &Rpc, c: &Contracts) -> Vec<String> {
    [c.announcer, c.registry, c.pay, c.canary]
        .iter()
        .map(|a| hex0x(&keccak(&rpc.code(a))))
        .collect()
}

fn listed(meta: &MetaAddress) -> Vec<u8> {
    meta.suites.iter().map(|(id, _)| *id).collect()
}

fn receiver_wallet(r: &Receiver, posters: &[Address]) -> Wallet {
    demo::trusting(
        Wallet {
            receiver: Some(r.clone()),
            ..Wallet::default()
        },
        DRILL_SUITE,
        posters,
    )
}

fn nonces(rpc: &Rpc, accts: &[Account]) -> Vec<u64> {
    accts.iter().map(|a| rpc.nonce(&a.address)).collect()
}

fn delta(before: &[u64], after: &[u64], range: std::ops::Range<usize>) -> u64 {
    range.map(|i| after[i] - before[i]).sum()
}

fn note(i: usize, phase: &str) -> Vec<u8> {
    format!("{phase}/{i}").into_bytes()
}

/// The note of receiver `i`'s `n`-th payment after the break (the first is the
/// drill's original `switch/i`).
fn switch_note(i: usize, n: usize) -> Vec<u8> {
    if n == 0 {
        note(i, "switch")
    } else {
        format!("switch/{i}/{n}").into_bytes()
    }
}

/// Mines an empty block; returns its number.
fn idle(rpc: &Rpc) -> u64 {
    rpc.call("evm_mine", json!([])).expect("evm_mine");
    rpc.block_number()
}

fn ratio(n: usize, d: usize) -> f64 {
    if d == 0 {
        0.0
    } else {
        (n as f64 / d as f64 * 10_000.0).round() / 10_000.0
    }
}

/// `PQSAP_RUN_SEED` if it is 64 hex digits (the seed `demo::run_seed` would use).
fn env_seed() -> Option<[u8; 32]> {
    std::env::var("PQSAP_RUN_SEED")
        .ok()
        .and_then(|s| alloy_primitives::hex::decode(s.trim()).ok())
        .and_then(|b| b.try_into().ok())
}

/// Everything up to the break, which every setting starts from: the chain after the
/// steady state, and the keys, wallets, checks and payments made so far.
struct World {
    node: Devnode,
    rpc: Rpc,
    c: Contracts,
    poster_addrs: Vec<Address>,
    attacker: Account,
    senders: Vec<Account>,
    registrants: Vec<Account>,
    suite_ids: Vec<u8>,
    code_at_deploy: Vec<String>,
    oracle: BreakOracle,
    key_seeds: Vec<[u8; 32]>,
    receivers: Vec<Receiver>,
    sender_wallets: Vec<Wallet>,
    posted: Vec<Posted>,
    nonces_before: Vec<u64>,
    entries_before: Vec<Vec<u8>>,
    checks: Vec<Value>,
    txs: Vec<Value>,
    phases: serde_json::Map<String, Value>,
    ledger: BTreeMap<u64, Paid>,
}

impl World {
    /// Setup and steady state: contracts, 100 receivers (90 list 0xf3 then X-Wing, 10
    /// list 0xf3 only), three canaries for 0xf3, and one payment to every receiver.
    fn steady_state(seed: &[u8; 32]) -> Self {
        let deployer = demo::account(seed, "drill/deployer");
        let posters: Vec<Account> = (0..POSTERS)
            .map(|i| demo::account(seed, &format!("drill/poster/{i}")))
            .collect();
        let attacker = demo::account(seed, "drill/attacker");
        let senders: Vec<Account> = (0..SENDERS)
            .map(|i| demo::account(seed, &format!("drill/sender/{i}")))
            .collect();
        let registrants: Vec<Account> = (0..RECEIVERS)
            .map(|i| demo::account(seed, &format!("drill/receiver/{i}")))
            .collect();
        let fund: Vec<(Address, u128)> = std::iter::once(&deployer)
            .chain(&posters)
            .chain(std::iter::once(&attacker))
            .chain(&senders)
            .chain(&registrants)
            .map(|a| (a.address, 1000 * ETHER))
            .collect();
        let node = Devnode::start(&fund, &[]);
        let rpc = Rpc::new(&node.url);
        let mut run = Run::new("kem-swap-drill: setup and steady state");
        let mut phases = serde_json::Map::new();
        let poster_addrs: Vec<Address> = posters.iter().map(|p| p.address).collect();
        let suite_ids: Vec<u8> = SUITES.iter().map(|s| s.id()).collect();

        // --- Setup: contracts, 100 receivers (90 list 0xf3 then X-Wing, 10 list 0xf3 only),
        // three canaries for 0xf3.
        let mut log = vec![];
        let c = demo::deploy_all(&rpc, &deployer, &mut log);
        run.txs.extend(log);
        let code_at_deploy = code_hashes(&rpc, &c);
        let mut oracle = BreakOracle::new(DRILL_SUITE);
        let key_seeds: Vec<[u8; 32]> = (0..RECEIVERS)
            .map(|i| sub_seed(seed, format!("drill/receiver-keys/{i}").as_bytes()))
            .collect();
        let receivers: Vec<Receiver> = key_seeds
            .iter()
            .enumerate()
            .map(|(i, k)| {
                Receiver::from_seed(
                    k,
                    if i < PREPARED {
                        &[DRILL_SUITE, XWING]
                    } else {
                        &[DRILL_SUITE]
                    },
                )
            })
            .collect();
        for r in &receivers {
            for k in &r.keys {
                oracle.learn(k.id, &k.pk, &k.sk);
            }
        }
        let from = rpc.block_number() + 1;
        let mut gas = 0u128;
        let mut ok = 0;
        for (acct, r) in registrants.iter().zip(&receivers) {
            let m = demo::register(&rpc, &c, acct, &r.meta_address()).unwrap();
            ok += usize::from(m.status);
            gas += m.gas_used;
        }
        let lists: Vec<Vec<u8>> = registrants
            .iter()
            .map(|a| {
                demo::lookup(&rpc, &c, &a.address)
                    .map(|m| listed(&m))
                    .unwrap_or_default()
            })
            .collect();
        let prepared_listed = lists[..PREPARED]
            .iter()
            .filter(|l| **l == [DRILL_SUITE, XWING])
            .count();
        let unprepared_listed = lists[PREPARED..]
            .iter()
            .filter(|l| **l == [DRILL_SUITE])
            .count();
        run.check(
            "setup: 90 receivers list 0xf3 then X-Wing, 10 list 0xf3 only",
            ok == RECEIVERS && prepared_listed == PREPARED && unprepared_listed == RECEIVERS - PREPARED,
            json!({ "registrations_mined": ok, "listing_f3_then_xwing": prepared_listed, "listing_f3_only": unprepared_listed }),
        );
        phases.insert(
            "setup_registrations".into(),
            json!({ "blocks": [from, rpc.block_number()], "receiver_txs": ok, "gas": gas.to_string() }),
        );

        let s3 = by_id(DRILL_SUITE).unwrap();
        for p in &posters {
            let (pk, mut sk) = s3.keygen(&random_seed());
            oracle.learn(DRILL_SUITE, &pk, &sk);
            let (mut ss_kem, ct) = s3.kem_encaps(&pk, &random_seed()).unwrap();
            let call = demo::postCall {
                suite: DRILL_SUITE,
                publicKey: Bytes::from(pk),
                ciphertext: Bytes::from(ct),
                secretHash: FixedBytes::from(keccak(&ss_kem)),
            };
            let m = chain::send(&rpc, p, Some(&c.canary), 0, &call.abi_encode(), 0).unwrap();
            // The poster erases what it holds (ERC section 8): only a break recovers ss_kem.
            sk.zeroize();
            ss_kem.zeroize();
            run.tx(&format!("post canary for 0x{DRILL_SUITE:02x}"), &m);
        }
        let posted = canaries_posted(&rpc, &c);
        run.check(
            "setup: three posters each post a canary for 0xf3",
            posted.len() == POSTERS
                && posted.iter().all(|p| p.suite == DRILL_SUITE)
                && posted.iter().map(|p| p.poster).collect::<BTreeSet<_>>()
                    == poster_addrs.iter().copied().collect(),
            json!({ "canaries": posted.len() }),
        );
        let sender_wallets: Vec<Wallet> = (0..SENDERS)
            .map(|_| demo::trusting(Wallet::default(), DRILL_SUITE, &poster_addrs))
            .collect();

        // --- Steady state: senders pay every receiver; each receiver's first choice is 0xf3.
        let from = rpc.block_number() + 1;
        let mut steady = vec![];
        let mut ledger = BTreeMap::new();
        let mut gas = 0u128;
        for (i, acct) in registrants.iter().enumerate() {
            let s = i % SENDERS;
            let meta = demo::lookup(&rpc, &c, &acct.address).expect("registry entry");
            let sent = demo::pay_meta(
                &rpc,
                &c,
                &sender_wallets[s],
                &senders[s],
                &meta,
                AMOUNT,
                &note(i, "steady"),
            )
            .expect("steady payment");
            gas += sent.mined.gas_used;
            steady.push(sent.suite);
            ledger.insert(
                sent.mined.block,
                Paid {
                    receiver: i,
                    suite: sent.suite,
                    note: note(i, "steady"),
                    stealth: sent.stealth,
                },
            );
        }
        let to = rpc.block_number();
        run.check(
            "steady state: senders pay all 100 receivers under 0xf3",
            steady.len() == RECEIVERS && steady.iter().all(|s| *s == DRILL_SUITE),
            json!({ "payments": steady.len(), "under_f3": steady.iter().filter(|s| **s == DRILL_SUITE).count() }),
        );
        let anns = demo::announcements(&rpc, &c, from);
        let found_steady = receivers
            .iter()
            .enumerate()
            .filter(|(i, r)| {
                let w = receiver_wallet(r, &poster_addrs);
                let got: Vec<_> = anns
                    .iter()
                    .filter_map(|x| w.scan(&x.stealth, &x.eph, &x.meta))
                    .collect();
                got.len() == 1
                    && got[0].suite == DRILL_SUITE
                    && !got[0].exposed
                    && got[0].note == Note::Opened(note(*i, "steady"))
            })
            .count();
        run.check(
            "steady state: every receiver finds its payment and opens its note",
            found_steady == RECEIVERS,
            json!({ "found": found_steady }),
        );
        phases.insert(
            "steady".into(),
            json!({ "blocks": [from, to], "payments": steady.len(), "gas": gas.to_string() }),
        );

        // What the switch is checked against, read before the break so that reading it is not
        // timed: the receivers' nonces and registry entries. No receiver sends anything
        // during the break.
        let nonces_before = nonces(&rpc, &registrants);
        let entries_before: Vec<Vec<u8>> = registrants
            .iter()
            .map(|a| demo::lookup_bytes(&rpc, &c, &a.address))
            .collect();

        Self {
            node,
            rpc,
            c,
            poster_addrs,
            attacker,
            senders,
            registrants,
            suite_ids,
            code_at_deploy,
            oracle,
            key_seeds,
            receivers,
            sender_wallets,
            posted,
            nonces_before,
            entries_before,
            checks: run.checks,
            txs: run.txs,
            phases,
            ledger,
        }
    }
}

/// What the comparison with the first record leaves out, and why.
const NOT_COMPARED: &str = "wall-clock seconds; gas; the contracts' code hashes, since the registry's code embeds its EIP-712 domain separator, which holds its own address and so follows from the run's seed (each run still checks its hashes against those at deployment)";

/// A check as compared with the first record: without its code hashes (see
/// `NOT_COMPARED`), but with how many there are.
fn comparable(check: &Value) -> Value {
    let mut c = check.clone();
    if let Some(detail) = c["detail"].as_object_mut()
        && let Some(hashes) = detail.remove("code_hashes")
    {
        detail.insert(
            "code_hashes".into(),
            json!(hashes.as_array().map_or(0, Vec::len)),
        );
    }
    c
}

/// Compares a run at the defaults with the first record: the same 17 checks (name,
/// pass and detail), the same metrics but the wall-clock one, the same lines, and the
/// same blocks, payments and receiver transactions in every phase. Returns the
/// differences.
fn differences_from_first_record(
    checks: &[Value],
    metrics: &Value,
    phases: &serde_json::Map<String, Value>,
    lines: &Value,
) -> Vec<String> {
    let path = record::repo_root().join(FIRST_RECORD);
    let Some(first) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    else {
        return vec![format!("cannot read {FIRST_RECORD}")];
    };
    let mut diff = vec![];
    if first["commit"] != FIRST_RECORD_COMMIT {
        diff.push(format!(
            "{FIRST_RECORD} is not the record at {FIRST_RECORD_COMMIT}"
        ));
    }
    let want = first["run"]["checks"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if want.len() != FIRST_RECORD_CHECKS || checks.len() < FIRST_RECORD_CHECKS {
        diff.push(format!(
            "checks: {} here, {} in the record",
            checks.len(),
            want.len()
        ));
    }
    for (got, want) in checks.iter().zip(&want) {
        if comparable(got) != comparable(want) {
            diff.push(format!(
                "check {}: {} here, {} in the record",
                want["check"], got, want
            ));
        }
    }
    for (k, v) in first["metrics"].as_object().into_iter().flatten() {
        if k != "seconds_last_canary_claim_to_first_xwing_payment" && metrics[k] != *v {
            diff.push(format!(
                "metric {k}: {} here, {v} in the record",
                metrics[k]
            ));
        }
    }
    if *lines != first["lines"] {
        diff.push("lines differ".into());
    }
    for (name, want) in first["phases"].as_object().into_iter().flatten() {
        for k in ["blocks", "payments", "receiver_txs"] {
            if phases.get(name).map(|p| &p[k]) != Some(&want[k]) {
                diff.push(format!(
                    "phase {name} {k}: {:?} here, {} in the record",
                    phases.get(name).map(|p| &p[k]),
                    want[k]
                ));
            }
        }
    }
    diff
}

/// One setting, from the break on: break, detection, switch, harvest, the receivers'
/// scan, the no-agility baseline and the line counts. Returns whether every check
/// passed, and the setting's results.
fn drill(world: &World, params: Params) -> (bool, Value) {
    let rpc = &world.rpc;
    let c = &world.c;
    let name = if params.is_default() {
        "kem-swap-drill".to_string()
    } else {
        format!("kem-swap-drill, {}", params.label())
    };
    let mut run = Run::new(&name);
    run.checks.clone_from(&world.checks);
    run.txs.clone_from(&world.txs);
    let mut phases = world.phases.clone();
    let mut ledger = world.ledger.clone();
    let mut oracle = world.oracle.clone();
    let mut receivers = world.receivers.clone();
    let mut wallets = world.sender_wallets.clone();
    let mut clock = Clock::new(params, SENDERS);

    // --- Break: the attacker, with a decapsulation oracle for 0xf3 only, claims all
    // three canaries. Detection: after every block from here to the end of the switch,
    // each sender whose read falls on that block reads the canary contract and applies
    // the N-poster rule (with the defaults, every sender after every block).
    let xwing_key = receivers[0].keys.iter().find(|k| k.id == XWING).unwrap();
    let (_, xwing_ct) = by_id(XWING)
        .unwrap()
        .kem_encaps(&xwing_key.pk, &random_seed())
        .unwrap();
    run.check(
        "the oracle covers 0xf3 only: it holds no X-Wing key and answers no X-Wing query",
        oracle.coverage().1 == PREPARED && oracle.decaps(XWING, &xwing_key.pk, &xwing_ct).is_none(),
        json!({ "f3_keys_covered": oracle.coverage().0, "xwing_keys_refused": oracle.coverage().1 }),
    );
    let mut denied_after_claim = vec![];
    let mut last_claim = None;
    for (n, cn) in world.posted.iter().enumerate() {
        let Some(secret) = oracle.decaps(cn.suite, &cn.pk, &cn.ct) else {
            continue;
        };
        let call = demo::claimCall {
            id: U256::from(cn.id),
            secret: Bytes::from(secret),
        };
        let m = chain::send(
            rpc,
            &world.attacker,
            Some(&c.canary),
            0,
            &call.abi_encode(),
            0,
        )
        .unwrap();
        let t = Instant::now();
        run.tx(&format!("attacker claims canary {}", cn.id), &m);
        if n + 1 == world.posted.len() {
            // Every poster's canary is claimed: the break is known, and the backup
            // suite ships `ship_delay` blocks from here.
            clock.break_known(m.block);
        }
        clock.after_block(rpc, c, &mut wallets, DRILL_SUITE, m.block);
        denied_after_claim.push(
            wallets
                .iter()
                .filter(|sw| sw.deny.contains(&DRILL_SUITE))
                .count(),
        );
        last_claim = Some((m.block, m.status, t));
    }
    let (last_claim_block, last_claim_ok, t_last_claim) = last_claim.expect("a claim");
    let ship = clock.ship.expect("the break is known");

    // --- Switch. After the last claim the senders go on paying the receivers in turn
    // (receiver i by sender i mod 4), one attempt per block as in the steady state,
    // until every receiver has been paid under X-Wing. A sender pays under the first
    // suite in the entry that its wallet knows and has not denied; until the backup
    // ships, its wallet does not know X-Wing. When it refuses, nothing is sent: an
    // unprepared receiver whose wallet has shipped X-Wing registers it in that block,
    // and otherwise the block is empty. A refused payment is tried again on the
    // receiver's next turn. With the defaults this is the drill as first recorded: the
    // 90 prepared paid under X-Wing, the 10 unprepared refused, each registering X-Wing
    // with one transaction, then paid under it.
    let from = rpc.block_number() + 1;
    let limit = ship + params.read_interval + 10 * RECEIVERS as u64;
    let mut first_xwing = None;
    let mut owed: Vec<usize> = (0..RECEIVERS).collect();
    let mut paid_after: Vec<usize> = vec![0; RECEIVERS];
    let mut xwing_paid: BTreeSet<usize> = BTreeSet::new();
    let mut registered: BTreeSet<usize> = BTreeSet::new();
    let mut refused_unprepared: BTreeSet<usize> = BTreeSet::new();
    let (mut refusals_prepared, mut refusals_unprepared) = (0u64, 0u64);
    let mut gas = 0u128;
    let mut reg_gas = 0u128;
    while !owed.is_empty() {
        let mut next = vec![];
        for i in owed {
            let head = rpc.block_number();
            assert!(head < limit, "the switch did not finish by block {limit}");
            let s = i % SENDERS;
            let meta = demo::lookup(rpc, c, &world.registrants[i].address).expect("registry entry");
            let seen = clock.seen(&meta, XWING, head);
            let nt = switch_note(i, paid_after[i]);
            let block = if wallets[s].choose(&seen).is_some() {
                let sent =
                    demo::pay_meta(rpc, c, &wallets[s], &world.senders[s], &seen, AMOUNT, &nt)
                        .expect("payment");
                if first_xwing.is_none() && sent.suite == XWING {
                    first_xwing = Some((sent.mined.block, t_last_claim.elapsed().as_secs_f64()));
                    run.tx("first X-Wing payment", &sent.mined);
                }
                gas += sent.mined.gas_used;
                paid_after[i] += 1;
                ledger.insert(
                    sent.mined.block,
                    Paid {
                        receiver: i,
                        suite: sent.suite,
                        note: nt,
                        stealth: sent.stealth,
                    },
                );
                if sent.suite == XWING {
                    xwing_paid.insert(i);
                } else {
                    next.push(i);
                }
                sent.mined.block
            } else {
                // The sender's own wallet refuses: no acceptable suite, and nothing sent.
                let nonce = rpc.nonce(&world.senders[s].address);
                let attempt = wallets[s].pay(&seen, &nt);
                let refused = matches!(attempt, Err(PayError::NoAcceptableSuite))
                    && rpc.nonce(&world.senders[s].address) == nonce;
                next.push(i);
                if i < PREPARED {
                    refusals_prepared += 1;
                    idle(rpc)
                } else {
                    refusals_unprepared += 1;
                    if refused {
                        refused_unprepared.insert(i);
                    }
                    if registered.contains(&i) || !clock.shipped_after(head) {
                        idle(rpc)
                    } else {
                        // Same seed, so the same 0xf3 key: old payments are still found after it is retired.
                        let mut fresh =
                            Receiver::from_seed(&world.key_seeds[i], &[DRILL_SUITE, XWING]);
                        fresh.retire(DRILL_SUITE);
                        for k in fresh.keys.iter().filter(|k| k.id != DRILL_SUITE) {
                            oracle.learn(k.id, &k.pk, &k.sk);
                        }
                        let mined =
                            demo::register(rpc, c, &world.registrants[i], &fresh.meta_address())
                                .unwrap();
                        reg_gas += mined.gas_used;
                        run.tx(&format!("unprepared receiver {i} registers X-Wing"), &mined);
                        receivers[i] = fresh;
                        registered.insert(i);
                        mined.block
                    }
                }
            };
            clock.after_block(rpc, c, &mut wallets, DRILL_SUITE, block);
        }
        owed = next;
    }
    let to = rpc.block_number();
    let nonces_after = nonces(rpc, &world.registrants);
    let prepared_txs = delta(&world.nonces_before, &nonces_after, 0..PREPARED);
    let unprepared_txs = delta(&world.nonces_before, &nonces_after, PREPARED..RECEIVERS);
    let unchanged = (0..PREPARED)
        .filter(|&i| {
            demo::lookup_bytes(rpc, c, &world.registrants[i].address) == world.entries_before[i]
        })
        .count();
    let code_now = code_hashes(rpc, c);
    let (first_xwing_block, first_xwing_secs) = first_xwing.unwrap_or((0, f64::NAN));
    let deny_block = clock.denied_at.iter().flatten().copied().max().unwrap_or(0);
    // Each sender denies 0xf3 at its first read (that it acts on) from the last claim on.
    let all_denied_after_claim = (0..SENDERS)
        .all(|s| clock.denied_at[s] == (last_claim_block..=limit).find(|&b| clock.reads(s, b)));
    run.check(
        "break: the attacker claims all three canaries",
        denied_after_claim.len() == POSTERS && last_claim_ok,
        json!({ "claims": denied_after_claim.len(), "last_claim_block": last_claim_block }),
    );
    run.check(
        "detection: no sender denies 0xf3 before the third claim; all four deny it after it",
        denied_after_claim.len() == POSTERS
            && denied_after_claim[..POSTERS - 1].iter().all(|n| *n == 0)
            && all_denied_after_claim,
        json!({ "senders_denying_after_each_claim": denied_after_claim, "deny_block": deny_block }),
    );
    let prepared_xwing = xwing_paid.iter().filter(|&&i| i < PREPARED).count();
    let unprepared_xwing = xwing_paid.iter().filter(|&&i| i >= PREPARED).count();
    run.check(
        "switch: senders pay the 90 prepared under X-Wing with no receiver transaction",
        prepared_xwing == PREPARED && prepared_txs == 0 && unchanged == PREPARED,
        json!({ "paid_under_xwing": prepared_xwing, "receiver_txs": prepared_txs, "entries_unchanged": unchanged }),
    );
    run.check(
        "switch: senders refuse the 10 unprepared, each registers X-Wing with one transaction, then is paid under it",
        refused_unprepared.len() == RECEIVERS - PREPARED
            && unprepared_txs == (RECEIVERS - PREPARED) as u64
            && registered.len() == RECEIVERS - PREPARED
            && unprepared_xwing == RECEIVERS - PREPARED,
        json!({ "refused": refused_unprepared.len(), "receiver_txs": unprepared_txs, "paid_under_xwing_after": unprepared_xwing }),
    );
    run.check(
        "switch: no contract or wallet code changes (contract code hashes as deployed; the senders' suite table is the one they started with; only their deny lists changed)",
        code_now == world.code_at_deploy && wallets.iter().all(|sw| sw.deny == BTreeSet::from([DRILL_SUITE])),
        json!({ "code_hashes": code_now, "suite_table": world.suite_ids }),
    );
    let payments_after_claim = ledger.range(last_claim_block + 1..).count();
    phases.insert(
        "switch".into(),
        json!({ "blocks": [from, to], "payments": payments_after_claim, "payment_gas": gas.to_string(), "receiver_registration_gas": reg_gas.to_string() }),
    );

    // --- Harvest: the attacker reads the chain and every registry entry ever set, and
    // tries every listed key on every announcement through its oracle. "Before the
    // deny" is before the read that put 0xf3 on the paying sender's deny list.
    let all = demo::announcements(rpc, c, 0);
    let sender_of: BTreeMap<u64, usize> = all
        .iter()
        .map(|x| {
            let tx = rpc.call("eth_getTransactionByHash", json!([x.tx])).unwrap();
            let from = unhex(tx["from"].as_str().unwrap());
            let s = world
                .senders
                .iter()
                .position(|a| a.address[..] == from[..])
                .expect("paid by a sender");
            (x.block, s)
        })
        .collect();
    let after_deny = |block: u64| {
        sender_of
            .get(&block)
            .and_then(|&s| clock.denied_at[s])
            .is_some_and(|d| block > d)
    };
    let mut keys: Vec<ListedKey> = vec![];
    for (reg, bytes) in registry_history(rpc, c, SCHEME_ID) {
        let Some(meta) = MetaAddress::from_bytes(&bytes) else {
            continue;
        };
        for (_, pk) in &meta.suites {
            if !keys.iter().any(|(_, k, _)| k == pk) {
                keys.push((reg, pk.clone(), meta.spends.clone()));
            }
        }
    }
    let suite_of = |eph: &[u8]| eph.first().copied().unwrap_or(0);
    let f3_before = all
        .iter()
        .filter(|x| suite_of(&x.eph) == DRILL_SUITE && !after_deny(x.block))
        .count();
    let f3_after = all
        .iter()
        .filter(|x| suite_of(&x.eph) == DRILL_SUITE && after_deny(x.block))
        .count();
    let xwing_total = all.iter().filter(|x| suite_of(&x.eph) == XWING).count();
    let f3_sent = ledger.values().filter(|pd| pd.suite == DRILL_SUITE).count();
    let mut reads = vec![];
    for x in &all {
        let Some(env) = Envelope::from_announcement(SUITES, &x.eph, &x.meta) else {
            continue;
        };
        if let Some((reg, got)) = keys.iter().find_map(|(reg, pk, spends)| {
            oracle.scan(pk, spends, &x.stealth, &env).map(|g| (*reg, g))
        }) {
            reads.push((x.block, env.suite, reg, got.note));
        }
    }
    let reads_before = reads.iter().filter(|r| !after_deny(r.0)).count();
    let reads_after = reads.iter().filter(|r| after_deny(r.0)).count();
    let reads_xwing = reads.iter().filter(|r| r.1 == XWING).count();
    let linked = reads
        .iter()
        .filter(|r| {
            ledger.get(&r.0).is_some_and(|pd| {
                world.registrants[pd.receiver].address == r.2
                    && r.3 == Note::Opened(pd.note.clone())
            })
        })
        .count();
    let (queries, answered) = oracle.queries();
    run.check(
        "harvest: the attacker reads every payment made under 0xf3 before the deny, each linked to its receiver",
        reads_before == f3_before && f3_before == f3_sent && linked == f3_before,
        json!({ "f3_payments_before_deny": f3_before, "read": reads_before, "linked_to_receiver_and_note": linked }),
    );
    run.check(
        "harvest: none after: no payment under 0xf3 after the deny, and the attacker reads nothing after it",
        f3_after == 0 && reads_after == 0 && reads_xwing == 0,
        json!({ "f3_payments_after_deny": f3_after, "read_after_deny": reads_after, "xwing_payments": xwing_total, "xwing_read": reads_xwing, "oracle_queries": queries, "oracle_answered": answered }),
    );

    // Receivers: each finds every payment made to it; one under the denied suite is
    // marked exposed. (With the defaults, every receiver has two.)
    let two_each =
        (0..RECEIVERS).all(|i| ledger.values().filter(|pd| pd.receiver == i).count() == 2);
    let found_all = receivers
        .iter()
        .enumerate()
        .filter(|(i, r)| {
            let mut rw = receiver_wallet(r, &world.poster_addrs);
            demo::watch_canaries(rpc, c, &mut rw, 0);
            let got: Vec<_> = all
                .iter()
                .filter_map(|x| rw.scan(&x.stealth, &x.eph, &x.meta))
                .collect();
            let want: Vec<&Paid> = ledger.values().filter(|pd| pd.receiver == *i).collect();
            got.len() == want.len()
                && want.iter().all(|pd| {
                    got.iter().any(|g| {
                        g.stealth == pd.stealth
                            && g.suite == pd.suite
                            && g.note == Note::Opened(pd.note.clone())
                            && g.exposed == (pd.suite == DRILL_SUITE)
                    })
                })
        })
        .count();
    run.check(
        if two_each {
            "receivers find both payments; the 0xf3 one is marked exposed, the X-Wing one is not"
        } else {
            "receivers find every payment made to them; each 0xf3 one is marked exposed, each X-Wing one is not"
        },
        found_all == RECEIVERS,
        json!({ "receivers": found_all }),
    );

    // --- Baseline without agility: a fixed scheme has one key type per entry, so
    // leaving it needs a new scheme id, a wallet release and a new entry from every
    // receiver before any of them can be paid under it.
    let payable = world
        .registrants
        .iter()
        .filter(|a| !entry_under(rpc, c, &a.address, REPLACEMENT_SCHEME).is_empty())
        .count();
    let before = nonces(rpc, &world.registrants);
    let from = rpc.block_number() + 1;
    let mut gas = 0u128;
    for (acct, r) in world.registrants.iter().zip(&receivers) {
        let pk = r.keys.iter().find(|k| k.id == XWING).unwrap().pk.clone();
        let entry = MetaAddress::v1(r.spend_pub(), vec![(XWING, pk)]).to_bytes();
        let call = demo::registerKeysCall {
            schemeId: U256::from(REPLACEMENT_SCHEME),
            stealthMetaAddress: Bytes::from(entry),
        };
        let m = chain::send(rpc, acct, Some(&c.registry), 0, &call.abi_encode(), 0).unwrap();
        gas += m.gas_used;
    }
    let after = nonces(rpc, &world.registrants);
    let baseline_txs = delta(&before, &after, 0..RECEIVERS);
    let payable_after = world
        .registrants
        .iter()
        .filter(|a| !entry_under(rpc, c, &a.address, REPLACEMENT_SCHEME).is_empty())
        .count();
    run.check(
        "baseline: with a fixed scheme, every receiver needs a new entry (100 transactions) and none is payable before its own",
        payable == 0 && baseline_txs == RECEIVERS as u64 && payable_after == RECEIVERS,
        json!({ "payable_under_new_scheme_before": payable, "receiver_txs": baseline_txs, "payable_after": payable_after }),
    );
    phases.insert("baseline".into(), json!({ "blocks": [from, rpc.block_number()], "receiver_txs": baseline_txs, "gas": gas.to_string() }));

    // --- Adding a suite: lines changed, from the wallet repository cargo built.
    let repo = lines::wallet_repo();
    let lines_json = if let Some(repo) = &repo {
        let head = lines::head(repo).unwrap_or_default();
        let add = lines::numstat(repo, ADD_SUITE_COMMIT).unwrap_or_default();
        let lean = lines::numstat(repo, LEAN_SWAP_COMMIT).unwrap_or_default();
        let wallet = lines::changed(&add, lines::is_wallet_code);
        let contract = lines::changed(&add, lines::is_contract);
        let circuit = lines::changed(&add, lines::is_circuit);
        let outside = lines::changed(&add, |p| !p.starts_with("wallet/"));
        let lean_lines = lines::changed(&lean, lines::is_lean);
        run.check(
            "adding a suite: the wallet built here is the commit that adds 0xf3",
            head == ADD_SUITE_COMMIT && lines::contains(repo, &head, LEAN_SWAP_COMMIT),
            json!({ "head": head }),
        );
        run.check(
            "adding a suite: wallet lines only; zero contract and circuit lines",
            !add.is_empty() && wallet > 0 && contract == 0 && circuit == 0 && outside == 0,
            json!({ "wallet": wallet, "contract": contract, "circuit": circuit, "outside_wallet": outside }),
        );
        run.check(
            "adding a suite to the Lean specification (toyC)",
            lean_lines > 0 && lines::changed(&lean, |p| !lines::is_lean(p)) == 0,
            json!({ "lean": lean_lines }),
        );
        json!({ "wallet_commit": ADD_SUITE_COMMIT, "wallet_lines": wallet, "contract_lines": contract, "circuit_lines": circuit,
                "lean_commit": LEAN_SWAP_COMMIT, "lean_lines": lean_lines, "wallet_files": lines::to_json(&add), "lean_files": lines::to_json(&lean) })
    } else {
        run.check(
            "adding a suite: the wallet repository is found (set PQSAP_REPO)",
            false,
            json!(null),
        );
        json!(null)
    };

    let blocks_to_xwing = first_xwing_block.saturating_sub(last_claim_block);
    let metrics = json!({
        "blocks_last_canary_claim_to_first_xwing_payment": blocks_to_xwing,
        "seconds_last_canary_claim_to_first_xwing_payment": (first_xwing_secs * 1000.0).round() / 1000.0,
        "blocks_last_canary_claim_to_deny": deny_block.saturating_sub(last_claim_block),
        "receiver_txs_switch_prepared": prepared_txs,
        "receiver_txs_switch_unprepared": unprepared_txs,
        "contract_lines_changed": lines_json["contract_lines"],
        "circuit_lines_changed": lines_json["circuit_lines"],
        "wallet_lines_adding_suite": lines_json["wallet_lines"],
        "lean_lines_adding_suite": lines_json["lean_lines"],
        "contract_code_changed_during_switch": code_now != world.code_at_deploy,
        "payments_under_denied_suite_after_deny": f3_after,
        "payments_attacker_reads": reads.len(),
        "payments_under_f3_before_deny": f3_before,
        "baseline_receiver_txs": baseline_txs,
    });
    // What the timeline costs: payments under the broken suite and their share, what
    // the attacker reads, and what the receivers and senders had to do.
    let f3_after_claim = ledger
        .range(last_claim_block + 1..)
        .filter(|(_, pd)| pd.suite == DRILL_SUITE)
        .count();
    let exposure = json!({
        "payments": ledger.len(),
        "payments_under_broken_suite": f3_sent,
        "share_under_broken_suite": ratio(f3_sent, ledger.len()),
        "payments_after_last_claim": payments_after_claim,
        "under_broken_suite_after_last_claim": f3_after_claim,
        "share_after_last_claim_under_broken_suite": ratio(f3_after_claim, payments_after_claim),
        "payments_attacker_reads": reads.len(),
        "receiver_txs_switch": { "prepared": prepared_txs, "unprepared": unprepared_txs },
        "refused_attempts": { "prepared": refusals_prepared, "unprepared": refusals_unprepared },
        "blocks_after_last_claim": {
            "backup_ships": ship - last_claim_block,
            "sender_denies": clock.denied_at.iter().map(|d| d.map(|b| b - last_claim_block)).collect::<Vec<_>>(),
            "first_xwing_payment": blocks_to_xwing,
            "every_receiver_paid_under_xwing": to.saturating_sub(last_claim_block),
        },
    });
    if params.is_default() {
        let diff = differences_from_first_record(&run.checks, &metrics, &phases, &lines_json);
        run.check(
            "defaults (no ship delay, a read after every block) reproduce the record at 4ad502e: the same 17 checks with the same details, metrics, line counts and phase blocks",
            diff.is_empty(),
            json!({ "record": FIRST_RECORD, "commit": FIRST_RECORD_COMMIT, "not_compared": NOT_COMPARED, "differences": diff }),
        );
    }
    let pass = run.checks.iter().all(|c| c["pass"] == true);
    let out = json!({
        "parameters": params.to_json(),
        "pass": pass,
        "exposure": exposure,
        "metrics": metrics,
        "lines": lines_json,
        "phases": phases,
        "run": run.done(),
    });
    (pass, out)
}

fn main() {
    let t_run = Instant::now();
    let cli: Vec<String> = std::env::args().skip(1).collect();
    let args = Args::parse(cli.iter().cloned()).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    let settings = args.settings();
    let sweep = settings.len() > 1;
    let fixed_seed = args.seed.or_else(env_seed);
    if sweep && fixed_seed.is_none() {
        eprintln!(
            "a sweep runs every setting from one steady state and records its seed: give --seed (or PQSAP_RUN_SEED)"
        );
        std::process::exit(2);
    }
    let seed = fixed_seed.unwrap_or_else(demo::run_seed);
    let world = World::steady_state(&seed);
    let rpc = &world.rpc;

    if sweep && args.profile.is_some() {
        eprintln!(
            "--profile records the bytes of a run of one setting; a sweep does not record them"
        );
        std::process::exit(2);
    }
    let mut results = vec![];
    let mut pass = true;
    let mut snapshot = rpc.call("evm_snapshot", json!([])).expect("evm_snapshot");
    let start = rpc.block_number();
    for (n, p) in settings.iter().enumerate() {
        if n > 0 {
            // Back to the steady state: the same chain, keys and payments for every setting.
            assert_eq!(
                rpc.call("evm_revert", json!([snapshot]))
                    .expect("evm_revert"),
                json!(true)
            );
            assert_eq!(rpc.block_number(), start);
            snapshot = rpc.call("evm_snapshot", json!([])).expect("evm_snapshot");
        }
        let (ok, out) = drill(&world, *p);
        pass &= ok;
        results.push(out);
    }

    let invocation = if cli.is_empty() {
        "cd crates/kem-swap-drill && cargo run --release".to_string()
    } else {
        format!(
            "cd crates/kem-swap-drill && cargo run --release -- {}",
            cli.join(" ")
        )
    };
    let s3 = by_id(DRILL_SUITE).unwrap();
    let mut inputs = json!({
        "receivers": RECEIVERS, "prepared": PREPARED, "unprepared": RECEIVERS - PREPARED, "canary_posters": POSTERS, "senders": SENDERS,
        "broken_suite": { "id": format!("0x{DRILL_SUITE:02x}"), "name": s3.name() },
        "surviving_suite": { "id": format!("0x{XWING:02x}"), "name": by_id(XWING).unwrap().name() },
        "suite_table": world.suite_ids.iter().map(|i| format!("0x{i:02x}")).collect::<Vec<_>>(),
        "scheme_id": format!("0x{SCHEME_ID:x}"), "replacement_scheme_id": format!("0x{REPLACEMENT_SCHEME:x}"),
        "amount_wei": AMOUNT.to_string(),
        "wallet": { "repository": "https://github.com/4w44h9jckz-boop/kem-agi-4-privacy", "rev": ADD_SUITE_COMMIT, "features": ["drill"] },
        "chain": { "devnode": demo::chain_dir().join("devnode.py").display().to_string(), "chain_id": rpc.chain_id(), "one_block_per_transaction": true },
        "break_model": "decapsulation oracle for 0xf3 only (holds the 0xf3 secret keys, refuses every other suite); not a break of X-Wing or of secp256k1 discrete logs",
        "seed": fixed_seed.map_or_else(|| json!("random, not recorded"), |s| json!(hex0x(&s))),
        "timeline": {
            "payments": "after the last claim, senders go on paying the receivers in turn (receiver i by sender i mod 4), one attempt per block as in the steady state, until every receiver has been paid under X-Wing; a refused payment is tried again on the receiver's next turn, and its block is empty unless an unprepared receiver registers X-Wing in it",
            "ship_delay": "the four senders and the 10 unprepared receivers ship X-Wing this many blocks after the last claim (one value for all); until then their wallets do not know it",
            "read_interval": "sender s reads the canary contract after every block b with b mod k = floor(s * k / 4)",
            "until_shipped": "refuse: the wallet's rule, the read denies 0xf3 and with no other suite known the wallet refuses; pay: the sender acts on reads only once X-Wing has shipped, and pays under 0xf3 until then",
        },
    });
    let machine = record::machine();
    let seconds_total = (t_run.elapsed().as_secs_f64() * 10.0).round() / 10.0;
    let (name, payload) = if sweep {
        inputs["parameters"] = json!({
            "ship_delay_blocks": args.ship_delays,
            "read_interval_blocks": args.read_intervals,
            "until_shipped": args.until_shipped.iter().map(|u| u.name()).collect::<Vec<_>>(),
            "settings": settings.len(),
            "note": "pay with no ship delay is the same run as refuse, so it is not run",
        });
        let table: Vec<Value> = results
            .iter()
            .map(|r| {
                let mut row = r["parameters"].clone();
                row["pass"] = r["pass"].clone();
                for (k, v) in r["exposure"].as_object().unwrap() {
                    row[k] = v.clone();
                }
                row
            })
            .collect();
        let payload = json!({
            "pass": pass,
            "invocation": invocation,
            "inputs": inputs,
            "shared_phases": world.phases,
            "table": table,
            "settings": results,
            "machine": machine,
            "seconds_total": seconds_total,
        });
        ("kem-swap-drill-sweep", payload)
    } else {
        let r = results.pop().unwrap();
        inputs["parameters"] = r["parameters"].clone();
        let mut payload = json!({
            "pass": pass,
            "invocation": invocation,
            "inputs": inputs,
            "exposure": r["exposure"],
            "metrics": r["metrics"],
            "lines": r["lines"],
            "phases": r["phases"],
            "run": r["run"],
            "machine": machine,
            "seconds_total": seconds_total,
        });
        if let Some(file) = &args.profile {
            let (rel, id) = produced::profile(std::path::Path::new(file));
            payload["profiles"] = json!({ rel: id });
            payload["produced"] = json!(produced::produced(
                rpc,
                &world.c,
                SCHEME_ID,
                REPLACEMENT_SCHEME,
                &r["phases"]
            ));
        }
        ("kem-swap-drill", payload)
    };
    std::fs::create_dir_all(record::repo_root().join("bench/results")).unwrap();
    let path = record::write(name, payload);
    println!("{}", path.display());
    drop(world.node);
    if !pass {
        std::process::exit(1);
    }
}

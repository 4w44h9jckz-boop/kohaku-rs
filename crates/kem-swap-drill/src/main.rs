//! The KEM swap drill (see README.md). On a local chain with the ERC-5564 announcer,
//! the ERC-6538 registry and the suite canary contract: a hundred receivers, a
//! breakable experimental suite (0xf3) and X-Wing (0x01). Steady state, break,
//! detection, switch, harvest and a no-agility baseline, each measured from this run
//! and written to bench/results/<date>-kem-swap-drill.json with a pass flag per check.

#![allow(
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    clippy::naive_bytecount
)]

mod lines;
mod oracle;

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
use serde_json::{Value, json};
use std::collections::BTreeSet;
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

/// A key some registry entry listed: its registrant, the key, and the entry's spending keys.
type ListedKey = (Address, Vec<u8>, Vec<(u8, ProjectivePoint)>);

struct Posted {
    id: u64,
    suite: u8,
    poster: Address,
    pk: Vec<u8>,
    ct: Vec<u8>,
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

fn main() {
    let t_run = Instant::now();
    let seed = demo::run_seed();
    let deployer = demo::account(&seed, "drill/deployer");
    let posters: Vec<Account> = (0..POSTERS)
        .map(|i| demo::account(&seed, &format!("drill/poster/{i}")))
        .collect();
    let attacker = demo::account(&seed, "drill/attacker");
    let senders: Vec<Account> = (0..SENDERS)
        .map(|i| demo::account(&seed, &format!("drill/sender/{i}")))
        .collect();
    let registrants: Vec<Account> = (0..RECEIVERS)
        .map(|i| demo::account(&seed, &format!("drill/receiver/{i}")))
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
    let mut run = Run::new("kem-swap-drill");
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
        .map(|i| sub_seed(&seed, format!("drill/receiver-keys/{i}").as_bytes()))
        .collect();
    let mut receivers: Vec<Receiver> = key_seeds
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
    let mut sender_wallets: Vec<Wallet> = (0..SENDERS)
        .map(|_| demo::trusting(Wallet::default(), DRILL_SUITE, &poster_addrs))
        .collect();

    // --- Steady state: senders pay every receiver; each receiver's first choice is 0xf3.
    let from = rpc.block_number() + 1;
    let mut steady = vec![];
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

    // --- Break: the attacker, with a decapsulation oracle for 0xf3 only, claims all
    // three canaries. Detection: after each claim every sender's wallet reads the
    // canary contract and applies the N-poster rule.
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
    for p in &posted {
        let Some(secret) = oracle.decaps(p.suite, &p.pk, &p.ct) else {
            continue;
        };
        let call = demo::claimCall {
            id: U256::from(p.id),
            secret: Bytes::from(secret),
        };
        let m = chain::send(&rpc, &attacker, Some(&c.canary), 0, &call.abi_encode(), 0).unwrap();
        let t = Instant::now();
        run.tx(&format!("attacker claims canary {}", p.id), &m);
        for w in &mut sender_wallets {
            demo::watch_canaries(&rpc, &c, w, 0);
        }
        denied_after_claim.push(
            sender_wallets
                .iter()
                .filter(|w| w.deny.contains(&DRILL_SUITE))
                .count(),
        );
        last_claim = Some((m.block, m.status, t));
    }
    let (last_claim_block, last_claim_ok, t_last_claim) = last_claim.expect("a claim");
    let deny_block = rpc.block_number();
    run.check(
        "break: the attacker claims all three canaries",
        denied_after_claim.len() == POSTERS && last_claim_ok,
        json!({ "claims": denied_after_claim.len(), "last_claim_block": last_claim_block }),
    );
    run.check(
        "detection: no sender denies 0xf3 before the third claim; all four deny it after it",
        denied_after_claim == [0, 0, SENDERS],
        json!({ "senders_denying_after_each_claim": denied_after_claim, "deny_block": deny_block }),
    );

    // --- Switch: no receiver transaction for the 90 prepared; the 10 unprepared are
    // refused, register X-Wing with one transaction each, then are paid. (The receivers'
    // nonces and entries it is checked against were read before the break.)
    let from = rpc.block_number() + 1;
    let mut first_xwing = None;
    let mut switched = vec![];
    let mut gas = 0u128;
    for (i, acct) in registrants.iter().enumerate().take(PREPARED) {
        let s = i % SENDERS;
        let meta = demo::lookup(&rpc, &c, &acct.address).expect("registry entry");
        let sent = demo::pay_meta(
            &rpc,
            &c,
            &sender_wallets[s],
            &senders[s],
            &meta,
            AMOUNT,
            &note(i, "switch"),
        )
        .expect("payment");
        if first_xwing.is_none() && sent.suite == XWING {
            first_xwing = Some((sent.mined.block, t_last_claim.elapsed().as_secs_f64()));
            run.tx("first X-Wing payment", &sent.mined);
        }
        gas += sent.mined.gas_used;
        switched.push(sent.suite);
    }
    let mut refused = 0;
    for (i, acct) in registrants.iter().enumerate().skip(PREPARED) {
        let s = i % SENDERS;
        let meta = demo::lookup(&rpc, &c, &acct.address).expect("registry entry");
        let n = rpc.nonce(&senders[s].address);
        let r = sender_wallets[s].pay(&meta, &note(i, "switch"));
        refused += usize::from(
            matches!(r, Err(PayError::NoAcceptableSuite)) && rpc.nonce(&senders[s].address) == n,
        );
    }
    let mut reg_gas = 0u128;
    for i in PREPARED..RECEIVERS {
        // Same seed, so the same 0xf3 key: old payments are still found after it is retired.
        let mut r = Receiver::from_seed(&key_seeds[i], &[DRILL_SUITE, XWING]);
        r.retire(DRILL_SUITE);
        for k in r.keys.iter().filter(|k| k.id != DRILL_SUITE) {
            oracle.learn(k.id, &k.pk, &k.sk);
        }
        let m = demo::register(&rpc, &c, &registrants[i], &r.meta_address()).unwrap();
        reg_gas += m.gas_used;
        run.tx(&format!("unprepared receiver {i} registers X-Wing"), &m);
        receivers[i] = r;
    }
    for (i, acct) in registrants.iter().enumerate().skip(PREPARED) {
        let s = i % SENDERS;
        let meta = demo::lookup(&rpc, &c, &acct.address).expect("registry entry");
        let sent = demo::pay_meta(
            &rpc,
            &c,
            &sender_wallets[s],
            &senders[s],
            &meta,
            AMOUNT,
            &note(i, "switch"),
        )
        .expect("payment");
        gas += sent.mined.gas_used;
        switched.push(sent.suite);
    }
    let to = rpc.block_number();
    let nonces_after = nonces(&rpc, &registrants);
    let prepared_txs = delta(&nonces_before, &nonces_after, 0..PREPARED);
    let unprepared_txs = delta(&nonces_before, &nonces_after, PREPARED..RECEIVERS);
    let unchanged = (0..PREPARED)
        .filter(|&i| demo::lookup_bytes(&rpc, &c, &registrants[i].address) == entries_before[i])
        .count();
    let code_now = code_hashes(&rpc, &c);
    let (first_xwing_block, first_xwing_secs) = first_xwing.unwrap_or((0, f64::NAN));
    run.check(
        "switch: senders pay the 90 prepared under X-Wing with no receiver transaction",
        switched[..PREPARED].iter().all(|s| *s == XWING) && prepared_txs == 0 && unchanged == PREPARED,
        json!({ "paid_under_xwing": switched[..PREPARED].iter().filter(|s| **s == XWING).count(), "receiver_txs": prepared_txs, "entries_unchanged": unchanged }),
    );
    run.check(
        "switch: senders refuse the 10 unprepared, each registers X-Wing with one transaction, then is paid under it",
        refused == RECEIVERS - PREPARED && unprepared_txs == (RECEIVERS - PREPARED) as u64 && switched[PREPARED..].iter().all(|s| *s == XWING),
        json!({ "refused": refused, "receiver_txs": unprepared_txs, "paid_under_xwing_after": switched[PREPARED..].iter().filter(|s| **s == XWING).count() }),
    );
    run.check(
        "switch: no contract or wallet code changes (contract code hashes as deployed; the senders' suite table is the one they started with; only their deny lists changed)",
        code_now == code_at_deploy && sender_wallets.iter().all(|w| w.deny == BTreeSet::from([DRILL_SUITE])),
        json!({ "code_hashes": code_now, "suite_table": suite_ids }),
    );
    phases.insert(
        "switch".into(),
        json!({ "blocks": [from, to], "payments": switched.len(), "payment_gas": gas.to_string(), "receiver_registration_gas": reg_gas.to_string() }),
    );

    // --- Harvest: the attacker reads the chain and every registry entry ever set, and
    // tries every listed key on every announcement through its oracle.
    let all = demo::announcements(&rpc, &c, 0);
    let mut keys: Vec<ListedKey> = vec![];
    for (reg, bytes) in registry_history(&rpc, &c, SCHEME_ID) {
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
        .filter(|x| suite_of(&x.eph) == DRILL_SUITE && x.block <= deny_block)
        .count();
    let f3_after = all
        .iter()
        .filter(|x| suite_of(&x.eph) == DRILL_SUITE && x.block > deny_block)
        .count();
    let xwing_total = all.iter().filter(|x| suite_of(&x.eph) == XWING).count();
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
    let reads_before = reads.iter().filter(|r| r.0 <= deny_block).count();
    let reads_after = reads.iter().filter(|r| r.0 > deny_block).count();
    let reads_xwing = reads.iter().filter(|r| r.1 == XWING).count();
    let linked = reads
        .iter()
        .filter(|r| {
            registrants
                .iter()
                .position(|a| a.address == r.2)
                .is_some_and(|i| r.3 == Note::Opened(note(i, "steady")))
        })
        .count();
    let (queries, answered) = oracle.queries();
    run.check(
        "harvest: the attacker reads every payment made under 0xf3 before the deny, each linked to its receiver",
        reads_before == f3_before && f3_before == RECEIVERS && linked == RECEIVERS,
        json!({ "f3_payments_before_deny": f3_before, "read": reads_before, "linked_to_receiver_and_note": linked }),
    );
    run.check(
        "harvest: none after: no payment under 0xf3 after the deny, and the attacker reads nothing after it",
        f3_after == 0 && reads_after == 0 && reads_xwing == 0,
        json!({ "f3_payments_after_deny": f3_after, "read_after_deny": reads_after, "xwing_payments": xwing_total, "xwing_read": reads_xwing, "oracle_queries": queries, "oracle_answered": answered }),
    );

    // Receivers: each finds both its payments; the one under the denied suite is
    // marked exposed.
    let both = receivers
        .iter()
        .enumerate()
        .filter(|(i, r)| {
            let mut w = receiver_wallet(r, &poster_addrs);
            demo::watch_canaries(&rpc, &c, &mut w, 0);
            let got: Vec<_> = all
                .iter()
                .filter_map(|x| w.scan(&x.stealth, &x.eph, &x.meta))
                .collect();
            got.len() == 2
                && got.iter().any(|p| {
                    p.suite == DRILL_SUITE
                        && p.exposed
                        && p.note == Note::Opened(note(*i, "steady"))
                })
                && got.iter().any(|p| {
                    p.suite == XWING && !p.exposed && p.note == Note::Opened(note(*i, "switch"))
                })
        })
        .count();
    run.check(
        "receivers find both payments; the 0xf3 one is marked exposed, the X-Wing one is not",
        both == RECEIVERS,
        json!({ "receivers": both }),
    );

    // --- Baseline without agility: a fixed scheme has one key type per entry, so
    // leaving it needs a new scheme id, a wallet release and a new entry from every
    // receiver before any of them can be paid under it.
    let payable = registrants
        .iter()
        .filter(|a| !entry_under(&rpc, &c, &a.address, REPLACEMENT_SCHEME).is_empty())
        .count();
    let before = nonces(&rpc, &registrants);
    let from = rpc.block_number() + 1;
    let mut gas = 0u128;
    for (acct, r) in registrants.iter().zip(&receivers) {
        let pk = r.keys.iter().find(|k| k.id == XWING).unwrap().pk.clone();
        let entry = MetaAddress::v1(r.spend_pub(), vec![(XWING, pk)]).to_bytes();
        let call = demo::registerKeysCall {
            schemeId: U256::from(REPLACEMENT_SCHEME),
            stealthMetaAddress: Bytes::from(entry),
        };
        let m = chain::send(&rpc, acct, Some(&c.registry), 0, &call.abi_encode(), 0).unwrap();
        gas += m.gas_used;
    }
    let after = nonces(&rpc, &registrants);
    let baseline_txs = delta(&before, &after, 0..RECEIVERS);
    let payable_after = registrants
        .iter()
        .filter(|a| !entry_under(&rpc, &c, &a.address, REPLACEMENT_SCHEME).is_empty())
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
        "blocks_last_canary_claim_to_deny": deny_block - last_claim_block,
        "receiver_txs_switch_prepared": prepared_txs,
        "receiver_txs_switch_unprepared": unprepared_txs,
        "contract_lines_changed": lines_json["contract_lines"],
        "circuit_lines_changed": lines_json["circuit_lines"],
        "wallet_lines_adding_suite": lines_json["wallet_lines"],
        "lean_lines_adding_suite": lines_json["lean_lines"],
        "contract_code_changed_during_switch": code_now != code_at_deploy,
        "payments_under_denied_suite_after_deny": f3_after,
        "payments_attacker_reads": reads.len(),
        "payments_under_f3_before_deny": f3_before,
        "baseline_receiver_txs": baseline_txs,
    });
    let pass = run.checks.iter().all(|c| c["pass"] == true);
    let payload = json!({
        "pass": pass,
        "invocation": "cd crates/kem-swap-drill && cargo run --release",
        "inputs": {
            "receivers": RECEIVERS, "prepared": PREPARED, "unprepared": RECEIVERS - PREPARED, "canary_posters": POSTERS, "senders": SENDERS,
            "broken_suite": { "id": format!("0x{DRILL_SUITE:02x}"), "name": s3.name() },
            "surviving_suite": { "id": format!("0x{XWING:02x}"), "name": by_id(XWING).unwrap().name() },
            "suite_table": suite_ids.iter().map(|i| format!("0x{i:02x}")).collect::<Vec<_>>(),
            "scheme_id": format!("0x{SCHEME_ID:x}"), "replacement_scheme_id": format!("0x{REPLACEMENT_SCHEME:x}"),
            "amount_wei": AMOUNT.to_string(),
            "wallet": { "repository": "https://github.com/4w44h9jckz-boop/kem-agi-4-privacy", "rev": ADD_SUITE_COMMIT, "features": ["drill"] },
            "chain": { "devnode": demo::chain_dir().join("devnode.py").display().to_string(), "chain_id": rpc.chain_id(), "one_block_per_transaction": true },
            "break_model": "decapsulation oracle for 0xf3 only (holds the 0xf3 secret keys, refuses every other suite); not a break of X-Wing or of secp256k1 discrete logs",
        },
        "metrics": metrics,
        "lines": lines_json,
        "phases": phases,
        "run": run.done(),
        "machine": record::machine(),
        "seconds_total": (t_run.elapsed().as_secs_f64() * 10.0).round() / 10.0,
    });
    std::fs::create_dir_all(record::repo_root().join("bench/results")).unwrap();
    let path = record::write("kem-swap-drill", payload);
    println!("{}", path.display());
    drop(node);
    if !pass {
        std::process::exit(1);
    }
}

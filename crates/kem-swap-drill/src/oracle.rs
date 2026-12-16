//! The break, modelled: a decapsulation oracle for one suite and no other.
//!
//! The drill does not break secp256k1 or anything else. It gives the attacker this
//! oracle, which answers decapsulation queries under the broken suite (0xf3) for every
//! key made under it, and refuses every query under any other suite. Behind the
//! interface the oracle holds those keys' secret keys, handed to it when each key is
//! made: that is the model's stand-in for "the suite is broken", not an attack.

use k256::ProjectivePoint;
use pqsap_wallet::spend::Address;
use pqsap_wallet::suite::{Envelope, Received};
use pqsap_wallet::suites::by_id;
use std::cell::Cell;
use std::collections::HashMap;

#[derive(Clone)]
pub struct BreakOracle {
    suite: u8,
    keys: HashMap<Vec<u8>, Vec<u8>>,
    refused_keys: usize,
    queries: Cell<u64>,
    answered: Cell<u64>,
}

impl BreakOracle {
    pub fn new(suite: u8) -> Self {
        Self {
            suite,
            keys: HashMap::new(),
            refused_keys: 0,
            queries: Cell::new(0),
            answered: Cell::new(0),
        }
    }

    /// Called wherever a key pair is made: under the broken suite the break covers
    /// it; under any other suite nothing is learned. Returns whether it was learned.
    pub fn learn(&mut self, suite: u8, pk: &[u8], sk: &[u8]) -> bool {
        if suite != self.suite {
            self.refused_keys += 1;
            return false;
        }
        self.keys.insert(pk.to_vec(), sk.to_vec());
        true
    }

    /// Keys under the broken suite, and keys under other suites it was shown and refused.
    pub fn coverage(&self) -> (usize, usize) {
        (self.keys.len(), self.refused_keys)
    }

    /// Queries asked, and queries answered.
    pub fn queries(&self) -> (u64, u64) {
        (self.queries.get(), self.answered.get())
    }

    fn ask<T>(&self, suite: u8, pk: &[u8], f: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
        self.queries.set(self.queries.get() + 1);
        if suite != self.suite {
            return None;
        }
        let r = f(self.keys.get(pk)?);
        if r.is_some() {
            self.answered.set(self.answered.get() + 1);
        }
        r
    }

    /// The suite's own KEM decapsulation (`ss_kem`) of `ct` under `pk`: what a
    /// canary's secret is.
    pub fn decaps(&self, suite: u8, pk: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        self.ask(suite, pk, |sk| by_id(suite)?.kem_decaps(sk, ct))
    }

    /// The wallet's own scan of an announced envelope against the registry entry
    /// `(pk, spends)`, with its decapsulation answered by the oracle: whether the
    /// payment is that entry's, and if so its tweak and note.
    pub fn scan(
        &self,
        pk: &[u8],
        spends: &[(u8, ProjectivePoint)],
        stealth: &Address,
        env: &Envelope,
    ) -> Option<Received> {
        self.ask(env.suite, pk, |sk| {
            by_id(env.suite)?
                .scan_under(sk, spends, stealth, env)
                .map(|(_, r)| r)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqsap_wallet::suite::{Note, random_seed};
    use pqsap_wallet::suites::drill_secp256k1::DRILL_SUITE;
    use pqsap_wallet::wallet::{Receiver, Wallet};

    const XWING: u8 = 0x01;

    fn oracle_for(r: &Receiver) -> BreakOracle {
        let mut o = BreakOracle::new(DRILL_SUITE);
        for k in &r.keys {
            o.learn(k.id, &k.pk, &k.sk);
        }
        o
    }

    #[test]
    fn learns_the_broken_suite_only() {
        let r = Receiver::from_seed(&random_seed(), &[DRILL_SUITE, XWING]);
        assert_eq!(oracle_for(&r).coverage(), (1, 1));
    }

    #[test]
    fn decapsulates_under_the_broken_suite_only() {
        let r = Receiver::from_seed(&random_seed(), &[DRILL_SUITE, XWING]);
        let o = oracle_for(&r);
        for k in &r.keys {
            let (ss, ct) = by_id(k.id)
                .unwrap()
                .kem_encaps(&k.pk, &random_seed())
                .unwrap();
            let got = o.decaps(k.id, &k.pk, &ct);
            assert_eq!(got, (k.id == DRILL_SUITE).then_some(ss));
        }
        assert_eq!(o.queries(), (2, 1));
    }

    #[test]
    fn reads_payments_under_the_broken_suite_only() {
        let r = Receiver::from_seed(&random_seed(), &[DRILL_SUITE, XWING]);
        let o = oracle_for(&r);
        let meta = r.meta_address();
        let mut sender = Wallet::default();
        // First choice: the broken suite. Once it is denied: X-Wing.
        for suite in [DRILL_SUITE, XWING] {
            let (stealth, env) = sender.pay(&meta, b"note").unwrap();
            assert_eq!(env.suite, suite);
            let read = meta
                .suites
                .iter()
                .find_map(|(_, pk)| o.scan(pk, &meta.spends, &stealth, &env));
            match suite {
                DRILL_SUITE => assert_eq!(read.unwrap().note, Note::Opened(b"note".to_vec())),
                _ => assert!(read.is_none()),
            }
            sender.deny.insert(DRILL_SUITE);
        }
    }
}

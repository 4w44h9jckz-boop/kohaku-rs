//! The drill's two timing parameters and the clock that applies them.
//!
//! - The ship delay: how many blocks after the last canary claim the wallets that lack
//!   the backup suite (the four senders, and the 10 unprepared receivers) ship it. One
//!   value for every such wallet.
//! - The canary read interval `k`: sender `s` reads the canary contract after every
//!   block `b` with `b mod k = floor(s * k / 4)`, so with `k = 1` every sender reads
//!   after every block, and otherwise the four senders' reads are spread evenly over
//!   each interval.
//!
//! What a sender does after it has seen the break but before its wallet has shipped
//! the backup suite is a third input, `until_shipped`. `refuse` is the wallet's own
//! rule: the read denies the broken suite, and with no other suite the wallet knows it
//! refuses to pay. `pay` models a wallet that acts on canary reads only once it has a
//! suite to move to, and so keeps paying under the broken suite until then. With no
//! ship delay the two are the same.

use pqsap_wallet::chain::Rpc;
use pqsap_wallet::demo::{self, Contracts};
use pqsap_wallet::wallet::{MetaAddress, Wallet};
use serde_json::{Value, json};

/// What a sender that has seen the break does until its wallet ships the backup suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UntilShipped {
    /// The wallet's rule: deny the broken suite on the read, and refuse to pay while
    /// no other suite is known.
    Refuse,
    /// Act on canary reads only once the backup suite has shipped; pay under the
    /// broken suite until then.
    Pay,
}

impl UntilShipped {
    pub fn name(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::Pay => "pay",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "refuse" => Ok(Self::Refuse),
            "pay" => Ok(Self::Pay),
            _ => Err(format!("--until-shipped takes refuse or pay, not {s:?}")),
        }
    }
}

/// One setting of the drill's timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Blocks from the last canary claim to the backup suite shipping.
    pub ship_delay: u64,
    /// Blocks between a sender's reads of the canary contract (at least 1).
    pub read_interval: u64,
    pub until_shipped: UntilShipped,
}

impl Params {
    pub const DEFAULT: Self = Self {
        ship_delay: 0,
        read_interval: 1,
        until_shipped: UntilShipped::Refuse,
    };

    /// No ship delay and a read after every block: the drill as first recorded.
    /// (With no ship delay, `until_shipped` changes nothing.)
    pub fn is_default(&self) -> bool {
        self.ship_delay == 0 && self.read_interval == 1
    }

    pub fn to_json(self) -> Value {
        json!({
            "ship_delay_blocks": self.ship_delay,
            "read_interval_blocks": self.read_interval,
            "until_shipped": self.until_shipped.name(),
        })
    }

    pub fn label(self) -> String {
        format!(
            "ship-delay {} read-interval {} until-shipped {}",
            self.ship_delay,
            self.read_interval,
            self.until_shipped.name()
        )
    }
}

/// The command line: a seed and, for each parameter, one value or a comma-separated
/// list. Several values make a sweep over every combination.
#[derive(Debug, PartialEq)]
pub struct Args {
    pub seed: Option<[u8; 32]>,
    pub ship_delays: Vec<u64>,
    pub read_intervals: Vec<u64>,
    pub until_shipped: Vec<UntilShipped>,
    /// The delivery profile the drill runs under (kem-agi-4-privacy's
    /// checklist/experiments/profiles/kohaku-drill.json): a run of one setting records
    /// its id and every announcement and registry entry, to be read under it.
    pub profile: Option<String>,
}

pub const USAGE: &str = "usage: kem-swap-drill [--seed <64 hex digits>] [--ship-delay <blocks>[,...]] \
[--read-interval <blocks>[,...]] [--until-shipped refuse|pay[,...]] [--profile <delivery profile file>]";

fn list<T>(v: &str, f: impl Fn(&str) -> Result<T, String>) -> Result<Vec<T>, String> {
    v.split(',').map(|x| f(x.trim())).collect()
}

fn blocks(flag: &str, min: u64) -> impl Fn(&str) -> Result<u64, String> {
    move |x| match x.parse::<u64>() {
        Ok(n) if n >= min => Ok(n),
        _ => Err(format!(
            "{flag} takes whole numbers of blocks, at least {min}: {x:?}"
        )),
    }
}

impl Args {
    pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Self, String> {
        let mut a = Self {
            seed: None,
            ship_delays: vec![Params::DEFAULT.ship_delay],
            read_intervals: vec![Params::DEFAULT.read_interval],
            until_shipped: vec![Params::DEFAULT.until_shipped],
            profile: None,
        };
        let mut it = args.into_iter();
        while let Some(flag) = it.next() {
            let mut value = || it.next().ok_or(format!("{flag} needs a value\n{USAGE}"));
            match flag.as_str() {
                "--seed" => {
                    let v = value()?;
                    let b = alloy_primitives::hex::decode(v.trim())
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        .ok_or("--seed takes 64 hex digits")?;
                    a.seed = Some(b);
                }
                "--ship-delay" => a.ship_delays = list(&value()?, blocks("--ship-delay", 0))?,
                "--read-interval" => {
                    a.read_intervals = list(&value()?, blocks("--read-interval", 1))?;
                }
                "--until-shipped" => a.until_shipped = list(&value()?, UntilShipped::parse)?,
                "--profile" => a.profile = Some(value()?),
                _ => return Err(format!("unknown argument {flag:?}\n{USAGE}")),
            }
        }
        Ok(a)
    }

    /// Every combination, in the order given (until-shipped, then ship delay, then
    /// read interval). `pay` with no ship delay is the same run as `refuse`, so it is
    /// left out.
    pub fn settings(&self) -> Vec<Params> {
        let mut out = vec![];
        for &until_shipped in &self.until_shipped {
            for &ship_delay in &self.ship_delays {
                for &read_interval in &self.read_intervals {
                    let p = Params {
                        ship_delay,
                        read_interval,
                        until_shipped: if ship_delay == 0 {
                            UntilShipped::Refuse
                        } else {
                            until_shipped
                        },
                    };
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
        }
        out
    }
}

/// Whether sender `s` (of `senders`) reads the canary contract after block `b`, at
/// read interval `k`: after every block `b` with `b mod k = floor(s * k / senders)`.
pub fn reads_after(s: usize, senders: usize, k: u64, b: u64) -> bool {
    b % k == s as u64 * k / senders as u64
}

/// The timeline of one setting: when the backup suite ships, when each sender reads,
/// and the block of the read after which each sender denies the broken suite.
pub struct Clock {
    pub p: Params,
    senders: usize,
    /// The last canary claim's block plus the ship delay, once that claim is mined.
    /// Wallets have the backup suite for transactions in later blocks.
    pub ship: Option<u64>,
    /// Per sender, the first block its next read covers.
    read_from: Vec<u64>,
    /// Per sender, the block of the read that put the broken suite on its deny list.
    pub denied_at: Vec<Option<u64>>,
}

impl Clock {
    pub fn new(p: Params, senders: usize) -> Self {
        Self {
            p,
            senders,
            ship: None,
            read_from: vec![0; senders],
            denied_at: vec![None; senders],
        }
    }

    /// The last canary claim is mined at `block`: the break is known, and the backup
    /// suite ships `ship_delay` blocks later.
    pub fn break_known(&mut self, block: u64) {
        self.ship = Some(block + self.p.ship_delay);
    }

    /// Whether a transaction in the block after `head` comes from a wallet that has
    /// shipped the backup suite.
    pub fn shipped_after(&self, head: u64) -> bool {
        self.ship.is_some_and(|s| head >= s)
    }

    /// Whether sender `s` reads, and acts on what it reads, after block `b`.
    pub fn reads(&self, s: usize, b: u64) -> bool {
        reads_after(s, self.senders, self.p.read_interval, b)
            && (self.p.until_shipped == UntilShipped::Refuse || self.shipped_after(b))
    }

    /// Run after every block `b` of the break and the switch, while `b` is the head:
    /// each sender whose read falls after `b` reads the canary contract from where its
    /// last read stopped, and the wallet's N-poster rule decides. Returns whether a
    /// sender newly denied `suite`.
    pub fn after_block(
        &mut self,
        rpc: &Rpc,
        c: &Contracts,
        wallets: &mut [Wallet],
        suite: u8,
        b: u64,
    ) -> bool {
        let mut changed = false;
        for (s, w) in wallets.iter_mut().enumerate() {
            if !self.reads(s, b) {
                continue;
            }
            demo::watch_canaries(rpc, c, w, self.read_from[s]);
            self.read_from[s] = b + 1;
            if self.denied_at[s].is_none() && w.deny.contains(&suite) {
                self.denied_at[s] = Some(b);
                changed = true;
            }
        }
        changed
    }

    /// The registry entry as a sender's wallet sees it when paying in the block after
    /// `head`: a wallet that has not shipped the backup suite does not know it, so the
    /// suite's key is not there to choose.
    pub fn seen(&self, meta: &MetaAddress, backup: u8, head: u64) -> MetaAddress {
        let mut m = meta.clone();
        if !self.shipped_after(head) {
            m.suites.retain(|(id, _)| *id != backup);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Result<Args, String> {
        Args::parse(s.split_whitespace().map(String::from))
    }

    #[test]
    fn defaults_are_one_setting() {
        let a = args("").unwrap();
        assert_eq!(a.settings(), vec![Params::DEFAULT]);
        assert!(Params::DEFAULT.is_default());
        assert_eq!(a.seed, None);
    }

    #[test]
    fn lists_make_a_sweep_without_duplicate_runs() {
        let a = args("--ship-delay 0,10 --read-interval 1,100 --until-shipped refuse,pay").unwrap();
        let s = a.settings();
        // refuse: 2 delays x 2 intervals; pay: only the delay of 10 (pay with no delay is refuse).
        assert_eq!(s.len(), 6);
        assert_eq!(s[0], Params::DEFAULT);
        assert!(
            s.iter()
                .all(|p| p.ship_delay > 0 || p.until_shipped == UntilShipped::Refuse)
        );
    }

    #[test]
    fn rejects_bad_values() {
        assert!(args("--read-interval 0").is_err());
        assert!(args("--ship-delay -1").is_err());
        assert!(args("--until-shipped later").is_err());
        assert!(args("--seed 12").is_err());
        assert!(args("--ship-delay").is_err());
        assert!(args("--sweep").is_err());
        assert_eq!(
            args(&format!("--seed {}", "ab".repeat(32))).unwrap().seed,
            Some([0xab; 32])
        );
    }

    #[test]
    fn reads_spread_over_the_interval() {
        let at = |k: u64| -> Vec<u64> {
            (0..4)
                .map(|s| (0..k).find(|&b| reads_after(s, 4, k, b)).unwrap())
                .collect()
        };
        assert_eq!(at(1), [0, 0, 0, 0]);
        assert_eq!(at(10), [0, 2, 5, 7]);
        assert_eq!(at(100), [0, 25, 50, 75]);
        // Exactly one read per interval for each sender.
        for s in 0..4 {
            assert_eq!((0..1000).filter(|&b| reads_after(s, 4, 10, b)).count(), 100);
        }
    }

    #[test]
    fn until_shipped_decides_whether_reads_before_the_ship_count() {
        for (until_shipped, before) in [(UntilShipped::Refuse, true), (UntilShipped::Pay, false)] {
            let mut c = Clock::new(
                Params {
                    ship_delay: 10,
                    read_interval: 1,
                    until_shipped,
                },
                4,
            );
            c.break_known(210);
            assert_eq!(c.ship, Some(220));
            assert_eq!(c.reads(0, 215), before);
            assert!(c.reads(0, 220));
            assert!(!c.shipped_after(219) && c.shipped_after(220));
        }
    }

    #[test]
    fn an_unshipped_wallet_does_not_see_the_backup_suite() {
        let meta = MetaAddress {
            spends: vec![],
            suites: vec![(0xf3, vec![1]), (0x01, vec![2])],
        };
        let mut c = Clock::new(
            Params {
                ship_delay: 5,
                ..Params::DEFAULT
            },
            4,
        );
        // Before the break is known, nothing has shipped.
        assert_eq!(c.seen(&meta, 0x01, 300).suites, vec![(0xf3, vec![1])]);
        c.break_known(100);
        assert_eq!(c.seen(&meta, 0x01, 104).suites, vec![(0xf3, vec![1])]);
        assert_eq!(c.seen(&meta, 0x01, 105), meta);
    }
}

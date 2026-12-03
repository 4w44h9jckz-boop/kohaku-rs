//! Lines changed by a commit, from `git show --numstat`, sorted into the parts the
//! drill reports: wallet code, contracts, circuits and the Lean specification.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

/// One file of a commit's numstat. Binary files count as zero lines.
#[derive(Debug, PartialEq)]
pub struct FileStat {
    pub path: String,
    pub added: u64,
    pub removed: u64,
}

fn git(repo: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The wallet's repository: the checkout cargo built the wallet from (the parent of
/// its chain/ directory), or `PQSAP_REPO` if set. Either must be a git repository.
pub fn wallet_repo() -> Option<PathBuf> {
    let dir = std::env::var_os("PQSAP_REPO").map_or_else(
        || {
            pqsap_wallet::demo::chain_dir()
                .join("..")
                .canonicalize()
                .ok()
        },
        |d| Some(PathBuf::from(d)),
    )?;
    git(&dir, &["rev-parse", "--git-dir"]).map(|_| dir)
}

pub fn head(repo: &Path) -> Option<String> {
    git(repo, &["rev-parse", "HEAD"])
}

/// Whether `ancestor` is `commit` or one of its ancestors.
pub fn contains(repo: &Path, commit: &str, ancestor: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["merge-base", "--is-ancestor", ancestor, commit])
        .status()
        .is_ok_and(|s| s.success())
}

pub fn parse_numstat(text: &str) -> Vec<FileStat> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.splitn(3, '\t');
            let (a, r, p) = (f.next()?, f.next()?, f.next()?);
            Some(FileStat {
                path: p.to_string(),
                added: a.parse().unwrap_or(0),
                removed: r.parse().unwrap_or(0),
            })
        })
        .collect()
}

pub fn numstat(repo: &Path, commit: &str) -> Option<Vec<FileStat>> {
    git(repo, &["show", "--numstat", "--format=", commit]).map(|s| parse_numstat(&s))
}

pub fn is_contract(path: &str) -> bool {
    [".sol", ".yul", ".vy", ".huff"]
        .iter()
        .any(|e| path.ends_with(e))
        || path.split('/').any(|c| c == "contracts")
}

pub fn is_circuit(path: &str) -> bool {
    [".circom", ".nr", ".zok"].iter().any(|e| path.ends_with(e))
        || path.split('/').any(|c| c.contains("circuit"))
}

pub fn is_lean(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("lean"))
}

pub fn is_wallet_code(path: &str) -> bool {
    path.starts_with("wallet/") && !is_contract(path) && !is_circuit(path)
}

/// Lines added plus lines removed over the files `pick` selects.
pub fn changed(stats: &[FileStat], pick: impl Fn(&str) -> bool) -> u64 {
    stats
        .iter()
        .filter(|f| pick(&f.path))
        .map(|f| f.added + f.removed)
        .sum()
}

pub fn to_json(stats: &[FileStat]) -> Value {
    json!(
        stats
            .iter()
            .map(|f| json!({ "path": f.path, "added": f.added, "removed": f.removed }))
            .collect::<Vec<_>>()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_files_into_parts() {
        let s = parse_numstat(
            "2\t0\twallet/Cargo.toml\n120\t0\twallet/src/suites/drill_secp256k1.rs\n3\t1\twallet/contracts/SuiteCanary.sol\n5\t0\tcircuits/x.circom\n19\t0\tspec/lean/PQSAP.lean\n-\t-\tlogo.png\n",
        );
        assert_eq!(s.len(), 6);
        assert_eq!(changed(&s, is_wallet_code), 122);
        assert_eq!(changed(&s, is_contract), 4);
        assert_eq!(changed(&s, is_circuit), 5);
        assert_eq!(changed(&s, is_lean), 19);
        assert_eq!(
            s[5],
            FileStat {
                path: "logo.png".into(),
                added: 0,
                removed: 0
            }
        );
    }
}

//! The bytes the drill put on chain, so that they can be read under the delivery profile
//! the drill runs under (checklist/experiments/check.py in kem-agi-4-privacy): every
//! ERC-5564 announcement and every ERC-6538 registry entry, of any scheme id, each with
//! the phase it was sent in and the verdict the drill expects under the profile, and the
//! profile's id as the drill computes it.

use alloy_primitives::{FixedBytes, U256};
use alloy_sol_types::SolEvent;
use pqsap_wallet::chain::{Rpc, hex0x, keccak, unhex};
use pqsap_wallet::demo::{self, Contracts};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

/// RFC 8785 canonical JSON of a value with no floating point numbers: object keys
/// sorted by UTF-16 code units, no whitespace, strings escaped as JSON.stringify does.
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            assert!(
                n.is_i64() || n.is_u64(),
                "a descriptor has no floating point numbers"
            );
            n.to_string()
        }
        Value::String(s) => string(s),
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let members: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", string(k), canonical(&o[k.as_str()])))
                .collect();
            format!("{{{}}}", members.join(","))
        }
    }
}

fn string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A delivery profile's id: keccak256 of the canonical JSON of its `profile` member.
pub fn profile_id(doc: &Value) -> String {
    hex0x(&keccak(canonical(&doc["profile"]).as_bytes()))
}

/// The path of a profile file relative to the git checkout that holds it, and its id.
pub fn profile(path: &Path) -> (String, String) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let doc: Value = serde_json::from_str(&text).expect("the profile is JSON");
    let abs = path.canonicalize().unwrap();
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(abs.parent().unwrap())
        .output()
        .expect("git");
    let top = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let rel = abs
        .strip_prefix(&top)
        .map_or_else(|_| abs.display().to_string(), |r| r.display().to_string());
    (rel, profile_id(&doc))
}

fn topics(l: &Value) -> Vec<FixedBytes<32>> {
    l["topics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| FixedBytes::<32>::from_slice(&unhex(t.as_str().unwrap())))
        .collect()
}

fn block(l: &Value) -> u64 {
    u64::from_str_radix(
        l["blockNumber"].as_str().unwrap().trim_start_matches("0x"),
        16,
    )
    .unwrap()
}

/// The phase whose blocks hold `b`, from the record's `phases` ({name: {"blocks": [from, to]}}).
fn phase_of(phases: &Value, b: u64) -> String {
    phases
        .as_object()
        .and_then(|o| {
            o.iter().find(|(_, v)| {
                let r = &v["blocks"];
                r[0].as_u64().is_some_and(|f| f <= b) && r[1].as_u64().is_some_and(|t| b <= t)
            })
        })
        .map_or_else(|| format!("block {b}"), |(k, _)| format!("{k} (block {b})"))
}

/// Every announcement and registry entry on the chain, oldest first. The drill pays only
/// under the suites its profile lists (0xf3 and X-Wing) and registers only entries of the
/// profile's forms under `scheme`, so those are expected to read `valid`; the no-agility
/// baseline's entries under `stand_in` are expected to read `outside`.
pub fn produced(
    rpc: &Rpc,
    c: &Contracts,
    scheme: u64,
    stand_in: u64,
    phases: &Value,
) -> Vec<Value> {
    let mut items = vec![];
    let topic0 = hex0x(demo::Announcement::SIGNATURE_HASH.as_slice());
    for l in rpc.logs(json!({"address": hex0x(&c.announcer), "fromBlock": "0x0", "toBlock": "latest", "topics": [topic0]})) {
        let ev = demo::Announcement::decode_raw_log(topics(&l), &unhex(l["data"].as_str().unwrap())).unwrap();
        let id = ev.schemeId;
        items.push(json!({
            "kind": "announcement",
            "where": phase_of(phases, block(&l)),
            "expect": if id == U256::from(scheme) { "valid" } else { "outside" },
            "schemeId": format!("{id:#x}"),
            "stealthAddress": hex0x(ev.stealthAddress.as_slice()),
            "ephemeralPubKey": hex0x(&ev.ephemeralPubKey),
            "metadata": hex0x(&ev.metadata),
        }));
    }
    let topic0 = hex0x(demo::StealthMetaAddressSet::SIGNATURE_HASH.as_slice());
    for l in rpc.logs(json!({"address": hex0x(&c.registry), "fromBlock": "0x0", "toBlock": "latest", "topics": [topic0]})) {
        let ev = demo::StealthMetaAddressSet::decode_raw_log(topics(&l), &unhex(l["data"].as_str().unwrap())).unwrap();
        let id = ev.schemeId;
        let mut item = json!({
            "kind": "registry-entry",
            "where": phase_of(phases, block(&l)),
            "expect": if id == U256::from(scheme) { "valid" } else { "outside" },
            "schemeId": format!("{id:#x}"),
            "bytes": hex0x(&ev.stealthMetaAddress),
        });
        if id == U256::from(stand_in) {
            item["note"] = json!("the no-agility baseline's entry under the stand-in scheme id; no payment is made under it");
        }
        items.push(item);
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sorts_keys_and_escapes_as_json_stringify() {
        let v = json!({"b": 1, "a": [true, null, "x\n\u{1}é"], "B": {"z": -2, "y": "q\"/"}});
        assert_eq!(
            canonical(&v),
            "{\"B\":{\"y\":\"q\\\"/\",\"z\":-2},\"a\":[true,null,\"x\\n\\u0001é\"],\"b\":1}"
        );
    }
}

//! TOML policy files.
//!
//! Names in the file are resolved against the keystore's contacts when the
//! policy is loaded. An unknown name is an error: a typo must never silently
//! weaken (or strengthen) a policy.

use std::{collections::BTreeMap, fs, path::Path};

use agentlock::{KindSet, MessageKind, Policy};
use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::keystore::Keystore;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    max_age: Option<String>,
    max_future_skew: Option<String>,
    #[serde(default)]
    default: Option<Vec<String>>,
    #[serde(default)]
    require_audit: Vec<String>,
    #[serde(default)]
    senders: BTreeMap<String, Vec<String>>,
}

pub fn template(name: &str) -> String {
    format!(
        r#"# agentlock receive policy for "{name}"
#
# Cryptography proves WHO sent a message. This file decides what they may say.
# Anyone not listed under [senders] gets `default`.

# Messages older than this are rejected (and forgotten by the replay guard).
max_age = "24h"
# Tolerated clock skew for messages dated in the future.
max_future_skew = "5m"

# What known senders without an explicit rule may send: [] | ["data"] | ["instruction", "data"]
default = ["data"]

# Reject any message that is not escrowed to these auditors.
require_audit = []

[senders]
# planner = ["instruction", "data"]
# web-reader = ["data"]
"#
    )
}

pub fn load(keystore: &Keystore, me: &str) -> Result<(Policy, bool)> {
    let path = keystore.policy_path(me)?;
    if !path.exists() {
        return Ok((Policy::default(), false));
    }
    Ok((parse(keystore, &path)?, true))
}

fn parse(keystore: &Keystore, path: &Path) -> Result<Policy> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let file: PolicyFile =
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;

    let mut policy = Policy::default();
    if let Some(s) = &file.max_age {
        policy = policy.max_age_secs(parse_duration(s).context("max_age")?);
    }
    if let Some(s) = &file.max_future_skew {
        policy = policy.max_future_skew_secs(parse_duration(s).context("max_future_skew")?);
    }
    if let Some(kinds) = &file.default {
        policy = policy.default_allow(parse_kinds(kinds)?);
    }
    for name in &file.require_audit {
        let auditor = keystore
            .contact(name)
            .with_context(|| format!("require_audit: {name:?}"))?;
        policy = policy.require_audit(&auditor);
    }
    for (name, kinds) in &file.senders {
        let sender = keystore
            .contact(name)
            .with_context(|| format!("[senders] {name:?}"))?;
        policy = policy.allow(
            &sender,
            parse_kinds(kinds).with_context(|| format!("[senders] {name:?}"))?,
        );
    }
    Ok(policy)
}

fn parse_kinds(kinds: &[String]) -> Result<KindSet> {
    kinds
        .iter()
        .map(|k| k.parse::<MessageKind>().map_err(anyhow::Error::from))
        .collect()
}

/// `90`, `90s`, `15m`, `24h`, `7d`.
pub fn parse_duration(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().last() {
        Some((i, 's')) => (&s[..i], 1),
        Some((i, 'm')) => (&s[..i], 60),
        Some((i, 'h')) => (&s[..i], 3600),
        Some((i, 'd')) => (&s[..i], 86_400),
        Some(_) => (s, 1),
        None => bail!("empty duration"),
    };
    let n: u64 = num
        .parse()
        .with_context(|| format!("invalid duration {s:?} (examples: 90s, 15m, 24h, 7d)"))?;
    n.checked_mul(mult).context("duration overflows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), 90);
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("24h").unwrap(), 86_400);
        assert_eq!(parse_duration("7d").unwrap(), 604_800);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("1w").is_err());
        assert!(parse_duration("-5m").is_err());
    }

    #[test]
    fn template_parses() {
        let file: PolicyFile = toml::from_str(&template("coder")).unwrap();
        assert!(file.senders.is_empty());
        assert_eq!(file.default.unwrap(), vec!["data"]);
    }
}

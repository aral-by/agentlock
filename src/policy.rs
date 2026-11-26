//! Receiver-side trust policy.
//!
//! Cryptography answers *"who sent this, unmodified?"*. Policy answers
//! *"and is that sender allowed to tell me this?"*. Keeping the two separate
//! is the core idea of agentlock:
//!
//! * A sender is granted a set of [`MessageKind`]s. The secure default grants
//!   every known sender `data` only. Nobody can issue `instruction`s until the
//!   receiving agent's operator says so explicitly.
//! * Auditors can be made mandatory: a message that is not escrowed to them
//!   is rejected, so agents cannot hold conversations their operator cannot read.
//! * Freshness bounds (`max_age`, `max_future_skew`) cap how long a captured
//!   message stays useful and how much replay state must be kept.

use std::collections::HashMap;

use crate::{
    envelope::MessageKind,
    identity::{Fingerprint, PublicIdentity},
};

/// A small set of [`MessageKind`]s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KindSet(u8);

impl KindSet {
    /// Nothing at all: the sender is known but muted.
    pub const NONE: Self = Self(0);
    /// Content only.
    pub const DATA: Self = Self(1 << MessageKind::Data as u8);
    /// Instructions and content.
    pub const ALL: Self = Self(1 << MessageKind::Data as u8 | 1 << MessageKind::Instruction as u8);

    /// Whether `kind` is in the set.
    pub fn contains(self, kind: MessageKind) -> bool {
        self.0 & (1 << kind as u8) != 0
    }

    /// The set plus `kind`.
    #[must_use]
    pub fn with(self, kind: MessageKind) -> Self {
        Self(self.0 | 1 << kind as u8)
    }
}

impl FromIterator<MessageKind> for KindSet {
    fn from_iter<I: IntoIterator<Item = MessageKind>>(iter: I) -> Self {
        iter.into_iter().fold(Self::NONE, Self::with)
    }
}

/// What a receiving agent accepts, and from whom.
#[derive(Clone, Debug)]
pub struct Policy {
    default_allow: KindSet,
    senders: HashMap<Fingerprint, KindSet>,
    required_auditors: Vec<PublicIdentity>,
    max_age_secs: u64,
    max_future_skew_secs: u64,
}

impl Default for Policy {
    /// The strict default: known senders may send `data`; no instructions; a
    /// message is valid for 24 h; clocks may disagree by 5 min; no audit required.
    fn default() -> Self {
        Self {
            default_allow: KindSet::DATA,
            senders: HashMap::new(),
            required_auditors: Vec::new(),
            max_age_secs: 24 * 60 * 60,
            max_future_skew_secs: 5 * 60,
        }
    }
}

impl Policy {
    /// Same as [`Policy::default`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Grant `sender` exactly `kinds` (overrides the default for them).
    #[must_use]
    pub fn allow(mut self, sender: &PublicIdentity, kinds: KindSet) -> Self {
        self.senders.insert(sender.fingerprint(), kinds);
        self
    }

    /// What known senders without an explicit rule may send.
    #[must_use]
    pub fn default_allow(mut self, kinds: KindSet) -> Self {
        self.default_allow = kinds;
        self
    }

    /// Reject any message not escrowed to `auditor`.
    #[must_use]
    pub fn require_audit(mut self, auditor: &PublicIdentity) -> Self {
        if !self
            .required_auditors
            .iter()
            .any(|a| a.fingerprint() == auditor.fingerprint())
        {
            self.required_auditors.push(auditor.clone());
        }
        self
    }

    /// Maximum message age in seconds.
    #[must_use]
    pub fn max_age_secs(mut self, secs: u64) -> Self {
        self.max_age_secs = secs;
        self
    }

    /// Maximum tolerated clock skew into the future, in seconds.
    #[must_use]
    pub fn max_future_skew_secs(mut self, secs: u64) -> Self {
        self.max_future_skew_secs = secs;
        self
    }

    /// The kinds `sender` may send.
    pub fn allowed(&self, sender: &Fingerprint) -> KindSet {
        self.senders
            .get(sender)
            .copied()
            .unwrap_or(self.default_allow)
    }

    /// Auditors every accepted message must be escrowed to.
    pub fn required_auditors(&self) -> &[PublicIdentity] {
        &self.required_auditors
    }

    /// See [`Policy::max_age_secs`].
    pub fn max_age(&self) -> u64 {
        self.max_age_secs
    }

    /// See [`Policy::max_future_skew_secs`].
    pub fn max_future_skew(&self) -> u64 {
        self.max_future_skew_secs
    }

    /// How long a replay guard must remember a message id: anything older is
    /// rejected as expired anyway.
    pub fn replay_window(&self) -> u64 {
        self.max_age_secs.saturating_add(self.max_future_skew_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    #[test]
    fn default_is_data_only() {
        let p = Policy::default();
        let anyone = Identity::generate("anyone").unwrap();
        let allowed = p.allowed(&anyone.fingerprint());
        assert!(allowed.contains(MessageKind::Data));
        assert!(!allowed.contains(MessageKind::Instruction));
    }

    #[test]
    fn explicit_grant_overrides_default() {
        let planner = Identity::generate("planner").unwrap();
        let muted = Identity::generate("muted").unwrap();
        let p = Policy::new()
            .allow(planner.public(), KindSet::ALL)
            .allow(muted.public(), KindSet::NONE);
        assert!(
            p.allowed(&planner.fingerprint())
                .contains(MessageKind::Instruction)
        );
        assert!(!p.allowed(&muted.fingerprint()).contains(MessageKind::Data));
    }

    #[test]
    fn kindset_from_iter() {
        let s: KindSet = [MessageKind::Instruction].into_iter().collect();
        assert!(s.contains(MessageKind::Instruction));
        assert!(!s.contains(MessageKind::Data));
    }
}

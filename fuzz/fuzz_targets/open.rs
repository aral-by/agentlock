//! The full open pipeline on mutated *valid* envelopes: no panics, and nothing
//! but the original bytes is ever accepted.
#![no_main]

use std::sync::LazyLock;

use agentlock::{
    Directory, Envelope, Identity, KindSet, MemoryReplayGuard, MessageKind, Opener, Policy, Sealer,
};
use libfuzzer_sys::fuzz_target;

struct Fixture {
    recipient: Identity,
    directory: Directory,
    policy: Policy,
    original: Vec<u8>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let sender = Identity::generate_at("sender", 1_800_000_000).unwrap();
    let recipient = Identity::generate_at("recipient", 1_800_000_000).unwrap();
    let auditor = Identity::generate_at("auditor", 1_800_000_000).unwrap();
    let directory = Directory::new().with(sender.public()).with(auditor.public());
    let policy = Policy::new()
        .allow(sender.public(), KindSet::ALL)
        .require_audit(auditor.public());
    let original = Sealer::new(&sender)
        .kind(MessageKind::Instruction)
        .to(recipient.public())
        .audited_by(auditor.public())
        .at(1_800_000_000)
        .seal(b"fuzz me")
        .unwrap()
        .to_bytes();
    Fixture { recipient, directory, policy, original }
});

fuzz_target!(|mutation: Vec<(u16, u8)>| {
    let f = &*FIXTURE;
    let mut bytes = f.original.clone();
    for (pos, xor) in mutation {
        let i = pos as usize % bytes.len();
        bytes[i] ^= xor;
    }
    let Ok(envelope) = Envelope::from_bytes(&bytes) else { return };
    let opened = Opener::new(&f.recipient, &f.directory, &f.policy)
        .at(1_800_000_000)
        .open(&envelope, &mut MemoryReplayGuard::new());
    if opened.is_ok() {
        assert_eq!(bytes, f.original, "a modified envelope was accepted");
    }
});

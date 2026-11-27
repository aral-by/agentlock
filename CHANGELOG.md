# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-11-27

### Added

- Threshold custody: `split_identity` / `combine_identity` turn an identity
  (typically the operator's audit key) into *k*-of-*n* key shares.
- `crypto::gf256`: constant-time GF(2⁸) arithmetic, tested exhaustively.
- `crypto::shamir`: Shamir's Secret Sharing over GF(2⁸).
- Key share format with a random set id, identity fingerprint, and SHA-256
  commitments to every share, so tampered shares are identified by index.
- CLI: `agentlock split`, `agentlock recover`, `agentlock audit --share`.
- Fuzz target `key_share`.

## [0.1.0] - 2026-11-26

### Added

- Wire format v1: signed, encrypted envelopes with per-reader X25519 stanzas.
- Verifiable escrow: recipients recompute every stanza from the message key.
- Receiver policies: per-sender `instruction` / `data` grants, required
  auditors, freshness bounds; default data-only.
- Replay protection: in-memory and file-locked guards.
- Padmé length hiding.
- `agentlock` CLI: `keygen`, `export`, `import`, `list`, `seal`, `open`,
  `audit`, `policy init|show`; `--json` output and stable exit codes.
- Examples: Rust prompt-injection scenario, Python agent gate, shell demo.
- Docs: architecture with diagrams, wire format spec, threat model.
- Fuzz targets: envelope, identity, armor, open pipeline.

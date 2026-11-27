# Threat model

agentlock protects **messages between AI agents** that cross a trust
boundary: a queue, a log pipeline, a shared folder, another organisation, or
simply another agent that reads untrusted input. This document states what
that protection covers, and what it deliberately does not.

## System and trust boundaries

```mermaid
flowchart LR
    subgraph OP["Operator (trusted)"]
        op["operator identity<br/>audit key"]
        pol["policies"]
    end

    subgraph A["Agent host A"]
        planner["planner agent"]
    end

    subgraph B["Agent host B"]
        coder["coder agent"]
        tools[("tools: shell, git, deploy")]
    end

    subgraph U["Untrusted"]
        web[("web pages, emails,<br/>user uploads")]
        reader["web-reader agent"]
        net[["transport: queue, broker,<br/>logs, files"]]
        mallory(("network attacker"))
    end

    planner -- "instruction (signed, encrypted)" --> net
    reader -- "data (signed, encrypted)" --> net
    web -. "prompt injection" .-> reader
    net --> coder
    mallory -. "read / modify / replay" .-> net
    coder --> tools
    pol -. "who may instruct" .-> coder
    net -. "escrow copies" .-> op
```

## Assets

| asset | why it matters |
|---|---|
| authority to instruct an agent | instructions drive tools: code, money, infrastructure |
| message confidentiality | prompts carry secrets, customer data, source code |
| message integrity | a single changed word can change an action |
| auditability | operators must be able to reconstruct what agents told each other |

## Adversaries and guarantees

| adversary | capability | guarantee |
|---|---|---|
| **network / broker** | read, drop, reorder, modify, replay, inject | cannot read payloads; any modification is rejected; replays are rejected within the window; forged messages are rejected |
| **prompt injector** | controls content that an agent reads | content arrives labelled `data` from the agent that relayed it; it cannot gain `instruction` authority |
| **compromised low-privilege agent** (e.g. web-reader) | holds its own keys, sends anything | can send only the kinds the recipient's policy grants it; cannot impersonate other agents; with `require_audit`, cannot send unaudited messages |
| **malicious sender vs. auditor** | crafts envelopes with decoy escrow | the recipient detects a decoy at open time (`stanza_mismatch`) |
| **outside agent / stranger** | valid keys, unknown to recipient | rejected (`unknown_sender`) |
| **rogue administrator** (v0.2) | holds one key share of a k-of-n split audit key | learns nothing about the key; needs `k − 1` colluders. A tampered share is identified by index (`CorruptShare`) |
| **signature stripper** | re-signs someone else's envelope under their own key | decryption fails: sender identity is bound into stanza keys and payload AAD |

## Explicit non-goals

These are real risks that agentlock **does not** solve. They are listed so
that nobody relies on it for something it does not do.

1. **A compromised authorised sender.** If `planner` is tricked (by its own
   inputs) into signing a harmful instruction, the signature is valid. The
   label says *who* authorised it, not whether it is *wise*. Keep instruction
   authority narrow and audit it.
2. **The model ignoring labels.** agentlock delivers a trustworthy
   `instruction` / `data` label. The agent harness must enforce it: tools on
   or off, data fenced as quoted material (see `examples/agent_gate.py`). An
   LLM that is merely *told* "this is data" can still be persuaded otherwise.
3. **Forward secrecy against recipient key compromise.** Stanza ephemerals
   are per message, but if a recipient's long-term X25519 secret leaks, past
   messages to that recipient can be decrypted. A ratcheting session mode is
   on the roadmap.
4. **Metadata privacy.** Sender and reader public keys, timestamps, kind and
   padded length are visible in the clear. Observers learn who talks to whom,
   when, and roughly how much.
5. **Threshold custody limits.** k-of-n audit keys are *reconstructed* on
   the machine that runs `audit --share`, so that machine briefly holds the
   full key. The dealer that performs the split is trusted (there is no
   verifiable secret sharing). Share files are protected only by file
   permissions and by whoever holds them.
6. **Endpoint compromise.** Malware that can read `~/.agentlock/identities`
   *is* that agent. Secret keys are protected by file permissions only (the
   CLI refuses keys readable by group or others). OS keychain / HSM support is
   on the roadmap.
7. **Key distribution.** Importing a public identity trusts it as authentic.
   Humans must compare fingerprints out of band; there is no PKI or
   transparency log yet.
8. **Denial of service.** An attacker on the transport can always drop
   messages. agentlock bounds the parser and the payload size (16 MiB), but
   availability is out of scope.
9. **Side channels.** We rely on the constant-time implementations of the
   underlying crates. Our own comparisons on secret-dependent data use
   `subtle`, but no independent side-channel analysis has been done.

## STRIDE summary

| | threat | mitigation |
|---|---|---|
| **S**poofing | impersonate planner | Ed25519 signature + directory lookup by key, never by name |
| **T**ampering | change payload, kind, audience or timestamp | AEAD with the header as AAD, plus a signature over all bytes |
| **R**epudiation | "my agent never said that" | signatures are non-repudiable, and escrow gives the operator a copy |
| **I**nformation disclosure | read prompts in transit or at rest in logs | XChaCha20-Poly1305 under per-message keys; Padmé length hiding |
| **D**enial of service | oversized or malformed input | strict bounded parser, 16 MiB cap, fuzzed |
| **E**levation of privilege | data → instruction (prompt injection) | receiver policy: kinds are granted per sender, default data-only |

## Assurance

- 92 tests, including bit-flips of every byte of a real envelope, sender
  substitution, decoy escrow, replay and freshness boundaries, exhaustive
  GF(2⁸) field axioms, and every 3-of-5 share subset.
- Five `cargo-fuzz` targets: canonical parsing of envelopes, identities and
  key shares, armor, and mutation of valid envelopes through the full open
  pipeline.
- `#![forbid(unsafe_code)]`, `clippy::pedantic` clean, MSRV pinned and
  verified.
- **No external audit has been performed.** Do not use agentlock to protect
  anything whose compromise you could not survive until it has one.

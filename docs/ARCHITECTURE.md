# Architecture

This document walks through agentlock one algorithm at a time. Every diagram
matches a module you can read in isolation; the byte-level details live in
[SPEC.md](SPEC.md), and what all of this does and does not protect against is
in [THREAT_MODEL.md](THREAT_MODEL.md).

- [1. Layers](#1-layers)
- [2. Identities](#2-identities)
- [3. Sealing: the key schedule](#3-sealing-the-key-schedule)
- [4. Stanzas: per-reader key wrapping](#4-stanzas-per-reader-key-wrapping)
- [5. Verifiable escrow](#5-verifiable-escrow)
- [6. Opening: the verification pipeline](#6-opening-the-verification-pipeline)
- [7. Policy: authenticity is not authority](#7-policy-authenticity-is-not-authority)
- [8. Replay protection](#8-replay-protection)
- [9. Audit](#9-audit)
- [10. Length hiding](#10-length-hiding)
- [11. Threshold custody: k-of-n audit keys](#11-threshold-custody-k-of-n-audit-keys)
- [Design decisions](#design-decisions)

---

## 1. Layers

Primitives never know about protocol concepts, and the protocol never
touches raw primitive APIs. Each box below is one file.

```mermaid
flowchart TB
    subgraph CLI["agentlock binary (feature = cli)"]
        main["main.rs<br/>commands, exit codes, JSON"]
        ks["keystore.rs<br/>0600 keys, atomic writes"]
        pf["policy_file.rs<br/>TOML, fail-closed names"]
    end

    subgraph PROTO["protocol layer"]
        seal["seal.rs<br/>Sealer"]
        open["open.rs<br/>Opener: 10-step pipeline"]
        audit["audit.rs<br/>escrow reader"]
        share["share.rs<br/>k-of-n key shares"]
        policy["policy.rs<br/>who may say what"]
        replay["replay.rs<br/>seen-set, file lock"]
        identity["identity.rs<br/>keys, fingerprints, directory"]
        envelope["envelope.rs<br/>wire format, strict parser"]
        armor["armor.rs<br/>PEM-style text"]
    end

    subgraph CRYPTO["crypto layer: one concern per module"]
        kem["kem.rs<br/>X25519 DHKEM + verifiable stanzas"]
        aead["aead.rs<br/>XChaCha20-Poly1305"]
        kdf["kdf.rs<br/>labeled HKDF-SHA-256"]
        pad["padding.rs<br/>Padmé"]
        rng["random.rs<br/>OS CSPRNG"]
        shamir["shamir.rs<br/>secret sharing"]
        gf["gf256.rs<br/>GF(2⁸), constant-time"]
    end

    subgraph VETTED["vetted crates"]
        dalek["ed25519-dalek · x25519-dalek"]
        rc["chacha20poly1305 · hkdf · sha2"]
        gr["getrandom · zeroize · subtle"]
    end

    CLI --> PROTO
    seal --> kem & aead & kdf & pad & rng
    open --> kem & aead & kdf & pad & policy & replay
    audit --> kem & aead
    share --> shamir & rng
    shamir --> gf
    seal & open & audit --> envelope & identity
    kem --> aead & kdf
    CRYPTO --> VETTED
```

The library builds without the CLI (`default-features = false`), so an agent
framework embedding agentlock does not pull in `clap`, `serde` or `toml`.

---

## 2. Identities

An identity is two key pairs under one name: Ed25519 to **sign** (who said
it) and X25519 to **receive** (who can read it). The public half is
self-certified, so nobody can attach their own X25519 key to someone else's
signing key.

```mermaid
flowchart LR
    rng(["OS CSPRNG"]) --> s1["32-byte seed"] & s2["32-byte seed"]
    s1 --> ed["Ed25519 key pair<br/>sign"]
    s2 --> x["X25519 key pair<br/>receive"]

    ed & x & name["name + created_at"] --> msg["'agentlock/v1/identity' ‖ name ‖ ed_pk ‖ x_pk ‖ created_at"]
    msg --> sig["self-signature<br/>Ed25519(ed_sk, msg)"]

    ed & x --> fp["fingerprint<br/>SHA-256('…/fingerprint' ‖ ed_pk ‖ x_pk)[0..16]"]

    sig & fp --> pub[["PublicIdentity<br/>shareable, verified on import"]]
```

On import, `PublicIdentity::from_bytes` rejects:

| check | why |
|---|---|
| trailing bytes / wrong lengths | one canonical encoding per identity |
| weak Ed25519 key (`is_weak`) | small-order keys make forgeries trivial |
| low-order X25519 key | the "shared secret" would be public |
| bad self-signature | X25519 key not endorsed by the signing key |

**Names are petnames.** Trust is anchored in the fingerprint, which a human
compares out of band. The CLI refuses to silently replace a contact whose name
is already bound to a different fingerprint.

---

## 3. Sealing: the key schedule

One random message key `mk` encrypts the payload once. Everything else is
*derived* from `mk` or from a Diffie-Hellman output with a unique HKDF label,
so no key or nonce is ever reused.

```mermaid
flowchart TB
    rng(["OS CSPRNG"]) --> mk["mk: 32-byte message key"]
    rng --> id["msg_id: 16 random bytes"]

    subgraph S["for each reader R: recipients and auditors"]
        direction TB
        esk["esk = HKDF(mk, salt=msg_id,<br/>'stanza-ephemeral', [role, R, sender])"]
        ss["ss = X25519(esk, R)"]
        wk["k, n = HKDF(ss, salt=epk ‖ R,<br/>'stanza-wrap', [role, sender, msg_id])"]
        st["stanza = role ‖ R ‖ epk ‖ AEAD(k, n, mk)"]
        esk --> ss --> wk --> st
    end

    mk --> esk
    id --> esk

    st --> hdr["header<br/>magic ‖ version ‖ kind ‖ sender ‖ created_at ‖ msg_id ‖ stanzas"]

    mk --> pk["k_p, n_p = HKDF(mk, salt=msg_id, 'payload')"]
    payload(["payload"]) --> padded["Padmé pad"]
    pk & padded & hdr --> ct["ciphertext = XChaCha20-Poly1305(k_p, n_p,<br/>AAD = header, padded)"]

    hdr & ct --> sig["signature = Ed25519(sender_sk,<br/>'agentlock/v1/envelope' ‖ header ‖ len ‖ ciphertext)"]
    sig --> env[["Envelope"]]
```

Three bindings make the envelope tamper-evident from every angle:

1. **The header is AEAD associated data**: changing the kind, sender, time,
   id or audience breaks payload decryption, even for someone who knows `mk`.
2. **Stanza keys are bound to `(role, sender, msg_id)`**: a stanza cannot be
   moved to another message, another sender, or from "auditor" to "recipient".
3. **The signature covers every byte**: the sender commits to the content
   *and* to exactly who can read it.

---

## 4. Stanzas: per-reader key wrapping

The stanza construction is a Diffie-Hellman KEM in the style of HPKE
(RFC 9180) `DHKEM(X25519, HKDF-SHA256)`, followed by an AEAD key wrap. The
only departure from HPKE is where the ephemeral secret comes from (section 5).

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender
    participant R as Reader (X25519 key R)

    Note over S: knows mk, msg_id, role, R
    S->>S: esk = HKDF(mk, msg_id, "stanza-ephemeral", [role, R, sender])
    S->>S: epk = esk·G, ss = esk·R (reject all-zero)
    S->>S: k, n = HKDF(ss, epk‖R, "stanza-wrap", [role, sender, msg_id])
    S->>R: stanza = (role, R, epk, AEAD_k,n(mk))
    R->>R: ss = r·epk (reject all-zero)
    R->>R: k, n = HKDF(ss, epk‖R, "stanza-wrap", [role, sender, msg_id])
    R->>R: mk = AEAD⁻¹_k,n(wrapped)
```

Every HKDF call goes through `kdf::derive`, which builds
`info = "agentlock/v1" ‖ 0 ‖ label ‖ 0 ‖ (u16 len ‖ item)*`. The
length-prefixed context makes the encoding injective (`["ab","c"]` ≠
`["a","bc"]`), and the version string ensures that keys can never collide
across protocol versions.

---

## 5. Verifiable escrow

**The problem.** "Every message must be escrowed to the operator" is
worthless if the recipient cannot check the escrow. With random ephemerals, a
malicious sender can hand the recipient the real `mk` and the auditor a decoy.
The recipient decrypts fine, the policy check "is there an audit stanza?"
passes, and the operator discovers the deception only when they try to read the log.

**The fix.** Each stanza's ephemeral secret is a PRF of `mk`
(`esk = HKDF(mk, …)`), so each stanza is a *deterministic function* of `mk`
and public values. Whoever holds `mk` can recompute every stanza byte for byte.

```mermaid
sequenceDiagram
    participant S as Sender
    participant C as Recipient (coder)
    participant O as Auditor (operator)

    alt honest sender
        S->>C: stanza_C = Wrap(mk → C)
        S->>O: stanza_O = Wrap(mk → O)
        C->>C: mk = Unwrap(stanza_C)
        C->>C: recompute Wrap(mk → O) == stanza_O ✓
        Note over C: accept: operator can read this
    else decoy escrow
        S->>C: stanza_C = Wrap(mk → C)
        S->>O: stanza_O' = Wrap(mk' → O), with mk' ≠ mk
        C->>C: mk = Unwrap(stanza_C)
        C->>C: recompute Wrap(mk → O) ≠ stanza_O' ✗
        Note over C: reject: stanza_mismatch
    end
```

**Cost to confidentiality: none against outsiders.** `esk` is pseudorandom
under the uniformly random, secret `mk`. A legitimate reader learns other
readers' wrapping keys, but those protect only `mk`, which that reader already
holds. Bonus: all recipients are guaranteed to have received *the same*
message key, so a sender cannot show different recipients different content
under one signature.

The comparison is constant-time (`subtle::ConstantTimeEq`). The regression
test is `open::tests::decoy_audit_stanza_is_detected`.

---

## 6. Opening: the verification pipeline

The order is part of the security design. Steps 1–6 use **only public data**,
so no secret key operation runs for a message that is not addressed to us,
is not authentic, or is not allowed. Replay state is written **last**, so a
rejected message never consumes a replay slot.

```mermaid
flowchart TD
    in(["untrusted bytes"]) --> parse{"strict parse<br/>canonical, bounded"}
    parse -- malformed --> E1["error: malformed"]
    parse --> a{"1 · addressed?<br/>recipient stanza for my X25519 key"}
    a -- no --> R1["not_for_me"]
    a --> b{"2 · identify<br/>sender key in directory?"}
    b -- no --> R2["unknown_sender"]
    b --> c{"3 · authenticate<br/>Ed25519 verify_strict"}
    c -- no --> R3["bad_signature"]
    c --> d{"4 · fresh?<br/>age ≤ max_age, skew ≤ max_skew"}
    d -- no --> R4["expired / from_the_future"]
    d --> e{"5 · authorize<br/>sender may send this kind?"}
    e -- no --> R5["kind_not_allowed"]
    e --> f{"6 · escrow present<br/>stanza for each required auditor?"}
    f -- no --> R6["audit_missing"]
    f --> g{"7 · unwrap mk"}
    g -- fail --> R7["undecryptable"]
    g --> h{"8 · escrow verified<br/>recompute every stanza"}
    h -- mismatch --> R8["stanza_mismatch"]
    h --> i{"9 · decrypt + unpad<br/>AAD = header"}
    i -- fail --> R9["undecryptable"]
    i --> j{"10 · replay guard<br/>(sender, msg_id) new?"}
    j -- seen --> R10["replay"]
    j --> ok(["Opened: sender, kind, payload"])

    classDef reject fill:#fde8e8,stroke:#c53030,color:#742a2a
    classDef pass fill:#e6fffa,stroke:#2c7a7b,color:#234e52
    class R1,R2,R3,R4,R5,R6,R7,R8,R9,R10,E1 reject
    class ok pass
```

Every rejection carries a stable `code()` and a `class()`
(verification / policy / replay), which the CLI maps to exit codes
10 / 11 / 12.

---

## 7. Policy: authenticity is not authority

Cryptography answers *"did the web-reader agent really send this?"*. Policy
answers *"and may the web-reader tell me what to do?"*. Conflating the two is
what makes prompt injection work across agent boundaries.

```mermaid
flowchart LR
    m(["authenticated message<br/>sender S, kind K"]) --> rule{"explicit rule<br/>for S?"}
    rule -- yes --> set1["allowed = rule(S)"]
    rule -- no --> set2["allowed = default<br/>(secure default: data only)"]
    set1 & set2 --> check{"K ∈ allowed?"}
    check -- yes --> trust["trust label = K<br/>instruction → may drive tools<br/>data → context only"]
    check -- no --> rej["reject: kind_not_allowed"]
```

| default | value | rationale |
|---|---|---|
| `default` | `["data"]` | nobody can instruct until the operator says so |
| `max_age` | 24 h | bounds replay state and stale-command risk |
| `max_future_skew` | 5 min | tolerates clock drift, not post-dated orders |
| `require_audit` | none | opt-in, but one line in the policy file |

In the CLI, policy files name contacts. **Unknown names are a hard error**
(fail closed): a typo must never silently weaken or strengthen a policy.

---

## 8. Replay protection

A captured, perfectly valid message can be re-delivered. The guard remembers
`(sender fingerprint, msg_id)` for exactly as long as the message could still
pass the freshness check, so its state is bounded by `max_age + max_skew`.

```mermaid
stateDiagram-v2
    [*] --> Unknown
    Unknown --> Recorded: first accept<br/>forget_after = created_at + window
    Recorded --> Rejected: same (sender, msg_id) again
    Rejected --> Recorded
    Recorded --> Pruned: now > forget_after
    Pruned --> [*]: would fail freshness anyway
```

`FileReplayGuard` takes an exclusive advisory lock (`File::lock`), so
concurrent `agentlock open` processes for the same identity cannot both
accept the same message. `MemoryReplayGuard` serves long-running agents.

---

## 9. Audit

The auditor's view differs from a recipient's on purpose. It **never
enforces policy** and **never touches replay state** (an auditor wants to see
the rejected escalation attempts too), and it **reports** cryptographic
failures instead of hiding them.

```mermaid
sequenceDiagram
    participant L as Message log
    participant A as Auditor
    participant D as Auditor's directory

    loop every armored block
        L->>A: envelope
        A->>A: find Role::Audit stanza for my key
        alt no escrow stanza
            A-->>A: report "not readable" (a finding in itself)
        else escrowed
            A->>D: look up sender key
            D-->>A: Verified / BadSignature / Unknown
            A->>A: unwrap mk, recompute all stanzas
            A->>A: decrypt payload
            A-->>A: record: sender status, kind, recipients, consistency, payload
        end
    end
```

---

## 10. Length hiding

Ciphertext length reveals plaintext length. Agentlock pads with **Padmé**
(Nikitin et al., PETS 2019): the padded length leaks only `O(log log L)`
bits of `L`, at most about 12 % overhead (less for larger messages).

| payload bytes | padded to | overhead |
|---:|---:|---:|
| 9 | 10 | 11 % |
| 100 | 104 | 4 % |
| 1 000 | 1 024 | 2.4 % |
| 1 025 | 1 088 | 6 % |
| 1 000 000 | 1 015 808 | 1.6 % |

The padded plaintext is `payload ‖ 0x80 ‖ 0x00*`, so no separate length field is needed.

---

## 11. Threshold custody: k-of-n audit keys

The audit identity can read every escrowed message, which makes it the most
valuable key in the system. v0.2 removes the single point of trust: the key
is split among `n` administrators, and any `k` of them must cooperate to use
it. Fewer than `k` learn **nothing**. This is not merely "hard to compute":
the shares are information-theoretically independent of the key.

### The mathematics

For every byte `s` of the secret identity, the dealer picks a random
polynomial of degree `k − 1` over GF(2⁸) whose constant term is `s`. Share
`i` is the point `(i, f(i))`.

```mermaid
flowchart LR
    s(["secret byte s"]) --> f["f(x) = s + a₁x + a₂x²<br/>a₁, a₂ uniformly random<br/>(k = 3)"]
    f --> p1["share 1: (1, f(1))"]
    f --> p2["share 2: (2, f(2))"]
    f --> p3["share 3: (3, f(3))"]
    f --> p4["share 4: (4, f(4))"]
    f --> p5["share 5: (5, f(5))"]
    p1 & p3 & p5 --> L["Lagrange interpolation at x = 0<br/>f(0) = Σ yᵢ · Π xⱼ / (xⱼ − xᵢ)"]
    L --> r(["s"])
```

Why `k − 1` shares reveal nothing: through any `k − 1` points and **any**
candidate value `(0, s′)` passes exactly one polynomial of degree `k − 1`.
Every secret is equally consistent with what the coalition holds.
`shamir::tests::k_minus_one_shares_are_consistent_with_every_secret`
checks this for all 256 candidates.

**Why GF(2⁸) and not the integers?** Interpolation divides, so the
arithmetic must happen in a field. Working mod a prime `p > 256` would
create values that no longer fit in a byte. GF(2⁸) has exactly 256 elements:
one byte in, one byte out, and addition is XOR.

**Field arithmetic is constant-time.** The usual log/exp lookup tables leak
operands through cache timing. `gf256::mul` is an 8-round, branch-free shift
and XOR loop with mask-based selection, and `inv(a) = a²⁵⁴` (Fermat). It is
tested exhaustively against a reference implementation on all 65 536
products, and against the FIPS-197 vectors.

### Splitting

```mermaid
sequenceDiagram
    autonumber
    participant D as Dealer (operator machine)
    participant A1 as Admin 1
    participant A2 as Admin 2
    participant An as Admin n

    D->>D: secret = encode(operator identity)
    D->>D: raw shares = Shamir.split(secret, k, n)
    D->>D: set_id ← 16 random bytes
    D->>D: cᵢ = SHA-256("…/key-share" ‖ set_id ‖ i ‖ yᵢ) for all i
    D->>D: test: combine(first k shares) has the same fingerprint
    D->>A1: share 1 = (k, n, 1, set_id, fingerprint, y₁, [c₁ … cₙ])
    D->>A2: share 2 = (k, n, 2, set_id, fingerprint, y₂, [c₁ … cₙ])
    D->>An: share n = (…)
    D->>D: --remove-original: delete the full key
```

### Combining

Shamir alone cannot tell a wrong answer from a right one: `k` garbage
shares interpolate to garbage. Every layer around it exists to turn
"wrong result" into a **specific, early error**:

```mermaid
flowchart TD
    in(["≥ 1 share files"]) --> p{"parse<br/>own commitment cᵢ matches yᵢ?"}
    p -- no --> e1["CorruptShare(i)<br/>names the bad share"]
    p --> m{"same set_id, k, n, fingerprint,<br/>and identical commitment lists?"}
    m -- no --> e2["ShareMismatch<br/>different splits mixed"]
    m --> d{"distinct indices?"}
    d -- no --> e3["DuplicateShare(i)"]
    d --> c{"count ≥ k?"}
    c -- no --> e4["NotEnoughShares<br/>refuse, never guess"]
    c --> l["Lagrange-interpolate every byte"]
    l --> v{"parses as an identity whose<br/>fingerprint is the recorded one?"}
    v -- no --> e5["ShareReconstruction"]
    v --> ok(["identity, in memory only<br/>zeroized on drop"])

    classDef reject fill:#fde8e8,stroke:#c53030,color:#742a2a
    classDef pass fill:#e6fffa,stroke:#2c7a7b,color:#234e52
    class e1,e2,e3,e4,e5 reject
    class ok pass
```

`agentlock audit --share a --share b --share c log` reconstructs the auditor
in memory, reads the log and drops (zeroizes) the key. `agentlock recover`
writes it back to the keystore, for disaster recovery.

### What it does not do

- **The combining machine sees the whole key** while it is in use.
  Threshold *decryption*, where shares never meet, needs threshold ECDH and
  interactive protocols. That is a candidate for a later version.
- **The dealer is trusted.** Commitments catch tampering *after* the split,
  not a dealer who hands out inconsistent shares. Feldman/Pedersen
  verifiable secret sharing would close this, at the cost of moving to a
  prime-order group.

---

## Design decisions

**Why not JOSE (JWS + JWE), COSE, or age?** All three are good formats, and
agentlock reuses their ideas. What none of them provides out of the box:

| need | JWS+JWE / COSE | age | agentlock |
|---|---|---|---|
| sign **and** encrypt, bound together | two layers, easy to mis-nest | encrypt only | one envelope |
| audience covered by signature | no | n/a | yes |
| verifiable escrow to an auditor | no | no | yes (§5) |
| sender authorization (`instruction` / `data`) | no | no | yes (§7) |
| replay protection | app-defined | no | built in (§8) |
| algorithm agility | yes (and its CVE history) | no | no, by design |

**No algorithm negotiation.** A version byte selects one fixed suite. If a
primitive ever needs replacing, that is version 2, with new HKDF labels.

**Encrypt-then-sign, with the signature over everything.** Combined with
AAD binding of the sender identity, this blocks both signature stripping (an
attacker re-signing someone else's ciphertext, see
`tests/protocol.rs::sender_substitution_is_detected`) and surreptitious
forwarding (the signature names the intended audience).

**Strict, canonical parsing.** No optional fields, no trailing bytes, no
duplicate stanzas, reserved flags must be zero. The `envelope` fuzz target
asserts `to_bytes(from_bytes(x)) == x` for every accepted input.

**No `unsafe`.** `#![forbid(unsafe_code)]` crate-wide via `[lints]`. Secret
material is `Zeroizing` and never appears in `Debug` output.

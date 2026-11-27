# agentlock wire format, version 1

Status: **draft**. The format may change before 1.0, and any such change bumps
the version byte and every HKDF label.

Conventions: `‖` is concatenation, integers are unsigned big-endian, and
`[n]` is a fixed-length byte string. A parser MUST reject trailing bytes,
non-zero reserved fields and out-of-range lengths. Every valid object has
exactly one encoding.

## Primitives (suite 1, the only suite)

| role | primitive | reference |
|---|---|---|
| signatures | Ed25519, verified with `verify_strict` (rejects non-canonical `S` and small-order `R`/`A`) | RFC 8032 |
| key agreement | X25519; all-zero shared secrets rejected | RFC 7748 |
| KDF | HKDF-SHA-256 | RFC 5869 |
| AEAD | XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha |
| fingerprint hash | SHA-256 | FIPS 180-4 |
| padding | Padmé | Nikitin et al., PETS 2019 |

## Key derivation

```
derive(ikm, salt, label, ctx[]) =
    HKDF-SHA-256(ikm, salt, info, L)
    info = "agentlock/v1" ‖ 0x00 ‖ label ‖ 0x00 ‖ for c in ctx: u16(len(c)) ‖ c
```

| label | ikm | salt | ctx | output |
|---|---|---|---|---|
| `stanza-ephemeral` | mk | msg_id | role, reader_x25519_pk, sender_ed25519_pk | 32-byte X25519 secret (clamped by X25519) |
| `stanza-wrap` | X25519 shared secret | epk ‖ reader_x25519_pk | role, sender_ed25519_pk, msg_id | 32-byte key ‖ 24-byte nonce |
| `payload` | mk | msg_id | (none) | 32-byte key ‖ 24-byte nonce |

`role` is encoded as a single byte. Every key is used for exactly one AEAD
operation.

## Envelope

```
envelope = header ‖ u32(len(ct)) ‖ ct ‖ sig[64]

header   = "ALCK"            magic
         ‖ u8   version      = 1
         ‖ u8   flags        = 0 (reserved)
         ‖ u8   kind         1 = instruction, 2 = data
         ‖ [32] sender       Ed25519 public key
         ‖ u64  created_at   Unix seconds
         ‖ [16] msg_id       random
         ‖ u8   n            1 ≤ n ≤ 32
         ‖ stanza × n

stanza   = u8   role         1 = recipient, 2 = audit
         ‖ [32] reader       reader's X25519 public key
         ‖ [32] epk          stanza ephemeral public key
         ‖ [48] wrapped      AEAD(k, nonce, aad = "", mk)
```

Constraints:

- At least one stanza has `role = 1`.
- No two stanzas share the same `(role, reader)`.
- `17 ≤ len(ct) ≤ padme(2^24 + 1) + 16`.

### Payload

```
padded = payload ‖ 0x80 ‖ 0x00 × (padme(len(payload) + 1) − len(payload) − 1)
k, n   = derive(mk, msg_id, "payload", [])
ct     = XChaCha20-Poly1305-Encrypt(k, n, aad = header, padded)
```

`padme(L)`: if `L < 2` return `L`. Otherwise let `E = ⌊log₂ L⌋`,
`S = ⌊log₂ E⌋ + 1`, `m = 2^(E−S) − 1`, and return `(L + m) & ¬m`.

### Signature

```
sig = Ed25519-Sign(sender_sk, "agentlock/v1/envelope" ‖ 0x00 ‖ header ‖ u32(len(ct)) ‖ ct)
```

### Stanza construction

```
esk  = derive(mk, msg_id, "stanza-ephemeral", [role, reader, sender])
epk  = X25519(esk, 9)
ss   = X25519(esk, reader)                    abort if ss = 0^32
k, n = derive(ss, epk ‖ reader, "stanza-wrap", [role, sender, msg_id])
wrapped = XChaCha20-Poly1305-Encrypt(k, n, aad = "", mk)
```

A reader holding `mk` MUST recompute every stanza in the envelope and reject
on any mismatch (see ARCHITECTURE.md §5).

## Opening order

A conforming opener performs these checks in this order and MUST NOT update
replay state unless all of them pass:

1. a stanza with `role = 1` names the opener's X25519 key (`not_for_me`)
2. `sender` is a known identity (`unknown_sender`)
3. `verify_strict(sender, sig)` (`bad_signature`)
4. `created_at ≤ now + max_future_skew` and `now − created_at ≤ max_age` (`from_the_future`, `expired`)
5. the policy allows `kind` from `sender` (`kind_not_allowed`)
6. a `role = 2` stanza exists for each required auditor (`audit_missing`)
7. unwrap `mk` from the opener's stanza (`undecryptable`)
8. recompute all stanzas from `mk` (`stanza_mismatch`)
9. decrypt and unpad the payload (`undecryptable`)
10. `(sender fingerprint, msg_id)` is unseen within `max_age + max_future_skew` (`replay`)

## Public identity

```
public = "ALPK" ‖ u8(1) ‖ u8(len(name)) ‖ name
       ‖ [32] ed25519_pk ‖ [32] x25519_pk ‖ u64 created_at ‖ [64] self_sig

self_sig = Ed25519-Sign(ed25519_sk,
    "agentlock/v1/identity" ‖ 0x00 ‖ u8(len(name)) ‖ name ‖ ed25519_pk ‖ x25519_pk ‖ u64 created_at)

name ∈ [a-z0-9][a-z0-9._-]{0,63}

fingerprint = SHA-256("agentlock/v1/fingerprint" ‖ 0x00 ‖ ed25519_pk ‖ x25519_pk)[0..16]
```

Fingerprints are displayed as eight hyphen-separated groups of four lowercase
hex digits. Importers MUST reject weak Ed25519 keys, low-order X25519 keys and
invalid self-signatures.

## Secret identity

```
secret = "ALSK" ‖ u8(1) ‖ u8(len(name)) ‖ name
       ‖ [32] ed25519_seed ‖ [32] x25519_secret ‖ u64 created_at
```

The public identity, including its self-signature, is re-derived from the
secret (Ed25519 signing is deterministic). Version 1 stores secrets
unencrypted, protected by filesystem permissions; see the roadmap.

## Key share (threshold custody)

A secret identity is split byte-wise with Shamir's scheme over GF(2⁸),
reduction polynomial `x⁸ + x⁴ + x³ + x + 1` (0x11B). Share `i` holds
`yᵢ[j] = fⱼ(i)`, where `fⱼ` is a uniformly random polynomial of degree
`k − 1` with `fⱼ(0) = secret[j]`.

```
share = "ALKS" ‖ u8(1) ‖ u8 k ‖ u8 n ‖ u8 i
      ‖ [16] set_id ‖ [16] fingerprint
      ‖ u8(len(name)) ‖ name
      ‖ u16(len(y)) ‖ y
      ‖ [32] c₁ ‖ … ‖ [32] cₙ

cᵢ = SHA-256("agentlock/v1/key-share" ‖ 0x00 ‖ set_id ‖ u8 i ‖ yᵢ)
```

Constraints: `2 ≤ k ≤ n ≤ 255`, `1 ≤ i ≤ n`, `1 ≤ len(y) ≤ 1024`.

A parser MUST reject a share whose `cᵢ` does not match its own `yᵢ`. A
combiner MUST reject shares that disagree on any of `set_id`, `k`, `n`,
`fingerprint`, `name` or the commitment list, as well as duplicate indices
and fewer than `k` shares. It MUST check that the interpolated secret parses
as a secret identity with the recorded fingerprint.

## Armor

```
-----BEGIN AGENTLOCK <LABEL>-----
<standard base64, 64 columns>
-----END AGENTLOCK <LABEL>-----
```

The labels are `MESSAGE`, `PUBLIC IDENTITY`, `SECRET IDENTITY` and `KEY SHARE`. Decoders
ignore ASCII whitespace inside the body. `decode` accepts exactly one block,
surrounded only by whitespace. `decode_all` (used for audit logs) ignores text
between blocks.

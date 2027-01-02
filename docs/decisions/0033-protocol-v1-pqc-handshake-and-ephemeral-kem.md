# 0033: Protocol v1 (`TD1`) post-quantum handshake and mutual ephemeral ML-KEM-768

- **Status:** Proposed, 28 December 2026 (`#49`; amended 29 December 2026 for `(a4)` downgrade binding and Option A mutual ephemeral `ML-KEM-768`)
- **Amends:** [0002](0002-protocol-v0.md) (*Protocol v0*), coordinated with [0013](0013-ghost-ring-accounts.md) (*Ghost Ring accounts*)
- **Context:**
  Protocol `v0` (`TD0`, [0002](0002-protocol-v0.md)) executes `CPace` (Ristretto255), exchanges certificates inside `"confirm"`, exchanges `HINTS` (carrying supported `versions`), runs `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b`, performs a one-way `ML-KEM-768` encapsulation, and derives session and SAS keys via `derive_key("totaldrop TD0 ...", h || ss)`.

  Full-stack cryptographic analysis and co-maintainer review of `totaldrop-core#50` identified six hardening requirements before enabling Protocol `v1` (`TD1`) across native clients and Ghost Ring devices:
  1. **Certificate-before-version ordering:** Deployed `v0` devices exchange certificates in `"confirm"` before `"hints"` and reject any certificate with `version != 0`. Consequently, `pairing::VERSIONS` MUST stay `[0]` until `v1` peers negotiate protocol capabilities *before* issuing certificates via a dedicated endpoint/header (e.g. `/v1/mailbox/<nameplate>`), because `v0` peers abort on an unexpected phase after `"pake"`.
  2. **Silent downgrade on ad-hoc and long-term relationships:** Negotiating before `"confirm"` exposes ad-hoc codes to a malicious mailbox server stripping `1` from both peers' unauthenticated capability offers. Saved Contacts and Ghost Ring devices enforce `min_version = 1`, while ad-hoc transfers MUST re-verify the negotiated version inside CPace-sealed `"hints"` — even when the negotiated result is `0`.
  3. **Key-role separation for post-quantum forward secrecy:** `DeviceKeys` bundles long-term signing seeds (`Ed25519`, `ML-DSA-65`) together with `static_secret` (`X25519`) and `kem_seed` (`ML-KEM-768`). Keeping `ML-KEM-768` decapsulation seeds in a persistent keystore risks Harvest-Now-Decrypt-Later exposure. Likewise, the `TD1` `X25519` static key (`EphemeralStaticPublic`) is strictly **per transfer** (never stored in `IdentityKeys`) and dropped after the Noise handshake.
  4. **Mutual post-quantum authentication and forward secrecy (Option A):** One-way encapsulation to the responder's KEM key leaves the initiator's KEM key unused, so an attacker breaking `X25519` with the PSK could replay a captured initiator certificate. Mutual ephemeral `ML-KEM-768` encapsulation performed inline inside Noise `XXpsk3` messages `m2` and `m3` (`+1,072 B` vs. a single encapsulation, `+0 RTT`) binds both peers' live KEM keys into the session keys and SAS. On ad-hoc codes, note that both the PSK and sealed `hints` still rely on classical `CPace` over Ristretto255; mutual `ML-KEM-768` authenticates a device only when its identity is already known or users compare the verification words.
  5. **Hedged FIPS 204 signing:** Long-term `ML-DSA-65` signing keys use FIPS 204 Algorithm 2 hedged signing (mixing 32 bytes of fresh OS CSPRNG randomness per signature) to mitigate fault-injection and physical side-channel attacks; `IdentityKeys::sign_hybrid_deterministic` is restricted to `#[cfg(test)]` (legacy `DeviceKeys::sign_pq`, `DeviceKeys::sign_hybrid`, and `pairing::issue_certificate_for_version` remain `pub` and unreachable from `pairing::run()` while `VERSIONS = [0]`).
  6. **Complete KEM and certificate transcript binding:** Binding both `(pk, ct, ss)` triples alongside the Noise handshake hash `h` (4,672 bytes total) and hashing both canonically re-encoded hybrid `v1` certificates into `prologue_v1` closes transcript-malleability and certificate-rekeying edge cases.

- **Options Considered:**
  1. **Keep `TD0` unchanged and advertise `[1, 0]` inside `HINTS`:** Rejected — breaks deployed `v0` peers that exchange and reject `v1` certificates before `"hints"` is read.
  2. **Introduce a breaking cutover dropping `v0` immediately:** Rejected — strands existing `v0` clients during staged multi-platform rollouts.
  3. **One-way KEM encapsulation with initiator ML-DSA handshake-hash signature:** Rejected — while a single encapsulation to an ephemeral responder key already provides post-quantum forward secrecy for the whole session on both sides, adding an `ML-DSA-65` handshake signature costs `3,309 B` and an extra signing step compared with Option A's inline mutual `ML-KEM-768` (`+1,072 B`, `+0 RTT`).
  4. **Specify `TD1` (`v1`) additively with `(a4)` sealed-hints downgrade check and Option A inline `m2`/`m3` mutual ephemeral `ML-KEM-768`, keeping `VERSIONS = [0]` until all gating criteria pass (Selected).**

- **Decision:** Option 4.

  ### 1. Pre-`confirm` Negotiation & Authenticated `(a4)` Anti-Downgrade Check
  - `pairing::VERSIONS` remains `[0]` until all gating requirements below are met.
  - Because `v0` peers error on an unexpected mailbox phase after `"pake"`, `TD1` capability negotiation runs on a dedicated endpoint/header (such as `/v1/mailbox/<nameplate>`).
  - **Ad-hoc `(a4)` rule:** Each peer repeats its real `versions` list inside CPace-sealed `"hints"`. Both peers MUST invoke `pairing::verify_hints_versions(negotiated, local_versions, hints_versions)` — **even when `negotiated == 0`** — and abort with `Mood::Scary` (`Error::WrongCode`) if the highest common version differs from `negotiated`. Legacy `v0` peers send `[0]` in `"hints"`, so `[1, 0]` vs `[0]` still agrees on `0` while a server stripping `1` between two `v1` peers is detected immediately. **Classical CPace limit:** Because both the sealed `hints` and the Noise PSK rest on `CPace` over Ristretto255, an active attacker able to break `CPace` during the transfer can forge the version lists and, at first contact, present their own valid certificate; mutual `ML-KEM-768` authenticates a peer only when its long-term identity is already known or users compare the verification words.
  - **Long-term floor:** Saved Contacts and Ghost Ring transfers MUST invoke `negotiate_version_min(local, peer, 1)`, rejecting any session that cannot agree on a version `>= 1`.

  ### 2. Strict Key Separation (`IdentityKeys`, `EphemeralStaticPublic`, `EphemeralKem`)
  - Long-term keystore material is restricted to `totaldrop_crypto::identity::IdentityKeys` (`Ed25519` + `ML-DSA-65` signing seeds only; no `Clone`, no `kem_seed`, no `static_secret`, `ZeroizeOnDrop`, redacted `Debug`).
  - Per-transfer `X25519` static public keys are typed as `totaldrop_core::pairing::EphemeralStaticPublic`; their private scalar lives solely for one Noise `XXpsk3` handshake and is never persisted in `IdentityKeys`.
  - Per-transfer `ML-KEM-768` keys use `totaldrop_crypto::identity::EphemeralKem` (no `Clone`, `ZeroizeOnDrop`, redacted `Debug`), generated **in place** to avoid leaving a stack copy of the 64-byte seed. Its `decapsulate(self, ciphertext)` method **consumes `self`** and returns `Zeroizing<[u8; 32]>`. Before calling `decapsulate(self, ...)`, handshake integration MUST verify `state.get_remote_static() == cert.static_key`.
  - Test-only helpers (`EphemeralKem::from_seed`, `IdentityKeys::sign_hybrid_deterministic`) are gated behind `#[cfg(test)]`.
  - `ML-KEM-768` uses **implicit rejection**: a corrupted ciphertext of exact length `1,088 B` returns `Ok` with an unrelated pseudorandom secret; only key confirmation (AEAD tag / transcript MAC) detects tampering.

  ### 3. Hedged FIPS 204 `ML-DSA-65` Signatures
  - `IdentityKeys::sign_hybrid_hedged` invokes `ExpandedSigningKey::<MlDsa65>::sign_randomized` with `HYBRID_CERT_CONTEXT` and OS CSPRNG randomness (`getrandom::fill`).
  - Signatures verify identically under `verify_hybrid_signature` (strict AND-combiner across `Ed25519` and `ML-DSA-65`).
  - `issue_ephemeral_v1_certificate(identity, static_public: EphemeralStaticPublic, ephemeral_kem)` constructs a `CERT_VERSION_V1` certificate signed with `sign_hybrid_hedged`.

  ### 4. Domain-Separated `TD1` KDF with Mutual Ephemeral `ML-KEM-768` (Option A, 4,672 B)
  Inline encapsulation adds `+1,072 B` total over one-way KEM with `+0 RTT`:
  - Responder encapsulates to `initiator_cert.kem_key` inside Noise `m2` payload (`ct_r2i`, `1,088 B`; carried before `psk` is mixed, encrypted under `ee+es`, and safe under implicit rejection once authenticated by `m3` and `Control::Confirm`).
  - Initiator encapsulates to `responder_cert.kem_key` inside Noise `m3` payload (`ct_i2r`, `1,088 B`).

  `totaldrop-crypto` defines three `TD1` context strings:
  - `Purpose::Td1SessionI2R`: `"totaldrop TD1 session i2r"`
  - `Purpose::Td1SessionR2I`: `"totaldrop TD1 session r2i"`
  - `Purpose::Td1Sas`: `"totaldrop TD1 sas"`

  `session_keys_v1(&Td1Transcript)` and `verification_indices_v1(&Td1Transcript)` validate exact input lengths and concatenate the fixed **4,672-byte** transcript inside a `Zeroizing` buffer:
  ```text
  h (64 B)
    || pk_I (1184 B) || ct_r2i (1088 B) || ss_r2i (32 B)
    || pk_R (1184 B) || ct_i2r (1088 B) || ss_i2r (32 B)
  ```
  `session_keys_v1` returns `(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)`.

  ### 5. Certificate-Bound Noise Prologue (`prologue_v1`)
  `totaldrop_core::secure::prologue_v1(mailbox_id, initiator_cert: &Certificate, responder_cert: &Certificate)` calls `.encode()` internally so callers cannot pass raw unnormalized wire bytes, returning a fixed 91-byte prologue:
  ```text
  b"totaldrop/1" (11 B)
    || mailbox_id (16 B)
    || BLAKE3(initiator_cert.encode()) (32 B)
    || BLAKE3(responder_cert.encode()) (32 B)
  ```
  Role order (initiator before responder) is fixed and asymmetric. Any 1-bit change in either certificate changes `h` and causes Noise `XXpsk3` decryption to fail. Note: in `XXpsk3`, message 1 fails because `h` diverges as AEAD associated data on the empty-payload tag (`snow`'s key schedule `ck` mixes `e` only), **not** peer authentication — the PSK is mixed in message 3.

- **Residual Upstream Library Caveats:**
  - `ml-kem 0.3.4` (`Seed` is `Copy` without `ZeroizeOnDrop`; `pke.rs` leaves transient `sigma`/`s`/`e` stack temporaries) and `ml-dsa 0.1.3` (`Seed` is `Copy`; `signing.rs` leaves transient `rnd`/`rhopp` and rejection-sampling temporaries unzeroized on the stack). Wrapper types (`EphemeralKem`, `IdentityKeys`, `Zeroizing<Seed>`, `Zeroizing<[u8; 32]>`) scrub owned/heap buffers on drop.

- **Mandatory Gates Before Changing `pairing::VERSIONS` from `[0]`:**
  1. Complete `/v1/mailbox/<nameplate>` capability framing across `totaldrop-servers` and clients, with `(a4)` sealed-hints verification enforced on both `v0` and `v1` results.
  2. Wire inline `m2`/`m3` mutual `ML-KEM-768` encapsulation in `totaldrop-core::secure` with `state.get_remote_static() == cert.static_key` verified prior to `decapsulate(self, ...)`.
  3. Land the **Tamarin `TD1` formal model** and new `cargo-fuzz` targets in `totaldrop-formal-fuzz`.
  4. Complete an **independent human cryptographic review** of `TD1` (`ADR 0033`, `totaldrop-crypto`, and `totaldrop-core::secure`/`pairing`).

- **Consequences:**
  - Zero disruption to deployed `v0` devices (`pairing::VERSIONS` remains `[0]`).
  - Core primitives are tested with pinned literal hex KATs, length checks, 1-bit mutation sensitivity across all 7 mutual-KEM inputs, implicit-rejection verification, stripped-offer downgrade detection, hedged-randomness assertions, and Noise mismatch rejection.

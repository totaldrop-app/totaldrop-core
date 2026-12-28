# 0033: Protocol v1 (`TD1`) post-quantum handshake and ephemeral ML-KEM-768

- **Status:** Proposed, 28 December 2026 (`#49`)
- **Amends:** [0002](0002-protocol-v0.md) (*Protocol v0*), coordinated with [0013](0013-ghost-ring-accounts.md) (*Ghost Ring accounts*)
- **Context:**
  Protocol `v0` (`TD0`, [0002](0002-protocol-v0.md)) executes `CPace` (Ristretto255), exchanges certificates inside `"confirm"`, exchanges `HINTS` (carrying supported `versions`), runs `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b`, performs an `ML-KEM-768` encapsulation, and derives session and SAS keys via `derive_key("totaldrop TD0 ...", h || ss)`.

  Full-stack cryptographic analysis of `totaldrop-core` identified five protocol-level hardening improvements needed before enabling Protocol `v1` (`TD1`) across native clients and Ghost Ring devices:
  1. **Certificate-before-version ordering:** Deployed `v0` devices exchange certificates in `"confirm"` before `"hints"` and reject any certificate with `version != 0`. Consequently, `pairing::VERSIONS` MUST stay `[0]` until `v1` peers negotiate protocol capabilities *before* issuing certificates.
  2. **Silent downgrade on long-term relationships:** Highest-common-version negotiation (`negotiate_version`) correctly preserves backwards compatibility for ad-hoc transfer codes, but Saved Contacts and Ghost Ring devices require a strict minimum-version floor (`min_version = 1`) so an active attacker cannot force a downgrade to classical-only `Ed25519` certificates.
  3. **Key-role separation for post-quantum forward secrecy:** `DeviceKeys` bundles long-term signing seeds (`Ed25519`, `ML-DSA-65`) together with `static_secret` (`X25519`) and `kem_seed` (`ML-KEM-768`). Once devices persist identity keys in a platform keystore, keeping `ML-KEM-768` decapsulation seeds inside the same keystore object risks compromising past captured ciphertexts (Harvest-Now-Decrypt-Later) if the keystore is later extracted.
  4. **Hedged FIPS 204 signing:** Long-term `ML-DSA-65` signing keys benefit from FIPS 204 Algorithm 2 hedged signing (mixing 32 bytes of fresh OS CSPRNG randomness per signature) to mitigate fault-injection and physical side-channel attacks, while retaining deterministic signing solely for reproducible known-answer tests (KATs).
  5. **Complete KEM and certificate transcript binding:** `TD0` binds `h || ss` in session/SAS derivation and `b"totaldrop/0" || mailbox_id` in the Noise prologue. Binding the full `ML-KEM-768` public key and ciphertext (`h || kem_pk || ct || ss`) and hashing both encoded hybrid `v1` certificates into the Noise prologue closes transcript-malleability and certificate-rekeying edge cases.

- **Options Considered:**
  1. **Keep `TD0` unchanged and advertise `[1, 0]` inside `HINTS`:** Rejected — breaks deployed `v0` peers that exchange and reject `v1` certificates before `"hints"` is ever read, and omits `EphemeralKem` key separation and full transcript binding.
  2. **Introduce a breaking cutover dropping `v0` immediately:** Rejected — strands all existing `v0` clients during staged multi-platform rollouts.
  3. **Specify `TD1` (`v1`) additively via `ADR 0033`, ship backward-compatible core primitives behind `VERSIONS = [0]`, and flip negotiation only after pre-`confirm` capability framing ships across endpoints (Selected).**

- **Decision:** Option 3.

  ### 1. Pre-`confirm` Capability Negotiation & Anti-Downgrade Floor
  - `pairing::VERSIONS` remains `[0]` until the full `TD1` mailbox wire framing is implemented across clients.
  - `TD1` mailboxes negotiate versions *before* `"confirm"` so peers only issue `CERT_VERSION_V1` hybrid certificates when `version >= 1` is mutually supported.
  - For Saved Contacts and Ghost Ring transfers, peers MUST invoke `negotiate_version_min(local, peer, 1)`, rejecting any session that cannot agree on a version `>= 1`.

  ### 2. Strict Key Separation (`IdentityKeys` vs `EphemeralKem`)
  - Long-term keystore material is restricted to `totaldrop_crypto::identity::IdentityKeys` (`Ed25519` + `ML-DSA-65` signing seeds only; no `Clone`, no `kem_seed`, no `static_secret`, `ZeroizeOnDrop`, redacted `Debug`).
  - Per-transfer `ML-KEM-768` keys use `totaldrop_crypto::identity::EphemeralKem` (no `Clone`, `ZeroizeOnDrop`, redacted `Debug`). Its `decapsulate(self, ciphertext)` method **consumes `self`**, enforcing single-use post-quantum forward secrecy at the type level. Ephemeral KEM seeds are NEVER written to persistent storage.

  ### 3. Hedged FIPS 204 `ML-DSA-65` Signatures
  - `IdentityKeys::sign_hybrid_hedged` invokes `ExpandedSigningKey::<MlDsa65>::sign_randomized` with `HYBRID_CERT_CONTEXT` and OS CSPRNG randomness (`getrandom::fill`).
  - Signatures produced by `sign_hybrid_hedged` verify identically under `verify_hybrid_signature` (strict AND-combiner across `Ed25519` and `ML-DSA-65`).
  - `IdentityKeys::sign_hybrid_deterministic` is intended for reproducible KAT vectors only; `DeviceKeys::sign_hybrid` also remains available for KATs and is still called by `issue_certificate_for_version` (unreachable from `pairing::run()` while `VERSIONS = [0]`).
  - `issue_ephemeral_v1_certificate(identity, static_public, ephemeral_kem)` constructs a `CERT_VERSION_V1` certificate signed with `sign_hybrid_hedged`.

  ### 4. Domain-Separated `TD1` KDF with Full KEM Transcript Binding
  `totaldrop-crypto` adds three `TD1` context strings:
  - `Purpose::Td1SessionI2R`: `"totaldrop TD1 session i2r"`
  - `Purpose::Td1SessionR2I`: `"totaldrop TD1 session r2i"`
  - `Purpose::Td1Sas`: `"totaldrop TD1 sas"`

  `session_keys_v1` and `verification_indices_v1` validate exact input lengths (`handshake_hash`: 64 bytes, `kem_public`: 1184 bytes, `kem_ciphertext`: 1088 bytes, `kem_secret`: 32 bytes), concatenate `h || kem_public || kem_ciphertext || kem_secret` (2368 bytes) inside a `Zeroizing` buffer, derive keys/SAS indices with `BLAKE3 derive_key`, and wipe the buffer immediately.

  ### 5. Certificate-Bound Noise Prologue (`prologue_v1`)
  `totaldrop_core::secure::prologue_v1` returns a fixed 91-byte prologue:
  ```text
  b"totaldrop/1" (11 B)
    || mailbox_id (16 B)
    || BLAKE3(initiator_cert_encoded) (32 B)
    || BLAKE3(responder_cert_encoded) (32 B)
  ```
  Callers MUST pass deterministic re-encoded CBOR (`cert.encode()`), never raw unnormalized wire bytes, so both peers hash identical canonical representations. Role order (initiator before responder) is fixed and asymmetric, and any 1-bit change in either peer's full encoded certificate (`version`, `signing_key`, `static_key`, `kem_key`, `created`, `signature`, `pq_signing_key`, or `pq_signature`) causes Noise `XXpsk3` decryption/authentication to fail (on message 1 in `snow`'s `XXpsk3` implementation when the prologue mismatches).

- **Residual Upstream Library Caveats:**
  - `ml-kem 0.3.4` (`Seed` is `Copy` without `ZeroizeOnDrop`; `pke.rs` leaves transient `sigma`/`s`/`e` stack temporaries) and `ml-dsa 0.1.3` (`Seed` is `Copy`; `signing.rs` leaves transient `rnd`/`rhopp` and rejection-sampling temporaries unzeroized on the stack). Wrapper types (`EphemeralKem`, `IdentityKeys`, `Zeroizing<Seed>`, `Zeroizing<SharedKey>`) scrub owned/heap buffers on drop.

- **Consequences:**
  - Zero disruption to deployed `v0` devices (`pairing::VERSIONS` remains `[0]`).
  - Core primitives are fully tested with deterministic KATs, length checks, 1-bit mutation sensitivity, hedged-randomness assertions, and Noise mismatch rejection before any wire cutover.
  - Follow-up work across `totaldrop-servers` (mailbox capability pre-flight), `totaldrop-formal-fuzz` (Tamarin `TD1` model + `cargo-fuzz` targets), and platform keystores can adopt these primitives incrementally.

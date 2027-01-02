// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Message encryption for the mailbox (spec section 5) and for the secure
//! session after the post-quantum hybrid step (spec section 6).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroize;

use crate::cpace::{Isk, Role};
use crate::{Error, Purpose, derive_key};

/// Largest message either cipher accepts: 1 MiB plus 1 KiB of headroom,
/// the same bound as the stream framing (spec section 2).
pub const MAX_MESSAGE: usize = (1 << 20) + 1024;

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    let k: &Key = key.into();
    ChaCha20Poly1305::new(k)
}

/// Encrypts mailbox messages under `K_mailbox = derive_key("totaldrop TD0
/// mailbox", ISK)`.
///
/// The 96-bit nonce is a direction byte (`0x00` sender to receiver, `0x01`
/// receiver to sender) followed by an 88-bit big-endian counter, so the two
/// directions can never collide. The phase name is authenticated as
/// associated data, so a message cannot be replayed under another phase.
/// The rendezvous server delivers messages in order, so the receiving counter
/// must match exactly; a dropped, repeated or reordered message fails.
pub struct MailboxCipher {
    aead: ChaCha20Poly1305,
    send_dir: u8,
    recv_dir: u8,
    send_ctr: u64,
    recv_ctr: u64,
}

impl core::fmt::Debug for MailboxCipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MailboxCipher(..)")
    }
}

fn mailbox_nonce(dir: u8, ctr: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[4..].copy_from_slice(&ctr.to_be_bytes());
    Nonce::from(n)
}

impl MailboxCipher {
    /// Derive the mailbox key from CPace's output. The sender is the
    /// CPace initiator.
    pub fn new(isk: &Isk, role: Role) -> Self {
        let (send_dir, recv_dir) = match role {
            Role::Initiator => (0x00, 0x01),
            Role::Responder => (0x01, 0x00),
        };
        let mut key = derive_key(Purpose::Mailbox, isk.as_bytes());
        let aead = cipher(&key);
        key.zeroize();
        Self {
            aead,
            send_dir,
            recv_dir,
            send_ctr: 0,
            recv_ctr: 0,
        }
    }

    /// Encrypt the next outgoing message of `phase`.
    pub fn seal(&mut self, phase: &str, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        if plaintext.len() > MAX_MESSAGE {
            return Err(Error::Malformed);
        }
        let nonce = mailbox_nonce(self.send_dir, self.send_ctr);
        self.send_ctr = self.send_ctr.checked_add(1).ok_or(Error::Malformed)?;
        self.aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: phase.as_bytes(),
                },
            )
            .map_err(|_| Error::Malformed)
    }

    /// Decrypt the next incoming message of `phase`.
    pub fn open(&mut self, phase: &str, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() > MAX_MESSAGE.saturating_add(crate::TAG_SIZE) {
            return Err(Error::Malformed);
        }
        let nonce = mailbox_nonce(self.recv_dir, self.recv_ctr);
        let plain = self
            .aead
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: phase.as_bytes(),
                },
            )
            .map_err(|_| Error::Inauthentic)?;
        self.recv_ctr = self.recv_ctr.checked_add(1).ok_or(Error::Malformed)?;
        Ok(plain)
    }
}

/// The two session keys of spec section 6:
/// `k_i2r = derive_key("totaldrop TD0 session i2r", h || ss)` and
/// `k_r2i = derive_key("totaldrop TD0 session r2i", h || ss)`,
/// where `h` is the Noise handshake hash and `ss` the ML-KEM shared secret.
pub fn session_keys(handshake_hash: &[u8], kem_secret: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut material = Vec::with_capacity(handshake_hash.len().saturating_add(32));
    material.extend_from_slice(handshake_hash);
    material.extend_from_slice(kem_secret);
    let keys = (
        derive_key(Purpose::SessionI2R, &material),
        derive_key(Purpose::SessionR2I, &material),
    );
    material.zeroize();
    keys
}

/// The four verification words of spec section 6, as indices into the
/// 2048-word list: `derive_key("totaldrop TD0 sas", h || ss)` read as four
/// big-endian 11-bit numbers.
pub fn verification_indices(handshake_hash: &[u8], kem_secret: &[u8; 32]) -> [u16; 4] {
    let mut material = Vec::with_capacity(handshake_hash.len().saturating_add(32));
    material.extend_from_slice(handshake_hash);
    material.extend_from_slice(kem_secret);
    let sas = derive_key(Purpose::Sas, &material);
    material.zeroize();
    let mut bits = 0u64;
    for byte in &sas[..6] {
        bits = (bits << 8) | u64::from(*byte);
    }
    // 48 bits read; keep the top 44.
    bits >>= 4;
    let mut out = [0u16; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 33u32.saturating_sub(11u32.saturating_mul(u32::try_from(i).unwrap_or(0)));
        *slot = u16::try_from((bits >> shift) & 0x7ff).unwrap_or(0);
    }
    out
}

/// Size of the `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b` handshake hash `h`.
pub const NOISE_HASH_SIZE: usize = 64;

/// Fixed byte length of the `TD1` mutual-KEM transcript (`ADR 0033` Option A):
/// `64 + 2 * (1184 + 1088 + 32) = 4672`.
pub const TD1_TRANSCRIPT_SIZE: usize = 4672;

/// Mutual ephemeral `ML-KEM-768` transcript inputs for Protocol `v1` (`TD1`,
/// `ADR 0033` Option A, inline `m2`/`m3` encapsulation):
/// `h (64 B) || pk_I (1184 B) || ct_r2i (1088 B) || ss_r2i (32 B) || pk_R (1184 B) || ct_i2r (1088 B) || ss_i2r (32 B)`.
pub struct Td1Transcript<'a> {
    /// Final Noise `XXpsk3` handshake hash `h` (64 bytes).
    pub handshake_hash: &'a [u8],
    /// Initiator's (receiver's) ephemeral `ML-KEM-768` public key (1184 bytes).
    pub initiator_kem_public: &'a [u8],
    /// Ciphertext encapsulated by the responder to `initiator_kem_public` (1088 bytes, carried in Noise `m2`).
    pub r2i_ciphertext: &'a [u8],
    /// Shared secret for `r2i_ciphertext` (32 bytes).
    pub r2i_secret: &'a [u8; 32],
    /// Responder's (sender's) ephemeral `ML-KEM-768` public key (1184 bytes).
    pub responder_kem_public: &'a [u8],
    /// Ciphertext encapsulated by the initiator to `responder_kem_public` (1088 bytes, carried in Noise `m3`).
    pub i2r_ciphertext: &'a [u8],
    /// Shared secret for `i2r_ciphertext` (32 bytes).
    pub i2r_secret: &'a [u8; 32],
}

fn td1_transcript(tx: &Td1Transcript<'_>) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    if tx.handshake_hash.len() != NOISE_HASH_SIZE
        || tx.initiator_kem_public.len() != crate::identity::KEM_PUBLIC_SIZE
        || tx.r2i_ciphertext.len() != crate::identity::KEM_CIPHERTEXT_SIZE
        || tx.responder_kem_public.len() != crate::identity::KEM_PUBLIC_SIZE
        || tx.i2r_ciphertext.len() != crate::identity::KEM_CIPHERTEXT_SIZE
    {
        return Err(Error::Malformed);
    }
    let mut material = zeroize::Zeroizing::new(Vec::with_capacity(TD1_TRANSCRIPT_SIZE));
    material.extend_from_slice(tx.handshake_hash);
    material.extend_from_slice(tx.initiator_kem_public);
    material.extend_from_slice(tx.r2i_ciphertext);
    material.extend_from_slice(tx.r2i_secret);
    material.extend_from_slice(tx.responder_kem_public);
    material.extend_from_slice(tx.i2r_ciphertext);
    material.extend_from_slice(tx.i2r_secret);
    Ok(material)
}

/// Directional `TD1` session key pair `(k_i2r, k_r2i)` wrapped in [`zeroize::Zeroizing`].
pub type Td1SessionKeys = (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>);

/// Protocol `v1` (`TD1`) session keys bound to the Noise hash and mutual
/// ephemeral `ML-KEM-768` transcript (`ADR 0033` Option A, 4,672 B), wrapped
/// in [`zeroize::Zeroizing`].
pub fn session_keys_v1(tx: &Td1Transcript<'_>) -> Result<Td1SessionKeys, Error> {
    let material = td1_transcript(tx)?;
    Ok((
        zeroize::Zeroizing::new(derive_key(Purpose::Td1SessionI2R, &material)),
        zeroize::Zeroizing::new(derive_key(Purpose::Td1SessionR2I, &material)),
    ))
}

/// Protocol `v1` (`TD1`) verification words bound to the Noise hash and mutual
/// ephemeral `ML-KEM-768` transcript (`ADR 0033` Option A, 4,672 B).
pub fn verification_indices_v1(tx: &Td1Transcript<'_>) -> Result<[u16; 4], Error> {
    let material = td1_transcript(tx)?;
    let mut sas = derive_key(Purpose::Td1Sas, &material);
    let mut bits = 0u64;
    for byte in sas.get(..6).unwrap_or(&[]) {
        bits = (bits << 8) | u64::from(*byte);
    }
    sas.zeroize();
    bits >>= 4;
    let mut out = [0u16; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 33u32.saturating_sub(11u32.saturating_mul(u32::try_from(i).unwrap_or(0)));
        *slot = u16::try_from((bits >> shift) & 0x7ff).unwrap_or(0);
    }
    Ok(out)
}

/// Largest message on the secure session: an `offer` may carry a manifest
/// of up to 16 MiB (spec section 11), plus 1 KiB of headroom.
pub const MAX_SESSION_MESSAGE: usize = (16 << 20) + 1024;

fn session_nonce(ctr: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&ctr.to_le_bytes());
    Nonce::from(n)
}

/// The sending half of a secure session, under `k_i2r` or `k_r2i`.
///
/// Nonces follow Noise: four zero bytes and a 64-bit little-endian counter,
/// one counter per direction. The stream is ordered (one QUIC stream), so
/// the receiving counter must match exactly.
pub struct Sealer {
    aead: ChaCha20Poly1305,
    ctr: u64,
}

/// The receiving half of a secure session.
pub struct Opener {
    aead: ChaCha20Poly1305,
    ctr: u64,
}

impl core::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sealer(..)")
    }
}

impl core::fmt::Debug for Opener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Opener(..)")
    }
}

impl Sealer {
    /// Encrypt the next outgoing message.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        if plaintext.len() > MAX_SESSION_MESSAGE {
            return Err(Error::Malformed);
        }
        let nonce = session_nonce(self.ctr);
        self.ctr = self.ctr.checked_add(1).ok_or(Error::Malformed)?;
        self.aead
            .encrypt(&nonce, plaintext)
            .map_err(|_| Error::Malformed)
    }
}

impl Opener {
    /// Decrypt the next incoming message.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() > MAX_SESSION_MESSAGE.saturating_add(crate::TAG_SIZE) {
            return Err(Error::Malformed);
        }
        let nonce = session_nonce(self.ctr);
        let plain = self
            .aead
            .decrypt(&nonce, ciphertext)
            .map_err(|_| Error::Inauthentic)?;
        self.ctr = self.ctr.checked_add(1).ok_or(Error::Malformed)?;
        Ok(plain)
    }
}

/// Build both halves of a session from the hybrid session keys.
/// `initiator` is true on the side that started the Noise handshake.
pub fn session(k_i2r: &[u8; 32], k_r2i: &[u8; 32], initiator: bool) -> (Sealer, Opener) {
    let (send, recv) = if initiator {
        (k_i2r, k_r2i)
    } else {
        (k_r2i, k_i2r)
    };
    (
        Sealer {
            aead: cipher(send),
            ctr: 0,
        },
        Opener {
            aead: cipher(recv),
            ctr: 0,
        },
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::cpace::Cpace;

    fn isk_pair() -> (Isk, Isk) {
        let sid = [3u8; 16];
        let (a, ya) = Cpace::start(Role::Initiator, b"5-1-2", &sid).unwrap();
        let (b, yb) = Cpace::start(Role::Responder, b"5-1-2", &sid).unwrap();
        (a.finish(&yb).unwrap(), b.finish(&ya).unwrap())
    }

    #[test]
    fn mailbox_round_trip_both_ways() {
        let (ia, ib) = isk_pair();
        let mut s = MailboxCipher::new(&ia, Role::Initiator);
        let mut r = MailboxCipher::new(&ib, Role::Responder);
        for i in 0..3u8 {
            let ct = s.seal("hints", &[i; 10]).unwrap();
            assert_eq!(r.open("hints", &ct).unwrap(), vec![i; 10]);
            let ct = r.seal("hints", &[i; 5]).unwrap();
            assert_eq!(s.open("hints", &ct).unwrap(), vec![i; 5]);
        }
    }

    #[test]
    fn mailbox_rejects_wrong_phase_replay_and_reflection() {
        let (ia, ib) = isk_pair();
        let mut s = MailboxCipher::new(&ia, Role::Initiator);
        let mut r = MailboxCipher::new(&ib, Role::Responder);
        let ct = s.seal("confirm", b"x").unwrap();
        assert_eq!(r.open("hints", &ct), Err(Error::Inauthentic));
        let mut r2 = MailboxCipher::new(&ib, Role::Responder);
        assert!(r2.open("confirm", &ct).is_ok());
        assert_eq!(
            r2.open("confirm", &ct),
            Err(Error::Inauthentic),
            "replay must fail"
        );
        // A message reflected back to its own author must fail.
        let mut s2 = MailboxCipher::new(&ia, Role::Initiator);
        assert_eq!(s2.open("confirm", &ct), Err(Error::Inauthentic));
        drop(r);
    }

    #[test]
    fn session_round_trip_and_tamper() {
        let (i2r, r2i) = session_keys(&[1u8; 64], &[2u8; 32]);
        assert_ne!(i2r, r2i);
        let (mut a_out, mut a_in) = session(&i2r, &r2i, true);
        let (mut b_out, mut b_in) = session(&i2r, &r2i, false);
        let ct = a_out.seal(b"hello").unwrap();
        assert_eq!(b_in.open(&ct).unwrap(), b"hello");
        let mut bad = a_out.seal(b"again").unwrap();
        bad[0] ^= 1;
        assert_eq!(b_in.open(&bad), Err(Error::Inauthentic));
        let ct = b_out.seal(b"back").unwrap();
        assert_eq!(a_in.open(&ct).unwrap(), b"back");
        // A message cannot be reflected back to its author.
        let ct = a_out.seal(b"mirror").unwrap();
        assert_eq!(a_in.open(&ct), Err(Error::Inauthentic));
    }

    #[test]
    fn verification_indices_are_11_bit_and_deterministic() {
        let a = verification_indices(&[5u8; 64], &[6u8; 32]);
        let b = verification_indices(&[5u8; 64], &[6u8; 32]);
        assert_eq!(a, b);
        assert!(a.iter().all(|i| *i < 2048));
        assert_ne!(a, verification_indices(&[5u8; 64], &[7u8; 32]));
    }

    #[test]
    fn verification_indices_bit_layout() {
        // Recompute from the raw bytes independently.
        let mut m = vec![5u8; 64];
        m.extend_from_slice(&[6u8; 32]);
        let s = derive_key(Purpose::Sas, &m);
        let bits: u64 = s[..6].iter().fold(0, |acc, b| (acc << 8) | u64::from(*b));
        let expect = [
            (bits >> 37) & 0x7ff,
            (bits >> 26) & 0x7ff,
            (bits >> 15) & 0x7ff,
            (bits >> 4) & 0x7ff,
        ];
        let got = verification_indices(&[5u8; 64], &[6u8; 32]);
        for i in 0..4 {
            assert_eq!(u64::from(got[i]), expect[i]);
        }
    }

    #[test]
    fn td1_kdf_validates_lengths_separates_domains_and_binds_every_component() {
        let h: [u8; NOISE_HASH_SIZE] = core::array::from_fn(|i| 0x10u8.wrapping_add(i as u8));
        let pk_i: Vec<u8> = (0..crate::identity::KEM_PUBLIC_SIZE)
            .map(|i| 0x20u8.wrapping_add((i & 0xff) as u8))
            .collect();
        let ct_r2i: Vec<u8> = (0..crate::identity::KEM_CIPHERTEXT_SIZE)
            .map(|i| 0x40u8.wrapping_add((i & 0xff) as u8))
            .collect();
        let ss_r2i: [u8; 32] = core::array::from_fn(|i| 0x60u8.wrapping_add(i as u8));
        let pk_r: Vec<u8> = (0..crate::identity::KEM_PUBLIC_SIZE)
            .map(|i| 0x80u8.wrapping_add((i & 0xff) as u8))
            .collect();
        let ct_i2r: Vec<u8> = (0..crate::identity::KEM_CIPHERTEXT_SIZE)
            .map(|i| 0xa0u8.wrapping_add((i & 0xff) as u8))
            .collect();
        let ss_i2r: [u8; 32] = core::array::from_fn(|i| 0xc0u8.wrapping_add(i as u8));

        let tx = Td1Transcript {
            handshake_hash: &h,
            initiator_kem_public: &pk_i,
            r2i_ciphertext: &ct_r2i,
            r2i_secret: &ss_r2i,
            responder_kem_public: &pk_r,
            i2r_ciphertext: &ct_i2r,
            i2r_secret: &ss_i2r,
        };
        assert_eq!(td1_transcript(&tx).unwrap().len(), TD1_TRANSCRIPT_SIZE);

        let (k_i2r, k_r2i) = session_keys_v1(&tx).unwrap();
        assert_ne!(*k_i2r, *k_r2i);
        let sas = verification_indices_v1(&tx).unwrap();
        assert!(sas.iter().all(|w| *w < 2048));

        // Pinned literal KATs independently computed with a pure-Python BLAKE3 implementation.
        let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            to_hex(&*k_i2r),
            "e9a33e4de7ebc2e49159d13defa04b8501178cfba1e392b44adb0485e92d77b7"
        );
        assert_eq!(
            to_hex(&*k_r2i),
            "fac98486e95705f70aae54f1fa27a8099161e9f3e4d70737f481c6386ccf7ecf"
        );
        assert_eq!(sas, [815, 418, 2009, 363]);

        // Domain separation vs TD0 session_keys.
        let (v0_i2r, v0_r2i) = session_keys(&h, &ss_i2r);
        assert_ne!(*k_i2r, v0_i2r);
        assert_ne!(*k_r2i, v0_r2i);

        // Role asymmetry: swapping initiator and responder triples changes keys and SAS.
        let swapped = Td1Transcript {
            handshake_hash: &h,
            initiator_kem_public: &pk_r,
            r2i_ciphertext: &ct_i2r,
            r2i_secret: &ss_i2r,
            responder_kem_public: &pk_i,
            i2r_ciphertext: &ct_r2i,
            i2r_secret: &ss_r2i,
        };
        let (sw_i2r, sw_r2i) = session_keys_v1(&swapped).unwrap();
        assert_ne!(*sw_i2r, *k_i2r);
        assert_ne!(*sw_r2i, *k_r2i);
        assert_ne!(verification_indices_v1(&swapped).unwrap(), sas);

        // Exact length checks (both -1 and +1) across all variable-length fields.
        let mut h_long = h.to_vec();
        h_long.push(0);
        let mut pk_i_long = pk_i.clone();
        pk_i_long.push(0);
        let mut ct_r2i_long = ct_r2i.clone();
        ct_r2i_long.push(0);
        let mut pk_r_long = pk_r.clone();
        pk_r_long.push(0);
        let mut ct_i2r_long = ct_i2r.clone();
        ct_i2r_long.push(0);
        for bad in [
            Td1Transcript {
                handshake_hash: &h[..NOISE_HASH_SIZE - 1],
                ..tx_clone(&tx)
            },
            Td1Transcript {
                handshake_hash: &h_long,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                initiator_kem_public: &pk_i[..pk_i.len() - 1],
                ..tx_clone(&tx)
            },
            Td1Transcript {
                initiator_kem_public: &pk_i_long,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                r2i_ciphertext: &ct_r2i[..ct_r2i.len() - 1],
                ..tx_clone(&tx)
            },
            Td1Transcript {
                r2i_ciphertext: &ct_r2i_long,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                responder_kem_public: &pk_r[..pk_r.len() - 1],
                ..tx_clone(&tx)
            },
            Td1Transcript {
                responder_kem_public: &pk_r_long,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                i2r_ciphertext: &ct_i2r[..ct_i2r.len() - 1],
                ..tx_clone(&tx)
            },
            Td1Transcript {
                i2r_ciphertext: &ct_i2r_long,
                ..tx_clone(&tx)
            },
        ] {
            assert_eq!(session_keys_v1(&bad).unwrap_err(), Error::Malformed);
        }
        assert_eq!(
            verification_indices_v1(&Td1Transcript {
                handshake_hash: &h[..10],
                ..tx_clone(&tx)
            }),
            Err(Error::Malformed)
        );
        assert_eq!(
            verification_indices_v1(&Td1Transcript {
                handshake_hash: &h_long,
                ..tx_clone(&tx)
            }),
            Err(Error::Malformed)
        );

        // 1-bit flip in ANY of the 7 inputs changes both session keys and SAS.
        let mut h2 = h;
        h2[0] ^= 1;
        let mut pk_i2 = pk_i.clone();
        pk_i2[pk_i.len() - 1] ^= 1;
        let mut ct_r2i2 = ct_r2i.clone();
        ct_r2i2[ct_r2i.len() / 2] ^= 1;
        let mut ss_r2i2 = ss_r2i;
        ss_r2i2[0] ^= 1;
        let mut pk_r2 = pk_r.clone();
        pk_r2[pk_r.len() - 1] ^= 1;
        let mut ct_i2r2 = ct_i2r.clone();
        ct_i2r2[ct_i2r.len() / 2] ^= 1;
        let mut ss_i2r2 = ss_i2r;
        ss_i2r2[31] ^= 1;

        for mutated in [
            Td1Transcript {
                handshake_hash: &h2,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                initiator_kem_public: &pk_i2,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                r2i_ciphertext: &ct_r2i2,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                r2i_secret: &ss_r2i2,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                responder_kem_public: &pk_r2,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                i2r_ciphertext: &ct_i2r2,
                ..tx_clone(&tx)
            },
            Td1Transcript {
                i2r_secret: &ss_i2r2,
                ..tx_clone(&tx)
            },
        ] {
            let (mk_i2r, mk_r2i) = session_keys_v1(&mutated).unwrap();
            assert_ne!(*mk_i2r, *k_i2r);
            assert_ne!(*mk_r2i, *k_r2i);
            assert_ne!(verification_indices_v1(&mutated).unwrap(), sas);
        }
    }

    fn tx_clone<'a>(tx: &Td1Transcript<'a>) -> Td1Transcript<'a> {
        Td1Transcript {
            handshake_hash: tx.handshake_hash,
            initiator_kem_public: tx.initiator_kem_public,
            r2i_ciphertext: tx.r2i_ciphertext,
            r2i_secret: tx.r2i_secret,
            responder_kem_public: tx.responder_kem_public,
            i2r_ciphertext: tx.i2r_ciphertext,
            i2r_secret: tx.i2r_secret,
        }
    }
}

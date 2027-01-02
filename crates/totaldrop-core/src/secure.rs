// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! The secure handshake on the first QUIC stream (spec section 6):
//! Noise XXpsk3 with the PSK from CPace, then the ML-KEM-768 hybrid step,
//! then key confirmation under the new keys.

use chacha20poly1305::aead::AeadInOut as _;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use curve25519_dalek::montgomery::MontgomeryPoint;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use totaldrop_crypto::channel::{MAX_SESSION_MESSAGE, Opener, Sealer, session, session_keys};
use totaldrop_crypto::identity::{DeviceKeys, kem_encapsulate};
use totaldrop_proto::wire::{Certificate, Control, MAX_FRAME};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::framing::{expect_frame, write_frame};

const NOISE_XXPSK3: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b";
const NOISE_MAX: usize = 65535;
/// Hard ceiling for the post-QUIC Noise + ML-KEM + key confirmation handshake (#767).
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const NOISE_TAG_LEN: usize = 16;
const NOISE_KEY_LEN: usize = 32;
const NOISE_MAX_HASH_LEN: usize = 64;
const NOISE_MAX_BLOCK_LEN: usize = 128;

/// Custom `snow` resolver whose DH private keys, AEAD keys, and HMAC/HKDF
/// intermediate buffers are scrubbed on overwrite and drop.
struct ZeroizingNoiseResolver;

impl CryptoResolver for ZeroizingNoiseResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &snow::params::DHChoice) -> Option<Box<dyn Dh>> {
        match *choice {
            snow::params::DHChoice::Curve25519 => Some(Box::<ZeroizingDh25519>::default()),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &snow::params::HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver
            .resolve_hash(choice)
            .map(|inner| Box::new(ZeroizingHashWrapper(inner)) as Box<dyn Hash>)
    }

    fn resolve_cipher(&self, choice: &snow::params::CipherChoice) -> Option<Box<dyn Cipher>> {
        match *choice {
            snow::params::CipherChoice::ChaChaPoly => Some(Box::<ZeroizingChaChaPoly>::default()),
            _ => None,
        }
    }
}

#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct ZeroizingDh25519 {
    privkey: [u8; 32],
    #[zeroize(skip)]
    pubkey: [u8; 32],
}

impl ZeroizingDh25519 {
    fn derive_pubkey(&mut self) {
        self.pubkey = MontgomeryPoint::mul_base_clamped(self.privkey).to_bytes();
    }
}

impl Dh for ZeroizingDh25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, privkey: &[u8]) {
        self.privkey.zeroize();
        let copy_len = privkey.len().min(self.privkey.len());
        if let (Some(dst), Some(src)) = (self.privkey.get_mut(..copy_len), privkey.get(..copy_len))
        {
            dst.copy_from_slice(src);
        }
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> core::result::Result<(), snow::Error> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *bytes)?;
        self.privkey.zeroize();
        self.privkey.copy_from_slice(&*bytes);
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> core::result::Result<(), snow::Error> {
        let peer_bytes: [u8; 32] = pubkey
            .get(..32)
            .and_then(|s| s.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let dst = out.get_mut(..32).ok_or(snow::Error::Dh)?;
        let mut result = MontgomeryPoint(peer_bytes)
            .mul_clamped(self.privkey)
            .to_bytes();
        dst.copy_from_slice(&result);
        result.zeroize();
        Ok(())
    }
}

#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct ZeroizingChaChaPoly {
    key: [u8; NOISE_KEY_LEN],
}

impl Cipher for ZeroizingChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; NOISE_KEY_LEN]) {
        self.key.zeroize();
        self.key.copy_from_slice(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut nonce_bytes = [0u8; 12];
        if let Some(dst) = nonce_bytes.get_mut(4..) {
            dst.copy_from_slice(&nonce.to_le_bytes());
        }
        let msg_len = plaintext.len();
        let Some(total_len) = msg_len.checked_add(NOISE_TAG_LEN) else {
            return 0;
        };
        let Some(buf) = out.get_mut(..total_len) else {
            return 0;
        };
        let (msg_out, tag_out) = buf.split_at_mut(msg_len);
        msg_out.copy_from_slice(plaintext);
        let aead = ChaCha20Poly1305::new((&self.key).into());
        let Ok(tag) = aead.encrypt_inout_detached(&nonce_bytes.into(), authtext, msg_out.into())
        else {
            msg_out.zeroize();
            return 0;
        };
        tag_out.copy_from_slice(tag.as_slice());
        total_len
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> core::result::Result<usize, snow::Error> {
        let mut nonce_bytes = [0u8; 12];
        if let Some(dst) = nonce_bytes.get_mut(4..) {
            dst.copy_from_slice(&nonce.to_le_bytes());
        }
        let (message, tag) = ciphertext
            .split_last_chunk::<NOISE_TAG_LEN>()
            .ok_or(snow::Error::Decrypt)?;
        let msg_len = message.len();
        let msg_out = out.get_mut(..msg_len).ok_or(snow::Error::Decrypt)?;
        msg_out.copy_from_slice(message);
        let aead = ChaCha20Poly1305::new((&self.key).into());
        if aead
            .decrypt_inout_detached(&nonce_bytes.into(), authtext, msg_out.into(), tag.into())
            .is_err()
        {
            msg_out.zeroize();
            return Err(snow::Error::Decrypt);
        }
        Ok(msg_len)
    }

    fn rekey(&mut self) {
        // Noise Protocol Framework §11.3 mandates rekeying with maxnonce (2^64 - 1)
        // over 32 zero bytes; never randomize or alter this constant. Stack buffers
        // are exact-sized (snow checks lengths on encrypt/decrypt) and panic="warn" forbids asserting.
        let mut ciphertext = Zeroizing::new([0u8; NOISE_KEY_LEN + NOISE_TAG_LEN]);
        let zeros = [0u8; NOISE_KEY_LEN];
        let written = self.encrypt(u64::MAX, &[], &zeros, &mut *ciphertext);
        if written == ciphertext.len()
            && let Some(new_key) = ciphertext.get(..NOISE_KEY_LEN)
        {
            self.key.zeroize();
            self.key.copy_from_slice(new_key);
        }
    }
}

struct ZeroizingHashWrapper(Box<dyn Hash>);

impl Drop for ZeroizingHashWrapper {
    fn drop(&mut self) {
        self.0.reset();
    }
}

impl Hash for ZeroizingHashWrapper {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn block_len(&self) -> usize {
        self.0.block_len()
    }

    fn hash_len(&self) -> usize {
        self.0.hash_len()
    }

    fn reset(&mut self) {
        self.0.reset();
    }

    fn input(&mut self, data: &[u8]) {
        self.0.input(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        self.0.result(out);
    }

    fn hmac(&mut self, key: &[u8], data: &[u8], out: &mut [u8]) {
        let block_len = self.block_len().min(NOISE_MAX_BLOCK_LEN);
        let hash_len = self.hash_len().min(NOISE_MAX_HASH_LEN);
        let mut hashed_key = Zeroizing::new([0u8; NOISE_MAX_HASH_LEN]);
        let key_bytes = if key.len() > block_len {
            self.reset();
            self.input(key);
            self.result(&mut *hashed_key);
            hashed_key.get(..hash_len).unwrap_or(&[])
        } else {
            key
        };
        let mut ipad = Zeroizing::new([0x36u8; NOISE_MAX_BLOCK_LEN]);
        let mut opad = Zeroizing::new([0x5cu8; NOISE_MAX_BLOCK_LEN]);
        for (i, b) in key_bytes.iter().enumerate() {
            if let (Some(ip), Some(op)) = (ipad.get_mut(i), opad.get_mut(i)) {
                *ip ^= *b;
                *op ^= *b;
            }
        }
        self.reset();
        if let Some(pad) = ipad.get(..block_len) {
            self.input(pad);
        }
        self.input(data);
        let mut inner_output = Zeroizing::new([0u8; NOISE_MAX_HASH_LEN]);
        self.result(&mut *inner_output);
        self.reset();
        if let Some(pad) = opad.get(..block_len) {
            self.input(pad);
        }
        if let Some(inner) = inner_output.get(..hash_len) {
            self.input(inner);
        }
        if out.len() >= hash_len {
            self.result(out);
        } else {
            let mut full = Zeroizing::new([0u8; NOISE_MAX_HASH_LEN]);
            self.result(&mut *full);
            let n = out.len();
            if let Some(src) = full.get(..n) {
                out.copy_from_slice(src);
            }
        }
    }

    fn hkdf(
        &mut self,
        chaining_key: &[u8],
        input_key_material: &[u8],
        outputs: usize,
        out1: &mut [u8],
        out2: &mut [u8],
        out3: &mut [u8],
    ) {
        let hash_len = self.hash_len().min(NOISE_MAX_HASH_LEN);
        let mut temp_key = Zeroizing::new([0u8; NOISE_MAX_HASH_LEN]);
        self.hmac(chaining_key, input_key_material, &mut *temp_key);
        self.hmac(&*temp_key, &[1u8], out1);
        if outputs == 1 {
            return;
        }
        let Some(prev1) = out1.get(..hash_len) else {
            return;
        };
        let mut in2 = Zeroizing::new([0u8; NOISE_MAX_HASH_LEN + 1]);
        if let Some(dst) = in2.get_mut(..hash_len) {
            dst.copy_from_slice(prev1);
        }
        if let Some(ctr) = in2.get_mut(hash_len) {
            *ctr = 2;
        }
        if let Some(inp) = in2.get(..=hash_len) {
            self.hmac(&*temp_key, inp, out2);
        }
        if outputs == 2 {
            return;
        }
        let Some(prev2) = out2.get(..hash_len) else {
            return;
        };
        let mut in3 = Zeroizing::new([0u8; NOISE_MAX_HASH_LEN + 1]);
        if let Some(dst) = in3.get_mut(..hash_len) {
            dst.copy_from_slice(prev2);
        }
        if let Some(ctr) = in3.get_mut(hash_len) {
            *ctr = 3;
        }
        if let Some(inp) = in3.get(..=hash_len) {
            self.hmac(&*temp_key, inp, out3);
        }
    }
}

/// An established secure session.
pub struct SecureChannel {
    /// Encrypts outgoing control messages.
    pub sealer: Sealer,
    /// Decrypts incoming control messages.
    pub opener: Opener,
    /// The control stream, sending half.
    pub send: quinn::SendStream,
    /// The control stream, receiving half.
    pub recv: quinn::RecvStream,
    /// Indices of the four verification words.
    pub verification: [u16; 4],
}

impl core::fmt::Debug for SecureChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecureChannel(..)")
    }
}

/// Write one control message.
pub async fn send_control(
    sealer: &mut Sealer,
    send: &mut quinn::SendStream,
    msg: &Control,
) -> Result<()> {
    let encoded = Zeroizing::new(msg.encode());
    let ct = sealer.seal(&encoded)?;
    drop(encoded);
    write_frame(send, &ct).await
}

/// Read one control message.
pub async fn recv_control(opener: &mut Opener, recv: &mut quinn::RecvStream) -> Result<Control> {
    let ct = expect_frame(recv, MAX_SESSION_MESSAGE.saturating_add(64)).await?;
    let plain = Zeroizing::new(opener.open(&ct)?);
    Ok(Control::decode(&plain)?)
}

/// Everything the handshake needs from the mailbox phase.
pub struct HandshakeInput<'a> {
    /// This device's keys.
    pub keys: &'a DeviceKeys,
    /// The peer's verified certificate, received in the `confirm` phase.
    pub peer: &'a Certificate,
    /// The Noise PSK derived from CPace.
    pub psk: [u8; 32],
    /// The mailbox ID, bound into the Noise prologue.
    pub mailbox_id: [u8; 16],
}

impl Drop for HandshakeInput<'_> {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

fn prologue(mailbox_id: &[u8; 16]) -> Vec<u8> {
    let mut p = b"totaldrop/0".to_vec();
    p.extend_from_slice(mailbox_id);
    p
}

/// Domain-separation prefix for the Protocol `v1` (`TD1`) Noise prologue.
pub const PROLOGUE_V1_PREFIX: &[u8; 11] = b"totaldrop/1";
/// Fixed byte length of [`prologue_v1`] (`11 + 16 + 32 + 32 = 91`).
pub const PROLOGUE_V1_SIZE: usize = 91;

/// Build the Protocol `v1` (`TD1`) Noise `XXpsk3` prologue binding the mailbox
/// ID and the BLAKE3 hashes of both peers' canonically re-encoded certificates
/// in fixed initiator-then-responder order (`ADR 0033`).
///
/// Takes [`totaldrop_proto::wire::Certificate`] directly and calls `.encode()`
/// internally so callers cannot pass raw unnormalized wire bytes.
pub fn prologue_v1(
    mailbox_id: &[u8; 16],
    initiator_cert: &totaldrop_proto::wire::Certificate,
    responder_cert: &totaldrop_proto::wire::Certificate,
) -> [u8; PROLOGUE_V1_SIZE] {
    let init_enc = initiator_cert.encode();
    let resp_enc = responder_cert.encode();
    let init_hash = blake3::hash(&init_enc);
    let resp_hash = blake3::hash(&resp_enc);
    let mut out = [0u8; PROLOGUE_V1_SIZE];
    if let Some(dst) = out.get_mut(..11) {
        dst.copy_from_slice(PROLOGUE_V1_PREFIX);
    }
    if let Some(dst) = out.get_mut(11..27) {
        dst.copy_from_slice(mailbox_id);
    }
    if let Some(dst) = out.get_mut(27..59) {
        dst.copy_from_slice(init_hash.as_bytes());
    }
    if let Some(dst) = out.get_mut(59..91) {
        dst.copy_from_slice(resp_hash.as_bytes());
    }
    out
}

fn noise_err(_: snow::Error) -> Error {
    // Any failure here means the peer does not hold the code or the keys.
    Error::WrongCode
}

async fn write_noise(state: &mut snow::HandshakeState, send: &mut quinn::SendStream) -> Result<()> {
    let mut buf = vec![0u8; NOISE_MAX];
    let n = state.write_message(&[], &mut buf).map_err(noise_err)?;
    buf.truncate(n);
    write_frame(send, &buf).await
}

async fn read_noise(state: &mut snow::HandshakeState, recv: &mut quinn::RecvStream) -> Result<()> {
    let msg = expect_frame(recv, NOISE_MAX).await?;
    let mut buf = vec![0u8; NOISE_MAX];
    let n = state.read_message(&msg, &mut buf).map_err(noise_err)?;
    if n != 0 {
        return Err(Error::Protocol("unexpected handshake payload"));
    }
    Ok(())
}

/// Run the handshake. `initiator` is the receiver of the transfer; it opens
/// the control stream, on whichever connection it chose.
pub async fn handshake(
    conn: &quinn::Connection,
    input: HandshakeInput<'_>,
    initiator: bool,
) -> Result<SecureChannel> {
    handshake_with_timeout(conn, input, initiator, HANDSHAKE_TIMEOUT).await
}

async fn handshake_with_timeout(
    conn: &quinn::Connection,
    input: HandshakeInput<'_>,
    initiator: bool,
    limit: std::time::Duration,
) -> Result<SecureChannel> {
    tokio::time::timeout(limit, async {
        let (send, recv) = if initiator {
            conn.open_bi().await?
        } else {
            conn.accept_bi().await?
        };
        handshake_on_inner(send, recv, input, initiator).await
    })
    .await
    .map_err(|_| Error::Connect("timed out".into()))?
}

/// Run the handshake on a control stream already opened or accepted.
pub async fn handshake_on(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    input: HandshakeInput<'_>,
    initiator: bool,
) -> Result<SecureChannel> {
    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handshake_on_inner(send, recv, input, initiator),
    )
    .await
    .map_err(|_| Error::Connect("timed out".into()))?
}

async fn handshake_on_inner(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    mut input: HandshakeInput<'_>,
    initiator: bool,
) -> Result<SecureChannel> {
    let params: snow::params::NoiseParams = NOISE_XXPSK3
        .parse()
        .map_err(|_| Error::Protocol("noise parameters"))?;
    let prologue = prologue(&input.mailbox_id);
    let builder = snow::Builder::with_resolver(params, Box::new(ZeroizingNoiseResolver))
        .local_private_key(input.keys.static_secret())
        .map_err(noise_err)?
        .psk(3, &input.psk)
        .map_err(noise_err)?
        .prologue(&prologue)
        .map_err(noise_err)?;
    let mut state = if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(noise_err)?;
    input.psk.zeroize();

    // XX: -> e ; <- e, ee, s, es ; -> s, se, psk
    if initiator {
        write_noise(&mut state, &mut send).await?;
        read_noise(&mut state, &mut recv).await?;
        write_noise(&mut state, &mut send).await?;
    } else {
        read_noise(&mut state, &mut recv).await?;
        write_noise(&mut state, &mut send).await?;
        read_noise(&mut state, &mut recv).await?;
    }

    // The peer's static key must be the one in its signed certificate.
    if state.get_remote_static() != Some(&input.peer.static_key[..]) {
        return Err(Error::WrongCode);
    }
    let h = Zeroizing::new(state.get_handshake_hash().to_vec());
    let mut transport = state.into_transport_mode().map_err(noise_err)?;

    // Post-quantum hybrid step: the initiator encapsulates to the
    // responder's ML-KEM key and sends the ciphertext as the first
    // transport message.
    let ss = if initiator {
        let (ct, ss) = kem_encapsulate(&input.peer.kem_key)?;
        let ss = Zeroizing::new(ss);
        let mut buf = vec![0u8; NOISE_MAX];
        let n = transport.write_message(&ct, &mut buf).map_err(noise_err)?;
        buf.truncate(n);
        write_frame(&mut send, &buf).await?;
        ss
    } else {
        let msg = expect_frame(&mut recv, NOISE_MAX).await?;
        let mut buf = vec![0u8; NOISE_MAX];
        let n = transport.read_message(&msg, &mut buf).map_err(noise_err)?;
        buf.truncate(n);
        Zeroizing::new(input.keys.decapsulate(&buf)?)
    };
    let (k_i2r, k_r2i) = session_keys(&h, &ss);
    let (k_i2r, k_r2i) = (Zeroizing::new(k_i2r), Zeroizing::new(k_r2i));
    let verification = totaldrop_crypto::channel::verification_indices(&h, &ss);
    drop(ss);
    drop(h);
    drop(transport);
    let (mut sealer, mut opener) = session(&k_i2r, &k_r2i, initiator);
    drop(k_i2r);
    drop(k_r2i);

    // Key confirmation: nothing else flows until the peer proves it holds
    // the new keys.
    send_control(&mut sealer, &mut send, &Control::Confirm).await?;
    let confirm = expect_frame(&mut recv, MAX_FRAME).await?;
    let plain = Zeroizing::new(opener.open(&confirm).map_err(|_| Error::WrongCode)?);
    if Control::decode(&plain)? != Control::Confirm {
        return Err(Error::Protocol("expected key confirmation"));
    }

    // Control frames (cancel, progress, entry_done) preempt bulk file streams
    // (which use Quinn's default priority 0) when the send window is busy (#651).
    let _ = send.set_priority(1);

    Ok(SecureChannel {
        sealer,
        opener,
        send,
        recv,
        verification,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{SocketAddr, UdpSocket};

    use super::*;
    use crate::pairing::issue_certificate;
    use crate::transport::{EndpointKey, endpoint};

    async fn quic_pair() -> (
        quinn::Endpoint,
        quinn::Endpoint,
        quinn::Connection,
        quinn::Connection,
    ) {
        let (ka, kb) = (
            EndpointKey::generate().unwrap(),
            EndpointKey::generate().unwrap(),
        );
        let sa = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let sb = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr_b = sb.local_addr().unwrap();
        let (ea, _, _) = endpoint(sa, &ka, &kb.public()).unwrap();
        let (eb, _, _) = endpoint(sb, &kb, &ka.public()).unwrap();
        let (ca, cb) = tokio::join!(
            async { ea.connect(addr_b, "totaldrop").unwrap().await.unwrap() },
            async { eb.accept().await.unwrap().await.unwrap() },
        );
        (ea, eb, ca, cb)
    }

    #[tokio::test]
    async fn handshake_succeeds_and_matches_verification_words() {
        let (_ea, _eb, ca, cb) = quic_pair().await;
        let ka = DeviceKeys::generate().unwrap();
        let kb = DeviceKeys::generate().unwrap();
        let cert_a = issue_certificate(&ka);
        let cert_b = issue_certificate(&kb);
        let psk = [0x42u8; 32];
        let mailbox_id = [0x11u8; 16];

        let (ra, rb) = tokio::join!(
            handshake(
                &ca,
                HandshakeInput {
                    keys: &ka,
                    peer: &cert_b,
                    psk,
                    mailbox_id,
                },
                true,
            ),
            handshake(
                &cb,
                HandshakeInput {
                    keys: &kb,
                    peer: &cert_a,
                    psk,
                    mailbox_id,
                },
                false,
            ),
        );
        let (mut ch_a, mut ch_b) = (ra.unwrap(), rb.unwrap());
        assert_eq!(ch_a.verification, ch_b.verification);

        send_control(&mut ch_a.sealer, &mut ch_a.send, &Control::Confirm)
            .await
            .unwrap();
        assert_eq!(
            recv_control(&mut ch_b.opener, &mut ch_b.recv)
                .await
                .unwrap(),
            Control::Confirm
        );
    }

    #[tokio::test]
    async fn handshake_rejects_wrong_psk() {
        let (_ea, _eb, ca, cb) = quic_pair().await;
        let ka = DeviceKeys::generate().unwrap();
        let kb = DeviceKeys::generate().unwrap();
        let cert_a = issue_certificate(&ka);
        let cert_b = issue_certificate(&kb);
        let mailbox_id = [0x22u8; 16];

        let (ra, rb) = tokio::join!(
            handshake(
                &ca,
                HandshakeInput {
                    keys: &ka,
                    peer: &cert_b,
                    psk: [0x01u8; 32],
                    mailbox_id,
                },
                true,
            ),
            handshake(
                &cb,
                HandshakeInput {
                    keys: &kb,
                    peer: &cert_a,
                    psk: [0x02u8; 32],
                    mailbox_id,
                },
                false,
            ),
        );
        assert!(matches!(rb, Err(Error::WrongCode)), "responder: {rb:?}");
        assert!(
            matches!(
                ra,
                Err(Error::WrongCode | Error::PeerLeft | Error::Protocol("stream ended early"))
            ),
            "initiator: {ra:?}"
        );
    }

    #[tokio::test]
    async fn handshake_rejects_mismatched_static_key() {
        let (_ea, _eb, ca, cb) = quic_pair().await;
        let ka = DeviceKeys::generate().unwrap();
        let kb = DeviceKeys::generate().unwrap();
        let other = DeviceKeys::generate().unwrap();
        let cert_a = issue_certificate(&ka);
        // Certificate carries a different Noise static key than `kb` uses.
        let mut wrong_cert_b = issue_certificate(&kb);
        wrong_cert_b.static_key = other.static_public();
        let psk = [0x33u8; 32];
        let mailbox_id = [0x44u8; 16];

        let (ra, rb) = tokio::join!(
            handshake(
                &ca,
                HandshakeInput {
                    keys: &ka,
                    peer: &wrong_cert_b,
                    psk,
                    mailbox_id,
                },
                true,
            ),
            handshake(
                &cb,
                HandshakeInput {
                    keys: &kb,
                    peer: &cert_a,
                    psk,
                    mailbox_id,
                },
                false,
            ),
        );
        assert!(matches!(ra, Err(Error::WrongCode)), "initiator: {ra:?}");
        assert!(
            matches!(
                rb,
                Err(Error::WrongCode | Error::PeerLeft | Error::Protocol("stream ended early"))
            ),
            "responder: {rb:?}"
        );
    }

    #[tokio::test]
    async fn handshake_times_out_against_silent_peer() {
        let (_ea, _eb, ca, _cb) = quic_pair().await;
        let ka = DeviceKeys::generate().unwrap();
        let kb = DeviceKeys::generate().unwrap();
        let cert_b = issue_certificate(&kb);
        let mut psk = [0u8; 32];
        let mut mailbox_id = [0u8; 16];
        getrandom::fill(&mut psk).unwrap();
        getrandom::fill(&mut mailbox_id).unwrap();
        // Responder never accepts the control stream or sends Noise bytes.
        let err = handshake_with_timeout(
            &ca,
            HandshakeInput {
                keys: &ka,
                peer: &cert_b,
                psk,
                mailbox_id,
            },
            true,
            std::time::Duration::from_millis(120),
        )
        .await
        .unwrap_err();
        assert_eq!(err.cause(), crate::error::Cause::TimedOut);
    }

    #[test]
    fn zeroizing_noise_resolver_types_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ZeroizingDh25519>();
        assert_zeroize_on_drop::<ZeroizingChaChaPoly>();
    }

    #[test]
    fn zeroizing_noise_resolver_matches_default_resolver_byte_for_byte() {
        let params: snow::params::NoiseParams = NOISE_XXPSK3.parse().unwrap();
        let mut sk_i = [0u8; 32];
        let mut sk_r = [0u8; 32];
        let mut eph_i = [0u8; 32];
        let mut eph_r = [0u8; 32];
        let mut psk = [0u8; 32];
        getrandom::fill(&mut sk_i).unwrap();
        getrandom::fill(&mut sk_r).unwrap();
        getrandom::fill(&mut eph_i).unwrap();
        getrandom::fill(&mut eph_r).unwrap();
        getrandom::fill(&mut psk).unwrap();
        let plog = b"totaldrop/0-differential-test";

        let run_pair = |custom: bool| {
            let make_init = || {
                if custom {
                    snow::Builder::with_resolver(params.clone(), Box::new(ZeroizingNoiseResolver))
                } else {
                    snow::Builder::new(params.clone())
                }
            };
            let make_resp = || {
                if custom {
                    snow::Builder::with_resolver(params.clone(), Box::new(ZeroizingNoiseResolver))
                } else {
                    snow::Builder::new(params.clone())
                }
            };
            let mut init = make_init()
                .local_private_key(&sk_i)
                .unwrap()
                .fixed_ephemeral_key_for_testing_only(&eph_i)
                .psk(3, &psk)
                .unwrap()
                .prologue(plog)
                .unwrap()
                .build_initiator()
                .unwrap();
            let mut resp = make_resp()
                .local_private_key(&sk_r)
                .unwrap()
                .fixed_ephemeral_key_for_testing_only(&eph_r)
                .psk(3, &psk)
                .unwrap()
                .prologue(plog)
                .unwrap()
                .build_responder()
                .unwrap();

            let mut m1 = vec![0u8; NOISE_MAX];
            let mut m2 = vec![0u8; NOISE_MAX];
            let mut m3 = vec![0u8; NOISE_MAX];
            let mut out = vec![0u8; NOISE_MAX];

            let n1 = init.write_message(&[], &mut m1).unwrap();
            m1.truncate(n1);
            assert_eq!(resp.read_message(&m1, &mut out).unwrap(), 0);

            let n2 = resp.write_message(&[], &mut m2).unwrap();
            m2.truncate(n2);
            assert_eq!(init.read_message(&m2, &mut out).unwrap(), 0);

            let n3 = init.write_message(&[], &mut m3).unwrap();
            m3.truncate(n3);
            assert_eq!(resp.read_message(&m3, &mut out).unwrap(), 0);

            let h_i = init.get_handshake_hash().to_vec();
            let h_r = resp.get_handshake_hash().to_vec();
            assert_eq!(h_i, h_r);

            let mut t_i = init.into_transport_mode().unwrap();
            let mut t_r = resp.into_transport_mode().unwrap();
            let mut ct = vec![0u8; 256];
            let n_ct = t_i
                .write_message(b"hybrid-kem-ciphertext", &mut ct)
                .unwrap();
            ct.truncate(n_ct);
            let n_pt = t_r.read_message(&ct, &mut out).unwrap();
            assert_eq!(out.get(..n_pt), Some(b"hybrid-kem-ciphertext".as_slice()));

            t_i.rekey_outgoing();
            t_r.rekey_incoming();
            let mut ct2 = vec![0u8; 256];
            let n_ct2 = t_i.write_message(b"post-rekey", &mut ct2).unwrap();
            ct2.truncate(n_ct2);
            let n_pt2 = t_r.read_message(&ct2, &mut out).unwrap();
            assert_eq!(out.get(..n_pt2), Some(b"post-rekey".as_slice()));

            (m1, m2, m3, h_i, ct, ct2)
        };

        assert_eq!(run_pair(true), run_pair(false));
    }

    #[test]
    fn zeroizing_dh_and_cipher_reject_invalid_inputs_and_scrub_on_reset() {
        use snow::types::{Cipher as _, Dh as _};

        let mut dh = ZeroizingDh25519::default();
        let mut dh_priv = [0u8; 32];
        getrandom::fill(&mut dh_priv).unwrap();
        dh.set(&dh_priv);
        assert_eq!(dh.privkey(), &dh_priv);
        // Bad peer public key length fails cleanly instead of panicking.
        let mut out = [0u8; 32];
        assert!(matches!(dh.dh(&[0u8; 31], &mut out), Err(snow::Error::Dh)));
        // Short output buffer fails cleanly.
        let mut short_out = [0u8; 16];
        assert!(matches!(
            dh.dh(&[0x09; 32], &mut short_out),
            Err(snow::Error::Dh)
        ));
        // Setting a shorter/different key scrubs prior bytes first.
        let short_key: [u8; 8] = core::array::from_fn(|i| 0x01u8.wrapping_add(i as u8));
        dh.set(&short_key);
        assert_eq!(dh.privkey().get(..8), Some(short_key.as_slice()));
        assert_eq!(dh.privkey().get(8..), Some([0u8; 24].as_slice()));

        let mut cipher = ZeroizingChaChaPoly::default();
        let mut aead_key = [0u8; 32];
        getrandom::fill(&mut aead_key).unwrap();
        cipher.set(&aead_key);
        let mut nonce_bytes = [0u8; 8];
        getrandom::fill(&mut nonce_bytes).unwrap();
        let nonce = u64::from_le_bytes(nonce_bytes);
        let mut ct = [0u8; 32];
        let n = cipher.encrypt(nonce, b"ad", b"hello", &mut ct);
        assert_eq!(n, 21);
        let ct_slice = ct.get(..n).unwrap();
        let mut pt = [0u8; 32];
        assert_eq!(cipher.decrypt(nonce, b"ad", ct_slice, &mut pt).unwrap(), 5);
        assert_eq!(pt.get(..5), Some(b"hello".as_slice()));
        assert!(matches!(
            cipher.decrypt(nonce, b"bad", ct_slice, &mut pt),
            Err(snow::Error::Decrypt)
        ));
        assert!(matches!(
            cipher.decrypt(nonce, b"ad", &[0u8; 3], &mut pt),
            Err(snow::Error::Decrypt)
        ));
        let mut before = [0u8; 32];
        cipher.rekey();
        let n2 = cipher.encrypt(nonce, b"ad", b"hello", &mut before);
        assert_ne!(ct.get(..n), before.get(..n2));
    }

    #[test]
    fn prologue_v1_binds_roles_and_full_certificates_in_noise_xxpsk3() {
        let mailbox_id: [u8; 16] = core::array::from_fn(|i| 0x20u8.wrapping_add(i as u8));
        let id_i = totaldrop_crypto::identity::IdentityKeys::generate().unwrap();
        let id_r = totaldrop_crypto::identity::IdentityKeys::generate().unwrap();
        let eph_kem_i = totaldrop_crypto::identity::EphemeralKem::generate().unwrap();
        let eph_kem_r = totaldrop_crypto::identity::EphemeralKem::generate().unwrap();
        let mut static_i = [0u8; 32];
        let mut static_r = [0u8; 32];
        getrandom::fill(&mut static_i).unwrap();
        getrandom::fill(&mut static_r).unwrap();
        let cert_i = crate::pairing::issue_ephemeral_v1_certificate(
            &id_i,
            crate::pairing::EphemeralStaticPublic(static_i),
            &eph_kem_i,
        )
        .unwrap();
        let cert_r = crate::pairing::issue_ephemeral_v1_certificate(
            &id_r,
            crate::pairing::EphemeralStaticPublic(static_r),
            &eph_kem_r,
        )
        .unwrap();
        let enc_i = cert_i.encode();
        let enc_r = cert_r.encode();

        let p = prologue_v1(&mailbox_id, &cert_i, &cert_r);
        assert_eq!(p.len(), PROLOGUE_V1_SIZE);
        assert_eq!(p.get(..11), Some(PROLOGUE_V1_PREFIX.as_slice()));
        assert_eq!(p.get(11..27), Some(mailbox_id.as_slice()));
        assert_eq!(
            p.get(27..59),
            Some(blake3::hash(&enc_i).as_bytes().as_slice())
        );
        assert_eq!(
            p.get(59..91),
            Some(blake3::hash(&enc_r).as_bytes().as_slice())
        );

        // Role asymmetry: swapping initiator and responder certificates changes the prologue.
        let p_swapped = prologue_v1(&mailbox_id, &cert_r, &cert_i);
        assert_ne!(p, p_swapped);

        // 1-bit mutation in either certificate changes the prologue and breaks Noise XXpsk3.
        let mut tampered_cert_i = cert_i.clone();
        tampered_cert_i.created = tampered_cert_i.created.wrapping_add(1);
        assert_ne!(p, prologue_v1(&mailbox_id, &tampered_cert_i, &cert_r));

        let mut tampered_cert_r = cert_r.clone();
        tampered_cert_r.created = tampered_cert_r.created.wrapping_add(1);
        let p_bad = prologue_v1(&mailbox_id, &cert_i, &tampered_cert_r);
        assert_ne!(p, p_bad);

        let params: snow::params::NoiseParams = NOISE_XXPSK3.parse().unwrap();
        let mut sk_i = [0u8; 32];
        let mut sk_r = [0u8; 32];
        let mut psk = [0u8; 32];
        getrandom::fill(&mut sk_i).unwrap();
        getrandom::fill(&mut sk_r).unwrap();
        getrandom::fill(&mut psk).unwrap();

        let mut init =
            snow::Builder::with_resolver(params.clone(), Box::new(ZeroizingNoiseResolver))
                .local_private_key(&sk_i)
                .unwrap()
                .psk(3, &psk)
                .unwrap()
                .prologue(&p)
                .unwrap()
                .build_initiator()
                .unwrap();
        let mut resp = snow::Builder::with_resolver(params, Box::new(ZeroizingNoiseResolver))
            .local_private_key(&sk_r)
            .unwrap()
            .psk(3, &psk)
            .unwrap()
            .prologue(&p_bad)
            .unwrap()
            .build_responder()
            .unwrap();

        let mut m1 = vec![0u8; NOISE_MAX];
        let mut out = vec![0u8; NOISE_MAX];
        let n1 = init.write_message(&[], &mut m1).unwrap();
        m1.truncate(n1);
        // Message 1 detects a prologue mismatch when the handshake hash `h` diverges
        // (under `snow`'s XXpsk3 state, m1 is keyed from the public ephemeral `e`);
        // peer authentication occurs only once the PSK is mixed in message 3.
        assert!(matches!(
            resp.read_message(&m1, &mut out),
            Err(snow::Error::Decrypt)
        ));
    }
}

// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Signed community relay directory wire format (deterministic CBOR).
//!
//! Community relays are strictly opt-in: this module parses and structurally
//! validates a signed directory without performing cryptography. Signature,
//! key-rotation, anti-rollback, and expiration checks live in
//! `totaldrop_core::relay_directory`.
//!
//! Wire layout (deterministic CBOR map with ascending unsigned integer keys):
//!
//! | Key | Field | Type |
//! | --- | --- | --- |
//! | `1` | `version` | unsigned integer (`1`) |
//! | `2` | `sequence` | unsigned integer (monotonically increasing) |
//! | `3` | `issued_at` | unsigned integer (Unix seconds) |
//! | `4` | `expires_at` | unsigned integer (Unix seconds, `> issued_at`) |
//! | `5` | `relays` | array of relay maps (`<= 64`) |
//! | `6` | `signer_key_id` | byte string (8 bytes) |
//! | `7` | `signature` | byte string (64 bytes, Ed25519) |
//!
//! Each entry in `relays` is a deterministic CBOR map:
//!
//! | Key | Field | Type |
//! | --- | --- | --- |
//! | `1` | `id` | text (`[a-z0-9-]`, 1..=32 bytes, no leading/trailing `-`) |
//! | `2` | `url` | text (public `wss://` endpoint URL) |
//! | `3` | `region` | text (1..=64 bytes, no control or Bidi characters) |
//! | `4` | `operator` | text (1..=64 bytes, no control or Bidi characters) |

use std::collections::HashSet;
use std::net::IpAddr;

use crate::cbor::{Decoder, Encoder, Head};
use crate::wire::WireError;

/// Maximum encoded size of a community relay directory, in bytes (64 KiB).
pub const MAX_RELAY_DIRECTORY_BYTES: usize = 65_536;

/// Maximum number of community relays accepted in a single directory.
pub const MAX_COMMUNITY_RELAYS: usize = 64;

/// Supported community relay directory wire version.
pub const RELAY_DIRECTORY_VERSION: u64 = 1;

/// Domain-separation prefix prepended to the canonical payload before signing
/// and verifying [`RelayDirectory::signature`].
pub const RELAY_DIRECTORY_DOMAIN: &[u8] = b"totaldrop-relay-directory-v1\0";

/// Maximum length of a community relay identifier, in ASCII bytes.
pub const MAX_RELAY_ID_BYTES: usize = 32;

/// Maximum length of a community relay `region` or `operator` label, in UTF-8 bytes.
pub const MAX_RELAY_LABEL_BYTES: usize = 64;

/// Maximum length of a community relay `wss://` URL, in ASCII bytes.
pub const MAX_RELAY_URL_BYTES: usize = 256;

/// Maximum number of keys accepted in any CBOR map inside a directory.
const MAX_MAP_KEYS: usize = 64;

/// Maximum CBOR nesting depth accepted when decoding a directory.
const RECURSION_LIMIT: usize = 8;

/// Why a community relay directory could not be decoded or validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDirectoryError {
    /// Input exceeds [`MAX_RELAY_DIRECTORY_BYTES`].
    TooLarge,
    /// Not well-formed CBOR, nested too deeply, or followed by trailing bytes.
    Cbor,
    /// Expected a CBOR map with unique keys within the map key limit.
    Shape,
    /// A required integer-keyed field is missing.
    Missing(u64),
    /// A field has the wrong CBOR type or byte length.
    Field(u64),
    /// Directory version does not equal [`RELAY_DIRECTORY_VERSION`].
    UnsupportedVersion(u64),
    /// Validity window is empty or inverted (`expires_at <= issued_at`).
    InvalidWindow,
    /// Directory lists more than [`MAX_COMMUNITY_RELAYS`] relays.
    TooManyRelays,
    /// A relay identifier is empty, too long, or outside `[a-z0-9-]` without leading/trailing `-`.
    InvalidId,
    /// Two relay entries share the same identifier.
    DuplicateId,
    /// A relay URL is not a valid public `wss://` endpoint.
    InvalidUrl,
    /// A relay `region` or `operator` label is empty, too long, or contains control/Bidi chars.
    InvalidLabel,
}

impl core::fmt::Display for RelayDirectoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RelayDirectoryError::TooLarge => write!(
                f,
                "relay directory exceeds {MAX_RELAY_DIRECTORY_BYTES} bytes"
            ),
            RelayDirectoryError::Cbor => f.write_str("malformed CBOR in relay directory"),
            RelayDirectoryError::Shape => {
                f.write_str("relay directory map has invalid structure or duplicate keys")
            }
            RelayDirectoryError::Missing(k) => {
                write!(f, "required relay directory field {k} is missing")
            }
            RelayDirectoryError::Field(k) => {
                write!(f, "relay directory field {k} has an invalid type or length")
            }
            RelayDirectoryError::UnsupportedVersion(v) => {
                write!(f, "unsupported relay directory version {v}")
            }
            RelayDirectoryError::InvalidWindow => {
                f.write_str("relay directory expires_at must be strictly greater than issued_at")
            }
            RelayDirectoryError::TooManyRelays => write!(
                f,
                "relay directory exceeds {MAX_COMMUNITY_RELAYS} community relays"
            ),
            RelayDirectoryError::InvalidId => f.write_str("community relay identifier is invalid"),
            RelayDirectoryError::DuplicateId => {
                f.write_str("relay directory contains duplicate relay identifiers")
            }
            RelayDirectoryError::InvalidUrl => {
                f.write_str("community relay URL must be a valid public wss:// address")
            }
            RelayDirectoryError::InvalidLabel => {
                f.write_str("community relay region or operator label is invalid")
            }
        }
    }
}

impl std::error::Error for RelayDirectoryError {}

/// A single community-operated relay entry inside a [`RelayDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityRelay {
    /// Field 1: stable lowercase ASCII identifier (`[a-z0-9-]`, 1..=32 bytes).
    pub id: String,
    /// Field 2: canonical public `wss://` relay endpoint URL.
    pub url: String,
    /// Field 3: human-readable geographic region label (1..=64 UTF-8 bytes).
    pub region: String,
    /// Field 4: human-readable operator label (1..=64 UTF-8 bytes).
    pub operator: String,
}

impl CommunityRelay {
    fn encode_into(&self, enc: &mut Encoder) {
        enc.write_map_len(4);
        enc.write_uint(1);
        enc.write_text(&self.id);
        enc.write_uint(2);
        enc.write_text(&self.url);
        enc.write_uint(3);
        enc.write_text(&self.region);
        enc.write_uint(4);
        enc.write_text(&self.operator);
    }

    fn decode_from(dec: &mut Decoder<'_>, depth: usize) -> Result<Self, RelayDirectoryError> {
        let f = decode_map_from(dec, depth)?;
        let id = f.text(1)?;
        let url = f.text(2)?;
        let region = f.text(3)?;
        let operator = f.text(4)?;
        let relay = Self {
            id,
            url,
            region,
            operator,
        };
        relay.validate()?;
        Ok(relay)
    }

    /// Validate all fields of this relay entry against directory rules.
    pub fn validate(&self) -> Result<(), RelayDirectoryError> {
        validate_relay_id(&self.id)?;
        validate_relay_url(&self.url)?;
        validate_label(&self.region)?;
        validate_label(&self.operator)?;
        Ok(())
    }
}

/// A signed directory of community-operated relays.
///
/// [`RelayDirectory::decode`] enforces wire limits, canonical structure, unique
/// identifiers, public `wss://` URLs, and sanitized labels, but does not verify
/// [`RelayDirectory::signature`]. Callers must verify the signature, sequence
/// number, and validity window via `totaldrop_core::relay_directory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayDirectory {
    /// Field 1: directory format version; must equal [`RELAY_DIRECTORY_VERSION`].
    pub version: u64,
    /// Field 2: monotonically increasing sequence number for anti-rollback.
    pub sequence: u64,
    /// Field 3: issuance time, seconds since the Unix epoch.
    pub issued_at: u64,
    /// Field 4: expiration time, seconds since the Unix epoch (`> issued_at`).
    pub expires_at: u64,
    /// Field 5: community relay entries (at most [`MAX_COMMUNITY_RELAYS`]).
    pub relays: Vec<CommunityRelay>,
    /// Field 6: 8-byte identifier of the Ed25519 directory signing key.
    pub signer_key_id: [u8; 8],
    /// Field 7: 64-byte Ed25519 signature over [`RelayDirectory::signed_bytes`].
    pub signature: [u8; 64],
}

impl RelayDirectory {
    fn encode_body_fields(&self, enc: &mut Encoder) {
        enc.write_uint(1);
        enc.write_uint(self.version);
        enc.write_uint(2);
        enc.write_uint(self.sequence);
        enc.write_uint(3);
        enc.write_uint(self.issued_at);
        enc.write_uint(4);
        enc.write_uint(self.expires_at);
        enc.write_uint(5);
        enc.write_array_len(self.relays.len());
        for relay in &self.relays {
            relay.encode_into(enc);
        }
        enc.write_uint(6);
        enc.write_bytes(&self.signer_key_id);
    }

    fn estimated_size(&self) -> usize {
        self.relays.iter().fold(128usize, |acc, r| {
            acc.saturating_add(r.id.len())
                .saturating_add(r.url.len())
                .saturating_add(r.region.len())
                .saturating_add(r.operator.len())
                .saturating_add(16)
        })
    }

    /// Validate directory metadata and all relay entries (everything except the
    /// cryptographic signature and wall-clock time).
    pub fn validate(&self) -> Result<(), RelayDirectoryError> {
        if self.version != RELAY_DIRECTORY_VERSION {
            return Err(RelayDirectoryError::UnsupportedVersion(self.version));
        }
        if self.expires_at <= self.issued_at {
            return Err(RelayDirectoryError::InvalidWindow);
        }
        if self.relays.len() > MAX_COMMUNITY_RELAYS {
            return Err(RelayDirectoryError::TooManyRelays);
        }
        let mut seen_ids = HashSet::with_capacity(self.relays.len());
        for relay in &self.relays {
            relay.validate()?;
            if !seen_ids.insert(relay.id.as_str()) {
                return Err(RelayDirectoryError::DuplicateId);
            }
        }
        Ok(())
    }

    /// Domain-separated canonical bytes covered by [`RelayDirectory::signature`]:
    /// [`RELAY_DIRECTORY_DOMAIN`] followed by the deterministic CBOR map of
    /// fields 1–6 (every field except `signature`).
    ///
    /// Recomputed from parsed fields so non-canonical wire encodings or ignored
    /// unknown keys cannot affect signature verification.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(
            RELAY_DIRECTORY_DOMAIN
                .len()
                .saturating_add(self.estimated_size()),
        );
        enc.write_map_len(6);
        self.encode_body_fields(&mut enc);
        let payload = enc.into_vec();
        let mut out =
            Vec::with_capacity(RELAY_DIRECTORY_DOMAIN.len().saturating_add(payload.len()));
        out.extend_from_slice(RELAY_DIRECTORY_DOMAIN);
        out.extend_from_slice(&payload);
        out
    }

    /// Deterministic CBOR encoding of all seven fields in ascending integer-key order.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(self.estimated_size().saturating_add(72));
        enc.write_map_len(7);
        self.encode_body_fields(&mut enc);
        enc.write_uint(7);
        enc.write_bytes(&self.signature);
        enc.into_vec()
    }

    /// Strict decoding and structural validation. Does not verify the signature.
    pub fn decode(input: &[u8]) -> Result<Self, RelayDirectoryError> {
        if input.len() > MAX_RELAY_DIRECTORY_BYTES {
            return Err(RelayDirectoryError::TooLarge);
        }
        let f = decode_map(input)?;
        let version = f.u64(1)?;
        if version != RELAY_DIRECTORY_VERSION {
            return Err(RelayDirectoryError::UnsupportedVersion(version));
        }
        let sequence = f.u64(2)?;
        let issued_at = f.u64(3)?;
        let expires_at = f.u64(4)?;
        if expires_at <= issued_at {
            return Err(RelayDirectoryError::InvalidWindow);
        }
        let relays = f.relays(5)?;
        let signer_key_id = f.array(6)?;
        let signature = f.array(7)?;
        Ok(Self {
            version,
            sequence,
            issued_at,
            expires_at,
            relays,
            signer_key_id,
            signature,
        })
    }
}

// ---------------------------------------------------------------------------
// Zero-DOM CBOR map helpers (built on crate::cbor)

fn decode_map(input: &[u8]) -> Result<Fields<'_>, RelayDirectoryError> {
    let first = input.first().copied().ok_or(RelayDirectoryError::Cbor)?;
    if (first >> 5) != 5 {
        let mut check = Decoder::new(input);
        check
            .skip_value(RECURSION_LIMIT)
            .map_err(|_| RelayDirectoryError::Cbor)?;
        if !check.is_eof() {
            return Err(RelayDirectoryError::Cbor);
        }
        return Err(RelayDirectoryError::Shape);
    }
    let mut dec = Decoder::new(input);
    let fields = decode_map_from(&mut dec, RECURSION_LIMIT)?;
    if !dec.is_eof() {
        return Err(RelayDirectoryError::Cbor);
    }
    Ok(fields)
}

fn decode_map_from<'a>(
    dec: &mut Decoder<'a>,
    depth: usize,
) -> Result<Fields<'a>, RelayDirectoryError> {
    let next_depth = depth.checked_sub(1).ok_or(RelayDirectoryError::Cbor)?;
    let count = match dec.read_head().map_err(|_| RelayDirectoryError::Cbor)? {
        Head::Definite(5, n) => {
            let n = usize::try_from(n).map_err(|_| RelayDirectoryError::Cbor)?;
            if n.checked_mul(2).is_none_or(|need| need > dec.remaining()) {
                return Err(RelayDirectoryError::Cbor);
            }
            if n > MAX_MAP_KEYS {
                return Err(RelayDirectoryError::Shape);
            }
            Some(n)
        }
        Head::Indefinite(5) => None,
        _ => return Err(RelayDirectoryError::Shape),
    };

    let mut fields: Vec<(u64, &'a [u8])> = Vec::with_capacity(count.unwrap_or(0));
    let mut seen_u64 = HashSet::with_capacity(count.unwrap_or(0));
    let mut seen_other: HashSet<Vec<u8>> = HashSet::new();
    let mut total: usize = 0;

    loop {
        if let Some(expected) = count {
            if total == expected {
                break;
            }
        } else if dec.consume_break().map_err(|_| RelayDirectoryError::Cbor)? {
            break;
        }
        total = total.checked_add(1).ok_or(RelayDirectoryError::Cbor)?;
        if total > MAX_MAP_KEYS {
            return Err(RelayDirectoryError::Shape);
        }

        let raw_key = dec
            .capture_value(next_depth)
            .map_err(|_| RelayDirectoryError::Cbor)?;
        let val_slice = dec
            .capture_value(next_depth)
            .map_err(|_| RelayDirectoryError::Cbor)?;

        if raw_key.first().is_some_and(|b| (b >> 5) == 0) {
            let key = Decoder::new(raw_key)
                .read_u64(0)
                .map_err(|_| RelayDirectoryError::Cbor)?;
            if !seen_u64.insert(key) {
                return Err(RelayDirectoryError::Shape);
            }
            fields.push((key, val_slice));
        } else {
            let canon_key = canonicalize_cbor_key(raw_key, next_depth)?;
            // Unknown non-integer (or negative integer) keys are ignored safely;
            // duplicate keys under the same canonicalized form are rejected.
            // (Tag 2/3 bignums remain distinct from major-0/major-1 integer keys.)
            if !seen_other.insert(canon_key) {
                return Err(RelayDirectoryError::Shape);
            }
        }
    }

    Ok(Fields(fields, next_depth))
}

fn write_cbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | u8::try_from(val).unwrap_or(0));
    } else if let Ok(v) = u8::try_from(val) {
        out.push(prefix | 24);
        out.push(v);
    } else if let Ok(v) = u16::try_from(val) {
        out.push(prefix | 25);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(val) {
        out.push(prefix | 26);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn canonicalize_cbor_key(raw: &[u8], depth: usize) -> Result<Vec<u8>, RelayDirectoryError> {
    let mut dec = Decoder::new(raw);
    let mut out = Vec::with_capacity(raw.len());
    canonicalize_item(&mut dec, depth, &mut out)?;
    if !dec.is_eof() {
        return Err(RelayDirectoryError::Cbor);
    }
    Ok(out)
}

fn canonicalize_item(
    dec: &mut Decoder<'_>,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), RelayDirectoryError> {
    let raw = dec
        .capture_value(depth)
        .map_err(|_| RelayDirectoryError::Cbor)?;
    let first = *raw.first().ok_or(RelayDirectoryError::Cbor)?;
    let major = first >> 5;
    let mut sub = Decoder::new(raw);
    match major {
        0 | 1 => match sub.read_head().map_err(|_| RelayDirectoryError::Cbor)? {
            Head::Definite(m, v) => {
                write_cbor_head(out, m, v);
                Ok(())
            }
            Head::Indefinite(_) => Err(RelayDirectoryError::Cbor),
        },
        2 => {
            let bytes = sub.read_bytes(0).map_err(|_| RelayDirectoryError::Cbor)?;
            let len = u64::try_from(bytes.len()).map_err(|_| RelayDirectoryError::Cbor)?;
            write_cbor_head(out, 2, len);
            out.extend_from_slice(&bytes);
            Ok(())
        }
        3 => {
            let text = sub.read_text(0).map_err(|_| RelayDirectoryError::Cbor)?;
            let len = u64::try_from(text.len()).map_err(|_| RelayDirectoryError::Cbor)?;
            write_cbor_head(out, 3, len);
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        4 => {
            let next_depth = depth.checked_sub(1).ok_or(RelayDirectoryError::Cbor)?;
            let head = sub
                .read_array_header(0)
                .map_err(|_| RelayDirectoryError::Cbor)?;
            let mut items = Vec::new();
            if let Some(n) = head {
                for _ in 0..n {
                    let mut enc = Vec::new();
                    canonicalize_item(&mut sub, next_depth, &mut enc)?;
                    items.push(enc);
                }
            } else {
                while !sub.consume_break().map_err(|_| RelayDirectoryError::Cbor)? {
                    let mut enc = Vec::new();
                    canonicalize_item(&mut sub, next_depth, &mut enc)?;
                    items.push(enc);
                }
            }
            let len = u64::try_from(items.len()).map_err(|_| RelayDirectoryError::Cbor)?;
            write_cbor_head(out, 4, len);
            for item in items {
                out.extend_from_slice(&item);
            }
            Ok(())
        }
        5 => {
            let next_depth = depth.checked_sub(1).ok_or(RelayDirectoryError::Cbor)?;
            let head = sub.read_head().map_err(|_| RelayDirectoryError::Cbor)?;
            let count = match head {
                Head::Definite(5, n) => {
                    Some(usize::try_from(n).map_err(|_| RelayDirectoryError::Cbor)?)
                }
                Head::Indefinite(5) => None,
                _ => return Err(RelayDirectoryError::Cbor),
            };
            let mut entries = Vec::new();
            let mut seen_nested = HashSet::new();
            let mut read_count: usize = 0;
            loop {
                if let Some(expected) = count {
                    if read_count == expected {
                        break;
                    }
                } else if sub.consume_break().map_err(|_| RelayDirectoryError::Cbor)? {
                    break;
                }
                read_count = read_count.checked_add(1).ok_or(RelayDirectoryError::Cbor)?;
                if read_count > MAX_MAP_KEYS {
                    return Err(RelayDirectoryError::Shape);
                }
                let mut k = Vec::new();
                canonicalize_item(&mut sub, next_depth, &mut k)?;
                if !seen_nested.insert(k.clone()) {
                    return Err(RelayDirectoryError::Shape);
                }
                let mut v = Vec::new();
                canonicalize_item(&mut sub, next_depth, &mut v)?;
                entries.push((k, v));
            }
            // RFC 8949 section 4.2.1 deterministic map key order (bytewise lexicographical).
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let len = u64::try_from(entries.len()).map_err(|_| RelayDirectoryError::Cbor)?;
            write_cbor_head(out, 5, len);
            for (k, v) in entries {
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
            Ok(())
        }
        6 => {
            let next_depth = depth.checked_sub(1).ok_or(RelayDirectoryError::Cbor)?;
            let tag = match sub.read_head().map_err(|_| RelayDirectoryError::Cbor)? {
                Head::Definite(6, t) => t,
                _ => return Err(RelayDirectoryError::Cbor),
            };
            write_cbor_head(out, 6, tag);
            canonicalize_item(&mut sub, next_depth, out)
        }
        7 => {
            let ai = first & 0x1f;
            if let Some(val) = decode_float_key(ai, raw)? {
                let bits = if val.is_nan() {
                    0x7ff8_0000_0000_0000u64
                } else {
                    val.to_bits()
                };
                out.push(0xfb);
                out.extend_from_slice(&bits.to_be_bytes());
            } else {
                out.extend_from_slice(raw);
            }
            Ok(())
        }
        _ => Err(RelayDirectoryError::Cbor),
    }
}

fn decode_float_key(ai: u8, raw: &[u8]) -> Result<Option<f64>, RelayDirectoryError> {
    let payload = raw.get(1..).ok_or(RelayDirectoryError::Cbor)?;
    match ai {
        25 => {
            let bytes: [u8; 2] = payload.try_into().map_err(|_| RelayDirectoryError::Cbor)?;
            Ok(Some(f16_to_f64(u16::from_be_bytes(bytes))))
        }
        26 => {
            let bytes: [u8; 4] = payload.try_into().map_err(|_| RelayDirectoryError::Cbor)?;
            Ok(Some(f64::from(f32::from_bits(u32::from_be_bytes(bytes)))))
        }
        27 => {
            let bytes: [u8; 8] = payload.try_into().map_err(|_| RelayDirectoryError::Cbor)?;
            Ok(Some(f64::from_bits(u64::from_be_bytes(bytes))))
        }
        _ => Ok(None),
    }
}

fn f16_to_f64(bits: u16) -> f64 {
    let sign = u64::from(bits >> 15) << 63;
    let exp = (bits >> 10) & 0x1f;
    let frac = bits & 0x03ff;
    let f64_bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            let shift = frac.leading_zeros().saturating_sub(5);
            let norm_frac = frac.wrapping_shl(shift) & 0x03ff;
            let f64_exp = u64::from(1009u32.saturating_sub(shift)) << 52;
            sign | f64_exp | (u64::from(norm_frac) << 42)
        }
    } else if exp == 0x1f {
        if frac == 0 {
            sign | 0x7ff0_0000_0000_0000
        } else {
            0x7ff8_0000_0000_0000
        }
    } else {
        let f64_exp = u64::from(exp).saturating_add(1008) << 52;
        sign | f64_exp | (u64::from(frac) << 42)
    };
    f64::from_bits(f64_bits)
}

struct Fields<'a>(Vec<(u64, &'a [u8])>, usize);

fn map_wire_err(err: WireError, key: u64) -> RelayDirectoryError {
    match err {
        WireError::Cbor => RelayDirectoryError::Cbor,
        _ => RelayDirectoryError::Field(key),
    }
}

impl<'a> Fields<'a> {
    fn get(&self, key: u64) -> Option<&'a [u8]> {
        self.0.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    fn u64(&self, key: u64) -> Result<u64, RelayDirectoryError> {
        let slice = self.get(key).ok_or(RelayDirectoryError::Missing(key))?;
        Decoder::new(slice)
            .read_u64(key)
            .map_err(|e| map_wire_err(e, key))
    }

    fn text(&self, key: u64) -> Result<String, RelayDirectoryError> {
        let slice = self.get(key).ok_or(RelayDirectoryError::Missing(key))?;
        Decoder::new(slice)
            .read_text(key)
            .map(std::borrow::Cow::into_owned)
            .map_err(|e| map_wire_err(e, key))
    }

    fn bytes(&self, key: u64) -> Result<std::borrow::Cow<'a, [u8]>, RelayDirectoryError> {
        let slice = self.get(key).ok_or(RelayDirectoryError::Missing(key))?;
        Decoder::new(slice)
            .read_bytes(key)
            .map_err(|e| map_wire_err(e, key))
    }

    fn array<const N: usize>(&self, key: u64) -> Result<[u8; N], RelayDirectoryError> {
        self.bytes(key)?
            .as_ref()
            .try_into()
            .map_err(|_| RelayDirectoryError::Field(key))
    }

    fn relays(&self, key: u64) -> Result<Vec<CommunityRelay>, RelayDirectoryError> {
        let slice = self.get(key).ok_or(RelayDirectoryError::Missing(key))?;
        let mut dec = Decoder::new(slice);
        let header = dec
            .read_array_header(key)
            .map_err(|e| map_wire_err(e, key))?;
        let mut relays = Vec::new();
        let mut seen_ids = HashSet::new();
        if let Some(len) = header {
            if len > MAX_COMMUNITY_RELAYS {
                return Err(RelayDirectoryError::TooManyRelays);
            }
            relays.reserve(len);
            seen_ids.reserve(len);
            for _ in 0..len {
                let relay = CommunityRelay::decode_from(&mut dec, self.1)?;
                if !seen_ids.insert(relay.id.clone()) {
                    return Err(RelayDirectoryError::DuplicateId);
                }
                relays.push(relay);
            }
        } else {
            while !dec.consume_break().map_err(|_| RelayDirectoryError::Cbor)? {
                if relays.len() >= MAX_COMMUNITY_RELAYS {
                    return Err(RelayDirectoryError::TooManyRelays);
                }
                let relay = CommunityRelay::decode_from(&mut dec, self.1)?;
                if !seen_ids.insert(relay.id.clone()) {
                    return Err(RelayDirectoryError::DuplicateId);
                }
                relays.push(relay);
            }
        }
        Ok(relays)
    }
}

// ---------------------------------------------------------------------------
// Field validation

fn validate_relay_id(id: &str) -> Result<(), RelayDirectoryError> {
    if id.is_empty()
        || id.len() > MAX_RELAY_ID_BYTES
        || id.starts_with('-')
        || id.ends_with('-')
        || !id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(RelayDirectoryError::InvalidId);
    }
    Ok(())
}

fn is_forbidden_label_char(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    let code = u32::from(c);
    matches!(
        c,
        '\u{0080}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    ) || (0xFDD0..=0xFDEF).contains(&code)
        || (code & 0xFFFE) == 0xFFFE
}

fn validate_label(label: &str) -> Result<(), RelayDirectoryError> {
    if label.is_empty()
        || label.len() > MAX_RELAY_LABEL_BYTES
        || label.trim().is_empty()
        || label.chars().any(is_forbidden_label_char)
    {
        return Err(RelayDirectoryError::InvalidLabel);
    }
    Ok(())
}

/// Validate a public community relay endpoint URL.
///
/// Requires exact lowercase `wss://`, a canonical lowercase public FQDN
/// (no raw IP literals, no `localhost`, `.localhost`, `.local`, `.internal`,
/// `.localdomain`, or `.arpa` hostnames), optional non-zero port without
/// leading zeros, optional clean path segments without dot-segments or empty
/// segments, and no userinfo, query string, fragment, or backslashes.
pub fn validate_relay_url(url: &str) -> Result<(), RelayDirectoryError> {
    if url.is_empty()
        || url.len() > MAX_RELAY_URL_BYTES
        || !url.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    let rest = url
        .strip_prefix("wss://")
        .ok_or(RelayDirectoryError::InvalidUrl)?;
    if rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => {
            let (a, p) = rest.split_at(idx);
            (a, p)
        }
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err(RelayDirectoryError::InvalidUrl);
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    if let Some(p) = port {
        validate_port(p)?;
    }
    validate_public_hostname(host)?;
    validate_url_path(path)?;
    Ok(())
}

fn validate_port(port: &str) -> Result<(), RelayDirectoryError> {
    if port.is_empty()
        || port.starts_with('0')
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().ok().filter(|p| *p > 0).is_none()
    {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    Ok(())
}

fn validate_public_hostname(host: &str) -> Result<(), RelayDirectoryError> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.parse::<IpAddr>().is_ok()
    {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(RelayDirectoryError::InvalidUrl);
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || (tld.starts_with("xn--") && tld.len() > 4);
    if !valid_tld {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    if matches!(
        tld,
        "localhost" | "local" | "internal" | "localdomain" | "arpa"
    ) {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    Ok(())
}

fn validate_url_path(path: &str) -> Result<(), RelayDirectoryError> {
    if path.is_empty() {
        return Ok(());
    }
    let rest = path
        .strip_prefix('/')
        .ok_or(RelayDirectoryError::InvalidUrl)?;
    if rest.is_empty() {
        return Err(RelayDirectoryError::InvalidUrl);
    }
    for segment in rest.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment.bytes().all(|b| {
                matches!(
                    b,
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
                )
            })
        {
            return Err(RelayDirectoryError::InvalidUrl);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use ciborium::Value;

    fn int(v: u64) -> Value {
        Value::Integer(v.into())
    }

    fn bytes(v: &[u8]) -> Value {
        Value::Bytes(v.to_vec())
    }

    fn text(v: &str) -> Value {
        Value::Text(v.to_owned())
    }

    fn sample_relay(id: &str) -> CommunityRelay {
        CommunityRelay {
            id: id.to_owned(),
            url: format!("wss://{id}.relay.example.org/v0/relay"),
            region: "EU Central (Frankfurt)".to_owned(),
            operator: "Example Foundation".to_owned(),
        }
    }

    fn sample_directory() -> RelayDirectory {
        RelayDirectory {
            version: RELAY_DIRECTORY_VERSION,
            sequence: 7,
            issued_at: 1_770_000_000,
            expires_at: 1_770_086_400,
            relays: vec![sample_relay("eu-fra-1"), sample_relay("us-nyc-2")],
            signer_key_id: [1, 2, 3, 4, 5, 6, 7, 8],
            signature: [0xAB; 64],
        }
    }

    fn raw_encode(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    #[test]
    fn valid_directory_round_trips_deterministically() {
        let dir = sample_directory();
        let bytes = dir.encode();
        let decoded = RelayDirectory::decode(&bytes).unwrap();
        assert_eq!(decoded, dir);
        assert_eq!(decoded.encode(), bytes);
        assert!(decoded.signed_bytes().starts_with(RELAY_DIRECTORY_DOMAIN));
        assert_eq!(decoded.signed_bytes(), dir.signed_bytes());
        assert!(decoded.validate().is_ok());

        // Changing signature does not change signed_bytes; changing any other field does.
        let mut other_sig = dir.clone();
        other_sig.signature = [0xCD; 64];
        assert_eq!(other_sig.signed_bytes(), dir.signed_bytes());

        let mut other_seq = dir.clone();
        other_seq.sequence = 8;
        assert_ne!(other_seq.signed_bytes(), dir.signed_bytes());

        let mut other_key_id = dir.clone();
        other_key_id.signer_key_id = [9; 8];
        assert_ne!(other_key_id.signed_bytes(), dir.signed_bytes());
    }

    #[test]
    fn empty_relay_list_and_optional_port_or_bare_host_url_are_valid() {
        let mut dir = sample_directory();
        dir.relays = vec![
            CommunityRelay {
                id: "a".to_owned(),
                url: "wss://relay.example.org".to_owned(),
                region: "Zürich".to_owned(),
                operator: "Örnek Topluluk".to_owned(),
            },
            CommunityRelay {
                id: "jp-tok-1".to_owned(),
                url: "wss://relay.xn--p1ai:8443/v0/relay_1.0~beta".to_owned(),
                region: "東京".to_owned(),
                operator: "Community Ops".to_owned(),
            },
        ];
        assert_eq!(RelayDirectory::decode(&dir.encode()), Ok(dir.clone()));

        dir.relays.clear();
        assert_eq!(RelayDirectory::decode(&dir.encode()), Ok(dir));
    }

    #[test]
    fn rejects_too_large_before_parsing() {
        let huge = vec![0u8; MAX_RELAY_DIRECTORY_BYTES + 1];
        assert_eq!(
            RelayDirectory::decode(&huge),
            Err(RelayDirectoryError::TooLarge)
        );
    }

    #[test]
    fn rejects_malformed_cbor_trailing_bytes_and_excessive_recursion() {
        // Malformed CBOR.
        assert_eq!(
            RelayDirectory::decode(&[0xFF]),
            Err(RelayDirectoryError::Cbor)
        );
        // Trailing byte after valid directory.
        let mut trailing = sample_directory().encode();
        trailing.push(0x00);
        assert_eq!(
            RelayDirectory::decode(&trailing),
            Err(RelayDirectoryError::Cbor)
        );
        // Deeply nested CBOR exceeds RECURSION_LIMIT.
        let mut nested = vec![0x81; RECURSION_LIMIT + 4];
        nested.push(0x00);
        assert_eq!(
            RelayDirectory::decode(&nested),
            Err(RelayDirectoryError::Cbor)
        );
    }

    #[test]
    fn rejects_bad_shape_duplicate_keys_and_map_key_limit() {
        // Top level is an array, not a map.
        let not_map = raw_encode(&Value::Array(vec![]));
        assert_eq!(
            RelayDirectory::decode(&not_map),
            Err(RelayDirectoryError::Shape)
        );

        // Duplicate integer key (key 1 twice).
        let dup_int = raw_encode(&Value::Map(vec![
            (int(1), int(1)),
            (int(1), int(1)),
            (int(2), int(1)),
            (int(3), int(10)),
            (int(4), int(20)),
            (int(5), Value::Array(vec![])),
            (int(6), bytes(&[0u8; 8])),
            (int(7), bytes(&[0u8; 64])),
        ]));
        assert_eq!(
            RelayDirectory::decode(&dup_int),
            Err(RelayDirectoryError::Shape)
        );

        // Duplicate non-integer key is rejected.
        let dup_text = raw_encode(&Value::Map(vec![
            (int(1), int(1)),
            (int(2), int(1)),
            (int(3), int(10)),
            (int(4), int(20)),
            (int(5), Value::Array(vec![])),
            (int(6), bytes(&[0u8; 8])),
            (int(7), bytes(&[0u8; 64])),
            (text("extra"), int(1)),
            (text("extra"), int(2)),
        ]));
        assert_eq!(
            RelayDirectory::decode(&dup_text),
            Err(RelayDirectoryError::Shape)
        );

        // Single unknown non-integer and negative-integer keys are ignored safely.
        let with_unknown = raw_encode(&Value::Map(vec![
            (int(1), int(1)),
            (int(2), int(1)),
            (int(3), int(10)),
            (int(4), int(20)),
            (int(5), Value::Array(vec![])),
            (int(6), bytes(&[0u8; 8])),
            (int(7), bytes(&[0u8; 64])),
            (text("future_ext"), text("ignored")),
            (Value::Integer((-1).into()), int(99)),
        ]));
        let decoded = RelayDirectory::decode(&with_unknown).unwrap();
        assert_eq!(decoded.sequence, 1);

        // Too many map keys (> MAX_MAP_KEYS).
        let too_many_keys: Vec<(Value, Value)> = (1..=(MAX_MAP_KEYS as u64 + 1))
            .map(|k| (int(k), int(0)))
            .collect();
        assert_eq!(
            RelayDirectory::decode(&raw_encode(&Value::Map(too_many_keys))),
            Err(RelayDirectoryError::Shape)
        );

        // Relay entry is not a map.
        let bad_relay_shape = raw_encode(&Value::Map(vec![
            (int(1), int(1)),
            (int(2), int(1)),
            (int(3), int(10)),
            (int(4), int(20)),
            (int(5), Value::Array(vec![text("not-a-map")])),
            (int(6), bytes(&[0u8; 8])),
            (int(7), bytes(&[0u8; 64])),
        ]));
        assert_eq!(
            RelayDirectory::decode(&bad_relay_shape),
            Err(RelayDirectoryError::Shape)
        );
    }

    #[test]
    fn rejects_missing_and_wrongly_typed_fields() {
        let base_fields = || {
            vec![
                (1u64, int(1)),
                (2, int(1)),
                (3, int(100)),
                (4, int(200)),
                (5, Value::Array(vec![])),
                (6, bytes(&[0u8; 8])),
                (7, bytes(&[0u8; 64])),
            ]
        };

        for missing in 1u64..=7 {
            let entries: Vec<(Value, Value)> = base_fields()
                .into_iter()
                .filter(|(k, _)| *k != missing)
                .map(|(k, v)| (int(k), v))
                .collect();
            assert_eq!(
                RelayDirectory::decode(&raw_encode(&Value::Map(entries))),
                Err(RelayDirectoryError::Missing(missing)),
                "missing field {missing}"
            );
        }

        // Wrong types or wrong fixed byte lengths.
        let bad_cases: Vec<(u64, Value)> = vec![
            (1, text("one")),
            (2, Value::Integer((-5).into())),
            (3, text("now")),
            (4, Value::Bool(true)),
            (5, text("not-an-array")),
            (6, bytes(&[0u8; 7])),
            (6, text("not-bytes")),
            (7, bytes(&[0u8; 63])),
        ];
        for (key, bad_val) in bad_cases {
            let entries: Vec<(Value, Value)> = base_fields()
                .into_iter()
                .map(|(k, v)| (int(k), if k == key { bad_val.clone() } else { v }))
                .collect();
            assert_eq!(
                RelayDirectory::decode(&raw_encode(&Value::Map(entries))),
                Err(RelayDirectoryError::Field(key)),
                "bad field {key}"
            );
        }

        // Missing relay entry field.
        let incomplete_relay = Value::Map(vec![
            (int(1), text("eu-1")),
            (int(2), text("wss://relay.example.org/v0/relay")),
            (int(3), text("EU")),
        ]);
        let entries: Vec<(Value, Value)> = base_fields()
            .into_iter()
            .map(|(k, v)| {
                (
                    int(k),
                    if k == 5 {
                        Value::Array(vec![incomplete_relay.clone()])
                    } else {
                        v
                    },
                )
            })
            .collect();
        assert_eq!(
            RelayDirectory::decode(&raw_encode(&Value::Map(entries))),
            Err(RelayDirectoryError::Missing(4))
        );

        // Wrong type inside relay entry.
        let bad_relay_type = Value::Map(vec![
            (int(1), int(42)),
            (int(2), text("wss://relay.example.org/v0/relay")),
            (int(3), text("EU")),
            (int(4), text("Op")),
        ]);
        let entries: Vec<(Value, Value)> = base_fields()
            .into_iter()
            .map(|(k, v)| {
                (
                    int(k),
                    if k == 5 {
                        Value::Array(vec![bad_relay_type.clone()])
                    } else {
                        v
                    },
                )
            })
            .collect();
        assert_eq!(
            RelayDirectory::decode(&raw_encode(&Value::Map(entries))),
            Err(RelayDirectoryError::Field(1))
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        for v in [0u64, 2, 99] {
            let mut dir = sample_directory();
            dir.version = v;
            assert_eq!(
                dir.validate(),
                Err(RelayDirectoryError::UnsupportedVersion(v))
            );
            assert_eq!(
                RelayDirectory::decode(&dir.encode()),
                Err(RelayDirectoryError::UnsupportedVersion(v))
            );
        }
    }

    #[test]
    fn rejects_invalid_validity_window() {
        let mut equal = sample_directory();
        equal.expires_at = equal.issued_at;
        assert_eq!(equal.validate(), Err(RelayDirectoryError::InvalidWindow));
        assert_eq!(
            RelayDirectory::decode(&equal.encode()),
            Err(RelayDirectoryError::InvalidWindow)
        );

        let mut inverted = sample_directory();
        inverted.expires_at = inverted.issued_at - 1;
        assert_eq!(
            RelayDirectory::decode(&inverted.encode()),
            Err(RelayDirectoryError::InvalidWindow)
        );
    }

    #[test]
    fn rejects_too_many_relays() {
        let mut dir = sample_directory();
        dir.relays = (0..=MAX_COMMUNITY_RELAYS)
            .map(|i| sample_relay(&format!("relay-{i}")))
            .collect();
        assert_eq!(dir.validate(), Err(RelayDirectoryError::TooManyRelays));
        assert_eq!(
            RelayDirectory::decode(&dir.encode()),
            Err(RelayDirectoryError::TooManyRelays)
        );
    }

    #[test]
    fn rejects_invalid_and_duplicate_relay_ids() {
        let long_id = "a".repeat(MAX_RELAY_ID_BYTES + 1);
        for bad in [
            "",
            "-leading",
            "trailing-",
            "UpperCase",
            "bad_underscore",
            "bad.dot",
            "bad space",
            "bad/slash",
            "bad\u{202E}id",
            long_id.as_str(),
        ] {
            let mut dir = sample_directory();
            dir.relays = vec![CommunityRelay {
                id: bad.to_owned(),
                ..sample_relay("ok")
            }];
            assert_eq!(
                RelayDirectory::decode(&dir.encode()),
                Err(RelayDirectoryError::InvalidId),
                "id {bad:?}"
            );
        }

        let mut dup = sample_directory();
        dup.relays = vec![sample_relay("eu-fra-1"), sample_relay("eu-fra-1")];
        assert_eq!(dup.validate(), Err(RelayDirectoryError::DuplicateId));
        assert_eq!(
            RelayDirectory::decode(&dup.encode()),
            Err(RelayDirectoryError::DuplicateId)
        );
    }

    #[test]
    fn rejects_invalid_and_non_public_relay_urls() {
        let long_url = format!(
            "wss://relay.example.org/{}",
            "a".repeat(MAX_RELAY_URL_BYTES)
        );
        let long_label = format!("wss://{}.example.org/v0/relay", "a".repeat(64));
        for bad in [
            "",
            "ws://relay.example.org/v0/relay",
            "https://relay.example.org/v0/relay",
            "WSS://relay.example.org/v0/relay",
            "wss://",
            "wss:///v0/relay",
            "wss://user@relay.example.org/v0/relay",
            "wss://user:pass@relay.example.org/v0/relay",
            "wss://relay.example.org/v0/relay?token=1",
            "wss://relay.example.org/v0/relay#frag",
            "wss://relay.example.org\\@evil.org/v0/relay",
            "wss://127.0.0.1/v0/relay",
            "wss://192.0.2.10:443/v0/relay",
            "wss://[::1]/v0/relay",
            "wss://[2001:db8::1]:443/v0/relay",
            "wss://2130706433/v0/relay",
            "wss://127.1/v0/relay",
            "wss://0x7f.0.0.1/v0/relay",
            "wss://localhost/v0/relay",
            "wss://relay.localhost/v0/relay",
            "wss://relay.local/v0/relay",
            "wss://relay.internal/v0/relay",
            "wss://relay.localdomain/v0/relay",
            "wss://relay.home.arpa/v0/relay",
            "wss://intranet/v0/relay",
            "wss://relay.example.org./v0/relay",
            "wss://.relay.example.org/v0/relay",
            "wss://Relay.Example.org/v0/relay",
            "wss://-bad.example.org/v0/relay",
            "wss://bad-.example.org/v0/relay",
            "wss://relay.example.org:0/v0/relay",
            "wss://relay.example.org:0443/v0/relay",
            "wss://relay.example.org:65536/v0/relay",
            "wss://relay.example.org:/v0/relay",
            "wss://relay.example.org:443:443/v0/relay",
            "wss://relay.example.org/",
            "wss://relay.example.org/v0/relay/",
            "wss://relay.example.org//v0/relay",
            "wss://relay.example.org/v0/./relay",
            "wss://relay.example.org/v0/../relay",
            "wss://relay.example.org/v0/rel%20ay",
            "wss://relay.example.org/v0/relay\n",
            "wss://relay.example.org/v0/relay with space",
            long_url.as_str(),
            long_label.as_str(),
        ] {
            let mut dir = sample_directory();
            dir.relays = vec![CommunityRelay {
                url: bad.to_owned(),
                ..sample_relay("eu-1")
            }];
            assert_eq!(
                RelayDirectory::decode(&dir.encode()),
                Err(RelayDirectoryError::InvalidUrl),
                "url {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_control_and_bidi_labels() {
        let too_long = "x".repeat(MAX_RELAY_LABEL_BYTES + 1);
        for bad in [
            "",
            "   ",
            too_long.as_str(),
            "EU\x00Central",
            "EU\nCentral",
            "EU\x1b[31mRed",
            "EU\x7fDel",
            "EU\u{0085}Nel",
            "EU\u{009B}Csi",
            "EU\u{00AD}SoftHyphen",
            "EU\u{034F}CgJ",
            "EU\u{061C}Alm",
            "EU\u{180E}Mvs",
            "EU\u{200B}Zwsp",
            "EU\u{200C}Zwnj",
            "EU\u{200D}Zwj",
            "EU\u{200E}Lrm",
            "EU\u{200F}Rlm",
            "EU\u{2028}LineSep",
            "EU\u{2029}ParaSep",
            "EU\u{202A}Lre",
            "EU\u{202E}Rlo",
            "EU\u{2060}WordJoiner",
            "EU\u{2064}InvisiblePlus",
            "EU\u{2066}Lri",
            "EU\u{2069}Pdi",
            "EU\u{FDD0}Nonchar",
            "EU\u{FEFF}Bom",
            "EU\u{FFFF}Nonchar",
            "EU\u{E0041}TagA",
        ] {
            let mut dir_region = sample_directory();
            dir_region.relays[0].region = bad.to_owned();
            assert_eq!(
                RelayDirectory::decode(&dir_region.encode()),
                Err(RelayDirectoryError::InvalidLabel),
                "region {bad:?}"
            );

            let mut dir_op = sample_directory();
            dir_op.relays[0].operator = bad.to_owned();
            assert_eq!(
                RelayDirectory::decode(&dir_op.encode()),
                Err(RelayDirectoryError::InvalidLabel),
                "operator {bad:?}"
            );
        }
    }

    #[test]
    fn error_display_messages_are_non_empty_and_clean() {
        let all = [
            RelayDirectoryError::TooLarge,
            RelayDirectoryError::Cbor,
            RelayDirectoryError::Shape,
            RelayDirectoryError::Missing(1),
            RelayDirectoryError::Field(2),
            RelayDirectoryError::UnsupportedVersion(9),
            RelayDirectoryError::InvalidWindow,
            RelayDirectoryError::TooManyRelays,
            RelayDirectoryError::InvalidId,
            RelayDirectoryError::DuplicateId,
            RelayDirectoryError::InvalidUrl,
            RelayDirectoryError::InvalidLabel,
        ];
        for err in all {
            let msg = err.to_string();
            assert!(!msg.is_empty(), "{err:?}");
            assert!(!msg.chars().any(char::is_control), "{msg:?}");
        }
    }

    #[test]
    fn streaming_decoder_handles_non_canonical_duplicates_indefinite_limits_and_tags() {
        // 1. Duplicate overlong u64 key (1 encoded as 0x01 and 0x18 0x01).
        let mut dup_u64 = vec![0xa2, 0x01, 0x01, 0x18, 0x01, 0x01];
        assert_eq!(
            RelayDirectory::decode(&dup_u64),
            Err(RelayDirectoryError::Shape)
        );
        dup_u64.clear();

        // 2. Duplicate unknown text key: definite "extra" vs indefinite "ex" + "tra".
        let mut dup_text = vec![0xa2];
        dup_text.push(0x65);
        dup_text.extend_from_slice(b"extra");
        dup_text.push(0x01);
        dup_text.extend_from_slice(&[0x7f, 0x62, b'e', b'x', 0x63, b't', b'r', b'a', 0xff, 0x02]);
        assert_eq!(
            RelayDirectory::decode(&dup_text),
            Err(RelayDirectoryError::Shape)
        );

        // 3. Exact MAX_MAP_KEYS (64 accepted when valid fields present, 65 rejected with Shape).
        let dir = sample_directory();
        let mut enc_64 = vec![0xb8, 64];
        let base = dir.encode();
        // Strip the 1-byte map(7) header from base encoding.
        assert_eq!(base[0], 0xa7);
        enc_64.extend_from_slice(&base[1..]);
        for i in 8..=64u64 {
            enc_64.push(0x18);
            enc_64.push(i as u8);
            enc_64.push(0xf4);
        }
        assert_eq!(RelayDirectory::decode(&enc_64).unwrap(), dir);

        let mut enc_65 = vec![0xb8, 65];
        enc_65.extend_from_slice(&enc_64[2..]);
        enc_65.extend_from_slice(&[0x18, 65, 0xf4]);
        assert_eq!(
            RelayDirectory::decode(&enc_65),
            Err(RelayDirectoryError::Shape)
        );

        // 4. Indefinite-length outer map and indefinite relays array across all 7 fields.
        let mut indef = vec![0xbf];
        indef.extend_from_slice(&[0x01, 0x01]); // 1: version = 1
        indef.extend_from_slice(&[0x02, 0x01]); // 2: sequence = 1
        indef.extend_from_slice(&[0x03, 0x1a]);
        indef.extend_from_slice(&dir.issued_at.to_be_bytes()[4..]); // 3: issued_at
        indef.extend_from_slice(&[0x04, 0x1a]);
        indef.extend_from_slice(&dir.expires_at.to_be_bytes()[4..]); // 4: expires_at
        indef.extend_from_slice(&[0x05, 0x9f, 0xff]); // 5: empty indefinite relays array
        indef.extend_from_slice(&[0x06, 0x48]);
        indef.extend_from_slice(&dir.signer_key_id); // 6: signer_key_id
        indef.extend_from_slice(&[0x07, 0x58, 64]);
        indef.extend_from_slice(&dir.signature); // 7: signature
        indef.push(0xff);
        let decoded_indef = RelayDirectory::decode(&indef).unwrap();
        assert_eq!(decoded_indef.relays.len(), 0);
        assert_eq!(decoded_indef.version, 1);

        // 5. Tag 2 (BIGPOS) integer field value is rejected with Field(1) (no smuggling).
        let tag2 = [0xa1, 0x01, 0xc2, 0x41, 0x01];
        assert_eq!(
            RelayDirectory::decode(&tag2),
            Err(RelayDirectoryError::Field(1))
        );

        // 6. Unknown field 8 containing 7 singleton arrays around empty indefinite text
        // is intentionally rejected with Cbor to match cbor.rs / wire.rs depth-0 bounds.
        let mut nested_indef = vec![0xa8];
        nested_indef.extend_from_slice(&base[1..]);
        nested_indef.push(0x08);
        nested_indef.extend_from_slice(&[0x81; 7]);
        nested_indef.extend_from_slice(&[0x7f, 0x60, 0xff]);
        assert_eq!(
            RelayDirectory::decode(&nested_indef),
            Err(RelayDirectoryError::Cbor)
        );

        // 7. Duplicate float keys across precisions (f16 1.0 and f32 1.0) return Shape;
        // +0.0 and -0.0 remain distinct; subnormal/inf/NaN f16 convert accurately.
        let mut dup_float = vec![0xa9];
        dup_float.extend_from_slice(&base[1..]);
        dup_float.extend_from_slice(&[0xf9, 0x3c, 0x00, 0x01]);
        dup_float.extend_from_slice(&[0xfa, 0x3f, 0x80, 0x00, 0x00, 0x02]);
        assert_eq!(
            RelayDirectory::decode(&dup_float),
            Err(RelayDirectoryError::Shape)
        );

        let mut dup_nan = vec![0xa9];
        dup_nan.extend_from_slice(&base[1..]);
        dup_nan.extend_from_slice(&[0xf9, 0x7e, 0x00, 0x01]);
        dup_nan.extend_from_slice(&[0xfa, 0x7f, 0xc0, 0x00, 0x00, 0x02]);
        assert_eq!(
            RelayDirectory::decode(&dup_nan),
            Err(RelayDirectoryError::Shape)
        );

        let mut signed_zeros = vec![0xa9];
        signed_zeros.extend_from_slice(&base[1..]);
        signed_zeros.extend_from_slice(&[0xf9, 0x00, 0x00, 0x01]);
        signed_zeros.extend_from_slice(&[0xf9, 0x80, 0x00, 0x02]);
        assert_eq!(RelayDirectory::decode(&signed_zeros).unwrap(), dir);

        assert_eq!(f16_to_f64(0x0001).to_bits(), (2.0f64.powi(-24)).to_bits());
        assert_eq!(
            f16_to_f64(0x03ff).to_bits(),
            (1023.0f64 * 2.0f64.powi(-24)).to_bits()
        );
        assert_eq!(f16_to_f64(0x3c00).to_bits(), 1.0f64.to_bits());
        assert_eq!(f16_to_f64(0x7c00), f64::INFINITY);
        assert_eq!(f16_to_f64(0xfc00), f64::NEG_INFINITY);
        assert!(f16_to_f64(0x7e00).is_nan());
    }
}

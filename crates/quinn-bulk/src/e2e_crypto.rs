//! End-to-end Encrypt-then-Code chunk cipher (`E2eChunkCipher`) for Trusted Cooperative ProxyJump.
//!
//! Uses `ChaCha20Poly1305` keyed with 32-byte `K_AC` derived via BLAKE3 KDF from
//! `EXPORTER-oxbulk-e2e-v1`, deterministic per-chunk nonce `(transfer_id || object_id || chunk_id)`,
//! AAD `(transfer_id || object_id || chunk_id || raw_len || flags)`, and strict zeroize on drop.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use zeroize::Zeroizing;

use crate::error::{QuinnBulkError, Result};

/// TLS exporter / BLAKE3 KDF domain-separation label for deriving `K_AC`.
pub const EXPORTER_E2E_LABEL: &str = "EXPORTER-oxbulk-e2e-v1";

/// Domain-separation label for the CommitAck MAC subkey derived from `K_AC`.
const COMMIT_MAC_LABEL: &str = "EXPORTER-oxbulk-e2e-v1-commit-mac";

/// Poly1305 authentication tag length appended to every encrypted chunk (16 bytes).
pub const E2E_TAG_LEN: usize = 16;

/// End-to-end chunk AEAD cipher (`ChaCha20Poly1305`, `ZeroizeOnDrop`) for Encrypt-then-Code
/// Trusted Cooperative ProxyJump.
/// Use distinct key material for opposite directions. Usage tracking cannot
/// protect independent instances reconstructed with the same key and ID.
///
/// `ChaCha20Poly1305` itself implements `Drop` via `zeroize`, and the auxiliary commit-MAC
/// subkey is wiped via [`Zeroizing`] on drop.
pub struct E2eChunkCipher {
    transfer_id: u32,
    cipher: ChaCha20Poly1305,
    commit_mac_key: Zeroizing<[u8; 32]>,
    usage: AtomicU8,
    next_nonce: AtomicU64,
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum Usage {
    Fresh,
    Direct,
    Sending,
    Receiving,
}

impl std::fmt::Debug for E2eChunkCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eChunkCipher")
            .field("transfer_id", &self.transfer_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl E2eChunkCipher {
    /// Derive `K_AC` from `exporter_secret` and `transfer_id` using BLAKE3 KDF
    /// (`EXPORTER-oxbulk-e2e-v1`) and construct the cipher.
    pub fn from_exporter_secret(exporter_secret: &[u8], transfer_id: u32) -> Self {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(EXPORTER_E2E_LABEL));
        hasher.update(&transfer_id.to_be_bytes());
        hasher.update(exporter_secret);
        let derived = Zeroizing::new(hasher.finalize());
        Self::from_raw_key(*derived.as_bytes(), transfer_id)
    }

    /// Construct from a 32-byte key. The caller owns any other copies.
    pub fn from_raw_key(key_bytes: [u8; 32], transfer_id: u32) -> Self {
        let key_bytes = Zeroizing::new(key_bytes);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes[..]));

        let mut mac_hasher = Zeroizing::new(blake3::Hasher::new_derive_key(COMMIT_MAC_LABEL));
        mac_hasher.update(&transfer_id.to_be_bytes());
        mac_hasher.update(&key_bytes[..]);
        let mac_key = Zeroizing::new(mac_hasher.finalize());
        Self {
            transfer_id,
            cipher,
            commit_mac_key: Zeroizing::new(*mac_key.as_bytes()),
            usage: AtomicU8::new(Usage::Fresh as u8),
            next_nonce: AtomicU64::new(0),
        }
    }

    // Shared across driver clones. Cancellation and errors must never release the claim.
    pub(crate) fn begin_send(&self) -> Result<()> {
        self.claim(Usage::Sending)
    }

    pub(crate) fn begin_receive(&self) -> Result<()> {
        self.claim(Usage::Receiving)
    }

    fn claim(&self, role: Usage) -> Result<()> {
        self.usage
            .compare_exchange(
                Usage::Fresh as u8,
                role as u8,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .map(|_| ())
            .map_err(|_| QuinnBulkError::Crypto("E2E cipher already in use".into()))
    }

    // One irreversible role transition. No other data is published by this CAS.
    fn enter_role(&self, role: Usage) -> Result<()> {
        if self.usage.load(Ordering::Relaxed) == role as u8 {
            return Ok(());
        }
        match self.claim(role) {
            Err(_) if self.usage.load(Ordering::Relaxed) == role as u8 => Ok(()),
            result => result,
        }
    }

    pub fn transfer_id(&self) -> u32 {
        self.transfer_id
    }

    /// Deterministic 12-byte nonce: `transfer_id || object_id || chunk_id` (big-endian).
    #[inline]
    pub fn chunk_nonce(&self, object_id: u32, chunk_id: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&self.transfer_id.to_be_bytes());
        n[4..8].copy_from_slice(&object_id.to_be_bytes());
        n[8..12].copy_from_slice(&chunk_id.to_be_bytes());
        n
    }

    /// 17-byte AAD: `transfer_id || object_id || chunk_id || raw_len || flags`.
    #[inline]
    pub fn chunk_aad(&self, object_id: u32, chunk_id: u32, raw_len: u32, flags: u8) -> [u8; 17] {
        let mut aad = [0u8; 17];
        aad[0..4].copy_from_slice(&self.transfer_id.to_be_bytes());
        aad[4..8].copy_from_slice(&object_id.to_be_bytes());
        aad[8..12].copy_from_slice(&chunk_id.to_be_bytes());
        aad[12..16].copy_from_slice(&raw_len.to_be_bytes());
        aad[16] = flags;
        aad
    }

    /// Encrypt a chunk plaintext before Reactive/Proactive MDS coding (Encrypt-then-Code).
    /// Supply strictly increasing (object_id, chunk_id) pairs. The all-ones
    /// pair is reserved for exhaustion. Delivery order is independent.
    /// Direct callers must never reuse an (object_id, chunk_id) pair under this key and
    /// transfer ID, including across cipher instances. Retransmit cached ciphertext.
    pub fn encrypt_chunk(
        &self,
        object_id: u32,
        chunk_id: u32,
        raw_len: u32,
        flags: u8,
        plaintext: &[u8],
    ) -> Result<Bytes> {
        self.enter_role(Usage::Direct)?;
        let nonce = (u64::from(object_id) << 32) | u64::from(chunk_id);
        let next = nonce
            .checked_add(1)
            .ok_or_else(|| QuinnBulkError::Crypto("nonce exhausted".into()))?;
        if self.next_nonce.fetch_max(next, Ordering::Relaxed) >= next {
            return Err(QuinnBulkError::Crypto("non-increasing chunk nonce".into()));
        }
        self.seal_chunk(object_id, chunk_id, raw_len, flags, plaintext)
    }

    // Driver-only after begin_send, with unique IDs assigned by prepare_source.
    pub(crate) fn seal_chunk(
        &self,
        object_id: u32,
        chunk_id: u32,
        raw_len: u32,
        flags: u8,
        plaintext: &[u8],
    ) -> Result<Bytes> {
        let nonce_bytes = self.chunk_nonce(object_id, chunk_id);
        let aad = self.chunk_aad(object_id, chunk_id, raw_len, flags);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| QuinnBulkError::Crypto("ChaCha20Poly1305 chunk encrypt failed".into()))?;
        Ok(Bytes::from(ct))
    }

    /// Authenticate and decrypt a chunk ciphertext; returns `Err(QuinnBulkError::Crypto)`
    /// on any single-bit tamper in ciphertext, nonce parameters, or AAD.
    pub fn decrypt_chunk(
        &self,
        object_id: u32,
        chunk_id: u32,
        raw_len: u32,
        flags: u8,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if ciphertext.len() < E2E_TAG_LEN {
            return Err(QuinnBulkError::Crypto(
                "ciphertext shorter than 16-byte Poly1305 tag".into(),
            ));
        }
        let nonce_bytes = self.chunk_nonce(object_id, chunk_id);
        let aad = self.chunk_aad(object_id, chunk_id, raw_len, flags);
        let plaintext = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                QuinnBulkError::Crypto(format!(
                    "AEAD authentication failed for object {object_id} chunk {chunk_id}"
                ))
            })?;
        // A successful direct receive must not leave the same nonce available
        // for local encryption. Repeated authentication is allowed for repairs.
        self.enter_role(Usage::Receiving)?;
        Ok(plaintext)
    }

    /// Compute keyed BLAKE3 MAC authenticating an end-to-end [`oxbulk_core::CommitAck`].
    pub fn compute_commit_mac(
        &self,
        object_id: u32,
        verified_blake3: &[u8; 32],
        bytes_committed: u64,
    ) -> [u8; 32] {
        let mut h = Zeroizing::new(blake3::Hasher::new_keyed(&self.commit_mac_key));
        h.update(&self.transfer_id.to_be_bytes());
        h.update(&object_id.to_be_bytes());
        h.update(&bytes_committed.to_be_bytes());
        h.update(verified_blake3);
        *h.finalize().as_bytes()
    }

    /// Constant-time verification of a [`oxbulk_core::CommitAck`] MAC.
    pub fn verify_commit_mac(
        &self,
        object_id: u32,
        verified_blake3: &[u8; 32],
        bytes_committed: u64,
        mac: &[u8; 32],
    ) -> bool {
        let expected = self.compute_commit_mac(object_id, verified_blake3, bytes_committed);
        blake3::Hash::from(expected) == blake3::Hash::from(*mac)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_nonce_claim_is_atomic_and_excludes_driver() {
        let cipher = E2eChunkCipher::from_raw_key([7; 32], 1);
        std::thread::scope(|scope| {
            let attempts: Vec<_> = (0..8u8)
                .map(|n| {
                    let cipher = &cipher;
                    scope.spawn(move || cipher.encrypt_chunk(3, 5, 1, n, &[n]))
                })
                .collect();
            assert_eq!(
                attempts
                    .into_iter()
                    .map(|t| t.join().unwrap())
                    .filter(Result::is_ok)
                    .count(),
                1
            );
        });
        assert!(cipher.encrypt_chunk(3, 4, 1, 0, &[1]).is_err());
        assert!(cipher.encrypt_chunk(4, 5, 1, 0, &[1]).is_ok());
        assert!(
            cipher
                .encrypt_chunk(u32::MAX, u32::MAX, 1, 0, &[1])
                .is_err()
        );
        assert!(cipher.begin_send().is_err());
        assert!(cipher.begin_receive().is_err());
    }

    #[test]
    fn authenticated_receive_prevents_reverse_nonce_reuse() {
        let tx = E2eChunkCipher::from_raw_key([7; 32], 1);
        let rx = E2eChunkCipher::from_raw_key([7; 32], 1);
        let ct = tx.encrypt_chunk(0, 0, 1, 0, &[1]).unwrap();
        for _ in 0..2 {
            assert_eq!(rx.decrypt_chunk(0, 0, 1, 0, &ct).unwrap(), [1]);
        }
        assert!(rx.encrypt_chunk(0, 0, 1, 0, &[2]).is_err());
        assert!(rx.begin_send().is_err());
    }

    #[test]
    fn driver_claims_are_permanent_and_exclusive() {
        for sending in [false, true] {
            let cipher = E2eChunkCipher::from_raw_key([7; 32], 1);
            if sending {
                cipher.begin_send().unwrap();
            } else {
                cipher.begin_receive().unwrap();
            }
            assert!(cipher.begin_send().is_err());
            assert!(cipher.begin_receive().is_err());
            assert!(cipher.encrypt_chunk(0, 0, 1, 0, &[0]).is_err());
        }
    }

    #[test]
    fn commit_key_is_separate_from_chunk_key_and_bound_to_transfer() {
        let key = [7; 32];
        let cipher = E2eChunkCipher::from_raw_key(key, 1);
        let other = E2eChunkCipher::from_raw_key(key, 2);
        assert_ne!(*cipher.commit_mac_key, key);
        assert_ne!(*cipher.commit_mac_key, *other.commit_mac_key);
        let mac = cipher.compute_commit_mac(3, &[5; 32], 9);
        assert!(!other.verify_commit_mac(3, &[5; 32], 9, &mac));
    }
}

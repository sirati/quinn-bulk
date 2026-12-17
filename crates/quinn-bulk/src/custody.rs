//! Hop-local parity is not authenticated. Decode in an isolated window and
//! admit only chunks whose end-to-end tags verify against the original manifest.
use crate::{E2E_TAG_LEN, E2eChunkCipher};
use bytes::Bytes;
use oxbulk_core::{
    BulkDatagramHeader, FLAG_IS_COMPRESSED_FRAME, FLAG_IS_E2E_ENCRYPTED, GenDescriptor, Gf256Codec,
    ObjectManifest, WireDatagram,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

pub(crate) struct Decoder {
    cipher: Arc<E2eChunkCipher>,
    codec: Gf256Codec,
    // Object -> (first global chunk, exclusive local limit).
    bounds: HashMap<u32, (u32, u32)>,
    recent: BTreeMap<u32, Bytes>,
    active: Option<GenDescriptor>,
    parity: BTreeMap<usize, Bytes>,
    window: usize,
}

impl Decoder {
    pub fn new(cipher: Arc<E2eChunkCipher>, manifests: &[ObjectManifest], budget: usize) -> Self {
        Self {
            cipher,
            codec: Gf256Codec::new(),
            bounds: manifests
                .iter()
                .map(|m| (m.object_id, (m.base_linear_cid, m.total_chunks)))
                .collect(),
            recent: BTreeMap::new(),
            active: None,
            parity: BTreeMap::new(),
            window: (budget / (16 * 1536)).min(1024),
        }
    }

    fn verify(&self, h: &BulkDatagramHeader, p: &Bytes) -> bool {
        let flags = h.flags & (FLAG_IS_COMPRESSED_FRAME | FLAG_IS_E2E_ENCRYPTED);
        h.is_e2e_encrypted()
            && !h.is_parity()
            && !h.is_probe()
            && self
                .cipher
                .decrypt_chunk(
                    h.object_id,
                    h.chunk_id,
                    p.len().saturating_sub(E2E_TAG_LEN) as u32,
                    flags,
                    p,
                )
                .is_ok()
    }

    /// None signals an invalid tag. The caller drops only the offending hop.
    pub fn admit(&mut self, raw: Bytes) -> Option<Vec<Bytes>> {
        let mut out = Vec::new();
        if raw.len() > 1500 {
            return Some(out);
        }
        let id = self.cipher.transfer_id();
        match WireDatagram::decode(raw.clone()) {
            Ok(WireDatagram::Data { header, payload }) if header.transfer_id == id => {
                let Some(&(base, end)) = self.bounds.get(&header.object_id) else {
                    return Some(out);
                };
                if header.chunk_id >= end || !self.verify(&header, &payload) {
                    return None;
                }
                self.recent.insert(base + header.chunk_id, payload);
                while self.recent.len() > self.window {
                    self.recent.pop_first();
                }
                out.push(raw);
            }
            Ok(WireDatagram::GenDescriptor(desc))
                if desc.transfer_id == id
                    && desc.members.len() <= 128
                    && desc.members.len() <= self.window
                    && (E2E_TAG_LEN..=1140).contains(&(desc.shard_len as usize)) =>
            {
                self.active = Some(desc);
                self.parity.clear();
            }
            Ok(WireDatagram::Parity {
                header,
                sub,
                payload,
            }) if header.transfer_id == id => {
                let Some(desc) = self.active.as_ref() else {
                    return Some(out);
                };
                let k = desc.members.len();
                if header.gen_id != desc.gen_id
                    || payload.len() != desc.shard_len as usize
                    || sub.source_count as usize != k
                    || sub.parity_idx >= 64
                {
                    return Some(out);
                }
                self.parity.insert(sub.parity_idx as usize, payload);
                let mut present = Vec::new();
                let mut missing = Vec::new();
                for (i, cid) in desc.members.iter().enumerate() {
                    if let Some(data) = self.recent.get(cid) {
                        present.push((i, data.as_ref()));
                    } else {
                        missing.push(i);
                    }
                }
                if missing.is_empty() || missing.len() > self.parity.len() {
                    return Some(out);
                }
                present.extend(self.parity.iter().map(|(i, b)| (k + i, b.as_ref())));
                let recovered = self
                    .codec
                    .decode_missing(&present, &missing, k, desc.shard_len as usize)
                    .ok()?;
                for (pos, bytes) in missing.into_iter().zip(recovered) {
                    let cid = desc.members[pos];
                    let Some((&object_id, &(base, _))) = self
                        .bounds
                        .iter()
                        .find(|(_, (b, n))| cid >= *b && cid - *b < *n)
                    else {
                        continue;
                    };
                    let mut h = BulkDatagramHeader {
                        object_id,
                        chunk_id: cid - base,
                        flags: FLAG_IS_E2E_ENCRYPTED,
                        gen_id: 0,
                        ..header
                    };
                    let payload = Bytes::from(bytes);
                    if !self.verify(&h, &payload) {
                        h.flags |= FLAG_IS_COMPRESSED_FRAME;
                        if !self.verify(&h, &payload) {
                            return None;
                        }
                    }
                    out.push(WireDatagram::Data { header: h, payload }.encode());
                }
                self.active = None;
                self.parity.clear();
            }
            _ => {}
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxbulk_core::{FLAG_IS_PARITY, ParitySubHeader};

    #[test]
    fn hop_mds_repair_is_authenticated_before_admission() {
        let cipher = Arc::new(E2eChunkCipher::from_exporter_secret(&[1; 32], 99));
        let header = BulkDatagramHeader {
            transfer_id: 99,
            object_id: 2,
            chunk_id: 0,
            flags: FLAG_IS_E2E_ENCRYPTED,
            gen_id: 0,
            path_tx_seq: 3,
            send_time_us: 7,
            reserved: 0,
        };
        let first = cipher
            .encrypt_chunk(2, 0, 4, header.flags, b"abcd")
            .unwrap();
        let other = cipher
            .encrypt_chunk(2, 1, 4, header.flags, b"1234")
            .unwrap();
        let parity = Gf256Codec::new()
            .encode_single_parity(&[&first, &other], 0, 20)
            .unwrap();
        let cipher = Arc::new(E2eChunkCipher::from_exporter_secret(&[1; 32], 99));
        for tamper in [false, true] {
            let mut d = Decoder::new(cipher.clone(), &[], 1 << 20);
            d.bounds.insert(2, (100, 2));
            d.admit(
                WireDatagram::Data {
                    header,
                    payload: first.clone(),
                }
                .encode(),
            )
            .unwrap();
            d.admit(
                WireDatagram::GenDescriptor(GenDescriptor {
                    transfer_id: 99,
                    object_id: 2,
                    gen_id: 7,
                    shard_len: 20,
                    members: vec![100, 101],
                })
                .encode(),
            )
            .unwrap();
            let mut payload = parity.clone();
            payload[3] ^= u8::from(tamper);
            let accepted = d.admit(
                WireDatagram::Parity {
                    header: BulkDatagramHeader {
                        flags: header.flags | FLAG_IS_PARITY,
                        gen_id: 7,
                        ..header
                    },
                    sub: ParitySubHeader::new(0, 2, 20, false),
                    payload: payload.into(),
                }
                .encode(),
            );
            if tamper {
                assert!(accepted.is_none());
            } else {
                let recovered = WireDatagram::decode(accepted.unwrap().pop().unwrap()).unwrap();
                assert!(
                    matches!(recovered,WireDatagram::Data{header:h,payload:p} if h.chunk_id==1 && p==other)
                );
            }
        }
    }
}

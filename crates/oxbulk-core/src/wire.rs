//! Compact wire types for bulk datagrams, idempotent feedback, relay custody feedback,
//! and reliable control-stream manifests and commit ACKs.

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::{BulkError, Result};

/// Default data payload bytes carried per bulk datagram.
pub const DEFAULT_CHUNK_PAYLOAD_BYTES: usize = 1200;

/// Exact encoded byte length of [`BulkDatagramHeader`].
pub const BULK_DATAGRAM_HEADER_LEN: usize = 24;

/// Exact encoded byte length of [`ParitySubHeader`].
pub const PARITY_SUB_HEADER_LEN: usize = 8;

/// Maximum mature NACKs carried in a single [`BulkFeedback`].
pub const MAX_FEEDBACK_NACKS: usize = 512;

/// Maximum high-leverage object entries carried in a single [`BulkFeedback`].
pub const MAX_HIGH_LEVERAGE_OBJECTS: usize = 8;

/// Maximum SACK ranges carried in a single feedback packet.
pub const MAX_SACK_RANGES: usize = 256;

/// Maximum control frame payload bytes (16 MiB safety cap).
pub const MAX_CONTROL_FRAME_BYTES: usize = 16 * 1024 * 1024;

// Datagram header flag bits.
pub const FLAG_IS_PARITY: u8 = 1 << 0;
pub const FLAG_IS_RETX: u8 = 1 << 1;
pub const FLAG_IS_TAIL_BEAT: u8 = 1 << 2;
pub const FLAG_IS_COMPRESSED_FRAME: u8 = 1 << 3;
pub const FLAG_IS_E2E_ENCRYPTED: u8 = 1 << 4;
pub const FLAG_IS_PROBE: u8 = 1 << 5;

// Parity sub-header flag bits.
pub const PARITY_FLAG_CONTIGUOUS: u8 = 1 << 0;

// Wire datagram outer envelope tags.
const DGRAM_TAG_DATA: u8 = 0x01;
const DGRAM_TAG_PARITY: u8 = 0x02;
const DGRAM_TAG_PROBE: u8 = 0x03;
const DGRAM_TAG_GEN_DESCRIPTOR: u8 = 0x04;
const DGRAM_TAG_FEEDBACK: u8 = 0x05;
const DGRAM_TAG_RELAY_FEEDBACK: u8 = 0x06;

// Feedback internal magic tags and flags.
const FEEDBACK_MAGIC: u8 = 0xFB;
const RELAY_FEEDBACK_MAGIC: u8 = 0xBF;
const FB_FLAG_ECN: u8 = 1 << 0;
const FB_FLAG_ALL_DONE: u8 = 1 << 1;
const FB_FLAG_NACKS_DELTA: u8 = 1 << 2;
const FB_FLAG_HAS_DECODED_GENS: u8 = 1 << 3;
const FB_FLAG_HAS_GEN_DEFICITS: u8 = 1 << 4;
const FB_FLAG_HAS_PATH_SAMPLE: u8 = 1 << 5;

// Control stream message tags.
const CTRL_TAG_TRANSFER_INIT: u8 = 0x10;
const CTRL_TAG_OBJECT_MANIFEST: u8 = 0x11;
const CTRL_TAG_GEN_DESCRIPTOR: u8 = 0x12;
const CTRL_TAG_COMMIT_ACK: u8 = 0x13;
const CTRL_TAG_TRANSFER_COMPLETE: u8 = 0x14;
const CTRL_TAG_ABORT: u8 = 0x15;

/// Fixed 24-byte header carried by every bulk data, parity, or probe datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkDatagramHeader {
    pub transfer_id: u32,
    pub object_id: u32,
    pub chunk_id: u32,
    pub path_tx_seq: u32,
    pub send_time_us: u32,
    pub flags: u8,
    pub gen_id: u16,
    pub reserved: u8,
}

impl BulkDatagramHeader {
    /// Encode into an exact 24-byte array (big-endian network byte order).
    #[inline]
    pub fn to_bytes(&self) -> [u8; BULK_DATAGRAM_HEADER_LEN] {
        let mut out = [0u8; BULK_DATAGRAM_HEADER_LEN];
        self.encode_into(&mut out);
        out
    }

    /// Encode directly into a 24-byte slice.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8; BULK_DATAGRAM_HEADER_LEN]) {
        dst[0..4].copy_from_slice(&self.transfer_id.to_be_bytes());
        dst[4..8].copy_from_slice(&self.object_id.to_be_bytes());
        dst[8..12].copy_from_slice(&self.chunk_id.to_be_bytes());
        dst[12..16].copy_from_slice(&self.path_tx_seq.to_be_bytes());
        dst[16..20].copy_from_slice(&self.send_time_us.to_be_bytes());
        dst[20] = self.flags;
        dst[21..23].copy_from_slice(&self.gen_id.to_be_bytes());
        dst[23] = self.reserved;
    }

    /// Decode from the leading 24 bytes of `src`.
    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < BULK_DATAGRAM_HEADER_LEN {
            return Err(BulkError::WireTooShort {
                expected: BULK_DATAGRAM_HEADER_LEN,
                actual: src.len(),
            });
        }
        Ok(Self {
            transfer_id: u32::from_be_bytes([src[0], src[1], src[2], src[3]]),
            object_id: u32::from_be_bytes([src[4], src[5], src[6], src[7]]),
            chunk_id: u32::from_be_bytes([src[8], src[9], src[10], src[11]]),
            path_tx_seq: u32::from_be_bytes([src[12], src[13], src[14], src[15]]),
            send_time_us: u32::from_be_bytes([src[16], src[17], src[18], src[19]]),
            flags: src[20],
            gen_id: u16::from_be_bytes([src[21], src[22]]),
            reserved: src[23],
        })
    }

    #[inline]
    pub fn is_parity(&self) -> bool {
        (self.flags & FLAG_IS_PARITY) != 0
    }

    #[inline]
    pub fn is_retx(&self) -> bool {
        (self.flags & FLAG_IS_RETX) != 0
    }

    #[inline]
    pub fn is_tail_beat(&self) -> bool {
        (self.flags & FLAG_IS_TAIL_BEAT) != 0
    }

    #[inline]
    pub fn is_compressed_frame(&self) -> bool {
        (self.flags & FLAG_IS_COMPRESSED_FRAME) != 0
    }

    #[inline]
    pub fn is_e2e_encrypted(&self) -> bool {
        (self.flags & FLAG_IS_E2E_ENCRYPTED) != 0
    }

    #[inline]
    pub fn is_probe(&self) -> bool {
        (self.flags & FLAG_IS_PROBE) != 0
    }
}

/// Fixed 8-byte sub-header carried immediately after [`BulkDatagramHeader`] on parity packets.
///
/// When `is_contiguous()` is true, the generation consists of linear chunk IDs
/// `header.chunk_id .. header.chunk_id + source_count`. Otherwise, members are
/// supplied by a [`GenDescriptor`] message matching `(object_id, gen_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParitySubHeader {
    pub parity_idx: u8,
    pub source_count: u8,
    pub shard_len: u16,
    pub flags: u8,
    pub reserved: [u8; 3],
}

impl ParitySubHeader {
    #[inline]
    pub fn new(parity_idx: u8, source_count: u8, shard_len: u16, contiguous: bool) -> Self {
        Self {
            parity_idx,
            source_count,
            shard_len,
            flags: if contiguous {
                PARITY_FLAG_CONTIGUOUS
            } else {
                0
            },
            reserved: [0; 3],
        }
    }

    #[inline]
    pub fn is_contiguous(&self) -> bool {
        (self.flags & PARITY_FLAG_CONTIGUOUS) != 0
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; PARITY_SUB_HEADER_LEN] {
        let mut out = [0u8; PARITY_SUB_HEADER_LEN];
        out[0] = self.parity_idx;
        out[1] = self.source_count;
        out[2..4].copy_from_slice(&self.shard_len.to_be_bytes());
        out[4] = self.flags;
        out[5..8].copy_from_slice(&self.reserved);
        out
    }

    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < PARITY_SUB_HEADER_LEN {
            return Err(BulkError::WireTooShort {
                expected: PARITY_SUB_HEADER_LEN,
                actual: src.len(),
            });
        }
        Ok(Self {
            parity_idx: src[0],
            source_count: src[1],
            shard_len: u16::from_be_bytes([src[2], src[3]]),
            flags: src[4],
            reserved: [src[5], src[6], src[7]],
        })
    }
}

/// Compact descriptor mapping a non-contiguous Reactive MDS generation `gen_id`
/// to its ordered linear chunk ID members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenDescriptor {
    pub transfer_id: u32,
    pub object_id: u32,
    pub gen_id: u16,
    pub shard_len: u16,
    pub members: Vec<u32>,
}

impl GenDescriptor {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(16 + self.members.len() * 2);
        buf.put_u32(self.transfer_id);
        buf.put_u32(self.object_id);
        buf.put_u16(self.gen_id);
        buf.put_u16(self.shard_len);
        let count = self.members.len().min(crate::gf256::MAX_SOURCE_SHARDS);
        buf.put_u8(count as u8);
        let delta_coded = is_strictly_increasing(&self.members[..count]);
        buf.put_u8(u8::from(delta_coded));
        if delta_coded {
            let mut prev = 0u32;
            for (i, &m) in self.members[..count].iter().enumerate() {
                let v = if i == 0 { m } else { m - prev };
                put_varint_u32(&mut buf, v);
                prev = m;
            }
        } else {
            for &m in &self.members[..count] {
                put_varint_u32(&mut buf, m);
            }
        }
        buf.freeze()
    }

    pub fn decode(src: &[u8]) -> Result<Self> {
        let mut cur = Reader::new(src);
        let transfer_id = cur.read_u32()?;
        let object_id = cur.read_u32()?;
        let gen_id = cur.read_u16()?;
        let shard_len = cur.read_u16()?;
        let count = cur.read_u8()? as usize;
        if count == 0 || count > crate::gf256::MAX_SOURCE_SHARDS {
            return Err(BulkError::InvalidWireFormat(format!(
                "GenDescriptor member count {count} out of range 1..={}",
                crate::gf256::MAX_SOURCE_SHARDS
            )));
        }
        let delta_coded = cur.read_bool()?;
        let mut members = Vec::with_capacity(count);
        let mut prev = 0u32;
        for i in 0..count {
            let v = cur.read_varint_u32()?;
            let val = if delta_coded && i > 0 {
                prev.checked_add(v).ok_or_else(|| {
                    BulkError::InvalidWireFormat("GenDescriptor delta overflow".into())
                })?
            } else {
                v
            };
            members.push(val);
            prev = val;
        }
        cur.finish()?;
        Ok(Self {
            transfer_id,
            object_id,
            gen_id,
            shard_len,
            members,
        })
    }
}

/// Idempotent cumulative + selective-range receiver feedback snapshot.
///
/// Typical compact wire size is ~80 to 160 bytes; losing any feedback datagram causes
/// zero permanent ACK/NACK desynchronization between sender and receiver.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BulkFeedback {
    pub transfer_id: u32,
    pub path_id: u16,
    pub min_owd_send_us: u32,
    pub min_owd_rx_us: u32,
    pub cum_prefix: u32,
    /// Selective received ranges `[(start, end_excl)]` above `cum_prefix`.
    pub sack_ranges: Vec<(u32, u32)>,
    /// Up to 512 mature missing linear chunk IDs.
    pub nacks: Vec<u32>,
    /// Count of late-arriving chunks that cancelled prior NACKs in this interval.
    pub n_late: u32,
    /// Free receiver RAM bytes remaining below hard cap.
    pub rx_free_bytes: u64,
    /// Receiver RAM fill ratio in permille (`0..=1000`).
    pub rx_ram_fill_permille: u16,
    /// Top 8 high-leverage `(object_id, gaps, buffered_bytes)` entries.
    pub high_leverage_objects: Vec<(u32, u32, u32)>,
    /// Mean loss burst run length scaled by 100 (`100` = 1.00 packets).
    pub l_burst_x100: u16,
    /// Whether ECN-CE was observed on this path during the interval.
    pub ecn_marked: bool,
    /// Cumulative bytes delivered to receiver on this path (monotonic).
    pub delivered_bytes_total: u64,
    /// True once every chunk of every registered object has been received.
    pub all_done: bool,
    /// Recently decoded FEC generation IDs (idempotent window).
    pub decoded_gens: Vec<u16>,
    /// Open proactive FEC generation deficits `(gen_id, missing_rank)`.
    pub gen_deficits: Vec<(u16, u16)>,
    /// (missing, observed sequence span) before FEC, excluding packets still
    /// inside the reorder window. Older receivers omit these four bytes.
    pub path_sample: Option<(u16, u16)>,
}

impl BulkFeedback {
    /// Compact wire encoding (~46 B fixed core + delta-varint ranges/NACKs).
    pub fn encode(&self) -> Bytes {
        let sack_cnt = self.sack_ranges.len().min(MAX_SACK_RANGES);
        let nack_cnt = self.nacks.len().min(MAX_FEEDBACK_NACKS);
        let hl_cnt = self
            .high_leverage_objects
            .len()
            .min(MAX_HIGH_LEVERAGE_OBJECTS);
        let nacks_delta = nack_cnt > 1 && is_strictly_increasing(&self.nacks[..nack_cnt]);

        let mut flags = 0u8;
        if self.ecn_marked {
            flags |= FB_FLAG_ECN;
        }
        if self.all_done {
            flags |= FB_FLAG_ALL_DONE;
        }
        if nacks_delta {
            flags |= FB_FLAG_NACKS_DELTA;
        }
        if !self.decoded_gens.is_empty() {
            flags |= FB_FLAG_HAS_DECODED_GENS;
        }
        if !self.gen_deficits.is_empty() {
            flags |= FB_FLAG_HAS_GEN_DEFICITS;
        }
        if self.path_sample.is_some() {
            flags |= FB_FLAG_HAS_PATH_SAMPLE;
        }

        let mut buf = BytesMut::with_capacity(
            52 + sack_cnt * 4 + nack_cnt * 2 + hl_cnt * 12 + self.decoded_gens.len() * 2,
        );
        buf.put_u8(FEEDBACK_MAGIC);
        buf.put_u8(flags);
        buf.put_u32(self.transfer_id);
        buf.put_u16(self.path_id);
        buf.put_u32(self.min_owd_send_us);
        buf.put_u32(self.min_owd_rx_us);
        buf.put_u32(self.cum_prefix);
        buf.put_u32(self.n_late);
        buf.put_u64(self.rx_free_bytes);
        buf.put_u16(self.rx_ram_fill_permille);
        buf.put_u16(self.l_burst_x100);
        buf.put_u64(self.delivered_bytes_total);

        buf.put_u16(sack_cnt as u16);
        let mut cursor = self.cum_prefix;
        for &(start, end_excl) in &self.sack_ranges[..sack_cnt] {
            let len = end_excl.saturating_sub(start);
            // Encode start relative to cursor if monotonic, else encode with zigzag-free absolute fallback:
            // use direct varint for simplicity when non-monotonic? Wait: SACK ranges from receiver are
            // always sorted above cum_prefix, but caller might pass arbitrary ranges in tests.
            // Encode (start, len) as varints so arbitrary valid ranges roundtrip losslessly!
            let _ = cursor;
            put_varint_u32(&mut buf, start);
            put_varint_u32(&mut buf, len);
            cursor = end_excl;
        }

        buf.put_u16(nack_cnt as u16);
        if nacks_delta {
            let mut prev = 0u32;
            for (i, &cid) in self.nacks[..nack_cnt].iter().enumerate() {
                let v = if i == 0 { cid } else { cid - prev };
                put_varint_u32(&mut buf, v);
                prev = cid;
            }
        } else {
            for &cid in &self.nacks[..nack_cnt] {
                put_varint_u32(&mut buf, cid);
            }
        }

        buf.put_u8(hl_cnt as u8);
        for &(obj_id, gaps, buffered_bytes) in &self.high_leverage_objects[..hl_cnt] {
            buf.put_u32(obj_id);
            buf.put_u32(gaps);
            buf.put_u32(buffered_bytes);
        }

        if !self.decoded_gens.is_empty() {
            let dc = self.decoded_gens.len().min(64);
            buf.put_u8(dc as u8);
            for &gid in &self.decoded_gens[..dc] {
                buf.put_u16(gid);
            }
        }

        if !self.gen_deficits.is_empty() {
            let gd = self.gen_deficits.len().min(64);
            buf.put_u8(gd as u8);
            for &(gid, def) in &self.gen_deficits[..gd] {
                buf.put_u16(gid);
                buf.put_u16(def);
            }
        }

        // Trailing fields are ignored by legacy feedback decoders.
        if let Some((lost, span)) = self.path_sample {
            buf.put_u16(lost);
            buf.put_u16(span);
        }
        buf.freeze()
    }

    pub fn decode(src: &[u8]) -> Result<Self> {
        let mut cur = Reader::new(src);
        let magic = cur.read_u8()?;
        if magic != FEEDBACK_MAGIC {
            return Err(BulkError::InvalidWireFormat(format!(
                "bad BulkFeedback magic: 0x{magic:02x}"
            )));
        }
        let flags = cur.read_u8()?;
        let transfer_id = cur.read_u32()?;
        let path_id = cur.read_u16()?;
        let min_owd_send_us = cur.read_u32()?;
        let min_owd_rx_us = cur.read_u32()?;
        let cum_prefix = cur.read_u32()?;
        let n_late = cur.read_u32()?;
        let rx_free_bytes = cur.read_u64()?;
        let rx_ram_fill_permille = cur.read_u16()?;
        let l_burst_x100 = cur.read_u16()?;
        let delivered_bytes_total = cur.read_u64()?;

        let sack_cnt = cur.read_u16()? as usize;
        if sack_cnt > MAX_SACK_RANGES {
            return Err(BulkError::InvalidWireFormat(format!(
                "BulkFeedback sack_ranges {sack_cnt} exceeds {MAX_SACK_RANGES}"
            )));
        }
        let mut sack_ranges = Vec::with_capacity(sack_cnt);
        for _ in 0..sack_cnt {
            let start = cur.read_varint_u32()?;
            let len = cur.read_varint_u32()?;
            let end_excl = start.checked_add(len).ok_or_else(|| {
                BulkError::InvalidWireFormat("BulkFeedback SACK range overflow".into())
            })?;
            sack_ranges.push((start, end_excl));
        }

        let nack_cnt = cur.read_u16()? as usize;
        if nack_cnt > MAX_FEEDBACK_NACKS {
            return Err(BulkError::InvalidWireFormat(format!(
                "BulkFeedback nacks {nack_cnt} exceeds {MAX_FEEDBACK_NACKS}"
            )));
        }
        let nacks_delta = (flags & FB_FLAG_NACKS_DELTA) != 0;
        let mut nacks = Vec::with_capacity(nack_cnt);
        let mut prev = 0u32;
        for i in 0..nack_cnt {
            let v = cur.read_varint_u32()?;
            let cid = if nacks_delta && i > 0 {
                prev.checked_add(v).ok_or_else(|| {
                    BulkError::InvalidWireFormat("BulkFeedback NACK delta overflow".into())
                })?
            } else {
                v
            };
            nacks.push(cid);
            prev = cid;
        }

        let hl_cnt = cur.read_u8()? as usize;
        if hl_cnt > MAX_HIGH_LEVERAGE_OBJECTS {
            return Err(BulkError::InvalidWireFormat(format!(
                "BulkFeedback high_leverage_objects {hl_cnt} exceeds {MAX_HIGH_LEVERAGE_OBJECTS}"
            )));
        }
        let mut high_leverage_objects = Vec::with_capacity(hl_cnt);
        for _ in 0..hl_cnt {
            let obj_id = cur.read_u32()?;
            let gaps = cur.read_u32()?;
            let buffered = cur.read_u32()?;
            high_leverage_objects.push((obj_id, gaps, buffered));
        }

        let decoded_gens = if (flags & FB_FLAG_HAS_DECODED_GENS) != 0 {
            let dc = cur.read_u8()? as usize;
            if dc > 64 {
                return Err(BulkError::InvalidWireFormat(
                    "BulkFeedback decoded_gens exceeds 64".into(),
                ));
            }
            let mut v = Vec::with_capacity(dc);
            for _ in 0..dc {
                v.push(cur.read_u16()?);
            }
            v
        } else {
            Vec::new()
        };

        let gen_deficits = if (flags & FB_FLAG_HAS_GEN_DEFICITS) != 0 {
            let gd = cur.read_u8()? as usize;
            if gd > 64 {
                return Err(BulkError::InvalidWireFormat(
                    "BulkFeedback gen_deficits exceeds 64".into(),
                ));
            }
            let mut v = Vec::with_capacity(gd);
            for _ in 0..gd {
                let gid = cur.read_u16()?;
                let def = cur.read_u16()?;
                v.push((gid, def));
            }
            v
        } else {
            Vec::new()
        };

        let path_sample = if flags & FB_FLAG_HAS_PATH_SAMPLE != 0 {
            let lost = cur.read_u16()?;
            let span = cur.read_u16()?;
            if lost > span || span == 0 {
                return Err(BulkError::InvalidWireFormat(
                    "invalid path loss sample".into(),
                ));
            }
            Some((lost, span))
        } else {
            None
        };

        Ok(Self {
            transfer_id,
            path_id,
            min_owd_send_us,
            min_owd_rx_us,
            cum_prefix,
            sack_ranges,
            nacks,
            n_late,
            rx_free_bytes,
            rx_ram_fill_permille,
            high_leverage_objects,
            l_burst_x100,
            ecn_marked: (flags & FB_FLAG_ECN) != 0,
            delivered_bytes_total,
            all_done: (flags & FB_FLAG_ALL_DONE) != 0,
            decoded_gens,
            gen_deficits,
            path_sample,
        })
    }
}

/// Custody-only feedback sent from Trusted ProxyJump relay `B` upstream to sender `A`.
///
/// Strictly conveys relay custody and downstream leg telemetry — NEVER end-to-end commit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelayFeedback {
    pub transfer_id: u32,
    pub b_cum_custody: u32,
    pub b_sack_ranges: Vec<(u32, u32)>,
    /// Free relay RAM bytes strictly below the 80% soft custody ceiling.
    pub relay_free_below_80pct: u64,
    /// Estimated downstream `B -> C` delivery rate in bytes per second.
    pub bc_rate_bps: u64,
    /// Number of downstream stalls / HOL blocks observed on `B -> C`.
    pub bc_stalls: u32,
    /// Mature missing chunk IDs on leg `A -> B`.
    pub nacks_ab: Vec<u32>,
}

/// Spec alias for [`RelayFeedback`].
pub type BToAFeedback = RelayFeedback;

impl RelayFeedback {
    pub fn encode(&self) -> Bytes {
        let sack_cnt = self.b_sack_ranges.len().min(MAX_SACK_RANGES);
        let nack_cnt = self.nacks_ab.len().min(MAX_FEEDBACK_NACKS);
        let mut buf = BytesMut::with_capacity(36 + sack_cnt * 4 + nack_cnt * 2);
        buf.put_u8(RELAY_FEEDBACK_MAGIC);
        buf.put_u32(self.transfer_id);
        buf.put_u32(self.b_cum_custody);
        buf.put_u64(self.relay_free_below_80pct);
        buf.put_u64(self.bc_rate_bps);
        buf.put_u32(self.bc_stalls);

        buf.put_u16(sack_cnt as u16);
        for &(s, e) in &self.b_sack_ranges[..sack_cnt] {
            put_varint_u32(&mut buf, s);
            put_varint_u32(&mut buf, e.saturating_sub(s));
        }

        buf.put_u16(nack_cnt as u16);
        for &cid in &self.nacks_ab[..nack_cnt] {
            put_varint_u32(&mut buf, cid);
        }

        buf.freeze()
    }

    pub fn decode(src: &[u8]) -> Result<Self> {
        let mut cur = Reader::new(src);
        let magic = cur.read_u8()?;
        if magic != RELAY_FEEDBACK_MAGIC {
            return Err(BulkError::InvalidWireFormat(format!(
                "bad RelayFeedback magic: 0x{magic:02x}"
            )));
        }
        let transfer_id = cur.read_u32()?;
        let b_cum_custody = cur.read_u32()?;
        let relay_free_below_80pct = cur.read_u64()?;
        let bc_rate_bps = cur.read_u64()?;
        let bc_stalls = cur.read_u32()?;

        let sack_cnt = cur.read_u16()? as usize;
        if sack_cnt > MAX_SACK_RANGES {
            return Err(BulkError::InvalidWireFormat(format!(
                "RelayFeedback b_sack_ranges {sack_cnt} exceeds {MAX_SACK_RANGES}"
            )));
        }
        let mut b_sack_ranges = Vec::with_capacity(sack_cnt);
        for _ in 0..sack_cnt {
            let s = cur.read_varint_u32()?;
            let len = cur.read_varint_u32()?;
            let e = s.checked_add(len).ok_or_else(|| {
                BulkError::InvalidWireFormat("RelayFeedback SACK overflow".into())
            })?;
            b_sack_ranges.push((s, e));
        }

        let nack_cnt = cur.read_u16()? as usize;
        if nack_cnt > MAX_FEEDBACK_NACKS {
            return Err(BulkError::InvalidWireFormat(format!(
                "RelayFeedback nacks_ab {nack_cnt} exceeds {MAX_FEEDBACK_NACKS}"
            )));
        }
        let mut nacks_ab = Vec::with_capacity(nack_cnt);
        for _ in 0..nack_cnt {
            nacks_ab.push(cur.read_varint_u32()?);
        }

        Ok(Self {
            transfer_id,
            b_cum_custody,
            b_sack_ranges,
            relay_free_below_80pct,
            bc_rate_bps,
            bc_stalls,
            nacks_ab,
        })
    }
}

/// Top-level datagram envelope multiplexed over a QUIC DATAGRAM channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireDatagram {
    Data {
        header: BulkDatagramHeader,
        payload: Bytes,
    },
    Parity {
        header: BulkDatagramHeader,
        sub: ParitySubHeader,
        payload: Bytes,
    },
    Probe {
        header: BulkDatagramHeader,
    },
    GenDescriptor(GenDescriptor),
    Feedback(BulkFeedback),
    RelayFeedback(RelayFeedback),
}

impl WireDatagram {
    pub fn encode(&self) -> Bytes {
        match self {
            Self::Data { header, payload } => {
                let mut buf = BytesMut::with_capacity(1 + BULK_DATAGRAM_HEADER_LEN + payload.len());
                buf.put_u8(DGRAM_TAG_DATA);
                buf.put_slice(&header.to_bytes());
                buf.put_slice(payload);
                buf.freeze()
            }
            Self::Parity {
                header,
                sub,
                payload,
            } => {
                let mut buf = BytesMut::with_capacity(
                    1 + BULK_DATAGRAM_HEADER_LEN + PARITY_SUB_HEADER_LEN + payload.len(),
                );
                buf.put_u8(DGRAM_TAG_PARITY);
                buf.put_slice(&header.to_bytes());
                buf.put_slice(&sub.to_bytes());
                buf.put_slice(payload);
                buf.freeze()
            }
            Self::Probe { header } => {
                let mut buf = BytesMut::with_capacity(1 + BULK_DATAGRAM_HEADER_LEN);
                buf.put_u8(DGRAM_TAG_PROBE);
                buf.put_slice(&header.to_bytes());
                buf.freeze()
            }
            Self::GenDescriptor(desc) => {
                let inner = desc.encode();
                let mut buf = BytesMut::with_capacity(1 + inner.len());
                buf.put_u8(DGRAM_TAG_GEN_DESCRIPTOR);
                buf.put_slice(&inner);
                buf.freeze()
            }
            Self::Feedback(fb) => {
                let inner = fb.encode();
                let mut buf = BytesMut::with_capacity(1 + inner.len());
                buf.put_u8(DGRAM_TAG_FEEDBACK);
                buf.put_slice(&inner);
                buf.freeze()
            }
            Self::RelayFeedback(rfb) => {
                let inner = rfb.encode();
                let mut buf = BytesMut::with_capacity(1 + inner.len());
                buf.put_u8(DGRAM_TAG_RELAY_FEEDBACK);
                buf.put_slice(&inner);
                buf.freeze()
            }
        }
    }

    pub fn decode(raw: Bytes) -> Result<Self> {
        if raw.is_empty() {
            return Err(BulkError::WireTooShort {
                expected: 1,
                actual: 0,
            });
        }
        let tag = raw[0];
        let body = raw.slice(1..);
        match tag {
            DGRAM_TAG_DATA => {
                let header = BulkDatagramHeader::decode(&body)?;
                let payload = body.slice(BULK_DATAGRAM_HEADER_LEN..);
                Ok(Self::Data { header, payload })
            }
            DGRAM_TAG_PARITY => {
                let header = BulkDatagramHeader::decode(&body)?;
                let sub = ParitySubHeader::decode(&body[BULK_DATAGRAM_HEADER_LEN..])?;
                let payload = body.slice((BULK_DATAGRAM_HEADER_LEN + PARITY_SUB_HEADER_LEN)..);
                Ok(Self::Parity {
                    header,
                    sub,
                    payload,
                })
            }
            DGRAM_TAG_PROBE => {
                let header = BulkDatagramHeader::decode(&body)?;
                Ok(Self::Probe { header })
            }
            DGRAM_TAG_GEN_DESCRIPTOR => Ok(Self::GenDescriptor(GenDescriptor::decode(&body)?)),
            DGRAM_TAG_FEEDBACK => Ok(Self::Feedback(BulkFeedback::decode(&body)?)),
            DGRAM_TAG_RELAY_FEEDBACK => Ok(Self::RelayFeedback(RelayFeedback::decode(&body)?)),
            other => Err(BulkError::InvalidWireFormat(format!(
                "unknown WireDatagram tag 0x{other:02x}"
            ))),
        }
    }
}

/// Compression codec selected for an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectCompression {
    /// Uncompressed raw payload.
    Raw,
    /// Independent seekable zstd frames of up to `frame_raw_bytes` raw bytes each.
    ZstdFrames { frame_raw_bytes: u32 },
}

/// Delivery & reassembly discipline for an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectDeliveryMode {
    /// Receiver flushes only contiguous prefix `< first_missing_chunk`.
    MonolithicStream,
    /// Receiver flushes any completed independent frame immediately (random-access/framed).
    IndependentFrames,
    /// Seekable raw chunks flushed at arbitrary byte offsets.
    Seekable,
}

/// Metadata describing one independent compressed/raw frame inside an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMeta {
    pub raw_offset: u64,
    pub raw_len: u32,
    pub wire_len: u32,
    pub start_chunk: u32,
    pub chunk_count: u32,
    pub is_compressed: bool,
    pub frame_blake3: [u8; 32],
}

/// Reliable control-stream manifest declaring one bulk object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectManifest {
    pub transfer_id: u32,
    pub object_id: u32,
    /// Starting linear chunk ID in the transfer's global chunk index space.
    pub base_linear_cid: u32,
    pub total_raw_bytes: u64,
    pub total_wire_bytes: u64,
    pub chunk_size: u16,
    pub total_chunks: u32,
    pub frame_chunks: u32,
    pub compression: ObjectCompression,
    pub delivery_mode: ObjectDeliveryMode,
    pub e2e_encrypted: bool,
    pub priority: u32,
    pub deps: Vec<u32>,
    pub blake3_hash: [u8; 32],
    pub frames: Vec<FrameMeta>,
}

impl ObjectManifest {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(96 + self.deps.len() * 4 + self.frames.len() * 57);
        buf.put_u32(self.transfer_id);
        buf.put_u32(self.object_id);
        buf.put_u32(self.base_linear_cid);
        buf.put_u64(self.total_raw_bytes);
        buf.put_u64(self.total_wire_bytes);
        buf.put_u16(self.chunk_size);
        buf.put_u32(self.total_chunks);
        buf.put_u32(self.frame_chunks);
        match self.compression {
            ObjectCompression::Raw => {
                buf.put_u8(0);
                buf.put_u32(0);
            }
            ObjectCompression::ZstdFrames { frame_raw_bytes } => {
                buf.put_u8(1);
                buf.put_u32(frame_raw_bytes);
            }
        }
        let dm = match self.delivery_mode {
            ObjectDeliveryMode::MonolithicStream => 0u8,
            ObjectDeliveryMode::IndependentFrames => 1u8,
            ObjectDeliveryMode::Seekable => 2u8,
        };
        buf.put_u8(dm);
        buf.put_u8(u8::from(self.e2e_encrypted));
        buf.put_u32(self.priority);
        buf.put_slice(&self.blake3_hash);

        buf.put_u32(self.deps.len() as u32);
        for &d in &self.deps {
            buf.put_u32(d);
        }

        buf.put_u32(self.frames.len() as u32);
        for f in &self.frames {
            buf.put_u64(f.raw_offset);
            buf.put_u32(f.raw_len);
            buf.put_u32(f.wire_len);
            buf.put_u32(f.start_chunk);
            buf.put_u32(f.chunk_count);
            buf.put_u8(u8::from(f.is_compressed));
            buf.put_slice(&f.frame_blake3);
        }

        buf.freeze()
    }

    pub fn decode(src: &[u8]) -> Result<Self> {
        let mut cur = Reader::new(src);
        let transfer_id = cur.read_u32()?;
        let object_id = cur.read_u32()?;
        let base_linear_cid = cur.read_u32()?;
        let total_raw_bytes = cur.read_u64()?;
        let total_wire_bytes = cur.read_u64()?;
        let chunk_size = cur.read_u16()?;
        if chunk_size == 0 {
            return Err(BulkError::InvalidWireFormat(
                "ObjectManifest chunk_size must be > 0".into(),
            ));
        }
        let total_chunks = cur.read_u32()?;
        let frame_chunks = cur.read_u32()?;
        let comp_tag = cur.read_u8()?;
        let comp_arg = cur.read_u32()?;
        let compression = match comp_tag {
            0 => ObjectCompression::Raw,
            1 => ObjectCompression::ZstdFrames {
                frame_raw_bytes: comp_arg,
            },
            other => {
                return Err(BulkError::InvalidWireFormat(format!(
                    "unknown ObjectCompression tag {other}"
                )));
            }
        };
        let delivery_mode = match cur.read_u8()? {
            0 => ObjectDeliveryMode::MonolithicStream,
            1 => ObjectDeliveryMode::IndependentFrames,
            2 => ObjectDeliveryMode::Seekable,
            other => {
                return Err(BulkError::InvalidWireFormat(format!(
                    "unknown ObjectDeliveryMode tag {other}"
                )));
            }
        };
        let e2e_encrypted = cur.read_bool()?;
        let priority = cur.read_u32()?;
        let blake3_hash = cur.read_array::<32>()?;

        let deps_len = cur.read_u32()? as usize;
        if deps_len > 65_536 {
            return Err(BulkError::InvalidWireFormat(
                "ObjectManifest deps count exceeds 65536".into(),
            ));
        }
        // Each dependency takes four bytes, followed by the frame count.
        if cur.remaining().len() < deps_len * 4 + 4 {
            return Err(BulkError::InvalidWireFormat(
                "truncated dependency table".into(),
            ));
        }
        let mut deps = Vec::with_capacity(deps_len);
        for _ in 0..deps_len {
            deps.push(cur.read_u32()?);
        }

        let frames_len = cur.read_u32()? as usize;
        if frames_len > 262_144 {
            return Err(BulkError::InvalidWireFormat(
                "ObjectManifest frames count exceeds 262144".into(),
            ));
        }
        if cur.remaining().len() != frames_len * 57 {
            return Err(BulkError::InvalidWireFormat(
                "invalid frame table length".into(),
            ));
        }
        let mut frames = Vec::with_capacity(frames_len);
        for _ in 0..frames_len {
            let raw_offset = cur.read_u64()?;
            let raw_len = cur.read_u32()?;
            let wire_len = cur.read_u32()?;
            let start_chunk = cur.read_u32()?;
            let chunk_count = cur.read_u32()?;
            let is_compressed = cur.read_bool()?;
            let frame_blake3 = cur.read_array::<32>()?;
            frames.push(FrameMeta {
                raw_offset,
                raw_len,
                wire_len,
                start_chunk,
                chunk_count,
                is_compressed,
                frame_blake3,
            });
        }

        Ok(Self {
            transfer_id,
            object_id,
            base_linear_cid,
            total_raw_bytes,
            total_wire_bytes,
            chunk_size,
            total_chunks,
            frame_chunks,
            compression,
            delivery_mode,
            e2e_encrypted,
            priority,
            deps,
            blake3_hash,
            frames,
        })
    }
}

/// End-to-end verified commit acknowledgement sent ONLY by final destination `C` over
/// the reliable control stream (never forged or issued by an intermediate relay `B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitAck {
    pub transfer_id: u32,
    pub object_id: u32,
    pub ok: bool,
    pub bytes_committed: u64,
    pub verified_blake3: [u8; 32],
    /// Optional keyed MAC over `(transfer_id, object_id, verified_blake3, bytes_committed)`
    /// under `K_AC` when E2E encryption is active.
    pub e2e_mac: Option<[u8; 32]>,
    pub error_code: u16,
}

impl CommitAck {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(84);
        buf.put_u32(self.transfer_id);
        buf.put_u32(self.object_id);
        buf.put_u8(u8::from(self.ok));
        buf.put_u64(self.bytes_committed);
        buf.put_slice(&self.verified_blake3);
        match self.e2e_mac {
            Some(mac) => {
                buf.put_u8(1);
                buf.put_slice(&mac);
            }
            None => buf.put_u8(0),
        }
        buf.put_u16(self.error_code);
        buf.freeze()
    }

    pub fn decode(src: &[u8]) -> Result<Self> {
        let mut cur = Reader::new(src);
        let transfer_id = cur.read_u32()?;
        let object_id = cur.read_u32()?;
        let ok = cur.read_bool()?;
        let bytes_committed = cur.read_u64()?;
        let verified_blake3 = cur.read_array::<32>()?;
        let has_mac = cur.read_bool()?;
        let e2e_mac = if has_mac {
            Some(cur.read_array::<32>()?)
        } else {
            None
        };
        let error_code = cur.read_u16()?;
        cur.finish()?;
        Ok(Self {
            transfer_id,
            object_id,
            ok,
            bytes_committed,
            verified_blake3,
            e2e_mac,
            error_code,
        })
    }
}

/// Length-prefixed reliable control bi-stream messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    TransferInit {
        transfer_id: u32,
        object_count: u32,
        max_rx_ram_bytes: u64,
        chunk_size: u16,
        e2e_encrypted: bool,
        use_uni_fallback: bool,
    },
    ObjectManifest(ObjectManifest),
    GenDescriptor(GenDescriptor),
    CommitAck(CommitAck),
    TransferComplete {
        transfer_id: u32,
    },
    Abort {
        transfer_id: u32,
        reason: String,
    },
}

impl ControlMessage {
    /// Encode as `[u32 big-endian payload length][tag][body]`.
    pub fn encode_frame(&self) -> Bytes {
        let mut body = BytesMut::new();
        match self {
            Self::TransferInit {
                transfer_id,
                object_count,
                max_rx_ram_bytes,
                chunk_size,
                e2e_encrypted,
                use_uni_fallback,
            } => {
                body.put_u8(CTRL_TAG_TRANSFER_INIT);
                body.put_u32(*transfer_id);
                body.put_u32(*object_count);
                body.put_u64(*max_rx_ram_bytes);
                body.put_u16(*chunk_size);
                body.put_u8(u8::from(*e2e_encrypted));
                body.put_u8(u8::from(*use_uni_fallback));
            }
            Self::ObjectManifest(m) => {
                body.put_u8(CTRL_TAG_OBJECT_MANIFEST);
                body.put_slice(&m.encode());
            }
            Self::GenDescriptor(d) => {
                body.put_u8(CTRL_TAG_GEN_DESCRIPTOR);
                body.put_slice(&d.encode());
            }
            Self::CommitAck(ack) => {
                body.put_u8(CTRL_TAG_COMMIT_ACK);
                body.put_slice(&ack.encode());
            }
            Self::TransferComplete { transfer_id } => {
                body.put_u8(CTRL_TAG_TRANSFER_COMPLETE);
                body.put_u32(*transfer_id);
            }
            Self::Abort {
                transfer_id,
                reason,
            } => {
                body.put_u8(CTRL_TAG_ABORT);
                body.put_u32(*transfer_id);
                let bytes = reason.as_bytes();
                let len = bytes.len().min(4096);
                body.put_u16(len as u16);
                body.put_slice(&bytes[..len]);
            }
        }
        let mut frame = BytesMut::with_capacity(4 + body.len());
        frame.put_u32(body.len() as u32);
        frame.put_slice(&body);
        frame.freeze()
    }

    /// Decode a payload slice (without the leading 4-byte length prefix).
    pub fn decode_body(src: &[u8]) -> Result<Self> {
        let mut cur = Reader::new(src);
        let tag = cur.read_u8()?;
        let msg = match tag {
            CTRL_TAG_TRANSFER_INIT => Self::TransferInit {
                transfer_id: cur.read_u32()?,
                object_count: cur.read_u32()?,
                max_rx_ram_bytes: cur.read_u64()?,
                chunk_size: cur.read_u16()?,
                e2e_encrypted: cur.read_bool()?,
                use_uni_fallback: cur.read_bool()?,
            },
            CTRL_TAG_OBJECT_MANIFEST => {
                return Ok(Self::ObjectManifest(ObjectManifest::decode(
                    cur.remaining(),
                )?));
            }
            CTRL_TAG_GEN_DESCRIPTOR => {
                return Ok(Self::GenDescriptor(GenDescriptor::decode(cur.remaining())?));
            }
            CTRL_TAG_COMMIT_ACK => return Ok(Self::CommitAck(CommitAck::decode(cur.remaining())?)),
            CTRL_TAG_TRANSFER_COMPLETE => Self::TransferComplete {
                transfer_id: cur.read_u32()?,
            },
            CTRL_TAG_ABORT => {
                let transfer_id = cur.read_u32()?;
                let len = cur.read_u16()? as usize;
                let raw = cur.read_slice(len)?;
                let reason = String::from_utf8_lossy(raw).into_owned();
                Self::Abort {
                    transfer_id,
                    reason,
                }
            }
            other => {
                return Err(BulkError::InvalidWireFormat(format!(
                    "unknown ControlMessage tag 0x{other:02x}"
                )));
            }
        };
        cur.finish()?;
        Ok(msg)
    }

    /// Decode a length-prefixed frame `[u32 len][body]`.
    pub fn decode_frame(src: &[u8]) -> Result<(Self, usize)> {
        if src.len() < 4 {
            return Err(BulkError::WireTooShort {
                expected: 4,
                actual: src.len(),
            });
        }
        let len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
        if len > MAX_CONTROL_FRAME_BYTES {
            return Err(BulkError::InvalidWireFormat(format!(
                "control frame length {len} exceeds {MAX_CONTROL_FRAME_BYTES}"
            )));
        }
        if src.len() < 4 + len {
            return Err(BulkError::WireTooShort {
                expected: 4 + len,
                actual: src.len(),
            });
        }
        let msg = Self::decode_body(&src[4..4 + len])?;
        Ok((msg, 4 + len))
    }
}

// ---------------------------------------------------------------------------
// Internal compact varint & cursor helpers
// ---------------------------------------------------------------------------

fn is_strictly_increasing(slice: &[u32]) -> bool {
    slice.windows(2).all(|w| w[1] > w[0])
}

#[inline]
fn put_varint_u32(buf: &mut BytesMut, mut v: u32) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            buf.put_u8(byte);
        } else {
            buf.put_u8(byte);
            break;
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    fn read_slice(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return Err(BulkError::WireTooShort {
                expected: self.pos + n,
                actual: self.buf.len(),
            });
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_slice(1)?[0])
    }

    fn finish(&self) -> Result<()> {
        if !self.remaining().is_empty() {
            return Err(BulkError::InvalidWireFormat(
                "trailing message bytes".into(),
            ));
        }
        Ok(())
    }

    fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BulkError::InvalidWireFormat("invalid boolean".into())),
        }
    }

    fn read_u16(&mut self) -> Result<u16> {
        let s = self.read_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let s = self.read_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let s = self.read_slice(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn read_varint_u32(&mut self) -> Result<u32> {
        let mut result = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8()?;
            if shift == 28 && b > 0x0f {
                return Err(BulkError::InvalidWireFormat("varint u32 overflow".into()));
            }
            result |= u32::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(BulkError::InvalidWireFormat("varint u32 overflow".into()))
    }
}

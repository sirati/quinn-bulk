//! Adaptive flaky-link UDP redundancy framing, O(1) 1024-bit sliding
//! deduplication window, and raw wire packet-loss estimator.
//!
//! Wire format (5-byte outer header):
//! - Byte 0: `MAGIC_PREFIX | flags`
//!   - Bits 7..5 = `001` (`0x20`). Critically, bit 6 (RFC 9000 QUIC fixed bit)
//!     is ALWAYS `0`, so wrapped packets NEVER collide with valid QUIC v1/v2
//!     packets (which always have bit 6 = `1`). The server demuxes both on the
//!     same UDP port at zero cost.
//!   - Bit 0 (`0x01`): `FLAG_RTT_SENSITIVE`
//!   - Bits 2..1 (`0x06`): `copy_idx` in `0..=2`
//!   - Bits 4..3 (`0x18`): `total_copies` in `1..=3`
//! - Bytes 1..5: `seq: u32` (big-endian monotonic per-sender sequence number)
//! - Bytes 5..: inner QUIC datagram payload

use crate::MAX_REDUNDANCY_FACTOR;

pub const REDUNDANCY_HEADER_LEN: usize = 5;
const MAGIC_MASK: u8 = 0xE0;
const MAGIC_VALUE: u8 = 0x20; // binary 001x_xxxx -> bit 6 (QUIC fixed bit) is 0!
pub const FLAG_RTT_SENSITIVE: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedundancyHeader {
    pub seq: u32,
    pub copy_idx: u8,
    pub total_copies: u8,
    pub rtt_sensitive: bool,
}

impl RedundancyHeader {
    pub fn encode(self) -> [u8; REDUNDANCY_HEADER_LEN] {
        let total = self.total_copies.clamp(1, MAX_REDUNDANCY_FACTOR);
        let copy = self.copy_idx.min(total - 1);
        let byte0 = MAGIC_VALUE
            | (if self.rtt_sensitive {
                FLAG_RTT_SENSITIVE
            } else {
                0
            })
            | ((copy & 0x03) << 1)
            | ((total & 0x03) << 3);
        let seq_be = self.seq.to_be_bytes();
        [byte0, seq_be[0], seq_be[1], seq_be[2], seq_be[3]]
    }

    /// Returns `Some((header, payload))` if `datagram` carries an OxSSH redundancy envelope.
    /// Returns `None` for vanilla QUIC/SSH3 packets (which have bit 6 = 1).
    pub fn decode(datagram: &[u8]) -> Option<(Self, &[u8])> {
        if datagram.len() <= REDUNDANCY_HEADER_LEN {
            return None;
        }
        let b0 = datagram[0];
        if (b0 & MAGIC_MASK) != MAGIC_VALUE {
            return None;
        }
        let rtt_sensitive = (b0 & FLAG_RTT_SENSITIVE) != 0;
        let copy_idx = (b0 >> 1) & 0x03;
        let total_copies = (b0 >> 3) & 0x03;
        if total_copies == 0 || total_copies > MAX_REDUNDANCY_FACTOR || copy_idx >= total_copies {
            return None;
        }
        let seq = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
        Some((
            Self {
                seq,
                copy_idx,
                total_copies,
                rtt_sensitive,
            },
            &datagram[REDUNDANCY_HEADER_LEN..],
        ))
    }
}

/// Lock-free, allocation-free 1024-bit sliding deduplication window for `u32` sequence numbers.
#[derive(Debug, Clone)]
pub struct SlidingDedupWindow {
    initialized: bool,
    highest_seq: u32,
    bitmap: [u64; 16], // 16 * 64 = 1024 sequence numbers
}

impl Default for SlidingDedupWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingDedupWindow {
    pub const WINDOW_SIZE: u32 = 1024;

    pub fn new() -> Self {
        Self {
            initialized: false,
            highest_seq: 0,
            bitmap: [0u64; 16],
        }
    }

    /// Returns `true` if `seq` is fresh (never seen before and within window).
    /// Returns `false` if `seq` is a duplicate or older than the 1024-packet window.
    pub fn check_and_insert(&mut self, seq: u32) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = [0u64; 16];
            self.bitmap[0] = 1;
            return true;
        }

        let diff = seq.wrapping_sub(self.highest_seq) as i32;
        if diff > 0 {
            let shift = diff as u32;
            self.shift_left(shift);
            self.highest_seq = seq;
            self.bitmap[0] |= 1;
            true
        } else {
            let age = diff.unsigned_abs();
            if age >= Self::WINDOW_SIZE {
                return false;
            }
            let word = (age / 64) as usize;
            let bit = age % 64;
            let mask = 1u64 << bit;
            if self.bitmap[word] & mask != 0 {
                false
            } else {
                self.bitmap[word] |= mask;
                true
            }
        }
    }

    fn shift_left(&mut self, shift: u32) {
        if shift >= Self::WINDOW_SIZE {
            self.bitmap = [0u64; 16];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        for i in (0..16).rev() {
            let mut val = if i >= word_shift {
                self.bitmap[i - word_shift] << bit_shift
            } else {
                0
            };
            if bit_shift > 0 && i > word_shift {
                val |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
            }
            self.bitmap[i] = val;
        }
    }
}

/// Estimates wire-level packet loss and recommends redundancy factor in `{1, 2, 3}` with hysteresis.
#[derive(Debug, Clone)]
pub struct AdaptiveRedundancyController {
    /// Sliding window sample counters
    window_copies_received: u64,
    window_copies_expected: u64,
    last_seq: Option<u32>,
    current_factor: u8,
    ema_loss_rate: f64,
}

impl Default for AdaptiveRedundancyController {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveRedundancyController {
    /// Thresholds with hysteresis so factor does not oscillate on noisy links.
    const UP_TO_2X_LOSS: f64 = 0.015; // >= 1.5% loss -> send 2 copies
    const DOWN_TO_1X_LOSS: f64 = 0.005; // <= 0.5% loss -> return to 1 copy
    const UP_TO_3X_LOSS: f64 = 0.08; // >= 8.0% loss -> send 3 copies
    const DOWN_TO_2X_LOSS: f64 = 0.04; // <= 4.0% loss -> return to 2 copies

    pub fn new() -> Self {
        Self {
            window_copies_received: 0,
            window_copies_expected: 0,
            last_seq: None,
            current_factor: 1,
            ema_loss_rate: 0.0,
        }
    }

    /// Observe an inbound redundancy header (called for every copy, including duplicates).
    pub fn observe_inbound(&mut self, hdr: RedundancyHeader) {
        self.window_copies_received += 1;
        match self.last_seq {
            None => {
                self.last_seq = Some(hdr.seq);
                self.window_copies_expected += hdr.total_copies as u64;
            }
            Some(prev) => {
                let diff = hdr.seq.wrapping_sub(prev) as i32;
                if diff > 0 {
                    let advance = (diff as u64).min(256);
                    self.window_copies_expected += advance * (hdr.total_copies as u64);
                    self.last_seq = Some(hdr.seq);
                }
            }
        }
        if self.window_copies_expected >= 32 {
            let lost = self
                .window_copies_expected
                .saturating_sub(self.window_copies_received);
            let sample = (lost as f64) / (self.window_copies_expected as f64);
            self.update_loss_sample(sample);
            self.window_copies_received = 0;
            self.window_copies_expected = 0;
        }
    }

    /// Incorporate a loss sample (from wire observation or Quinn path stats) and update factor.
    pub fn update_loss_sample(&mut self, sample_loss_rate: f64) {
        let clamped = sample_loss_rate.clamp(0.0, 1.0);
        // Asymmetric EWMA: react fast when loss spikes, decay smoothly when link recovers.
        let alpha = if clamped > self.ema_loss_rate {
            0.45
        } else {
            0.15
        };
        self.ema_loss_rate = alpha * clamped + (1.0 - alpha) * self.ema_loss_rate;

        self.current_factor = match self.current_factor {
            1 => {
                if self.ema_loss_rate >= Self::UP_TO_3X_LOSS {
                    3
                } else if self.ema_loss_rate >= Self::UP_TO_2X_LOSS {
                    2
                } else {
                    1
                }
            }
            2 => {
                if self.ema_loss_rate >= Self::UP_TO_3X_LOSS {
                    3
                } else if self.ema_loss_rate <= Self::DOWN_TO_1X_LOSS {
                    1
                } else {
                    2
                }
            }
            _ => {
                if self.ema_loss_rate <= Self::DOWN_TO_1X_LOSS {
                    1
                } else if self.ema_loss_rate <= Self::DOWN_TO_2X_LOSS {
                    2
                } else {
                    3
                }
            }
        };
    }

    pub fn factor(&self) -> u8 {
        self.current_factor
    }

    pub fn loss_rate(&self) -> f64 {
        self.ema_loss_rate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redundancy_header_never_collides_with_quic_fixed_bit() {
        for total in 1..=3u8 {
            for copy in 0..total {
                for rtt in [false, true] {
                    let h = RedundancyHeader {
                        seq: 0x1234_5678,
                        copy_idx: copy,
                        total_copies: total,
                        rtt_sensitive: rtt,
                    };
                    let enc = h.encode();
                    // RFC 9000 QUIC fixed bit (0x40) MUST be 0!
                    assert_eq!(enc[0] & 0x40, 0);
                    let mut pkt = enc.to_vec();
                    pkt.extend_from_slice(b"hello-quic");
                    let (dec, payload) = RedundancyHeader::decode(&pkt).unwrap();
                    assert_eq!(dec, h);
                    assert_eq!(payload, b"hello-quic");
                }
            }
        }
        // Standard QUIC long header (0xc0) and short header (0x40) must NOT match!
        assert!(RedundancyHeader::decode(&[0xc0, 0, 0, 0, 1, 9, 9]).is_none());
        assert!(RedundancyHeader::decode(&[0x40, 0, 0, 0, 1, 9, 9]).is_none());
    }

    #[test]
    fn sliding_dedup_window_handles_duplicates_and_reordering() {
        let mut w = SlidingDedupWindow::new();
        assert!(w.check_and_insert(10));
        assert!(!w.check_and_insert(10 + (1 << 31))); // ambiguous half-range
        assert!(!w.check_and_insert(10)); // dup
        assert!(w.check_and_insert(15));
        assert!(w.check_and_insert(12)); // out-of-order within window
        assert!(!w.check_and_insert(12)); // dup
        assert!(w.check_and_insert(10 + 1024));
        assert!(!w.check_and_insert(10)); // now outside window
    }

    #[test]
    fn adaptive_controller_scales_1x_2x_3x_with_hysteresis() {
        let mut c = AdaptiveRedundancyController::new();
        assert_eq!(c.factor(), 1);
        for _ in 0..5 {
            c.update_loss_sample(0.03);
        }
        assert_eq!(c.factor(), 2);
        for _ in 0..5 {
            c.update_loss_sample(0.15);
        }
        assert_eq!(c.factor(), 3);
        for _ in 0..30 {
            c.update_loss_sample(0.0);
        }
        assert_eq!(c.factor(), 1);
    }
}

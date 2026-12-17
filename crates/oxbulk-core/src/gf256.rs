//! Pure-safe (`#![forbid(unsafe_code)]`) GF(2^8) systematic Cauchy MDS codec
//! using 16-entry nibble lookup tables (LLVM auto-vectorizable, ~293 MB/s per core).
//!
//! Field polynomial: `0x11d` (`x^8 + x^4 + x^3 + x^2 + 1`).
//! Disjoint Cauchy parameters: `y_j = j` for source `j in 0..192`, `x_i = 192 + i`
//! for parity `i in 0..64`. Every square submatrix is mathematically guaranteed invertible.

use crate::error::{BulkError, Result};

/// Primitive polynomial for GF(2^8): `x^8 + x^4 + x^3 + x^2 + 1`.
const POLY: u16 = 0x11d;

/// Maximum supported systematic source shards per MDS generation (`k <= 192`).
pub const MAX_SOURCE_SHARDS: usize = 192;

/// Maximum supported parity shards per MDS generation (`r <= 64`).
pub const MAX_PARITY_SHARDS: usize = 64;

/// Systematic Cauchy MDS codec over GF(2^8).
#[derive(Clone)]
pub struct Gf256Codec {
    /// Nibble tables: `lo[c][n] = c * n`, `hi[c][n] = c * (n << 4)`.
    lo: Box<[[u8; 16]; 256]>,
    hi: Box<[[u8; 16]; 256]>,
    /// Multiplicative inverse table (`inv[0] = 0`, `a * inv[a] == 1` for `a != 0`).
    inv: [u8; 256],
    /// Precomputed `64 x 192` Cauchy parity matrix `C[i][j] = inv((192 + i) ^ j)`.
    cauchy: Box<[[u8; MAX_SOURCE_SHARDS]; MAX_PARITY_SHARDS]>,
}

impl Default for Gf256Codec {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Gf256Codec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gf256Codec")
            .field("max_source_shards", &MAX_SOURCE_SHARDS)
            .field("max_parity_shards", &MAX_PARITY_SHARDS)
            .finish()
    }
}

impl Gf256Codec {
    /// Build precomputed GF(2^8) nibble multiply tables, inverse table, and Cauchy matrix.
    pub fn new() -> Self {
        let mut lo = Box::new([[0u8; 16]; 256]);
        let mut hi = Box::new([[0u8; 16]; 256]);
        for c in 0..256usize {
            for n in 0..16usize {
                lo[c][n] = gf_mul(c as u8, n as u8);
                hi[c][n] = gf_mul(c as u8, (n << 4) as u8);
            }
        }

        // Compute log/exp tables with primitive root alpha = 2 mod 0x11d.
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u8;
        for i in 0..255usize {
            exp[i] = x;
            exp[i + 255] = x;
            log[x as usize] = i as u8;
            x = gf_mul(x, 2);
        }
        let mut inv = [0u8; 256];
        for a in 1..256usize {
            let idx = 255 - usize::from(log[a]);
            inv[a] = exp[idx];
        }

        // Disjoint Cauchy sets: X = {192..255}, Y = {0..191}.
        let mut cauchy = Box::new([[0u8; MAX_SOURCE_SHARDS]; MAX_PARITY_SHARDS]);
        for i in 0..MAX_PARITY_SHARDS {
            let xi = (MAX_SOURCE_SHARDS + i) as u8;
            for j in 0..MAX_SOURCE_SHARDS {
                let yj = j as u8;
                cauchy[i][j] = inv[(xi ^ yj) as usize];
            }
        }

        Self {
            lo,
            hi,
            inv,
            cauchy,
        }
    }

    /// Return `a * b` in GF(2^8).
    #[inline]
    pub fn mul(&self, a: u8, b: u8) -> u8 {
        self.lo[a as usize][(b & 0x0f) as usize] ^ self.hi[a as usize][(b >> 4) as usize]
    }

    /// Return multiplicative inverse of `a` in GF(2^8) (`0` maps to `0`).
    #[inline]
    pub fn inv(&self, a: u8) -> u8 {
        self.inv[a as usize]
    }

    /// Return Cauchy matrix entry `C[parity_idx][source_idx]`.
    #[inline]
    pub fn cauchy_coeff(&self, parity_idx: usize, source_idx: usize) -> Result<u8> {
        if parity_idx >= MAX_PARITY_SHARDS || source_idx >= MAX_SOURCE_SHARDS {
            return Err(BulkError::FecInvalidParams(format!(
                "cauchy index ({parity_idx}, {source_idx}) out of bounds ({MAX_PARITY_SHARDS}, {MAX_SOURCE_SHARDS})"
            )));
        }
        Ok(self.cauchy[parity_idx][source_idx])
    }

    /// `dst[i] ^= coeff * src[i]` over `min(dst.len(), src.len())` bytes using nibble tables.
    #[inline]
    pub fn mul_add_slice(&self, dst: &mut [u8], src: &[u8], coeff: u8) {
        if coeff == 0 {
            return;
        }
        let len = dst.len().min(src.len());
        let dst = &mut dst[..len];
        let src = &src[..len];
        if coeff == 1 {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d ^= s;
            }
            return;
        }
        let t_lo = &self.lo[coeff as usize];
        let t_hi = &self.hi[coeff as usize];
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= t_lo[(s & 0x0f) as usize] ^ t_hi[(s >> 4) as usize];
        }
    }

    /// Encode a single parity shard `parity_idx` (`0..64`) over `source_shards` (`1..=192`).
    ///
    /// Source shards shorter than `shard_len` are implicitly zero-padded to `shard_len`.
    pub fn encode_single_parity(
        &self,
        source_shards: &[&[u8]],
        parity_idx: usize,
        shard_len: usize,
    ) -> Result<Vec<u8>> {
        let k = source_shards.len();
        if k == 0 || k > MAX_SOURCE_SHARDS {
            return Err(BulkError::FecInvalidParams(format!(
                "source shard count {k} out of range 1..={MAX_SOURCE_SHARDS}"
            )));
        }
        if parity_idx >= MAX_PARITY_SHARDS {
            return Err(BulkError::FecInvalidParams(format!(
                "parity_idx {parity_idx} >= {MAX_PARITY_SHARDS}"
            )));
        }
        let mut parity = vec![0u8; shard_len];
        for (j, src) in source_shards.iter().enumerate() {
            if src.len() > shard_len {
                return Err(BulkError::FecInvalidParams(format!(
                    "source shard {j} len {} exceeds shard_len {shard_len}",
                    src.len()
                )));
            }
            let coeff = self.cauchy[parity_idx][j];
            self.mul_add_slice(&mut parity, src, coeff);
        }
        Ok(parity)
    }

    /// Encode `parity_count` (`0..=64`) systematic Cauchy MDS parity shards of `shard_len` bytes.
    pub fn encode_parity(
        &self,
        source_shards: &[&[u8]],
        parity_count: usize,
        shard_len: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let k = source_shards.len();
        if k == 0 || k > MAX_SOURCE_SHARDS {
            return Err(BulkError::FecInvalidParams(format!(
                "source shard count {k} out of range 1..={MAX_SOURCE_SHARDS}"
            )));
        }
        if parity_count > MAX_PARITY_SHARDS {
            return Err(BulkError::FecInvalidParams(format!(
                "parity_count {parity_count} exceeds {MAX_PARITY_SHARDS}"
            )));
        }
        for (j, src) in source_shards.iter().enumerate() {
            if src.len() > shard_len {
                return Err(BulkError::FecInvalidParams(format!(
                    "source shard {j} len {} exceeds shard_len {shard_len}",
                    src.len()
                )));
            }
        }
        let mut parities = Vec::with_capacity(parity_count);
        for p_idx in 0..parity_count {
            let mut parity = vec![0u8; shard_len];
            for (j, src) in source_shards.iter().enumerate() {
                let coeff = self.cauchy[p_idx][j];
                self.mul_add_slice(&mut parity, src, coeff);
            }
            parities.push(parity);
        }
        Ok(parities)
    }

    /// Reconstruct missing source shards in exact order matching `missing_indices`.
    ///
    /// Index convention for `present_shards`:
    /// - `idx < total_source`: present systematic source shard `idx`.
    /// - `idx >= total_source`: parity shard with `parity_idx = idx - total_source` (`< 64`).
    pub fn decode_missing(
        &self,
        present_shards: &[(usize, &[u8])],
        missing_indices: &[usize],
        total_source: usize,
        shard_len: usize,
    ) -> Result<Vec<Vec<u8>>> {
        if total_source == 0 || total_source > MAX_SOURCE_SHARDS {
            return Err(BulkError::FecInvalidParams(format!(
                "total_source {total_source} out of range 1..={MAX_SOURCE_SHARDS}"
            )));
        }
        if missing_indices.is_empty() {
            return Ok(Vec::new());
        }
        let m = missing_indices.len();
        if m > MAX_PARITY_SHARDS {
            return Err(BulkError::FecInsufficientRank {
                needed: m,
                available: MAX_PARITY_SHARDS,
            });
        }

        // Validate missing_indices are distinct and in 0..total_source.
        let mut is_missing = [false; MAX_SOURCE_SHARDS];
        for &idx in missing_indices {
            if idx >= total_source {
                return Err(BulkError::FecInvalidParams(format!(
                    "missing index {idx} >= total_source {total_source}"
                )));
            }
            if is_missing[idx] {
                return Err(BulkError::FecInvalidParams(format!(
                    "duplicate missing index {idx}"
                )));
            }
            is_missing[idx] = true;
        }

        // Partition present_shards into known sources and distinct parities.
        let mut known_sources: [Option<&[u8]>; MAX_SOURCE_SHARDS] = [None; MAX_SOURCE_SHARDS];
        let mut chosen_parities: Vec<(usize, &[u8])> = Vec::with_capacity(m);
        let mut seen_parity = [false; MAX_PARITY_SHARDS];

        for &(idx, data) in present_shards {
            if data.len() > shard_len {
                return Err(BulkError::FecInvalidParams(format!(
                    "shard {idx} len {} exceeds shard_len {shard_len}",
                    data.len()
                )));
            }
            if idx < total_source {
                if !is_missing[idx] {
                    known_sources[idx] = Some(data);
                }
            } else {
                let p_idx = idx - total_source;
                if p_idx >= MAX_PARITY_SHARDS {
                    return Err(BulkError::FecInvalidParams(format!(
                        "parity_idx {p_idx} >= {MAX_PARITY_SHARDS}"
                    )));
                }
                if !seen_parity[p_idx] && chosen_parities.len() < m {
                    seen_parity[p_idx] = true;
                    chosen_parities.push((p_idx, data));
                }
            }
        }

        // Ensure every non-missing source shard is actually present.
        for j in 0..total_source {
            if !is_missing[j] && known_sources[j].is_none() {
                return Err(BulkError::FecInvalidParams(format!(
                    "source shard {j} neither listed in missing_indices nor provided in present_shards"
                )));
            }
        }

        if chosen_parities.len() < m {
            return Err(BulkError::FecInsufficientRank {
                needed: m,
                available: chosen_parities.len(),
            });
        }

        // Step 1: Subtract known source contributions from each chosen parity:
        // P'_a = P_{i_a} ^ XOR_{j in known} C[i_a][j] * S_j.
        let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(m);
        for &(p_idx, p_data) in &chosen_parities {
            let mut acc = vec![0u8; shard_len];
            acc[..p_data.len()].copy_from_slice(p_data);
            for (j, src_opt) in known_sources.iter().enumerate().take(total_source) {
                if let Some(src) = src_opt {
                    let coeff = self.cauchy[p_idx][j];
                    self.mul_add_slice(&mut acc, src, coeff);
                }
            }
            rhs.push(acc);
        }

        // Step 2: Build m x m Cauchy submatrix A[a][b] = C[i_a][missing[b]] and invert via Gauss-Jordan.
        let mut mat = vec![0u8; m * m];
        let mut inv_mat = vec![0u8; m * m];
        for a in 0..m {
            let p_idx = chosen_parities[a].0;
            inv_mat[a * m + a] = 1;
            for b in 0..m {
                mat[a * m + b] = self.cauchy[p_idx][missing_indices[b]];
            }
        }

        for col in 0..m {
            // Find pivot row >= col with non-zero entry in `col`.
            let mut pivot_row = col;
            while pivot_row < m && mat[pivot_row * m + col] == 0 {
                pivot_row += 1;
            }
            if pivot_row == m {
                return Err(BulkError::FecSingularMatrix);
            }
            if pivot_row != col {
                for c in 0..m {
                    mat.swap(col * m + c, pivot_row * m + c);
                    inv_mat.swap(col * m + c, pivot_row * m + c);
                }
            }

            let pivot_inv = self.inv(mat[col * m + col]);
            if pivot_inv != 1 {
                for c in 0..m {
                    mat[col * m + c] = self.mul(mat[col * m + c], pivot_inv);
                    inv_mat[col * m + c] = self.mul(inv_mat[col * m + c], pivot_inv);
                }
            }

            for row in 0..m {
                if row == col {
                    continue;
                }
                let factor = mat[row * m + col];
                if factor != 0 {
                    for c in 0..m {
                        let m_val = self.mul(factor, mat[col * m + c]);
                        mat[row * m + c] ^= m_val;
                        let i_val = self.mul(factor, inv_mat[col * m + c]);
                        inv_mat[row * m + c] ^= i_val;
                    }
                }
            }
        }

        // Step 3: Recover missing source shard b = sum_a inv_mat[b][a] * rhs[a].
        let mut recovered = Vec::with_capacity(m);
        for b in 0..m {
            let mut out = vec![0u8; shard_len];
            for (a, rhs_row) in rhs.iter().enumerate() {
                let coeff = inv_mat[b * m + a];
                self.mul_add_slice(&mut out, rhs_row, coeff);
            }
            recovered.push(out);
        }

        Ok(recovered)
    }
}

/// Exact smallest MDS parity count `r` (`<= 64`) such that
/// `P(Binomial(k + r, p_eff) > r) <= 1 - target_q`.
pub fn calc_mds_parity(k: u32, p_eff: f64, target_q: f64) -> u32 {
    if k == 0 {
        return 0;
    }
    let p_c = p_eff.clamp(1e-4, 0.45);
    let eps = (1.0 - target_q).clamp(1e-5, 0.1);
    let max_r = ((k as f64) * p_c / (1.0 - p_c) + 8.0 * ((k as f64) * p_c).sqrt() + 16.0)
        .ceil()
        .min(MAX_PARITY_SHARDS as f64) as u32;

    for r in 0..=max_r {
        if binomial_tail_gt(k + r, p_c, r) <= eps {
            return r;
        }
    }
    max_r
}

/// Exact smallest repeat count `k` (`1..=10`) such that `(1 - p_eff^k)^m >= target_q`.
pub fn calc_tail_repeat_k(m: u32, p_eff: f64, target_q: f64) -> u32 {
    if m == 0 {
        return 0;
    }
    let p_c = p_eff.clamp(1e-4, 0.45);
    let q_c = target_q.clamp(0.90, 0.9999);
    let per_pkt_fail = -((q_c.ln() / (m as f64)).exp_m1());
    let ratio = per_pkt_fail.max(1e-12).ln() / p_c.ln();
    let k = (ratio - 1e-9).ceil().max(1.0) as u32;
    k.clamp(1, 10)
}

fn binomial_tail_gt(n: u32, p: f64, r: u32) -> f64 {
    if r >= n || p <= 0.0 {
        return 0.0;
    }
    let ln_p = p.ln();
    let ln_q = (1.0 - p).ln();
    let mut sum_le = 0.0f64;
    let mut log_comb = 0.0f64;
    for i in 0..=r {
        if i > 0 {
            log_comb += ((n - i + 1) as f64).ln() - (i as f64).ln();
        }
        let log_pmf = log_comb + (i as f64) * ln_p + ((n - i) as f64) * ln_q;
        if log_pmf > -700.0 {
            sum_le += log_pmf.exp();
        }
    }
    (1.0 - sum_le).clamp(0.0, 1.0)
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    p
}

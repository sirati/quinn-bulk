//! Independent seekable zstd frame compression pipeline with incompressible raw bypass
//! and strict decompression-bomb enforcement.

use bytes::Bytes;

use crate::error::{BulkError, Result};

/// Default raw frame size (256 KiB).
pub const DEFAULT_FRAME_SIZE_BYTES: usize = 256 * 1024;

/// Maximum recommended independent frame size (1 MiB).
pub const MAX_FRAME_SIZE_BYTES: usize = 1024 * 1024;

/// Configuration for [`ZstdFramePipeline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdFrameConfig {
    /// Zstd compression level (default `3`).
    pub level: i32,
    /// Raw frame size for splitting objects into independent frames (default `256 KiB`).
    pub frame_size_bytes: usize,
    /// Zstd `windowLog` ceiling (default `19` for <= 512 KiB frames, max `20` for 1 MiB frames).
    pub window_log: u32,
    /// Hard decompression-bomb output ceiling per frame (default `1 MiB`).
    pub max_decompressed_bytes: usize,
}

impl Default for ZstdFrameConfig {
    fn default() -> Self {
        Self {
            level: 3,
            frame_size_bytes: DEFAULT_FRAME_SIZE_BYTES,
            window_log: 19,
            max_decompressed_bytes: MAX_FRAME_SIZE_BYTES,
        }
    }
}

impl ZstdFrameConfig {
    /// Build a config with explicit frame size and decompression-bomb ceiling.
    pub fn with_frame_size(frame_size_bytes: usize, max_decompressed_bytes: usize) -> Self {
        let clamped_frame = frame_size_bytes.clamp(4 * 1024, MAX_FRAME_SIZE_BYTES);
        let window_log = if clamped_frame <= 512 * 1024 { 19 } else { 20 };
        Self {
            level: 3,
            frame_size_bytes: clamped_frame,
            window_log,
            max_decompressed_bytes: max_decompressed_bytes.max(clamped_frame),
        }
    }
}

/// Output of compressing one independent frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedFrame {
    /// `true` when zstd compression achieved `<= 96%` of raw size; `false` when bypassed raw.
    pub is_compressed: bool,
    /// Exact original uncompressed byte length.
    pub raw_len: usize,
    /// Wire payload bytes (zstd frame when `is_compressed`, raw slice otherwise).
    pub payload: Bytes,
}

/// Single-owner reusable zstd independent-frame compressor and decompressor (zero locks).
pub struct ZstdFramePipeline {
    config: ZstdFrameConfig,
    compressor: zstd::bulk::Compressor<'static>,
    decompressor: zstd::bulk::Decompressor<'static>,
}

impl ZstdFramePipeline {
    /// Construct a new pipeline with reusable zstd contexts configured for bounded `windowLog`.
    pub fn new(config: ZstdFrameConfig) -> Result<Self> {
        let mut compressor = zstd::bulk::Compressor::new(config.level)
            .map_err(|e| BulkError::Compression(e.to_string()))?;
        let wlog = config.window_log.clamp(10, 20);
        compressor
            .set_parameter(zstd::zstd_safe::CParameter::WindowLog(wlog))
            .map_err(|e| BulkError::Compression(e.to_string()))?;

        let mut decompressor =
            zstd::bulk::Decompressor::new().map_err(|e| BulkError::Compression(e.to_string()))?;
        decompressor
            .window_log_max(wlog.max(20))
            .map_err(|e| BulkError::Compression(e.to_string()))?;

        Ok(Self {
            config,
            compressor,
            decompressor,
        })
    }

    pub fn config(&self) -> ZstdFrameConfig {
        self.config
    }

    /// Compress a single independent frame, bypassing raw when `compressed.len() > (raw.len() * 96) / 100`.
    pub fn compress_frame(&mut self, raw: &[u8]) -> Result<CompressedFrame> {
        if raw.is_empty() {
            return Ok(CompressedFrame {
                is_compressed: false,
                raw_len: 0,
                payload: Bytes::new(),
            });
        }
        let compressed = self
            .compressor
            .compress(raw)
            .map_err(|e| BulkError::Compression(e.to_string()))?;

        let bypass_threshold = (raw.len().saturating_mul(96)) / 100;
        if compressed.len() > bypass_threshold {
            Ok(CompressedFrame {
                is_compressed: false,
                raw_len: raw.len(),
                payload: Bytes::copy_from_slice(raw),
            })
        } else {
            Ok(CompressedFrame {
                is_compressed: true,
                raw_len: raw.len(),
                payload: Bytes::from(compressed),
            })
        }
    }

    /// Decompress a single independent frame, rejecting any payload whose output exceeds
    /// `config.max_decompressed_bytes` as [`BulkError::DecompressionBomb`].
    pub fn decompress_frame(&mut self, data: &[u8], is_compressed: bool) -> Result<Vec<u8>> {
        let limit = self.config.max_decompressed_bytes;
        if !is_compressed {
            if data.len() > limit {
                return Err(BulkError::DecompressionBomb { limit });
            }
            return Ok(data.to_vec());
        }

        // Pre-check zstd frame content size header if present (instant bomb rejection without allocating).
        let alloc_cap = match zstd::zstd_safe::get_frame_content_size(data) {
            Ok(Some(declared_size)) => {
                if declared_size > limit as u64 {
                    return Err(BulkError::DecompressionBomb { limit });
                }
                (declared_size as usize).max(1)
            }
            _ => limit,
        };

        // Bound destination slice strictly to `alloc_cap <= limit` bytes so zstd cannot exceed `limit`.
        let mut out = vec![0u8; alloc_cap];
        match self
            .decompressor
            .decompress_to_buffer(data, out.as_mut_slice())
        {
            Ok(written) => {
                if written > limit {
                    return Err(BulkError::DecompressionBomb { limit });
                }
                out.truncate(written);
                Ok(out)
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("Destination buffer is too small")
                    || msg.contains("too small")
                    || msg.contains("Window size")
                {
                    Err(BulkError::DecompressionBomb { limit })
                } else {
                    Err(BulkError::Compression(msg))
                }
            }
        }
    }

    /// Split `raw` into independent frames of `config.frame_size_bytes` and compress each.
    pub fn compress_all_frames(&mut self, raw: &[u8]) -> Result<Vec<CompressedFrame>> {
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let step = self.config.frame_size_bytes.max(1);
        let mut frames = Vec::with_capacity(raw.len().div_ceil(step));
        for chunk in raw.chunks(step) {
            frames.push(self.compress_frame(chunk)?);
        }
        Ok(frames)
    }

    /// Decompress and concatenate independent frames in order.
    pub fn decompress_all_frames(&mut self, frames: &[CompressedFrame]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for frame in frames {
            let decoded = self.decompress_frame(&frame.payload, frame.is_compressed)?;
            if decoded.len() != frame.raw_len {
                return Err(BulkError::InvalidWireFormat(
                    "frame raw length mismatch".into(),
                ));
            }
            out.try_reserve(decoded.len())
                .map_err(|_| BulkError::RamBudgetExceeded)?;
            out.extend_from_slice(&decoded);
        }
        Ok(out)
    }
}

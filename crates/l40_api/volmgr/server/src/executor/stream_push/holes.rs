//! Compresses a staged file without reading its large holes.
//!
//! The LUKS backings of a suspend are sparse: about 1 GiB of ciphertext in
//! files of 16 and 34 GiB logical size. Read and compressed end to end, the
//! zeros in between took nearly all of the upload's time. Here every whole
//! [`HOLE_BYTES`] of a hole becomes one ready-made zstd frame of that many
//! zeros, and what lies between is compressed as frames of its own. Decoding
//! concatenated frames yields the logical bytes, so the object reads like one
//! made in a single frame, also for a reader that predates this.

use std::sync::OnceLock;

use pplx_space_sparse_file::{Extent, next_extent};

use super::*;

/// Smallest stretch of a hole worth a frame of its own. Shorter holes are read
/// and compressed with the data around them.
const HOLE_BYTES: u64 = 16 * MIB as u64;

/// One zstd frame that decodes to [`HOLE_BYTES`] zeros.
fn zero_frame() -> io::Result<&'static [u8]> {
    static FRAME: OnceLock<Vec<u8>> = OnceLock::new();
    if let Some(frame) = FRAME.get() {
        return Ok(frame);
    }
    let mut frame = Vec::new();
    zstd::stream::copy_encode(io::repeat(0).take(HOLE_BYTES), &mut frame, ZSTD_LEVEL)?;
    Ok(FRAME.get_or_init(|| frame))
}

/// What to do with the bytes from an offset on.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// This many whole [`HOLE_BYTES`] of zeros.
    Zeros(u64),
    /// Compress up to this offset.
    Compress(u64),
}

/// `offset` lies before `size`, the file's length.
fn next(file: &std::fs::File, offset: u64, size: u64) -> io::Result<Next> {
    let mut end = offset;
    while end < size {
        match next_extent(file, end, size)? {
            Extent::Data(data_end) => end = data_end,
            Extent::Hole(hole_end) if hole_end - end >= HOLE_BYTES => {
                if end > offset {
                    break;
                }
                return Ok(Next::Zeros((hole_end - end) / HOLE_BYTES));
            }
            Extent::Hole(hole_end) => end = hole_end,
            Extent::Unsupported => end = size,
        }
    }
    Ok(Next::Compress(end))
}

/// Compress `input`, a file of `size` bytes, into `output`. Fails if the file is
/// not that long.
pub(super) fn encode(
    input: &mut SourceReader,
    size: u64,
    output: &mut impl Write,
) -> io::Result<()> {
    if size == 0 {
        // An empty object still starts with a frame.
        zstd::stream::copy_encode(&mut *input, &mut *output, ZSTD_LEVEL)?;
    }
    while input.consumed < size {
        match next(&input.file, input.consumed, size)? {
            Next::Zeros(frames) => {
                let zeros = zero_frame()?;
                for _ in 0..frames {
                    output.write_all(zeros)?;
                }
                input.consumed += frames * HOLE_BYTES;
            }
            Next::Compress(end) => {
                let length = end - input.consumed;
                zstd::stream::copy_encode(input.by_ref().take(length), &mut *output, ZSTD_LEVEL)?;
                if input.consumed < end {
                    break;
                }
            }
        }
    }
    // Past the end of a file that has shrunk, everything looks like a hole.
    if input.file.metadata()?.len() != size {
        return Err(io::Error::other(
            "staged source size changed during compression",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

use std::os::unix::fs::FileExt;

use pplx_space_zstd_stream::MaybeZstdDecodingWriter;

use super::*;

const HOLE: u64 = HOLE_BYTES;
const KIB: u64 = 1024;

/// A sparse file of `size` bytes holding ciphertext-like bytes in `data`.
fn sparse_file(size: u64, data: &[(u64, u64)]) -> std::fs::File {
    let file = tempfile::tempfile().unwrap();
    file.set_len(size).unwrap();
    let mut state = 1u64;
    for &(start, length) in data {
        let mut bytes = Vec::new();
        while (bytes.len() as u64) < length {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.extend_from_slice(&state.to_le_bytes());
        }
        bytes.truncate(length as usize);
        file.write_all_at(&bytes, start).unwrap();
    }
    file
}

fn reader(file: std::fs::File) -> SourceReader {
    SourceReader {
        file,
        cancellation: CancellationToken::new(),
        consumed: 0,
        advised_through: 0,
        advice_window_bytes: 4 * MIB as u64,
    }
}

#[rstest::rstest]
#[case::data_first_hole_last(5 * HOLE + 4 * KIB, &[(0, 300 * KIB)], 4)]
#[case::hole_first(3 * HOLE + 8 * KIB, &[(3 * HOLE, 8 * KIB)], 3)]
#[case::only_a_hole(2 * HOLE + 4 * KIB, &[], 2)]
#[case::small_holes_stay_with_their_data(HOLE, &[(0, 4 * KIB), (HOLE / 2, 4 * KIB)], 0)]
#[case::between(4 * HOLE, &[(0, 64 * KIB), (2 * HOLE + 128 * KIB, 64 * KIB), (4 * HOLE - 4 * KIB, 4 * KIB)], 3)]
#[case::no_hole(2 * MIB as u64 + 1, &[(0, 2 * MIB as u64 + 1)], 0)]
#[case::one_byte(1, &[(0, 1)], 0)]
#[case::empty(0, &[], 0)]
fn restores_the_logical_bytes(
    #[case] size: u64,
    #[case] data: &[(u64, u64)],
    #[case] zeros: usize,
) {
    let file = sparse_file(size, data);
    let mut expected = vec![0; size as usize];
    file.read_exact_at(&mut expected, 0).unwrap();

    let mut input = reader(file);
    let mut encoded = Vec::new();
    encode(&mut input, size, &mut encoded).unwrap();
    assert_eq!(input.consumed, size);

    let zero = zero_frame().unwrap();
    let count = encoded
        .windows(zero.len())
        .filter(|part| *part == zero)
        .count();
    assert_eq!(count, zeros, "holes become ready-made frames");

    // The decoders of the file and the streamed pull.
    assert!(zstd::decode_all(encoded.as_slice()).unwrap() == expected);
    let mut streamed = Vec::new();
    let mut writer = MaybeZstdDecodingWriter::new(&mut streamed, true);
    for chunk in encoded.chunks(1000) {
        writer.write_all(chunk).unwrap();
    }
    assert!(writer.finish().unwrap());
    assert!(streamed == expected);
}

/// A shorter file must not be padded with zeros.
#[test]
fn a_file_of_another_length_is_refused() {
    for measured in [0, HOLE - 4 * KIB, HOLE + 4 * KIB, 3 * HOLE] {
        let mut input = reader(sparse_file(
            HOLE,
            &[(0, 4 * KIB), (HOLE - 4 * KIB, 4 * KIB)],
        ));
        encode(&mut input, measured, &mut io::sink()).unwrap_err();
    }
}

#[test]
fn cancellation_stops_before_the_next_read() {
    let mut input = reader(sparse_file(4 * KIB, &[(0, 4 * KIB)]));
    input.cancellation.cancel();
    encode(&mut input, 4 * KIB, &mut io::sink()).unwrap_err();
}

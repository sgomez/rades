//! A compressor of our own (RFC 1950 and 1951), which is good only at long runs of one byte.

const RUN: usize = 258;

/// `data` as a zlib stream.
pub fn zlib(data: &[u8]) -> Vec<u8> {
    let mut bits = Bits::default();
    bits.huffman(0b110, 3);
    let mut at = 0;
    while let Some(&byte) = data.get(at) {
        let run = data.get(at..at + RUN).unwrap_or_default();
        if at > 0 && !run.is_empty() && run.iter().all(|b| *b == data[at - 1]) {
            bits.huffman(0b1100_0101, 8);
            bits.huffman(0, 5);
            at += RUN;
            continue;
        }
        match u32::from(byte) {
            low @ 0..=143 => bits.huffman(0x30 + low, 8),
            high => bits.huffman(0x190 + high - 144, 9),
        }
        at += 1;
    }
    bits.huffman(0, 7);
    wrap(&bits.bytes, data)
}

/// Deflated blocks as a zlib stream that decompresses to `data`.
pub fn wrap(blocks: &[u8], data: &[u8]) -> Vec<u8> {
    let (mut low, mut high) = (1u32, 0u32);
    for byte in data {
        low = (low + u32::from(*byte)) % 65521;
        high = (high + low) % 65521;
    }
    let checksum = (high << 16 | low).to_be_bytes();
    [&[0x78, 0x9c], blocks, &checksum].concat()
}

#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used: u32,
}

impl Bits {
    /// The lowest `count` bits of `code`, the highest first.
    fn huffman(&mut self, code: u32, count: u32) {
        for bit in (0..count).rev() {
            if self.used.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let bit = u8::from(code >> bit & 1 == 1);
            *self.bytes.last_mut().unwrap() |= bit << (self.used % 8);
            self.used += 1;
        }
    }
}

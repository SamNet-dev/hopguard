//! Zero-dependency ISO/IEC 18004 QR Code encoder (Versions 1–6, Byte mode, ECC Level L)
//! rendered as compact Unicode half-blocks (`▀`, `▄`, `█`, ` `) for terminal & TUI scanning.

use anyhow::{anyhow, Result};

struct VersionSpec {
    version: usize,
    size: usize,
    data_codewords: usize,
    ec_codewords: usize,
    alignment_pos: Option<usize>,
}

// ISO/IEC 18004 Table 9 — ECC Level L, single-block versions 1..=5, plus V6 (2 blocks).
// Single-block versions 1..=5 support up to 106 bytes (ample for `socks5://user:pass@IP:1080`
// and `http://user:pass@IP:8081` URIs!), and V6 supports 134 bytes across 2 equal blocks.
const VERSION_SPECS: [VersionSpec; 6] = [
    VersionSpec {
        version: 1,
        size: 21,
        data_codewords: 19,
        ec_codewords: 7,
        alignment_pos: None,
    },
    VersionSpec {
        version: 2,
        size: 25,
        data_codewords: 34,
        ec_codewords: 10,
        alignment_pos: Some(18),
    },
    VersionSpec {
        version: 3,
        size: 29,
        data_codewords: 55,
        ec_codewords: 15,
        alignment_pos: Some(22),
    },
    VersionSpec {
        version: 4,
        size: 33,
        data_codewords: 80,
        ec_codewords: 20,
        alignment_pos: Some(26),
    },
    VersionSpec {
        version: 5,
        size: 37,
        data_codewords: 108,
        ec_codewords: 26,
        alignment_pos: Some(30),
    },
    VersionSpec {
        version: 6,
        size: 41,
        data_codewords: 136,
        ec_codewords: 36, // 2 blocks of (68 data, 18 EC)
        alignment_pos: Some(34),
    },
];

/// GF(256) multiplication modulo primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    res
}

fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &c) in poly.iter().enumerate() {
            next[i] ^= c;
            next[i + 1] ^= gf_mul(c, root);
        }
        poly = next;
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], ec_len: usize) -> Vec<u8> {
    let gen = rs_generator_poly(ec_len);
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[ec_len - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter().skip(1)) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn push_bits(bits: &mut Vec<u8>, value: u32, count: usize) {
    for i in (0..count).rev() {
        bits.push(((value >> i) & 1) as u8);
    }
}

/// Encodes payload bytes into a square boolean QR module matrix (`true` = dark module).
pub fn encode_qr_matrix(text: &str) -> Result<Vec<Vec<bool>>> {
    let bytes = text.as_bytes();
    // Byte mode overhead: 4 mode bits + 8 length bits + up to 4 terminator bits = 2 bytes.
    let spec = VERSION_SPECS
        .iter()
        .find(|s| bytes.len() + 2 <= s.data_codewords)
        .ok_or_else(|| anyhow!("QR payload too long ({} bytes; max 134 bytes)", bytes.len()))?;

    // 1. Encode Byte mode bitstream
    let mut bits = Vec::with_capacity(spec.data_codewords * 8);
    push_bits(&mut bits, 0b0100, 4); // Byte mode indicator
    push_bits(&mut bits, bytes.len() as u32, 8); // Character count (8 bits for versions 1..=9)
    for &b in bytes {
        push_bits(&mut bits, b as u32, 8);
    }
    let total_data_bits = spec.data_codewords * 8;
    let term_len = (total_data_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, term_len);
    while bits.len() % 8 != 0 {
        bits.push(0);
    }
    let mut data_cw = Vec::with_capacity(spec.data_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | bit;
        }
        data_cw.push(byte);
    }
    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while data_cw.len() < spec.data_codewords {
        data_cw.push(pad_bytes[pad_idx % 2]);
        pad_idx += 1;
    }

    // 2. Compute Reed-Solomon ECC and interleave codewords
    let codewords = if spec.version == 6 {
        // Version 6-L: 2 blocks of 68 data + 18 EC each
        let b1 = &data_cw[0..68];
        let b2 = &data_cw[68..136];
        let ec1 = rs_remainder(b1, 18);
        let ec2 = rs_remainder(b2, 18);
        let mut out = Vec::with_capacity(136 + 36);
        for i in 0..68 {
            out.push(b1[i]);
            out.push(b2[i]);
        }
        for i in 0..18 {
            out.push(ec1[i]);
            out.push(ec2[i]);
        }
        out
    } else {
        let ec = rs_remainder(&data_cw, spec.ec_codewords);
        let mut out = data_cw;
        out.extend_from_slice(&ec);
        out
    };

    // 3. Build function patterns matrix
    let size = spec.size;
    let mut modules = vec![vec![false; size]; size];
    let mut is_function = vec![vec![false; size]; size];

    // Finder patterns + 1-module white separators
    let place_finder =
        |r0: isize, c0: isize, modules: &mut [Vec<bool>], is_function: &mut [Vec<bool>]| {
            for dr in -1..=7isize {
                for dc in -1..=7isize {
                    let r = r0 + dr;
                    let c = c0 + dc;
                    if r < 0 || c < 0 || r >= size as isize || c >= size as isize {
                        continue;
                    }
                    let in_outer = (0..=6).contains(&dr) && (0..=6).contains(&dc);
                    let dark = in_outer
                        && (dr == 0
                            || dr == 6
                            || dc == 0
                            || dc == 6
                            || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                    modules[r as usize][c as usize] = dark;
                    is_function[r as usize][c as usize] = true;
                }
            }
        };
    place_finder(0, 0, &mut modules, &mut is_function);
    place_finder(0, (size - 7) as isize, &mut modules, &mut is_function);
    place_finder((size - 7) as isize, 0, &mut modules, &mut is_function);

    // Timing patterns
    for i in 8..(size - 8) {
        let dark = i % 2 == 0;
        modules[6][i] = dark;
        is_function[6][i] = true;
        modules[i][6] = dark;
        is_function[i][6] = true;
    }

    // Alignment pattern (versions 2..=6 have a single alignment pattern at (pos, pos))
    if let Some(pos) = spec.alignment_pos {
        for dr in -2..=2isize {
            for dc in -2..=2isize {
                let r = (pos as isize + dr) as usize;
                let c = (pos as isize + dc) as usize;
                let dark = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
                modules[r][c] = dark;
                is_function[r][c] = true;
            }
        }
    }

    // Reserve format information strips + dark module
    for (i, row) in is_function.iter_mut().enumerate().take(9) {
        if i != 6 {
            row[8] = true;
        }
    }
    for (i, cell) in is_function[8].iter_mut().enumerate().take(9) {
        if i != 6 {
            *cell = true;
        }
    }
    for i in 0..8 {
        is_function[8][size - 1 - i] = true;
        is_function[size - 1 - i][8] = true;
    }
    modules[size - 8][8] = true; // Fixed dark module at (4*V + 9, 8)
    is_function[size - 8][8] = true;

    // 4. Zig-zag data bit placement (right-to-left 2-column strips, skipping column 6)
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = (size as isize) - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let r = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let c = (right - dx) as usize;
                if !is_function[r][c] {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    modules[r][c] = dark;
                    bit_idx += 1;
                }
            }
        }
        right -= 2;
        upward = !upward;
    }

    // 5. Evaluate all 8 ISO/IEC 18004 masks and pick the lowest-penalty mask
    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_grid = modules.clone();

    for mask in 0..8u8 {
        let mut grid = modules.clone();
        for r in 0..size {
            for c in 0..size {
                if !is_function[r][c] && mask_bit(mask, r, c) {
                    grid[r][c] = !grid[r][c];
                }
            }
        }
        write_format_bits(&mut grid, mask);
        let pen = penalty_score(&grid);
        if pen < best_penalty {
            best_penalty = pen;
            best_mask = mask;
            best_grid = grid;
        }
    }
    let _ = best_mask;

    Ok(best_grid)
}

fn mask_bit(mask: u8, r: usize, c: usize) -> bool {
    match mask {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => (r / 2 + c / 3).is_multiple_of(2),
        5 => ((r * c) % 2) + ((r * c) % 3) == 0,
        6 => (((r * c) % 2) + ((r * c) % 3)).is_multiple_of(2),
        7 => (((r + c) % 2) + ((r * c) % 3)).is_multiple_of(2),
        _ => false,
    }
}

/// Computes the 15-bit BCH(15, 5) format word for ECC Level L (`01`) + 3-bit mask, XORed with `0x5412`.
pub fn format_info_bits_l(mask: u8) -> u16 {
    let data: u16 = (0b01 << 3) | u16::from(mask & 0x07);
    let mut rem = data << 10;
    for i in (10..=14).rev() {
        if ((rem >> i) & 1) != 0 {
            rem ^= 0x537 << (i - 10);
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn write_format_bits(grid: &mut [Vec<bool>], mask: u8) {
    let size = grid.len();
    let bits = format_info_bits_l(mask);
    // Bit 0 is LSB, bit 14 is MSB.
    let bit = |i: usize| ((bits >> i) & 1) != 0;

    // Top-left horizontal & vertical strip
    for (i, cell) in grid[8].iter_mut().enumerate().take(6) {
        *cell = bit(14 - i);
    }
    grid[8][7] = bit(8);
    grid[8][8] = bit(7);
    grid[7][8] = bit(6);
    for (i, row) in grid.iter_mut().enumerate().take(6) {
        row[8] = bit(i);
    }

    // Bottom-left vertical (bits 14..=8) + top-right horizontal (bits 7..=0)
    for i in 0..7 {
        grid[size - 1 - i][8] = bit(14 - i);
    }
    for i in 0..8 {
        grid[8][size - 8 + i] = bit(7 - i);
    }
}

fn penalty_score(grid: &[Vec<bool>]) -> u32 {
    let n = grid.len();
    let mut score = 0u32;

    // Rule 1: adjacent modules in row/column of same color
    for row in grid {
        let mut run = 1u32;
        for c in 1..n {
            if row[c] == row[c - 1] {
                run += 1;
            } else {
                if run >= 5 {
                    score += run - 2;
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += run - 2;
        }
    }
    #[allow(clippy::needless_range_loop)]
    for c in 0..n {
        let mut run = 1u32;
        for r in 1..n {
            if grid[r][c] == grid[r - 1][c] {
                run += 1;
            } else {
                if run >= 5 {
                    score += run - 2;
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += run - 2;
        }
    }

    // Rule 2: 2x2 blocks of same color
    for r in 0..n - 1 {
        for c in 0..n - 1 {
            let v = grid[r][c];
            if grid[r][c + 1] == v && grid[r + 1][c] == v && grid[r + 1][c + 1] == v {
                score += 3;
            }
        }
    }

    // Rule 4: dark/light balance
    let dark: usize = grid.iter().flatten().filter(|&&b| b).count();
    let pct = (dark * 100) / (n * n);
    let diff = pct.abs_diff(50) / 5;
    score += (diff as u32) * 10;

    score
}

/// Renders a scannable compact Unicode half-block QR code (2 rows per line, with 2-module quiet zone).
/// Designed for dark terminals: dark QR modules render as spaces/background and quiet/light modules
/// render as bright half-blocks so smartphone cameras scan it cleanly on dark backgrounds!
pub fn render_terminal_qr(text: &str) -> Result<Vec<String>> {
    let matrix = encode_qr_matrix(text)?;
    let n = matrix.len();
    let border = 2usize;
    let total = n + border * 2;

    // On a dark terminal (light text on dark bg), `is_light` = foreground block (`█`),
    // `is_dark` = empty dark cell (` `), producing a standard dark-on-white QR code!
    let is_light = |r: usize, c: usize| -> bool {
        if r < border || c < border || r >= border + n || c >= border + n {
            true
        } else {
            !matrix[r - border][c - border]
        }
    };

    let mut lines = Vec::with_capacity(total.div_ceil(2));
    let mut r = 0usize;
    while r < total {
        let mut line = String::with_capacity(total * 3);
        for c in 0..total {
            let top = is_light(r, c);
            let bot = if r + 1 < total {
                is_light(r + 1, c)
            } else {
                true
            };
            let ch = match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            line.push(ch);
        }
        lines.push(line);
        r += 2;
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_info_bch_matches_iso_18004_table() {
        // ISO/IEC 18004 Annex C Table C.1 — Level L (01), masks 0..=7
        let expected: [u16; 8] = [
            0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
        ];
        for (mask, &want) in expected.iter().enumerate() {
            assert_eq!(
                format_info_bits_l(mask as u8),
                want,
                "BCH format mismatch for mask {mask}"
            );
        }
    }

    #[test]
    fn reed_solomon_matches_known_iso_vector() {
        // Standard ISO/IEC 18004 Version 1-M/L check: verify RS remainder has zero syndrome
        let data = vec![0x40, 0x56, 0x86, 0x56, 0xC6, 0xC6, 0xF0, 0xEC, 0x11];
        let ec = rs_remainder(&data, 7);
        assert_eq!(ec.len(), 7);
        // Evaluate codeword polynomial at alpha^0..alpha^6 — all syndromes MUST be 0
        let mut cw = data;
        cw.extend_from_slice(&ec);
        let mut root = 1u8;
        for i in 0..7 {
            let mut val = 0u8;
            for &b in &cw {
                val = gf_mul(val, root) ^ b;
            }
            assert_eq!(val, 0, "non-zero RS syndrome at alpha^{i}");
            root = gf_mul(root, 2);
        }
    }

    #[test]
    fn encodes_socks5_uri_and_renders_half_blocks() {
        let uri = "socks5://sam:StrongPass123@203.0.113.10:1080";
        let matrix = encode_qr_matrix(uri).unwrap();
        assert_eq!(matrix.len(), 29); // Version 3 (42 bytes + 2 <= 55)
                                      // Top-left finder outer dark ring
        for (i, row) in matrix.iter().enumerate().take(7) {
            assert!(matrix[0][i]);
            assert!(matrix[6][i]);
            assert!(row[0]);
            assert!(row[6]);
        }
        // Dark module at (size - 8, 8)
        assert!(matrix[matrix.len() - 8][8]);

        let lines = render_terminal_qr(uri).unwrap();
        assert!(lines.len() >= 15 && lines.len() <= 20);
        assert!(lines.iter().all(|l| l.chars().count() == matrix.len() + 4));
    }
}

//! Plain LZ77 ("LZXPRESS") decompression, for the compressed buffers of an
//! ETL file written in compressed mode.
//!
//! Written from the decompression pseudocode in [MS-XCA] "Plain LZ77
//! Decompression" (docs/etl.md has the link and the reason a crate was not
//! taken). Every read is bounds-checked and the output is capped by the
//! caller, so damaged input ends in an error, never a panic or an unbounded
//! allocation.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside a flag word, match or length field.
    Truncated(usize),
    /// A match refers to bytes before the start of the output.
    BadOffset {
        at: usize,
        offset: usize,
        have: usize,
    },
    /// An explicit match length below the minimum the encoding allows.
    BadLength(usize),
    /// The output would exceed the limit given by the caller.
    TooLarge(usize),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Truncated(at) => write!(f, "compressed data ends inside a field at byte {at}"),
            Error::BadOffset { at, offset, have } => write!(
                f,
                "match at byte {at} refers {offset} bytes back but only {have} bytes are decompressed"
            ),
            Error::BadLength(at) => write!(f, "invalid match length at byte {at}"),
            Error::TooLarge(limit) => {
                write!(f, "decompressed data would exceed {limit} bytes")
            }
        }
    }
}

fn byte(src: &[u8], at: usize) -> Result<usize, Error> {
    src.get(at).map(|b| *b as usize).ok_or(Error::Truncated(at))
}

fn u16_at(src: &[u8], at: usize) -> Result<usize, Error> {
    let b = src.get(at..at + 2).ok_or(Error::Truncated(at))?;
    Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
}

fn u32_at(src: &[u8], at: usize) -> Result<u32, Error> {
    let b = src.get(at..at + 4).ok_or(Error::Truncated(at))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Decompress `src` completely; the result is at most `limit` bytes.
pub fn decompress(src: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let mut out: Vec<u8> = Vec::with_capacity(limit.min(src.len().saturating_mul(4)));
    let mut flags: u32 = 0;
    let mut flag_count = 0u32;
    let mut pos = 0usize;
    let mut last_half: Option<usize> = None;
    loop {
        if flag_count == 0 {
            if pos >= src.len() {
                return Ok(out);
            }
            flags = u32_at(src, pos)?;
            pos += 4;
            flag_count = 32;
        }
        flag_count -= 1;
        if flags & (1 << flag_count) == 0 {
            if pos >= src.len() {
                return Ok(out);
            }
            if out.len() >= limit {
                return Err(Error::TooLarge(limit));
            }
            out.push(src[pos]);
            pos += 1;
            continue;
        }
        if pos >= src.len() {
            return Ok(out);
        }
        let at = pos;
        let match_bytes = u16_at(src, pos)?;
        pos += 2;
        let mut length = match_bytes % 8;
        let offset = match_bytes / 8 + 1;
        if length == 7 {
            match last_half {
                None => {
                    length = byte(src, pos)? % 16;
                    last_half = Some(pos);
                    pos += 1;
                }
                Some(h) => {
                    length = byte(src, h)? / 16;
                    last_half = None;
                }
            }
            if length == 15 {
                length = byte(src, pos)?;
                pos += 1;
                if length == 255 {
                    length = u16_at(src, pos)?;
                    pos += 2;
                    if length == 0 {
                        length = u32_at(src, pos)? as usize;
                        pos += 4;
                    }
                    if length < 15 + 7 {
                        return Err(Error::BadLength(at));
                    }
                    length -= 15 + 7;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        if offset > out.len() {
            return Err(Error::BadOffset {
                at,
                offset,
                have: out.len(),
            });
        }
        if out.len().saturating_add(length) > limit {
            return Err(Error::TooLarge(limit));
        }
        let start = out.len() - offset;
        for i in 0..length {
            let b = out[start + i];
            out.push(b);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_matches() {
        // flags: bit 31 = 0 (literal 'a'), bit 30 = 0 ('b'), bit 29 = 1 (match).
        // match: offset 2 (stored 1), length 3 (stored 0) -> "ab" + "aba".
        let flags: u32 = 1 << 29;
        let mut src = flags.to_le_bytes().to_vec();
        src.extend_from_slice(b"ab");
        src.extend_from_slice(&(1u16 << 3).to_le_bytes());
        assert_eq!(decompress(&src, 100).unwrap(), b"ababa");
        // The same with a limit below the output size.
        assert_eq!(decompress(&src, 4), Err(Error::TooLarge(4)));
    }

    #[test]
    fn long_match_uses_the_shared_half_byte() {
        // literal 'x', then a match of offset 1 with stored length 7 and a
        // half byte of 2: 7 + 2 + 3 = 12 copies of 'x'.
        let flags: u32 = 1 << 30;
        let mut src = flags.to_le_bytes().to_vec();
        src.push(b'x');
        src.extend_from_slice(&7u16.to_le_bytes());
        src.push(2);
        assert_eq!(decompress(&src, 100).unwrap(), vec![b'x'; 13]);
    }

    #[test]
    fn damage_is_an_error() {
        // A match before any output.
        let flags: u32 = 1 << 31;
        let mut src = flags.to_le_bytes().to_vec();
        src.extend_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            decompress(&src, 100),
            Err(Error::BadOffset { .. })
        ));
        // A long length field cut off.
        let mut src = (1u32 << 30).to_le_bytes().to_vec();
        src.push(b'x');
        src.extend_from_slice(&7u16.to_le_bytes());
        src.push(15);
        assert_eq!(decompress(&src, 100), Err(Error::Truncated(8)));
        // A flag word cut short.
        assert_eq!(decompress(&[1, 2], 100), Err(Error::Truncated(0)));
    }
}

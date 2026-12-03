//! MoLE's binary encodings ([Protocols §2]) and the base64url of its HTTP payloads ([HTTP Transport §2]).
//!
//! [Protocols §2]: https://datatracker.ietf.org/doc/html/draft-jms-mole-protocols-01#section-2
//! [HTTP Transport §2]: https://datatracker.ietf.org/doc/html/draft-jms-mole-http-transport-01#section-2

/// Appends `content` as a `<V>`: its length as the shortest QUIC variable-length integer, then the bytes.
pub fn put_vector(out: &mut Vec<u8>, content: &[u8]) {
    let n = content.len();
    match n {
        0..0x40 => out.push(n as u8),
        0x40..0x4000 => out.extend_from_slice(&(n as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(n as u64 | 0xc000_0000_0000_0000).to_be_bytes()),
    }
    out.extend_from_slice(content);
}

/// Reads a MoLE structure field by field.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub const fn new(b: &'a [u8]) -> Self {
        Self(b)
    }

    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    pub fn u64(&mut self) -> Option<u64> {
        self.bytes(8)?.try_into().ok().map(u64::from_be_bytes)
    }

    /// Reads a `<V>`, rejecting a length prefix longer than needed.
    pub fn vector(&mut self) -> Option<&'a [u8]> {
        let first = *self.0.first()?;
        let prefix = self.bytes(1 << (first >> 6))?;
        let n = prefix[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |n, &byte| n << 8 | u64::from(byte));
        let shortest = match n {
            0..0x40 => 1,
            0x40..0x4000 => 2,
            0x4000..0x4000_0000 => 4,
            _ => 8,
        };
        if prefix.len() != shortest {
            return None;
        }
        self.bytes(usize::try_from(n).ok()?)
    }

    /// Succeeds if every byte was read.
    pub fn finish(self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Parses `b` as a single `<V>` of entries `size` bytes each.
pub fn parse_vector(b: &[u8], size: usize) -> Option<Vec<&[u8]>> {
    let mut reader = Reader::new(b);
    let entries = reader.vector()?;
    reader.finish()?;
    (entries.len() % size == 0).then(|| entries.chunks_exact(size).collect())
}

/// Canonical unpadded base64url, also usable as `#[serde(with = "base64url")]`.
pub mod base64url {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn encode(b: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(b)
    }

    /// Rejects padding and nonzero trailing bits, so every value has one encoding.
    pub fn decode(s: &str) -> Option<Vec<u8>> {
        URL_SAFE_NO_PAD.decode(s).ok()
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        decode(&String::deserialize(deserializer)?)
            .ok_or_else(|| de::Error::custom("not canonical unpadded base64url"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_vector_uses_the_shortest_prefix() {
        let mut out = Vec::new();
        put_vector(&mut out, &[0; 64]);
        assert_eq!(out[..2], [0x40, 0x40]);
        assert_eq!(out.len(), 66);
    }

    #[test]
    fn reader_reads_fields_in_order() {
        let mut body = 7u64.to_be_bytes().to_vec();
        put_vector(&mut body, b"ctx");
        let mut reader = Reader::new(&body);
        assert_eq!(reader.u64(), Some(7));
        assert_eq!(reader.vector(), Some(&b"ctx"[..]));
        assert_eq!(reader.finish(), Some(()));
    }

    #[test]
    fn parse_vector_rejects_a_longer_prefix_than_needed() {
        let mut body = vec![0x40, 0x20]; // 32 fits a one-byte prefix.
        body.extend_from_slice(&[0; 32]);
        assert_eq!(parse_vector(&body, 32), None);
        assert_eq!(parse_vector(&body[1..], 32), Some(vec![&[0u8; 32][..]]));
    }

    #[test]
    fn base64url_rejects_noncanonical_text() {
        assert_eq!(base64url::decode("AA"), Some(vec![0]));
        assert_eq!(base64url::decode("AB"), None);
        assert_eq!(base64url::decode("AA=="), None);
    }
}

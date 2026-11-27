//! ASCII armor: PEM-style base64 blocks, so envelopes survive copy/paste,
//! JSON string fields, chat logs and LLM context windows.
//!
//! ```text
//! -----BEGIN AGENTLOCK MESSAGE-----
//! QUxDSwEAAZ1n...
//! -----END AGENTLOCK MESSAGE-----
//! ```

use base64::{Engine, engine::general_purpose::STANDARD};

use crate::Error;

const LINE_WIDTH: usize = 64;

/// What an armored block contains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An [`crate::Envelope`].
    Message,
    /// A [`crate::PublicIdentity`].
    PublicIdentity,
    /// A secret [`crate::Identity`].
    SecretIdentity,
    /// A [`crate::KeyShare`].
    KeyShare,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Message => "AGENTLOCK MESSAGE",
            Kind::PublicIdentity => "AGENTLOCK PUBLIC IDENTITY",
            Kind::SecretIdentity => "AGENTLOCK SECRET IDENTITY",
            Kind::KeyShare => "AGENTLOCK KEY SHARE",
        }
    }
}

/// Armor `bytes`.
pub fn encode(kind: Kind, bytes: &[u8]) -> String {
    let b64 = STANDARD.encode(bytes);
    let label = kind.label();
    let mut out = String::with_capacity(b64.len() + b64.len() / LINE_WIDTH + 2 * label.len() + 40);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(LINE_WIDTH) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Decode exactly one block of `kind`. Surrounding whitespace is allowed;
/// anything else is not.
pub fn decode(kind: Kind, text: &str) -> Result<Vec<u8>, Error> {
    let mut blocks = decode_all(kind, text)?;
    match (blocks.len(), strip_blocks(kind, text).trim().is_empty()) {
        (1, true) => Ok(blocks.pop().expect("one block")),
        (0, _) => Err(Error::Armor("no armored block found")),
        _ => Err(Error::Armor("expected exactly one armored block")),
    }
}

/// Decode every block of `kind` in `text`, ignoring text between blocks
/// (e.g. timestamps in a log file).
pub fn decode_all(kind: Kind, text: &str) -> Result<Vec<Vec<u8>>, Error> {
    let begin = format!("-----BEGIN {}-----", kind.label());
    let end = format!("-----END {}-----", kind.label());
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let body_start = start + begin.len();
        let body_len = rest[body_start..]
            .find(&end)
            .ok_or(Error::Armor("unterminated block"))?;
        let body: String = rest[body_start..body_start + body_len]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        out.push(
            STANDARD
                .decode(body)
                .map_err(|_| Error::Armor("invalid base64"))?,
        );
        rest = &rest[body_start + body_len + end.len()..];
    }
    Ok(out)
}

fn strip_blocks(kind: Kind, text: &str) -> String {
    let begin = format!("-----BEGIN {}-----", kind.label());
    let end = format!("-----END {}-----", kind.label());
    let mut out = String::new();
    let mut rest = text;
    while let (Some(s), Some(e)) = (rest.find(&begin), rest.find(&end)) {
        if e < s {
            break;
        }
        out.push_str(&rest[..s]);
        rest = &rest[e + end.len()..];
    }
    out.push_str(rest);
    out
}

/// Whether `bytes` look like armored text rather than a binary envelope.
pub fn is_armored(bytes: &[u8]) -> bool {
    let trimmed = bytes.trim_ascii_start();
    trimmed.starts_with(b"-----BEGIN AGENTLOCK")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_various_sizes() {
        for n in [0u32, 1, 47, 48, 49, 1000] {
            let data: Vec<u8> = (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let text = encode(Kind::Message, &data);
            assert!(
                text.lines()
                    .all(|l| l.len() <= LINE_WIDTH || l.starts_with("-----"))
            );
            assert_eq!(decode(Kind::Message, &text).unwrap(), data);
        }
    }

    #[test]
    fn tolerates_crlf_and_indentation() {
        let text = encode(Kind::Message, b"hello world").replace('\n', "\r\n    ");
        assert_eq!(decode(Kind::Message, &text).unwrap(), b"hello world");
    }

    #[test]
    fn kind_must_match() {
        let text = encode(Kind::PublicIdentity, b"x");
        assert!(decode(Kind::Message, &text).is_err());
    }

    #[test]
    fn single_decode_rejects_extra_content() {
        let one = encode(Kind::Message, b"a");
        assert!(decode(Kind::Message, &format!("{one}{one}")).is_err());
        assert!(decode(Kind::Message, &format!("junk\n{one}")).is_err());
    }

    #[test]
    fn decode_all_reads_logs() {
        let log = format!(
            "2026-11-26T10:00:00Z\n{}2026-11-26T10:00:01Z\n{}",
            encode(Kind::Message, b"one"),
            encode(Kind::Message, b"two")
        );
        assert_eq!(
            decode_all(Kind::Message, &log).unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
    }
}

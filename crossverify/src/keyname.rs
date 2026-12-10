//! Spaces keyname syntax, following `spaces_protocol::sname` rules:
//! `label@space`, where the part before `@` may be several
//! dot-separated labels. Each label is 1-62 chars of `a-z 0-9 -`, with no
//! leading, trailing or doubled hyphen (except an `xn--` punycode prefix).
//! Numeric `#block-tx-vout` labels aren't accepted here, and neither are
//! top-level spaces (`@bitcoin`): only keynames can be cross-verified.

use std::fmt;

pub const MAX_LABEL_LEN: usize = 62;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Keyname(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeynameError {
    Empty,
    MissingAt,
    EmptyLabel,
    LabelTooLong,
    InvalidCharacter,
    NotCanonical,
    /// A top-level space (`@bitcoin`), which can't be cross-verified.
    TopLevelSpace,
}

impl fmt::Display for KeynameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeynameError::Empty => "keyname is empty",
            KeynameError::MissingAt => "keyname must contain '@'",
            KeynameError::EmptyLabel => "keyname has an empty label",
            KeynameError::LabelTooLong => "label exceeds 62 characters",
            KeynameError::InvalidCharacter => "invalid character in keyname",
            KeynameError::NotCanonical => "keyname is not in canonical (lowercase) form",
            KeynameError::TopLevelSpace => "top-level spaces can't be cross-verified",
        })
    }
}

impl std::error::Error for KeynameError {}

fn check_label(label: &str) -> Result<(), KeynameError> {
    if label.is_empty() {
        return Err(KeynameError::EmptyLabel);
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(KeynameError::LabelTooLong);
    }
    let body = match label.strip_prefix("xn--") {
        Some(rest) if !rest.is_empty() => rest,
        _ => label,
    };
    let b = body.as_bytes();
    if b[0] == b'-' || b[b.len() - 1] == b'-' || body.contains("--") {
        return Err(KeynameError::InvalidCharacter);
    }
    if !b
        .iter()
        .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(KeynameError::InvalidCharacter);
    }
    Ok(())
}

impl Keyname {
    /// Parse user input: trims whitespace and lowercases ASCII.
    pub fn parse(input: &str) -> Result<Self, KeynameError> {
        Self::parse_canonical(&input.trim().to_ascii_lowercase())
    }

    /// Parse a string that must already be canonical (used when decoding
    /// signed bytes, so one keyname has exactly one encoding).
    pub fn parse_canonical(s: &str) -> Result<Self, KeynameError> {
        if s.is_empty() {
            return Err(KeynameError::Empty);
        }
        if s.bytes().any(|c| c.is_ascii_uppercase()) {
            return Err(KeynameError::NotCanonical);
        }
        let at = s.find('@').ok_or(KeynameError::MissingAt)?;
        let (sub, space) = (&s[..at], &s[at + 1..]);
        if space.contains('@') || space.contains('.') {
            return Err(KeynameError::InvalidCharacter);
        }
        check_label(space)?;
        if sub.is_empty() {
            return Err(KeynameError::TopLevelSpace);
        }
        for label in sub.split('.') {
            check_label(label)?;
        }
        Ok(Keyname(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Keyname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid() {
        for h in [
            "alice@bitcoin",
            "pay.alice@bitcoin",
            "a-b@x1",
            "xn--80ak6aa92e@bitcoin",
        ] {
            Keyname::parse(h).unwrap_or_else(|e| panic!("{h}: {e}"));
        }
        assert_eq!(
            Keyname::parse("  Alice@Bitcoin ").unwrap().as_str(),
            "alice@bitcoin"
        );
        assert_eq!(Keyname::parse("@bitcoin"), Err(KeynameError::TopLevelSpace));
    }

    #[test]
    fn invalid() {
        for h in [
            "",
            "alice",
            "alice@",
            "@",
            "alice@bit.coin",
            "a@b@c",
            "-a@bitcoin",
            "a-@bitcoin",
            "a--b@bitcoin",
            "al ice@bitcoin",
            "alice_1@bitcoin",
            "alice@bitcoin!",
            ".a@bitcoin",
        ] {
            assert!(Keyname::parse(h).is_err(), "{h} should be rejected");
        }
        assert_eq!(
            Keyname::parse_canonical("Alice@bitcoin"),
            Err(KeynameError::NotCanonical)
        );
        assert_eq!(
            Keyname::parse(&format!("{}@bitcoin", "a".repeat(63))),
            Err(KeynameError::LabelTooLong)
        );
    }
}

//! Decide whether profile text or a post points at a keyname.
//!
//! Matching is a plain text scan: a keyname counts wherever it appears with
//! word boundaries, including inside a link (`nacho.io/alice@bitcoin`,
//! `example.com/x/alice@bitcoin`). Links aren't parsed. Profile fields are
//! written by the account owner, and a badge also needs the keyname's signed
//! records to claim the account, so the only thing to guard against is a
//! keyname-like string appearing innocently. Hence the boundaries:
//! `alice@bitcoin.com`, `xalice@bitcoin` and `pay.alice@bitcoin` don't match
//! `alice@bitcoin`.
//!
//! What counts depends on who wrote the text:
//! - Profile fields ([`profile_mentions`]): the keyname anywhere counts. Only
//!   the owner writes their profile, so the badge means "this account
//!   publicly links to this keyname".
//! - Posts ([`post_claims`]): must start with the keyname followed by
//!   [`POST_SUFFIX`], i.e. `alice@bitcoin is my keyname.` Posts mention other
//!   people all the time ("alice@bitcoin is an idiot").

use crate::Keyname;

fn is_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-'
}

/// Whether `text` contains the keyname with word boundaries. `%40` counts as
/// `@`, for links that percent-encode it.
pub fn text_mentions(text: &str, keyname: &Keyname) -> bool {
    let hay = text.to_lowercase().replace("%40", "@");
    let needle = keyname.as_str();
    hay.match_indices(needle).any(|(i, _)| {
        let before = hay[..i].chars().next_back();
        let bad_before = matches!(before, Some(c) if is_label_char(c) || c == '.' || c == '_');
        !bad_before && ends_at_boundary(&hay[i + needle.len()..])
    })
}

/// Whether the text after a keyname ends it: `alice@bitcoin.com`,
/// `alice@bitcoins` and `alice@bitcoin@x` continue it; `alice@bitcoin.`
/// ends a sentence.
fn ends_at_boundary(after: &str) -> bool {
    let mut it = after.chars();
    match (it.next(), it.next()) {
        (Some(c), _) if is_label_char(c) || c == '_' || c == '@' => false,
        (Some('.'), Some(c)) => !c.is_alphanumeric(),
        _ => true,
    }
}

/// What follows the keyname in a claiming post: `alice@bitcoin is my keyname.`
pub const POST_SUFFIX: &str = " is my keyname";

/// The post that claims `keyname`, e.g. `alice@bitcoin is my keyname.`
pub fn post_text(keyname: &Keyname) -> String {
    format!("{}{}.", keyname.as_str(), POST_SUFFIX)
}

/// Whether a post claims `keyname`: it starts with `<keyname> is my keyname`
/// (case-insensitive, leading whitespace ignored), ending at a word boundary.
/// The final period is optional and anything may follow, such as a link.
pub fn post_claims(text: &str, keyname: &Keyname) -> bool {
    let t = text.trim_start().to_lowercase();
    let want = format!("{}{}", keyname.as_str(), POST_SUFFIX);
    t.strip_prefix(&want).is_some_and(|rest| {
        !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_' || c == '-' || c == '@')
    })
}

/// Whether a profile field points at `keyname`: in its text or in one of its
/// link targets.
pub fn profile_mentions(text: &str, links: &[String], keyname: &Keyname) -> bool {
    text_mentions(text, keyname) || links.iter().any(|l| text_mentions(l, keyname))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Keyname {
        Keyname::parse(s).unwrap()
    }

    #[test]
    fn text_matches_with_boundaries() {
        let alice = h("alice@bitcoin");
        for t in [
            "alice@bitcoin",
            "⚡ alice@bitcoin · builder",
            "ALICE@BITCOIN",
            "find me: alice@bitcoin.",
            "(alice@bitcoin)",
            "@alice@bitcoin",
            "x alice@bitcoin\nnext line",
        ] {
            assert!(text_mentions(t, &alice), "{t:?} should match");
        }
    }

    #[test]
    fn text_rejects_lookalikes() {
        let alice = h("alice@bitcoin");
        for t in [
            "alice@bitcoin.com",
            "xalice@bitcoin",
            "pay.alice@bitcoin",
            "alice@bitcoins",
            "alice@bitcoin-dev",
            "alice@bitcoin@other",
            "alice_x@bitcoin",
            "alice @bitcoin",
            "",
        ] {
            assert!(!text_mentions(t, &alice), "{t:?} should not match");
        }
    }

    #[test]
    fn links() {
        let alice = h("alice@bitcoin");
        for t in [
            "https://nacho.io/alice@bitcoin",
            "nacho.io/alice@bitcoin",
            "https://www.nacho.io/Alice%40Bitcoin",
            "https://example.com/u/alice@bitcoin/",
            "site: nacho.io/alice@bitcoin.",
            // Odd, but written by the profile's owner.
            "mailto:alice@bitcoin",
            "https://nacho.io/?h=alice@bitcoin",
        ] {
            assert!(text_mentions(t, &alice), "{t:?} should match");
        }
        for t in [
            "https://nacho.io/alice@bitcoin.com",
            "https://alice@bitcoin.com/",
            "https://nacho.io/xalice@bitcoin",
            "https://nacho.io/pay.alice@bitcoin",
        ] {
            assert!(!text_mentions(t, &alice), "{t:?} should not match");
        }
    }

    #[test]
    fn posts_need_the_sentence() {
        let alice = h("alice@bitcoin");
        for t in [
            "alice@bitcoin is my keyname.",
            "alice@bitcoin is my keyname",
            "alice@bitcoin is my keyname. nacho.io/alice@bitcoin",
            "  Alice@Bitcoin is my Keyname!",
            "alice@bitcoin is my keyname https://t.co/x",
            "alice@bitcoin is my keyname.\nmore text",
        ] {
            assert!(post_claims(t, &alice), "{t:?} should claim");
        }
        for t in [
            "alice@bitcoin is an idiot",
            "big fan of alice@bitcoin",
            "@bob alice@bitcoin is my keyname.",
            "lol \"alice@bitcoin is my keyname.\"",
            "nacho.io/alice@bitcoin is my keyname.",
            "alice@bitcoin.com is my keyname.",
            "alice@bitcoins is my keyname.",
            "alice@bitcoin is my keynames",
            "alice@bitcoin is my keyname-ish",
            "Verifying myself: I am alice@bitcoin",
        ] {
            assert!(!post_claims(t, &alice), "{t:?} should not claim");
        }
        assert_eq!(post_text(&alice), "alice@bitcoin is my keyname.");
        assert!(post_claims(&post_text(&alice), &alice));
    }

    #[test]
    fn profile_fields() {
        let alice = h("alice@bitcoin");
        assert!(profile_mentions("Engineer at alice@bitcoin", &[], &alice));
        assert!(profile_mentions(
            "site",
            &["https://nacho.io/alice@bitcoin".into()],
            &alice
        ));
        assert!(!profile_mentions("alice@bitcoin.com", &[], &alice));
    }
}

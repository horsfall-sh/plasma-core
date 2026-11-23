// SPDX-License-Identifier: AGPL-3.0-only

//! Topic routing keys and AMQP-style patterns (protocol §12.1).

const MAX_WORDS: usize = 8;
const MAX_WORD: usize = 32;
const MAX_KEY: usize = 128;

fn valid_word(w: &str) -> bool {
    !w.is_empty()
        && w.len() <= MAX_WORD
        && w.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A routing key: 1..8 words of `[a-z0-9_-]{1,32}`, ≤ 128 bytes.
pub fn valid_key(k: &str) -> bool {
    let words: Vec<&str> = k.split('.').collect();
    k.len() <= MAX_KEY && (1..=MAX_WORDS).contains(&words.len()) && words.iter().all(|w| valid_word(w))
}

/// A pattern: like a key, where a word may also be `*` or `#`.
pub fn valid_pattern(p: &str) -> bool {
    let words: Vec<&str> = p.split('.').collect();
    p.len() <= MAX_KEY
        && (1..=MAX_WORDS).contains(&words.len())
        && words.iter().all(|w| *w == "*" || *w == "#" || valid_word(w))
}

/// AMQP 0-9-1 topic matching: `*` = exactly one word, `#` = zero or more words.
pub fn matches(pattern: &str, key: &str) -> bool {
    fn go(p: &[&str], k: &[&str]) -> bool {
        match p.split_first() {
            None => k.is_empty(),
            Some((&"#", rest)) => (0..=k.len()).any(|i| go(rest, &k[i..])),
            Some((&"*", rest)) => !k.is_empty() && go(rest, &k[1..]),
            Some((w, rest)) => k.first() == Some(w) && go(rest, &k[1..]),
        }
    }
    let p: Vec<&str> = pattern.split('.').collect();
    let k: Vec<&str> = key.split('.').collect();
    go(&p, &k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normative_cases_from_the_spec() {
        for (p, k) in [
            ("a.*.c", "a.b.c"),
            ("a.#", "a"),
            ("a.#", "a.b"),
            ("a.#", "a.b.c"),
            ("#", "x.y"),
            ("#.c", "c"),
            ("#.c", "a.c"),
            ("#.c", "a.b.c"),
            ("*.*", "a.b"),
        ] {
            assert!(matches(p, k), "{p} should match {k}");
        }
        for (p, k) in [
            ("a.*.c", "a.c"),
            ("a.*.c", "a.b.d.c"),
            ("a.#", "b.a"),
            ("#.c", "a.c.d"),
            ("*.*", "a"),
            ("*.*", "a.b.c"),
        ] {
            assert!(!matches(p, k), "{p} should not match {k}");
        }
    }

    #[test]
    fn grammar() {
        assert!(valid_key("release.display.applied") && valid_key("a"));
        assert!(!valid_key("Release.x") && !valid_key("a..b") && !valid_key("") && !valid_key(&"w.".repeat(8)));
        assert!(valid_pattern("release.*.applied") && valid_pattern("#"));
        assert!(!valid_pattern("re*lease") && !valid_pattern("a.**"));
    }
}

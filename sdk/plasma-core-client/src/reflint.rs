//! A-243 P0b: the content check on a `ref` entry (Hand's drift.py lint, ported by hand).
//!
//! `bus_send` and `bus_reply` refuse any ref key or value that is not printable, or that
//! looks like a secret (SECRET_RE) or like market or account text (MARKET_RE). The patterns
//! are the Python ones, case-insensitive; they are matched by hand here so the sidecar takes
//! no new dependency (a `regex` crate in a signer is a supply-chain change of its own).
//!
//!   SECRET: `sk-ant-[\w-]+`, `ghp_[A-Za-z0-9]+`, `github_pat_\w+`, `xox[bp]-[A-Za-z0-9-]+`
//!   MARKET: `\$[A-Z]{1,5}\b`, `\b[A-Z]{2,5}\s+\d+(\.\d+)?\s*(calls?|puts?|shares?)\b`,
//!           `\bPA[A-Z0-9]{8,}\b`, `\b(acct|account)\s*(no|number|id|#)?\W{0,3}\d{4,}`, `\b\d{9,}\b`

/// Why a ref string was refused. The text never repeats the string itself.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    NotPrintable,
    SecretShaped,
    MarketShaped,
}

impl Refused {
    pub fn why(&self) -> &'static str {
        match self {
            Refused::NotPrintable => "not printable",
            Refused::SecretShaped => "secret-shaped",
            Refused::MarketShaped => "ticker- or account-shaped",
        }
    }
}

/// A-243 P0b follow-up: the entry as the drift lint sees it, key and value joined by a space
/// as well as each alone, so `acct` + `12345` is refused though neither half is.
pub fn check_pair(k: &str, v: &str) -> Result<(), Refused> {
    check(k)?;
    check(v)?;
    check(&format!("{k} {v}"))
}

/// Not printable, in the sense of Python's `str.isprintable`: control, format (zero-width,
/// bidi, soft hyphen, BOM, tags), private-use and any whitespace other than the plain space;
/// and, beyond Python's rule, the variation selectors and the other marks that show nothing
/// (A-318 finding 29).
fn unprintable(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{e000}'..='\u{f8ff}' | '\u{feff}' | '\u{fff0}'..='\u{fffb}' | '\u{17b4}' | '\u{17b5}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{e0000}'..='\u{e0fff}' | '\u{f0000}'..='\u{10ffff}')
}

pub fn check(s: &str) -> Result<(), Refused> {
    if s.chars().any(unprintable) {
        return Err(Refused::NotPrintable);
    }
    let c: Vec<char> = s.chars().map(|c| c.to_ascii_lowercase()).collect();
    if secret(&c) {
        return Err(Refused::SecretShaped);
    }
    if market(&c) {
        return Err(Refused::MarketShaped);
    }
    Ok(())
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `\b` at index `i` (between `c[i-1]` and `c[i]`).
fn boundary(c: &[char], i: usize) -> bool {
    let before = i > 0 && word(c[i - 1]);
    let after = i < c.len() && word(c[i]);
    before != after
}

fn starts(c: &[char], i: usize, lit: &str) -> bool {
    let n = lit.chars().count();
    c.len() >= i + n && c[i..i + n].iter().copied().eq(lit.chars())
}

/// Length of the run at `i` whose chars satisfy `f`.
fn run(c: &[char], i: usize, f: impl Fn(char) -> bool) -> usize {
    c[i.min(c.len())..].iter().take_while(|&&x| f(x)).count()
}

fn alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn secret(c: &[char]) -> bool {
    (0..c.len()).any(|i| {
        (starts(c, i, "sk-ant-") && run(c, i + 7, |x| alnum(x) || x == '_' || x == '-') > 0)
            || (starts(c, i, "ghp_") && run(c, i + 4, alnum) > 0)
            || (starts(c, i, "github_pat_") && run(c, i + 11, |x| alnum(x) || x == '_') > 0)
            || ((starts(c, i, "xoxb-") || starts(c, i, "xoxp-")) && run(c, i + 5, |x| alnum(x) || x == '-') > 0)
    })
}

fn market(c: &[char]) -> bool {
    (0..c.len()).any(|i| dollar(c, i) || call_put(c, i) || broker_id(c, i) || acct(c, i) || long_number(c, i))
}

/// `\$[A-Z]{1,5}\b`
fn dollar(c: &[char], i: usize) -> bool {
    if c[i] != '$' {
        return false;
    }
    let n = run(c, i + 1, |x| x.is_ascii_alphabetic());
    (1..=5).contains(&n) && boundary(c, i + 1 + n)
}

/// `\b[A-Z]{2,5}\s+\d+(\.\d+)?\s*(calls?|puts?|shares?)\b`
fn call_put(c: &[char], i: usize) -> bool {
    if !boundary(c, i) {
        return false;
    }
    let n = run(c, i, |x| x.is_ascii_alphabetic());
    if !(2..=5).contains(&n) {
        return false;
    }
    let mut j = i + n;
    let ws = run(c, j, char::is_whitespace);
    if ws == 0 {
        return false;
    }
    j += ws;
    let d = run(c, j, |x| x.is_ascii_digit());
    if d == 0 {
        return false;
    }
    j += d;
    if j < c.len() && c[j] == '.' {
        let f = run(c, j + 1, |x| x.is_ascii_digit());
        if f > 0 {
            j += 1 + f;
        }
    }
    j += run(c, j, char::is_whitespace);
    ["calls", "call", "puts", "put", "shares", "share"]
        .iter()
        .any(|w| starts(c, j, w) && boundary(c, j + w.len()))
}

/// `\bPA[A-Z0-9]{8,}\b`
fn broker_id(c: &[char], i: usize) -> bool {
    if !boundary(c, i) || !starts(c, i, "pa") {
        return false;
    }
    let n = run(c, i + 2, alnum);
    n >= 8 && boundary(c, i + 2 + n)
}

/// `\b(acct|account)\s*(no|number|id|#)?\W{0,3}\d{4,}`
fn acct(c: &[char], i: usize) -> bool {
    if !boundary(c, i) {
        return false;
    }
    for w in ["acct", "account"] {
        if !starts(c, i, w) {
            continue;
        }
        let after = i + w.len();
        let spaces = run(c, after, char::is_whitespace);
        for s in 0..=spaces {
            let p = after + s;
            for g in ["", "no", "number", "id", "#"] {
                if !starts(c, p, g) {
                    continue;
                }
                let q = p + g.chars().count();
                for k in 0..=3 {
                    if k > 0 && (q + k > c.len() || word(c[q + k - 1])) {
                        break;
                    }
                    if run(c, q + k, |x| x.is_ascii_digit()) >= 4 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// `\b\d{9,}\b`
fn long_number(c: &[char], i: usize) -> bool {
    if !boundary(c, i) || !c[i].is_ascii_digit() {
        return false;
    }
    let n = run(c, i, |x| x.is_ascii_digit());
    n >= 9 && boundary(c, i + n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_shaped_entry_is_refused() {
        for s in [
            "sk-ant-abc123",
            "x ghp_Abc9",
            "github_pat_11AA_bb",
            "xoxb-12-ab",
            "SK-ANT-XYZ",
        ] {
            assert_eq!(check(s), Err(Refused::SecretShaped), "{s}");
        }
    }

    #[test]
    fn a_ticker_or_account_shaped_entry_is_refused() {
        for s in [
            "$ABC",
            "ABC 100 calls",
            "ab 2.5 puts",
            "XYZ 10shares",
            "PA3ABCDEFGH",
            "acct 12345",
            "account no. 98765",
            "id 123456789",
        ] {
            assert_eq!(check(s), Err(Refused::MarketShaped), "{s}");
        }
    }

    #[test]
    fn ordinary_refs_pass_and_control_text_does_not() {
        for s in [
            "T-7",
            "a243-p0b-ref-goldcloaks",
            "6fad34b1e29ec6a0eba3a04bc9f63a1ba905f3d4",
            "rv-ravens-399f76a5",
            "review",
            "$",
            "$ABCDEFG",
            "acct",
            "12345678",
        ] {
            assert_eq!(check(s), Ok(()), "{s}");
        }
        assert_eq!(check("a\nb"), Err(Refused::NotPrintable));
    }

    #[test]
    fn zero_width_bidi_and_odd_space_are_not_printable() {
        for s in [
            "a\u{200b}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "\u{feff}T-7",
            "a\u{a0}b",
            "a\u{ad}b",
            "a\u{e0041}b",
            "a\u{34f}b",
            "a\u{115f}b",
            "a\u{1160}b",
            "a\u{3164}b",
            "a\u{ffa0}b",
            "a\u{fe0f}b",
            "a\u{e0100}b",
            "a\u{17b4}b",
            "a\u{2065}b",
            "a\u{fff0}b",
            "a\u{1bca0}b",
            "a\u{1d173}b",
            "a\u{e0080}b",
            "a\u{e0fff}b",
        ] {
            assert_eq!(check(s), Err(Refused::NotPrintable), "{s:?}");
        }
        assert_eq!(check("T 7 é"), Ok(()));
    }

    #[test]
    fn a_pair_is_refused_when_only_key_and_value_together_look_like_an_account() {
        assert_eq!(check("acct"), Ok(()));
        assert_eq!(check("12345"), Ok(()));
        assert_eq!(check_pair("acct", "12345"), Err(Refused::MarketShaped));
        assert_eq!(check_pair("task", "T-7"), Ok(()));
    }
}

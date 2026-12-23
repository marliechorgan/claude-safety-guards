//! Python's `re` on top of fancy-regex, with a limit on backtracking. Patterns are written as the Python has them
//! and translated here: \s takes U+001C..U+001F too, and a closing $ also matches before a last newline.

use fancy_regex::{Captures, Match, Regex, RegexBuilder};

/// A limit was reached or the engine failed: the command is refused.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Give;

pub fn build(pattern: &str) -> Regex {
    // The patterns are constants; one that does not build panics, and a panic refuses the call.
    RegexBuilder::new(pattern).backtrack_limit(20_000_000).build().expect("a built-in pattern")
}

/// A pattern written as the Python has it: \s takes U+001C..U+001F too, and $ also matches before a last newline.
pub fn python(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut in_class = false;
    let mut it = pattern.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some('s') => out.push_str(if in_class { r"\s\x1c-\x1f" } else { r"[\s\x1c-\x1f]" }),
                Some('S') if !in_class => out.push_str(r"[^\s\x1c-\x1f]"),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            },
            '$' if !in_class => out.push_str(r"(?=\n?\z)"),
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                if it.peek() == Some(&'^') {
                    out.push('^');
                    it.next();
                }
                // a ] that comes first is a plain character
                if it.peek() == Some(&']') {
                    out.push_str(r"\]");
                    it.next();
                }
            }
            '[' => out.push_str(r"\["),
            ']' => {
                in_class = false;
                out.push(']');
            }
            c => out.push(c),
        }
    }
    out
}

/// A lazily compiled pattern written as the Python has it, which reads any text as Python does.
macro_rules! pyre {
    ($name:ident, $pat:expr) => {
        static $name: crate::re::Exact = crate::re::Exact::new($pat);
    };
    (pub $name:ident, $pat:expr) => {
        pub(crate) static $name: crate::re::Exact = crate::re::Exact::new($pat);
    };
}
pub(crate) use pyre;

/// A pattern that reads any text exactly as Python's re does on str: also \w, \W, \b and \Z. Python's \w is letters, numbers and _;
/// the regex crate's takes in combining marks too, so a mark put before a name would hide the start of a word.
pub struct Exact {
    pattern: &'static str,
    ascii: std::sync::OnceLock<Regex>,
    any: std::sync::OnceLock<Regex>,
}

impl Exact {
    pub const fn new(pattern: &'static str) -> Exact {
        Exact { pattern, ascii: std::sync::OnceLock::new(), any: std::sync::OnceLock::new() }
    }

    /// The pattern compiled for this text. On ASCII text the crate's own \w and \b are the same thing, and faster.
    pub fn on(&self, text: &str) -> &Regex {
        if text.is_ascii() {
            self.ascii.get_or_init(|| build(&as_python(self.pattern, false)))
        } else {
            self.any.get_or_init(|| build(&as_python(self.pattern, true)))
        }
    }

    pub fn has(&self, text: &str) -> Result<bool, Give> {
        has(self.on(text), text)
    }

    pub fn caps<'t>(&self, text: &'t str) -> Result<Option<Captures<'t, str>>, Give> {
        caps(self.on(text), text, 0)
    }

    pub fn all<'t>(&'t self, text: &'t str) -> Result<Vec<Match<'t>>, Give> {
        all(self.on(text), text)
    }

    pub fn all_caps<'t>(&'t self, text: &'t str) -> Result<Vec<Captures<'t, str>>, Give> {
        all_caps(self.on(text), text)
    }

    pub fn sub(&self, text: &str, f: impl FnMut(&Captures<str>) -> String) -> Result<String, Give> {
        sub(self.on(text), text, f)
    }

    pub fn split<'t>(&self, text: &'t str) -> Result<Vec<&'t str>, Give> {
        split(self.on(text), text)
    }
}

/// python(), with \Z as the very end and, for text that is not ASCII, Python's own \w, \W and \b. They stand outside (?i), which would
/// take in U+0345, a mark that folds to a letter; so a class that holds \w can hold no letters of its own.
pub fn as_python(pattern: &str, words: bool) -> String {
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut in_class = false;
    // where the class began, once a \w was seen in it
    let (mut begun, mut wordy) = (0, false);
    // Without regard to case, Python also takes a dotted capital I and a dotless small one for an i
    let dotted = words && pattern.contains("(?i");
    let mut it = pattern.chars();
    while let Some(c) = it.next() {
        if dotted && !in_class && c == '(' && it.clone().next() == Some('?') {
            out.push(c);
            for n in it.by_ref() {
                out.push(n);
                if "):=!>".contains(n) {
                    break;
                }
            }
            continue;
        }
        if dotted && !in_class && (c == 'i' || c == 'I') {
            out.push_str("[i\u{130}\u{131}]");
            continue;
        }
        if dotted && !in_class && c == '[' {
            let rest = it.as_str();
            let class = &rest[..rest.find(']').unwrap_or(rest.len())];
            if class.contains("a-z") || class.contains("A-Z") || class.contains(['i', 'I']) {
                (in_class, begun, wordy) = (true, out.len(), false);
                out.push('[');
                if class.starts_with('^') {
                    it.next();
                    out.push('^');
                }
                out.push_str("\u{130}\u{131}");
                continue;
            }
        }
        if c == '\\' {
            match it.next() {
                Some('Z') => out.push_str(r"\z"),
                Some('w') if words && in_class => {
                    wordy = true;
                    out.push_str(r"\p{L}\p{N}_");
                }
                Some('w') if words => out.push_str(r"(?-i:[\p{L}\p{N}_])"),
                Some('W') if words && !in_class => out.push_str(r"(?-i:[^\p{L}\p{N}_])"),
                Some('b') if words && !in_class => {
                    out.push_str(r"(?-i:(?<![\p{L}\p{N}_])(?=[\p{L}\p{N}_])|(?<=[\p{L}\p{N}_])(?![\p{L}\p{N}_]))");
                }
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            }
            continue;
        }
        if c == '[' && !in_class {
            (in_class, begun, wordy) = (true, out.len(), false);
        }
        out.push(c);
        if c == ']' && in_class {
            in_class = false;
            if wordy {
                out.insert_str(begun, "(?-i:");
                out.push(')');
            }
        }
    }
    python(&out)
}

/// A lazily compiled pattern that reads any text as Python does.
macro_rules! exact {
    ($name:ident, $pat:expr) => {
        static $name: crate::re::Exact = crate::re::Exact::new($pat);
    };
    (pub $name:ident, $pat:expr) => {
        pub(crate) static $name: crate::re::Exact = crate::re::Exact::new($pat);
    };
}
pub(crate) use exact;

/// A lazily compiled, shared pattern.
macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: crate::re::Exact = crate::re::Exact::new($pat);
    };
    (pub $name:ident, $pat:expr) => {
        pub(crate) static $name: crate::re::Exact = crate::re::Exact::new($pat);
    };
}
pub(crate) use re;

/// A pattern to use on one text: itself, or the reading of it that this text needs.
pub trait Pat {
    fn on(&self, text: &str) -> &Regex;
}
impl Pat for Regex {
    fn on(&self, _text: &str) -> &Regex {
        self
    }
}
impl Pat for std::sync::LazyLock<Regex> {
    fn on(&self, _text: &str) -> &Regex {
        self
    }
}
impl Pat for Exact {
    fn on(&self, text: &str) -> &Regex {
        Exact::on(self, text)
    }
}

pub fn search<'t>(re: &(impl Pat + ?Sized), text: &'t str, pos: usize) -> Result<Option<Match<'t>>, Give> {
    if pos > text.len() {
        return Ok(None);
    }
    re.on(text).find_from_pos(text, pos).map_err(|_| Give)
}

pub fn caps<'t>(re: &(impl Pat + ?Sized), text: &'t str, pos: usize) -> Result<Option<Captures<'t, str>>, Give> {
    if pos > text.len() {
        return Ok(None);
    }
    re.on(text).captures_from_pos(text, pos).map_err(|_| Give)
}

pub fn has(re: &(impl Pat + ?Sized), text: &str) -> Result<bool, Give> {
    re.on(text).is_match(text).map_err(|_| Give)
}

pub fn all<'t>(re: &'t (impl Pat + ?Sized), text: &'t str) -> Result<Vec<Match<'t>>, Give> {
    re.on(text).find_iter(text).map(|m| m.map_err(|_| Give)).collect()
}

pub fn all_caps<'t>(re: &'t (impl Pat + ?Sized), text: &'t str) -> Result<Vec<Captures<'t, str>>, Give> {
    re.on(text).captures_iter(text).map(|m| m.map_err(|_| Give)).collect()
}

/// re.sub with a function.
pub fn sub(re: &(impl Pat + ?Sized), text: &str, mut f: impl FnMut(&Captures<str>) -> String) -> Result<String, Give> {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for c in all_caps(re, text)? {
        let m = c.get(0).ok_or(Give)?;
        out.push_str(&text[last..m.start()]);
        out.push_str(&f(&c));
        last = m.end();
    }
    out.push_str(&text[last..]);
    Ok(out)
}

/// re.split for a pattern without groups.
pub fn split<'t>(re: &(impl Pat + ?Sized), text: &'t str) -> Result<Vec<&'t str>, Give> {
    let mut out = Vec::new();
    let mut last = 0;
    for m in re.on(text).find_iter(text) {
        let m = m.map_err(|_| Give)?;
        out.push(&text[last..m.start()]);
        last = m.end();
    }
    out.push(&text[last..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dotted_i_counts_as_an_i_where_case_does_not() {
        let e = Exact::new(r"(?i)^(?P<in>timeout|[a-z]+x|[^i]y)\Z");
        for (text, want) in [("t\u{130}meout", true), ("TIMEOUT", true), ("\u{131}x", true), ("\u{130}y", false), ("\u{e9}y", true), ("t\u{e9}meout", false)] {
            assert_eq!(has(&e, text), Ok(want), "{text}");
        }
        assert_eq!(has(&Exact::new("^timeout"), "t\u{130}meout"), Ok(false));
    }

    #[test]
    fn a_mark_is_no_word_character() {
        let e = Exact::new(r"\brename\(");
        assert_eq!(has(&e, "\u{301}rename("), Ok(true));
        assert_eq!(has(&e, "\u{e9}rename("), Ok(false));
    }
}

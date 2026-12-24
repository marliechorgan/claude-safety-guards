//! The pieces of Python the guards lean on, with Python's own behaviour.

pub type C = [char];

pub fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

pub fn st(s: &C) -> String {
    s.iter().collect()
}

/// s[i] or NUL past the end (NUL matches none of the characters looked for).
pub fn at(s: &C, i: usize) -> char {
    s.get(i).copied().unwrap_or('\0')
}

/// s[a:b] with Python's forgiving bounds.
pub fn sl(s: &C, a: usize, b: usize) -> &C {
    let a = a.min(s.len());
    let b = b.min(s.len()).max(a);
    &s[a..b]
}

pub fn find(s: &C, c: char, from: usize) -> Option<usize> {
    if from >= s.len() {
        return None;
    }
    s[from..].iter().position(|&x| x == c).map(|p| p + from)
}

pub fn starts(s: &C, i: usize, lit: &str) -> bool {
    let mut j = i;
    for c in lit.chars() {
        if j >= s.len() || s[j] != c {
            return false;
        }
        j += 1;
    }
    true
}

pub fn find_str(s: &C, lit: &str, from: usize) -> Option<usize> {
    let l: Vec<char> = lit.chars().collect();
    if l.is_empty() {
        return if from <= s.len() { Some(from) } else { None };
    }
    if from + l.len() > s.len() {
        return None;
    }
    (from..=s.len() - l.len()).find(|&i| s[i..i + l.len()] == l[..])
}

/// Python's str.isspace: Unicode White_Space and the four separators U+001C..U+001F.
pub fn isspace(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn strip(s: &str) -> &str {
    s.trim_matches(isspace)
}

/// Python's str.split() with no argument.
pub fn split_ws(s: &str) -> Vec<String> {
    s.split(isspace).filter(|x| !x.is_empty()).map(String::from).collect()
}

/// str.splitlines()
pub fn splitlines(s: &str) -> Vec<&str> {
    let ends = |c: char| matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
    let (mut out, mut rest) = (Vec::new(), s);
    while !rest.is_empty() {
        let k = rest.find(ends).unwrap_or(rest.len());
        out.push(&rest[..k]);
        let end = rest[k..].chars().next().map_or(0, char::len_utf8);
        rest = if rest[k..].starts_with("\r\n") { &rest[k + 2..] } else { &rest[k + end..] };
    }
    out
}

/// \w of Python's re on str.
pub fn isword(c: char) -> bool {
    crate::reader::word_char(c)
}

/// str.isalnum, one character
pub fn isalnum(c: char) -> bool {
    c != '_' && isword(c)
}

/// str.isalpha, one character
pub fn isalpha(c: char) -> bool {
    isalnum(c) && !c.is_numeric()
}

/// Where the digits 0 to 9 of each script but ASCII begin (Unicode 16).
const ZEROS: [u32; 75] = [
    0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xde6, 0xe50, 0xed0, 0xf20, 0x1040, 0x1090, 0x17e0,
    0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10,
    0x104a0, 0x10d30, 0x10d40, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0, 0x11650, 0x116c0, 0x116d0, 0x116da, 0x11730,
    0x118e0, 0x11950, 0x11bf0, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16130, 0x16a60, 0x16ac0, 0x16b50, 0x16d70, 0x1ccf0, 0x1d7ce, 0x1d7d8,
    0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e5f1, 0x1e950, 0x1fbf0,
];

/// Characters that str.isdigit takes besides those: circled, raised and lowered ones.
const OTHER_DIGITS: [(u32, u32); 20] = [
    (0xb2, 0xb3), (0xb9, 0xb9), (0x1369, 0x1371), (0x19da, 0x19da), (0x2070, 0x2070), (0x2074, 0x2079), (0x2080, 0x2089), (0x2460, 0x2468),
    (0x2474, 0x247c), (0x2488, 0x2490), (0x24ea, 0x24ea), (0x24f5, 0x24fd), (0x24ff, 0x24ff), (0x2776, 0x277e), (0x2780, 0x2788), (0x278a,
    0x2792), (0x10a40, 0x10a43), (0x10e60, 0x10e68), (0x11052, 0x1105a), (0x1f100, 0x1f10a),
];

/// The value of a decimal digit: \d of Python's re, str.isdecimal and what int() reads
pub fn decimal(c: char) -> Option<u32> {
    if c.is_ascii() {
        return c.to_digit(10);
    }
    let c = c as u32;
    let k = ZEROS.partition_point(|z| *z <= c).checked_sub(1)?;
    Some(c - ZEROS[k]).filter(|v| *v < 10)
}

/// The decimal digits of every script written as 0 to 9, as int() reads them; anything else stays.
pub fn plain_digits(s: &str) -> String {
    s.chars().map(|c| decimal(c).and_then(|d| char::from_digit(d, 10)).unwrap_or(c)).collect()
}

/// str.isdigit, one character
pub fn isdigit(c: char) -> bool {
    decimal(c).is_some() || OTHER_DIGITS.iter().any(|(a, b)| (*a..=*b).contains(&(c as u32)))
}

/// os.path.basename
pub fn basename(s: &str) -> &str {
    match s.rfind('/') {
        Some(k) => &s[k + 1..],
        None => s,
    }
}

/// posixpath.normpath
pub fn normpath(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let lead = if p.starts_with("//") && !p.starts_with("///") {
        2
    } else if p.starts_with('/') {
        1
    } else {
        0
    };
    let mut out: Vec<&str> = Vec::new();
    for comp in p.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (lead == 0 && out.is_empty()) || out.last() == Some(&"..") {
            out.push(comp);
        } else if !out.is_empty() {
            out.pop();
        }
    }
    let r = format!("{}{}", "/".repeat(lead), out.join("/"));
    if r.is_empty() {
        ".".into()
    } else {
        r
    }
}

/// shlex.quote
pub fn quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || b"%+,-./:=@_".contains(&b)) {
        return s.into();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ValueError;

/// shlex.shlex(text, posix=True) with whitespace_split and no comments. `punct` is punctuation_chars=True.
pub struct Shlex<'a> {
    s: &'a C,
    i: usize,
    state: char, // ' ', 'a', 'c', a quote, a backslash, or NUL for "past the end"
    pushback: Vec<char>,
    punct: bool,
}

const PUNCT: &str = "();<>|&";

impl<'a> Shlex<'a> {
    pub fn new(s: &'a C, punct: bool) -> Self {
        Shlex { s, i: 0, state: ' ', pushback: Vec::new(), punct }
    }

    fn is_word(&self, c: char) -> bool {
        const LATIN: &str = "ßàáâãäåæçèéêëìíîïðñòóôõöøùúûüýþÿÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖØÙÚÛÜÝÞ";
        c.is_ascii_alphanumeric() || c == '_' || (self.punct && "~-./*?=".contains(c)) || LATIN.contains(c)
    }

    fn is_punct(&self, c: char) -> bool {
        self.punct && PUNCT.contains(c)
    }

    /// The next token, None at the end.
    pub fn token(&mut self) -> Result<Option<String>, ValueError> {
        let mut quoted = false;
        let mut escapedstate = ' ';
        let mut token = String::new();
        loop {
            let next: Option<char> = if self.punct && !self.pushback.is_empty() {
                self.pushback.pop()
            } else {
                let c = self.s.get(self.i).copied();
                if c.is_some() {
                    self.i += 1;
                }
                c
            };
            let ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
            match self.state {
                '\0' => {
                    token.clear();
                    break;
                }
                ' ' => {
                    let Some(c) = next else {
                        self.state = '\0';
                        break;
                    };
                    if ws(c) {
                        if !token.is_empty() || quoted {
                            break;
                        }
                    } else if c == '\\' {
                        escapedstate = 'a';
                        self.state = c;
                    } else if self.is_word(c) {
                        token = c.into();
                        self.state = 'a';
                    } else if self.is_punct(c) {
                        token = c.into();
                        self.state = 'c';
                    } else if c == '\'' || c == '"' {
                        self.state = c;
                    } else {
                        token = c.into();
                        self.state = 'a';
                    }
                }
                '\'' | '"' => {
                    quoted = true;
                    let Some(c) = next else {
                        return Err(ValueError);
                    };
                    if c == self.state {
                        self.state = 'a';
                    } else if c == '\\' && self.state == '"' {
                        escapedstate = self.state;
                        self.state = c;
                    } else {
                        token.push(c);
                    }
                }
                '\\' => {
                    let Some(c) = next else {
                        return Err(ValueError);
                    };
                    if (escapedstate == '\'' || escapedstate == '"') && c != self.state && c != escapedstate {
                        token.push(self.state);
                    }
                    token.push(c);
                    self.state = escapedstate;
                }
                _ => {
                    // 'a' or 'c'
                    let Some(c) = next else {
                        self.state = '\0';
                        break;
                    };
                    if ws(c) {
                        self.state = ' ';
                        if !token.is_empty() || quoted {
                            break;
                        }
                    } else if self.state == 'c' {
                        if self.is_punct(c) {
                            token.push(c);
                        } else {
                            self.pushback.push(c);
                            self.state = ' ';
                            break;
                        }
                    } else if c == '\'' || c == '"' {
                        self.state = c;
                    } else if c == '\\' {
                        escapedstate = 'a';
                        self.state = c;
                    } else if !self.is_punct(c) {
                        token.push(c);
                    } else {
                        self.pushback.push(c);
                        self.state = ' ';
                        if !token.is_empty() || quoted {
                            break;
                        }
                    }
                }
            }
        }
        if !quoted && token.is_empty() {
            return Ok(None);
        }
        Ok(Some(token))
    }
}

/// shlex.split(s)
pub fn split(s: &str) -> Result<Vec<String>, ValueError> {
    let c = chars(s);
    let mut lex = Shlex::new(&c, false);
    let mut out = Vec::new();
    while let Some(t) = lex.token()? {
        out.push(t);
    }
    Ok(out)
}

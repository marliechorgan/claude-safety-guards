//! The perl timeout idiom; the same text is in every Bash guard and in lib/unmask.py.

const SH_CHARS: &str = " \t\n\r\x0c\x0b;&|<>()$`\\\"'*?[]{}~#=%!^";

fn word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// True when text holds PERL followed by a digit, a capital letter or _.
pub fn env_named(text: &str) -> bool {
    text.match_indices("PERL").any(|(i, _)| {
        text.as_bytes().get(i + 4).is_some_and(|&b| b.is_ascii_digit() || b.is_ascii_uppercase() || b == b'_')
    })
}

fn code_tokens(code: &str) -> Option<Vec<String>> {
    let s: Vec<char> = code.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if " \t\n\r\x0c".contains(c) {
            i += 1;
        } else if ";(){}[]".contains(c) {
            toks.push(c.to_string());
            i += 1;
        } else if word_char(c) || c == '$' || c == '@' {
            let mut j = i + 1;
            while j < s.len() && word_char(s[j]) {
                j += 1;
            }
            if j == i + 1 && (c == '$' || c == '@') {
                return None;
            }
            toks.push(s[i..j].iter().collect());
            i = j;
        } else {
            return None;
        }
        if toks.len() > 16 {
            return None;
        }
    }
    Some(toks)
}

/// Some((true, rest)) for a safe switch word ending in e or E; Some((false, "")) for one without.
fn switch_word(w: &str) -> Option<(bool, String)> {
    let s: Vec<char> = w.chars().collect();
    if s.len() < 2 || s[0] != '-' {
        return None;
    }
    let mut i = 1;
    while i < s.len() {
        let c = s[i];
        i += 1;
        if c == 'e' || c == 'E' {
            return Some((true, s[i..].iter().collect()));
        }
        if c == 'l' || c == '0' {
            while i < s.len() && ('0'..='7').contains(&s[i]) {
                i += 1;
            }
        } else if c == 'C' {
            while i < s.len() && s[i].is_ascii_digit() {
                i += 1;
            }
            if i < s.len() && crate::pyutil::isalpha(s[i]) {
                return None;
            }
        } else if !"wWXTtU".contains(c) {
            return None;
        }
    }
    Some((false, String::new()))
}

/// (how many words are the idiom, whether the words after them go to sh -c as one text).
pub fn skip(words: &[String], perl_env: bool) -> Option<(usize, bool)> {
    if words.is_empty() || perl_env {
        return None;
    }
    let name = words[0].replace('\\', "/");
    let name = name.rsplit('/').next().unwrap_or("").to_lowercase();
    if name != "perl" && !(name.starts_with("perl5") && name.chars().skip(5).all(|c| c.is_ascii_digit() || c == '.')) {
        return None;
    }
    let mut i = 1;
    let mut code: Option<String> = None;
    while i < words.len() && code.is_none() {
        let (is_code, rest) = switch_word(&words[i])?;
        i += 1;
        if is_code {
            if !rest.is_empty() {
                code = Some(rest);
            } else if i < words.len() {
                code = Some(words[i].clone());
                i += 1;
            } else {
                return None;
            }
        }
    }
    let t = code_tokens(&code?)?;
    if t.is_empty() {
        return None;
    }
    let mut t: &[String] = &t;
    let mut shift = false;
    if t[0] == "alarm" {
        let arg;
        if t.get(1).is_some_and(|x| x == "(") && t.get(3).is_some_and(|x| x == ")") {
            arg = t[2].clone();
            t = &t[4..];
        } else if t.len() > 1 {
            arg = t[1].clone();
            t = &t[2..];
        } else {
            return None;
        }
        let numeric = !arg.is_empty() && arg.chars().all(|c| c.is_ascii_digit());
        if !(arg == "shift" || numeric) || t.first().map(String::as_str) != Some(";") {
            return None;
        }
        shift = arg == "shift";
        t = &t[1..];
    }
    if t.last().is_some_and(|x| x == ";") {
        t = &t[..t.len() - 1];
    }
    let j = t.join(" ");
    let via_shell = if j == "exec @ARGV" || j == "exec ( @ARGV )" {
        true
    } else if j == "exec { $ARGV [ 0 ] } @ARGV" {
        false
    } else {
        return None;
    };
    while i < words.len() && switch_word(&words[i]).is_some_and(|(c, _)| !c) {
        i += 1;
    }
    if i < words.len() && words[i] == "--" {
        i += 1;
    }
    if shift {
        i += 1;
    }
    if i >= words.len() || words[i].starts_with('-') {
        return None;
    }
    let lone = via_shell
        && words[i].chars().any(|c| SH_CHARS.contains(c))
        && words[i + 1..].iter().all(|w| w.contains('$') || w.contains('`'));
    Some((i, lone))
}

//! Scanning helpers, continuation lines, escapes and decoders (lib/unmask.py, first part).

use super::*;

pub(crate) fn skip_squote(ctx: &mut Ctx, s: &C, i: usize) -> R<usize> {
    let j = find(s, '\'', i).ok_or(E::Parse)?;
    ctx.scan(j - i + 1)?;
    Ok(j + 1)
}

pub(crate) fn skip_dq(ctx: &mut Ctx, s: &C, mut i: usize) -> R<usize> {
    let n = s.len();
    let start = i;
    ctx.enter()?;
    while i < n {
        let c = s[i];
        if c == '\\' {
            i += 2;
        } else if c == '"' {
            ctx.scan(i - start + 1)?;
            ctx.rec -= 1;
            return Ok(i + 1);
        } else if c == '$' && at(s, i + 1) == '(' {
            if starts(s, i, "$((") {
                i = find_arith_end(ctx, s, i + 3)? + 1;
            } else {
                i = find_close_paren(ctx, s, i + 2)? + 1;
            }
        } else if c == '$' && at(s, i + 1) == '{' {
            i = find_close_brace(ctx, s, i + 2)? + 1;
        } else if c == '`' {
            i = skip_backtick(ctx, s, i + 1)?;
        } else {
            i += 1;
        }
    }
    ctx.rec -= 1;
    Err(E::Parse)
}

pub(crate) fn skip_ansi(ctx: &mut Ctx, s: &C, mut i: usize) -> R<usize> {
    let n = s.len();
    let start = i;
    while i < n {
        let c = s[i];
        if c == '\\' {
            i += 2;
        } else if c == '\'' {
            ctx.scan(i - start + 1)?;
            return Ok(i + 1);
        } else {
            i += 1;
        }
    }
    Err(E::Parse)
}

pub(crate) fn skip_backtick(ctx: &mut Ctx, s: &C, mut i: usize) -> R<usize> {
    let n = s.len();
    let start = i;
    while i < n {
        let c = s[i];
        if c == '\\' {
            i += 2;
        } else if c == '`' {
            ctx.scan(i - start + 1)?;
            return Ok(i + 1);
        } else {
            i += 1;
        }
    }
    Err(E::Parse)
}

/// i is just after '('; returns the index of the matching ')'.
pub(crate) fn find_close_paren(ctx: &mut Ctx, s: &C, mut i: usize) -> R<usize> {
    let n = s.len();
    let mut depth = 1usize;
    let start = i;
    ctx.enter()?;
    let r = loop {
        if i >= n {
            break Err(E::Parse);
        }
        let c = s[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if c == '\'' {
            i = skip_squote(ctx, s, i + 1)?;
            continue;
        }
        if c == '"' {
            i = skip_dq(ctx, s, i + 1)?;
            continue;
        }
        if c == '`' {
            i = skip_backtick(ctx, s, i + 1)?;
            continue;
        }
        if c == '$' && at(s, i + 1) == '\'' {
            i = skip_ansi(ctx, s, i + 2)?;
            continue;
        }
        if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                ctx.scan(i - start + 1)?;
                break Ok(i);
            }
        }
        i += 1;
    };
    ctx.rec -= 1;
    r
}

/// i is just after '$(('; returns the index of the second ')' of the closing '))'.
pub(crate) fn find_arith_end(ctx: &mut Ctx, s: &C, i: usize) -> R<usize> {
    let j = find_close_paren(ctx, s, i)?;
    if (j >= 1 && s[j - 1] == ')') || at(s, j + 1) == ')' {
        return Ok(if at(s, j + 1) == ')' { j + 1 } else { j });
    }
    Err(E::Parse)
}

pub(crate) fn find_close_brace(ctx: &mut Ctx, s: &C, mut i: usize) -> R<usize> {
    let n = s.len();
    let mut depth = 1usize;
    let start = i;
    ctx.enter()?;
    let r = loop {
        if i >= n {
            break Err(E::Parse);
        }
        let c = s[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if c == '\'' {
            i = skip_squote(ctx, s, i + 1)?;
            continue;
        }
        if c == '"' {
            i = skip_dq(ctx, s, i + 1)?;
            continue;
        }
        if c == '$' && at(s, i + 1) == '{' {
            depth += 1;
            i += 2;
            continue;
        }
        if c == '$' && at(s, i + 1) == '(' {
            i = find_close_paren(ctx, s, i + 2)? + 1;
            continue;
        }
        if c == '}' {
            depth -= 1;
            if depth == 0 {
                ctx.scan(i - start + 1)?;
                break Ok(i);
            }
        }
        i += 1;
    };
    ctx.rec -= 1;
    r
}

/// End index of the shell word starting at i.
pub(crate) fn scan_word_end(ctx: &mut Ctx, s: &C, mut i: usize) -> R<usize> {
    let n = s.len();
    let start = i;
    while i < n {
        let c = s[i];
        if " \t\n;&|)".contains(c) {
            break;
        }
        if c == '(' {
            if i > start && s[i - 1] == '=' && is_assign_prefix(&s[start..i]) {
                i = find_close_paren(ctx, s, i + 1)? + 1;
                continue;
            }
            if i > start && "+@?*!".contains(s[i - 1]) {
                i = find_close_paren(ctx, s, i + 1)? + 1;
                continue;
            }
            break;
        }
        if c == '<' || c == '>' {
            if at(s, i + 1) == '(' {
                i = find_close_paren(ctx, s, i + 2)? + 1;
                continue;
            }
            break;
        }
        if c == '\\' {
            i += 2;
        } else if c == '\'' {
            i = skip_squote(ctx, s, i + 1)?;
        } else if c == '"' {
            i = skip_dq(ctx, s, i + 1)?;
        } else if c == '`' {
            i = skip_backtick(ctx, s, i + 1)?;
        } else if c == '$' {
            let nx = at(s, i + 1);
            if nx == '(' {
                if starts(s, i, "$((") {
                    i = find_arith_end(ctx, s, i + 3)? + 1;
                } else {
                    i = find_close_paren(ctx, s, i + 2)? + 1;
                }
            } else if nx == '{' {
                i = find_close_brace(ctx, s, i + 2)? + 1;
            } else if nx == '\'' {
                i = skip_ansi(ctx, s, i + 2)?;
            } else if nx == '"' {
                i = skip_dq(ctx, s, i + 2)?;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    ctx.scan((i + 1).saturating_sub(start))?;
    if i > n {
        return Err(E::Parse);
    }
    Ok(i)
}

pub(crate) fn name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

pub(crate) fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// w is NAME= or NAME+= (optionally with [sub]).
pub(crate) fn is_assign_prefix(w: &C) -> bool {
    let mut w = w;
    if w.last() == Some(&'=') {
        w = &w[..w.len() - 1];
    }
    if w.last() == Some(&'+') {
        w = &w[..w.len() - 1];
    }
    if w.last() == Some(&']') {
        match find(w, '[', 0) {
            Some(k) if k > 0 => w = &w[..k],
            _ => return false,
        }
    }
    !w.is_empty() && name_start(w[0]) && w.iter().all(|&c| name_char(c))
}

pub(crate) struct Assign {
    pub name: String,
    pub sub: Option<String>,
    pub plus: bool,
    pub value: String,
}

/// 'NAME[sub]+=value', or None when w is not an assignment.
pub(crate) fn split_assign(w: &str) -> Option<Assign> {
    if !w.starts_with(name_start) {
        return None;
    }
    let w = chars(w);
    let n = w.len();
    let mut i = 1;
    while i < n && name_char(w[i]) {
        i += 1;
    }
    let name = st(&w[..i]);
    let mut sub = None;
    if i < n && w[i] == '[' {
        let j = find(&w, ']', i)?;
        sub = Some(st(&w[i + 1..j]));
        i = j + 1;
    }
    let mut plus = false;
    if i < n && w[i] == '+' {
        plus = true;
        i += 1;
    }
    if i < n && w[i] == '=' {
        return Some(Assign { name, sub, plus, value: st(&w[i + 1..]) });
    }
    None
}

pub(crate) fn drop_trailing_backslash(s: &str) -> &str {
    let n = s.len() - s.trim_end_matches('\\').len();
    if n % 2 == 1 {
        &s[..s.len() - 1]
    } else {
        s
    }
}

fn has_join(s: &C) -> bool {
    s.windows(2).any(|w| w[0] == '\\' && w[1] == '\n')
}

/// Remove backslash-newline outside single quotes; with `comments`, a # after a blank or operator ends at the line break.
fn join(ctx: &mut Ctx, s: &C, comments: bool) -> R<Vec<char>> {
    let n = s.len();
    let mut out: Vec<char> = Vec::with_capacity(n);
    let (mut i, mut last) = (0, 0);
    let (mut inq, mut indq) = (false, false);
    while i < n {
        let c = s[i];
        if inq {
            if c == '\'' {
                inq = false;
            }
            i += 1;
        } else if c == '\\' {
            if i + 1 < n && s[i + 1] == '\n' {
                out.extend_from_slice(&s[last..i]);
                i += 2;
                last = i;
            } else {
                i += 2;
            }
        } else if comments && c == '"' {
            indq = !indq;
            i += 1;
        } else if c == '\'' && !indq {
            inq = true;
            i += 1;
        } else if comments && c == '#' && !indq && (i == 0 || " \t\n;&|()".contains(s[i - 1])) {
            i = find(s, '\n', i).unwrap_or(n);
        } else {
            i += 1;
        }
    }
    out.extend_from_slice(sl(s, last, n));
    ctx.tick(n)?;
    Ok(out)
}

pub(crate) fn strip_continuations(ctx: &mut Ctx, s: Vec<char>) -> R<Vec<char>> {
    if !has_join(&s) {
        return Ok(s);
    }
    let joined = join(ctx, &s, false)?;
    let other = join(ctx, &s, true)?;
    if other != joined {
        ctx.differs = true;
    }
    Ok(if ctx.reading { other } else { joined })
}

// ---------------------------------------------------------------- escapes and decoders

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Ansi,
    Echo,
    Fmt,
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut b = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
}

/// Decode the escape at s[i] == backslash into out. Returns (next index, stop).
pub(crate) fn esc_at(s: &C, i: usize, mode: Mode, out: &mut Vec<u8>) -> (usize, bool) {
    let n = s.len();
    if i + 1 >= n {
        out.push(b'\\');
        return (i + 1, false);
    }
    let c = s[i + 1];
    let j = i + 2;
    let simple = match c {
        'a' => Some(7),
        'b' => Some(8),
        'e' | 'E' => Some(27),
        'f' => Some(12),
        'n' => Some(10),
        'r' => Some(13),
        't' => Some(9),
        'v' => Some(11),
        '\\' => Some(92u8),
        _ => None,
    };
    if let Some(b) = simple {
        out.push(b);
        return (j, false);
    }
    // the digits of s[from..to] in `radix`
    let num = |from: usize, to: usize, radix: u32| -> u32 {
        s[from..to].iter().fold(0u32, |a, &d| a.wrapping_mul(radix).wrapping_add(d.to_digit(radix).unwrap_or(0)))
    };
    let run = |from: usize, max: usize, radix: u32| -> usize {
        let mut k = from;
        while k < n && k < from + max && s[k].is_digit(radix) {
            k += 1;
        }
        k
    };
    if c == 'x' {
        let k = run(j, 2, 16);
        if k == j {
            out.extend_from_slice(b"\\x");
            return (j, false);
        }
        out.push(num(j, k, 16) as u8);
        return (k, false);
    }
    if ('0'..='7').contains(&c) {
        if c == '0' && mode == Mode::Echo {
            let k = run(j, 3, 8);
            out.push(num(j, k, 8) as u8);
            return (k, false);
        }
        let k = run(i + 1, 3, 8);
        out.push(num(i + 1, k, 8) as u8);
        return (k, false);
    }
    if c == 'u' || c == 'U' {
        let width = if c == 'u' { 4 } else { 8 };
        let k = run(j, width, 16);
        if k == j {
            out.push(b'\\');
            push_char(out, c);
            return (j, false);
        }
        let v = num(j, k, 16);
        match char::from_u32(v) {
            Some(ch) => push_char(out, ch),
            None if (0xD800..=0xDFFF).contains(&v) => out.push(b'?'),
            None => {}
        }
        return (k, false);
    }
    if c == 'c' {
        if mode == Mode::Ansi && j < n {
            out.push((s[j] as u32 & 31) as u8);
            return (j + 1, false);
        }
        return (j, true);
    }
    if mode == Mode::Ansi && (c == '\'' || c == '"' || c == '?') {
        out.push(c as u8);
        return (j, false);
    }
    out.push(b'\\');
    push_char(out, c);
    (j, false)
}

pub(crate) fn esc_decode(s: &C, mode: Mode) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = s.len();
    while i < n {
        if s[i] == '\\' {
            let (next, stop) = esc_at(s, i, mode, &mut out);
            i = next;
            if stop {
                break;
            }
        } else {
            push_char(&mut out, s[i]);
            i += 1;
        }
    }
    out
}

pub(crate) fn to_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// int(s, 0) for the numbers printf is given; None where Python raises or the value is beyond this port.
fn int0(s: &str) -> Option<i128> {
    let s = &crate::pyutil::plain_digits(s);
    let t = strip(s);
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let lower = t.to_ascii_lowercase();
    let (radix, body) = if let Some(r) = lower.strip_prefix("0x") {
        (16, r)
    } else if let Some(r) = lower.strip_prefix("0o") {
        (8, r)
    } else if let Some(r) = lower.strip_prefix("0b") {
        (2, r)
    } else {
        (10, lower.as_str())
    };
    let body = if radix != 10 { body.strip_prefix('_').unwrap_or(body) } else { body };
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') || body.contains("__") {
        return None;
    }
    if radix == 10 && body.len() > 1 && body.starts_with('0') && body.chars().any(|c| c != '0' && c != '_') {
        return None;
    }
    if !body.chars().all(|c| c == '_' || c.is_digit(radix)) {
        return None;
    }
    let v = i128::from_str_radix(&body.replace('_', ""), radix).ok()?;
    Some(if neg { -v } else { v })
}

/// ("%" + spec + conv) % num for conv in d x X o; None where Python raises.
fn fmt_int(spec: &str, conv: char, num: i128) -> Option<String> {
    let s: Vec<char> = spec.chars().collect();
    let mut i = 0;
    let (mut left, mut plus, mut space, mut alt, mut zero) = (false, false, false, false, false);
    while i < s.len() && "-+ #0".contains(s[i]) {
        match s[i] {
            '-' => left = true,
            '+' => plus = true,
            ' ' => space = true,
            '#' => alt = true,
            _ => zero = true,
        }
        i += 1;
    }
    let digits = |i: &mut usize| -> Option<usize> {
        let mut v: usize = 0;
        while *i < s.len() && s[*i].is_ascii_digit() {
            v = v.checked_mul(10)?.checked_add(s[*i] as usize - '0' as usize)?;
            *i += 1;
        }
        Some(v)
    };
    let width = digits(&mut i)?;
    let mut prec = None;
    if i < s.len() && s[i] == '.' {
        i += 1;
        prec = Some(digits(&mut i)?);
    }
    if i != s.len() || width > MAX_DECODED + 1 || prec.is_some_and(|p| p > MAX_DECODED) {
        return None;
    }
    let mag = num.unsigned_abs();
    let mut body = match conv {
        'x' => format!("{mag:x}"),
        'X' => format!("{mag:X}"),
        'o' => format!("{mag:o}"),
        _ => mag.to_string(),
    };
    if let Some(p) = prec {
        if body.len() < p {
            body = "0".repeat(p - body.len()) + &body;
        }
    }
    let sign = if num < 0 { "-" } else if plus { "+" } else if space { " " } else { "" };
    let prefix = match (alt, conv) {
        (true, 'x') => "0x",
        (true, 'X') => "0X",
        (true, 'o') => "0o",
        _ => "",
    };
    let pad = width.saturating_sub(sign.len() + prefix.len() + body.len());
    Some(if left {
        format!("{sign}{prefix}{body}{}", " ".repeat(pad))
    } else if zero {
        format!("{sign}{prefix}{}{body}", "0".repeat(pad))
    } else {
        format!("{}{sign}{prefix}{body}", " ".repeat(pad))
    })
}

fn fmt_bytes(spec: &str, val: Vec<u8>) -> Vec<u8> {
    if spec.is_empty() {
        return val;
    }
    let no_minus = spec.replace('-', "");
    let width_s = no_minus.split('.').next().unwrap_or("");
    let digits = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit());
    // a width past the decode cap only has to be seen to be past it
    let width: usize = if digits(width_s) { width_s.parse().unwrap_or(usize::MAX).min(MAX_DECODED + 1) } else { 0 };
    if width > MAX_DECODED {
        crate::ordinary::limit();
    }
    let mut val = val;
    if let Some((_, p)) = spec.split_once('.') {
        if digits(p) {
            val.truncate(p.parse().unwrap_or(usize::MAX));
        }
    }
    if val.len() < width {
        let pad = vec![b' '; width - val.len()];
        if spec.contains('-') {
            val.extend(pad);
        } else {
            let mut v = pad;
            v.extend(val);
            val = v;
        }
    }
    val
}

/// Literal output of `printf ARGS`, or None when unsure.
pub(crate) fn printf_run(ctx: &mut Ctx, args: &[String]) -> R<Option<Vec<u8>>> {
    if args.is_empty() {
        return Ok(None);
    }
    let fmt = chars(&args[0]);
    let rest = &args[1..];
    let mut out: Vec<u8> = Vec::new();
    let mut ai = 0;
    let mut guard = 0;
    loop {
        guard += 1;
        ctx.tick(fmt.len() + 1)?;
        let mut used = 0;
        let mut i = 0;
        let n = fmt.len();
        let mut stop = false;
        while i < n && !stop {
            let c = fmt[i];
            if c == '\\' {
                let (next, s) = esc_at(&fmt, i, Mode::Fmt, &mut out);
                i = next;
                stop = s;
            } else if c == '%' {
                let j = i + 1;
                if j < n && fmt[j] == '%' {
                    out.push(b'%');
                    i = j + 1;
                    continue;
                }
                let mut k = j;
                while k < n && "-+ #0123456789.".contains(fmt[k]) {
                    k += 1;
                }
                if k >= n {
                    return Ok(None);
                }
                let spec = st(&fmt[j..k]);
                let conv = fmt[k];
                let arg = rest.get(ai);
                ai += 1;
                used += 1;
                let a: &str = arg.map(String::as_str).unwrap_or("");
                if conv == 's' {
                    ctx.tick(a.len() / 16)?;
                    out.extend(fmt_bytes(&spec, a.as_bytes().to_vec()));
                } else if conv == 'b' {
                    ctx.tick(a.len() / 16)?;
                    out.extend(fmt_bytes(&spec, esc_decode(&chars(a), Mode::Echo)));
                } else if conv == 'c' {
                    if let Some(ch) = a.chars().next() {
                        push_char(&mut out, ch);
                    }
                } else if "diuxXo".contains(conv) {
                    let num = if a.is_empty() {
                        0
                    } else {
                        match int0(a) {
                            Some(v) => v,
                            // a number too long for this port: the text around it is still printed
                            None if a.len() > 30 && strip(&crate::pyutil::plain_digits(a)).chars().all(|c| c.is_ascii_hexdigit() || "+-xXoObB_".contains(c)) => return Err(super::E::Bail),
                            None => return Ok(None),
                        }
                    };
                    let conv = if conv == 'i' || conv == 'u' { 'd' } else { conv };
                    match fmt_int(&spec, conv, num) {
                        Some(t) => out.extend(t.into_bytes()),
                        None => return Ok(None),
                    }
                } else {
                    return Ok(None);
                }
                i = k + 1;
            } else {
                let mut j = i;
                while j < n && fmt[j] != '\\' && fmt[j] != '%' {
                    j += 1;
                }
                for &ch in sl(&fmt, i, j) {
                    push_char(&mut out, ch);
                }
                i = j;
            }
            if out.len() > MAX_DECODED {
                return Ok(None);
            }
        }
        if stop || ai >= rest.len() || used == 0 || guard > 4096 {
            break;
        }
    }
    Ok(Some(out))
}

pub(crate) fn echo_run(args: &[String]) -> Vec<u8> {
    let mut nl = true;
    let mut interp = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.len() > 1 && a.starts_with('-') && a.chars().skip(1).all(|c| "neE".contains(c)) {
            for c in a.chars().skip(1) {
                match c {
                    'n' => nl = false,
                    'e' => interp = true,
                    _ => interp = false,
                }
            }
            i += 1;
        } else {
            break;
        }
    }
    let text = args[i..].join(" ");
    let mut b = if interp { esc_decode(&chars(&text), Mode::Echo) } else { text.into_bytes() };
    if nl {
        b.push(b'\n');
    }
    b
}

/// A tr character set, or None.
fn tr_set(s: &str) -> Option<Vec<char>> {
    let s = chars(s);
    let n = s.len();
    let mut i = 0;
    let mut cs: Vec<(char, bool)> = Vec::new();
    while i < n {
        let c = s[i];
        if c == '[' && starts(&s, i, "[:") {
            let j = find_str(&s, ":]", i + 2)?;
            let table = match st(sl(&s, i + 2, j)).as_str() {
                "lower" => "abcdefghijklmnopqrstuvwxyz",
                "upper" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "digit" => "0123456789",
                "alpha" => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "alnum" => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                "space" => " \t\n\r\x0c\x0b",
                _ => return None,
            };
            cs.extend(table.chars().map(|ch| (ch, false)));
            i = j + 2;
            continue;
        }
        if c == '\\' {
            let mut b = Vec::new();
            let (i2, _) = esc_at(&s, i, Mode::Echo, &mut b);
            cs.extend(to_text(&b).chars().map(|ch| (ch, false)));
            i = i2;
            continue;
        }
        cs.push((c, true));
        i += 1;
    }
    let mut out = Vec::new();
    let mut k = 0;
    while k < cs.len() {
        let (ch, rangeable) = cs[k];
        if rangeable && k + 2 < cs.len() && cs[k + 1] == ('-', true) {
            let (lo, hi) = (ch as u32, cs[k + 2].0 as u32);
            if hi < lo || hi - lo > 4096 {
                return None;
            }
            out.extend((lo..=hi).filter_map(char::from_u32));
            k += 3;
        } else {
            out.push(ch);
            k += 1;
        }
        if out.len() > MAX_DECODED {
            crate::ordinary::limit();
            return None;
        }
    }
    Some(out)
}

fn tr_run(ctx: &mut Ctx, args: &[String], data: &[u8]) -> R<Option<Vec<u8>>> {
    let mut delete = false;
    let mut sets: Vec<&String> = Vec::new();
    for a in args {
        if a == "-d" {
            delete = true;
        } else if a.starts_with('-') && a.chars().count() > 1 {
            return Ok(None);
        } else {
            sets.push(a);
        }
    }
    if sets.is_empty() || sets.len() > 2 || (delete && sets.len() != 1) || (!delete && sets.len() != 2) {
        return Ok(None);
    }
    let Some(s1) = tr_set(sets[0]) else { return Ok(None) };
    let text = to_text(data);
    ctx.tick(text.chars().count())?;
    if delete {
        let drop: std::collections::HashSet<char> = s1.into_iter().collect();
        return Ok(Some(text.chars().filter(|c| !drop.contains(c)).collect::<String>().into_bytes()));
    }
    let Some(s2) = tr_set(sets[1]) else { return Ok(None) };
    let Some(&last) = s2.last() else { return Ok(None) };
    let mut map = std::collections::HashMap::new();
    for (idx, &ch) in s1.iter().enumerate() {
        map.entry(ch).or_insert_with(|| s2.get(idx).copied().unwrap_or(last));
    }
    Ok(Some(text.chars().map(|c| *map.get(&c).unwrap_or(&c)).collect::<String>().into_bytes()))
}

/// binascii.a2b_base64, not strict.
fn a2b_base64(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut quad, mut pads, mut left) = (0u32, 0u32, 0u8);
    for &ch in data {
        if ch == b'=' {
            pads += 1;
            if quad >= 2 && quad + pads >= 4 {
                return Some(out);
            }
            continue;
        }
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    if quad != 0 {
        return None;
    }
    Some(out)
}

fn is_bspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// One stdin-to-stdout filter over literal bytes.
pub(crate) fn decode_filter(ctx: &mut Ctx, name: &str, args: &[String], data: Vec<u8>) -> R<Option<Vec<u8>>> {
    if data.len() > MAX_DECODED {
        ctx.big_stream = true;
        return Ok(None);
    }
    ctx.tick(data.len() / 8 + 1)?;
    let has = |a: &str, set: &[&str]| set.contains(&a);
    if name == "cat" && args.is_empty() {
        return Ok(Some(data));
    }
    if name == "base64" {
        let d = ["-d", "-D", "--decode", "-di", "-id"];
        if !args.iter().any(|a| has(a, &d)) {
            return Ok(None);
        }
        if args.iter().any(|a| !has(a, &d) && a != "-i" && a != "--ignore-garbage") {
            return Ok(None);
        }
        let mut clean: Vec<u8> = data.iter().copied().filter(|&b| !is_bspace(b)).collect();
        if clean.is_empty() {
            return Ok(Some(Vec::new()));
        }
        for _ in 0..(4 - clean.len() % 4) % 4 {
            clean.push(b'=');
        }
        // text after the padding: each decoder reads that in its own way (Python 3.9 and 3.14 differ, macOS stops, GNU goes on)
        let ended = clean.iter().rposition(|&b| b != b'=').map_or(0, |k| k + 1);
        if clean[..ended].contains(&b'=') {
            ctx.gave_up = true;
            return Ok(None);
        }
        return Ok(a2b_base64(&clean));
    }
    if name == "xxd" {
        let mut flags: Vec<char> =
            args.iter().filter(|a| a.starts_with('-') && !a.starts_with("--")).flat_map(|a| a.chars().skip(1)).collect();
        flags.sort_unstable();
        if flags != ['p', 'r'] || args.iter().any(|a| !a.starts_with('-')) {
            return Ok(None);
        }
        let clean: Vec<u8> = data.iter().copied().filter(|&b| !is_bspace(b)).collect();
        if clean.len() % 2 != 0 || !clean.iter().all(u8::is_ascii_hexdigit) {
            return Ok(None);
        }
        let v = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
        return Ok(Some(clean.chunks(2).map(|c| v(c[0]) * 16 + v(c[1])).collect()));
    }
    if name == "rev" && args.is_empty() {
        let text = to_text(&data);
        let r: Vec<String> = text.split('\n').map(|l| l.chars().rev().collect()).collect();
        return Ok(Some(r.join("\n").into_bytes()));
    }
    if name == "tr" {
        return tr_run(ctx, args, &data);
    }
    if name == "gunzip"
        || name == "zcat"
        || (name == "gzip" && args.iter().any(|a| has(a, &["-d", "-dc", "-cd", "--decompress"])))
    {
        if args.iter().any(|a| !has(a, &["-d", "-dc", "-cd", "-c", "--decompress", "--stdout", "-f"])) {
            return Ok(None);
        }
        use std::io::Read;
        let mut z = flate2::read::GzDecoder::new(&data[..]);
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match z.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => out.extend_from_slice(&buf[..k]),
                // a stream cut short gives what was read, as zlib's decompressobj does
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => return Ok(None),
            }
            if out.len() > MAX_DECODED {
                ctx.gave_up = true;
                return Ok(None);
            }
        }
        return Ok(Some(out));
    }
    Ok(None)
}

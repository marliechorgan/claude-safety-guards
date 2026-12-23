//! Values, word parts, brace and parameter expansion, command substitution (lib/unmask.py, second part).

use super::*;

pub(crate) const SAFE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-";
pub(crate) const SPECIAL: &str = "@*#?$!-";
const LIKELY_SET: [&str; 33] = [
    "HOME", "PATH", "PWD", "OLDPWD", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TERM",
    "EDITOR", "VISUAL", "PAGER", "HOSTNAME", "UID", "EUID", "PPID", "RANDOM", "SECONDS", "LINENO", "OSTYPE",
    "DISPLAY", "SUDO_USER", "SHLVL", "BASH_SOURCE", "CWD", "REPLY", "OPTIND", "OPTARG", "PPID",
];
const LIKELY_PREFIX: [&str; 7] = ["CLAUDE_", "XDG_", "SSH_", "LC_", "GIT_", "AWS_", "npm_"];

fn safe(c: char) -> bool {
    SAFE.contains(c)
}

pub(crate) fn quote_min(t: &str, glob: bool) -> String {
    if t.is_empty() {
        return "''".into();
    }
    if t.chars().all(|c| safe(c) || (glob && "*?[]".contains(c))) {
        t.into()
    } else {
        format!("'{}'", t.replace('\'', "'\\''"))
    }
}

fn spell_seg(g: &Seg) -> String {
    match g.k {
        'q' => quote_min(&g.v_or_sp(), false),
        'u' => quote_min(&g.v_or_sp(), true),
        _ => g.sp.clone(),
    }
}

impl Seg {
    // Python's spell_seg reads g[1] (the spelling) for q and u segments.
    fn v_or_sp(&self) -> String {
        self.sp.clone()
    }
}

pub(crate) fn spell(word: &[Seg]) -> String {
    if word.len() < 2 {
        return word.iter().map(spell_seg).collect();
    }
    let mut parts: Vec<String> = word.iter().map(spell_seg).collect();
    for i in 0..parts.len() - 1 {
        if (word[i].k == 'x' || word[i].k == 'r')
            && parts[i].contains('$')
            && !parts[i].ends_with(['\'', '"'])
            && glues(&parts[i + 1])
        {
            parts[i] = brace_tail(&parts[i]);
        }
    }
    parts.concat()
}

pub(crate) fn vtext(word: &[Seg]) -> String {
    word.iter().map(|g| g.v.as_str()).collect()
}

pub(crate) fn known(word: &[Seg]) -> bool {
    word.iter().all(|g| g.k != 'x')
}

pub(crate) fn word_size(word: &[Seg]) -> usize {
    word.iter().map(|g| g.sp.chars().count() + g.v.chars().count() + 1).sum()
}

fn has_glob_or_expansion(s: &str) -> bool {
    s.contains(['*', '?', '[', '`', '$'])
}

/// Command word re-spelled plainly: quoting that only hides the name is dropped.
pub(crate) fn tidy_cmdword(word: &[Seg]) -> Word {
    word.iter()
        .map(|g| {
            if g.k == 'r' && g.sp != g.v && !g.v.starts_with('~') && !has_glob_or_expansion(&g.v) {
                q(g.v.clone())
            } else {
                g.clone()
            }
        })
        .collect()
}

/// $NAME directly followed by a quote character is written ${NAME}.
pub(crate) fn brace_vars(sp: &str) -> String {
    if !sp.contains('$') {
        return sp.into();
    }
    let s = chars(sp);
    let n = s.len();
    let mut out = String::with_capacity(sp.len());
    let mut i = 0;
    let mut quote = ' ';
    while i < n {
        let c = s[i];
        if quote == '\'' {
            out.push(c);
            if c == '\'' {
                quote = ' ';
            }
            i += 1;
        } else if c == '\\' {
            out.extend(sl(&s, i, i + 2));
            i += 2;
        } else if c == '\'' && quote == ' ' {
            quote = '\'';
            out.push(c);
            i += 1;
        } else if c == '"' {
            quote = if quote == '"' { ' ' } else { '"' };
            out.push(c);
            i += 1;
        } else if c == '$' && i + 1 < n && name_start(s[i + 1]) {
            let mut j = i + 1;
            while j < n && name_char(s[j]) {
                j += 1;
            }
            let mut k = j;
            while k < n && (s[k] == '\'' || s[k] == '"') {
                k += 1;
            }
            if k > j && k < n && name_char(s[k]) {
                out.push_str("${");
                out.extend(&s[i + 1..j]);
                out.push('}');
            } else {
                out.extend(&s[i..j]);
            }
            i = j;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// brace_vars over the lines of lifted text, leaving here-document bodies alone.
pub(crate) fn brace_text(text: &str) -> String {
    if !text.contains('$') {
        return text.into();
    }
    let mut out: Vec<String> = Vec::new();
    let mut hd: Option<String> = None;
    for line in text.split('\n') {
        if let Some(h) = &hd {
            if line.trim_matches('\t') == h {
                hd = None;
            }
            out.push(line.into());
            continue;
        }
        out.push(brace_vars(line));
        if let Some(kb) = line.find("<<") {
            if !line[kb..].starts_with("<<<") {
                let l = chars(line);
                let mut j = line[..kb].chars().count() + 2;
                if at(&l, j) == '-' {
                    j += 1;
                }
                while j < l.len() && (l[j] == ' ' || l[j] == '\t') {
                    j += 1;
                }
                let mut e = j;
                while e < l.len() && !" \t;&|)<>".contains(l[e]) {
                    e += 1;
                }
                let word: String = sl(&l, j, e).iter().filter(|&&c| c != '\'' && c != '"' && c != '\\').collect();
                if !word.is_empty() {
                    hd = Some(word);
                }
            }
        }
    }
    out.join("\n")
}

/// True when text, written straight after a bare $NAME, would run on into the name once quotes are dropped.
pub(crate) fn glues(text: &str) -> bool {
    text.trim_start_matches(['\'', '"']).starts_with(name_char)
}

/// sp ending in a bare $NAME (and perhaps closing quotes) becomes ... ${NAME}.
pub(crate) fn brace_tail(sp: &str) -> String {
    let core = chars(sp.trim_end_matches(['\'', '"']));
    let full = chars(sp);
    let tail = &full[core.len()..];
    let mut j = core.len();
    while j > 0 && name_char(core[j - 1]) {
        j -= 1;
    }
    let escaped = j >= 2 && core[j - 2] == '\\';
    if j > 0 && j < core.len() && core[j - 1] == '$' && name_start(core[j]) && !escaped {
        return format!("{}${{{}}}{}", st(&core[..j - 1]), st(&core[j..]), st(tail));
    }
    sp.into()
}

/// Data form of a value kept in a variable.
pub(crate) fn to_data(word: &[Seg]) -> Word {
    let mut out: Word = Vec::new();
    for g in word {
        let piece = match g.k {
            'q' | 'u' => q(g.sp.clone()),
            'r' => {
                let keep = g.sp == g.v && (g.sp.starts_with('~') || has_glob_or_expansion(&g.sp));
                if keep {
                    seg('r', brace_vars(&g.sp), g.v.clone())
                } else {
                    q(g.v.clone())
                }
            }
            'x' => seg('x', brace_vars(&g.sp), g.v.clone()),
            _ => g.clone(),
        };
        match out.last_mut() {
            Some(last) if piece.k == 'q' && last.k == 'q' => {
                last.sp.push_str(&piece.sp);
                last.v.push_str(&piece.v);
            }
            _ => {
                if let Some(last) = out.last_mut() {
                    if (last.k == 'x' || last.k == 'r') && last.sp.contains('$') && glues(&spell_seg(&piece)) {
                        last.sp = brace_tail(&last.sp);
                    }
                }
                out.push(piece);
            }
        }
    }
    out
}

pub(crate) fn assemble(items: Items) -> Vec<Word> {
    let mut words = Vec::new();
    let mut cur = Vec::new();
    for it in items {
        match it {
            None => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            Some(s) => cur.push(s),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Field-split an unquoted expansion into items.
fn split_unq(ctx: &mut Ctx, text: &str, ifs: &str, items: &mut Items) -> R<()> {
    if text.is_empty() {
        return Ok(());
    }
    ctx.tick(text.chars().count() / 4 + 1)?;
    let mut cur = String::new();
    for c in text.chars() {
        if ifs.contains(c) {
            if !cur.is_empty() {
                items.push(Some(seg('u', cur.clone(), cur.clone())));
                cur.clear();
            }
            items.push(None);
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        items.push(Some(seg('u', cur.clone(), cur)));
    }
    Ok(())
}

fn text_items(ctx: &mut Ctx, env: &Env, text: &str, quoted: bool, nosplit: bool) -> R<Items> {
    if quoted || nosplit {
        return Ok(vec![Some(q(text))]);
    }
    let mut items = Vec::new();
    split_unq(ctx, text, &ifs_of(env), &mut items)?;
    Ok(items)
}

fn ifs_of(env: &Env) -> String {
    let default = " \t\n".to_string();
    match env.get("IFS").and_then(|v| v.as_deref()) {
        Some(Val::S(w)) if known(w) => {
            let t = vtext(w);
            if t.is_empty() {
                default
            } else {
                t
            }
        }
        _ => default,
    }
}

// ---------------------------------------------------------------- word parts
#[derive(Debug)]
pub(crate) enum Part {
    Lit(String),
    Esc(String, String),
    Sq(String, String),
    Dq(String, Vec<Part>),
    Ansi(String, String),
    Par(String, String),
    Cmd(String, String),
    Arith(String),
    Proc(String, String),
}

/// Split the raw text of one word into parts.
pub(crate) fn parse_parts(ctx: &mut Ctx, s: &C, dq: bool) -> R<Vec<Part>> {
    ctx.scan(s.len() + 1)?;
    ctx.enter()?;
    let mut parts = Vec::new();
    let n = s.len();
    let mut i = 0;
    let mut ls = 0;
    macro_rules! flush {
        ($j:expr) => {
            if $j > ls {
                parts.push(Part::Lit(st(sl(s, ls, $j))));
            }
        };
    }
    while i < n {
        let c = s[i];
        if c == '\\' {
            flush!(i);
            if dq && (i + 1 >= n || !"$`\"\\\n".contains(s[i + 1])) {
                parts.push(Part::Lit("\\".into()));
                i += 1;
            } else {
                parts.push(Part::Esc(st(sl(s, i, i + 2)), st(sl(s, i + 1, i + 2))));
                i += 2;
            }
            ls = i;
        } else if c == '\'' && !dq {
            flush!(i);
            let j = skip_squote(ctx, s, i + 1)?;
            parts.push(Part::Sq(st(&s[i..j]), st(sl(s, i + 1, j - 1))));
            i = j;
            ls = j;
        } else if c == '"' && !dq {
            flush!(i);
            let j = skip_dq(ctx, s, i + 1)?;
            let inner = parse_parts(ctx, sl(s, i + 1, j - 1), true)?;
            parts.push(Part::Dq(st(&s[i..j]), inner));
            i = j;
            ls = j;
        } else if c == '`' {
            flush!(i);
            let j = skip_backtick(ctx, s, i + 1)?;
            let mut inner = st(sl(s, i + 1, j - 1));
            if inner.contains('\\') {
                inner = inner.replace("\\`", "`").replace("\\$", "$").replace("\\\\", "\\");
            }
            parts.push(Part::Cmd(st(&s[i..j]), inner));
            i = j;
            ls = j;
        } else if c == '$' {
            let nx = at(s, i + 1);
            let has = i + 1 < n;
            if nx == '(' {
                flush!(i);
                let j;
                if starts(s, i, "$((") {
                    j = find_arith_end(ctx, s, i + 3)? + 1;
                    parts.push(Part::Arith(st(sl(s, i, j))));
                } else {
                    j = find_close_paren(ctx, s, i + 2)? + 1;
                    parts.push(Part::Cmd(st(&s[i..j]), st(sl(s, i + 2, j - 1))));
                }
                i = j;
                ls = j;
            } else if nx == '{' {
                flush!(i);
                let j = find_close_brace(ctx, s, i + 2)? + 1;
                parts.push(Part::Par(st(&s[i..j]), st(sl(s, i + 2, j - 1))));
                i = j;
                ls = j;
            } else if nx == '\'' && !dq {
                flush!(i);
                let j = skip_ansi(ctx, s, i + 2)?;
                let v = to_text(&esc_decode(sl(s, i + 2, j - 1), Mode::Ansi));
                parts.push(Part::Ansi(st(&s[i..j]), v));
                i = j;
                ls = j;
            } else if nx == '"' && !dq {
                flush!(i);
                let j = skip_dq(ctx, s, i + 2)?;
                let inner = parse_parts(ctx, sl(s, i + 2, j - 1), true)?;
                parts.push(Part::Dq(st(&s[i..j]), inner));
                i = j;
                ls = j;
            } else if has && name_start(nx) {
                flush!(i);
                let mut j = i + 2;
                while j < n && name_char(s[j]) {
                    j += 1;
                }
                parts.push(Part::Par(st(&s[i..j]), st(&s[i + 1..j])));
                i = j;
                ls = j;
            } else if has && (nx.is_ascii_digit() || SPECIAL.contains(nx)) {
                flush!(i);
                parts.push(Part::Par(st(&s[i..i + 2]), nx.to_string()));
                i += 2;
                ls = i;
            } else {
                i += 1;
            }
        } else if (c == '<' || c == '>') && !dq && at(s, i + 1) == '(' {
            flush!(i);
            let j = find_close_paren(ctx, s, i + 2)? + 1;
            parts.push(Part::Proc(st(&s[i..j]), st(sl(s, i + 2, j - 1))));
            i = j;
            ls = j;
        } else {
            i += 1;
        }
    }
    if n > ls {
        parts.push(Part::Lit(st(sl(s, ls, n))));
    }
    ctx.rec -= 1;
    Ok(parts)
}

// ---------------------------------------------------------------- brace expansion
/// A quote or expansion at j: Some(index after it), None when j starts none, Err(None) when it is broken.
fn skip_quoted(ctx: &mut Ctx, s: &C, j: usize) -> R<Option<Option<usize>>> {
    let c = s[j];
    let n = s.len();
    let r = if c == '\'' {
        match find(s, '\'', j + 1) {
            Some(k) => Ok(k + 1),
            None => Err(E::Parse),
        }
    } else if c == '"' {
        skip_dq(ctx, s, j + 1)
    } else if c == '$' && j + 1 < n && (s[j + 1] == '{' || s[j + 1] == '(') {
        if s[j + 1] == '{' {
            find_close_brace(ctx, s, j + 2).map(|x| x + 1)
        } else {
            find_close_paren(ctx, s, j + 2).map(|x| x + 1)
        }
    } else if c == '`' {
        skip_backtick(ctx, s, j + 1)
    } else {
        return Ok(None);
    };
    match r {
        Ok(k) => Ok(Some(Some(k))),
        Err(E::Parse) => {
            // the Python leaves its nesting as it was; so does a failed skip here
            Ok(Some(None))
        }
        Err(e) => Err(e),
    }
}

fn match_brace(ctx: &mut Ctx, s: &C, i: usize) -> R<Option<usize>> {
    let n = s.len();
    let mut depth = 0i64;
    let mut j = i;
    while j < n {
        let c = s[j];
        if c == '\\' {
            j += 2;
            continue;
        }
        let rec = ctx.rec;
        match skip_quoted(ctx, s, j)? {
            Some(Some(k)) => {
                j = k;
                continue;
            }
            Some(None) => {
                ctx.rec = rec;
                return Ok(None);
            }
            None => {}
        }
        if c == '{' {
            depth += 1;
        } else if c == '}' {
            depth -= 1;
            if depth == 0 {
                ctx.scan(j - i + 1)?;
                return Ok(Some(j));
            }
        }
        j += 1;
    }
    ctx.scan(n - i + 1)?;
    Ok(None)
}

fn split_commas(ctx: &mut Ctx, s: &C) -> R<Option<Vec<Vec<char>>>> {
    let mut parts = Vec::new();
    let mut depth = 0i64;
    let mut last = 0;
    let mut j = 0;
    let n = s.len();
    while j < n {
        let c = s[j];
        if c == '\\' {
            j += 2;
            continue;
        }
        if c != '`' {
            let rec = ctx.rec;
            match skip_quoted(ctx, s, j)? {
                Some(Some(k)) => {
                    j = k;
                    continue;
                }
                Some(None) => {
                    ctx.rec = rec;
                    return Ok(None);
                }
                None => {}
            }
        }
        if c == '{' {
            depth += 1;
        } else if c == '}' {
            depth -= 1;
        } else if c == ',' && depth == 0 {
            parts.push(sl(s, last, j).to_vec());
            last = j + 1;
        }
        j += 1;
    }
    parts.push(sl(s, last, n).to_vec());
    ctx.tick(n / 2 + 1)?;
    Ok(Some(parts))
}

/// Words for 'a..e', '1..5', '01..10', 'a..z..2'; None when it is not a range or is too big.
fn range_words(inner: &str) -> R<Option<Vec<String>>> {
    let bits: Vec<&str> = inner.split("..").collect();
    if bits.len() != 2 && bits.len() != 3 {
        return Ok(None);
    }
    let (a, b) = (bits[0], bits[1]);
    let digits = |t: &str| !t.is_empty() && t.chars().all(crate::pyutil::isdigit);
    let number = |t: &str| crate::pyutil::plain_digits(t).parse::<i128>().map_err(|_| E::Bail);
    let mut step: i128 = 1;
    if bits.len() == 3 {
        if !digits(bits[2].trim_start_matches('-')) {
            return Ok(None);
        }
        let v: i128 = number(bits[2])?;
        step = v.checked_abs().ok_or(E::Bail)?;
        if step == 0 {
            step = 1;
        }
    }
    let isint = |t: &str| digits(t.trim_start_matches(['-', '+'])) && t.chars().count() < 12;
    let (lo, hi, letters) = if isint(a) && isint(b) {
        let lo: i128 = number(a)?;
        let hi: i128 = number(b)?;
        (lo, hi, false)
    } else if a.chars().count() == 1 && b.chars().count() == 1 && a.chars().all(crate::pyutil::isalpha) && b.chars().all(crate::pyutil::isalpha) {
        (a.chars().next().map_or(0, |c| c as i128), b.chars().next().map_or(0, |c| c as i128), true)
    } else {
        return Ok(None);
    };
    let count = (hi - lo).abs() / step + 1;
    if count > MAX_WORDS as i128 {
        return Ok(None);
    }
    let mut width = 0;
    let pad = |t: &str| {
        let u = t.trim_start_matches(['-', '+']);
        u.len() > 1 && u.starts_with('0')
    };
    if !letters && (pad(a) || pad(b)) {
        width = a.len().max(b.len());
    }
    let step = if hi >= lo { step } else { -step };
    let mut out = Vec::new();
    for k in 0..count {
        let v = lo + k * step;
        if letters {
            out.extend(u32::try_from(v).ok().and_then(char::from_u32).map(String::from));
        } else if width > 0 {
            out.push(format!("{v:0width$}"));
        } else {
            out.push(v.to_string());
        }
    }
    Ok(Some(out))
}

/// Brace-expand the raw word s into at most MAX_WORDS raw words; [s] when nothing to expand.
pub(crate) fn brace_words(ctx: &mut Ctx, s: &C, depth: usize) -> R<Vec<Vec<char>>> {
    let same = || Ok(vec![s.to_vec()]);
    if !s.contains(&'{') || depth > 20 {
        return same();
    }
    let n = s.len();
    let mut i = 0;
    while i < n {
        let c = s[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        let rec = ctx.rec;
        match skip_quoted(ctx, s, i)? {
            Some(Some(k)) => {
                i = k;
                continue;
            }
            Some(None) => {
                ctx.rec = rec;
                return same();
            }
            None => {}
        }
        if c == '{' {
            if let Some(j) = match_brace(ctx, s, i)?.filter(|&j| j > i) {
                let inner = &s[i + 1..j];
                let alts = split_commas(ctx, inner)?;
                let pre = &s[..i];
                let post = &s[j + 1..];
                let join = |ctx: &mut Ctx, flat: &[Vec<char>], posts: &[Vec<char>]| -> R<Vec<Vec<char>>> {
                    ctx.tick(flat.len() * posts.len())?;
                    let mut out = Vec::new();
                    let mut size = 0;
                    for a in flat {
                        for b in posts {
                            let w: Vec<char> = pre.iter().chain(a).chain(b).copied().collect();
                            size += w.len();
                            if size > 1 << 24 {
                                return Err(E::Bail);
                            }
                            out.push(w);
                        }
                    }
                    Ok(out)
                };
                if let Some(alts) = &alts {
                    if alts.len() > 1 {
                        let mut flat = Vec::new();
                        for a in alts {
                            flat.extend(brace_words(ctx, a, depth + 1)?);
                            if flat.len() > MAX_WORDS {
                                ctx.gave_up = true;
                                return same();
                            }
                        }
                        let posts = brace_words(ctx, post, depth + 1)?;
                        if flat.len() * posts.len() > MAX_WORDS {
                            ctx.gave_up = true;
                            return same();
                        }
                        return join(ctx, &flat, &posts);
                    }
                    if let Some(rw) = range_words(&st(inner))? {
                        let posts = brace_words(ctx, post, depth + 1)?;
                        if rw.len() * posts.len() > MAX_WORDS {
                            if posts.len() > 1 {
                                ctx.gave_up = true;
                            }
                            return same();
                        }
                        let rw: Vec<Vec<char>> = rw.iter().map(|w| chars(w)).collect();
                        return join(ctx, &rw, &posts);
                    }
                }
            }
        }
        i += 1;
    }
    same()
}

// ---------------------------------------------------------------- parameter expansion
struct Param<'a> {
    len: bool,
    name: String,
    sub: Option<String>,
    op: Option<&'a str>,
    arg: Vec<char>,
}

fn parse_param(inner: &str) -> Option<Param<'static>> {
    let all = chars(inner);
    let mut s: &C = &all;
    if s.is_empty() {
        return None;
    }
    let mut len = false;
    if s[0] == '#' && s.len() > 1 {
        len = true;
        s = &s[1..];
    }
    if s[0] == '!' {
        return None;
    }
    let mut j = 1;
    if name_start(s[0]) {
        while j < s.len() && name_char(s[j]) {
            j += 1;
        }
    } else if s[0].is_ascii_digit() {
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
    } else if !SPECIAL.contains(s[0]) {
        return None;
    }
    let name = st(&s[..j]);
    let mut rest = &s[j..];
    let mut sub = None;
    if rest.first() == Some(&'[') {
        let k = find(rest, ']', 0)?;
        sub = Some(st(&rest[1..k]));
        rest = &rest[k + 1..];
    }
    let done = |op: Option<&'static str>, skip: usize| {
        Some(Param { len, name: name.clone(), sub: sub.clone(), op, arg: rest[skip.min(rest.len())..].to_vec() })
    };
    if len {
        return if rest.is_empty() { done(None, 0) } else { None };
    }
    if rest.is_empty() {
        return done(None, 0);
    }
    if rest[0] == ':' {
        return match rest.get(1) {
            Some('-') => done(Some(":-"), 2),
            Some('=') => done(Some(":="), 2),
            Some('+') => done(Some(":+"), 2),
            Some('?') => done(Some(":?"), 2),
            _ => done(Some(":"), 1),
        };
    }
    match rest[0] {
        '-' => return done(Some("-"), 1),
        '=' => return done(Some("="), 1),
        '+' => return done(Some("+"), 1),
        '?' => return done(Some("?"), 1),
        _ => {}
    }
    for op in ["##", "%%", "//", "^^", ",,", "/#", "/%", "#", "%", "/", "^", ","] {
        if starts(rest, 0, op) {
            return done(Some(op), op.len());
        }
    }
    None
}

enum Look {
    Unknown,
    Unset,
    S(Word),
    A(Vec<Word>),
}

fn lookup(ctx: &Ctx, env: &Env, name: &str, sub: Option<&str>) -> Look {
    let digits = !name.is_empty() && name.chars().all(|c| c.is_ascii_digit());
    if digits || name == "@" || name == "*" || name == "#" {
        let Some(pos) = &ctx.pos else { return Look::Unknown };
        if name == "0" {
            return match &ctx.arg0 {
                Some(a) => Look::S(a.clone()),
                None => Look::Unknown,
            };
        }
        if name == "#" {
            return Look::S(vec![q(pos.len().to_string())]);
        }
        if name == "@" || name == "*" {
            return Look::A(pos.clone());
        }
        let k: usize = name.parse().unwrap_or(usize::MAX);
        return if k > 0 && k <= pos.len() { Look::S(pos[k - 1].clone()) } else { Look::Unset };
    }
    if name.len() == 1 && name.chars().all(|c| SPECIAL.contains(c)) {
        return Look::Unknown;
    }
    let Some(v) = env.get(name) else {
        if name == "IFS" {
            return Look::S(vec![q(" \t\n")]);
        }
        if LIKELY_SET.contains(&name) || LIKELY_PREFIX.iter().any(|p| name.starts_with(p)) {
            return Look::Unknown;
        }
        return Look::Unset;
    };
    let Some(v) = v else { return Look::Unknown };
    let sub_digits = |s: &str| !s.is_empty() && s.chars().all(crate::pyutil::isdigit);
    match &**v {
        Val::A(a) => match sub {
            Some("@") | Some("*") => Look::A(a.clone()),
            None => a.first().map_or(Look::Unset, |w| Look::S(w.clone())),
            Some(s) if sub_digits(s) => {
                let k: usize = crate::pyutil::plain_digits(s).parse().unwrap_or_else(|_| {
                    crate::ordinary::limit();
                    usize::MAX
                });
                a.get(k).map_or(Look::Unset, |w| Look::S(w.clone()))
            }
            Some(_) => Look::Unknown,
        },
        Val::S(w) => match sub {
            None | Some("0") => Look::S(w.clone()),
            Some("@") | Some("*") => Look::A(vec![w.clone()]),
            Some(_) => Look::Unknown,
        },
    }
}

/// fnmatch-like for * and ? only; linear backtracking over the last star.
fn glob_match(pat: &C, s: &C) -> bool {
    let (mut p, mut i) = (0, 0);
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while i < s.len() {
        if p < pat.len() && (pat[p] == '?' || pat[p] == s[i]) && pat[p] != '*' {
            p += 1;
            i += 1;
        } else if p < pat.len() && pat[p] == '*' {
            star = Some(p);
            mark = i;
            p += 1;
        } else if let Some(sp) = star {
            p = sp + 1;
            mark += 1;
            i = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

fn literal_pattern(ctx: &mut Ctx, env: &mut Env, arg: &C) -> R<Option<String>> {
    let parts = parse_parts(ctx, arg, false)?;
    let items = eval_parts(ctx, env, &parts, false, false, false)?;
    let w = assemble(items);
    if w.len() != 1 || !known(&w[0]) {
        return Ok(None);
    }
    Ok(Some(vtext(&w[0])))
}

/// Items for a parameter expansion, or None when it is left as written.
fn resolve_param(ctx: &mut Ctx, env: &mut Env, inner: &str, quoted: bool, nosplit: bool) -> R<Option<Items>> {
    let Some(pp) = parse_param(inner) else { return Ok(None) };
    let name = pp.name.clone();
    let sub = pp.sub.clone();
    let look = lookup(ctx, env, &name, sub.as_deref());
    if pp.len {
        let t = match &look {
            Look::A(a) => a.len().to_string(),
            Look::S(w) if known(w) => vtext(w).chars().count().to_string(),
            _ => return Ok(None),
        };
        return Ok(Some(vec![Some(q(t))]));
    }
    let arg = pp.arg;
    let op = pp.op;
    if matches!(op, Some(":-" | "-" | ":=" | "=")) {
        let op = op.unwrap_or("-");
        let (isset, null) = match &look {
            Look::Unknown => return Ok(None),
            Look::Unset => (false, false),
            Look::S(w) => {
                if !known(w) {
                    return Ok(None);
                }
                (true, vtext(w).is_empty())
            }
            Look::A(a) => (true, a.is_empty()),
        };
        if isset && !(null && op.starts_with(':')) {
            return Ok(Some(emit_value(ctx, env, &look, &name, sub.as_deref(), quoted, nosplit)?));
        }
        let wparts = parse_parts(ctx, &arg, quoted)?;
        if op == ":=" || op == "=" {
            let special = name.len() == 1 && name.chars().all(|c| c.is_ascii_digit() || SPECIAL.contains(c));
            if special || sub.is_some() {
                return Ok(None);
            }
            let items = eval_parts(ctx, env, &wparts, false, false, false)?;
            let val = assemble(items).into_iter().next().unwrap_or_default();
            if !known(&val) && !simple_refs(&val) {
                return Ok(None);
            }
            env.insert(name.clone(), Some(Rc::new(Val::S(to_data(&val)))));
            let look = Look::S(to_data(&val));
            return Ok(Some(emit_value(ctx, env, &look, &name, None, quoted, nosplit)?));
        }
        return Ok(Some(eval_parts(ctx, env, &wparts, false, !(quoted || nosplit), quoted)?));
    }
    if matches!(op, Some(":+" | "+")) {
        let null = match &look {
            Look::Unknown | Look::Unset => return Ok(None),
            Look::A(a) => a.is_empty(),
            Look::S(w) => {
                if !known(w) {
                    return Ok(None);
                }
                vtext(w).is_empty()
            }
        };
        if null && op == Some(":+") {
            return Ok(Some(Vec::new()));
        }
        let wparts = parse_parts(ctx, &arg, quoted)?;
        return Ok(Some(eval_parts(ctx, env, &wparts, false, !(quoted || nosplit), quoted)?));
    }
    let Some(op) = op else {
        if matches!(look, Look::Unknown | Look::Unset) {
            return Ok(None);
        }
        return Ok(Some(emit_value(ctx, env, &look, &name, sub.as_deref(), quoted, nosplit)?));
    };
    let t = match &look {
        Look::S(w) if known(w) => chars(&vtext(w)),
        _ => return Ok(None),
    };
    if op == ":" {
        let a = st(&arg);
        let bits: Vec<&str> = a.split(':').collect();
        if bits.len() > 2 {
            return Ok(None);
        }
        let int = |s: &str| -> R<Option<i128>> {
            let s = strip(s);
            let body = s.strip_prefix(['-', '+']).unwrap_or(s);
            if body.starts_with('_') || body.ends_with('_') || body.contains("__") {
                return Ok(None);
            }
            let digits = crate::pyutil::plain_digits(&s.replace('_', ""));
            match digits.parse() {
                Ok(v) => Ok(Some(v)),
                // Python's numbers have no end, and bash wraps one like this round: what it cuts out is not worked out here
                Err(_) if digits.len() > 30 && digits.trim_start_matches(['-', '+']).bytes().all(|b| b.is_ascii_digit()) => Err(E::Bail),
                Err(_) => Ok(None),
            }
        };
        let first = strip(bits[0]);
        let Some(mut off) = int(if first.is_empty() { "0" } else { first })? else { return Ok(None) };
        let ln = if bits.len() == 2 {
            match int(bits[1])? {
                Some(v) => Some(v),
                None => return Ok(None),
            }
        } else {
            None
        };
        let n = t.len() as i128;
        if off < 0 {
            off = (n + off).max(0);
        }
        // Python's slice t[off:end]
        let clamp = |v: i128| -> usize { (if v < 0 { (n + v).max(0) } else { v.min(n) }) as usize };
        let end = match ln {
            None => n,
            Some(l) if l < 0 => n.saturating_add(l),
            Some(l) => off.saturating_add(l),
        };
        let res = st(sl(&t, clamp(off), clamp(end)));
        return Ok(Some(text_items(ctx, env, &res, quoted, nosplit)?));
    }
    if matches!(op, "^^" | "^" | ",," | ",") {
        if !arg.is_empty() {
            return Ok(None);
        }
        let s = st(&t);
        let res = match op {
            "^^" => s.to_uppercase(),
            ",," => s.to_lowercase(),
            "^" => st(sl(&t, 0, 1)).to_uppercase() + &st(sl(&t, 1, t.len())),
            _ => st(sl(&t, 0, 1)).to_lowercase() + &st(sl(&t, 1, t.len())),
        };
        return Ok(Some(text_items(ctx, env, &res, quoted, nosplit)?));
    }
    if matches!(op, "#" | "##" | "%" | "%%") {
        let pat = literal_pattern(ctx, env, &arg)?;
        let Some(pat) = pat else { return Ok(None) };
        if t.len() > 2000 {
            return Ok(None);
        }
        let pat = chars(&pat);
        ctx.tick(t.len() * 2 + 1)?;
        let n = t.len();
        let mut res = &t[..];
        let mut work = 0u64;
        for step in 0..=n {
            let k = if op == "#" || op == "%%" { step } else { n - step };
            work += (pat.len() + n) as u64;
            if work > 200_000_000 {
                return Err(E::Bail);
            }
            if op.starts_with('#') {
                if glob_match(&pat, &t[..k]) {
                    res = &t[k..];
                    break;
                }
            } else if glob_match(&pat, &t[k..]) {
                res = &t[..k];
                break;
            }
        }
        let res = st(res);
        return Ok(Some(text_items(ctx, env, &res, quoted, nosplit)?));
    }
    if matches!(op, "/" | "//" | "/#" | "/%") {
        let a = st(&arg);
        let (p, r) = match a.split_once('/') {
            Some((p, r)) => (p.to_string(), Some(r.to_string())),
            None => (a.clone(), None),
        };
        let pat = literal_pattern(ctx, env, &chars(&p))?;
        let rep = match r {
            Some(r) => literal_pattern(ctx, env, &chars(&r))?,
            None => Some(String::new()),
        };
        let (Some(pat), Some(rep)) = (pat, rep) else { return Ok(None) };
        if pat.is_empty() || pat.contains(['*', '?', '[']) {
            return Ok(None);
        }
        let s = st(&t);
        if (s.len() / pat.len() + 1).saturating_mul(rep.len()) > 1 << 24 {
            return Err(E::Bail);
        }
        let res = match op {
            "/" => s.replacen(&pat, &rep, 1),
            "//" => s.replace(&pat, &rep),
            "/#" => match s.strip_prefix(&pat) {
                Some(rest) => rep + rest,
                None => s,
            },
            _ => match s.strip_suffix(&pat) {
                Some(head) => head.to_string() + &rep,
                None => s,
            },
        };
        return Ok(Some(text_items(ctx, env, &res, quoted, nosplit)?));
    }
    Ok(None)
}

/// True when every unresolved segment is a plain $NAME / ${NAME} reference.
fn simple_refs(word: &[Seg]) -> bool {
    word.iter().all(|g| g.k != 'x' || (g.v.starts_with('$') && !g.v.starts_with("$(")))
}

fn emit_value(ctx: &mut Ctx, env: &Env, look: &Look, name: &str, sub: Option<&str>, quoted: bool, nosplit: bool) -> R<Items> {
    let mut items = Vec::new();
    let ifs = ifs_of(env);
    let elems = match look {
        Look::S(w) => {
            emit_word(ctx, to_data(w), &ifs, quoted, nosplit, &mut items)?;
            return Ok(items);
        }
        Look::A(a) => a,
        _ => return Ok(items),
    };
    let star = sub == Some("*") || name == "*";
    if (quoted || nosplit) && star {
        let sep: String = ifs.chars().take(1).collect();
        for (k, e) in elems.iter().enumerate() {
            if k > 0 && !sep.is_empty() {
                items.push(Some(q(sep.clone())));
            }
            emit_word(ctx, to_data(e), &ifs, true, true, &mut items)?;
        }
        return Ok(items);
    }
    for (k, e) in elems.iter().enumerate() {
        if k > 0 {
            items.push(if nosplit { Some(q(" ")) } else { None });
        }
        if nosplit {
            emit_word(ctx, to_data(e), &ifs, true, true, &mut items)?;
        } else {
            emit_word(ctx, to_data(e), &ifs, quoted, false, &mut items)?;
        }
    }
    Ok(items)
}

fn emit_word(ctx: &mut Ctx, data: Word, ifs: &str, quoted: bool, nosplit: bool, items: &mut Items) -> R<()> {
    if data.is_empty() && quoted {
        items.push(Some(q("")));
        return Ok(());
    }
    // every use of a value costs its length, so a value used many times cannot grow without end
    ctx.tick(data.iter().map(|g| g.sp.len()).sum::<usize>() / 64)?;
    for g in data {
        if g.k == 'q' {
            if quoted || nosplit {
                items.push(Some(g));
            } else {
                split_unq(ctx, &g.sp, ifs, items)?;
            }
        } else {
            items.push(Some(g));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- word evaluation
fn rewrap(raw: &str, new: &str) -> String {
    if raw.starts_with('`') {
        format!("`{new}`")
    } else {
        format!("$({new})")
    }
}

fn eval_dq(ctx: &mut Ctx, env: &mut Env, raw: &str, inner: &[Part]) -> R<(Items, bool)> {
    let mut items: Items = Vec::new();
    let mut changed = false;
    for p in inner {
        match p {
            Part::Lit(t) => items.push(Some(q(t.clone()))),
            Part::Esc(_, c) => items.push(Some(q(c.clone()))),
            Part::Par(r, name) => match resolve_param(ctx, env, name, true, false)? {
                None => items.push(Some(seg('x', format!("\"{r}\""), r.clone()))),
                Some(v) => {
                    items.extend(v);
                    changed = true;
                }
            },
            Part::Cmd(r, text) => {
                if let Some(lit) = cmdsub_literal(ctx, env, text)? {
                    items.push(Some(q(lit)));
                    changed = true;
                } else {
                    match render_inner(ctx, env, text)? {
                        Some(new) if new != *text => {
                            changed = true;
                            items.push(Some(seg('x', format!("\"{}\"", rewrap(r, &new)), r.clone())));
                        }
                        _ => items.push(Some(seg('x', format!("\"{r}\""), r.clone()))),
                    }
                }
            }
            Part::Sq(r, _) | Part::Dq(r, _) | Part::Ansi(r, _) | Part::Arith(r) | Part::Proc(r, _) => {
                items.push(Some(seg('x', format!("\"{r}\""), r.clone())))
            }
        }
    }
    if !changed {
        let vt: String = items.iter().flatten().map(|g| g.v.as_str()).collect();
        let plain = inner.iter().all(|p| matches!(p, Part::Lit(_) | Part::Esc(..)));
        return Ok((vec![Some(seg(if plain { 'r' } else { 'x' }, raw, vt))], false));
    }
    Ok((items, true))
}

fn all_safe(v: &str) -> bool {
    v.chars().all(safe)
}

/// Items (segments and breaks) for the parts of one word.
pub(crate) fn eval_parts(ctx: &mut Ctx, env: &mut Env, parts: &[Part], tidy: bool, split: bool, quoted: bool) -> R<Items> {
    ctx.enter()?;
    let mut items: Items = Vec::new();
    let nparts = parts.len();
    for p in parts {
        match p {
            Part::Lit(t) => items.push(Some(seg('r', t.clone(), t.clone()))),
            Part::Esc(r, c) => {
                let mut it = c.chars();
                let one = it.next();
                if tidy && it.next().is_none() && one.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                    items.push(Some(seg('r', c.clone(), c.clone())));
                } else {
                    items.push(Some(seg('r', r.clone(), c.clone())));
                }
            }
            Part::Sq(r, v) => {
                if tidy && !v.is_empty() && all_safe(v) {
                    items.push(Some(seg('r', v.clone(), v.clone())));
                } else if tidy && v.is_empty() && nparts > 1 {
                } else {
                    items.push(Some(seg('r', r.clone(), v.clone())));
                }
            }
            Part::Ansi(r, v) => {
                if tidy {
                    items.push(Some(q(v.clone())));
                } else {
                    items.push(Some(seg('r', r.clone(), v.clone())));
                }
            }
            Part::Dq(r, inner) => {
                let (mut its, changed) = eval_dq(ctx, env, r, inner)?;
                let lits = inner.iter().all(|x| matches!(x, Part::Lit(_)));
                let first = its.first().and_then(|x| x.as_ref()).map(|g| g.v.clone());
                if let Some(v) = first {
                    if !changed && tidy && lits && !v.is_empty() && all_safe(&v) {
                        its = vec![Some(seg('r', v.clone(), v))];
                    } else if !changed && tidy && nparts > 1 && lits && v.is_empty() {
                        its = Vec::new();
                    }
                }
                items.extend(its);
            }
            Part::Par(r, name) => match resolve_param(ctx, env, name, quoted, !split)? {
                None => items.push(Some(seg('x', r.clone(), r.clone()))),
                Some(v) => items.extend(v),
            },
            Part::Cmd(r, text) => {
                if let Some(lit) = cmdsub_literal(ctx, env, text)? {
                    items.extend(text_items(ctx, env, &lit, quoted, !split)?);
                } else {
                    match render_inner(ctx, env, text)? {
                        Some(new) if new != *text => items.push(Some(seg('x', rewrap(r, &new), r.clone()))),
                        _ => items.push(Some(seg('x', r.clone(), r.clone()))),
                    }
                }
            }
            Part::Proc(r, text) => match render_inner(ctx, env, text)? {
                Some(new) if new != *text => {
                    let head: String = r.chars().take(2).collect();
                    items.push(Some(seg('x', format!("{head}{new})"), r.clone())));
                }
                _ => items.push(Some(seg('x', r.clone(), r.clone()))),
            },
            Part::Arith(r) => items.push(Some(seg('x', r.clone(), r.clone()))),
        }
        if items.len() > 100_000 {
            return Err(E::Bail);
        }
    }
    ctx.rec -= 1;
    Ok(items)
}

pub(crate) fn expand_word(ctx: &mut Ctx, env: &mut Env, raw: &str, cmdword: bool, split: bool) -> R<Vec<Word>> {
    let raw = chars(raw);
    ctx.scan(raw.len() + 1)?;
    let raws = if split && raw.contains(&'{') { brace_words(ctx, &raw, 0)? } else { vec![raw] };
    let mut out = Vec::new();
    for r in raws {
        let parts = if !r.is_empty() && r.iter().all(|&c| safe(c)) {
            vec![Part::Lit(st(&r))]
        } else {
            parse_parts(ctx, &r, false)?
        };
        let tidy = cmdword || parts.len() > 1;
        let items = eval_parts(ctx, env, &parts, tidy, split, false)?;
        out.extend(assemble(items));
    }
    Ok(out)
}

/// The one word a non-splitting context gives, or None.
pub(crate) fn single_word(ctx: &mut Ctx, env: &mut Env, raw: &str) -> R<Option<Word>> {
    let parts = parse_parts(ctx, &chars(raw), false)?;
    let items = eval_parts(ctx, env, &parts, false, false, false)?;
    let mut w = assemble(items);
    Ok(match w.len() {
        1 => w.pop(),
        0 => Some(Vec::new()),
        _ => None,
    })
}

// ---------------------------------------------------------------- command substitution
fn decodes(text: &str) -> bool {
    let head = text.split('\n').next().unwrap_or("");
    ["echo", "printf", "base64", "xxd", "gunzip", "zcat", "rev", "tr ", "openssl"].iter().any(|w| head.contains(w))
}

/// Python keeps ctx.nest and ctx.rec as they are when a ParseFail unwinds only the counters it restores itself.
fn parse_text(ctx: &mut Ctx, text: &str) -> R<List> {
    let mut p = Parser::new(ctx, chars(text))?;
    p.parse_all(ctx)
}

/// The literal output of $(text) when it is only echo/printf and decoders, else None.
pub(crate) fn cmdsub_literal(ctx: &mut Ctx, env: &Env, text: &str) -> R<Option<String>> {
    if ctx.nest > MAX_NEST {
        ctx.gave_up = true;
        return Ok(None);
    }
    if text.len() > MAX_DECODED && text.chars().count() > MAX_DECODED {
        if decodes(text) {
            ctx.gave_up = true;
        }
        return Ok(None);
    }
    if !text.contains("echo") && !text.contains("printf") && !text.contains("cat") {
        return Ok(None);
    }
    ctx.nest += 1;
    let rec = ctx.rec;
    let parsed = parse_text(ctx, text);
    ctx.nest -= 1;
    let lst = match parsed {
        Ok(l) => l,
        Err(E::Parse) => {
            ctx.rec = rec;
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let Some(cmds) = lone_simple(&lst) else { return Ok(None) };
    ctx.big_stream = false;
    let data = stream_of(ctx, &mut env.clone(), cmds, false)?;
    let Some(data) = data else {
        if ctx.big_stream && decodes(text) {
            ctx.gave_up = true;
        }
        return Ok(None);
    };
    Ok(Some(to_text(&data).trim_end_matches('\n').to_string()))
}

/// The commands of a list that is one plain pipeline of simple commands.
pub(crate) fn lone_simple(lst: &List) -> Option<&[Rc<Node>]> {
    if lst.len() != 1 || lst[0].1 == "&" {
        return None;
    }
    let ao = &lst[0].0;
    if !ao.rest.is_empty() || ao.first.neg || ao.first.timed {
        return None;
    }
    if ao.first.cmds.iter().any(|c| !matches!(**c, Node::Simple { .. })) {
        return None;
    }
    Some(&ao.first.cmds)
}

/// Literal stdout of a pipeline of simple commands that only produce and decode text.
pub(crate) fn stream_of(ctx: &mut Ctx, env: &mut Env, cmds: &[Rc<Node>], tilde: bool) -> R<Option<Vec<u8>>> {
    let Node::Simple { assigns, words, redirs } = &*cmds[0] else { return Ok(None) };
    if !assigns.is_empty() && words.is_empty() {
        return Ok(None);
    }
    let mut argv = Vec::new();
    for (idx, raw) in words.iter().enumerate() {
        argv.extend(expand_word(ctx, env, raw, idx == 0, true)?);
        if argv.len() > 65_536 {
            return Err(E::Bail);
        }
    }
    if argv.is_empty() || !argv.iter().all(|w| known(w)) {
        return Ok(None);
    }
    if !tilde && argv.iter().flatten().any(|g| g.k == 'r' && g.sp.starts_with('~')) {
        return Ok(None);
    }
    let vals: Vec<String> = argv.iter().map(|w| vtext(w)).collect();
    let name = vals[0].as_str();
    let data = if name == "echo" {
        Some(echo_run(&vals[1..]))
    } else if name == "printf" {
        printf_run(ctx, &vals[1..])?
    } else if name == "cat" && vals.len() == 1 && redirs.iter().any(|r| matches!(r.op.as_str(), "<<" | "<<-" | "<<<")) {
        let mut data = None;
        for r in redirs {
            if matches!(r.op.as_str(), "<<" | "<<-" | "<<<") {
                data = redir_stdin(ctx, env, r)?;
            }
        }
        data.map(String::into_bytes)
    } else {
        return Ok(None);
    };
    if data.as_ref().is_some_and(|d| d.len() > MAX_DECODED) {
        ctx.big_stream = true;
    }
    let Some(mut data) = data.filter(|d| d.len() <= MAX_DECODED) else { return Ok(None) };
    for c in &cmds[1..] {
        let Node::Simple { assigns, words, redirs } = &**c else { return Ok(None) };
        if !redirs.is_empty() || !assigns.is_empty() {
            return Ok(None);
        }
        let mut av = Vec::new();
        for (idx, raw) in words.iter().enumerate() {
            av.extend(expand_word(ctx, env, raw, idx == 0, true)?);
        }
        if av.is_empty() || !av.iter().all(|w| known(w)) {
            return Ok(None);
        }
        let vs: Vec<String> = av.iter().map(|w| vtext(w)).collect();
        match decode_filter(ctx, &vs[0], &vs[1..], data)? {
            Some(d) => data = d,
            None => return Ok(None),
        }
    }
    Ok(Some(data))
}

/// Render the commands inside an unresolved $( ) / backticks / <( ); None when they do not parse.
pub(crate) fn render_inner(ctx: &mut Ctx, env: &Env, text: &str) -> R<Option<String>> {
    if ctx.nest > MAX_NEST {
        ctx.gave_up = true;
        return Ok(None);
    }
    ctx.nest += 1;
    let saved = std::mem::take(&mut ctx.pending);
    let rec = ctx.rec;
    let r = parse_text(ctx, text).and_then(|lst| r_list(ctx, &mut env.clone(), &lst));
    ctx.pending = saved;
    ctx.nest -= 1;
    match r {
        Ok(out) => Ok(Some(out)),
        Err(E::Parse) => {
            ctx.rec = rec;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

//! Rendering, the commands that run text, and the wrappers (lib/unmask.py, fourth part).

use super::*;
use std::cell::RefCell;
use std::rc::Rc;

pub(crate) const SHELLS: [&str; 5] = ["sh", "bash", "zsh", "dash", "ksh"];
const SYS_BIN: [&str; 6] = ["/usr/bin/", "/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/", "/opt/homebrew/bin/"];
/// Everything a rendering may add up to. Python's work budget bounds this in effect; here it is said outright.
const MAX_OUT: usize = 1 << 23;

fn fit(s: String) -> R<String> {
    if s.len() > MAX_OUT {
        return Err(E::Bail);
    }
    Ok(s)
}

// ---------------------------------------------------------------- rendering
pub(crate) fn r_list(ctx: &mut Ctx, env: &mut Env, lst: &List) -> R<String> {
    ctx.enter()?;
    let mut out = String::new();
    let n = lst.len();
    for (idx, (ao, sep)) in lst.iter().enumerate() {
        ctx.tick(2)?;
        let mut text = r_andor(ctx, env, ao)?;
        if text.is_empty() {
            continue;
        }
        if sep == "&" {
            text = iso(text);
        }
        out.push_str(&text);
        if !ctx.pending.is_empty() {
            out.push('\n');
            out.push_str(&ctx.pending.concat());
            ctx.pending.clear();
        } else if idx + 1 < n {
            if sep == "\n" {
                out.push('\n');
            } else if sep == "&" {
                out.push_str(" & ");
            } else {
                out.push_str(sep_after(&text));
            }
        } else if sep == "&" {
            out.push_str(" &");
        }
        if out.len() > MAX_OUT {
            return Err(E::Bail);
        }
    }
    ctx.rec -= 1;
    Ok(if out.ends_with('\n') { out } else { rstrip_sep(&out).to_string() })
}

/// r_list for one shell: the body of an EXIT trap set in it runs when that shell ends.
pub(crate) fn r_scope(ctx: &mut Ctx, env: &mut Env, lst: &List) -> R<String> {
    ctx.exit_traps.push(Vec::new());
    let out = r_list(ctx, env, lst);
    let traps = ctx.exit_traps.pop().unwrap_or_default();
    let out = out?;
    if traps.is_empty() {
        return Ok(out);
    }
    let mut parts = vec![out];
    parts.extend(traps);
    join(&parts)
}

fn r_andor(ctx: &mut Ctx, env: &mut Env, ao: &AndOr) -> R<String> {
    let first = r_pipeline(ctx, env, &ao.first)?;
    if ao.rest.is_empty() {
        return Ok(first);
    }
    let mut parts = vec![first];
    for (op, p) in &ao.rest {
        let mut e2 = env.clone();
        ctx.tick(env.len() / 16)?;
        let t = r_pipeline(ctx, &mut e2, p)?;
        invalidate(env, &e2);
        if !t.is_empty() {
            parts.push(op.clone());
            parts.push(t);
        }
    }
    parts.retain(|x| !x.is_empty());
    fit(parts.join(" "))
}

fn invalidate(env: &mut Env, e2: &Env) {
    for (k, v) in e2 {
        let same = match env.get(k) {
            None => false,
            Some(None) => v.is_none(),
            Some(Some(a)) => v.as_ref().is_some_and(|b| Rc::ptr_eq(a, b)),
        };
        if !same {
            env.insert(k.clone(), None);
        }
    }
}

/// The literal stdin of a stage in a pipeline, worked out when a shell asks for it.
pub(crate) struct Lazy {
    env: Env,
    prev: Vec<Rc<Node>>,
    cache: Option<Option<Vec<u8>>>,
    big: bool,
}

impl Lazy {
    fn get(&mut self, ctx: &mut Ctx) -> R<Option<Vec<u8>>> {
        if self.cache.is_none() {
            if self.prev.iter().any(|c| !matches!(**c, Node::Simple { .. })) {
                self.cache = Some(None);
            } else {
                ctx.big_stream = false;
                let data = stream_of(ctx, &mut self.env.clone(), &self.prev, true)?;
                self.big = data.is_none() && ctx.big_stream;
                self.cache = Some(data);
            }
        }
        Ok(self.cache.clone().flatten())
    }
}

type Stdin = Option<Rc<RefCell<Lazy>>>;

fn r_pipeline(ctx: &mut Ctx, env: &mut Env, pl: &Pipeline) -> R<String> {
    let cmds = &pl.cmds;
    if cmds.len() == 1 {
        return r_command(ctx, env, &cmds[0], None);
    }
    let mut texts = Vec::new();
    let npend = ctx.pending.len();
    for (i, c) in cmds.iter().enumerate() {
        ctx.tick(1 + env.len() / 16 + i)?;
        let mut e2 = env.clone();
        let mut stdin = None;
        if i > 0 && matches!(**c, Node::Simple { .. }) {
            let lazy = Lazy { env: env.clone(), prev: cmds[..i].to_vec(), cache: None, big: false };
            stdin = Some(Rc::new(RefCell::new(lazy)));
        }
        ctx.consumed = false;
        let mut t = r_command(ctx, &mut e2, c, stdin)?;
        if i == cmds.len() - 1 && ctx.consumed {
            ctx.consumed = false;
            ctx.pending.truncate(npend);
            return Ok(t);
        }
        ctx.consumed = false;
        if !t.is_empty() && matches!(scan_cmd(&t), Kind::Multi) {
            t = paren(&t);
        }
        texts.push(t);
    }
    let mut out = texts[0].clone();
    for i in 1..texts.len() {
        if texts[i].is_empty() {
            continue;
        }
        out = fit(format!("{} {} {}", out, pl.ops[i - 1], texts[i]))?;
    }
    Ok(out)
}

fn r_command(ctx: &mut Ctx, env: &mut Env, c: &Node, stdin: Stdin) -> R<String> {
    ctx.enter()?;
    let r = command_text(ctx, env, c, stdin)?;
    ctx.rec -= 1;
    fit(r)
}

fn command_text(ctx: &mut Ctx, env: &mut Env, c: &Node, stdin: Stdin) -> R<String> {
    match c {
        Node::Simple { assigns, words, redirs } => r_simple(ctx, env, assigns, words, redirs, stdin),
        Node::Raw { text, redirs } => Ok(text.clone() + &redir_plain(ctx, env, redirs)?),
        Node::Group { body, redirs } => {
            let inner = r_list(ctx, env, body)?;
            wrap(ctx, env, "{ ", inner, "}", redirs)
        }
        Node::Subshell { body, redirs } => {
            let inner = r_scope(ctx, &mut env.clone(), body)?;
            if inner.is_empty() {
                return Ok(String::new());
            }
            let t = if inner.ends_with('\n') { paren(&inner) } else { paren(rstrip_sep(&inner)) };
            Ok(t + &redir_plain(ctx, env, redirs)?)
        }
        Node::If { arms, els, redirs } => {
            let mut parts = Vec::new();
            for (cond, body) in arms {
                parts.push(r_list(ctx, env, cond)?);
                let mut e2 = env.clone();
                parts.push(r_list(ctx, &mut e2, body)?);
                invalidate(env, &e2);
            }
            if !els.is_empty() {
                let mut e2 = env.clone();
                parts.push(r_list(ctx, &mut e2, els)?);
                invalidate(env, &e2);
            }
            let t = join(&parts)?;
            wrap(ctx, env, "", t, "", redirs)
        }
        Node::Loop { cond, body, redirs } => {
            let mut e2 = env.clone();
            let a = r_list(ctx, &mut e2, cond)?;
            let b = r_list(ctx, &mut e2, body)?;
            let t = join(&[a, b])?;
            invalidate(env, &e2);
            wrap(ctx, env, "", t, "", redirs)
        }
        Node::Case { arms, redirs } => {
            let mut parts = Vec::new();
            for body in arms {
                let mut e2 = env.clone();
                ctx.tick(env.len() / 16)?;
                parts.push(r_list(ctx, &mut e2, body)?);
                invalidate(env, &e2);
            }
            let t = join(&parts)?;
            wrap(ctx, env, "", t, "", redirs)
        }
        Node::For { var, items, body, redirs } => {
            let t = r_for(ctx, env, var.as_deref(), items.as_deref(), body)?;
            wrap(ctx, env, "", t, "", redirs)
        }
        Node::Coproc { inner } => r_command(ctx, env, inner, None),
        Node::FuncDef { name, body, start, end, src } => {
            ctx.funcs.insert(name.clone(), body.clone());
            // a function that nothing later calls stays as written: the definition itself is the command
            ctx.scan(src.len().saturating_sub(*end))?;
            if word_in(sl(src, *end, src.len()), name) {
                return Ok(String::new());
            }
            Ok(strip(&st(sl(src, *start, *end))).to_string())
        }
    }
}

/// Drop trailing blanks and separators, but keep an escaped \; (as in find -exec ... \;).
pub(crate) fn rstrip_sep(mut t: &str) -> &str {
    loop {
        if t.ends_with(' ') || (t.ends_with(';') && !t.ends_with("\\;")) {
            t = &t[..t.len() - 1];
        } else {
            return t;
        }
    }
}

/// True when the text has a # that starts a comment.
fn has_comment(line: &str) -> bool {
    if !line.contains('#') {
        return false;
    }
    let l = chars(line);
    let n = l.len();
    let mut quote = ' ';
    let mut prev = ' ';
    let mut i = 0;
    while i < n {
        let c = l[i];
        if quote == '\'' {
            if c == '\'' {
                quote = ' ';
            }
        } else if quote == '"' {
            if c == '\\' {
                i += 1;
            } else if c == '"' {
                quote = ' ';
            }
        } else if c == '\\' {
            i += 1;
        } else if c == '\'' || c == '"' {
            quote = c;
        } else if c == '#' && " \t;&|()".contains(prev) {
            return true;
        }
        prev = if i < n { l[i] } else { ' ' };
        i += 1;
    }
    false
}

/// What must follow `text` so that the next command is a statement of its own.
fn sep_after(text: &str) -> &'static str {
    if text.is_empty() || text.ends_with('\n') {
        return "";
    }
    if has_comment(text.rsplit('\n').next().unwrap_or("")) {
        return "\n";
    }
    if text.ends_with("\\;") {
        return " ; ";
    }
    if text.ends_with('&') && !text.ends_with("&&") {
        return " ";
    }
    "; "
}

const STATE_WORDS: [&str; 61] = [
    "cd", "pushd", "popd", "export", "set", "shopt", "unset", "declare", "typeset", "local", "readonly", "alias",
    "unalias", "umask", "ulimit", "trap", "source", ".", "eval", "exec", "read", "wait", "builtin", "command",
    "shift", "hash", "enable", "return", "exit", "break", "continue", ":", "let", "mapfile", "readarray", "getopts",
    "dirs", "fg", "bg", "disown", "history", "fc", "bind", "complete", "compgen", "coproc", "{", "}", "if", "then",
    "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "select",
];
const STATE_WORDS2: [&str; 5] = ["function", "!", "time", "[[", "(("];

/// text[i] is the ( after $ < or >; the index after the matching ).
fn skip_balanced(text: &C, mut i: usize) -> usize {
    let n = text.len();
    let mut depth = 0i64;
    while i < n {
        let c = text[i];
        if c == '\\' {
            i += 2;
            continue;
        }
        if c == '\'' {
            i = find(text, '\'', i + 1).map_or(n, |j| j + 1);
            continue;
        }
        if c == '"' {
            i += 1;
            while i < n && text[i] != '"' {
                i += if text[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            continue;
        }
        if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    n
}

pub(crate) enum Kind {
    Simple(Vec<String>),
    Group,
    Multi,
}

/// What one piece of plain-form text is.
pub(crate) fn scan_cmd(text: &str) -> Kind {
    let t = chars(text);
    let n = t.len();
    let mut i = 0;
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut grouped = false;
    while i < n {
        let c = t[i];
        if c == ' ' || c == '\t' {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else if c == '\\' {
            cur.extend(sl(&t, i, i + 2));
            i += 2;
        } else if c == '\'' {
            let j = find(&t, '\'', i + 1).map_or(n, |j| j + 1);
            cur.extend(sl(&t, i, j));
            i = j;
        } else if c == '"' {
            let mut j = i + 1;
            while j < n && t[j] != '"' {
                if t[j] == '\\' {
                    j += 1;
                } else if t[j] == '$' && at(&t, j + 1) == '(' {
                    j = skip_balanced(&t, j + 1).saturating_sub(1);
                }
                j += 1;
            }
            cur.extend(sl(&t, i, j + 1));
            i = j + 1;
        } else if c == '`' {
            let j = find(&t, '`', i + 1).map_or(n, |j| j + 1);
            cur.extend(sl(&t, i, j));
            i = j;
        } else if (c == '$' || c == '<' || c == '>') && at(&t, i + 1) == '(' {
            let j = skip_balanced(&t, i + 1);
            cur.extend(sl(&t, i, j));
            i = j;
        } else if c == '&' && (cur.ends_with(['<', '>']) || at(&t, i + 1) == '>') {
            cur.push(c);
            i += 1;
        } else if c == '(' && words.is_empty() && cur.is_empty() && !grouped {
            i = skip_balanced(&t, i);
            grouped = true;
        } else if ";&|\n()".contains(c) || (c == '#' && cur.is_empty()) {
            return Kind::Multi;
        } else {
            cur.push(c);
            i += 1;
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    if grouped {
        Kind::Group
    } else {
        Kind::Simple(words)
    }
}

/// True when `text`, lifted out of a child process or subshell, must keep its own ( ).
fn needs_scope(text: &str) -> bool {
    let words = match scan_cmd(text) {
        Kind::Group => return false,
        Kind::Multi => return true,
        Kind::Simple(w) => w,
    };
    for w in &words {
        let t = w.replace('\\', "");
        let base = t.trim_matches(['\'', '"']);
        if split_assign(w).is_some() && !w.starts_with(['\'', '"', '-']) {
            continue;
        }
        let after_digits = base.trim_start_matches(|c: char| c.is_ascii_digit());
        // the Python asks `x[:1] in "<>"`, which also holds when nothing is left
        let redirect = |t: &str| t.is_empty() || t.starts_with(['<', '>']);
        if redirect(base) || (base.starts_with(|c: char| c.is_ascii_digit()) && redirect(after_digits)) {
            continue;
        }
        return STATE_WORDS.contains(&base) || STATE_WORDS2.contains(&base);
    }
    true
}

fn iso(text: String) -> String {
    if text.is_empty() || !needs_scope(&text) {
        return text;
    }
    paren(&text)
}

/// ( text ) with the closing parenthesis on the same line unless a comment forces a new one.
fn paren(text: &str) -> String {
    let mut s = sep_after(text);
    if s == "; " || s == " ; " || s == " " {
        s = " ";
    }
    format!("( {text}{s})")
}

fn close_with(inner: &str, closer: &str) -> String {
    format!("{inner}{}{closer}", sep_after(inner))
}

fn join(parts: &[String]) -> R<String> {
    let mut out = String::new();
    for p in parts {
        if p.is_empty() {
            continue;
        }
        let p = if p.ends_with('\n') { p.as_str() } else { rstrip_sep(p) };
        // sep_after(out) looks only at the last line of what is there
        let sep = sep_after(&out);
        out.push_str(sep);
        out.push_str(p);
        if out.len() > MAX_OUT {
            return Err(E::Bail);
        }
    }
    Ok(out)
}

fn wrap(ctx: &mut Ctx, env: &mut Env, pre: &str, inner: String, post: &str, redirs: &[Redir]) -> R<String> {
    if redirs.is_empty() {
        return Ok(inner);
    }
    let rt = redir_plain(ctx, env, redirs)?;
    if !post.is_empty() {
        return Ok(format!("{pre}{}{rt}", close_with(&inner, post)));
    }
    Ok(format!("{pre}{inner}{rt}"))
}

fn redir_plain(ctx: &mut Ctx, env: &mut Env, redirs: &[Redir]) -> R<String> {
    let rt = build_redirs(ctx, env, redirs)?;
    Ok(rt.emit(ctx, false))
}

fn r_for(ctx: &mut Ctx, env: &mut Env, var: Option<&str>, items: Option<&[String]>, body: &List) -> R<String> {
    let mut e2 = env.clone();
    let mut texts = Vec::new();
    let mut unroll = None;
    if let (Some(v), Some(items)) = (var, items) {
        if is_funcname(v) {
            let mut words = Vec::new();
            for raw in items {
                words.extend(expand_word(ctx, env, raw, false, true)?);
                if words.len() > 65_536 {
                    return Err(E::Bail);
                }
            }
            if words.len() <= MAX_UNROLL && words.iter().all(|w| known(w)) {
                unroll = Some((v, words));
            }
        }
    }
    match unroll {
        Some((v, words)) => {
            for w in words {
                e2.insert(v.to_string(), Some(Rc::new(Val::S(to_data(&w)))));
                texts.push(r_list(ctx, &mut e2, body)?);
            }
        }
        None => {
            if let Some(v) = var.filter(|v| is_funcname(v)) {
                e2.insert(v.to_string(), None);
            }
            texts.push(r_list(ctx, &mut e2, body)?);
        }
    }
    invalidate(env, &e2);
    if let Some(v) = var {
        env.insert(v.to_string(), None);
    }
    join(&texts)
}

fn word_in(text: &C, name: &str) -> bool {
    let name = chars(name);
    let n = name.len();
    if n == 0 || text.len() < n {
        return false;
    }
    (0..=text.len() - n).any(|i| {
        text[i..i + n] == name[..]
            && (i == 0 || !name_char(text[i - 1]))
            && (i + n >= text.len() || !name_char(text[i + n]))
    })
}

/// Redirections of one command, evaluated: spelled text and what feeds stdin.
#[derive(Default)]
struct Rt {
    items: Vec<(String, Option<Rc<RefCell<Heredoc>>>, bool)>,
    stdin: Option<String>,
}

impl Rt {
    fn emit(&self, ctx: &mut Ctx, skip_stdin: bool) -> String {
        let mut out = Vec::new();
        for (spelled, h, is_lit) in &self.items {
            if skip_stdin && *is_lit {
                continue;
            }
            out.push(spelled.as_str());
            if let Some(h) = h {
                ctx.pending.push(h.borrow().written());
            }
        }
        if out.is_empty() {
            String::new()
        } else {
            format!(" {}", out.join(" "))
        }
    }
}

/// stdin text a heredoc / here-string redirect supplies, or None.
pub(crate) fn redir_stdin(ctx: &mut Ctx, env: &mut Env, r: &Redir) -> R<Option<String>> {
    if r.op == "<<" || r.op == "<<-" {
        if let Some(h) = &r.heredoc {
            let body = h.borrow().body();
            ctx.scan(body.len())?;
            return Ok(Some(body));
        }
    }
    if r.op == "<<<" {
        if let Some(w) = single_word(ctx, env, &r.target)? {
            return Ok(Some(vtext(&w) + "\n"));
        }
    }
    Ok(None)
}

fn build_redirs(ctx: &mut Ctx, env: &mut Env, redirs: &[Redir]) -> R<Rt> {
    let mut rt = Rt::default();
    // a redirection written before the command moves after it
    for r in redirs.iter().filter(|x| !x.lead).chain(redirs.iter().filter(|x| x.lead)) {
        ctx.tick(1)?;
        if r.op.ends_with("<<") || r.op.ends_with("<<-") {
            if let Some(h) = &r.heredoc {
                let body = h.borrow().body();
                ctx.scan(body.len())?;
                rt.items.push((format!("{}{}{}", r.op, r.gap, r.target), Some(h.clone()), true));
                rt.stdin = Some(body);
                continue;
            }
        }
        if r.op == "<<<" {
            let txt = redir_stdin(ctx, env, r)?;
            let w = single_word(ctx, env, &r.target)?;
            let sp = match &w {
                Some(w) if !w.is_empty() => spell(w),
                _ => r.target.clone(),
            };
            rt.items.push((format!("{}{}{}", r.op, r.gap, sp), None, true));
            if txt.is_some() {
                rt.stdin = txt;
            }
            continue;
        }
        let w = if r.op != "<&" && r.op != ">&" { single_word(ctx, env, &r.target)? } else { None };
        let sp = match &w {
            Some(w) if !w.is_empty() => spell(w),
            _ => r.target.clone(),
        };
        rt.items.push((format!("{}{}{}", r.op, r.gap, sp), None, false));
    }
    Ok(rt)
}

fn attach(ctx: &mut Ctx, text: String, rt: &Rt, skip_stdin: bool) -> String {
    let extra = rt.emit(ctx, skip_stdin);
    if extra.is_empty() || text.ends_with('\n') {
        return text;
    }
    if matches!(scan_cmd(&text), Kind::Group) {
        return text + &extra;
    }
    if text.contains([';', '&', '|', '\n']) {
        return format!("{{ {}{extra}", close_with(&text, "}"));
    }
    text + &extra
}

// ---- simple commands
/// Evaluate one NAME=value word. Returns (name or None, value, spelled).
fn do_assign(ctx: &mut Ctx, env: &mut Env, raw: &str, persist: bool) -> R<(Option<String>, Option<Rc<Val>>, String)> {
    let Some(sa) = split_assign(raw) else { return Ok((None, None, raw.into())) };
    let name = sa.name;
    let val = sa.value;
    if sa.sub.is_some() {
        if persist {
            env.insert(name.clone(), None);
        }
        return Ok((Some(name), None, raw.into()));
    }
    let old = env.get(&name).and_then(|v| v.clone());
    if val.starts_with('(') && val.ends_with(')') {
        let v = chars(&val);
        let elems = array_words(ctx, env, sl(&v, 1, v.len().saturating_sub(1)))?;
        // the elements' own expansions may have set the name (${x:=1}); read it again
        let old = env.get(&name).and_then(|v| v.clone());
        let value = match (elems, sa.plus, old.as_deref()) {
            (None, _, _) => None,
            (Some(e), true, Some(Val::A(a))) => {
                if a.len() + e.len() > 16_384 {
                    return Err(E::Bail);
                }
                ctx.tick(a.len() / 16)?;
                let mut all = a.clone();
                all.extend(e);
                Some(Rc::new(Val::A(all)))
            }
            (Some(_), true, _) => None,
            (Some(e), false, _) => Some(Rc::new(Val::A(e))),
        };
        if persist {
            env.insert(name.clone(), value.clone());
        }
        return Ok((Some(name), value, raw.into()));
    }
    drop(old);
    let parts = parse_parts(ctx, &chars(&val), false)?;
    let items = eval_parts(ctx, env, &parts, false, false, false)?;
    let word = assemble(items).into_iter().next().unwrap_or_default();
    let data = to_data(&word);
    ctx.tick(word.len() + 1)?;
    let mut ok = word_size(&word) <= MAX_VAR;
    if word.iter().any(|g| g.k == 'x' && !(g.v.starts_with('$') && !g.v.starts_with("$("))) {
        ok = false;
    }
    let mut value = if ok { Some(data) } else { None };
    if sa.plus && value.is_some() {
        let old = env.get(&name).and_then(|v| v.clone());
        value = match old.as_deref() {
            Some(Val::S(o)) if word_size(o) + word_size(value.as_deref().unwrap_or(&[])) <= MAX_VAR => {
                let mut all = o.clone();
                all.extend(value.unwrap_or_default());
                Some(to_data(&all))
            }
            _ => None,
        };
    }
    let value = value.map(|w| Rc::new(Val::S(w)));
    if persist {
        env.insert(name.clone(), value.clone());
    }
    Ok((Some(name), value, raw.into()))
}

fn array_words(ctx: &mut Ctx, env: &mut Env, inner: &C) -> R<Option<Vec<Word>>> {
    let rec = ctx.rec;
    let r = array_body(ctx, env, inner);
    match r {
        Err(E::Parse) => {
            ctx.rec = rec;
            Ok(None)
        }
        x => x,
    }
}

fn array_body(ctx: &mut Ctx, env: &mut Env, inner: &C) -> R<Option<Vec<Word>>> {
    let mut lx = Lexer::new(Rc::new(inner.to_vec()));
    let mut elems = Vec::new();
    loop {
        let t = lx.next(ctx)?;
        match t.kind {
            K::Eof => break,
            K::Nl => continue,
            K::W => {
                for w in expand_word(ctx, env, &t.text, false, true)? {
                    elems.push(to_data(&w));
                }
                if elems.len() > 16_384 {
                    return Err(E::Bail);
                }
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(elems))
}

fn r_simple(ctx: &mut Ctx, env: &mut Env, assigns: &[String], words: &[String], redirs: &[Redir], stdin: Stdin) -> R<String> {
    ctx.tick(3)?;
    if words.is_empty() {
        let mut texts = Vec::new();
        for a in assigns {
            texts.push(do_assign(ctx, env, a, true)?.2);
        }
        let rt = build_redirs(ctx, env, redirs)?;
        let txt = texts.join(" ") + &rt.emit(ctx, false);
        return Ok(strip(&txt).to_string());
    }
    let mut argv = Vec::new();
    let mut size = 0;
    for (idx, raw) in words.iter().enumerate() {
        let new = expand_word(ctx, env, raw, idx == 0, true)?;
        size += new.iter().flatten().map(|g| g.sp.len() + g.v.len() + 8).sum::<usize>();
        argv.extend(new);
        if size > MAX_OUT || argv.len() > 65_536 {
            return Err(E::Bail);
        }
    }
    if !argv.is_empty() {
        argv[0] = fix_cmd_word(std::mem::take(&mut argv[0]));
    }
    let mut pre: Env = Env::new();
    let mut kept = Vec::new();
    for a in assigns {
        let (name, value, sp) = do_assign(ctx, env, a, false)?;
        let Some(name) = name else { continue };
        if name.starts_with("CLAUDE_") || crate::perl::env_named(&name) {
            kept.push(sp);
        }
        pre.insert(name, value);
    }
    let rt = Rc::new(build_redirs(ctx, env, redirs)?);
    if argv.is_empty() {
        let txt = kept.join(" ") + &rt.emit(ctx, false);
        return Ok(strip(&txt).to_string());
    }
    let info = Run { rt, kept, pre, stdin, used_stdin: Used::No };
    run_argv(ctx, env, argv, info)
}

/// /[u]sr/[b]in/rm -> rm
fn fix_cmd_word(word: Word) -> Word {
    if !known(&word) {
        return word;
    }
    let t = chars(&vtext(&word));
    if !t.contains(&'[') || !t.contains(&']') {
        return word;
    }
    let mut out = String::new();
    let n = t.len();
    let mut i = 0;
    let mut changed = false;
    while i < n {
        if t[i] == '[' && i + 2 < n && t[i + 2] == ']' && !"!^]-[\\".contains(t[i + 1]) {
            out.push(t[i + 1]);
            i += 3;
            changed = true;
        } else {
            out.push(t[i]);
            i += 1;
        }
    }
    if !changed {
        return word;
    }
    for d in SYS_BIN {
        if let Some(rest) = out.strip_prefix(d) {
            if !rest.contains('/') {
                out = rest.to_string();
                break;
            }
        }
    }
    vec![seg('r', out.clone(), out)]
}

#[derive(PartialEq, Clone, Copy)]
enum Used {
    No,
    Redir,
    Pipe,
}

struct Run {
    rt: Rc<Rt>,
    kept: Vec<String>,
    pre: Env,
    stdin: Stdin,
    used_stdin: Used,
}

impl Run {
    fn bare() -> Run {
        Run { rt: Rc::new(Rt::default()), kept: Vec::new(), pre: Env::new(), stdin: None, used_stdin: Used::No }
    }

    /// Literal text a shell would read: a heredoc / here-string redirect, or the piped literal.
    fn stdin_text(&mut self, ctx: &mut Ctx) -> R<Option<String>> {
        if let Some(s) = &self.rt.stdin {
            self.used_stdin = Used::Redir;
            return Ok(Some(s.clone()));
        }
        if let Some(lazy) = &self.stdin {
            let b = lazy.borrow_mut().get(ctx)?;
            if let Some(b) = b {
                self.used_stdin = Used::Pipe;
                return Ok(Some(to_text(&b)));
            }
            if lazy.borrow().big {
                ctx.gave_up = true;
            }
        }
        Ok(None)
    }
}

fn run_argv(ctx: &mut Ctx, env: &mut Env, mut argv: Vec<Word>, info: Run) -> R<String> {
    ctx.tick(2)?;
    let mut kept = info.kept.clone();
    let mut pre = info.pre.clone();
    let mut steps = 0;
    let mut spawned = false;
    while !argv.is_empty() && known(&argv[0]) && steps < 12 {
        steps += 1;
        let vals: Vec<String> = argv.iter().map(|w| vtext(w)).collect();
        let name = basename(&vals[0]);
        let mut spawner = SPAWNERS.contains(&name);
        let r = if let Some(r) = wrapper(name, &vals) {
            r
        } else if name.to_lowercase().contains("perl") && !pre.keys().any(|k| crate::perl::env_named(k)) {
            spawner = true;
            w_perl(ctx, &vals)
        } else {
            None
        };
        let Some((idx, aidx)) = r else { break };
        if spawner {
            spawned = true;
        }
        if idx >= argv.len() {
            break;
        }
        for a in aidx {
            let nm = vals[a].split('=').next().unwrap_or("");
            if nm.starts_with("CLAUDE_") || crate::perl::env_named(nm) {
                kept.push(spell(&argv[a]));
            }
            if let Some(sa) = split_assign(&vals[a]) {
                pre.entry(sa.name).or_insert_with(|| Some(Rc::new(Val::S(to_data(&[q(sa.value)])))));
            }
        }
        argv.drain(..idx);
        argv[0] = tidy_cmdword(&argv[0]);
        ctx.tick(argv.len() / 16)?;
    }
    let mut info2 = Run { rt: info.rt.clone(), kept: kept.clone(), pre, stdin: info.stdin.clone(), used_stdin: Used::No };
    let mut res = None;
    if !argv.is_empty() && known(&argv[0]) {
        let vals: Vec<String> = argv.iter().map(|w| vtext(w)).collect();
        let name = basename(&vals[0]).to_string();
        res = dispatch(ctx, env, &name, &vals, &argv, &mut info2)?;
    }
    if let Some(mut res) = res {
        if spawned {
            res = iso(res);
        }
        return Ok(attach(ctx, res, &info.rt, info2.used_stdin == Used::Redir));
    }
    let mut words = argv.iter().map(|w| spell(w)).collect::<Vec<_>>().join(" ");
    if spawned && kept.is_empty() {
        words = iso(words);
    }
    let mut spelled = kept.clone();
    spelled.push(words);
    let mut text = fit(spelled.join(" "))?;
    let extra = run_code(ctx, &argv, &mut info2)?;
    // after a here-document whose body is still to come nothing can be put in: plain() adds it
    if extra.is_empty() || !ctx.pending.is_empty() {
        return Ok(text + &info.rt.emit(ctx, false));
    }
    if ctx.show_code == Show::Instead {
        let program: String = ctx.programs.iter().flat_map(|p| [p.text.as_str(), "\n"]).collect();
        let short = |w: &Word| {
            let v = vtext(w);
            if v.chars().count() < 20 || !program.contains(&v) { spell(w) } else { "''".into() }
        };
        let words = argv.iter().map(short).collect::<Vec<_>>().join(" ");
        kept.push(if spawned && kept.is_empty() { iso(words) } else { words });
        return fit(kept.join(" ") + &info.rt.emit(ctx, info2.used_stdin == Used::Redir) + "\n" + &extra);
    }
    text += &info.rt.emit(ctx, false);
    if info.rt.items.iter().any(|(_, h, _)| h.as_ref().is_some_and(|h| !h.borrow().closed)) {
        return fit(extra + "\n" + &text); // a here-document with no end takes in all that follows it
    }
    if !ctx.pending.is_empty() {
        text.push('\n');
        text.push_str(&ctx.pending.concat());
        text.pop();
        ctx.pending.clear();
    }
    fit(text + "\n" + &extra)
}

/// The commands that a program in another language starts, re-spelled, or "".
fn run_code(ctx: &mut Ctx, argv: &[Word], info: &mut Run) -> R<String> {
    let Some(first) = argv.first().filter(|w| known(w)) else { return Ok(String::new()) };
    let Some(lang) = lang_of(basename(&vtext(first))) else { return Ok(String::new()) };
    let args: Vec<String> = argv[1..].iter().map(|w| vtext(w)).collect();
    let commands = code_commands(ctx, lang, &args, |ctx| info.stdin_text(ctx))?;
    run_commands(ctx, &commands, |ctx, text| run_text(ctx, &mut Env::new(), text, Text::default(), None))
}

fn dispatch(ctx: &mut Ctx, env: &mut Env, name: &str, vals: &[String], argv: &[Word], info: &mut Run) -> R<Option<String>> {
    if SHELLS.contains(&name) {
        return run_shell(ctx, env, vals, argv, info);
    }
    if name.to_lowercase().contains("perl") {
        if let Some((k, true)) = crate::perl::skip(vals, ctx.perl_env) {
            // perl's exec of one word with a shell character runs it as /bin/sh -c WORD
            ctx.perl_unwrapped = true;
            let fresh = known_only(&info.pre);
            let text = vals[k..].join(" ");
            let opts = Text { share: false, base: None, pos: None, arg0: Some(vec![q("sh")]), fresh };
            let res = run_text(ctx, env, &text, opts, Some(&argv[k..k + 1]))?;
            return Ok(res.map(iso));
        }
    }
    if name == "eval" {
        let mut args = &vals[1..];
        if args.first().is_some_and(|a| a == "--") {
            args = &args[1..];
        }
        if args.is_empty() {
            return Ok(None);
        }
        let text = args.join(" ");
        return run_text(ctx, env, &text, Text { share: true, ..Text::default() }, Some(&argv[1..]));
    }
    if name == "trap" {
        let mut a = &vals[1..];
        if a.first().is_some_and(|x| x == "--") {
            a = &a[1..];
        }
        if a.len() >= 2 && !a[0].is_empty() && a[0] != "-" && !a[0].starts_with('-') {
            let base = env.clone();
            let opts = Text { base: Some(base), ..Text::default() };
            let Some(r) = run_text(ctx, env, &a[0], opts, Some(&argv[1..]))? else { return Ok(None) };
            let exit = a[1..].iter().any(|x| {
                let u = x.to_uppercase();
                let u = u.strip_prefix("SIG").unwrap_or(&u);
                u == "EXIT" || u == "0"
            });
            if exit {
                if let Some(top) = ctx.exit_traps.last_mut() {
                    *top = vec![r];
                }
                return Ok(Some(String::new()));
            }
            return Ok(Some(paren(&r)));
        }
        return Ok(None);
    }
    if name == "." || name == "source" {
        if argv.len() >= 2 && argv[1].first().is_some_and(|g| g.k == 'x') && vals[1].starts_with("<(") {
            if let Some(lit) = procsub_text(ctx, env, &vals[1])? {
                return run_text(ctx, env, &lit, Text { share: true, ..Text::default() }, None);
            }
        }
        return Ok(None);
    }
    if matches!(name, "awk" | "gawk" | "mawk" | "nawk") {
        return run_awk(ctx, env, vals);
    }
    if name == "sed" {
        return run_sed(ctx, env, vals);
    }
    if name == "git" {
        return run_git(ctx, env, vals, argv);
    }
    if name == "find" {
        return run_find(ctx, env, vals, argv, info);
    }
    if name == "xargs" {
        return run_xargs(ctx, env, vals, argv, info);
    }
    if ctx.funcs.contains_key(name) && ctx.fdepth < 4 {
        return run_function(ctx, env, name, argv);
    }
    if name == "set" && vals.len() >= 2 && vals[1] == "--" && argv[2..].iter().all(|w| known(w)) {
        ctx.pos = Some(argv[2..].iter().map(|w| to_data(w)).collect());
        return Ok(None);
    }
    if matches!(name, "export" | "local" | "declare" | "readonly" | "typeset") {
        for v in &vals[1..] {
            if split_assign(v).is_some() && !v.starts_with('-') {
                do_assign(ctx, env, v, true)?;
            }
        }
        return Ok(None);
    }
    Ok(None)
}

fn known_only(pre: &Env) -> Env {
    pre.iter().filter(|(_, v)| v.is_some()).map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn procsub_text(ctx: &mut Ctx, env: &mut Env, v: &str) -> R<Option<String>> {
    let Some(inner) = v.strip_prefix("<(").and_then(|x| x.strip_suffix(')')) else { return Ok(None) };
    // cmdsub_literal without stripping the trailing newline
    let rec = ctx.rec;
    let nest = ctx.nest;
    let lst = match Parser::new(ctx, chars(inner)).and_then(|mut p| p.parse_all(ctx)) {
        Ok(l) => l,
        Err(E::Parse) => {
            ctx.rec = rec;
            ctx.nest = nest;
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let Some(cmds) = lone_simple(&lst) else { return Ok(None) };
    Ok(stream_of(ctx, &mut env.clone(), cmds, false)?.map(|d| to_text(&d)))
}

#[derive(Default)]
struct Text {
    share: bool,
    base: Option<Env>,
    pos: Option<Vec<Word>>,
    arg0: Option<Word>,
    fresh: Env,
}

/// Render `text` as shell commands, one level deeper; None when it does not parse.
fn run_text(ctx: &mut Ctx, env: &mut Env, text: &str, opts: Text, argv: Option<&[Word]>) -> R<Option<String>> {
    if !ctx.perl_env && crate::perl::env_named(text) {
        ctx.perl_env = true;
    }
    let share = opts.share;
    let based = opts.base.is_some();
    let r = run_text_inner(ctx, env, text, opts)?;
    let Some(r) = r else { return Ok(None) };
    if let Some(argv) = argv {
        if norm(&r) == norm(text) && !argv.iter().all(|w| known(w)) {
            return Ok(None);
        }
    }
    Ok(Some(if !share && !based { iso(r) } else { r }))
}

fn run_text_inner(ctx: &mut Ctx, env: &mut Env, text: &str, opts: Text) -> R<Option<String>> {
    if ctx.depth >= MAX_TEXT_DEPTH || (text.len() > MAX_DECODED && text.chars().count() > MAX_DECODED) {
        ctx.gave_up = true;
        return Ok(None);
    }
    ctx.depth += 1;
    let saved_pending = std::mem::take(&mut ctx.pending);
    let saved_pos = ctx.pos.clone();
    let saved_arg0 = ctx.arg0.clone();
    let r = (|| {
        if let Some(pos) = opts.pos {
            ctx.pos = Some(pos);
            ctx.arg0 = opts.arg0;
        }
        let rec = ctx.rec;
        let nest = ctx.nest;
        let lst = match Parser::new(ctx, chars(text)).and_then(|mut p| p.parse_all(ctx)) {
            Ok(l) => l,
            Err(E::Parse) => {
                ctx.rec = rec;
                ctx.nest = nest;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let out = if opts.share {
            r_list(ctx, env, &lst)?
        } else {
            let mut e2 = opts.base.unwrap_or(opts.fresh);
            r_scope(ctx, &mut e2, &lst)?
        };
        let out = brace_text(&out);
        Ok(if out.is_empty() { None } else { Some(out) })
    })();
    ctx.depth -= 1;
    ctx.pending = saved_pending;
    ctx.pos = saved_pos;
    ctx.arg0 = saved_arg0;
    r
}

fn run_shell(ctx: &mut Ctx, env: &mut Env, vals: &[String], argv: &[Word], info: &mut Run) -> R<Option<String>> {
    let n = vals.len();
    let mut i = 1;
    let mut cflag = false;
    let mut sflag = false;
    while i < n {
        let a = vals[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a.chars().count() > 1 && a.starts_with(['-', '+']) {
            if a.starts_with("--") {
                i += if a == "--rcfile" || a == "--init-file" { 2 } else { 1 };
                continue;
            }
            let body = &a[1..];
            let dash = a.starts_with('-');
            if dash && body.contains('n') {
                return Ok(None);
            }
            if dash && body.contains('c') {
                cflag = true;
            }
            if dash && body.contains('s') {
                sflag = true;
            }
            i += 1;
            if matches!(a, "-o" | "+o" | "-O" | "+O") {
                i += 1;
            }
            continue;
        }
        break;
    }
    let fresh = known_only(&info.pre);
    let tail = |from: usize| -> Vec<Word> { argv[from.min(argv.len())..].iter().map(|w| to_data(w)).collect() };
    if cflag {
        if i >= n {
            return Ok(None);
        }
        let rest = &argv[i + 1..];
        let arg0 = if rest.is_empty() { vec![q(vals[0].clone())] } else { to_data(&rest[0]) };
        let pos = tail(i + 2);
        let opts = Text { pos: Some(pos), arg0: Some(arg0), fresh, ..Text::default() };
        return run_text(ctx, env, &vals[i], opts, Some(&argv[i..i + 1]));
    }
    if i < n && !sflag {
        if vals[i].starts_with("<(") {
            if let Some(t) = procsub_text(ctx, env, &vals[i])? {
                let opts = Text { pos: Some(tail(i + 1)), arg0: Some(vec![q("sh")]), fresh, ..Text::default() };
                return run_text(ctx, env, &t, opts, None);
            }
        }
        return Ok(None);
    }
    let Some(t) = info.stdin_text(ctx)? else { return Ok(None) };
    let opts = Text {
        pos: if sflag { Some(tail(i)) } else { None },
        arg0: if sflag { Some(vec![q("sh")]) } else { None },
        fresh,
        ..Text::default()
    };
    let Some(r) = run_text(ctx, env, &t, opts, None)? else {
        info.used_stdin = Used::No;
        return Ok(None);
    };
    if info.used_stdin == Used::Pipe {
        ctx.consumed = true;
    }
    Ok(Some(r))
}

fn run_function(ctx: &mut Ctx, env: &mut Env, name: &str, argv: &[Word]) -> R<Option<String>> {
    let Some(body) = ctx.funcs.get(name).cloned() else { return Ok(None) };
    let saved_pos = ctx.pos.take();
    let saved_arg0 = ctx.arg0.take();
    ctx.pos = Some(argv[1..].iter().map(|w| to_data(w)).collect());
    ctx.arg0 = Some(vec![q(name)]);
    ctx.fdepth += 1;
    let r = r_command(ctx, env, &body, None);
    ctx.fdepth -= 1;
    ctx.pos = saved_pos;
    ctx.arg0 = saved_arg0;
    Ok(Some(r?).filter(|s| !s.is_empty()))
}

/// Literal arguments of system("...") calls in an awk program.
fn awk_programs(ctx: &mut Ctx, prog: &str) -> R<Vec<String>> {
    let p = chars(prog);
    let mut out = Vec::new();
    let mut i = 0;
    let n = p.len();
    while let Some(j) = find_str(&p, "system", i) {
        let mut k = j + 6;
        let blank = |k: usize| k < n && (p[k] == ' ' || p[k] == '\t');
        while blank(k) {
            k += 1;
        }
        if k < n && p[k] == '(' {
            k += 1;
            while blank(k) {
                k += 1;
            }
            if k < n && p[k] == '"' {
                k += 1;
                let mut buf = String::new();
                let from = k;
                while k < n && p[k] != '"' {
                    if p[k] == '\\' && k + 1 < n {
                        match p[k + 1] {
                            'n' => buf.push('\n'),
                            't' => buf.push('\t'),
                            '"' => buf.push('"'),
                            '\\' => buf.push('\\'),
                            '/' => buf.push('/'),
                            e => {
                                buf.push('\\');
                                buf.push(e);
                            }
                        }
                        k += 2;
                    } else {
                        buf.push(p[k]);
                        k += 1;
                    }
                }
                ctx.scan(k - from)?;
                if k < n {
                    out.push(buf);
                }
            }
        }
        i = j + 6;
        ctx.tick(1)?;
    }
    Ok(out)
}

fn run_texts(ctx: &mut Ctx, env: &mut Env, cmds: &[String]) -> R<Option<String>> {
    let mut outs = Vec::new();
    for c in cmds {
        match run_text(ctx, env, c, Text::default(), None)? {
            Some(r) => outs.push(r),
            None => return Ok(None),
        }
    }
    join(&outs).map(Some)
}

fn run_awk(ctx: &mut Ctx, env: &mut Env, vals: &[String]) -> R<Option<String>> {
    let mut i = 1;
    let n = vals.len();
    while i < n {
        let a = vals[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-F" || a == "-v" {
            i += 2;
        } else if a == "-f" {
            return Ok(None);
        } else if a.starts_with('-') && a.chars().count() > 1 {
            i += 1;
        } else {
            break;
        }
    }
    let Some(prog) = vals.get(i) else { return Ok(None) };
    let cmds = awk_programs(ctx, prog)?;
    if cmds.is_empty() {
        return Ok(None);
    }
    run_texts(ctx, env, &cmds)
}

fn run_sed(ctx: &mut Ctx, env: &mut Env, vals: &[String]) -> R<Option<String>> {
    let mut scripts: Vec<String> = Vec::new();
    let mut i = 1;
    let n = vals.len();
    let mut explicit = false;
    while i < n {
        let a = vals[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-e" || a == "--expression" {
            if i + 1 < n {
                scripts.push(vals[i + 1].clone());
            }
            explicit = true;
            i += 2;
        } else if a.starts_with("-e") && a.chars().count() > 2 {
            scripts.push(a[2..].to_string());
            explicit = true;
            i += 1;
        } else if a == "-f" || a == "--file" {
            return Ok(None);
        } else if a.starts_with('-') && a.chars().count() > 1 {
            i += 1;
        } else {
            break;
        }
    }
    if !explicit && i < n {
        scripts.push(vals[i].clone());
    }
    let mut cmds = Vec::new();
    for sc in &scripts {
        for line in sc.split('\n') {
            ctx.tick(line.chars().count() / 8 + 1)?;
            let t = chars(line.trim_start_matches([' ', '\t', ';', '{']));
            let mut k = 0;
            while k < t.len() && (t[k].is_ascii_digit() || "$,~+!".contains(t[k])) {
                k += 1;
            }
            let t2: Vec<char> = t[k..].iter().copied().skip_while(|&c| c == ' ' || c == '\t').collect();
            if t2.first() == Some(&'e') && (t2.len() == 1 || t2[1] == ' ' || t2[1] == '\t') {
                let c = st(&t2[1..]);
                let c = strip(&c);
                if !c.is_empty() {
                    cmds.push(c.to_string());
                }
                continue;
            }
            if t2.first() == Some(&'s') && t2.len() > 3 {
                let d = t2[1];
                if crate::pyutil::isalnum(d) || " \t\\\n".contains(d) {
                    continue;
                }
                let mut parts: Vec<String> = Vec::new();
                let mut cur = String::new();
                let mut m = 2;
                while m < t2.len() && parts.len() < 3 {
                    let ch = t2[m];
                    if ch == '\\' && m + 1 < t2.len() {
                        cur.extend(&t2[m..m + 2]);
                        m += 2;
                        continue;
                    }
                    if ch == d {
                        parts.push(std::mem::take(&mut cur));
                    } else {
                        cur.push(ch);
                    }
                    m += 1;
                }
                if parts.len() >= 2 {
                    let first_bit = |s: &str| -> String {
                        let s = s.split(';').next().unwrap_or("");
                        strip(s.split('}').next().unwrap_or("")).to_string()
                    };
                    let flags = if parts.len() == 2 {
                        first_bit(&(cur.clone() + &st(sl(&t2, m, t2.len()))))
                    } else {
                        cur.clone()
                    };
                    let rep = parts[1].replace(&format!("\\{d}"), &d.to_string());
                    if flags.contains('e') && !rep.is_empty() && !rep.contains('\\') && !rep.contains('&') {
                        cmds.push(rep);
                    }
                }
            }
        }
    }
    if cmds.is_empty() {
        return Ok(None);
    }
    run_texts(ctx, env, &cmds)
}

fn run_git(ctx: &mut Ctx, env: &mut Env, vals: &[String], argv: &[Word]) -> R<Option<String>> {
    let mut aliases = std::collections::HashMap::new();
    let mut i = 1;
    let n = vals.len();
    let mut alias = |kv: &str| {
        if let Some(rest) = kv.strip_prefix("alias.") {
            if let Some((k, v)) = rest.split_once('=') {
                aliases.insert(k.to_string(), v.to_string());
            }
        }
    };
    while i < n {
        let a = vals[i].as_str();
        if a == "-c" && i + 1 < n {
            alias(&vals[i + 1]);
            i += 2;
        } else if a.starts_with("-c") && a.chars().count() > 2 {
            alias(&a[2..]);
            i += 1;
        } else if matches!(a, "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path") {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    if i >= n {
        return Ok(None);
    }
    let Some(cmd) = aliases.get(&vals[i]).and_then(|c| c.strip_prefix('!')) else { return Ok(None) };
    let cmd = cmd.to_string();
    let Some(r) = run_text(ctx, env, &cmd, Text::default(), None)? else { return Ok(None) };
    let rest: Vec<String> = argv[i + 1..].iter().map(|w| spell(w)).collect();
    if !rest.is_empty() {
        if r.contains([';', '&', '|', '\n']) {
            return Ok(Some(r));
        }
        return Ok(Some(format!("{r} {}", rest.join(" "))));
    }
    Ok(Some(r))
}

/// (start, end) word ranges after -exec / -execdir / -ok / -okdir up to \; or {} +.
fn exec_clauses(vals: &[String]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = vals.len();
    while i < n {
        if matches!(vals[i].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            let mut j = i + 1;
            while j < n && !(vals[j] == ";" || (vals[j] == "+" && j > i + 1 && vals[j - 1] == "{}")) {
                j += 1;
            }
            if j < n {
                out.push((i + 1, j));
            }
            i = j;
        }
        i += 1;
    }
    out
}

fn run_find(ctx: &mut Ctx, env: &mut Env, vals: &[String], argv: &[Word], info: &Run) -> R<Option<String>> {
    let clauses = exec_clauses(vals);
    if clauses.is_empty() {
        return Ok(None);
    }
    let mut inner = Vec::new();
    for (a, b) in clauses {
        let sub = &argv[a..b];
        if sub.is_empty() {
            continue;
        }
        ctx.tick(sub.len() / 4)?;
        let r = run_argv(ctx, env, sub.to_vec(), Run::bare())?;
        inner.push(iso(r));
    }
    let mut words = info.kept.clone();
    words.extend(argv.iter().map(|w| spell(w)));
    let mut all = vec![words.join(" ")];
    all.extend(inner);
    join(&all).map(Some)
}

const XARGS_ARG: [&str; 11] = ["-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "-l", "-R", "-S"];

fn bare(t: &str) -> String {
    if t.starts_with('~') {
        t.into()
    } else {
        quote_min(t, false)
    }
}

fn run_xargs(ctx: &mut Ctx, env: &mut Env, vals: &[String], argv: &[Word], info: &mut Run) -> R<Option<String>> {
    if ctx.xargs >= 300 {
        ctx.gave_up = true;
        return Ok(None);
    }
    ctx.xargs += 1;
    let out = one_xargs(ctx, env, vals, argv, info);
    ctx.xargs -= 1;
    out
}

fn one_xargs(ctx: &mut Ctx, env: &mut Env, vals: &[String], argv: &[Word], info: &mut Run) -> R<Option<String>> {
    let mut i = 1;
    let n = vals.len();
    let mut repl: Option<String> = None;
    while i < n {
        let a = vals[i].as_str();
        let long = a.chars().count() > 2;
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-I" && i + 1 < n {
            repl = Some(vals[i + 1].clone());
            i += 2;
        } else if a.starts_with("-I") && long {
            repl = Some(a[2..].to_string());
            i += 1;
        } else if a == "-i" {
            repl = Some("{}".into());
            i += 1;
        } else if a.starts_with("-i") && long && !a.starts_with("--") {
            repl = Some(a[2..].to_string());
            i += 1;
        } else if XARGS_ARG.contains(&a) {
            i += 2;
        } else if a.starts_with('-') && a.chars().count() > 1 {
            i += 1;
        } else {
            break;
        }
    }
    if i >= n {
        return Ok(None);
    }
    let sub = &argv[i..];
    let mut lines: Option<Vec<String>> = None;
    if let Some(lazy) = info.stdin.clone() {
        let data = lazy.borrow_mut().get(ctx)?;
        if data.is_none() && lazy.borrow().big {
            ctx.gave_up = true;
        }
        if let Some(data) = data {
            lines = Some(to_text(&data).split('\n').filter(|x| !x.is_empty()).map(String::from).collect());
        }
    }
    let spelled: Vec<String> = sub.iter().map(|w| spell(w)).collect();
    if let Some(lines) = lines.filter(|l| l.len() <= MAX_UNROLL) {
        let mut outs = Vec::new();
        if let Some(repl) = repl.filter(|r| !r.is_empty()) {
            for line in &lines {
                let with = bare(line);
                let mut size = 0;
                let mut words = Vec::new();
                for w in &spelled {
                    size += w.len() + (w.len() / repl.len()) * with.len();
                    if size > MAX_OUT {
                        return Err(E::Bail);
                    }
                    words.push(w.replace(&repl, &with));
                }
                let text = words.join(" ");
                ctx.scan(text.len())?;
                match run_text(ctx, env, &text, Text::default(), None)? {
                    Some(r) => outs.push(r),
                    None => return Ok(None),
                }
            }
        } else {
            let mut words = spelled.clone();
            for line in &lines {
                words.extend(split_ws(line).iter().map(|t| bare(t)));
            }
            let text = fit(words.join(" "))?;
            match run_text(ctx, env, &text, Text::default(), None)? {
                Some(r) => outs.push(r),
                None => return Ok(None),
            }
        }
        return join(&outs).map(Some);
    }
    ctx.tick(sub.len() / 4)?;
    let r = run_argv(ctx, env, sub.to_vec(), Run::bare())?;
    if norm(&r) == norm(&spelled.join(" ")) {
        return Ok(None);
    }
    Ok(Some(iso(r)))
}

// ---- wrappers: (index of the wrapped command, indexes of VAR=val words)
const SPAWNERS: [&str; 10] = ["env", "nohup", "nice", "ionice", "timeout", "stdbuf", "setsid", "busybox", "sudo", "doas"];

type Wrapped = Option<(usize, Vec<usize>)>;

/// None when `name` is not a wrapper; Some(None) when its arguments are not ones it is looked through with.
fn wrapper(name: &str, v: &[String]) -> Option<Wrapped> {
    Some(match name {
        "env" => w_env(v),
        "command" => w_command(v),
        "builtin" | "nohup" | "busybox" => Some((if v.len() > 1 && v[1] == "--" { 2 } else { 1 }, Vec::new())),
        "exec" => Some((skip_options(v, &["-c", "-l"], &["-a"], |_| false), Vec::new())),
        "nice" => w_nice(v),
        "ionice" => w_ionice(v),
        "timeout" | "gtimeout" => w_timeout(v),
        "time" => Some((skip_options(v, &["-p", "-v", "-l", "-a", "--portability", "--verbose", "--append"], &["-f", "-o", "--format", "--output"], |_| false), Vec::new())),
        "stdbuf" => Some((
            skip_options(v, &[], &["-i", "-o", "-e"], |a| {
                (["-i", "-o", "-e"].iter().any(|p| a.starts_with(p)) && a.chars().count() > 2)
                    || ["--input=", "--output=", "--error="].iter().any(|p| a.starts_with(p))
            }),
            Vec::new(),
        )),
        "setsid" => Some((skip_options(v, &["-c", "-f", "-w", "--ctty", "--fork", "--wait"], &[], |_| false), Vec::new())),
        "sudo" => w_sudo(v),
        "doas" => w_doas(v),
        _ => return None,
    })
}

/// Skip flags (one word), valued options (two) and glued forms; stop after --.
fn skip_options(v: &[String], one: &[&str], two: &[&str], glued: impl Fn(&str) -> bool) -> usize {
    let mut i = 1;
    while i < v.len() {
        let a = v[i].as_str();
        if two.contains(&a) {
            i += 2;
        } else if one.contains(&a) || glued(a) {
            i += 1;
        } else {
            if a == "--" {
                i += 1;
            }
            break;
        }
    }
    i
}

fn w_env(v: &[String]) -> Wrapped {
    let mut i = 1;
    let mut aidx = Vec::new();
    while i < v.len() {
        let a = v[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if matches!(a, "-i" | "-0" | "-v" | "--ignore-environment" | "--null" | "--debug" | "-") {
            i += 1;
        } else if matches!(a, "-u" | "-C" | "--unset" | "--chdir") {
            i += 2;
        } else if a.starts_with("-u") || a.starts_with("-C") || a.starts_with("--unset=") || a.starts_with("--chdir=") {
            i += 1;
        } else if a.starts_with("-S") || a.starts_with("--split-string") || (a.starts_with('-') && a.chars().count() > 1) {
            return None;
        } else if split_assign(a).is_some() {
            aidx.push(i);
            i += 1;
        } else {
            break;
        }
    }
    Some((i, aidx))
}

fn w_command(v: &[String]) -> Wrapped {
    let mut i = 1;
    while i < v.len() {
        if v[i] == "-p" {
            i += 1;
        } else if v[i] == "--" {
            i += 1;
            break;
        } else if v[i] == "-v" || v[i] == "-V" {
            return None;
        } else {
            break;
        }
    }
    Some((i, Vec::new()))
}

/// t.lstrip("-+").isdigit()
fn signed_digits(t: &str) -> bool {
    let t = t.trim_start_matches(['-', '+']);
    !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())
}

fn w_nice(v: &[String]) -> Wrapped {
    let mut i = 1;
    while i < v.len() {
        let a = v[i].as_str();
        if a == "-n" {
            i += 2;
        } else if a.starts_with("--adjustment=")
            || (a.starts_with("-n") && signed_digits(&a[2..]))
            || (a.starts_with('-') && signed_digits(&a[1..]) && a.len() > 1)
        {
            i += 1;
        } else if a == "--" {
            i += 1;
            break;
        } else {
            break;
        }
    }
    Some((i, Vec::new()))
}

fn w_ionice(v: &[String]) -> Wrapped {
    let mut i = 1;
    while i < v.len() {
        let a = v[i].as_str();
        if matches!(a, "-c" | "-n" | "--class" | "--classdata") {
            i += 2;
        } else if a == "-t" || a == "--ignore" || a.starts_with("-c") || a.starts_with("-n") || a.starts_with("--class=") || a.starts_with("--classdata=") {
            i += 1;
        } else if matches!(a, "-p" | "-P" | "-u" | "-pu") {
            return None;
        } else {
            if a == "--" {
                i += 1;
            }
            break;
        }
    }
    Some((i, Vec::new()))
}

fn w_timeout(v: &[String]) -> Wrapped {
    let mut i = 1;
    while i < v.len() {
        let a = v[i].as_str();
        if matches!(a, "-s" | "-k" | "--signal" | "--kill-after") {
            i += 2;
        } else if a.starts_with("--signal=")
            || a.starts_with("--kill-after=")
            || (a.starts_with("-s") && a.chars().count() > 2)
            || (a.starts_with("-k") && a.chars().count() > 2)
            || matches!(a, "--preserve-status" | "--foreground" | "-v" | "--verbose")
        {
            i += 1;
        } else if a == "--" {
            i += 1;
            break;
        } else if a.starts_with('-') && a.chars().count() > 1 {
            return None;
        } else {
            break;
        }
    }
    Some((i + 1, Vec::new()))
}

const SUDO_ARG: [&str; 25] = [
    "-u", "-g", "-h", "-C", "-D", "-p", "-r", "-t", "-T", "-U", "-R", "--user", "--group", "--host", "--close-from",
    "--chdir", "--prompt", "--role", "--type", "--command-timeout", "--other-user", "--chroot", "-u", "-g", "-h",
];

fn w_sudo(v: &[String]) -> Wrapped {
    let mut i = 1;
    let mut aidx = Vec::new();
    while i < v.len() {
        let a = v[i].as_str();
        let c: Vec<char> = a.chars().take(3).collect();
        if a == "--" {
            i += 1;
            break;
        }
        if SUDO_ARG.contains(&a) {
            i += 2;
        } else if a.starts_with("--") && a.contains('=') {
            i += 1;
        } else if matches!(a, "-s" | "-i" | "-e" | "-l" | "-v" | "-V" | "-K" | "-k" | "--shell" | "--login" | "--edit" | "--list") {
            return None;
        } else if c.len() > 2 && c[0] == '-' && c[1] != '-' && SUDO_ARG.contains(&format!("-{}", c[1]).as_str()) {
            i += 1;
        } else if a.starts_with('-') && c.len() > 1 {
            if a.chars().skip(1).any(|ch| "sielvVKk".contains(ch)) {
                return None;
            }
            let last = a.chars().last().unwrap_or('-');
            i += if SUDO_ARG.contains(&format!("-{last}").as_str()) { 2 } else { 1 };
        } else if split_assign(a).is_some() {
            aidx.push(i);
            i += 1;
        } else {
            break;
        }
    }
    Some((i, aidx))
}

fn w_doas(v: &[String]) -> Wrapped {
    let mut i = 1;
    while i < v.len() {
        let a = v[i].as_str();
        if a == "-u" || a == "-C" {
            i += 2;
        } else if a == "-n" || a == "-L" {
            i += 1;
        } else if a == "-s" {
            return None;
        } else if a == "--" {
            i += 1;
            break;
        } else if a.starts_with('-') && a.chars().count() > 1 {
            return None;
        } else {
            break;
        }
    }
    Some((i, Vec::new()))
}

fn w_perl(ctx: &mut Ctx, v: &[String]) -> Wrapped {
    match crate::perl::skip(v, ctx.perl_env) {
        Some((i, false)) => {
            ctx.perl_unwrapped = true;
            Some((i, Vec::new()))
        }
        _ => None,
    }
}

fn norm(s: &str) -> String {
    s.chars().filter(|c| !" \t\r\n;".contains(*c)).collect()
}

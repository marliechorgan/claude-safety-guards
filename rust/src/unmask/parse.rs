//! Lexer and parser (lib/unmask.py, third part).

use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum K {
    W,
    Op,
    Redir,
    Nl,
    Eof,
}

#[derive(Clone)]
pub(crate) struct Tok {
    pub kind: K,
    pub text: String,
    pub start: usize,
    pub end: usize,
    pub heredoc: Option<Rc<RefCell<Heredoc>>>,
}

fn tok(kind: K, text: impl Into<String>, start: usize, end: usize) -> Tok {
    Tok { kind, text: text.into(), start, end, heredoc: None }
}

pub(crate) struct Heredoc {
    pub strip: bool,
    pub delim: String,
    pub lines: Vec<Vec<char>>,
    pub closing: Vec<char>,
    pub closed: bool,
}

impl Heredoc {
    fn new(raw: &str, strip: bool) -> Heredoc {
        let delim = raw.chars().filter(|&c| c != '\'' && c != '"' && c != '\\').collect();
        Heredoc { strip, delim, lines: Vec::new(), closing: Vec::new(), closed: false }
    }

    pub fn body(&self) -> String {
        let mut out = String::new();
        for l in &self.lines {
            let mut k = 0;
            while self.strip && k < l.len() && l[k] == '\t' {
                k += 1;
            }
            out.extend(&l[k..]);
            out.push('\n');
        }
        out
    }

    pub fn written(&self) -> String {
        let mut out = String::new();
        for l in &self.lines {
            out.extend(l);
            out.push('\n');
        }
        if self.closed {
            out.extend(&self.closing);
            out.push('\n');
        }
        out
    }
}

pub(crate) struct Lexer {
    pub s: Rc<Vec<char>>,
    pub i: usize,
    pub buf: VecDeque<Tok>,
    pub pending: Vec<Rc<RefCell<Heredoc>>>,
    pub want: Option<bool>,
}

impl Lexer {
    pub fn new(s: Rc<Vec<char>>) -> Lexer {
        Lexer { s, i: 0, buf: VecDeque::new(), pending: Vec::new(), want: None }
    }

    pub fn peek(&mut self, ctx: &mut Ctx, k: usize) -> R<&Tok> {
        while self.buf.len() <= k {
            let t = self.lex(ctx)?;
            self.buf.push_back(t);
        }
        Ok(&self.buf[k])
    }

    pub fn next(&mut self, ctx: &mut Ctx) -> R<Tok> {
        self.peek(ctx, 0)?;
        self.buf.pop_front().ok_or(E::Bail)
    }

    fn read_bodies(&mut self, ctx: &mut Ctx) -> R<()> {
        let s = self.s.clone();
        let n = s.len();
        for h in std::mem::take(&mut self.pending) {
            let mut h = h.borrow_mut();
            while self.i < n {
                let j = find(&s, '\n', self.i).unwrap_or(n);
                let line = &s[self.i..j];
                self.i = j + 1;
                ctx.scan(line.len() + 1)?;
                let mut k = 0;
                while h.strip && k < line.len() && line[k] == '\t' {
                    k += 1;
                }
                if line[k..].iter().copied().eq(h.delim.chars()) {
                    h.closing = line.to_vec();
                    h.closed = true;
                    break;
                }
                h.lines.push(line.to_vec());
            }
        }
        Ok(())
    }

    fn lex(&mut self, ctx: &mut Ctx) -> R<Tok> {
        let s = self.s.clone();
        let n = s.len();
        loop {
            ctx.tick(1)?;
            while self.i < n && (s[self.i] == ' ' || s[self.i] == '\t') {
                self.i += 1;
            }
            let i = self.i;
            if i >= n {
                return Ok(tok(K::Eof, "", n, n));
            }
            let c = s[i];
            if c == '#' {
                self.i = find(&s, '\n', i).unwrap_or(n);
                continue;
            }
            if c == '\n' {
                self.i = i + 1;
                if !self.pending.is_empty() {
                    self.read_bodies(ctx)?;
                }
                return Ok(tok(K::Nl, "\n", i, i + 1));
            }
            if ";&|()".contains(c) {
                let op = [";;&", "&>>", "||", "&&", ";;", ";&", "|&", "&>"]
                    .iter()
                    .find(|op| starts(&s, i, op))
                    .map(|o| o.to_string())
                    .unwrap_or_else(|| c.to_string());
                self.i = i + op.len();
                let kind = if op == "&>>" || op == "&>" { K::Redir } else { K::Op };
                return Ok(tok(kind, op, i, self.i));
            }
            // redirections (with an optional fd number in front)
            let mut j = i;
            while j < n && s[j].is_ascii_digit() {
                j += 1;
            }
            let lt = |k: usize| k < n && (s[k] == '<' || s[k] == '>');
            if (lt(j) && at(&s, j + 1) != '(') || (j == i && (c == '<' || c == '>') && at(&s, i + 1) != '(') {
                if let Some(op) = ["<<<", "<<-", "<<", "<&", "<>", "<", ">>", ">&", ">|", ">"].iter().find(|op| starts(&s, j, op)) {
                    self.i = j + op.len();
                    if *op == "<<" || *op == "<<-" {
                        self.want = Some(*op == "<<-");
                    }
                    return Ok(tok(K::Redir, st(&s[i..self.i]), i, self.i));
                }
            }
            let e = scan_word_end(ctx, &s, i)?;
            if e == i {
                return Err(E::Parse);
            }
            self.i = e;
            let mut t = tok(K::W, st(&s[i..e]), i, e);
            if let Some(strip) = self.want.take() {
                let h = Rc::new(RefCell::new(Heredoc::new(&t.text, strip)));
                t.heredoc = Some(h.clone());
                self.pending.push(h);
            }
            return Ok(t);
        }
    }
}

const RESERVED_START: [&str; 12] = ["if", "for", "select", "while", "until", "case", "{", "function", "coproc", "[[", "time", "!"];

pub(crate) struct Redir {
    pub op: String,
    pub gap: String,
    pub target: String,
    pub heredoc: Option<Rc<RefCell<Heredoc>>>,
    pub lead: bool,
}

pub(crate) type Redirs = Vec<Redir>;

pub(crate) enum Node {
    Simple { assigns: Vec<String>, words: Vec<String>, redirs: Redirs },
    Raw { text: String, redirs: Redirs },
    Group { body: List, redirs: Redirs },
    Subshell { body: List, redirs: Redirs },
    If { arms: Vec<(List, List)>, els: List, redirs: Redirs },
    Loop { cond: List, body: List, redirs: Redirs },
    Case { arms: Vec<List>, redirs: Redirs },
    For { var: Option<String>, items: Option<Vec<String>>, body: List, redirs: Redirs },
    Coproc { inner: Rc<Node> },
    FuncDef { name: String, body: Rc<Node>, start: usize, end: usize, src: Rc<Vec<char>> },
}

pub(crate) struct Pipeline {
    pub cmds: Vec<Rc<Node>>,
    pub ops: Vec<String>,
    pub neg: bool,
    pub timed: bool,
}

pub(crate) struct AndOr {
    pub first: Pipeline,
    pub rest: Vec<(String, Pipeline)>,
}

pub(crate) type List = Vec<(AndOr, String)>;

fn raw_andor(text: String) -> AndOr {
    let node = Rc::new(Node::Raw { text, redirs: Vec::new() });
    AndOr { first: Pipeline { cmds: vec![node], ops: Vec::new(), neg: false, timed: false }, rest: Vec::new() }
}

pub(crate) struct Parser {
    s: Rc<Vec<char>>,
    lex: Lexer,
    lvl: usize,
}

impl Parser {
    pub fn new(ctx: &mut Ctx, text: Vec<char>) -> R<Parser> {
        let mut text = text;
        let trailing = text.iter().rev().take_while(|&&c| c == '\\').count();
        if trailing % 2 == 1 {
            text.pop();
        }
        let text = Rc::new(strip_continuations(ctx, text)?);
        Ok(Parser { s: text.clone(), lex: Lexer::new(text), lvl: 0 })
    }

    pub fn parse_all(&mut self, ctx: &mut Ctx) -> R<List> {
        let lst = self.parse_list(ctx, &[])?;
        if self.lex.peek(ctx, 0)?.kind != K::Eof {
            return Err(E::Parse);
        }
        Ok(lst)
    }

    fn is_stop(t: &Tok, stops: &[&str]) -> bool {
        (t.kind == K::Op || t.kind == K::W) && stops.contains(&t.text.as_str())
    }

    fn parse_list(&mut self, ctx: &mut Ctx, stops: &[&str]) -> R<List> {
        ctx.nest += 1;
        if ctx.nest > MAX_NEST + 8 {
            return Err(E::Bail);
        }
        let top = stops.is_empty() && self.lvl == 0;
        self.lvl += 1;
        let r = self.list_body(ctx, stops, top);
        ctx.nest -= 1;
        self.lvl -= 1;
        r
    }

    /// One statement and its separator, or None at the end of the list.
    fn statement(&mut self, ctx: &mut Ctx, stops: &[&str], start: &mut usize) -> R<Option<(AndOr, String)>> {
        while self.lex.peek(ctx, 0)?.kind == K::Nl {
            self.lex.next(ctx)?;
        }
        let t = self.lex.peek(ctx, 0)?;
        if t.kind == K::Eof || Self::is_stop(t, stops) {
            return Ok(None);
        }
        *start = t.start;
        if t.kind == K::Op && [")", ";;", ";&", ";;&", ";", "&", "|", "&&", "||", "|&"].contains(&t.text.as_str()) {
            return Err(E::Parse);
        }
        let ao = self.parse_andor(ctx, stops)?;
        let t = self.lex.peek(ctx, 0)?;
        let mut sep = String::new();
        if t.kind == K::Op && (t.text == ";" || t.text == "&") {
            sep = t.text.clone();
            self.lex.next(ctx)?;
        } else if t.kind == K::Nl {
            sep = "\n".into();
            self.lex.next(ctx)?;
        } else if !(t.kind == K::Eof || Self::is_stop(t, stops)) {
            return Err(E::Parse);
        }
        Ok(Some((ao, sep)))
    }

    fn list_body(&mut self, ctx: &mut Ctx, stops: &[&str], top: bool) -> R<List> {
        let mut out: List = Vec::new();
        let mut starts_at: Vec<usize> = Vec::new();
        loop {
            let mut start = self.lex.buf.front().map_or(self.lex.i, |t| t.start);
            let rec = ctx.rec;
            let nest = ctx.nest;
            let (ao, sep) = match self.statement(ctx, stops, &mut start) {
                Ok(Some(x)) => x,
                Ok(None) => break,
                Err(E::Parse) => {
                    ctx.rec = rec;
                    ctx.nest = nest;
                    // a statement this parser cannot read is kept as written; reading goes on after it
                    let (text, sep) = match self.skip_statement(ctx, start, !top) {
                        Ok(x) => x,
                        Err(E::Parse) => {
                            ctx.rec = rec;
                            if !top {
                                return Err(E::Parse);
                            }
                            // an unclosed quote or $(: keep the earlier lines read, the rest as written
                            let s = self.s.clone();
                            let ls = s[..start.min(s.len())].iter().rposition(|&c| c == '\n').map_or(0, |k| k + 1);
                            while !out.is_empty() && starts_at.last().is_some_and(|&x| x >= ls) {
                                out.pop();
                                starts_at.pop();
                            }
                            self.lex.buf.clear();
                            self.lex.pending.clear();
                            self.lex.want = None;
                            self.lex.i = s.len();
                            ctx.unread = true;
                            out.push((raw_andor(strip(&st(sl(&s, ls, s.len()))).to_string()), String::new()));
                            break;
                        }
                        Err(e) => return Err(e),
                    };
                    if text.is_empty() || (!top && text.chars().all(|c| "; &\t\n".contains(c))) {
                        continue;
                    }
                    ctx.unread = true;
                    (raw_andor(text), sep)
                }
                Err(e) => return Err(e),
            };
            out.push((ao, sep));
            starts_at.push(start);
        }
        Ok(out)
    }

    /// Text of the statement that begins at `start`, up to the next ; & or newline outside quotes and parentheses.
    fn skip_statement(&mut self, ctx: &mut Ctx, start: usize, bounded: bool) -> R<(String, String)> {
        let s = self.s.clone();
        let n = s.len();
        self.lex.buf.clear();
        self.lex.pending.clear();
        self.lex.want = None;
        let mut i = start;
        let mut depth = 0usize;
        let mut end: Option<usize> = None;
        let mut sep = "";
        let mut keep = false;
        while i < n {
            ctx.tick(1)?;
            let c = s[i];
            if c == '\\' {
                i += 2;
            } else if c == '\'' {
                i = skip_squote(ctx, &s, i + 1)?;
            } else if c == '"' {
                i = skip_dq(ctx, &s, i + 1)?;
            } else if c == '`' {
                i = skip_backtick(ctx, &s, i + 1)?;
            } else if c == '$' && at(&s, i + 1) == '(' {
                if starts(&s, i, "$((") {
                    i = find_arith_end(ctx, &s, i + 3)? + 1;
                } else {
                    i = find_close_paren(ctx, &s, i + 2)? + 1;
                }
            } else if c == '$' && at(&s, i + 1) == '{' {
                i = find_close_brace(ctx, &s, i + 2)? + 1;
            } else if c == '#' && (i == start || " \t\n;&|()".contains(s[i - 1])) {
                i = find(&s, '\n', i).unwrap_or(n);
            } else if c == '(' {
                depth += 1;
                i += 1;
            } else if c == ')' {
                if bounded && depth == 0 {
                    end = Some(i);
                    keep = true;
                    break;
                }
                depth = depth.saturating_sub(1);
                i += 1;
            } else if depth == 0 && c == ';' && bounded && (at(&s, i + 1) == ';' || at(&s, i + 1) == '&') {
                end = Some(i);
                keep = true;
                break;
            } else if depth == 0 && (c == ';' || c == '\n') {
                end = Some(i);
                sep = if c == ';' { ";" } else { "\n" };
                break;
            } else if depth == 0
                && c == '&'
                && at(&s, i + 1) != '&'
                && !(i >= 1 && "&><".contains(s[i - 1]))
                && at(&s, i + 1) != '>'
            {
                end = Some(i);
                sep = "&";
                break;
            } else {
                i += 1;
            }
        }
        let text = |a: usize, b: usize| strip(&st(sl(&s, a, b))).to_string();
        let Some(end) = end else {
            self.lex.i = n;
            return Ok((text(start, i.min(n)), String::new()));
        };
        if end == start {
            // a separator where a statement should begin: keep the run as written
            let mut j = end;
            while j < n && ";&)\n".contains(s[j]) {
                j += 1;
            }
            self.lex.i = j.max(end + 1);
            return Ok((text(start, self.lex.i), String::new()));
        }
        self.lex.i = if keep { end } else { end + 1 };
        Ok((text(start, end), sep.into()))
    }

    fn skip_nl(&mut self, ctx: &mut Ctx) -> R<()> {
        while self.lex.peek(ctx, 0)?.kind == K::Nl {
            self.lex.next(ctx)?;
        }
        Ok(())
    }

    fn parse_andor(&mut self, ctx: &mut Ctx, stops: &[&str]) -> R<AndOr> {
        let first = self.parse_pipeline(ctx, stops)?;
        let mut rest = Vec::new();
        loop {
            let t = self.lex.peek(ctx, 0)?;
            if t.kind == K::Op && (t.text == "&&" || t.text == "||") {
                let op = t.text.clone();
                self.lex.next(ctx)?;
                self.skip_nl(ctx)?;
                if self.lex.peek(ctx, 0)?.kind == K::Eof {
                    break;
                }
                rest.push((op, self.parse_pipeline(ctx, stops)?));
            } else {
                break;
            }
        }
        Ok(AndOr { first, rest })
    }

    fn peek_word(&mut self, ctx: &mut Ctx, words: &[&str]) -> R<bool> {
        let t = self.lex.peek(ctx, 0)?;
        Ok(t.kind == K::W && words.contains(&t.text.as_str()))
    }

    fn parse_pipeline(&mut self, ctx: &mut Ctx, stops: &[&str]) -> R<Pipeline> {
        let mut neg = false;
        let mut timed = false;
        while self.peek_word(ctx, &["time", "!"])? {
            if self.lex.next(ctx)?.text == "!" {
                neg = true;
            } else {
                timed = true;
                while self.peek_word(ctx, &["-p", "--"])? {
                    self.lex.next(ctx)?;
                }
            }
        }
        let mut cmds = vec![Rc::new(self.parse_command(ctx, stops)?)];
        let mut ops = Vec::new();
        loop {
            let t = self.lex.peek(ctx, 0)?;
            if t.kind == K::Op && (t.text == "|" || t.text == "|&") {
                let op = t.text.clone();
                self.lex.next(ctx)?;
                self.skip_nl(ctx)?;
                if self.lex.peek(ctx, 0)?.kind == K::Eof {
                    break;
                }
                ops.push(op);
                cmds.push(Rc::new(self.parse_command(ctx, stops)?));
            } else {
                break;
            }
        }
        Ok(Pipeline { cmds, ops, neg, timed })
    }

    /// Trailing redirections of a compound command.
    fn redirs_after(&mut self, ctx: &mut Ctx) -> R<Redirs> {
        let mut rs = Vec::new();
        while self.lex.peek(ctx, 0)?.kind == K::Redir {
            rs.push(self.parse_redir(ctx)?);
        }
        Ok(rs)
    }

    fn parse_redir(&mut self, ctx: &mut Ctx) -> R<Redir> {
        let t = self.lex.next(ctx)?;
        let gap_t = self.lex.peek(ctx, 0)?.clone();
        if gap_t.kind != K::W {
            return Err(E::Parse);
        }
        self.lex.next(ctx)?;
        let gap = st(sl(&self.s, t.end, gap_t.start));
        Ok(Redir { op: t.text, gap, target: gap_t.text, heredoc: gap_t.heredoc, lead: false })
    }

    fn parse_command(&mut self, ctx: &mut Ctx, stops: &[&str]) -> R<Node> {
        ctx.enter()?;
        let r = self.command_body(ctx, stops)?;
        ctx.rec -= 1;
        Ok(r)
    }

    fn command_body(&mut self, ctx: &mut Ctx, stops: &[&str]) -> R<Node> {
        let t = self.lex.peek(ctx, 0)?.clone();
        if t.kind == K::Op && t.text == "(" {
            return self.parse_paren(ctx);
        }
        if t.kind == K::W {
            match t.text.as_str() {
                "{" => {
                    self.lex.next(ctx)?;
                    let body = self.parse_list(ctx, &["}"])?;
                    self.expect_word(ctx, "}")?;
                    return Ok(Node::Group { body, redirs: self.redirs_after(ctx)? });
                }
                "if" => return self.parse_if(ctx),
                "for" | "select" => return self.parse_for(ctx),
                "while" | "until" => {
                    self.lex.next(ctx)?;
                    let cond = self.parse_list(ctx, &["do"])?;
                    self.expect_word(ctx, "do")?;
                    let body = self.parse_list(ctx, &["done"])?;
                    self.expect_word(ctx, "done")?;
                    return Ok(Node::Loop { cond, body, redirs: self.redirs_after(ctx)? });
                }
                "case" => return self.parse_case(ctx),
                "function" => return self.parse_function(ctx),
                "coproc" => {
                    self.lex.next(ctx)?;
                    let t2 = self.lex.peek(ctx, 0)?.clone();
                    if t2.kind == K::W && !RESERVED_START.contains(&t2.text.as_str()) {
                        let t3 = self.lex.peek(ctx, 1)?;
                        if (t3.kind == K::W || t3.kind == K::Op) && (t3.text == "{" || t3.text == "(") {
                            self.lex.next(ctx)?;
                        }
                    }
                    let inner = Rc::new(self.parse_command(ctx, stops)?);
                    return Ok(Node::Coproc { inner });
                }
                "[[" => return self.parse_dbracket(ctx),
                _ => {}
            }
            let nx = self.lex.peek(ctx, 1)?;
            if nx.kind == K::Op && nx.text == "(" && nx.start == t.end && is_funcname(&t.text) {
                let t3 = self.lex.peek(ctx, 2)?;
                if t3.kind == K::Op && t3.text == ")" {
                    self.lex.next(ctx)?;
                    self.lex.next(ctx)?;
                    self.lex.next(ctx)?;
                    self.skip_nl(ctx)?;
                    let body = Rc::new(self.parse_command(ctx, stops)?);
                    let end = self.lex.peek(ctx, 0)?.start;
                    return Ok(Node::FuncDef { name: t.text, body, start: t.start, end, src: self.s.clone() });
                }
            }
        }
        self.parse_simple(ctx)
    }

    fn expect_word(&mut self, ctx: &mut Ctx, w: &str) -> R<()> {
        let t = self.lex.next(ctx)?;
        if t.kind != K::W || t.text != w {
            return Err(E::Parse);
        }
        Ok(())
    }

    fn parse_paren(&mut self, ctx: &mut Ctx) -> R<Node> {
        let t = self.lex.next(ctx)?;
        let nx = self.lex.peek(ctx, 0)?;
        if nx.kind == K::Op && nx.text == "(" && nx.start == t.end {
            // (( arithmetic )): the raw text up to the matching '))'
            let s = self.s.clone();
            let j = find_close_paren(ctx, &s, t.end + 1)?;
            if at(&s, j + 1) != ')' {
                return Err(E::Parse);
            }
            self.lex.buf.clear();
            self.lex.i = j + 2;
            return Ok(Node::Raw { text: st(sl(&s, t.start, j + 2)), redirs: Vec::new() });
        }
        let body = self.parse_list(ctx, &[")"])?;
        let t2 = self.lex.next(ctx)?;
        if t2.kind != K::Op || t2.text != ")" {
            return Err(E::Parse);
        }
        Ok(Node::Subshell { body, redirs: self.redirs_after(ctx)? })
    }

    fn parse_dbracket(&mut self, ctx: &mut Ctx) -> R<Node> {
        let first = self.lex.next(ctx)?;
        let last;
        loop {
            let t = self.lex.next(ctx)?;
            if t.kind == K::Eof || t.kind == K::Nl {
                return Err(E::Parse);
            }
            if t.kind == K::W && t.text == "]]" {
                last = t.end;
                break;
            }
        }
        Ok(Node::Raw { text: st(sl(&self.s, first.start, last)), redirs: Vec::new() })
    }

    fn parse_if(&mut self, ctx: &mut Ctx) -> R<Node> {
        self.lex.next(ctx)?;
        let mut arms = Vec::new();
        let cond = self.parse_list(ctx, &["then"])?;
        self.expect_word(ctx, "then")?;
        let body = self.parse_list(ctx, &["elif", "else", "fi"])?;
        arms.push((cond, body));
        let mut els = Vec::new();
        loop {
            let t = self.lex.next(ctx)?;
            if t.kind == K::W && t.text == "elif" {
                let cond = self.parse_list(ctx, &["then"])?;
                self.expect_word(ctx, "then")?;
                let body = self.parse_list(ctx, &["elif", "else", "fi"])?;
                arms.push((cond, body));
            } else if t.kind == K::W && t.text == "else" {
                els = self.parse_list(ctx, &["fi"])?;
                self.expect_word(ctx, "fi")?;
                break;
            } else if t.kind == K::W && t.text == "fi" {
                break;
            } else {
                return Err(E::Parse);
            }
        }
        Ok(Node::If { arms, els, redirs: self.redirs_after(ctx)? })
    }

    fn parse_for(&mut self, ctx: &mut Ctx) -> R<Node> {
        self.lex.next(ctx)?;
        let t = self.lex.peek(ctx, 0)?.clone();
        if t.kind == K::Op && t.text == "(" {
            // for (( ... )); do
            self.lex.next(ctx)?;
            let s = self.s.clone();
            let j = find_close_paren(ctx, &s, t.end + 1)?;
            self.lex.buf.clear();
            self.lex.i = j + 2;
            self.skip_seps(ctx)?;
            self.expect_word(ctx, "do")?;
            let body = self.parse_list(ctx, &["done"])?;
            self.expect_word(ctx, "done")?;
            return Ok(Node::For { var: None, items: None, body, redirs: self.redirs_after(ctx)? });
        }
        if t.kind != K::W {
            return Err(E::Parse);
        }
        self.lex.next(ctx)?;
        let var = t.text;
        let mut items = None;
        self.lex.peek(ctx, 0)?;
        self.skip_nl(ctx)?;
        if self.peek_word(ctx, &["in"])? {
            self.lex.next(ctx)?;
            let mut v = Vec::new();
            while self.lex.peek(ctx, 0)?.kind == K::W {
                v.push(self.lex.next(ctx)?.text);
            }
            items = Some(v);
        }
        self.skip_seps(ctx)?;
        self.expect_word(ctx, "do")?;
        let body = self.parse_list(ctx, &["done"])?;
        self.expect_word(ctx, "done")?;
        Ok(Node::For { var: Some(var), items, body, redirs: self.redirs_after(ctx)? })
    }

    fn skip_seps(&mut self, ctx: &mut Ctx) -> R<()> {
        loop {
            let t = self.lex.peek(ctx, 0)?;
            if t.kind == K::Nl || (t.kind == K::Op && t.text == ";") {
                self.lex.next(ctx)?;
            } else {
                return Ok(());
            }
        }
    }

    fn parse_case(&mut self, ctx: &mut Ctx) -> R<Node> {
        self.lex.next(ctx)?;
        if self.lex.next(ctx)?.kind != K::W {
            return Err(E::Parse);
        }
        self.skip_nl(ctx)?;
        self.expect_word(ctx, "in")?;
        let mut arms = Vec::new();
        loop {
            self.skip_seps(ctx)?;
            if self.peek_word(ctx, &["esac"])? {
                self.lex.next(ctx)?;
                break;
            }
            let t = self.lex.peek(ctx, 0)?;
            if t.kind == K::Op && t.text == "(" {
                self.lex.next(ctx)?;
            }
            loop {
                if self.lex.next(ctx)?.kind != K::W {
                    return Err(E::Parse);
                }
                let t = self.lex.next(ctx)?;
                if t.kind == K::Op && t.text == "|" {
                    continue;
                }
                if t.kind == K::Op && t.text == ")" {
                    break;
                }
                return Err(E::Parse);
            }
            let body = self.parse_list(ctx, &[";;", ";&", ";;&", "esac"])?;
            arms.push(body);
            let t = self.lex.peek(ctx, 0)?;
            if t.kind == K::Op && [";;", ";&", ";;&"].contains(&t.text.as_str()) {
                self.lex.next(ctx)?;
            } else if !(t.kind == K::W && t.text == "esac") {
                return Err(E::Parse);
            }
        }
        Ok(Node::Case { arms, redirs: self.redirs_after(ctx)? })
    }

    fn parse_function(&mut self, ctx: &mut Ctx) -> R<Node> {
        let kw = self.lex.next(ctx)?;
        let t = self.lex.next(ctx)?;
        if t.kind != K::W {
            return Err(E::Parse);
        }
        let name = t.text;
        let p = self.lex.peek(ctx, 0)?;
        if p.kind == K::Op && p.text == "(" {
            self.lex.next(ctx)?;
            let c = self.lex.next(ctx)?;
            if c.kind != K::Op || c.text != ")" {
                return Err(E::Parse);
            }
        }
        self.skip_nl(ctx)?;
        let body = Rc::new(self.parse_command(ctx, &[])?);
        let end = self.lex.peek(ctx, 0)?.start;
        Ok(Node::FuncDef { name, body, start: kw.start, end, src: self.s.clone() })
    }

    fn parse_simple(&mut self, ctx: &mut Ctx) -> R<Node> {
        let mut assigns = Vec::new();
        let mut words: Vec<String> = Vec::new();
        let mut redirs = Vec::new();
        loop {
            let kind = self.lex.peek(ctx, 0)?.kind;
            if kind == K::W {
                let t = self.lex.next(ctx)?;
                if words.is_empty() && split_assign(&t.text).is_some() {
                    assigns.push(t.text);
                } else {
                    words.push(t.text);
                }
            } else if kind == K::Redir {
                let mut r = self.parse_redir(ctx)?;
                r.lead = words.is_empty();
                redirs.push(r);
            } else {
                break;
            }
        }
        if assigns.is_empty() && words.is_empty() && redirs.is_empty() {
            return Err(E::Parse);
        }
        Ok(Node::Simple { assigns, words, redirs })
    }
}

pub(crate) fn is_funcname(w: &str) -> bool {
    if w.is_empty() || w.starts_with(|c: char| c.is_ascii_digit()) {
        return false;
    }
    !w.contains(['\'', '"', '$', '`', '\\', '{', '}', '<', '>', '|', '&', ';', '(', ')', '=', ' ', '\t'])
}

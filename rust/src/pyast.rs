//! py_targets of guards/config-guard.sh, on ruff's Python parser.
//!
//! The Python walks its tree with ast.walk (level by level, fields in CPython's order), and which of two assignments
//! wins depends on that order. So ruff's tree is first turned into a small tree of CPython's shape.

use ruff_python_ast as a;
use ruff_python_ast::PythonVersion;
use ruff_python_parser::{parse_unchecked, Mode, ParseOptions};
use ruff_text_size::Ranged;
use std::collections::{HashMap, HashSet, VecDeque};
use unicode_normalization::UnicodeNormalization;

#[derive(Debug)]
enum K {
    Str(String),
    Int(Option<i64>),
    Name(String),
    Attribute(String),
    Subscript,
    /// a node whose `value` field is this one of its kids
    Valued(usize),
    Joined,
    Formatted,
    Add,
    Div,
    /// kids: func, `args` positional arguments, then the keywords
    Call { args: usize },
    Keyword(Option<String>),
    /// kids: the targets, then the value
    Assign { targets: usize },
    Sequence,
    /// anything else, with the identifiers and constants ast.dump would show for it
    Other(Vec<String>),
}

#[derive(Debug)]
struct N {
    k: K,
    kids: Vec<N>,
}

fn n(k: K, kids: Vec<N>) -> N {
    N { k, kids }
}

fn other(kids: Vec<N>) -> N {
    n(K::Other(Vec::new()), kids)
}

/// CPython normalises identifiers with NFKC.
fn ident(s: &str) -> String {
    if s.is_ascii() {
        s.to_string()
    } else {
        s.nfkc().collect()
    }
}

fn named(names: Vec<String>, kids: Vec<N>) -> N {
    n(K::Other(names), kids)
}

struct Build<'s> {
    source: &'s str,
    depth: usize,
    deepest: usize,
}

impl Build<'_> {
    fn exprs<'a>(&mut self, v: impl IntoIterator<Item = &'a a::Expr>) -> Vec<N> {
        v.into_iter().map(|e| self.expr(e)).collect()
    }

    fn stmts(&mut self, v: &[a::Stmt]) -> Vec<N> {
        v.iter().map(|s| self.stmt(s)).collect()
    }

    fn opt(&mut self, e: Option<&a::Expr>) -> Option<N> {
        e.map(|e| self.expr(e))
    }

    fn parameter(&mut self, p: &a::Parameter) -> N {
        let kids = self.opt(p.annotation.as_deref()).into_iter().collect();
        named(vec![ident(p.name.as_str())], kids)
    }

    fn parameters(&mut self, p: &a::Parameters) -> N {
        let mut kids = Vec::new();
        for x in p.posonlyargs.iter().chain(p.args.iter()) {
            kids.push(self.parameter(&x.parameter));
        }
        if let Some(v) = &p.vararg {
            kids.push(self.parameter(v));
        }
        for x in p.kwonlyargs.iter() {
            kids.push(self.parameter(&x.parameter));
        }
        for x in p.kwonlyargs.iter() {
            kids.extend(self.opt(x.default.as_deref()));
        }
        if let Some(v) = &p.kwarg {
            kids.push(self.parameter(v));
        }
        for x in p.posonlyargs.iter().chain(p.args.iter()) {
            kids.extend(self.opt(x.default.as_deref()));
        }
        other(kids)
    }

    fn type_params(&mut self, t: Option<&a::TypeParams>) -> Vec<N> {
        let Some(t) = t else { return Vec::new() };
        t.type_params
            .iter()
            .map(|p| {
                let (name, bound, default) = match p {
                    a::TypeParam::TypeVar(v) => (&v.name, v.bound.as_deref(), v.default.as_deref()),
                    a::TypeParam::TypeVarTuple(v) => (&v.name, None, v.default.as_deref()),
                    a::TypeParam::ParamSpec(v) => (&v.name, None, v.default.as_deref()),
                };
                let mut kids: Vec<N> = self.opt(bound).into_iter().collect();
                kids.extend(self.opt(default));
                named(vec![ident(name.as_str())], kids)
            })
            .collect()
    }

    fn keyword(&mut self, k: &a::Keyword) -> N {
        let v = self.expr(&k.value);
        n(K::Keyword(k.arg.as_ref().map(|x| ident(x.as_str()))), vec![v])
    }

    fn comprehensions(&mut self, g: &[a::Comprehension]) -> Vec<N> {
        g.iter()
            .map(|c| {
                let mut kids = vec![self.expr(&c.target), self.expr(&c.iter)];
                kids.extend(self.exprs(&c.ifs));
                other(kids)
            })
            .collect()
    }

    fn elements(&mut self, el: &a::InterpolatedStringElement, out: &mut Vec<N>) {
        match el {
            a::InterpolatedStringElement::Literal(l) => out.push(n(K::Str(l.value.to_string()), Vec::new())),
            a::InterpolatedStringElement::Interpolation(i) => {
                if let Some(d) = &i.debug_text {
                    let r = i.expression.range();
                    let inner = self.source.get(r.start().to_usize()..r.end().to_usize()).unwrap_or("");
                    out.push(n(K::Str(format!("{}{}{}", d.leading(), inner, d.trailing())), Vec::new()));
                }
                let mut kids = vec![self.expr(&i.expression)];
                if let Some(spec) = &i.format_spec {
                    let mut parts = Vec::new();
                    for e in spec.elements.iter() {
                        self.elements(e, &mut parts);
                    }
                    kids.push(n(K::Joined, parts));
                }
                out.push(n(K::Formatted, kids));
            }
        }
    }

    fn expr(&mut self, e: &a::Expr) -> N {
        use a::Expr as E;
        self.depth += 1;
        self.deepest = self.deepest.max(self.depth);
        let out = match e {
            E::BoolOp(x) => other(self.exprs(&x.values)),
            E::Named(x) => n(K::Valued(1), vec![self.expr(&x.target), self.expr(&x.value)]),
            E::BinOp(x) => {
                let kids = vec![self.expr(&x.left), self.expr(&x.right)];
                match x.op {
                    a::Operator::Add => n(K::Add, kids),
                    a::Operator::Div => n(K::Div, kids),
                    _ => other(kids),
                }
            }
            E::UnaryOp(x) => other(vec![self.expr(&x.operand)]),
            E::Lambda(x) => {
                let mut kids: Vec<N> = x.parameters.as_ref().map(|p| self.parameters(p)).into_iter().collect();
                kids.push(self.expr(&x.body));
                other(kids)
            }
            E::If(x) => other(vec![self.expr(&x.test), self.expr(&x.body), self.expr(&x.orelse)]),
            E::Dict(x) => {
                let mut kids: Vec<N> = x.items.iter().filter_map(|i| i.key.as_ref()).map(|k| self.expr(k)).collect();
                for i in &x.items {
                    kids.push(self.expr(&i.value));
                }
                other(kids)
            }
            E::Set(x) => other(self.exprs(&x.elts)),
            E::ListComp(x) => {
                let mut kids = vec![self.expr(&x.elt)];
                kids.extend(self.comprehensions(&x.generators));
                other(kids)
            }
            E::SetComp(x) => {
                let mut kids = vec![self.expr(&x.elt)];
                kids.extend(self.comprehensions(&x.generators));
                other(kids)
            }
            E::Generator(x) => {
                let mut kids = vec![self.expr(&x.elt)];
                kids.extend(self.comprehensions(&x.generators));
                other(kids)
            }
            E::DictComp(x) => {
                let mut kids: Vec<N> = self.opt(x.key.as_deref()).into_iter().collect();
                let value = kids.len();
                kids.push(self.expr(&x.value));
                kids.extend(self.comprehensions(&x.generators));
                n(K::Valued(value), kids)
            }
            E::Await(x) => n(K::Valued(0), vec![self.expr(&x.value)]),
            E::Yield(x) => match self.opt(x.value.as_deref()) {
                Some(v) => n(K::Valued(0), vec![v]),
                None => other(Vec::new()),
            },
            E::YieldFrom(x) => n(K::Valued(0), vec![self.expr(&x.value)]),
            E::Compare(x) => other(self.exprs(x.operands.iter())),
            E::Call(x) => {
                let mut kids = vec![self.expr(&x.func)];
                let args = x.arguments.args.len();
                kids.extend(self.exprs(x.arguments.args.iter()));
                for k in x.arguments.keywords.iter() {
                    kids.push(self.keyword(k));
                }
                n(K::Call { args }, kids)
            }
            E::FString(x) => {
                let mut parts = Vec::new();
                for p in x.value.iter() {
                    match p {
                        a::FStringPartRef::Literal(l) => parts.push(n(K::Str(l.value.to_string()), Vec::new())),
                        a::FStringPartRef::FString(f) => {
                            for el in f.elements.iter() {
                                self.elements(el, &mut parts);
                            }
                        }
                    }
                }
                n(K::Joined, parts)
            }
            E::TString(x) => {
                let mut parts = Vec::new();
                for el in x.value.elements() {
                    self.elements(el, &mut parts);
                }
                other(parts)
            }
            E::StringLiteral(x) => n(K::Str(x.value.to_str().to_string()), Vec::new()),
            E::BytesLiteral(x) => {
                let b: Vec<u8> = x.value.iter().flat_map(|p| p.as_slice().iter().copied()).collect();
                named(vec![String::from_utf8_lossy(&b).into_owned()], Vec::new())
            }
            E::NumberLiteral(x) => match &x.value {
                a::Number::Int(i) => n(K::Int(i.as_i64()), Vec::new()),
                _ => other(Vec::new()),
            },
            E::BooleanLiteral(x) => n(K::Int(Some(i64::from(x.value))), Vec::new()),
            E::NoneLiteral(_) | E::EllipsisLiteral(_) | E::IpyEscapeCommand(_) => other(Vec::new()),
            E::Attribute(x) => {
                let v = self.expr(&x.value);
                n(K::Attribute(ident(x.attr.as_str())), vec![v])
            }
            E::Subscript(x) => n(K::Subscript, vec![self.expr(&x.value), self.expr(&x.slice)]),
            E::Starred(x) => n(K::Valued(0), vec![self.expr(&x.value)]),
            E::Name(x) => n(K::Name(ident(x.id.as_str())), Vec::new()),
            E::List(x) => n(K::Sequence, self.exprs(&x.elts)),
            E::Tuple(x) => n(K::Sequence, self.exprs(&x.elts)),
            E::Slice(x) => {
                let mut kids: Vec<N> = self.opt(x.lower.as_deref()).into_iter().collect();
                kids.extend(self.opt(x.upper.as_deref()));
                kids.extend(self.opt(x.step.as_deref()));
                other(kids)
            }
        };
        self.depth -= 1;
        out
    }

    /// `if` with its elif clauses, nested as CPython nests them.
    fn if_chain(&mut self, test: &a::Expr, body: &[a::Stmt], rest: &[a::ElifElseClause]) -> N {
        let mut kids = vec![self.expr(test)];
        kids.extend(self.stmts(body));
        if let Some((first, more)) = rest.split_first() {
            match &first.test {
                Some(t) => {
                    self.depth += 1;
                    self.deepest = self.deepest.max(self.depth);
                    kids.push(self.if_chain(t, &first.body, more));
                    self.depth -= 1;
                }
                None => kids.extend(self.stmts(&first.body)),
            }
        }
        other(kids)
    }

    fn stmt(&mut self, s: &a::Stmt) -> N {
        use a::Stmt as S;
        self.depth += 1;
        self.deepest = self.deepest.max(self.depth);
        let out = match s {
            S::FunctionDef(x) => {
                let mut kids = vec![self.parameters(&x.parameters)];
                kids.extend(self.stmts(&x.body));
                for d in &x.decorator_list {
                    kids.push(self.expr(&d.expression));
                }
                kids.extend(self.opt(x.returns.as_deref()));
                kids.extend(self.type_params(x.type_params.as_deref()));
                named(vec![ident(x.name.as_str())], kids)
            }
            S::ClassDef(x) => {
                let mut kids = Vec::new();
                if let Some(args) = &x.arguments {
                    kids.extend(self.exprs(args.args.iter()));
                    for k in args.keywords.iter() {
                        kids.push(self.keyword(k));
                    }
                }
                kids.extend(self.stmts(&x.body));
                for d in &x.decorator_list {
                    kids.push(self.expr(&d.expression));
                }
                kids.extend(self.type_params(x.type_params.as_deref()));
                named(vec![ident(x.name.as_str())], kids)
            }
            S::Return(x) => other(self.opt(x.value.as_deref()).into_iter().collect()),
            S::Delete(x) => other(self.exprs(&x.targets)),
            S::TypeAlias(x) => {
                let mut kids = vec![self.expr(&x.name)];
                kids.extend(self.type_params(x.type_params.as_deref()));
                kids.push(self.expr(&x.value));
                other(kids)
            }
            S::Assign(x) => {
                let mut kids = self.exprs(&x.targets);
                let targets = kids.len();
                kids.push(self.expr(&x.value));
                n(K::Assign { targets }, kids)
            }
            S::AugAssign(x) => other(vec![self.expr(&x.target), self.expr(&x.value)]),
            S::AnnAssign(x) => {
                let mut kids = vec![self.expr(&x.target), self.expr(&x.annotation)];
                kids.extend(self.opt(x.value.as_deref()));
                other(kids)
            }
            S::For(x) => {
                let mut kids = vec![self.expr(&x.target), self.expr(&x.iter)];
                kids.extend(self.stmts(&x.body));
                kids.extend(self.stmts(&x.orelse));
                other(kids)
            }
            S::While(x) => {
                let mut kids = vec![self.expr(&x.test)];
                kids.extend(self.stmts(&x.body));
                kids.extend(self.stmts(&x.orelse));
                other(kids)
            }
            S::If(x) => self.if_chain(&x.test, &x.body, &x.elif_else_clauses),
            S::With(x) => {
                let mut kids: Vec<N> = x
                    .items
                    .iter()
                    .map(|i| {
                        let mut k = vec![self.expr(&i.context_expr)];
                        k.extend(self.opt(i.optional_vars.as_deref()));
                        other(k)
                    })
                    .collect();
                kids.extend(self.stmts(&x.body));
                other(kids)
            }
            S::Match(x) => {
                let mut kids = vec![self.expr(&x.subject)];
                for c in &x.cases {
                    let mut k: Vec<N> = self.opt(c.guard.as_deref()).into_iter().collect();
                    k.extend(self.stmts(&c.body));
                    kids.push(other(k));
                }
                other(kids)
            }
            S::Raise(x) => {
                let mut kids: Vec<N> = self.opt(x.exc.as_deref()).into_iter().collect();
                kids.extend(self.opt(x.cause.as_deref()));
                other(kids)
            }
            S::Try(x) => {
                let mut kids = self.stmts(&x.body);
                for h in &x.handlers {
                    let a::ExceptHandler::ExceptHandler(h) = h;
                    let mut k: Vec<N> = self.opt(h.type_.as_deref()).into_iter().collect();
                    k.extend(self.stmts(&h.body));
                    let name = h.name.iter().map(|x| ident(x.as_str())).collect();
                    kids.push(named(name, k));
                }
                kids.extend(self.stmts(&x.orelse));
                kids.extend(self.stmts(&x.finalbody));
                other(kids)
            }
            S::Assert(x) => {
                let mut kids = vec![self.expr(&x.test)];
                kids.extend(self.opt(x.msg.as_deref()));
                other(kids)
            }
            S::Import(x) => named(Vec::new(), x.names.iter().map(|al| alias(al)).collect()),
            S::ImportFrom(x) => {
                let module = x.module.iter().map(|m| ident(m.as_str())).collect();
                named(module, x.names.iter().map(|al| alias(al)).collect())
            }
            S::Global(x) => named(x.names.iter().map(|i| ident(i.as_str())).collect(), Vec::new()),
            S::Nonlocal(x) => named(x.names.iter().map(|i| ident(i.as_str())).collect(), Vec::new()),
            S::Expr(x) => other(vec![self.expr(&x.value)]),
            S::Pass(_) | S::Break(_) | S::Continue(_) | S::IpyEscapeCommand(_) => other(Vec::new()),
        };
        self.depth -= 1;
        out
    }
}

fn alias(al: &a::Alias) -> N {
    let mut names = vec![ident(al.name.as_str())];
    names.extend(al.asname.iter().map(|x| ident(x.as_str())));
    named(names, Vec::new())
}

/// What py_targets returns: (paths the code writes, shell strings it runs, unresolved, contents).
#[derive(Debug, Default)]
pub struct Targets {
    pub targets: Vec<String>,
    pub shells: Vec<String>,
    pub unknown: bool,
    pub contents: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum Reading {
    /// Neither version parses it: the guard reads it as text.
    NotPython,
    /// It is longer, more deeply nested or puts together more text than is read here: the command is refused.
    TooMuch,
    /// `also_text`: the versions may disagree on whether it parses, so the guard reads it both ways and refuses if
    /// either reading does.
    Tree { targets: Targets, also_text: bool },
}

/// CPython refuses code nested deeper than about this; ruff reads on.
const DEEP: usize = 90;
const MAX_SOURCE: usize = 262_144;

fn brackets(code: &str) -> usize {
    let (mut d, mut most) = (0usize, 0usize);
    for b in code.bytes() {
        match b {
            b'(' | b'[' | b'{' => {
                d += 1;
                most = most.max(d);
            }
            b')' | b']' | b'}' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    most
}

pub struct Env<'a> {
    pub home: &'a str,
    pub shells: &'a HashSet<String>,
}

pub fn py_targets(code: &str, argv: &[String], env: &Env) -> Reading {
    // CPython refuses a source that starts with a byte-order mark; ruff steps over it
    if code.starts_with('\u{feff}') || code.contains('\0') {
        return Reading::NotPython;
    }
    if code.len() > MAX_SOURCE || brackets(code) > 2_000 {
        return Reading::TooMuch;
    }
    match read(code, argv, env) {
        // CPython knows character names that ruff does not: once more, with a plain letter in place of each
        Reading::NotPython if code.contains("\\N{") => {
            let mut plain = String::with_capacity(code.len());
            let mut rest = code;
            while let Some(k) = rest.find("\\N{") {
                plain.push_str(&rest[..k]);
                match rest[k..].find('}').filter(|end| rest[k + 3..k + end].bytes().all(|b| b.is_ascii_alphanumeric() || b" -".contains(&b))) {
                    Some(end) => {
                        plain.push('?');
                        rest = &rest[k + end + 1..];
                    }
                    None => {
                        plain.push_str("\\N{");
                        rest = &rest[k + 3..];
                    }
                }
            }
            plain.push_str(rest);
            match read(&plain, argv, env) {
                Reading::Tree { targets, .. } => Reading::Tree { targets, also_text: true },
                r => r,
            }
        }
        r => r,
    }
}

fn read(code: &str, argv: &[String], env: &Env) -> Reading {
    let at = |v: PythonVersion| {
        let parsed = parse_unchecked(code, ParseOptions::from(Mode::Module).with_target_version(v));
        let ok = parsed.errors().is_empty() && parsed.unsupported_syntax_errors().is_empty();
        (parsed, ok)
    };
    let (_, old) = at(PythonVersion::PY39);
    let (parsed, new) = at(PythonVersion::PY314);
    if !old && !new {
        return Reading::NotPython;
    }
    let Some(module) = parsed.syntax().as_module() else { return Reading::NotPython };
    let mut build = Build { source: code, depth: 0, deepest: 0 };
    let root = other(build.stmts(&module.body));
    // ... or a number longer than CPython converts (4,300 digits, in newer releases)
    let long_number = code.as_bytes().split(|b| !(b.is_ascii_digit() || *b == b'_')).any(|run| run.len() > 4_000);
    // ... or indents with tabs on some lines and spaces on others (TabError), or names a __future__ feature
    let led = |c: char| code.split(['\n', '\r']).any(|line| line.starts_with(c));
    let cpython_only = (led('\t') && led(' ')) || code.contains("__future__");
    let also_text = old != new || long_number || cpython_only || build.deepest > DEEP || brackets(code) > DEEP;
    match walk(&root, argv, env) {
        Some(targets) => Reading::Tree { targets, also_text },
        None => Reading::TooMuch,
    }
}

fn walk_order(root: &N) -> Vec<&N> {
    let mut queue = VecDeque::from([root]);
    let mut out = Vec::new();
    while let Some(x) = queue.pop_front() {
        out.push(x);
        queue.extend(x.kids.iter());
    }
    out
}

/// posixpath.join
fn join(parts: &[String]) -> Option<String> {
    let mut path = parts.first()?.clone();
    for b in &parts[1..] {
        if b.starts_with('/') {
            path = b.clone();
        } else if path.is_empty() || path.ends_with('/') {
            path.push_str(b);
        } else {
            path.push('/');
            path.push_str(b);
        }
    }
    Some(path)
}

struct Values<'a> {
    argv: Vec<String>,
    binds: HashMap<String, String>,
    env: &'a Env<'a>,
    work: usize,
    /// A limit was reached, so a value that is None may have one in Python.
    over: bool,
}

impl Values<'_> {
    fn val(&mut self, x: &N, depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        let out = match &x.k {
            K::Str(s) => Some(s.clone()),
            K::Name(id) => self.binds.get(id).cloned(),
            K::Subscript => {
                let base = &x.kids[0];
                // idx = n.slice.value if it has one and is no constant
                let slice = &x.kids[1];
                let idx = match slice.k {
                    K::Valued(k) => &slice.kids[k],
                    K::Attribute(_) | K::Subscript | K::Formatted => &slice.kids[0],
                    _ => slice,
                };
                match (&base.k, &idx.k) {
                    (K::Attribute(attr), K::Int(Some(i))) if attr == "argv" && *i >= 0 => self.argv.get(*i as usize).cloned(),
                    _ => None,
                }
            }
            K::Joined => {
                let mut s = String::new();
                for v in &x.kids {
                    let part = match &v.k {
                        K::Str(t) => Some(t.clone()),
                        K::Formatted => self.val(&v.kids[0], depth + 1),
                        _ => None,
                    }?;
                    s.push_str(&part);
                    if s.len() > 1 << 20 {
                        self.over = true;
                        return None;
                    }
                }
                Some(s)
            }
            K::Add | K::Div => {
                let a = self.val(&x.kids[0], depth + 1);
                let b = self.val(&x.kids[1], depth + 1);
                match (a, b) {
                    (Some(a), Some(b)) => {
                        if matches!(x.k, K::Add) {
                            Some(a + &b)
                        } else {
                            join(&[a, b])
                        }
                    }
                    _ => None,
                }
            }
            K::Call { args } => self.call(x, *args, depth),
            _ => None,
        };
        // every value costs its length, so strings added to themselves cannot grow without end
        self.work = self.work.saturating_add(out.as_ref().map_or(0, String::len));
        if self.work > 1 << 24 {
            self.over = true;
            return None;
        }
        out
    }

    fn call(&mut self, x: &N, nargs: usize, depth: usize) -> Option<String> {
        let f = &x.kids[0];
        let attribute = matches!(f.k, K::Attribute(_));
        let name = match &f.k {
            K::Attribute(a) => a.as_str(),
            K::Name(i) => i.as_str(),
            _ => "",
        };
        let args: Vec<Option<String>> = x.kids[1..1 + nargs].iter().map(|a| self.val(a, depth + 1)).collect();
        let all: Option<Vec<String>> = args.iter().cloned().collect();
        let constant_owner = attribute && matches!(f.kids[0].k, K::Str(_) | K::Int(_));
        if name == "join" && !args.is_empty() && !constant_owner {
            if let Some(all) = &all {
                return join(all);
            }
        }
        if name == "home" && args.is_empty() {
            return Some(self.env.home.to_string());
        }
        if ["strip", "lstrip", "rstrip"].contains(&name) && attribute && nargs == 0 {
            let b = self.val(&f.kids[0], depth + 1)?;
            return Some(match name {
                "strip" => crate::pyutil::strip(&b).to_string(),
                "lstrip" => b.trim_start_matches(crate::pyutil::isspace).to_string(),
                _ => b.trim_end_matches(crate::pyutil::isspace).to_string(),
            });
        }
        if name == "joinpath" && attribute {
            if let (Some(b), Some(all)) = (self.val(&f.kids[0], depth + 1), &all) {
                if !all.is_empty() {
                    let mut parts = vec![b];
                    parts.extend(all.iter().cloned());
                    return join(&parts);
                }
            }
        }
        const PATHS: [&str; 12] = [
            "Path", "PurePath", "PosixPath", "expanduser", "abspath", "realpath", "normpath", "str", "fspath", "resolve",
            "absolute", "expandvars",
        ];
        if PATHS.contains(&name) {
            if args.is_empty() && attribute {
                return self.val(&f.kids[0], depth + 1);
            }
            if args.len() == 1 {
                return args[0].clone();
            }
            if args.len() > 1 {
                if let Some(all) = &all {
                    return join(all);
                }
            }
        }
        None
    }
}

/// re.search(r"O_(WRONLY|RDWR|CREAT|APPEND|TRUNC)", ast.dump(x))
fn dump_has_write_flag(x: &N) -> bool {
    let has = |s: &str| ["O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC"].iter().any(|f| s.contains(f));
    walk_order(x).iter().any(|y| match &y.k {
        K::Str(s) | K::Name(s) | K::Attribute(s) | K::Keyword(Some(s)) => has(s),
        K::Other(v) => v.iter().any(|s| has(s)),
        _ => false,
    })
}

/// None: a limit was reached on the way, and a value it needed may be there.
fn walk(root: &N, argv: &[String], env: &Env) -> Option<Targets> {
    let mut all = vec!["-".to_string()];
    all.extend_from_slice(argv);
    let mut v = Values { argv: all, binds: HashMap::new(), env, work: 0, over: false };
    let mut opens: HashSet<String> = HashSet::from(["open".to_string()]);
    let nodes = walk_order(root);
    for node in &nodes {
        let K::Assign { targets: 1 } = node.k else { continue };
        let K::Name(name) = &node.kids[0].k else { continue };
        let value = &node.kids[1];
        if matches!(&value.k, K::Name(id) if opens.contains(id)) {
            opens.insert(name.clone());
            continue;
        }
        if let Some(s) = v.val(value, 0) {
            v.binds.insert(name.clone(), s);
        }
    }
    let mut out = Targets::default();
    let mut contents: Vec<(String, String)> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut put = |contents: &mut Vec<(String, String)>, path: String, body: String| match seen.get(&path) {
        Some(&i) => contents[i].1 = body,
        None => {
            seen.insert(path.clone(), contents.len());
            contents.push((path, body));
        }
    };
    fn add(v: &mut Values, out: &mut Targets, x: &N) {
        match v.val(x, 0) {
            Some(s) => out.targets.push(s),
            None => out.unknown = true,
        }
    }
    let write_mode = |v: &mut Values, call: &N, nargs: usize, pos: usize| -> bool {
        let m = if nargs > pos {
            Some(&call.kids[1 + pos])
        } else {
            call.kids[1 + nargs..].iter().find(|k| matches!(&k.k, K::Keyword(Some(a)) if a == "mode")).map(|k| &k.kids[0])
        };
        let Some(m) = m else { return false };
        match v.val(m, 0) {
            None => true,
            Some(s) => s.chars().any(|c| "waxWAX+".contains(c)),
        }
    };
    for node in &nodes {
        let K::Call { args: nargs } = node.k else { continue };
        let f = &node.kids[0];
        let a = &node.kids[1..1 + nargs];
        let attr = match &f.k {
            K::Attribute(x) => Some(x.as_str()),
            _ => None,
        };
        if matches!(attr, Some("write" | "write_text")) && !a.is_empty() {
            let body = v.val(&a[0], 0);
            let inner = &f.kids[0];
            let inner_args = match inner.k {
                K::Call { args } if args > 0 => Some(&inner.kids[1]),
                _ => None,
            };
            if let Some(body) = body {
                if let Some(first) = inner_args {
                    if let Some(path) = v.val(first, 0) {
                        put(&mut contents, path, body);
                    }
                } else if attr == Some("write_text") {
                    if let Some(path) = v.val(inner, 0) {
                        put(&mut contents, path, body);
                    }
                }
            }
        }
        let is_name = matches!(f.k, K::Name(_));
        let name = match &f.k {
            K::Attribute(x) => x.clone(),
            K::Name(x) => x.clone(),
            _ => String::new(),
        };
        let name = name.as_str();
        let owner = match (&f.k, f.kids.first().map(|k| &k.k)) {
            (K::Attribute(_), Some(K::Name(o))) => o.as_str(),
            _ => "",
        };
        if is_name && opens.contains(name) && !a.is_empty() {
            if write_mode(&mut v, node, nargs, 1) {
                add(&mut v, &mut out, &a[0]);
            }
        } else if name == "open" && (owner == "io" || owner == "codecs") && !a.is_empty() {
            if write_mode(&mut v, node, nargs, 1) {
                add(&mut v, &mut out, &a[0]);
            }
        } else if name == "open" && owner == "os" && !a.is_empty() {
            if a.len() > 1 && dump_has_write_flag(&a[1]) {
                add(&mut v, &mut out, &a[0]);
            }
        } else if ["write_text", "write_bytes", "touch", "symlink_to", "hardlink_to"].contains(&name) && attr.is_some() {
            add(&mut v, &mut out, &f.kids[0]);
        } else if name == "open" && attr.is_some() && !["os", "io", "codecs"].contains(&owner) {
            if write_mode(&mut v, node, nargs, 0) {
                add(&mut v, &mut out, &f.kids[0]);
            }
        } else if (name == "rename" || name == "replace") && attr.is_some() && owner != "os" && !a.is_empty() {
            // isinstance(f.value, ast.Constant): a literal of any kind
            if !matches!(f.kids[0].k, K::Str(_) | K::Int(_)) {
                add(&mut v, &mut out, &a[0]);
                add(&mut v, &mut out, &f.kids[0]);
            }
        } else if owner == "shutil" && ["copy", "copy2", "copyfile", "copytree", "move", "copyfileobj"].contains(&name) && a.len() >= 2 {
            if name != "copyfileobj" {
                add(&mut v, &mut out, &a[1]);
            }
            if name == "move" {
                add(&mut v, &mut out, &a[0]);
            }
        } else if owner == "os" && ["rename", "replace", "renames", "symlink", "link"].contains(&name) && a.len() >= 2 {
            add(&mut v, &mut out, &a[1]);
            if ["rename", "replace", "renames"].contains(&name) {
                add(&mut v, &mut out, &a[0]);
            }
        } else if owner == "os" && name == "truncate" && !a.is_empty() {
            add(&mut v, &mut out, &a[0]);
        } else if (owner == "os" && (name == "system" || name == "popen"))
            || owner == "subprocess"
            || ["check_output", "check_call", "Popen"].contains(&name)
        {
            let Some(x) = a.first() else { continue };
            if matches!(x.k, K::Sequence) {
                let parts: Vec<Option<String>> = x.kids.iter().map(|e| v.val(e, 0)).collect();
                match parts.into_iter().collect::<Option<Vec<String>>>() {
                    Some(parts) => {
                        if parts.len() >= 3 && env.shells.contains(crate::pyutil::basename(&parts[0])) && parts[1] == "-c" {
                            out.shells.push(parts[2].clone());
                        } else {
                            let q: Vec<String> = parts.iter().map(|p| format!("'{}'", p.replace('\'', "'\\''"))).collect();
                            out.shells.push(q.join(" "));
                        }
                    }
                    None => out.unknown = true,
                }
            } else {
                match v.val(x, 0) {
                    Some(s) => out.shells.push(s),
                    None => out.unknown = true,
                }
            }
        }
    }
    out.contents = contents;
    (!v.over).then_some(out)
}

/// One request as a line of JSON, one answer: {"code", "argv", "home", "shells"} to py_targets' result.
pub fn answer(request: &serde_json::Value) -> serde_json::Value {
    use serde_json::{json, Value};
    let list = |k: &str| -> Vec<String> {
        request[k].as_array().map_or(Vec::new(), |a| a.iter().filter_map(Value::as_str).map(String::from).collect())
    };
    let shells: HashSet<String> = list("shells").into_iter().collect();
    let env = Env { home: request["home"].as_str().unwrap_or(""), shells: &shells };
    match py_targets(request["code"].as_str().unwrap_or(""), &list("argv"), &env) {
        Reading::NotPython | Reading::TooMuch => Value::Null,
        Reading::Tree { targets: t, also_text } => {
            json!({"targets": t.targets, "shells": t.shells, "unknown": t.unknown, "contents": t.contents, "also_text": also_text})
        }
    }
}

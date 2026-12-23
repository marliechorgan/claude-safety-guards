//! fnmatch.fnmatchcase: * ? [seq] [!seq]; a * also crosses a /.

/// Where the class that opens at p[i] ends, or None when the [ is a plain character.
fn class_end(p: &[char], i: usize) -> Option<usize> {
    let mut j = i + 1;
    if p.get(j) == Some(&'!') {
        j += 1;
    }
    if p.get(j) == Some(&']') {
        j += 1;
    }
    while j < p.len() && p[j] != ']' {
        j += 1;
    }
    (j < p.len()).then_some(j)
}

fn in_class(set: &[char], x: char) -> bool {
    let neg = set.first() == Some(&'!');
    let set = if neg { &set[1..] } else { set };
    let mut hit = false;
    let mut k = 0;
    while k < set.len() {
        if k + 2 < set.len() && set[k + 1] == '-' {
            hit |= set[k] <= x && x <= set[k + 2];
            k += 3;
        } else {
            hit |= set[k] == x;
            k += 1;
        }
    }
    hit != neg
}

/// One pattern item at p[i] against x: (matched, index of the next item).
fn one(p: &[char], i: usize, x: char) -> (bool, usize) {
    match p[i] {
        '?' => (true, i + 1),
        '[' => match class_end(p, i) {
            Some(j) => (in_class(&p[i + 1..j], x), j + 1),
            None => (x == '[', i + 1),
        },
        c => (c == x, i + 1),
    }
}

/// None when it would take more than `steps`.
pub fn matches(pattern: &str, name: &str, steps: &mut i64) -> Option<bool> {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = name.chars().collect();
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < s.len() {
        *steps -= 1;
        if *steps < 0 {
            return None;
        }
        if i < p.len() && p[i] == '*' {
            star = Some((i + 1, j));
            i += 1;
            continue;
        }
        if i < p.len() {
            let (ok, next) = one(&p, i, s[j]);
            if ok {
                i = next;
                j += 1;
                continue;
            }
        }
        match star {
            Some((after, at)) => {
                star = Some((after, at + 1));
                i = after;
                j = at + 1;
            }
            None => return Some(false),
        }
    }
    while i < p.len() && p[i] == '*' {
        i += 1;
    }
    Some(i == p.len())
}

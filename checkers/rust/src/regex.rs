//! A small matcher for the ECMAScript patterns the published schemas use (contract §2.2, §6.5):
//! the `u` flag's reading, matched as an unanchored search over code points. `$` matches only at
//! the very end. It covers literals, escapes, `.`, classes, groups, alternation, the quantifiers
//! and the two anchors; anything else (look-around, back-references, property escapes) is refused
//! with an error, which a check reports as `check_threw` rather than guessing.

#[derive(Debug)]
enum Node {
    Char(u32),
    Any,
    Class(bool, Vec<(u32, u32)>),
    Start,
    End,
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    Rep(Box<Node>, usize, Option<usize>, bool),
}

pub struct Regex {
    root: Node,
}

struct Pp {
    p: Vec<u32>,
    i: usize,
}

fn is_line_terminator(c: u32) -> bool {
    c == 0x0A || c == 0x0D || c == 0x2028 || c == 0x2029
}

fn digit_class() -> Vec<(u32, u32)> {
    vec![(0x30, 0x39)]
}

fn word_class() -> Vec<(u32, u32)> {
    vec![(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)]
}

fn space_class() -> Vec<(u32, u32)> {
    vec![
        (0x09, 0x0D),
        (0x20, 0x20),
        (0xA0, 0xA0),
        (0x1680, 0x1680),
        (0x2000, 0x200A),
        (0x2028, 0x2029),
        (0x202F, 0x202F),
        (0x205F, 0x205F),
        (0x3000, 0x3000),
        (0xFEFF, 0xFEFF),
    ]
}

fn negate(items: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    let mut v = items;
    v.sort();
    let mut out = Vec::new();
    let mut next = 0u32;
    for (a, b) in v {
        if a > next {
            out.push((next, a - 1));
        }
        if b + 1 > next {
            next = b + 1;
        }
    }
    if next <= 0x10FFFF {
        out.push((next, 0x10FFFF));
    }
    out
}

impl Pp {
    fn peek(&self) -> Option<u32> {
        self.p.get(self.i).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c as u32) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn alt(&mut self) -> Result<Node, String> {
        let mut branches = vec![self.cat()?];
        while self.eat('|') {
            branches.push(self.cat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Node::Alt(branches))
        }
    }

    fn cat(&mut self) -> Result<Node, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' as u32 || c == ')' as u32 {
                break;
            }
            let atom = self.atom()?;
            let atom = self.quant(atom)?;
            items.push(atom);
        }
        Ok(Node::Cat(items))
    }

    fn number(&mut self) -> Option<usize> {
        let start = self.i;
        let mut v: usize = 0;
        while let Some(c) = self.peek() {
            if (0x30..=0x39).contains(&c) {
                v = v.saturating_mul(10).saturating_add((c - 0x30) as usize);
                self.i += 1;
            } else {
                break;
            }
        }
        if self.i == start {
            None
        } else {
            Some(v)
        }
    }

    fn quant(&mut self, atom: Node) -> Result<Node, String> {
        let (min, max) = match self.peek() {
            Some(c) if c == '*' as u32 => {
                self.i += 1;
                (0, None)
            }
            Some(c) if c == '+' as u32 => {
                self.i += 1;
                (1, None)
            }
            Some(c) if c == '?' as u32 => {
                self.i += 1;
                (0, Some(1))
            }
            Some(c) if c == '{' as u32 => {
                self.i += 1;
                let lo = self.number().ok_or("a `{` that begins no quantifier")?;
                let hi = if self.eat(',') {
                    if self.peek() == Some('}' as u32) {
                        None
                    } else {
                        Some(self.number().ok_or("a quantifier with no upper bound")?)
                    }
                } else {
                    Some(lo)
                };
                if !self.eat('}') {
                    return Err("a quantifier not closed".to_string());
                }
                if let Some(h) = hi {
                    if h < lo {
                        return Err("a quantifier out of order".to_string());
                    }
                }
                (lo, hi)
            }
            _ => return Ok(atom),
        };
        if matches!(atom, Node::Start | Node::End) {
            return Err("a quantified assertion".to_string());
        }
        let greedy = !self.eat('?');
        Ok(Node::Rep(Box::new(atom), min, max, greedy))
    }

    fn hex(&mut self, n: usize) -> Result<u32, String> {
        let mut v = 0u32;
        for _ in 0..n {
            let c = self.peek().ok_or("a short hex escape")?;
            let d = char::from_u32(c).and_then(|ch| ch.to_digit(16)).ok_or("a bad hex escape")?;
            v = v * 16 + d;
            self.i += 1;
        }
        Ok(v)
    }

    /// An escape after the backslash: either a set of ranges (a class escape) or one code point.
    fn escape(&mut self, in_class: bool) -> Result<Result<Vec<(u32, u32)>, u32>, String> {
        let c = self.peek().ok_or("a pattern ending in a backslash")?;
        self.i += 1;
        let ch = char::from_u32(c).unwrap_or('\u{0}');
        Ok(match ch {
            'd' => Ok(digit_class()),
            'D' => Ok(negate(digit_class())),
            'w' => Ok(word_class()),
            'W' => Ok(negate(word_class())),
            's' => Ok(space_class()),
            'S' => Ok(negate(space_class())),
            't' => Err(0x09),
            'n' => Err(0x0A),
            'v' => Err(0x0B),
            'f' => Err(0x0C),
            'r' => Err(0x0D),
            '0' => {
                if matches!(self.peek(), Some(d) if (0x30..=0x39).contains(&d)) {
                    return Err("an octal escape".to_string());
                }
                Err(0)
            }
            'x' => Err(self.hex(2)?),
            'u' => {
                if self.eat('{') {
                    let mut v = 0u32;
                    let mut n = 0;
                    while let Some(d) = self.peek() {
                        if d == '}' as u32 {
                            break;
                        }
                        let dv = char::from_u32(d).and_then(|x| x.to_digit(16)).ok_or("a bad \\u{} escape")?;
                        v = v.checked_mul(16).and_then(|x| x.checked_add(dv)).ok_or("a \\u{} escape too large")?;
                        n += 1;
                        self.i += 1;
                    }
                    if n == 0 || !self.eat('}') || v > 0x10FFFF {
                        return Err("a bad \\u{} escape".to_string());
                    }
                    Err(v)
                } else {
                    let hi = self.hex(4)?;
                    if (0xD800..0xDC00).contains(&hi)
                        && self.peek() == Some('\\' as u32)
                        && self.p.get(self.i + 1) == Some(&('u' as u32))
                    {
                        let save = self.i;
                        self.i += 2;
                        match self.hex(4) {
                            Ok(lo) if (0xDC00..0xE000).contains(&lo) => Err(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)),
                            _ => {
                                self.i = save;
                                Err(hi)
                            }
                        }
                    } else {
                        Err(hi)
                    }
                }
            }
            'b' if in_class => Err(0x08),
            '-' if in_class => Err('-' as u32),
            '^' | '$' | '\\' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '/' => Err(c),
            _ => return Err(format!("an escape this matcher does not read: \\{}", ch)),
        })
    }

    fn class(&mut self) -> Result<Node, String> {
        // after the opening bracket
        let neg = self.eat('^');
        let mut items: Vec<(u32, u32)> = Vec::new();
        loop {
            let c = self.peek().ok_or("a class not closed")?;
            if c == ']' as u32 {
                self.i += 1;
                break;
            }
            self.i += 1;
            let first: Result<Vec<(u32, u32)>, u32> = if c == '\\' as u32 { self.escape(true)? } else { Err(c) };
            // a range?
            if self.peek() == Some('-' as u32) && self.p.get(self.i + 1).map_or(false, |n| *n != ']' as u32) {
                let lo = match first {
                    Err(cp) => cp,
                    Ok(_) => return Err("a class escape as a range's end".to_string()),
                };
                self.i += 1;
                let c2 = self.peek().ok_or("a class not closed")?;
                self.i += 1;
                let hi = if c2 == '\\' as u32 {
                    match self.escape(true)? {
                        Err(cp) => cp,
                        Ok(_) => return Err("a class escape as a range's end".to_string()),
                    }
                } else {
                    c2
                };
                if hi < lo {
                    return Err("a range out of order".to_string());
                }
                items.push((lo, hi));
            } else {
                match first {
                    Err(cp) => items.push((cp, cp)),
                    Ok(set) => items.extend(set),
                }
            }
        }
        Ok(Node::Class(neg, items))
    }

    fn atom(&mut self) -> Result<Node, String> {
        let c = self.peek().ok_or("an empty atom")?;
        self.i += 1;
        let ch = char::from_u32(c).unwrap_or('\u{0}');
        match ch {
            '(' => {
                if self.eat('?') {
                    if !self.eat(':') {
                        return Err("a group this matcher does not read (look-around or named)".to_string());
                    }
                }
                let inner = self.alt()?;
                if !self.eat(')') {
                    return Err("a group not closed".to_string());
                }
                Ok(inner)
            }
            '[' => self.class(),
            '.' => Ok(Node::Any),
            '^' => Ok(Node::Start),
            '$' => Ok(Node::End),
            '\\' => match self.escape(false)? {
                Ok(set) => Ok(Node::Class(false, set)),
                Err(cp) => Ok(Node::Char(cp)),
            },
            '*' | '+' | '?' => Err("a quantifier with nothing before it".to_string()),
            '{' | '}' | ']' => Err(format!("a lone `{}`", ch)),
            _ => Ok(Node::Char(c)),
        }
    }
}

type Cont<'a> = &'a mut dyn FnMut(usize) -> bool;

fn m(node: &Node, s: &[u32], i: usize, k: Cont) -> bool {
    match node {
        Node::Char(c) => i < s.len() && s[i] == *c && k(i + 1),
        Node::Any => i < s.len() && !is_line_terminator(s[i]) && k(i + 1),
        Node::Class(neg, items) => {
            i < s.len() && (items.iter().any(|(a, b)| *a <= s[i] && s[i] <= *b) != *neg) && k(i + 1)
        }
        Node::Start => i == 0 && k(i),
        Node::End => i == s.len() && k(i),
        Node::Cat(v) => cat(v, 0, s, i, k),
        Node::Alt(v) => {
            for n in v {
                if m(n, s, i, &mut *k) {
                    return true;
                }
            }
            false
        }
        Node::Rep(n, min, max, greedy) => rep(n, *min, *max, *greedy, 0, s, i, k),
    }
}

fn cat(v: &[Node], idx: usize, s: &[u32], i: usize, k: Cont) -> bool {
    if idx == v.len() {
        return k(i);
    }
    m(&v[idx], s, i, &mut |j| cat(v, idx + 1, s, j, &mut *k))
}

/// Does a node that takes exactly one code point take this one? `None` for any other node.
fn one(node: &Node, c: u32) -> Option<bool> {
    match node {
        Node::Char(x) => Some(c == *x),
        Node::Any => Some(!is_line_terminator(c)),
        Node::Class(neg, items) => Some(items.iter().any(|(a, b)| *a <= c && c <= *b) != *neg),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn rep(n: &Node, min: usize, max: Option<usize>, greedy: bool, count: usize, s: &[u32], i: usize, k: Cont) -> bool {
    // A repeated single code point is walked in a loop, so a long string costs no deep recursion.
    if count == 0 && matches!(n, Node::Char(_) | Node::Any | Node::Class(_, _)) {
        let mut most = 0;
        while max.map_or(true, |mx| most < mx) && i + most < s.len() && one(n, s[i + most]) == Some(true) {
            most += 1;
        }
        if most < min {
            return false;
        }
        if greedy {
            let mut take = most;
            loop {
                if k(i + take) {
                    return true;
                }
                if take == min {
                    return false;
                }
                take -= 1;
            }
        } else {
            for take in min..=most {
                if k(i + take) {
                    return true;
                }
            }
            return false;
        }
    }
    let can_more = max.map_or(true, |mx| count < mx);
    if greedy {
        if can_more && m(n, s, i, &mut |j| (j != i || count < min) && rep(n, min, max, greedy, count + 1, s, j, &mut *k)) {
            return true;
        }
        count >= min && k(i)
    } else {
        if count >= min && k(i) {
            return true;
        }
        can_more && m(n, s, i, &mut |j| (j != i || count < min) && rep(n, min, max, greedy, count + 1, s, j, &mut *k))
    }
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, String> {
        let mut p = Pp { p: pattern.chars().map(|c| c as u32).collect(), i: 0 };
        let root = p.alt()?;
        if p.i != p.p.len() {
            return Err("a `)` with no group".to_string());
        }
        Ok(Regex { root })
    }

    /// An unanchored search: does the pattern match anywhere in the string?
    pub fn search(&self, s: &[u32]) -> bool {
        for start in 0..=s.len() {
            if m(&self.root, s, start, &mut |_| true) {
                return true;
            }
        }
        false
    }

    pub fn search_str(&self, s: &str) -> bool {
        self.search(&crate::json::to_code_points(s))
    }
}

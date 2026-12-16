//! Strict JSON (contract §2.1), the values as ECMAScript would hold them, structural comparison (§6.3),
//! and ECMA-262's JSON.stringify with no whitespace (Annex A.4 g).

use std::collections::HashSet;

#[derive(Clone, Debug)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    /// Members in the file's order. A name never appears twice: the reader refuses that (§2.1).
    Obj(Vec<(String, Value)>),
}

/// Why a file is unreadable (§2.1): absent, not valid UTF-8, does not parse, not a JSON object,
/// names a member twice.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Unreadable {
    Absent,
    NotUtf8,
    NoParse,
    NotObject,
    DupMember,
}

impl Unreadable {
    pub fn words(&self) -> &'static str {
        match self {
            Unreadable::Absent => "absent",
            Unreadable::NotUtf8 => "not valid UTF-8",
            Unreadable::NoParse => "does not parse",
            Unreadable::NotObject => "not a JSON object",
            Unreadable::DupMember => "names a member twice",
        }
    }
}

const MAX_DEPTH: usize = 4000;

/// A `\uD800`-style escape with no pair is grammatical JSON (RFC 8259 §8.2) and ECMAScript reads it.
/// A Rust string cannot hold a lone surrogate, so it is kept as one private-use scalar value,
/// U+10D800 to U+10DFFF, and written back as the escape by `stringify`.
const LONE_BASE: u32 = 0x10_0000;

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    dup: bool,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() {
            match self.s[self.i] {
                b' ' | b'\t' | b'\n' | b'\r' => self.i += 1,
                _ => break,
            }
        }
    }

    fn lit(&mut self, word: &[u8]) -> Result<(), ()> {
        if self.s.len() >= self.i + word.len() && &self.s[self.i..self.i + word.len()] == word {
            self.i += word.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn value(&mut self) -> Result<Value, ()> {
        if self.i >= self.s.len() {
            return Err(());
        }
        match self.s[self.i] {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => {
                self.lit(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.lit(b"false")?;
                Ok(Value::Bool(false))
            }
            b'n' => {
                self.lit(b"null")?;
                Ok(Value::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(()),
        }
    }

    fn object(&mut self) -> Result<Value, ()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(());
        }
        self.i += 1;
        let mut members: Vec<(String, Value)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.ws();
        if self.i < self.s.len() && self.s[self.i] == b'}' {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Obj(members));
        }
        loop {
            self.ws();
            if self.i >= self.s.len() || self.s[self.i] != b'"' {
                return Err(());
            }
            let name = self.string()?;
            self.ws();
            if self.i >= self.s.len() || self.s[self.i] != b':' {
                return Err(());
            }
            self.i += 1;
            self.ws();
            let v = self.value()?;
            // Names are compared as JSON reads them, escapes undone (§2.1).
            if !seen.insert(name.clone()) {
                self.dup = true;
            }
            members.push((name, v));
            self.ws();
            if self.i >= self.s.len() {
                return Err(());
            }
            match self.s[self.i] {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    break;
                }
                _ => return Err(()),
            }
        }
        self.depth -= 1;
        Ok(Value::Obj(members))
    }

    fn array(&mut self) -> Result<Value, ()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(());
        }
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.i < self.s.len() && self.s[self.i] == b']' {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Arr(items));
        }
        loop {
            self.ws();
            items.push(self.value()?);
            self.ws();
            if self.i >= self.s.len() {
                return Err(());
            }
            match self.s[self.i] {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    break;
                }
                _ => return Err(()),
            }
        }
        self.depth -= 1;
        Ok(Value::Arr(items))
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        if self.i + 4 > self.s.len() {
            return Err(());
        }
        let mut v = 0u32;
        for k in 0..4 {
            let c = self.s[self.i + k];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(()),
            };
            v = v * 16 + d as u32;
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, ()> {
        // at the opening quote
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            if self.i >= self.s.len() {
                return Err(());
            }
            let c = self.s[self.i];
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.s.len() {
                        return Err(());
                    }
                    let e = self.s[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let cu = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&cu) {
                                // a high surrogate: paired only with an escaped low surrogate right after
                                if self.i + 6 <= self.s.len() && self.s[self.i] == b'\\' && self.s[self.i + 1] == b'u' {
                                    let save = self.i;
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                                    } else {
                                        self.i = save;
                                        LONE_BASE + cu
                                    }
                                } else {
                                    LONE_BASE + cu
                                }
                            } else if (0xDC00..0xE000).contains(&cu) {
                                LONE_BASE + cu
                            } else {
                                cu
                            };
                            let ch = char::from_u32(cp).ok_or(())?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(()),
                    }
                }
                0..=0x1f => return Err(()),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn number(&mut self) -> Result<Value, ()> {
        let start = self.i;
        if self.s[self.i] == b'-' {
            self.i += 1;
        }
        if self.i >= self.s.len() {
            return Err(());
        }
        match self.s[self.i] {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                    self.i += 1;
                }
            }
            _ => return Err(()),
        }
        if self.i < self.s.len() && self.s[self.i] == b'.' {
            self.i += 1;
            let d = self.i;
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == d {
                return Err(());
            }
        }
        if self.i < self.s.len() && (self.s[self.i] == b'e' || self.s[self.i] == b'E') {
            self.i += 1;
            if self.i < self.s.len() && (self.s[self.i] == b'+' || self.s[self.i] == b'-') {
                self.i += 1;
            }
            let d = self.i;
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == d {
                return Err(());
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| ())?;
        // Numbers are IEEE 754 doubles, the nearest one (§2.1).
        let x: f64 = text.parse().map_err(|_| ())?;
        Ok(Value::Num(x))
    }
}

/// Any JSON value, strictly: valid UTF-8, no byte-order mark, RFC 8259's grammar, no member named
/// twice at any depth.
pub fn parse_any(bytes: &[u8]) -> Result<Value, Unreadable> {
    let text = std::str::from_utf8(bytes).map_err(|_| Unreadable::NotUtf8)?;
    parse_any_text(text)
}

pub fn parse_any_text(text: &str) -> Result<Value, Unreadable> {
    let mut p = Parser { s: text.as_bytes(), i: 0, dup: false, depth: 0 };
    p.ws();
    let v = p.value().map_err(|_| Unreadable::NoParse)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(Unreadable::NoParse);
    }
    if p.dup {
        return Err(Unreadable::DupMember);
    }
    Ok(v)
}

/// Keep, for a member named twice, its last value at its first place, at every depth: what
/// ECMAScript's `JSON.parse` makes of such an object.
fn last_value_kept(v: Value) -> Value {
    match v {
        Value::Arr(a) => Value::Arr(a.into_iter().map(last_value_kept).collect()),
        Value::Obj(m) => {
            let mut out: Vec<(String, Value)> = Vec::with_capacity(m.len());
            for (k, val) in m {
                let val = last_value_kept(val);
                match out.iter_mut().find(|(k2, _)| *k2 == k) {
                    Some(slot) => slot.1 = val,
                    None => out.push((k, val)),
                }
            }
            Value::Obj(out)
        }
        other => other,
    }
}

/// A JSON object read as the commit-to-snapshot map is (Annex A.3, G36): what refuses it is bytes
/// that do not parse as JSON, and a value that is not an object. A member named twice is not
/// among those: it keeps its last value. Bytes that are not UTF-8 are not JSON text (RFC 8259
/// §8.1), so they do not parse.
pub fn parse_object_as_the_map_is_read(bytes: &[u8]) -> Result<Value, Unreadable> {
    let text = std::str::from_utf8(bytes).map_err(|_| Unreadable::NotUtf8)?;
    let mut p = Parser { s: text.as_bytes(), i: 0, dup: false, depth: 0 };
    p.ws();
    let v = p.value().map_err(|_| Unreadable::NoParse)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(Unreadable::NoParse);
    }
    let v = if p.dup { last_value_kept(v) } else { v };
    if !matches!(v, Value::Obj(_)) {
        return Err(Unreadable::NotObject);
    }
    Ok(v)
}

/// A file the contract means as an object, read strictly (§2.1).
pub fn parse_object(bytes: &[u8]) -> Result<Value, Unreadable> {
    let v = parse_any(bytes)?;
    if !matches!(v, Value::Obj(_)) {
        return Err(Unreadable::NotObject);
    }
    Ok(v)
}

pub fn parse_object_text(text: &str) -> Result<Value, Unreadable> {
    let v = parse_any_text(text)?;
    if !matches!(v, Value::Obj(_)) {
        return Err(Unreadable::NotObject);
    }
    Ok(v)
}

impl Value {
    /// An own member of an object; absent for anything that is not an object.
    pub fn get(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }

    /// A path of own members; absent if any step is not an object or lacks the member.
    pub fn path(&self, names: &[&str]) -> Option<&Value> {
        let mut cur = self;
        for n in names {
            cur = cur.get(n)?;
        }
        Some(cur)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_obj(&self) -> bool {
        matches!(self, Value::Obj(_))
    }

    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn members(&self) -> Option<&Vec<(String, Value)>> {
        match self {
            Value::Obj(m) => Some(m),
            _ => None,
        }
    }

    /// ECMAScript's truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Num(x) => !(*x == 0.0 || x.is_nan()),
            Value::Str(s) => !s.is_empty(),
            Value::Arr(_) | Value::Obj(_) => true,
        }
    }

    pub fn str(s: &str) -> Value {
        Value::Str(s.to_string())
    }
}

pub fn truthy_opt(v: Option<&Value>) -> bool {
    v.map_or(false, |x| x.truthy())
}

/// Build an object from pairs, in the order given.
pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// Structural equality (§6.3, Comparison): objects by own member names and values whatever the
/// order, lists element by element, strings and numbers by value.
pub fn deep_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Num(x), Value::Num(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Arr(x), Value::Arr(y)) => x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| deep_eq(p, q)),
        (Value::Obj(x), Value::Obj(y)) => {
            if x.len() != y.len() {
                return false;
            }
            for (k, v) in x {
                match y.iter().find(|(k2, _)| k2 == k) {
                    Some((_, v2)) => {
                        if !deep_eq(v, v2) {
                            return false;
                        }
                    }
                    None => return false,
                }
            }
            true
        }
        _ => false,
    }
}

/// Equality where a value absent on both sides is equal (Annex A.4), and absent is not null.
pub fn opt_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => deep_eq(x, y),
        _ => false,
    }
}

/// The first difference between two values, walking member names in sorted order (§6.3): a path
/// for the reason sentence. Only the code is ever compared.
pub fn first_difference(a: &Value, b: &Value, at: &str) -> Option<String> {
    match (a, b) {
        (Value::Obj(x), Value::Obj(y)) => {
            let mut names: Vec<&String> = x.iter().map(|(k, _)| k).chain(y.iter().map(|(k, _)| k)).collect();
            names.sort_by(|p, q| p.encode_utf16().cmp(q.encode_utf16()));
            names.dedup();
            for n in names {
                let here = if at.is_empty() { n.to_string() } else { format!("{}.{}", at, n) };
                match (a.get(n), b.get(n)) {
                    (Some(p), Some(q)) => {
                        if let Some(d) = first_difference(p, q, &here) {
                            return Some(d);
                        }
                    }
                    _ => return Some(here),
                }
            }
            None
        }
        (Value::Arr(x), Value::Arr(y)) => {
            if x.len() != y.len() {
                return Some(at.to_string());
            }
            for (i, (p, q)) in x.iter().zip(y.iter()).enumerate() {
                if let Some(d) = first_difference(p, q, &format!("{}[{}]", at, i)) {
                    return Some(d);
                }
            }
            None
        }
        _ => {
            if deep_eq(a, b) {
                None
            } else {
                Some(at.to_string())
            }
        }
    }
}

/// Is the name an ECMAScript array index: the canonical decimal form of an integer from 0 to
/// 2^32 - 2 (§6.4, check 9)?
pub fn array_index(name: &str) -> Option<u32> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 10 {
        return None;
    }
    if !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    let v: u64 = name.parse().ok()?;
    if v <= 4_294_967_294 {
        Some(v as u32)
    } else {
        None
    }
}

/// ECMAScript's own-key order: every array-index name in increasing numeric order, then every
/// other name in the file's order.
pub fn own_key_order(members: &[(String, Value)]) -> Vec<&(String, Value)> {
    let mut idx: Vec<(u32, &(String, Value))> = Vec::new();
    let mut rest: Vec<&(String, Value)> = Vec::new();
    for m in members {
        match array_index(&m.0) {
            Some(i) => idx.push((i, m)),
            None => rest.push(m),
        }
    }
    idx.sort_by_key(|(i, _)| *i);
    let mut out: Vec<&(String, Value)> = idx.into_iter().map(|(_, m)| m).collect();
    out.extend(rest);
    out
}

/// ECMA-262 Number::toString, radix 10.
pub fn number_to_string(x: f64) -> String {
    if x.is_nan() {
        return "NaN".to_string();
    }
    if x == 0.0 {
        return "0".to_string();
    }
    if x.is_infinite() {
        return if x > 0.0 { "Infinity".to_string() } else { "-Infinity".to_string() };
    }
    let neg = x < 0.0;
    // Rust's `{:e}` prints the shortest digits that read back to the same double.
    let s = format!("{:e}", x.abs());
    let (mant, exp) = s.split_once('e').expect("exponent form");
    let e: i32 = exp.parse().expect("exponent");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = e + 1;
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let ex = n - 1;
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if ex < 0 { '-' } else { '+' });
        out.push_str(&ex.abs().to_string());
    }
    out
}

/// ECMA-262 QuoteJSONString.
pub fn quote(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        let cp = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if cp < 0x20 => out.push_str(&format!("\\u{:04x}", cp)),
            _ if (LONE_BASE + 0xD800..LONE_BASE + 0xE000).contains(&cp) => {
                out.push_str(&format!("\\u{:04x}", cp - LONE_BASE))
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
}

/// ECMA-262's JSON.stringify with no indent, as ECMAScript would write the value it read: members
/// in own-key order (array-index names first), numbers by Number::toString, a number that is not
/// finite as null.
pub fn stringify(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Num(x) => {
            if x.is_finite() {
                out.push_str(&number_to_string(*x))
            } else {
                out.push_str("null")
            }
        }
        Value::Str(s) => quote(s, out),
        Value::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                stringify(x, out);
            }
            out.push(']');
        }
        Value::Obj(m) => {
            out.push('{');
            for (i, (k, x)) in own_key_order(m).into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                quote(k, out);
                out.push(':');
                stringify(x, out);
            }
            out.push('}');
        }
    }
}

/// For this program's own output: plain JSON, members in the order built.
pub fn write_plain(v: &Value, out: &mut String) {
    match v {
        Value::Obj(m) => {
            out.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                quote(k, out);
                out.push(':');
                write_plain(x, out);
            }
            out.push('}');
        }
        Value::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_plain(x, out);
            }
            out.push(']');
        }
        _ => stringify(v, out),
    }
}

/// The number of Unicode code points (the schemas' minLength, §2.2). A lone surrogate counts one.
pub fn code_points(s: &str) -> usize {
    s.chars().count()
}

/// The string as code points for the pattern matcher; a kept lone surrogate becomes itself again.
pub fn to_code_points(s: &str) -> Vec<u32> {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if (LONE_BASE + 0xD800..LONE_BASE + 0xE000).contains(&cp) {
                cp - LONE_BASE
            } else {
                cp
            }
        })
        .collect()
}

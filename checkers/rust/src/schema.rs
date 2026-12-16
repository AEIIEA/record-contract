//! The published schemas, held as this checker's own copies and checked against their names
//! before use, and the evaluation of the keywords the contract lists (§6.5).

use crate::json::{code_points, deep_eq, parse_any, Value};
use crate::regex::Regex;
use crate::sha256::sha256_hex;

/// The checker's own copies of every published schema, each named by the SHA-256 of its bytes.
const PUBLISHED: [(&str, &[u8]); 9] = [
    (
        "bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b",
        include_bytes!("../schemas/bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b.json"),
    ),
    (
        "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41",
        include_bytes!("../schemas/bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41.json"),
    ),
    (
        "adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43",
        include_bytes!("../schemas/adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43.json"),
    ),
    (
        "80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec",
        include_bytes!("../schemas/80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec.json"),
    ),
    (
        "e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86",
        include_bytes!("../schemas/e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86.json"),
    ),
    (
        "96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2",
        include_bytes!("../schemas/96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2.json"),
    ),
    (
        "2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44",
        include_bytes!("../schemas/2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44.json"),
    ),
    (
        "18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754",
        include_bytes!("../schemas/18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754.json"),
    ),
    (
        "bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa",
        include_bytes!("../schemas/bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa.json"),
    ),
];

/// The published bytes for a fingerprint, after checking that this copy hashes to its name.
pub fn published(hex: &str) -> Result<&'static [u8], String> {
    for (name, bytes) in PUBLISHED.iter() {
        if *name == hex {
            if sha256_hex(bytes) != *name {
                return Err(format!("this checker's copy of schema {} does not hash to its name", name));
            }
            return Ok(bytes);
        }
    }
    Err(format!("this checker holds no schema {}", hex))
}

/// Which published schema, if any, these bytes are (for the reason sentence of check 7).
pub fn which_published(bytes: &[u8]) -> Option<&'static str> {
    let h = sha256_hex(bytes);
    PUBLISHED.iter().find(|(name, _)| *name == h).map(|(name, _)| *name)
}

pub fn load(hex: &str) -> Result<Value, String> {
    let bytes = published(hex)?;
    parse_any(bytes).map_err(|e| format!("schema {} is unreadable: {}", hex, e.words()))
}

fn type_is(name: &str, v: &Value) -> Result<bool, String> {
    Ok(match name {
        "object" => matches!(v, Value::Obj(_)),
        "array" => matches!(v, Value::Arr(_)),
        "string" => matches!(v, Value::Str(_)),
        "number" => matches!(v, Value::Num(_)),
        // an integer is a number with no fractional part, so 1.0 is one (§6.5)
        "integer" => matches!(v, Value::Num(x) if x.is_finite() && x.fract() == 0.0),
        "boolean" => matches!(v, Value::Bool(_)),
        "null" => matches!(v, Value::Null),
        other => return Err(format!("a type the schemas do not use: {}", other)),
    })
}

fn count(v: &Value, what: &str) -> Result<f64, String> {
    match v {
        Value::Num(x) => Ok(*x),
        _ => Err(format!("{} is not a number", what)),
    }
}

/// Validate a value against a schema. `Ok(errors)` lists what the value fails; `Err` is a schema
/// this evaluator refuses (a keyword outside the contract's list), which is a defect, never a pass.
pub fn validate(schema: &Value, v: &Value, at: &str, errors: &mut Vec<String>) -> Result<(), String> {
    let members = match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => {
            errors.push(format!("{}: nothing is allowed here", at));
            return Ok(());
        }
        Value::Obj(m) => m,
        _ => return Err("a schema that is neither an object nor a boolean".to_string()),
    };
    for (kw, arg) in members {
        match kw.as_str() {
            "$schema" | "$id" | "$comment" | "title" | "description" | "examples" => {}
            "type" => {
                let ok = match arg {
                    Value::Str(t) => type_is(t, v)?,
                    Value::Arr(ts) => {
                        let mut any = false;
                        for t in ts {
                            let t = t.as_str().ok_or("a type that is not text")?;
                            if type_is(t, v)? {
                                any = true;
                            }
                        }
                        any
                    }
                    _ => return Err("a type that is neither text nor a list".to_string()),
                };
                if !ok {
                    errors.push(format!("{}: not of type {}", at, describe(arg)));
                }
            }
            "required" => {
                let names = arg.as_arr().ok_or("required is not a list")?;
                if let Value::Obj(_) = v {
                    for n in names {
                        let n = n.as_str().ok_or("a required name that is not text")?;
                        if v.get(n).is_none() {
                            errors.push(format!("{}: lacks the required member {}", at, n));
                        }
                    }
                }
            }
            "properties" => {
                let props = arg.members().ok_or("properties is not an object")?;
                if let Value::Obj(_) = v {
                    for (name, sub) in props {
                        if let Some(child) = v.get(name) {
                            validate(sub, child, &format!("{}.{}", at, name), errors)?;
                        }
                    }
                }
            }
            "additionalProperties" => {
                if let Value::Obj(own) = v {
                    let props = schema.get("properties");
                    for (name, child) in own {
                        let named = props.map_or(false, |p| p.get(name).is_some());
                        if !named {
                            validate(arg, child, &format!("{}.{}", at, name), errors)?;
                        }
                    }
                }
            }
            "enum" => {
                let options = arg.as_arr().ok_or("enum is not a list")?;
                if !options.iter().any(|o| deep_eq(o, v)) {
                    errors.push(format!("{}: not one of the values allowed", at));
                }
            }
            "const" => {
                if !deep_eq(arg, v) {
                    errors.push(format!("{}: not the value required", at));
                }
            }
            "pattern" => {
                let p = arg.as_str().ok_or("a pattern that is not text")?;
                if let Value::Str(s) = v {
                    let re = Regex::new(p).map_err(|e| format!("pattern {}: {}", p, e))?;
                    if !re.search_str(s) {
                        errors.push(format!("{}: does not match {}", at, p));
                    }
                }
            }
            "minLength" => {
                let n = count(arg, "minLength")?;
                if let Value::Str(s) = v {
                    if (code_points(s) as f64) < n {
                        errors.push(format!("{}: shorter than {}", at, n));
                    }
                }
            }
            "maxLength" => {
                let n = count(arg, "maxLength")?;
                if let Value::Str(s) = v {
                    if (code_points(s) as f64) > n {
                        errors.push(format!("{}: longer than {}", at, n));
                    }
                }
            }
            "items" => {
                if let Value::Arr(items) = v {
                    for (i, item) in items.iter().enumerate() {
                        validate(arg, item, &format!("{}[{}]", at, i), errors)?;
                    }
                }
            }
            "minItems" => {
                let n = count(arg, "minItems")?;
                if let Value::Arr(items) = v {
                    if (items.len() as f64) < n {
                        errors.push(format!("{}: fewer than {} items", at, n));
                    }
                }
            }
            "allOf" => {
                let subs = arg.as_arr().ok_or("allOf is not a list")?;
                for sub in subs {
                    validate(sub, v, at, errors)?;
                }
            }
            "if" => {
                let mut scratch = Vec::new();
                validate(arg, v, at, &mut scratch)?;
                if scratch.is_empty() {
                    if let Some(then) = schema.get("then") {
                        validate(then, v, at, errors)?;
                    }
                } else if let Some(other) = schema.get("else") {
                    validate(other, v, at, errors)?;
                }
            }
            // read with `if`; alone they say nothing
            "then" | "else" => {}
            other => return Err(format!("a schema keyword this evaluator refuses: {}", other)),
        }
    }
    Ok(())
}

fn describe(v: &Value) -> String {
    let mut s = String::new();
    crate::json::write_plain(v, &mut s);
    s
}

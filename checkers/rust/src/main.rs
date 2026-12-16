//! aeiiea-check: a checker for the AEIIEA record contract 0.3.0 (draft 0.3), written from the
//! contract's text and its conformance package alone, in Rust, with no crate beyond the standard
//! library. It answers the conformance runner's interface (INTERFACE.md): one case file in, one
//! JSON object out.
//!
//!     aeiiea-check <case.json>                      the runner's call
//!     aeiiea-check verify <folder> [--map <file>]   check one bundle folder by hand
//!
//! It reads only the files a case names and its own material (its copies of the published
//! schemas, the registry of kinds, the map it is given), and makes no network request. The
//! witness kind runs OpenSSL and tar, as the contract's §7.5 and §8.1 say.

mod bundle;
mod coverage;
mod datetime;
mod filename;
mod json;
mod kinds;
mod profile;
mod regex;
mod schema;
mod sha256;
#[cfg(test)]
mod tests;
mod witness;

use json::{obj, Value};
use std::path::Path;

fn print(v: &Value) {
    let mut s = String::new();
    json::write_plain(v, &mut s);
    println!("{}", s);
}

fn not_run(why: &str) -> Value {
    obj(vec![("notRun", Value::str(why))])
}

fn checker_note() -> Value {
    obj(vec![
        ("name", Value::str("aeiiea-check (clean-room, Rust)")),
        ("version", Value::str(env!("CARGO_PKG_VERSION"))),
        ("contract", Value::str("0.3.0")),
    ])
}

fn refused(why: &str) -> Value {
    obj(vec![
        ("verdict", Value::str("refused")),
        ("checks", Value::Arr(Vec::new())),
        ("reason", Value::str(why)),
        ("checker", checker_note()),
    ])
}

/// Check a bundle folder with a map, or with none.
fn check_bundle(folder: &str, map_path: Option<&str>) -> Value {
    if let Some(why) = bundle::refusal(folder) {
        return refused(&why);
    }
    let map = match map_path {
        None => None,
        Some(p) => match std::fs::read(p).map_err(|e| format!("the map cannot be read: {}", e.kind())).and_then(|b| profile::read_map(&b)) {
            Ok(m) => Some(m),
            // The reference's command line exits 64 for an unreadable map (§6.7): nothing is checked.
            Err(why) => return refused(&why),
        },
    };
    let files = match bundle::read_folder(Path::new(folder)) {
        Ok(f) => f,
        Err(e) => return not_run(&format!("the folder could not be read: {}", e.kind())),
    };
    let checks = bundle::check_files(&files, map.as_ref());
    let verdict = bundle::verdict(&checks);
    let list: Vec<Value> = checks
        .iter()
        .map(|c| {
            obj(vec![
                ("id", Value::str(c.id)),
                ("status", Value::str(c.status)),
                ("code", Value::str(c.code)),
                ("reason", Value::Str(c.reason.clone())),
            ])
        })
        .collect();
    obj(vec![
        ("verdict", Value::str(verdict)),
        ("checks", Value::Arr(list)),
        ("map", match map_path {
            Some(p) => Value::str(p),
            None => Value::Null,
        }),
        ("made", Value::str("not_established")),
        ("checker", checker_note()),
    ])
}

fn str_input<'a>(inputs: &'a Value, name: &str) -> Option<&'a str> {
    inputs.get(name).and_then(|v| v.as_str())
}

fn read_input(inputs: &Value, name: &str) -> Option<Vec<u8>> {
    str_input(inputs, name).and_then(|p| std::fs::read(p).ok())
}

fn run_case(case: &Value) -> Value {
    let kind = case.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let empty = Value::Obj(Vec::new());
    let inputs = case.get("inputs").unwrap_or(&empty);
    match kind {
        "bundle" => match str_input(inputs, "bundle") {
            Some(folder) => check_bundle(folder, str_input(inputs, "map")),
            None => not_run("the case names no bundle"),
        },
        "refusal" => match str_input(inputs, "target") {
            Some(target) => check_bundle(target, None),
            None => not_run("the case names no target"),
        },
        "coverage" => {
            let record = read_input(inputs, "record");
            let line = read_input(inputs, "line");
            let inventory = read_input(inputs, "inventory");
            // Where the vector gives no day file, it is not given, so it is unavailable.
            let day_file = read_input(inputs, "dayFile");
            let label = str_input(inputs, "dayFileVersion");
            let w = coverage::walk(record.as_deref(), line.as_deref(), inventory.as_deref(), day_file.as_deref(), label);
            coverage::answer(&w)
        }
        "filename" => filename::answer(inputs),
        "witness" => witness::answer(inputs),
        other => not_run(&format!("a kind this checker does not know: {}", other)),
    }
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("verify") {
        let mut folder = None;
        let mut map = None;
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--map" && i + 1 < args.len() {
                map = Some(args[i + 1].clone());
                i += 2;
            } else {
                folder = Some(args[i].clone());
                i += 1;
            }
        }
        let folder = match folder {
            Some(f) => f,
            None => {
                eprintln!("usage: aeiiea-check verify <folder> [--map <file>]");
                return 64;
            }
        };
        let answer = check_bundle(&folder, map.as_deref());
        print(&answer);
        return match answer.get("verdict").and_then(|v| v.as_str()) {
            Some("pass") => 0,
            Some("fail") => 1,
            Some("partial") => 2,
            Some("unresolved") => 3,
            _ => 64,
        };
    }
    let case_path = match args.last() {
        Some(p) => p,
        None => {
            eprintln!("usage: aeiiea-check <case.json>   or   aeiiea-check verify <folder> [--map <file>]");
            return 64;
        }
    };
    let bytes = match std::fs::read(case_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("the case file cannot be read: {}", e.kind());
            return 66;
        }
    };
    let case = match json::parse_object(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("the case file is unreadable: {}", e.words());
            return 65;
        }
    };
    print(&run_case(&case));
    0
}

fn main() {
    // A deep file is read by a recursive reader: give it room.
    let child = std::thread::Builder::new().stack_size(512 << 20).spawn(run).expect("a thread");
    let code = child.join().unwrap_or(70);
    std::process::exit(code);
}

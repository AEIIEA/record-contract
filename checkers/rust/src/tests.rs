//! This checker's own tests of the pieces a second language could get wrong: each names the
//! contract's section it holds the code to. `cargo test --offline`.

use crate::bundle::{parse_checksums, read_line};
use crate::coverage::{b64url_decode, parse_inventory};
use crate::datetime::*;
use crate::json::*;
use crate::kinds::*;
use crate::regex::Regex;
use crate::schema;
use crate::sha256::sha256_hex;

#[test]
fn sha256_known_answers() {
    // FIPS 180-4 (§3.3)
    assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million = vec![b'a'; 1_000_000];
    assert_eq!(sha256_hex(&million), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

#[test]
fn json_is_read_strictly() {
    // §2.1
    assert!(parse_object(b"{\"a\":1}").is_ok());
    assert_eq!(parse_object(b"\xEF\xBB\xBF{\"a\":1}").unwrap_err(), Unreadable::NoParse); // a byte-order mark
    assert_eq!(parse_object(b"{\"a\":\"\xFF\"}").unwrap_err(), Unreadable::NotUtf8);
    assert_eq!(parse_object(b"{\"a\":1,\"a\":2}").unwrap_err(), Unreadable::DupMember);
    assert_eq!(parse_object(b"{\"a\":1,\"\\u0061\":2}").unwrap_err(), Unreadable::DupMember); // escapes undone
    assert_eq!(parse_object(b"{\"x\":{\"b\":1,\"b\":1}}").unwrap_err(), Unreadable::DupMember); // at any depth
    for not_object in ["[]", "null", "7", "\"s\"", "true"] {
        assert_eq!(parse_object(not_object.as_bytes()).unwrap_err(), Unreadable::NotObject);
    }
    for bad in ["{\"a\":01}", "{\"a\":1.}", "{\"a\":+1}", "{\"a\":1,}", "{'a':1}", "{\"a\":\"\t\"}", "{\"a\":1} x", "{\"a\":NaN}", ""] {
        assert_eq!(parse_object(bad.as_bytes()).unwrap_err(), Unreadable::NoParse, "{}", bad);
    }
    // numbers are IEEE 754 doubles
    let v = parse_object(b"{\"n\":9007199254740993}").unwrap();
    assert!(deep_eq(v.get("n").unwrap(), &Value::Num(9007199254740992.0)));
}

#[test]
fn number_to_string_is_ecmascripts() {
    // Annex A.4 g: Number::toString is normative
    let cases: [(f64, &str); 16] = [
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (1e-7, "1e-7"),
        (0.000001, "0.000001"),
        (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (0.1, "0.1"),
        (-0.0, "0"),
        (1.5, "1.5"),
        (100.0, "100"),
        (1.234e-7, "1.234e-7"),
        (-2.5e-10, "-2.5e-10"),
        (123456789012345680000.0, "123456789012345680000"),
        (0.7, "0.7"),
        (8192.0, "8192"),
        (1.0e22, "1e+22"),
    ];
    for (x, want) in cases {
        assert_eq!(number_to_string(x), want);
    }
}

#[test]
fn stringify_is_json_stringify() {
    let v = parse_object(br#"{"b":1,"2":true,"a":"x\u0001\"\\\n\u2028\ud800","10":[1.0,null],"n":1e21}"#).unwrap();
    let mut s = String::new();
    stringify(&v, &mut s);
    // array-index names first, in numeric order; a lone surrogate written back as its escape
    assert_eq!(s, "{\"2\":true,\"10\":[1,null],\"b\":1,\"a\":\"x\\u0001\\\"\\\\\\n\u{2028}\\ud800\",\"n\":1e+21}");
}

#[test]
fn array_index_names() {
    // §6.4, check 9
    assert_eq!(array_index("2"), Some(2));
    assert_eq!(array_index("0"), Some(0));
    assert_eq!(array_index("02"), None);
    assert_eq!(array_index("4294967294"), Some(4294967294));
    assert_eq!(array_index("4294967295"), None);
    assert_eq!(array_index("-1"), None);
    assert_eq!(array_index("x"), None);
}

#[test]
fn patterns_match_as_ecmascript_with_u() {
    // §2.2: unanchored search; `$` only at the very end
    let semver = Regex::new("^[0-9]+\\.[0-9]+\\.[0-9]+$").unwrap();
    assert!(semver.search_str("1.3.0"));
    assert!(!semver.search_str("1.3.0\n"));
    assert!(!semver.search_str("1.3"));
    assert!(!semver.search_str("v1.3.0"));
    let ts = Regex::new("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$").unwrap();
    assert!(ts.search_str("2026-10-11T15:13:06.561Z"));
    assert!(ts.search_str("2026-10-11T15:13:06Z"));
    assert!(ts.search_str("2026-02-30T25:61:61Z")); // the pattern alone lets it through (§5.1)
    assert!(!ts.search_str("2026-10-11T15:13:06.Z"));
    let seal = Regex::new("^sha256:[0-9a-f]{64}$").unwrap();
    assert!(seal.search_str(&format!("sha256:{}", "a".repeat(64))));
    assert!(!seal.search_str(&format!("sha256:{}", "A".repeat(64))));
    assert!(!seal.search_str(&format!("sha256:{}", "a".repeat(65))));
    let cap = Regex::new("^cap_[0-9]+_[0-9a-f]{8}$").unwrap();
    assert!(cap.search_str("cap_1794650400000_0ac3ff9d"));
    assert!(!cap.search_str("cap__0ac3ff9d"));
    // unanchored
    assert!(Regex::new("b+").unwrap().search_str("aabbcc"));
    assert!(Regex::new("a|x(y|z)?$").unwrap().search_str("qqxz"));
    assert!(Regex::new("^(?:ab)*c{2,3}$").unwrap().search_str("ababccc"));
    assert!(!Regex::new("^(?:ab)*c{2,3}$").unwrap().search_str("ababcccc"));
    assert!(Regex::new("^.$").unwrap().search_str("\u{1D11E}")); // one code point, not two units
    assert!(!Regex::new("^.$").unwrap().search_str("\n"));
    assert!(Regex::new("^\\d+$").unwrap().search_str("0123"));
    assert!(!Regex::new("^\\d+$").unwrap().search_str("\u{0661}")); // ASCII digits only
    assert!(Regex::new("^[^a-c]+$").unwrap().search_str("xyz"));
    assert!(Regex::new("(a*)*b").unwrap().search_str("aaab"));
    assert!(Regex::new("(?=a)").is_err()); // refused, never guessed
    assert!(Regex::new("\\p{L}").is_err());
}

#[test]
fn schemas_hash_to_their_names_and_validate() {
    // §6.5
    for hex in [
        "bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b",
        "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41",
        "adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43",
        "80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec",
        "e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86",
        "96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2",
        "2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44",
        "18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754",
        "bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa",
    ] {
        assert!(schema::published(hex).is_ok());
        assert!(schema::load(hex).is_ok());
    }
    let envelope = schema::load("bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b").unwrap();
    let good = parse_object(
        br#"{"artifactType":"symposium_session","schemaVersion":"1.3.0","sessionId":"s","source":"symposium","origin":"synthetic","intent":"debate","createdBy":"x"}"#,
    )
    .unwrap();
    let mut e = Vec::new();
    schema::validate(&envelope, &good, "R", &mut e).unwrap();
    assert!(e.is_empty(), "{:?}", e);
    // origin fixed by the source (if/then)
    let bad = parse_object(
        br#"{"artifactType":"symposium_session","schemaVersion":"1.3.0","sessionId":"s","source":"symposium","origin":"organic","intent":"debate","createdBy":"x"}"#,
    )
    .unwrap();
    let mut e = Vec::new();
    schema::validate(&envelope, &bad, "R", &mut e).unwrap();
    assert_eq!(e.len(), 1);
    // a keyword outside the contract's list is refused, never ignored
    let odd = parse_object(br#"{"oneOf":[]}"#).unwrap();
    assert!(schema::validate(&odd, &good, "R", &mut Vec::new()).is_err());
    // minLength counts code points; an integer is a number with no fractional part
    let s = parse_object(br#"{"type":"string","minLength":2}"#).unwrap();
    let mut e = Vec::new();
    schema::validate(&s, &Value::str("\u{1D11E}"), "v", &mut e).unwrap();
    assert_eq!(e.len(), 1);
    let i = parse_object(br#"{"type":"integer"}"#).unwrap();
    let mut e = Vec::new();
    schema::validate(&i, &Value::Num(1.0), "v", &mut e).unwrap();
    schema::validate(&i, &Value::Num(1.5), "v", &mut e).unwrap();
    assert_eq!(e.len(), 1);
}

#[test]
fn checksum_list_is_read_strictly() {
    // §6.2
    let h = "a".repeat(64);
    let ok = format!("{}  a.txt\n{} *b.txt\n", h, h);
    assert_eq!(parse_checksums(ok.as_bytes()).unwrap().len(), 2);
    assert!(parse_checksums(b"").is_err());
    assert!(parse_checksums(format!("{}  a.txt", h).as_bytes()).is_err()); // no final LF
    assert!(parse_checksums(format!("{}  a.txt\r\n", h).as_bytes()).is_err()); // CR LF
    assert!(parse_checksums(format!("{}  a.txt\n\n", h).as_bytes()).is_err()); // an empty line
    assert!(parse_checksums(format!("{}  a.txt\n", "A".repeat(64)).as_bytes()).is_err()); // upper-case hex
    assert!(parse_checksums(format!("{}  b.txt\n{}  a.txt\n", h, h).as_bytes()).is_err()); // not sorted
    assert!(parse_checksums(format!("{}  a.txt\n{}  a.txt\n", h, h).as_bytes()).is_err()); // named twice
    assert!(parse_checksums(format!("{} a.txt\n", h).as_bytes()).is_err()); // one space only: `a` is not ` ` or `*`
    let mut not_utf8 = format!("{}  a", h).into_bytes();
    not_utf8.extend_from_slice(b"\xFF.txt\n");
    assert!(parse_checksums(&not_utf8).is_err()); // G32
    // UTF-16 code-unit order: U+10000 (D800 DC00) sorts before U+FFFF
    let utf16 = format!("{}  x-\u{10000}\n{}  x-\u{FFFF}\n", h, h);
    assert!(parse_checksums(utf16.as_bytes()).is_ok());
    let by_code_point = format!("{}  x-\u{FFFF}\n{}  x-\u{10000}\n", h, h);
    assert!(parse_checksums(by_code_point.as_bytes()).is_err());
}

#[test]
fn index_line_is_read_as_check_3_reads_it() {
    // §6.4, Inputs
    assert!(read_line(b"{\"a\":1}\n").is_ok());
    assert!(read_line(b"{\"a\":1}").is_ok());
    assert!(read_line(b"{\"a\":1}\n\n").is_err()); // another LF remains
    assert!(read_line(b"{\"a\":1}\n{\"a\":1}\n").is_err());
    assert!(read_line(b"\n").is_err());
    assert!(read_line(b"   \n").is_err());
    assert!(read_line(b"[]\n").is_err());
    assert!(read_line(b"null\n").is_err());
    assert!(read_line(b"{\"a\":\"\xFF\"}\n").is_err());
}

#[test]
fn days_and_times_are_real() {
    // §4.2, §5.1
    assert!(real_instant_exact("2026-10-10T17:11:25.690Z"));
    assert!(real_instant_exact("0000-02-29T00:00:00.000Z")); // year 0000 is a year, and a leap one
    assert!(real_instant_exact("2024-02-29T23:59:59.999Z"));
    assert!(!real_instant_exact("2026-02-29T00:00:00.000Z"));
    assert!(!real_instant_exact("1900-02-29T00:00:00.000Z"));
    assert!(real_instant_exact("2000-02-29T00:00:00.000Z"));
    assert!(!real_instant_exact("2026-10-10T24:00:00.000Z"));
    assert!(!real_instant_exact("2026-10-10T23:59:60.000Z"));
    assert!(!real_instant_exact("2026-10-10T17:11:25Z"));
    assert!(!real_instant_exact("2026-10-10T17:11:25.69Z"));
    assert!(!real_instant_exact("2026-13-10T17:11:25.690Z"));
    assert!(!real_instant_exact("2026-04-31T17:11:25.690Z"));
    assert!(timestamp_names_real_day("2026-10-11T15:13:06.561Z"));
    assert!(timestamp_names_real_day("2026-10-11T15:13:06Z"));
    assert!(timestamp_names_real_day("2026-10-11T15:13:06.5Z"));
    // §5.1, strict since 22 Nov: real for nineteen characters and malformed after them names no day
    assert!(!timestamp_names_real_day("2026-10-11T15:13:06"));
    assert!(!timestamp_names_real_day("2026-10-10T17:11:25.759Z[UTC]"));
    assert!(!timestamp_names_real_day("2026-10-10T17:11:25.759+00:00"));
    assert!(!timestamp_names_real_day("2026-10-11T15:13:06.Z"));
    assert!(!timestamp_names_real_day("2026-10-11T15:13:06.561Z\n"));
    assert!(!timestamp_names_real_day("2026-10-11T15:13:06.561z"));
    assert!(!timestamp_names_real_day("2026-02-30T17:11:25.759Z"));
    assert!(!timestamp_names_real_day("2026-02-30T25:61:61Z"));
    assert!(!timestamp_names_real_day("yesterday"));
    // §6.4, check 6
    assert!(generated_at_valid("2026-10-11T18:40:00.000Z"));
    assert!(generated_at_valid("2026-10-11T18:40Z"));
    assert!(generated_at_valid("2026-10-11T18:40:00Z"));
    assert!(generated_at_valid("2026-10-11T18:40:00+23:59"));
    assert!(generated_at_valid("2026-10-11T18:40-05:00"));
    assert!(!generated_at_valid("2026-10-11T18:40:00+24:00"));
    assert!(!generated_at_valid("2026-10-11T18:40:00+23:60"));
    assert!(!generated_at_valid("2026-10-11T18:40:00.00Z"));
    assert!(!generated_at_valid("2026-10-11T18:40:00"));
    assert!(!generated_at_valid("2026-10-11"));
    assert!(!generated_at_valid("2026-02-30T18:40:00Z"));
    assert!(!generated_at_valid("2026-10-11T24:00:00Z"));
    assert!(!generated_at_valid("Sat, 10 Oct 2026 17:20:00 GMT"));
    assert!(!generated_at_valid("yesterday"));
    // §7.5: 2026-10-22T12:00:00Z is 1792670400
    assert_eq!(epoch_seconds("2026-10-22T12:00:00Z"), Some(1792670400));
    assert_eq!(epoch_seconds("2038-06-01T00:00:00Z"), Some(2158963200));
    assert_eq!(epoch_seconds("1970-01-01T00:00:00Z"), Some(0));
}

#[test]
fn slugs_and_versions() {
    // §4.2
    let s = |t: &str| slug(Some(&Value::str(t))).unwrap();
    assert_eq!(
        s("Let: H = harmful capability knowledge (e.g., instructions for misuse), R = refusal behavior"),
        "let-h-harmful-capability-knowledge-e-g-i"
    );
    assert_eq!(s("Trailing punctuation!!!"), "trailing-punctuation-");
    assert_eq!(s("\u{017F}\u{212A}\u{00E9}ok"), "-ok"); // long s, the Kelvin sign and e acute are all replaced
    assert_eq!(slug(None).unwrap(), "session");
    assert_eq!(slug(Some(&Value::Null)).unwrap(), "session");
    assert_eq!(slug(Some(&Value::Bool(false))).unwrap(), "session");
    assert_eq!(slug(Some(&Value::Num(0.0))).unwrap(), "session");
    assert_eq!(slug(Some(&Value::str(""))).unwrap(), "session");
    assert!(slug(Some(&Value::Num(42.0))).is_err());
    assert!(slug(Some(&Value::Bool(true))).is_err());
    assert!(slug(Some(&Value::Arr(vec![]))).is_err());
    assert!(slug(Some(&Value::Obj(vec![]))).is_err());
    // "at or after": three parts compared as numbers
    assert!(at_or_after(digit_triple("0.03.0").unwrap(), ["0", "3", "0"]));
    assert!(at_or_after(digit_triple("0.10.0").unwrap(), ["0", "3", "0"]));
    assert!(!at_or_after(digit_triple("0.2.9").unwrap(), ["0", "3", "0"]));
    assert!(at_or_after(digit_triple("1.0.0").unwrap(), ["0", "3", "0"]));
    assert!(digit_triple("v0.3.0").is_none());
    assert!(digit_triple("0.3").is_none());
    assert!(digit_triple("0.3.0\n").is_none());
    assert!(canonical_triple("1.04.0").is_none());
    let debate = kind_of(Some(&Value::str("symposium_session")));
    assert_eq!(name_rule(debate, Some(&Value::str("1.3.0"))), NameRule::Session);
    assert_eq!(name_rule(debate, Some(&Value::str("1.4.0"))), NameRule::Sealed);
    assert_eq!(name_rule(debate, Some(&Value::str("1.10.0"))), NameRule::Sealed);
    assert_eq!(name_rule(debate, Some(&Value::str("1.3"))), NameRule::Neither);
    assert_eq!(name_rule(None, Some(&Value::str("1.4.0"))), NameRule::Neither);
    assert_eq!(name_rule(kind_of(Some(&Value::str("reading"))), Some(&Value::str("0.1.0"))), NameRule::Session);
    assert!(kind_of(Some(&Value::str("constructor"))).is_none()); // own rows only
    assert!(safe_name("symposium-a-b-2026.json"));
    assert!(!safe_name(".json"));
    assert!(!safe_name("a..json"));
    assert!(!safe_name("a b.json"));
}

#[test]
fn inventory_is_read_strictly() {
    // §7.2
    assert_eq!(b64url_decode("di13aXRuZXNzZWQ").unwrap(), b"v-witnessed");
    assert!(b64url_decode("QR").is_none()); // not canonical: it re-encodes to another text
    assert!(b64url_decode("QQ==").is_none()); // no padding
    assert!(b64url_decode("Q").is_none());
    let h = "a".repeat(64);
    let line = |p: &str| format!("{} di13aXRuZXNzZWQ sha256:{}\n", p, h);
    assert!(parse_inventory(line("manifest/symposium_session/2026-10-11.jsonl").as_bytes()).is_ok());
    assert!(parse_inventory(line("manifest/Symposium/2026-10-11.jsonl").as_bytes()).is_err());
    assert!(parse_inventory(line("prefix/manifest/x/2026-10-11.jsonl").as_bytes()).is_err());
    assert!(parse_inventory(b"").is_err());
    let two = format!("{}{}", line("manifest/x/2026-10-12.jsonl"), line("manifest/x/2026-10-11.jsonl"));
    assert!(parse_inventory(two.as_bytes()).is_err()); // not sorted
    let twice = format!("{}{}", line("manifest/x/2026-10-11.jsonl"), line("manifest/x/2026-10-11.jsonl"));
    assert!(parse_inventory(twice.as_bytes()).is_err());
    let no_lf = line("manifest/x/2026-10-11.jsonl");
    assert!(parse_inventory(no_lf.trim_end().as_bytes()).is_err());
}

#[test]
fn the_map_is_read_as_annex_a3_says() {
    // Annex A.3, as written on 22 Nov
    let commit = "37b9952a39870ad6a68b3719e8d102a752dcf713";
    let hex = "f26bbaf477edf550aa5f44795e12c2bed96f6081a7b7c1642c81e3622a42a2e3";
    let good = format!(
        r#"{{"mapVersion":"0.1","path":"symposium/src/instrument-fingerprints.json","scope":{{"heads":["{c}"],"rule":"a sentence, allowed and not read"}},"commits":{{"{c}":"{h}"}},"other":[1,2]}}"#,
        c = commit,
        h = hex
    );
    let map = crate::profile::read_map(good.as_bytes()).unwrap();
    assert_eq!(map.lookup(commit), Some(hex));
    assert_eq!(map.lookup("constructor"), None);
    // a member named twice is not among what refuses the map: it keeps its last value (G36)
    let twice = good.replace("\"other\":[1,2]", "\"mapVersion\":\"0.1\"");
    assert!(crate::profile::read_map(twice.as_bytes()).is_ok());
    let twice_last_bad = good.replace("\"other\":[1,2]", "\"mapVersion\":\"0.2\"");
    assert!(crate::profile::read_map(twice_last_bad.as_bytes()).is_err());
    // what refuses it: bytes that do not parse, a value that is not an object, a rule failing
    assert!(crate::profile::read_map(b"{").is_err());
    assert!(crate::profile::read_map(b"[]").is_err());
    assert!(crate::profile::read_map(good.replace("\"0.1\"", "\"0.2\"").as_bytes()).is_err());
    assert!(crate::profile::read_map(good.replace("instrument-fingerprints", "x").as_bytes()).is_err());
    let heads_empty = good.replace(&format!("[\"{}\"]", commit), "[]");
    assert!(crate::profile::read_map(heads_empty.as_bytes()).is_err());
    let commits_list = format!(
        r#"{{"mapVersion":"0.1","path":"symposium/src/instrument-fingerprints.json","scope":{{"heads":["{c}"]}},"commits":[]}}"#,
        c = commit
    );
    assert!(crate::profile::read_map(commits_list.as_bytes()).is_err());
    let absent_value = good.replace(hex, "absent");
    assert_eq!(crate::profile::read_map(absent_value.as_bytes()).unwrap().lookup(commit), Some("absent"));
    let bad_value = good.replace(hex, "ABSENT");
    assert!(crate::profile::read_map(bad_value.as_bytes()).is_err());
}

#[test]
fn the_historical_helper_names_a_type_no_kind_registers() {
    // §4.2, the historical helper (22 Nov)
    use crate::filename::{answer, older_prefix};
    assert_eq!(older_prefix("web_crawl_session"), "web-crawl");
    assert_eq!(older_prefix("ocr_document"), "ocr-document");
    assert_eq!(older_prefix("symposium_session"), "symposium");
    assert_eq!(older_prefix("a_session_session"), "a-session"); // one trailing `_session` only
    assert_eq!(older_prefix("session"), "session");
    let case = |t: &str, topic: &str| {
        parse_object(
            format!(
                r#"{{"topic":{},"sessionId":"sym_2026-10-22T00-00-00-000Z_0123456789abcdef","saveTime":"2026-10-22T09:05:07.008Z","artifactType":{},"schemaVersion":"1.0.0","runType":"runtime"}}"#,
                topic, t
            )
            .as_bytes(),
        )
        .unwrap()
    };
    let a = answer(&case("\"ocr_document\"", "\"A topic\""));
    assert_eq!(a.get("filename").and_then(|v| v.as_str()), Some("ocr-document-a-topic-0123456789abcdef-2026-10-22T090507008Z.json"));
    assert_eq!(a.get("dayFile").and_then(|v| v.as_str()), Some("manifest/ocr_document/2026-10-22.jsonl"));
    // a type that is empty gives `artifact`
    let a = answer(&case("\"\"", "null"));
    assert_eq!(a.get("filename").and_then(|v| v.as_str()), Some("artifact-session-0123456789abcdef-2026-10-22T090507008Z.json"));
    // a slug field that is not text refuses the save (f06)
    let a = answer(&case("\"symposium_session\"", "42"));
    assert!(matches!(a.get("refused"), Some(Value::Bool(true))));
}

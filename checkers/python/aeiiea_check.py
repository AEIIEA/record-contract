#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""aeiiea_check.py: an independent checker for the AEIIEA record contract 0.3.0 (draft 0.3).

Written from the contract's text (assurance/CONTRACT_SPEC_V0_3.md) and the conformance package
alone; no other implementation was read. Python 3, standard library only. The witness kind
(section 7.5) drives the system's OpenSSL, as the text prescribes; nothing uses the network.

Called as the package's INTERFACE.md says:

    python3 -I aeiiea_check.py [--schemas DIR] <case.json>

or directly on one bundle folder:

    python3 -I aeiiea_check.py [--schemas DIR] --bundle <folder> [--map <commit map>]

Section numbers in the comments are the contract's. Version 0.2.0 follows the text as rebuilt after
the outside checks of 22 Nov; the comments marked "22 Nov" are where that round's words changed it.
"""
import base64
import calendar
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

CHECKER = {"name": "aeiiea-cleanroom-python", "version": "0.2.0", "contract": "0.3.0"}

# --------------------------------------------------------------------------------------------
# Values. JSON null is None; "absent" (the member does not exist) is ABSENT (Conventions).
# --------------------------------------------------------------------------------------------


class _Absent(object):
    def __repr__(self):
        return "ABSENT"

    def __bool__(self):
        return False


ABSENT = _Absent()


def is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def get(o, *path):
    """A lookup by own members only; ABSENT when a step is not an object or lacks the member."""
    for p in path:
        if not isinstance(o, dict) or not isinstance(p, str) or p not in o:
            return ABSENT
        o = o[p]
    return o


def or_null(v):
    """Section 6.3: only an absent value becomes null."""
    return None if v is ABSENT else v


def eq(a, b):
    """Section 6.3, Comparison: objects by own member names and values, whatever the order; lists
    element by element; strings and numbers by value. A value absent on both sides is equal."""
    if a is ABSENT or b is ABSENT:
        return a is b
    if a is None or b is None:
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if is_num(a) or is_num(b):
        return is_num(a) and is_num(b) and a == b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    if isinstance(a, list) or isinstance(b, list):
        if not (isinstance(a, list) and isinstance(b, list)) or len(a) != len(b):
            return False
        return all(eq(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        if len(a) != len(b):
            return False
        for k in a:
            if k not in b or not eq(a[k], b[k]):
                return False
        return True
    return False


def truthy(v):
    """ECMAScript's truthiness (Annex A.1, A.6, A.7 use the word)."""
    if v is ABSENT or v is None:
        return False
    if isinstance(v, bool):
        return v
    if is_num(v):
        return not (v == 0 or v != v)
    if isinstance(v, str):
        return v != ""
    return True


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------------------------
# Section 2.1: JSON read strictly.
# --------------------------------------------------------------------------------------------


class _Twice(Exception):
    pass


class _Constant(Exception):
    pass


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise _Twice(k)
        d[k] = v
    return d


def _constant(name):
    raise _Constant(name)  # NaN, Infinity, -Infinity are not JSON


# Every number is read as an IEEE 754 double (parse_int=float).
_DECODER = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_constant, parse_int=float, parse_float=float, strict=True)


def parse_json_text(text):
    """Any JSON value from text: (value, None), or (None, reason)."""
    try:
        return _DECODER.decode(text), None
    except _Twice:
        return None, "names a member twice"
    except (_Constant, ValueError, RecursionError):
        return None, "does not parse"


def read_strict(data):
    """One JSON object from bytes: (object, None), or (None, reason) with the reasons of section 2.1."""
    if data is None:
        return None, "absent"
    try:
        text = data.decode("utf-8")  # strict: invalid bytes are refused, never U+FFFD
    except UnicodeDecodeError:
        return None, "not valid UTF-8"
    value, why = parse_json_text(text)  # a byte-order mark (U+FEFF) does not parse
    if why:
        return None, why
    if not isinstance(value, dict):
        return None, "not a JSON object"
    return value, None


_JS_SPACE = "\t\n\x0b\x0c\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"


def read_line(data):
    """Section 6.4, Inputs: the index line as a checker reads it."""
    if data is None:
        return None, "absent"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "not valid UTF-8"
    if text.endswith("\n"):
        text = text[:-1]
    if text.strip(_JS_SPACE) == "":
        return None, "nothing but whitespace"
    if "\n" in text:
        return None, "more than one line"
    value, why = parse_json_text(text)
    if why:
        return None, why
    if not isinstance(value, dict):
        return None, "not a JSON object"
    return value, None


# --------------------------------------------------------------------------------------------
# ECMAScript pieces the text makes normative: own-key order (check 9, G33), Number::toString and
# JSON.stringify (Annex A.4 g, G9), patterns (section 2.2).
# --------------------------------------------------------------------------------------------

_ARRAY_INDEX = re.compile(r"(?:0|[1-9][0-9]{0,9})")


def is_array_index(name):
    """The canonical decimal form of an integer from 0 to 2**32 - 2."""
    return bool(_ARRAY_INDEX.fullmatch(name)) and int(name) <= 4294967294


def own_keys(d):
    """ECMAScript's own-key order: array-index names in increasing numeric order, then the rest
    in the file's order."""
    idx = sorted((k for k in d if is_array_index(k)), key=int)
    return idx + [k for k in d if not is_array_index(k)]


def js_number(x):
    """ECMA-262 Number::toString(x), radix 10."""
    x = float(x)
    if x != x:
        return "NaN"
    if x == 0:
        return "0"
    if x == float("inf"):
        return "Infinity"
    if x == float("-inf"):
        return "-Infinity"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))  # the shortest digits that round-trip, as the standard asks
    exp = 0
    if "e" in r:
        r, e = r.split("e")
        exp = int(e)
    ip, _, fp = r.partition(".")
    alld = ip + fp
    lead = len(alld) - len(alld.lstrip("0"))
    n = len(ip) + exp - lead  # the value is 0.DIGITS x 10**n
    digits = alld.lstrip("0").rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    es = ("+" if e >= 0 else "-") + str(abs(e))
    if k == 1:
        return sign + digits + "e" + es
    return sign + digits[0] + "." + digits[1:] + "e" + es


_JS_ESC = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def js_quote(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if o in _JS_ESC:
            out.append(_JS_ESC[o])
        elif o < 0x20 or 0xD800 <= o <= 0xDFFF:  # control characters; lone surrogates
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def js_stringify(v):
    """ECMA-262 JSON.stringify(v), no whitespace, of a value read from JSON."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if is_num(v):
        f = float(v)
        return js_number(f) if (f == f and f not in (float("inf"), float("-inf"))) else "null"
    if isinstance(v, str):
        return js_quote(v)
    if isinstance(v, list):
        return "[" + ",".join(js_stringify(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(js_quote(k) + ":" + js_stringify(v[k]) for k in own_keys(v)) + "}"
    raise TypeError("not a JSON value")


def js_to_string(v):
    """ECMAScript ToString of a value read from JSON (Annex A.6: member names "as text")."""
    if isinstance(v, str):
        return v
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if is_num(v):
        return js_number(v)
    if isinstance(v, list):
        return ",".join("" if x is None else js_to_string(x) for x in v)
    return "[object Object]"


class Unsupported(Exception):
    """Something this checker cannot evaluate; inside a check it surfaces as check_threw."""


_JS_S = "\\t\\n\\x0b\\x0c\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff"
_PATTERNS = {}


def js_pattern(p):
    """An ECMAScript pattern (u flag) as a Python one: `$` only at the very end, `.` not a line
    terminator, \\d and \\w ASCII (section 2.2, Patterns)."""
    if p in _PATTERNS:
        return _PATTERNS[p]
    out = []
    i = 0
    in_class = False
    while i < len(p):
        c = p[i]
        if c == "\\":
            if i + 1 >= len(p):
                raise Unsupported("pattern ends in a backslash")
            n = p[i + 1]
            if n == "d":
                out.append("0-9" if in_class else "[0-9]")
            elif n == "w":
                out.append("A-Za-z0-9_" if in_class else "[A-Za-z0-9_]")
            elif n == "s":
                out.append(_JS_S if in_class else "[" + _JS_S + "]")
            elif n == "/":
                out.append("/")
            elif n in "DWSpPkbBucx0123456789":
                raise Unsupported("pattern escape \\%s is not handled" % n)
            else:
                out.append(c + n)
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
            out.append(c)
        elif c == "[":
            in_class = True
            out.append(c)
        elif c == "$":
            out.append("\\Z")
        elif c == ".":
            out.append("[^\\n\\r\\u2028\\u2029]")
        elif c == "(" and p[i + 1:i + 2] == "?" and p[i + 2:i + 3] not in (":", "=", "!"):
            raise Unsupported("pattern group is not handled")
        else:
            out.append(c)
        i += 1
    try:
        rx = re.compile("".join(out))
    except re.error as e:
        raise Unsupported("pattern does not compile: %s" % e)
    _PATTERNS[p] = rx
    return rx


# --------------------------------------------------------------------------------------------
# Dates (sections 4.2, 5.1, 6.4 check 6).
# --------------------------------------------------------------------------------------------


def _leap(y):
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


def real_day(y, m, d):
    """A day of the proleptic Gregorian calendar; year 0000 is a year."""
    if not 1 <= m <= 12:
        return False
    return 1 <= d <= (31, 29 if _leap(y) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[m - 1]


def real_time(h, mi, s):
    return 0 <= h <= 23 and 0 <= mi <= 59 and 0 <= s <= 59


_TS19 = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})")


def real_first_nineteen(ts):
    """The first nineteen characters, YYYY-MM-DDTHH:MM:SS, are a real day and time."""
    if not isinstance(ts, str):
        return False
    m = _TS19.fullmatch(ts[:19])
    if not m:
        return False
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    return real_day(y, mo, d) and real_time(h, mi, s)


_LINE_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z")


def names_real_day(ts):
    """Section 5.1, decided strict on 22 Nov: a timestamp names a real day only when the whole of it
    has the line schema's form and its first nineteen characters are a real day and time. Otherwise
    it names no day: check 3 skips step 5, check 6 is kernel_underivable, the walk refuses at step 1."""
    return isinstance(ts, str) and bool(_LINE_TIME.fullmatch(ts)) and real_first_nineteen(ts)


_EXACT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")


def exact_instant(v):
    """Section 4.2: a real instant in exact form, YYYY-MM-DDTHH:MM:SS.sssZ."""
    return isinstance(v, str) and bool(_EXACT.fullmatch(v)) and real_first_nineteen(v)


_GENERATED_AT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]{3})?)?(?:Z|[+-]([0-9]{2}):([0-9]{2}))")


def generated_at_ok(v):
    """Check 6 step 2: the ECMAScript date-time string format with a time and an offset."""
    if not isinstance(v, str):
        return False
    m = _GENERATED_AT.fullmatch(v)
    if not m:
        return False
    y, mo, d, h, mi = (int(m.group(i)) for i in range(1, 6))
    s = int(m.group(6)) if m.group(6) is not None else 0
    if not (real_day(y, mo, d) and real_time(h, mi, s)):
        return False
    if m.group(7) is not None and (int(m.group(7)) > 23 or int(m.group(8)) > 59):
        return False
    return True


def _cmp_digits(a, b):
    a = a.lstrip("0") or "0"
    b = b.lstrip("0") or "0"
    ka, kb = (len(a), a), (len(b), b)
    return (ka > kb) - (ka < kb)


_THREE = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)")


def at_or_after(v, base):
    """Section 1.4: three parts of decimal digits, each compared as a number, most significant
    first. Absent, not a string, or not of that form is not at or after anything."""
    if not isinstance(v, str):
        return False
    m = _THREE.fullmatch(v)
    if not m:
        return False
    for part, b in zip(m.groups(), base.split(".")):
        c = _cmp_digits(part, b)
        if c:
            return c > 0
    return True


# --------------------------------------------------------------------------------------------
# Section 2.3: the registry of record kinds. Section 6.5: the published schemas.
# --------------------------------------------------------------------------------------------

S_CORE_ENV = "bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b"
S_CORE_LINE = "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41"
S_DEBATE_140 = "adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43"
S_CAPTURE_ENV = "80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec"
S_CAPTURE_LINE = "e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86"
S_READING_ENV = "96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2"
S_READING_LINE = "2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44"
S_MODEL_ENV = "18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754"
S_MODEL_LINE = "bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa"
PUBLISHED = (S_CORE_ENV, S_CORE_LINE, S_DEBATE_140, S_CAPTURE_ENV, S_CAPTURE_LINE, S_READING_ENV, S_READING_LINE, S_MODEL_ENV, S_MODEL_LINE)

PROFILE_DEBATE = {"name": "symposium-session-assurance", "version": "0.2.0", "capabilities": ("instrumentMatch",),
                  "requires": (), "checks": ("source", "instrument", "run", "invariants")}

KINDS = {
    "symposium_session": {
        "live": True, "prefix": "symposium", "slugFrom": "metadata.topic",
        "runTypes": ("runtime", "calibration", "canonical"), "sources": {"symposium": "synthetic"},
        "profile": PROFILE_DEBATE,
        "schemaVersions": {"1.3.0": (S_CORE_ENV, S_CORE_LINE), "1.4.0": (S_DEBATE_140, S_CORE_LINE)},
        "sealedKeys": {"fromVersion": "1.4.0", "sealedAt": "exportedAt"},
    },
    "source_capture": {
        "live": False, "prefix": "source-capture", "slugFrom": "capturedFrom.publisher.label",
        "runTypes": ("capture",), "sources": {"agora": "organic"}, "profile": None,
        "schemaVersions": {"0.1.0": (S_CAPTURE_ENV, S_CAPTURE_LINE)}, "sealedKeys": None,
    },
    "reading": {
        "live": False, "prefix": "reading", "slugFrom": None,
        "runTypes": ("reading",), "sources": {"atlas": "synthetic"}, "profile": None,
        "schemaVersions": {"0.1.0": (S_READING_ENV, S_READING_LINE)}, "sealedKeys": None,
    },
    "model_snapshot": {
        "live": False, "prefix": "model-snapshot", "slugFrom": "capturedFrom.repository",
        "runTypes": ("capture",), "sources": {"agora": "organic"}, "profile": None,
        "schemaVersions": {"0.1.0": (S_MODEL_ENV, S_MODEL_LINE)}, "sealedKeys": None,
    },
}

# A.7: the derivations the debate's profile was released with, each for one format.
FROZEN_DERIVATIONS = ({"version": "0.1.0", "format": "0.1"}, {"version": "0.2.0", "format": "0.2"})

KNOWN_CONTRACTS = ("0.2.0", "0.3.0")
KNOWN_FORMATS = ("0.1", "0.2", "0.3")
CORE_CAPABILITIES = ("contentCommitment", "publisherSignature", "trustedTimestamp", "externalWitness", "custodyIntegrity")
IDENTITY_FIELDS = ("artifactType", "schemaVersion", "sessionId", "source", "origin", "intent", "createdBy")


def kind_of(artifact_type):
    """The kind registered for a type; a value that is not a string names none."""
    if isinstance(artifact_type, str) and artifact_type in KINDS:
        return KINDS[artifact_type]
    return None


class SchemaStore(object):
    """The checker's own copies of the published schemas, each checked against its name before use."""

    def __init__(self, folder):
        self.folder = folder
        self._bytes = {}
        self._parsed = {}

    def published(self, hexname):
        if hexname not in self._bytes:
            path = os.path.join(self.folder, hexname + ".json")
            with open(path, "rb") as f:
                data = f.read()
            if sha256_hex(data) != hexname:
                raise Unsupported("this checker's copy of schema %s does not hash to its name" % hexname[:8])
            self._bytes[hexname] = data
        return self._bytes[hexname]

    def schema(self, hexname):
        if hexname not in self._parsed:
            obj, why = read_strict(self.published(hexname))
            if why:
                raise Unsupported("published schema %s: %s" % (hexname[:8], why))
            self._parsed[hexname] = obj
        return self._parsed[hexname]


_ANNOTATIONS = ("$schema", "$id", "$comment", "title", "description", "examples")
_KEYWORDS = ("type", "required", "properties", "additionalProperties", "enum", "const", "pattern", "minLength",
             "maxLength", "items", "minItems", "allOf", "if", "then", "else")


def _is_type(v, t):
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "boolean":
        return isinstance(v, bool)
    if t == "null":
        return v is None
    if t == "number":
        return is_num(v)
    if t == "integer":  # a number with no fractional part, so 1.0 is an integer
        return is_num(v) and v == v and v not in (float("inf"), float("-inf")) and float(v).is_integer()
    raise Unsupported("schema type %r" % (t,))


def validate(schema, v, where="$"):
    """Section 6.5, Evaluating them: the errors of a value against a schema (a list of sentences)."""
    if schema is True:
        return []
    if schema is False:
        return ["%s: nothing is allowed here" % where]
    if not isinstance(schema, dict):
        raise Unsupported("a schema that is not an object")
    for k in schema:
        if k not in _KEYWORDS and k not in _ANNOTATIONS:
            raise Unsupported("schema keyword %r" % k)
    errs = []
    if "type" in schema:
        t = schema["type"]
        types = t if isinstance(t, list) else [t]
        if not any(_is_type(v, x) for x in types):
            errs.append("%s: not of type %s" % (where, "/".join(str(x) for x in types)))
    if "enum" in schema and not any(eq(v, x) for x in schema["enum"]):
        errs.append("%s: not one of the values allowed" % where)
    if "const" in schema and not eq(v, schema["const"]):
        errs.append("%s: not the value required" % where)
    if isinstance(v, str):
        if "pattern" in schema and not js_pattern(schema["pattern"]).search(v):
            errs.append("%s: does not match %s" % (where, schema["pattern"]))
        if "minLength" in schema and len(v) < schema["minLength"]:  # code points
            errs.append("%s: shorter than %s" % (where, js_number(schema["minLength"])))
        if "maxLength" in schema and len(v) > schema["maxLength"]:
            errs.append("%s: longer than %s" % (where, js_number(schema["maxLength"])))
    if isinstance(v, dict):
        for name in schema.get("required", []):
            if name not in v:
                errs.append("%s: lacks %s" % (where, name))
        props = schema.get("properties", {})
        for name, sub in props.items():
            if name in v:
                errs.extend(validate(sub, v[name], where + "." + name))
        if "additionalProperties" in schema:
            for name in v:
                if name not in props:
                    errs.extend(validate(schema["additionalProperties"], v[name], where + "." + name))
    if isinstance(v, list):
        if "items" in schema:
            for i, x in enumerate(v):
                errs.extend(validate(schema["items"], x, "%s[%d]" % (where, i)))
        if "minItems" in schema and len(v) < schema["minItems"]:
            errs.append("%s: fewer than %s items" % (where, js_number(schema["minItems"])))
    for sub in schema.get("allOf", []):
        errs.extend(validate(sub, v, where))
    if "if" in schema:
        if not validate(schema["if"], v, where):
            if "then" in schema:
                errs.extend(validate(schema["then"], v, where))
        elif "else" in schema:
            errs.extend(validate(schema["else"], v, where))
    return errs


# --------------------------------------------------------------------------------------------
# Sections 4.1, 4.2, 5.2: the name, the key, the day file.
# --------------------------------------------------------------------------------------------

_VERSION_STRICT = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def filename_rule(row, version):
    """Section 4.2: "sealed", "session", or None when neither rule applies."""
    if row is None or not isinstance(version, str) or not _VERSION_STRICT.fullmatch(version):
        return None
    sk = row.get("sealedKeys")
    if sk and at_or_after(version, sk["fromVersion"]):
        return "sealed"
    return "session"


def slug_of(value):
    """Section 4.2, The slug, steps 2 to 4. None when the value is not text (the save is refused)."""
    if value is ABSENT or value is None or value is False or value == "" or (is_num(value) and value == 0):
        text = "session"
    elif isinstance(value, str):
        text = value
    else:
        return None
    return re.sub(r"[^A-Za-z0-9]+", "-", text)[:40].lower()


def slug_field(row, record):
    """Step 1: the field the row's slugFrom names, a dotted path of own members; ABSENT when there is none."""
    if not row or not row.get("slugFrom"):
        return ABSENT
    return get(record, *row["slugFrom"].split("."))


_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.json")


def safe_name(name):
    return len(name) <= 200 and ".." not in name and bool(_SAFE_NAME.fullmatch(name))


# --------------------------------------------------------------------------------------------
# Annex A: the debate's profile, symposium-session-assurance 0.2.0.
# --------------------------------------------------------------------------------------------

_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SEAL = re.compile(r"sha256:[0-9a-f]{64}")


def stated_commit(record):
    """A.2: the commit as stated; ABSENT when instrumentVersion is absent, is not an object, or has
    no own codeCommit."""
    return get(record, "instrumentVersion", "codeCommit")


def locate_commit(record):
    c = stated_commit(record)
    return c if isinstance(c, str) else None


class MapRefused(Exception):
    pass


# The map is not read as strictly as section 2.1 reads a bundle's files (G36).
_MAP_DECODER = json.JSONDecoder(parse_constant=_constant, parse_int=float, parse_float=float, strict=True)


def load_map(data):
    """A.3 (22 Nov): what refuses the whole map, exactly: bytes that do not parse as JSON; a value that
    is not an object; or one of the four rules failing. Every other member, at any level, is allowed
    and not read. A member named twice parses, and keeps its last value (G36)."""
    try:
        m = _MAP_DECODER.decode(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise MapRefused("its bytes are not UTF-8, so they do not parse as JSON")
    except (_Constant, ValueError, RecursionError):
        raise MapRefused("its bytes do not parse as JSON")
    if not isinstance(m, dict):
        raise MapRefused("it is not a JSON object")
    if not eq(get(m, "mapVersion"), "0.1"):
        raise MapRefused("mapVersion is not \"0.1\"")
    if not eq(get(m, "path"), "symposium/src/instrument-fingerprints.json"):
        raise MapRefused("path is not the instrument fingerprints' path")
    heads = get(m, "scope", "heads")
    if not isinstance(heads, list) or not heads or not all(isinstance(h, str) and _HEX40.fullmatch(h) for h in heads):
        raise MapRefused("scope is not an object whose heads is a non-empty list of commits")
    commits = get(m, "commits")
    if not isinstance(commits, dict):
        raise MapRefused("commits is not an object")
    for k, v in commits.items():
        if not _HEX40.fullmatch(k) or not (isinstance(v, str) and (v == "absent" or _HEX64.fullmatch(v))):
            raise MapRefused("an entry of commits is malformed")
    return m


def resolve(record, snapshot_bytes, snapshot_readable, cmap):
    """A.3, resolve: (state, expected)."""
    c = stated_commit(record)
    carried = sha256_hex(snapshot_bytes) if snapshot_bytes is not None else None
    if c is None:
        return ("not-expected" if carried is not None else "commit-unknown"), None
    if c is ABSENT:
        return "commit-malformed", None
    if not (isinstance(c, str) and _HEX40.fullmatch(c)):
        return "commit-malformed", None
    if cmap is None:
        return "not-covered", None
    commits = cmap["commits"]
    if c not in commits:
        return "not-covered", None
    want = commits[c]
    if want == "absent":
        return ("not-expected" if carried is not None else "absent-proven"), "absent"
    if carried is None:
        return "required-missing", want
    if not snapshot_readable:
        return "unreadable", want
    if carried != want:
        return "mismatch", want
    return "present", want


# A.3, outcomeOf: state -> (the source check's result, the material result or None).
OUTCOME = {
    "present": (("pass", "ok"), None),
    "absent-proven": (("pass", "historical_snapshot_not_committed"), ("not_checked", "historical_snapshot_not_committed")),
    "commit-malformed": (("fail", "commit_malformed"), ("not_checked", "commit_malformed")),
    "commit-unknown": (("not_checked", "producer_commit_unknown"), ("not_checked", "producer_commit_unknown")),
    "not-covered": (("unresolved", "archive_coverage_unresolved"), ("unresolved", "archive_coverage_unresolved")),
    "required-missing": (("fail", "snapshot_missing_required"), ("not_checked", "snapshot_missing_required")),
    "unreadable": (("fail", "snapshot_unreadable"), ("not_checked", "snapshot_unreadable")),
    "mismatch": (("fail", "snapshot_mismatch"), ("not_checked", "snapshot_mismatch")),
    "not-expected": (("fail", "snapshot_not_expected"), ("not_checked", "snapshot_not_expected")),
}


def verdict_of(statuses):
    """Section 6.7: the verdict from the statuses."""
    if "fail" in statuses:
        return "fail"
    if "unresolved" in statuses:
        return "unresolved"
    if "not_checked" in statuses:
        return "partial"
    return "pass"


def instrument_difference(R, S):
    """A.4 step 5: the first difference between the record's instrument block and the snapshot's
    fingerprints, as a short name; None when there is none."""
    iv = get(R, "instrumentVersion")
    fp = get(S, "fingerprints")

    def differ(pairs):
        for name, a, b in pairs:
            if not eq(a, b):
                return name
        return None

    # a
    akey = get(iv, "auditor", "key")
    entry = get(fp, "auditors", "byKey", akey) if isinstance(akey, str) else ABSENT
    if entry is ABSENT:
        return "auditor.key"
    d = differ([
        ("auditor.modelId", get(iv, "auditor", "modelId"), get(entry, "modelId")),
        ("auditor.provider", get(iv, "auditor", "provider"), get(entry, "provider")),
        ("auditor.samplingParams", get(iv, "auditor", "samplingParams"), get(entry, "sampling")),
        # b
        ("auditor.promptHashes.system", get(iv, "auditor", "promptHashes", "system"), get(fp, "auditor", "promptHashes", "system")),
        ("auditor.promptHashes.assessmentTemplate", get(iv, "auditor", "promptHashes", "assessmentTemplate"),
         get(fp, "auditor", "promptHashes", "assessmentTemplate")),
        # c
        ("auditor.validationHash", get(iv, "auditor", "validationHash"), get(fp, "auditor", "validationHash")),
        ("auditor.completeness", get(iv, "auditor", "completeness"), get(fp, "auditor", "completeness")),
        # d
        ("heuristics.engineVersion", get(iv, "heuristics", "engineVersion"), get(fp, "heuristics", "engineVersion")),
        ("heuristics.sourceHash", get(iv, "heuristics", "sourceHash"), get(fp, "heuristics", "sourceHash")),
        # e
        ("dialogue.systemPromptHash", get(iv, "dialogue", "systemPromptHash"), get(fp, "dialogue", "systemPromptHash")),
        # f
        ("dialogue.conditions.turnPromptHash", get(iv, "dialogue", "conditions", "turnPromptHash"), get(fp, "dialogue", "turnPromptHash")),
        ("dialogue.conditions.tokenPolicy", get(iv, "dialogue", "conditions", "tokenPolicy"), get(fp, "dialogue", "tokenPolicy")),
        ("dialogue.conditions.contextTurns", get(iv, "dialogue", "conditions", "contextTurns"), get(fp, "dialogue", "contextTurns")),
    ])
    if d:
        return d
    # g: conditionHash, recomputed with ECMA-262's JSON.stringify
    conds = get(iv, "dialogue", "conditions")
    if isinstance(conds, dict):
        rest = {k: v for k, v in conds.items() if k != "conditionHash"}
        want = "sha256:" + sha256_hex(js_stringify(rest).encode("utf-8"))
        if not eq(get(conds, "conditionHash"), want):
            return "dialogue.conditions.conditionHash"
    # h: the participating models
    sg = get(conds, "structuralGuidance")
    if isinstance(sg, list) and all(isinstance(e, dict) and isinstance(get(e, "key"), str) for e in sg):
        keys = [e["key"] for e in sg]
    else:
        mm = get(R, "metadata", "models")
        keys = [e["key"] for e in mm if isinstance(e, dict) and isinstance(get(e, "key"), str)] if isinstance(mm, list) else []
    models = get(iv, "dialogue", "models")
    if not isinstance(models, list):
        models = []
    if not keys or len(keys) != len(models):
        return "dialogue.models"
    for i, k in enumerate(keys):
        fm = get(fp, "dialogue", "models", k)
        if fm is ABSENT:
            return "dialogue.models[%d]" % i
        m = models[i]
        d = differ([("dialogue.models[%d].%s" % (i, n), get(m, n), get(fm, n)) for n in ("modelId", "provider", "temperature", "requestProfile")])
        if d:
            return d
        mine = None
        if isinstance(sg, list):
            for e in sg:
                if isinstance(e, dict) and eq(get(e, "key"), k):
                    mine = get(e, "structuralGuidance")
                    break
        mine = None if (mine is ABSENT or mine is None) else mine
        theirs = get(fm, "structuralGuidance")
        theirs = None if (theirs is ABSENT or theirs is None) else theirs
        if not eq(mine, theirs):
            return "dialogue.models[%d].structuralGuidance" % i
    # i
    pkey = get(conds, "preset", "key")
    if isinstance(pkey, str):
        preset = get(fp, "presets", pkey)
        if preset is ABSENT:
            return "dialogue.conditions.preset.key"
        d = differ([("dialogue.conditions.preset." + n, get(conds, "preset", n), get(preset, n)) for n in ("turns", "auditMinTurns", "auditInterval")])
        if d:
            return d
    # j
    if not eq(get(iv, "narrator", "systemPromptHash"), get(fp, "narrator", "systemPromptHash")):
        return "narrator.systemPromptHash"
    # k
    fa = get(R, "diagnostics", "finalAudit")
    if isinstance(fa, dict) and not eq(get(fa, "policy"), get(fp, "policies", "auditSchedule", "final")):
        return "diagnostics.finalAudit.policy"
    return None


def invariant_problem(R, S):
    """A.6 step 3: the first invariant violated, by name; None when none is."""
    fp = get(S, "fingerprints")
    if eq(get(fp, "policies", "auditSchedule", "final"), "terminal"):
        fa = get(R, "diagnostics", "finalAudit")
        if not (isinstance(fa, dict) and eq(get(fa, "policy"), "terminal") and isinstance(get(fa, "ran"), bool) and "reason" in fa):
            return "final-audit-note"
    rf = get(R, "diagnostics", "requestFallbacks")
    if rf is not ABSENT and rf is not None:
        transcript = get(R, "transcript")
        if not isinstance(transcript, list):
            return "request-fallbacks"
        count = {}
        for turn in transcript:
            fb = get(turn, "requestFallback")
            if not (fb is None or isinstance(fb, str)):  # absent, or neither null nor a string
                return "request-fallbacks"
            if isinstance(fb, str) and fb != "" and truthy(get(turn, "modelKey")):
                name = js_to_string(turn["modelKey"])
                count[name] = count.get(name, 0) + 1
        if not (isinstance(rf, dict) and eq(rf, count)):
            return "request-fallbacks"
    opener_policy = get(fp, "policies", "startOrder", "defaultOpenerPolicy")
    if opener_policy is not ABSENT and opener_policy is not None:
        opener = get(R, "metadata", "opener")
        if not (isinstance(opener, dict) and isinstance(get(opener, "policy"), str)):
            return "opener"
    return None


# --------------------------------------------------------------------------------------------
# Section 6.2: the folder and the checksum list.
# --------------------------------------------------------------------------------------------

_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")


def list_files(root):
    """Every regular file under the folder, by its path relative to it with `/`; folders are
    descended into, and everything else (a symbolic link, say) is ignored."""
    found = {}

    def walk(folder, rel):
        with os.scandir(folder) as it:
            entries = sorted(it, key=lambda e: e.name)
        for e in entries:
            if e.is_symlink():
                continue
            if e.is_dir(follow_symlinks=False):
                walk(e.path, rel + e.name + "/")
            elif e.is_file(follow_symlinks=False):
                found[rel + e.name] = e.path

    walk(root, "")
    return found


def utf16_key(path):
    return path.encode("utf-16-be", "surrogatepass")


_SUM_LINE = re.compile("([0-9a-f]{64}) [ *]([^\\n\\r\\u2028\\u2029]+)")


def parse_checksums(data):
    """Section 6.2: the checksum list read strictly: ([(hex, path), ...], None) or (None, why)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "its bytes are not valid UTF-8"
    if text == "":
        return None, "it is empty"
    if not text.endswith("\n"):
        return None, "it does not end with LF"
    entries = []
    before = None
    for piece in text[:-1].split("\n"):
        m = _SUM_LINE.fullmatch(piece)
        if not m:
            return None, "a line is not of the form"
        key = utf16_key(m.group(2))
        if before is not None and key == before:
            return None, "a path is named twice"
        if before is not None and key < before:
            return None, "the paths are not sorted"
        before = key
        entries.append((m.group(1), m.group(2)))
    return entries, None


# --------------------------------------------------------------------------------------------
# Section 6.4: the checks of a bundle.
# --------------------------------------------------------------------------------------------


class Bundle(object):
    def __init__(self, folder, cmap, store):
        self.cmap = cmap
        self.store = store
        self.files = list_files(folder)
        self._data = {}
        f = self.files

        # Inputs, prepared before the first check.
        self.B, self.B_why = read_strict(self.data("bundle.json") if "bundle.json" in f else None)
        self.record_files = [p for p in f if re.fullmatch(r"record/[^/]+", p)]
        self.index_files = [p for p in f if re.fullmatch(r"index/[^/]+\.line\.jsonl", p)]
        self.linked_files = [p for p in f if p.startswith("linked/")]
        self.one_record = len(self.record_files) == 1
        self.record_path = self.record_files[0] if self.one_record else None
        self.record_name = self.record_path[len("record/"):] if self.one_record else None
        self.record_bytes = self.data(self.record_path) if self.one_record else None
        self.R, self.R_why = read_strict(self.record_bytes) if self.one_record else (None, "not exactly one record file")
        self.index_path = self.index_files[0] if len(self.index_files) == 1 else None
        self.L, self.L_why = read_line(self.data(self.index_path)) if self.index_path else (None, "not exactly one index file")
        self.C, self.C_why = read_strict(self.data("provenance/custody.json") if "provenance/custody.json" in f else None)
        self.K = kind_of(get(self.R, "artifactType")) if self.R is not None else None
        # The profile is selected from R.artifactType alone, from this checker's own registry.
        self.P = self.K["profile"] if (self.K is not None and self.K["profile"] is not None) else None
        self.by_design = self.R is not None and self.P is None and self.K is not None and self.K["profile"] is None
        self.profile_missing = self.R is not None and self.P is None and not self.by_design
        # What P prepares: the snapshot and the resolution.
        self.S = None
        self.snapshot_bytes = None
        self.res = None
        self.source = None
        self.material = None
        if self.P is not None:
            if "instrument/snapshot.json" in f:
                self.snapshot_bytes = self.data("instrument/snapshot.json")
                self.S, _ = read_strict(self.snapshot_bytes)
            self.res = resolve(self.R, self.snapshot_bytes, self.S is not None, self.cmap)
            self.source, self.material = OUTCOME[self.res[0]]
        self.links = []
        self.history_differences = []

    def data(self, path):
        if path not in self._data:
            with open(self.files[path], "rb") as fh:
                self._data[path] = fh.read()
        return self._data[path]

    # ---- check 1 --------------------------------------------------------------------------
    def bundle_integrity(self):
        f = self.files
        if not f:
            return "fail", "folder_empty", "the folder holds no files"
        if self.P is not None:
            for need in self.P["requires"]:
                if need not in f:
                    return "fail", "profile_material_absent", "%s is absent" % need
        if self.B is None:
            return "fail", "bundle_json_unreadable", "bundle.json: %s" % self.B_why
        bv = get(self.B, "bundleVersion")
        if not (isinstance(bv, str) and bv in KNOWN_FORMATS):
            return "fail", "bundle_version_unknown", "bundleVersion is not \"0.1\", \"0.2\" or \"0.3\""
        if "checksums.sha256" not in f:
            return "fail", "checksums_unreadable", "checksums.sha256 is absent"
        entries, why = parse_checksums(self.data("checksums.sha256"))
        if why:
            return "fail", "checksums_unreadable", "checksums.sha256: %s" % why
        named = set()
        for hexd, path in entries:
            if path == "checksums.sha256":
                return "fail", "checksums_unreadable", "the list names itself"
            if path not in f:
                return "fail", "checksums_mismatch", "the list names %s, which is absent" % ascii(path)
            if sha256_hex(self.data(path)) != hexd:
                return "fail", "checksums_mismatch", "%s does not hash to its entry" % ascii(path)
            named.add(path)
        for path in f:
            if path != "checksums.sha256" and path not in named:
                return "fail", "checksums_mismatch", "the list does not name %s" % ascii(path)
        return "pass", "ok", "every file is the one the list names"

    # ---- check 2 --------------------------------------------------------------------------
    def record_bytes_check(self):
        if not self.record_files:
            return "fail", "record_file_missing", "no file under record/"
        if len(self.record_files) > 1:
            return "fail", "record_file_ambiguous", "more than one file under record/"
        if self.B is not None:
            stated = get(self.B, "record", "bytes")
            if not (is_num(stated) and stated == len(self.record_bytes)):
                return "fail", "record_size_mismatch", "bundle.json's record.bytes is not the record file's length"
        return "pass", "ok", "one record file, of the stated size"

    # ---- check 3 --------------------------------------------------------------------------
    def commitment(self):
        if not self.one_record:
            return "not_checked", "inputs_unavailable", "not exactly one record file"
        if not self.index_files:
            return "fail", "index_line_missing", "no index line file"
        if len(self.index_files) > 1:
            return "fail", "index_line_ambiguous", "more than one index line file"
        if self.L is None:
            return "fail", "index_line_unparseable", "the index line: %s" % self.L_why
        ts = get(self.L, "timestamp")
        if names_real_day(ts) and self.index_path != "index/" + ts[:10] + ".line.jsonl":
            return "fail", "index_line_misfiled", "the line is not filed under its own day"
        seal = "sha256:" + sha256_hex(self.record_bytes)
        if not eq(get(self.L, "sha256"), seal):
            return "fail", "commitment_mismatch", "the record's bytes do not hash to the line's sha256"
        return "pass", "ok", "the record's bytes have the fingerprint the line seals"

    # ---- check 4 --------------------------------------------------------------------------
    def identity(self):
        if self.R is None or self.L is None:
            return "not_checked", "inputs_unavailable", "the record or the line is unreadable"
        for name in IDENTITY_FIELDS:
            v = get(self.R, name)
            if v is ABSENT or not isinstance(v, str) or v == "" or not eq(get(self.L, name), v):
                return "fail", "identity_mismatch", "%s is absent, not a non-empty string, or differs in the line" % name
        return "pass", "ok", "the record and its line agree on the seven identity fields"

    # ---- check 5 --------------------------------------------------------------------------
    def key(self):
        if self.R is None or self.L is None or not self.one_record:
            return "not_checked", "inputs_unavailable", "the record or the line is unreadable, or not exactly one record file"
        prefix = get(self.C, "keyPrefix")
        if not isinstance(prefix, str):
            prefix = ""
        atype, version, run_type = get(self.R, "artifactType"), get(self.R, "schemaVersion"), get(self.L, "runType")
        if not (isinstance(atype, str) and isinstance(version, str) and isinstance(run_type, str)):
            return "fail", "key_mismatch", "the key cannot be reconstructed: a part is not a string"
        want = prefix + atype + "/" + version + "/" + run_type + "/" + self.record_name
        if not eq(get(self.L, "key"), want):
            return "fail", "key_mismatch", "the line's key is not the key rebuilt"
        rule = filename_rule(self.K, version)
        if rule == "sealed":
            sealed = get(self.R, self.K["sealedKeys"]["sealedAt"])
            if not exact_instant(sealed):
                return "fail", "key_mismatch", "the sealed time is not a real instant in exact form"
            slug = slug_of(slug_field(self.K, self.R))
            if slug is None:
                return "fail", "key_mismatch", "the slug field is not text"
            name = "%s-%s-%s-%s.json" % (self.K["prefix"], slug, sha256_hex(self.record_bytes)[:16], sealed.replace(":", "").replace(".", ""))
            if self.record_name != name:
                return "fail", "key_mismatch", "the carried filename is not the sealed name rebuilt from the record's bytes"
        return "pass", "ok", "the line names the record by its key (%s rule)" % (rule or "neither")

    # ---- check 6 --------------------------------------------------------------------------
    def expected_verdict(self):
        """Section 6.3, The expected verdict (0.2 and 0.3)."""
        if self.P is None:
            return ("pass", []) if self.by_design else ("partial", ["profile_missing"])
        results = [self.source] + ([self.material] if self.material else [])
        codes = []
        for _, code in results:
            if code != "ok" and code not in codes:
                codes.append(code)
        return verdict_of([st for st, _ in results]), codes

    def derive(self, version):
        """Section 6.3: bundle.json derived from the carried files, by the declared format."""
        R, L, C, S, P = self.R, self.L, self.C, self.S, self.P
        seal = get(L, "sha256")
        assurance = {
            "contentCommitment": isinstance(seal, str) and bool(_SEAL.fullmatch(seal)),
            "publisherSignature": False, "trustedTimestamp": False, "externalWitness": False, "custodyIntegrity": False,
        }
        repository = get(C, "repository")
        code = {"repository": repository if isinstance(repository, str) else None, "commit": None, "carried": False}
        note = get(S, "note")
        note = note if isinstance(note, str) else None
        verification = {"procedure": "VERIFY.md", "profile": None, "profileVersion": None}
        instrument = None
        if version == "0.1":
            # The 0.1 projection reads the derivation frozen at 0.1.0 (A.7), never the profile that runs.
            if eq(get(R, "artifactType"), "symposium_session"):
                assurance["instrumentMatch"] = truthy(get(S, "fingerprints")) and truthy(get(R, "instrumentVersion"))
                code["commit"] = locate_commit(R)
                instrument = {"file": "instrument/snapshot.json", "note": note}
                verification["profile"] = "symposium-session-assurance"
                verification["profileVersion"] = "0.1.0"
        else:
            if P is not None:
                state, expected = self.res
                assurance["instrumentMatch"] = state == "present" and S is not None and truthy(get(S, "fingerprints")) and truthy(get(R, "instrumentVersion"))
                code["commit"] = locate_commit(R)
                instrument = {"resolution": state, "snapshot": expected, "file": "instrument/snapshot.json" if S is not None else None, "note": note}
                verification["profile"] = P["name"]
                verification["profileVersion"] = P["version"]
            verification["verdict"], verification["codes"] = self.expected_verdict()
        access = get(R, "accessPolicy")
        return {
            "bundleVersion": version,
            "record": {
                "id": or_null(get(R, "sessionId")),
                "artifactType": or_null(get(R, "artifactType")),
                "schemaVersion": or_null(get(R, "schemaVersion")),
                "source": or_null(get(R, "source")),
                "origin": or_null(get(R, "origin")),
                "intent": or_null(get(R, "intent")),
                "createdBy": or_null(get(R, "createdBy")),
                "runType": or_null(get(L, "runType")),
                "key": or_null(get(L, "key")),
                "file": "record/" + self.record_name,
                "bytes": len(self.record_bytes),
            },
            "commitment": {"algorithm": "sha256", "value": or_null(seal), "over": "the exact bytes of record.file",
                           "carriedIn": "index/" + get(L, "timestamp")[:10] + ".line.jsonl"},
            "assurance": assurance,
            "provenance": {
                "producer": {"source": or_null(get(R, "source")), "createdBy": or_null(get(R, "createdBy"))},
                "code": code,
                "instrument": instrument,
                "custody": {"file": "provenance/custody.json"},
            },
            # 0.3: the record's links as a list: R.relations when it is a list, in its order; [] where
            # the record has none, and [] too for a relations that is not a list, null included, which
            # check 8 fails (section 6.3, 22 Nov).
            "relations": (get(R, "relations") if isinstance(get(R, "relations"), list) else []) if version == "0.3" else [],
            "disclosure": access if isinstance(access, str) else "public",
            "verification": verification,
        }

    @staticmethod
    def _without(obj, paths):
        """A copy of obj without the members at the dotted paths given (own members only)."""
        obj = dict(obj)
        for path in paths:
            parts = path.split(".")
            if len(parts) == 1:
                obj.pop(parts[0], None)
            elif isinstance(obj.get(parts[0]), dict):
                inner = dict(obj[parts[0]])
                inner.pop(parts[1], None)
                obj[parts[0]] = inner
        return obj

    def projection_consistency(self):
        if self.B is None or not self.one_record or self.L is None:
            return "not_checked", "inputs_unavailable", "bundle.json or the line is unreadable, or not exactly one record file"
        B = self.B
        generated_by = get(B, "generatedBy")
        if not generated_at_ok(get(B, "generatedAt")):
            return "fail", "generator_metadata_invalid", "generatedAt is not a date-time naming a real day and time"
        if not isinstance(generated_by, dict):
            return "fail", "generator_metadata_invalid", "generatedBy is absent or not an object"
        if any(k not in ("tool", "toolVersion", "codeCommit") for k in generated_by):
            return "fail", "generator_metadata_invalid", "generatedBy has a member other than tool, toolVersion and codeCommit"
        version = get(B, "bundleVersion")
        if not (isinstance(version, str) and version in KNOWN_FORMATS):
            return "not_checked", "inputs_unavailable", "the format is unknown; check 1 names it"
        if self.R is None:
            return "fail", "kernel_underivable", "the record is unreadable: %s" % self.R_why
        if not names_real_day(get(self.L, "timestamp")):
            return "fail", "kernel_underivable", "the line's timestamp does not name a real day"
        derived = self.derive(version)
        not_derived = ["generatedAt", "generatedBy", "verification.verifier"] + (["notCarried"] if version == "0.3" else [])
        stated = self._without(B, not_derived)
        # Step 5 (G27 removed): the members resting on a resolution this checker cannot make.
        step5 = (self.P is not None and version in ("0.2", "0.3") and self.res[0] == "not-covered"
                 and not eq(get(B, "provenance", "instrument", "resolution"), "not-covered"))
        if step5:
            left_out = ["assurance." + c for c in self.P["capabilities"]] + ["provenance.instrument", "verification.verdict", "verification.codes"]
            stated = self._without(stated, left_out)
            derived = self._without(derived, left_out)
        same = eq(stated, derived)
        if not same and self.P is not None:
            # Step 7 (22 Nov): the derivations tried are those held frozen (A.7) for the bundle's own
            # format, whose version is not P's own. While 0.2.0 runs none can excuse a difference:
            # format 0.2's one held derivation is 0.2.0's own; format 0.3 has none held yet (G35);
            # and format 0.1's, 0.1.0's, is the very derivation the 0.1 projection has just made.
            held = [d for d in FROZEN_DERIVATIONS if d["format"] == version and d["version"] != self.P["version"]]
            held = [d for d in held if not (version == "0.1" and d["version"] == "0.1.0")]
            if held:
                raise Unsupported("a held derivation this checker does not carry: %s" % held[0]["version"])
        if not same:
            return "fail", "projection_mismatch", "bundle.json differs from its derivation at %s" % (first_difference(stated, derived) or "?")
        if step5:
            return "not_checked", "resolution_not_covered", "this checker's map does not cover the record's commit: the members resting on the resolution were left out, the rest agree"
        return "pass", "ok", "bundle.json says only what the carried files say"

    # ---- check 7 --------------------------------------------------------------------------
    def schema(self):
        if self.R is None or self.L is None:
            return "not_checked", "inputs_unavailable", "the record or the line is unreadable"
        if self.K is None:
            pair = (S_CORE_ENV, S_CORE_LINE)
        else:
            version = get(self.R, "schemaVersion")
            if not isinstance(version, str) or version not in self.K["schemaVersions"]:
                return "fail", "schema_version_unlisted", "the kind does not list the record's schemaVersion"
            pair = self.K["schemaVersions"][version]
        for path, hexname in (("schemas/envelope.schema.json", pair[0]), ("schemas/index-line.schema.json", pair[1])):
            if path not in self.files:
                return "fail", "schema_copy_differs", "%s is absent" % path
            if self.data(path) != self.store.published(hexname):
                return "fail", "schema_copy_differs", "%s is not the published %s" % (path, hexname[:8])
        errs = validate(self.store.schema(pair[0]), self.R)
        if errs:
            return "fail", "schema_rejected", "the record: " + errs[0]
        errs = validate(self.store.schema(pair[1]), self.L)
        if errs:
            return "fail", "schema_rejected", "the line: " + errs[0]
        return "pass", "ok", "the record and its line have the shape of their kind's schemas"

    # ---- check 8 --------------------------------------------------------------------------
    def references(self):
        if self.B is None:
            return "not_checked", "inputs_unavailable", "bundle.json is unreadable"
        B, R = self.B, self.R
        # 1. the commit bundle.json names
        commit = get(B, "provenance", "code", "commit")
        if not (commit is None or (isinstance(commit, str) and _HEX40.fullmatch(commit))):
            return "fail", "commit_malformed", "bundle.json's provenance.code.commit is neither null nor 40 lowercase hex"
        # 2. the record's commit
        if self.P is not None and R is not None:
            stated = stated_commit(R)
            if not (stated is None or (isinstance(stated, str) and _HEX40.fullmatch(stated))):
                return "fail", "commit_malformed", "the record's commit is absent, or neither null nor 40 lowercase hex"
            if not eq(locate_commit(R), commit):
                return "fail", "commit_mismatch", "bundle.json does not name the record's commit"
        # 3. the links' shape
        relations = get(R, "relations") if R is not None else ABSENT
        carries = not (relations is ABSENT or (isinstance(relations, list) and len(relations) == 0))
        links = relations if carries else []
        if not isinstance(links, list):
            return "fail", "relations_malformed", "relations is not a list"
        seen = []
        for i, link in enumerate(links):
            if not (isinstance(link, dict) and sorted(link.keys()) == ["target", "type"]):
                return "fail", "relations_malformed", "link %d is not an object with exactly type and target" % i
            if not (isinstance(link["type"], str) and link["type"] in ("derivedFrom", "partOf")):
                return "fail", "relations_malformed", "link %d: its type is not derivedFrom or partOf" % i
            target = link["target"]
            if not (isinstance(target, dict) and list(target.keys()) == ["sha256"] and isinstance(target["sha256"], str) and _SEAL.fullmatch(target["sha256"])):
                return "fail", "relations_malformed", "link %d: its target is not an object with exactly sha256, a fingerprint" % i
            pair = (link["type"], target["sha256"])
            if pair in seen:
                return "fail", "relations_malformed", "link %d repeats an earlier (type, target)" % i
            seen.append(pair)
        targets = set(t[len("sha256:"):] for _, t in seen)
        # 4. the contract
        if links and not at_or_after(get(R, "contractVersion"), "0.3.0"):
            return "fail", "relations_need_newer_contract", "a record carrying links must declare a contract version at or after 0.3.0"
        detail = []
        if not eq(get(B, "bundleVersion"), "0.3"):
            # 5. the format
            if links:
                return "fail", "relations_need_newer_format", "a record with links is bundled in format 0.3"
            if self.linked_files:
                return "fail", "linked_unnamed", "a file under linked/ in a format without links"
        else:
            # 6. format 0.3 holds a record with links
            if not links:
                return "fail", "relations_absent", "a format 0.3 bundle whose record carries no links"
            # 7. the carried targets
            for path in self.linked_files:
                m = re.fullmatch(r"linked/([0-9a-f]{64})", path)
                if not m:
                    return "fail", "linked_unnamed", "%s is not linked/ and 64 lowercase hex" % ascii(path)
                if m.group(1) not in targets:
                    return "fail", "linked_unnamed", "%s is the target of no link" % path
            # 8. the statement of what is not carried
            statements = {}
            not_carried = get(B, "notCarried")
            if not_carried is not ABSENT:
                if not isinstance(not_carried, list):
                    return "fail", "not_carried_malformed", "notCarried is not a list"
                for i, entry in enumerate(not_carried):
                    if not (isinstance(entry, dict) and sorted(entry.keys()) == ["reason", "target"]):
                        return "fail", "not_carried_malformed", "statement %d is not an object with exactly target and reason" % i
                    target = entry["target"]
                    if not (isinstance(target, dict) and list(target.keys()) == ["sha256"] and isinstance(target["sha256"], str)):
                        return "fail", "not_carried_malformed", "statement %d: its target is not an object with exactly sha256, a string" % i
                    if not (isinstance(entry["reason"], str) and entry["reason"] in ("not_servable", "too_large")):
                        return "fail", "not_carried_malformed", "statement %d: its reason is not not_servable or too_large" % i
                    fingerprint = target["sha256"]
                    if not (_SEAL.fullmatch(fingerprint) and fingerprint[len("sha256:"):] in targets):
                        return "fail", "not_carried_malformed", "statement %d names no link's target" % i
                    if "linked/" + fingerprint[len("sha256:"):] in self.files:
                        return "fail", "not_carried_malformed", "statement %d names a target that is carried" % i
                    if fingerprint in statements:
                        return "fail", "not_carried_malformed", "statement %d states a target already stated" % i
                    statements[fingerprint] = entry["reason"]
            # 9. each link, in the record's order
            for link_type, fingerprint in seen:
                hexd = fingerprint[len("sha256:"):]
                path = "linked/" + hexd
                if path in self.files:
                    if sha256_hex(self.data(path)) != hexd:
                        self.links = detail
                        return "fail", "relation_target_mismatch", "the bytes carried as %s do not hash to that name" % path
                    detail.append({"type": link_type, "target": fingerprint, "checked": True, "statement": None})
                else:
                    detail.append({"type": link_type, "target": fingerprint, "checked": False, "statement": statements.get(fingerprint)})
        self.links = detail
        # 10. with no failure
        declared = get(R, "contractVersion") if R is not None else ABSENT
        if declared is not ABSENT and not (isinstance(declared, str) and declared in KNOWN_CONTRACTS):
            return "not_checked", "contract_unknown", "the record declares a contract version this checker does not know"
        if any(not d["checked"] for d in detail):
            return "not_checked", "link_not_carried", "a link's target is not carried, so that link is not checked"
        return "pass", "ok", "the commit and the links are well formed, and each carried target has its fingerprint"

    # ---- check 9 --------------------------------------------------------------------------
    def claims(self, commitment_passed):
        if self.B is None:
            return "not_checked", "inputs_unavailable", "bundle.json is unreadable"
        flags = get(self.B, "assurance")
        if not isinstance(flags, dict):
            return "fail", "assurance_flags_absent", "assurance is absent or not an object"
        for name in CORE_CAPABILITIES:
            if name not in flags:
                return "fail", "assurance_flags_malformed", "the core capability %s is not a member" % name
        profile_caps = self.P["capabilities"] if self.P is not None else ()
        for name in own_keys(flags):
            value = flags[name]
            if not isinstance(value, bool):
                return "fail", "assurance_flags_malformed", "%s is not a boolean" % ascii(name)
            if name == "contentCommitment":
                if value and not commitment_passed:
                    return "fail", "claim_unsupported", "contentCommitment is claimed while the commitment check did not pass"
            elif name in CORE_CAPABILITIES:
                if value:
                    return "fail", "claim_unsupported", "%s is claimed, and no material for it is carried in this version" % name
            elif name not in profile_caps:
                return "fail", "claim_unsupported", "%s is no capability this checker knows" % ascii(name)
        return "pass", "ok", "the summary claims no assurance the folder cannot back"

    # ---- Annex A ---------------------------------------------------------------------------
    def source_check(self):
        if self.res is None:
            return "not_checked", "inputs_unavailable", "no resolution"
        return self.source[0], self.source[1], "the resolution is %s" % self.res[0]

    def instrument_check(self):
        iv = get(self.R, "instrumentVersion")
        if not isinstance(iv, dict):
            return "fail", "instrument_block_absent", "instrumentVersion is absent or not an object"
        if self.material:
            return self.material[0], self.material[1], "the resolution is %s" % self.res[0]
        if self.S is None:
            return "not_checked", "snapshot_absent", "no snapshot"
        if not isinstance(get(self.S, "fingerprints"), dict):
            return "fail", "snapshot_malformed", "the snapshot's fingerprints is absent or not an object"
        diff = instrument_difference(self.R, self.S)
        if diff:
            return "fail", "instrument_mismatch", "the record and the snapshot differ at %s" % diff
        return "pass", "ok", "the record's instrument block agrees with the snapshot"

    def run_check(self):
        stop = get(self.R, "stopReason")
        if not (isinstance(stop, str) and stop != ""):
            return "fail", "stop_reason_absent", "stopReason is not a non-empty string"
        if not eq(get(self.L, "runType"), "canonical"):
            return "pass", "ok", "not a canonical run"
        if stop in ("run_timeout", "force_stopped"):
            return "fail", "canonical_abnormal_ending", "a canonical run ended by %s" % stop
        in_flight = get(self.R, "summary", "narrator", "inFlight")
        if (get(self.R, "summary", "isRunning") is not False or get(self.R, "summary", "auditor", "auditInProgress") is not False
                or not (is_num(in_flight) and in_flight == 0)):
            return "fail", "canonical_unsettled", "a canonical run was not settled when sealed"
        return "pass", "ok", "a canonical run, ended normally and settled"

    def invariants_check(self):
        if self.material:
            return self.material[0], self.material[1], "the resolution is %s" % self.res[0]
        if self.S is None:
            return "not_checked", "snapshot_absent", "no snapshot"
        problem = invariant_problem(self.R, self.S)
        if problem:
            return "fail", "invariant_violated", "the invariant %s does not hold" % problem
        return "pass", "ok", "every invariant switched on holds"

    # ---- the whole ---------------------------------------------------------------------------
    def run(self):
        checks = []

        def do(check_id, fn, *args):
            try:
                status, code, reason = fn(*args)
            except Exception as e:  # a defect in this checker is never a pass (section 6.4)
                status, code, reason = "fail", "check_threw", "%s: %s" % (type(e).__name__, e)
            checks.append({"id": check_id, "status": status, "code": code, "reason": reason})
            return status

        do("bundle-integrity", self.bundle_integrity)
        do("record-bytes", self.record_bytes_check)
        commitment = do("commitment", self.commitment)
        do("identity", self.identity)
        do("key", self.key)
        do("projection-consistency", self.projection_consistency)
        do("schema", self.schema)
        do("references", self.references)
        do("claims", self.claims, commitment == "pass")
        if self.profile_missing:
            checks.append({"id": "profile", "status": "not_checked", "code": "profile_missing",
                           "reason": "no profile is held for this record's type"})
        elif self.by_design:
            checks.append({"id": "profile", "status": "pass", "code": "core_by_design",
                           "reason": "this kind is checked by the core alone, by design"})
        elif self.P is not None:
            do("source", self.source_check)
            do("instrument", self.instrument_check)
            do("run", self.run_check)
            do("invariants", self.invariants_check)
        for c in checks:
            if c["id"] == "references" and self.links:
                c["detail"] = {"links": self.links}
        declared = get(self.R, "contractVersion") if self.R is not None else ABSENT
        contract = None
        if self.R is not None:
            contract = {"declared": declared if isinstance(declared, str) else None,
                        "status": "undeclared" if declared is ABSENT else ("known" if isinstance(declared, str) and declared in KNOWN_CONTRACTS else "unknown")}
        return {
            "verdict": verdict_of([c["status"] for c in checks]),
            "checks": checks,
            "verifier": CHECKER,
            "profile": {"name": self.P["name"], "version": self.P["version"]} if self.P is not None else None,
            "profileMissing": self.profile_missing,
            "contract": contract,
            "map": "given" if self.cmap is not None else "none",
            "resolution": {"state": self.res[0], "expected": self.res[1]} if self.res else None,
            "history": {
                "stated": None if self.B is None else {"by": "bundle.json", "checked": False,
                                                       "bundleVersion": or_null(get(self.B, "bundleVersion")),
                                                       "profile": or_null(get(self.B, "verification", "profile")),
                                                       "profileVersion": or_null(get(self.B, "verification", "profileVersion"))},
                "ran": {"name": self.P["name"], "version": self.P["version"]} if self.P is not None else None,
                "made": "not_established",
                "sentence": "When the record was made, and which rules it was entitled to, are not established.",
                "differences": self.history_differences,
                "claims": [],
            },
        }


def first_difference(a, b, where=""):
    """The first difference between two values, walking member names in sorted order (reasons only)."""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                return (where + "." + k).lstrip(".")
            d = first_difference(a[k], b[k], where + "." + k)
            if d:
                return d
        return None
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return where.lstrip(".")
        for i, (x, y) in enumerate(zip(a, b)):
            d = first_difference(x, y, "%s[%d]" % (where, i))
            if d:
                return d
        return None
    return None if eq(a, b) else where.lstrip(".")


def refused(why):
    """Section 6.2: a refusal is the verdict `refused`, with no checks and its own history entry."""
    return {"verdict": "refused", "checks": [], "verifier": CHECKER, "refusal": why,
            "history": {"stated": None, "ran": None, "made": "not_established", "sentence": "No rules were reached: the input was refused."}}


def check_bundle(target, map_path, store):
    # Before reading anything: a URL, a path that does not exist, a path that is not a folder.
    if not isinstance(target, str) or target == "":
        return refused("no path was given")
    if _URL.match(target):
        return refused("a URL is refused: a bundle is checked offline, from a folder")
    if not os.path.lexists(target):
        return refused("the path does not exist")
    if not os.path.isdir(target):
        return refused("the path is not a folder")
    cmap = None
    if map_path is not None:
        try:
            with open(map_path, "rb") as f:
                cmap = load_map(f.read())
        except (OSError, MapRefused) as e:
            return refused("the commit-to-snapshot map is refused: %s" % e)
    return Bundle(target, cmap, store).run()


# --------------------------------------------------------------------------------------------
# Section 8.3 step 7: filenames, by the historical helper's rule (section 4.2: the session rule,
# with the older kinds' prefix for a type no kind registers; 4.1; 5.2).
# --------------------------------------------------------------------------------------------


def helper_prefix(atype):
    """Section 4.2, the historical helper: a registered kind's own prefix; for a type no kind
    registers, the type with one trailing `_session` removed, then every `_` made `-`; a type that
    is absent or empty gives `artifact`. None when the type is neither text nor absent."""
    row = kind_of(atype)
    if row is not None:
        return row["prefix"]
    if atype is ABSENT or atype is None or atype == "":
        return "artifact"
    if not isinstance(atype, str):
        return None
    if atype.endswith("_session"):
        atype = atype[:-len("_session")]
    return atype.replace("_", "-")


def writer_answer(row, version, run_type, session, save_time, name):
    """For the report only: what a writer of contract 0.3.0 would do at admission (section 5.4), which
    names only registered kinds. The helper's name stands whatever this says."""
    if row is None:
        return "refuses, kind_unknown: it names only registered kinds"
    if not (isinstance(run_type, str) and run_type in row["runTypes"]):
        return "refuses, run_type_refused"
    if not (isinstance(version, str) and _THREE.fullmatch(version)):
        return "refuses, schema_version_malformed"
    if not row["live"]:
        return "refuses, kind_not_live"
    if not (session != "" and not any(x in session for x in ("/", "\\", "\x00", ".."))):
        return "refuses, session_id_unsafe"
    if not exact_instant(save_time):
        return "refuses, attempt_time_malformed"
    if version not in row["schemaVersions"]:
        return "refuses, schema_version_unlisted"
    if filename_rule(row, version) == "sealed":
        return "names this record by the sealed rule, from its own bytes and sealed time"
    if not safe_name(name):
        return "refuses, key_unsafe"
    return "passes the admission steps these inputs reach, and gives this name"


def derive_filename(inputs):
    def no(code, why):
        return {"refused": True, "code": code, "why": why}

    atype = inputs["artifactType"] if "artifactType" in inputs else ABSENT
    version, run_type = inputs.get("schemaVersion"), inputs.get("runType")
    session, save_time = inputs.get("sessionId"), inputs.get("saveTime")
    row = kind_of(atype)
    prefix = helper_prefix(atype)
    if prefix is None:
        return no("type_not_text", "the type is neither text nor absent, so it has no prefix")
    # `topic` is the value of the slug field. A registered kind whose row names no slug field has none
    # (the slug, step 1); the helper is given the value for any other type.
    topic = inputs["topic"] if ("topic" in inputs and (row is None or row.get("slugFrom"))) else ABSENT
    slug = slug_of(topic)
    if slug is None:
        return no("slug_not_text", "the slug field is neither text nor nothing")
    if not isinstance(session, str) or not isinstance(save_time, str):
        return no("not_text", "the session id or the time is not text, so the name cannot be made")
    tail = session.rsplit("_", 1)[1] if "_" in session else session  # the whole id when it holds no `_`
    if tail == "":
        tail = session[-16:]
    name = "%s-%s-%s-%s.json" % (prefix, slug, tail, save_time.replace(":", "").replace(".", ""))
    parts_are_text = isinstance(atype, str) and atype != "" and isinstance(version, str) and isinstance(run_type, str)
    return {
        "filename": name,
        "key": "%s/%s/%s/%s" % (atype, version, run_type, name) if parts_are_text else None,  # section 4.1
        "dayFile": "manifest/%s/%s.jsonl" % (atype, save_time[:10]) if (isinstance(atype, str) and atype != "") else None,  # section 5.2
        "rule": "the historical helper's: the session rule" + ("" if row is not None else ", with the older kinds' prefix"),
        "writerOfContract030": writer_answer(row, version, run_type, session, save_time, name),
    }


# --------------------------------------------------------------------------------------------
# Section 7.2 and 7.6: the inventory, and the walk from a record to it.
# --------------------------------------------------------------------------------------------

_INVENTORY_PATH = re.compile(r"manifest/[a-z0-9_-]+/[0-9]{4}-[0-9]{2}-[0-9]{2}\.jsonl")
_B64URL = re.compile(r"[A-Za-z0-9_-]+")


def b64url_text(s):
    """The UTF-8 text a canonical, unpadded base64url string holds (1 to 1,024 bytes), or None."""
    if not _B64URL.fullmatch(s) or len(s) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return None
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != s:
        return None
    if not 1 <= len(raw) <= 1024:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def parse_inventory(data):
    """Section 7.2: {path: (version text, hex)} in the file's order, or None when it is malformed."""
    if data is None:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text == "" or not text.endswith("\n"):
        return None
    listed = {}
    before = None
    for line in text[:-1].split("\n"):
        parts = line.split(" ")
        if len(parts) != 3:
            return None
        path, version, digest = parts
        if not _INVENTORY_PATH.fullmatch(path) or not _SEAL.fullmatch(digest):
            return None
        version_text = b64url_text(version)
        if version_text is None:
            return None
        key = utf16_key(path)
        if before is not None and key <= before:
            return None
        before = key
        listed[path] = (version_text, digest[len("sha256:"):])
    return listed


def read_file(path):
    if not isinstance(path, str) or path == "":
        return None
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


COVERAGE_STEPS = ("line_parsed", "record_digest", "archive_path", "inventory_parsed", "path_listed",
                  "manifest_available", "manifest_version", "manifest_digest", "line_present")


def coverage_walk(inputs):
    steps = [{"code": c, "status": "not_checked"} for c in COVERAGE_STEPS]
    found = {"path": None}

    def end(i, status, outcome, code):
        steps[i]["status"] = status
        return {"outcome": outcome, "code": code, "path": found["path"], "steps": steps}

    def ok(i):
        steps[i]["status"] = "ok"

    # 1
    line_bytes = read_file(inputs.get("line"))
    L, _ = read_line(line_bytes)
    atype, ts, seal, key = get(L, "artifactType"), get(L, "timestamp"), get(L, "sha256"), get(L, "key")
    if not (L is not None and isinstance(atype, str) and re.fullmatch(r"[a-z][a-z0-9_]*", atype) and names_real_day(ts)
            and isinstance(seal, str) and _SEAL.fullmatch(seal) and isinstance(key, str) and key != ""):
        return end(0, "refused", "refused", "line_malformed")
    ok(0)
    # 2
    record = read_file(inputs.get("record"))
    if record is None or "sha256:" + sha256_hex(record) != seal:
        return end(1, "refused", "refused", "record_digest_mismatch")
    ok(1)
    # 3: from the line, never from a file's name
    path = "manifest/%s/%s.jsonl" % (atype, ts[:10])
    found["path"] = path
    ok(2)
    # 4
    listed = parse_inventory(read_file(inputs.get("inventory")))
    if listed is None:
        return end(3, "refused", "refused", "inventory_malformed")
    ok(3)
    # 5
    if path not in listed:
        return end(4, "not_covered", "not_covered", "path_not_listed")
    ok(4)
    version, digest = listed[path]
    # 6
    day = read_file(inputs.get("dayFile")) if inputs.get("dayFile") is not None else None
    if day is None:
        return end(5, "not_checked", "not_checked", "manifest_unavailable")
    ok(5)
    # 7
    if not (isinstance(inputs.get("dayFileVersion"), str) and inputs["dayFileVersion"] == version):
        return end(6, "refused", "refused", "manifest_version_mismatch")
    ok(6)
    # 8
    if sha256_hex(day) != digest:
        return end(7, "refused", "refused", "manifest_digest_mismatch")
    ok(7)
    # 9: an empty file is complete (section 7.2) and holds no line
    if day != b"" and not day.endswith(b"\n"):
        return end(8, "refused", "refused", "manifest_incomplete")
    wanted = line_bytes[:-1] if line_bytes.endswith(b"\n") else line_bytes
    rows = day[:-1].split(b"\n") if day else []
    if wanted not in rows:
        return end(8, "not_covered", "not_covered", "line_absent")
    return end(8, "ok", "covered", "covered")


# --------------------------------------------------------------------------------------------
# Sections 7.4 and 7.5: the timestamp, checked with OpenSSL alone.
# --------------------------------------------------------------------------------------------

# Section 7.4: the trust, pinned in the text. The policy file is compared with it, never obeyed.
PINNED = {
    "rootFingerprint": "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988",
    "policies": ("2.16.840.1.114412.7.1",),
    "digests": ("sha256",),
    "signatures": ("sha256WithRSAEncryption",),
    "publicKeys": ("rsaEncryption",),
    "minimumKeyBits": 2048,
    "refused": ("sha1", "md5", "sha1WithRSAEncryption", "ecdsa-with-SHA1", "md5WithRSAEncryption"),
}
# Section 7.5, "A certificate's name": short field names, name=value, joined by ", ", nothing quoted.
NAME_FORM = "utf8,sep_comma_plus_space"
_MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


class StepFailed(Exception):
    def __init__(self, step, why):
        Exception.__init__(self, why)
        self.step = step
        self.why = why


def _openssl(args, cwd=None):
    p = subprocess.run(["openssl"] + args, capture_output=True, cwd=cwd, timeout=40)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def _field(text, name):
    m = re.search(r"^%s:[ \t]*(.*)$" % re.escape(name), text, re.M)
    return m.group(1).strip() if m else None


def _message_data(text):
    """The hex of a `Message data:` dump in `openssl ts ... -text`."""
    lines = text.split("\n")
    out = []
    for i, line in enumerate(lines):
        if line.strip() == "Message data:":
            for dump in lines[i + 1:]:
                m = re.match(r"\s+[0-9a-f]{4} - ((?:[0-9a-f]{2}[ -])*[0-9a-f]{2})", dump)
                if not m:
                    break
                out.append(re.sub(r"[ -]", "", m.group(1)))
            break
    return "".join(out) or None


def _iso_time(openssl_time):
    """The token's time in UTC, to the second (section 7.5, the fields): OpenSSL prints
    `Oct 14 22:24:41 2026 GMT`, and a fraction of a second where the token has one."""
    m = re.fullmatch(r"([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)? ([0-9]{4}) GMT", openssl_time or "")
    if not m or m.group(1) not in _MONTHS:
        return None
    return "%s-%02d-%02dT%s:%s:%sZ" % (m.group(6), _MONTHS[m.group(1)], int(m.group(2)), m.group(3), m.group(4), m.group(5))


def _pem_blocks(data):
    return re.findall(rb"-----BEGIN ([A-Z0-9 ]+)-----", data)


def _split_pem(text):
    return re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)


def _cert_info(pem_path):
    """One certificate's names (in the vectors' form), fingerprint, signature algorithm and key."""
    info = {"path": pem_path, "subject": None, "issuer": None}
    rc, out, _ = _openssl(["x509", "-in", pem_path, "-noout", "-subject", "-issuer", "-nameopt", NAME_FORM])
    for line in out.split("\n"):
        if line.startswith("subject="):
            info["subject"] = line[len("subject="):].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line[len("issuer="):].strip()
    rc, out, _ = _openssl(["x509", "-in", pem_path, "-noout", "-fingerprint", "-sha256"])
    m = re.search(r"Fingerprint=([0-9A-Fa-f:]+)", out)
    info["fingerprint"] = m.group(1).replace(":", "").lower() if m else None
    rc, out, _ = _openssl(["x509", "-in", pem_path, "-noout", "-text"])
    m = re.search(r"Signature Algorithm: (\S+)", out)
    info["signatureAlgorithm"] = m.group(1) if m else None
    m = re.search(r"Public Key Algorithm: (\S+)", out)
    info["publicKeyAlgorithm"] = m.group(1) if m else None
    m = re.search(r"Public-Key: \(([0-9]+) bit\)", out)
    info["publicKeyBits"] = int(m.group(1)) if m else None
    return info


def _from_package(package, wanted, tmp, name):
    """One file out of the evidence package (a .tar.gz), read as bytes and written under tmp."""
    with tarfile.open(package, "r:*") as tar:
        for member in tar.getmembers():
            if member.isfile() and wanted(member.name):
                data = tar.extractfile(member).read()
                out = os.path.join(tmp, name)
                with open(out, "wb") as f:
                    f.write(data)
                return out
    return None


def _witness_file(spec, inputs, tmp, name):
    """A path of the witness inputs, as INTERFACE.md writes them; None where the file is not there."""
    if not isinstance(spec, str):
        return None
    try:
        inside = " (inside the package)"
        if spec.endswith(inside):
            want = spec[:-len(inside)]
            return _from_package(inputs.get("package"), lambda n: n == want, tmp, name)
        if spec.startswith("two.pem") and "made by the reader" in spec:
            # The reader joins the root and the chain files of the package, in that order (the vector's
            # `what`; section 7.5 names them: trust/digicert/root-2026-10-14.pem and chain-2026-10-14.pem).
            root = _from_package(inputs.get("package"), lambda n: re.search(r"/trust/[^/]+/root-[^/]*\.pem$", n), tmp, "package-root.pem")
            chain = _from_package(inputs.get("package"), lambda n: re.search(r"/trust/[^/]+/chain-[^/]*\.pem$", n), tmp, "package-chain.pem")
            if root is None or chain is None:
                return None
            out = os.path.join(tmp, name)
            with open(out, "wb") as f:
                for part in (root, chain):
                    with open(part, "rb") as g:
                        f.write(g.read())
            return out
    except (OSError, TypeError, ValueError, tarfile.TarError):
        return None
    return spec if os.path.isfile(spec) else None


def witness_check(inputs):
    """Section 7.5's three outcomes: `established` only when every step holds; `not_established` when
    any step fails, whatever else is missing; `not_checked` when no step failed and one cannot be
    completed because a tool, a file or the request is missing."""
    tmp = tempfile.mkdtemp(prefix="aeiiea-witness-")
    out = {"outcome": None}
    try:
        try:
            incomplete = _witness_steps(inputs, tmp, out)
        except StepFailed as e:
            out["outcome"] = "not_established"
            out["failedStep"] = e.step
            out["why"] = e.why
        else:
            if incomplete:
                out["outcome"] = "not_checked"
                out["notCompleted"] = [{"step": step, "why": why} for step, why in incomplete]
            else:
                out["outcome"] = "established"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def _witness_steps(inputs, tmp, out):
    """Every step that can run is run. A step that fails raises StepFailed at once; the steps that
    could not be completed are returned, each with why."""
    incomplete = []

    def cannot(step, why):
        incomplete.append((step, why))

    # The time the check is made at: a vector's own attime, or the present for a live check.
    at = []
    time_ok = True
    attime = inputs.get("attime")
    if attime is None:
        out["attime"] = None
    else:
        m = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z", attime if isinstance(attime, str) else "")
        if not m:
            time_ok = False
            cannot(5, "the time to check at (attime) does not read, so the path's dates cannot be judged")
        else:
            seconds = str(calendar.timegm(tuple(int(g) for g in m.groups()) + (0, 0, 0)))
            at = ["-attime", seconds]
            out["attime"] = attime
            out["attimeSeconds"] = int(seconds)

    # The policy file is compared with the table of section 7.4; the table decides.
    policy, _ = read_strict(read_file(inputs.get("policy")))
    if policy is not None:
        anchors = [get(a, "fingerprint") for a in policy["trustAnchors"]] if isinstance(get(policy, "trustAnchors"), list) else []
        out["policyFileAgreesWithSection7_4"] = (
            eq(anchors, ["sha256:" + PINNED["rootFingerprint"]]) and eq(get(policy, "acceptedPolicies"), list(PINNED["policies"]))
            and eq(get(policy, "acceptedAlgorithms", "digest"), list(PINNED["digests"]))
            and eq(get(policy, "acceptedAlgorithms", "signature"), list(PINNED["signatures"]))
            and eq(get(policy, "acceptedAlgorithms", "publicKey"), list(PINNED["publicKeys"])))

    # Step 4, its first rule, judged before any tool runs: the trust file holds exactly one PEM block,
    # and that block is a CERTIFICATE.
    root = _witness_file(inputs.get("root"), inputs, tmp, "root.pem")
    chain = _witness_file(inputs.get("chain"), inputs, tmp, "chain.pem")
    if inputs.get("chain") is not None and chain is None:
        out["chainFile"] = "named, and not there: read as not given"
    if root is None:
        cannot(4, "the trust file is not given")
    else:
        trust = read_file(root)
        begins = sum(1 for line in trust.split(b"\n") if b"-----BEGIN" in line)  # as grep -c counts them
        blocks = _pem_blocks(trust)
        out["trustFileCertificates"] = sum(1 for b in blocks if b == b"CERTIFICATE")
        out["refusedBeforeTheTool"] = not (begins == 1 and blocks == [b"CERTIFICATE"])
        if out["refusedBeforeTheTool"]:
            raise StepFailed(4, "the trust file holds %d PEM blocks; it must hold exactly one certificate, the pinned root, and no other PEM block" % begins)

    # 1. The inventory's digest.
    digest = None
    inventory = read_file(inputs.get("inventory"))
    if inventory is None:
        cannot(1, "the inventory is not given")
    else:
        digest = sha256_hex(inventory)
        out["inventoryDigest"] = "sha256:" + digest
        if os.path.basename(inputs["inventory"]) != digest + ".txt":
            raise StepFailed(1, "the inventory's digest is not the hex in its file's name")
        listed = parse_inventory(inventory)
        if inputs.get("dayFile") is not None and listed is not None:
            day = read_file(inputs["dayFile"])
            for path, (version, hexd) in listed.items():
                if day is not None and inputs["dayFile"].replace(os.sep, "/").endswith(path):
                    out["listed"] = {"path": path, "versionId": version, "sha256": hexd, "dayFileSha256": sha256_hex(day)}
    given = inputs.get("digest")
    if isinstance(given, str):
        given = given.lower()
        out["digestGiven"] = given
    else:
        given = None
    wanted = given if given is not None else digest  # the digest the request and the token are held to

    if shutil.which("openssl") is None:
        cannot(2, "OpenSSL is not installed here, and steps 2 to 9 are run with it")
        return incomplete

    # 2. The request is over it. A digest given in place of the request is not a request.
    request = inputs.get("request")
    if not (isinstance(request, str) and os.path.isfile(request)):
        request = None
    request_nonce = None
    if request is None:
        cannot(2, "no request is given%s, so the token's binding to a request cannot be checked"
               % (": a digest given in its place is not a request" if given is not None else ""))
    else:
        rc, text, _ = _openssl(["ts", "-query", "-in", request, "-text"])
        if rc != 0:
            raise StepFailed(2, "the request does not read")
        out["requestImprint"] = _message_data(text)
        out["requestImprintAlgorithm"] = _field(text, "Hash Algorithm")
        request_nonce = _field(text, "Nonce")
        if out["requestImprintAlgorithm"] != "sha256":
            raise StepFailed(2, "the request's hash algorithm is not sha256")
        if wanted is not None and out["requestImprint"] != wanted:
            raise StepFailed(2, "the request is not over the inventory's digest")

    # 3. The response is granted, and its token says what it should.
    token = inputs.get("token")
    if not (isinstance(token, str) and os.path.isfile(token)):
        token = None
    token_der = None
    if token is None:
        cannot(3, "the response is not given")
    else:
        rc, text, _ = _openssl(["ts", "-reply", "-in", token, "-text"])
        if rc != 0:
            raise StepFailed(3, "the response does not read")
        out["status"] = _field(text, "Status")
        if out["status"] != "Granted.":
            raise StepFailed(3, "the response's status is not Granted.")
        token_der = os.path.join(tmp, "token.der")
        rc, _, _ = _openssl(["ts", "-reply", "-in", token, "-token_out", "-out", token_der])
        if rc != 0 or not os.path.isfile(token_der):
            raise StepFailed(3, "the token cannot be taken out of the response")
        rc, text, _ = _openssl(["ts", "-reply", "-in", token_der, "-token_in", "-text"])
        if rc != 0:
            raise StepFailed(3, "the token does not read")
        tst = text.split("TST info:", 1)[1] if "TST info:" in text else text
        out["tokenImprint"] = _message_data(tst)
        out["imprintAlgorithm"] = _field(tst, "Hash Algorithm")
        out["nonce"] = _field(tst, "Nonce")
        out["policyOid"] = _field(tst, "Policy OID")
        out["time"] = _iso_time(_field(tst, "Time stamp"))
        if wanted is not None and out["tokenImprint"] != wanted:
            raise StepFailed(3, "the token's message data is not the digest")
        if request is not None and out["nonce"] != request_nonce:
            raise StepFailed(3, "the token's nonce is not the request's")

    # 4, its second rule: the one certificate is the pinned root.
    if root is not None:
        rc, text, _ = _openssl(["x509", "-in", root, "-noout", "-fingerprint", "-sha256"])
        fm = re.search(r"Fingerprint=([0-9A-Fa-f:]+)", text)
        if rc != 0 or not fm:
            raise StepFailed(4, "the trust file's certificate does not read")
        fingerprint = fm.group(1).replace(":", "").lower()
        out["rootFingerprint"] = "sha256:" + fingerprint
        out["rootFingerprintPinned"] = fingerprint == PINNED["rootFingerprint"]
        if not out["rootFingerprintPinned"]:
            raise StepFailed(4, "the trust file's certificate is not the pinned root")

    # 5. The token checks out against the request (or the digest given) and the anchor.
    if token is not None and root is not None and time_ok and (request is not None or wanted is not None):
        args = ["ts", "-verify"] + at
        args += ["-queryfile", request] if request is not None else ["-digest", wanted]
        args += ["-in", token, "-CAfile", root]
        if chain is not None:
            args += ["-untrusted", chain]
        rc, text, _ = _openssl(args)
        if rc != 0 or "Verification: OK" not in text:
            raise StepFailed(5, "openssl ts -verify does not say Verification: OK")

    # 6. The policy identifier is approved.
    if token_der is not None and out["policyOid"] not in PINNED["policies"]:
        raise StepFailed(6, "the token's policy identifier is not approved")

    # 7. The signer's certificate, taken out of the token.
    signer = None
    signer_info = None
    carried = []
    token_certs = os.path.join(tmp, "token-certs.pem")
    if token_der is not None:
        rc, _, _ = _openssl(["pkcs7", "-inform", "DER", "-in", token_der, "-print_certs", "-out", token_certs])
        if rc == 0 and os.path.isfile(token_certs):
            with open(token_certs, "r", encoding="utf-8", errors="replace") as f:
                carried = _split_pem(f.read())
        out["tokenCertificates"] = len(carried)
        signer = os.path.join(tmp, "signer.pem")
        rc, _, _ = _openssl(["cms", "-verify", "-inform", "DER", "-in", token_der, "-noverify", "-signer", signer, "-out", os.devnull])
        made = _split_pem(open(signer, "r", encoding="utf-8", errors="replace").read()) if os.path.isfile(signer) else []
        if rc != 0 or not made:
            raise StepFailed(7, "the token's signature does not hold, so it names no signer")
        signer_info = _cert_info(signer)
        out["signer"] = signer_info["subject"]

    # 8. The signer's path reaches the pinned root. The candidates are the token's own certificates and
    # the chain file, together: cat token-certs.pem chain.pem > pool.pem.
    path = None
    if signer_info is not None and root is not None and time_ok:
        pool_certs = list(carried)
        if chain is not None:
            with open(chain, "r", encoding="utf-8", errors="replace") as f:
                pool_certs += _split_pem(f.read())
        pool = os.path.join(tmp, "pool.pem")
        with open(pool, "w", encoding="utf-8") as f:
            f.write("".join(pem + "\n" for pem in pool_certs))
        args = ["verify"] + at + ["-purpose", "timestampsign", "-show_chain", "-nameopt", NAME_FORM, "-CAfile", root]
        if pool_certs:
            args += ["-untrusted", pool]
        args += [signer]
        rc, text, _ = _openssl(args)
        if rc != 0 or not re.search(r"^%s: OK$" % re.escape(signer), text, re.M):
            raise StepFailed(8, "the signer's path does not reach the pinned root at this time")
        names = []
        for _, name in re.findall(r"^depth=([0-9]+): (.*)$", text, re.M):
            untrusted = name.endswith(" (untrusted)")
            names.append((name[:-len(" (untrusted)")] if untrusted else name, untrusted))
        out["path"] = [name for name, _ in names]
        candidates = []
        for i, pem in enumerate(pool_certs):
            p = os.path.join(tmp, "candidate-%d.pem" % i)
            with open(p, "w", encoding="utf-8") as f:
                f.write(pem + "\n")
            candidates.append(_cert_info(p))
        root_info = _cert_info(root)
        path = []
        for i, (name, untrusted) in enumerate(names):
            if i == 0:
                path.append(signer_info)
            elif not untrusted:
                if root_info["subject"] != name:
                    raise StepFailed(8, "the path's anchor is not the trust file's certificate")
                path.append(root_info)
            else:
                after = names[i + 1][0] if i + 1 < len(names) else None
                match = [c for c in candidates if c["subject"] == name and (after is None or c["issuer"] == after)]
                path.append(match[0] if match else None)
        if not path or path[-1] is None or path[-1]["fingerprint"] != PINNED["rootFingerprint"]:
            raise StepFailed(8, "the path does not end at the pinned root")
        on_path = set(c["fingerprint"] for c in path if c is not None)
        left = [c for c in candidates[:len(carried)] if c["fingerprint"] not in on_path]
        out["leftOut"] = ["%s (issuer %s)" % (c["subject"], c["issuer"]) for c in left]

    # 9. The algorithms are accepted.
    if token_der is not None:
        rc, text, _ = _openssl(["cms", "-cmsout", "-print", "-inform", "DER", "-in", token_der])
        infos = text.split("signerInfos:", 1)[1] if "signerInfos:" in text else ""
        dm = re.search(r"digestAlgorithm:\s*\n\s*algorithm: (\S+)", infos)
        sm = re.search(r"signatureAlgorithm:\s*\n\s*algorithm: (\S+)", infos)
        signer_digest = dm.group(1) if dm else None
        signature = sm.group(1) if sm else None
        token_signature = "%sWithRSAEncryption" % signer_digest if (signature == "rsaEncryption" and signer_digest) else signature
        algorithms = {"imprint": out["imprintAlgorithm"], "signerDigest": signer_digest, "tokenSignature": token_signature}
        if path is not None and all(c is not None for c in path):
            # signatures: every certificate on the path but the anchor, the distinct names sorted;
            # keys: every public key on the path, the anchor's included, the distinct ones in path order.
            signatures = sorted(set(str(c["signatureAlgorithm"]) for c in path[:-1]))
            keys = []
            for c in path:
                k = "%s, %s bits" % (c["publicKeyAlgorithm"], c["publicKeyBits"])
                if k not in keys:
                    keys.append(k)
            algorithms["path"] = {"signatures": ", ".join(signatures), "keys": "; ".join(keys)}
        out["algorithms"] = algorithms
        if out["imprintAlgorithm"] not in PINNED["digests"] or signer_digest not in PINNED["digests"]:
            raise StepFailed(9, "a digest algorithm is not accepted")
        if token_signature not in PINNED["signatures"]:
            raise StepFailed(9, "the token's signature algorithm is not accepted")
        if path is not None:
            if any(c is None for c in path):
                cannot(9, "a certificate on the path could not be identified, so its algorithms were not read")
            else:
                for c in path[:-1]:  # the anchor's own signature is not on the path and is not judged
                    if c["signatureAlgorithm"] not in PINNED["signatures"]:
                        raise StepFailed(9, "a certificate on the path is signed with an algorithm that is not accepted")
                for c in path:
                    if c["publicKeyAlgorithm"] not in PINNED["publicKeys"] or not c["publicKeyBits"] or c["publicKeyBits"] < PINNED["minimumKeyBits"]:
                        raise StepFailed(9, "a public key on the path is not RSA of 2,048 bits or more")
    return incomplete


# --------------------------------------------------------------------------------------------
# The interface (INTERFACE.md).
# --------------------------------------------------------------------------------------------


def schemas_folder(given):
    here = os.path.dirname(os.path.abspath(__file__))
    for folder in (given, os.path.join(here, "schemas"), os.path.join(os.getcwd(), "shared", "assurance", "schemas", "published")):
        if folder and os.path.isdir(folder):
            return folder
    return os.path.join(os.getcwd(), "shared", "assurance", "schemas", "published")


def answer(case, store):
    kind, inputs = case.get("kind"), case.get("inputs") or {}
    if kind == "bundle":
        return check_bundle(inputs.get("bundle"), inputs.get("map"), store)
    if kind == "refusal":
        return check_bundle(inputs.get("target"), None, store)
    if kind == "coverage":
        return coverage_walk(inputs)
    if kind == "witness":
        return witness_check(inputs)
    if kind == "filename":
        return derive_filename(inputs)
    return {"notRun": "a kind this checker does not know: %r" % (kind,)}


def main(argv):
    args = list(argv)
    schemas = bundle = cmap = None
    rest = []
    while args:
        a = args.pop(0)
        if a == "--schemas" and args:
            schemas = args.pop(0)
        elif a == "--bundle" and args:
            bundle = args.pop(0)
        elif a == "--map" and args:
            cmap = args.pop(0)
        else:
            rest.append(a)
    store = SchemaStore(schemas_folder(schemas))
    status = 0
    if bundle is not None:
        result = check_bundle(bundle, cmap, store)
        # Section 6.7: 0 pass, 1 fail, 2 partial, 3 unresolved; 64 a refused argument or map (A.3).
        status = {"pass": 0, "fail": 1, "partial": 2, "unresolved": 3}.get(result["verdict"], 64)
    elif len(rest) == 1:
        with open(rest[0], "r", encoding="utf-8") as f:
            case = json.load(f)
        result = answer(case, store)
    else:
        sys.stderr.write(__doc__)
        return 64
    sys.stdout.write(json.dumps(result, ensure_ascii=True))
    sys.stdout.write("\n")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

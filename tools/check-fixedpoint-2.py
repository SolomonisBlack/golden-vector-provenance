"""Python half of tools/check-fixedpoint-2.mjs: gvp_hash(fp, rule=...) in ref/py/gvp.py enforces
GVP-FixedPoint/2 (spec §2.1.3) and leaves /1 byte-for-byte unchanged. Same cases as the JS gate.

Run: py -3 -B tools/check-fixedpoint-2.py   (check-fixedpoint-2.mjs runs it when Python is present)
"""
import collections
import datetime
import decimal
import json
import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "ref", "py"))
from gvp import canonicalize, gvp_hash, is_conformant_vintage, VINTAGE_GRAMMAR  # noqa: E402

R1, R2 = "GVP-FixedPoint/1", "GVP-FixedPoint/2"
fails = 0


def read(name):
    with open(os.path.join(ROOT, "vectors", name), "r", encoding="utf-8") as fh:
        return json.load(fh)


def ok(cond, label, detail=""):
    global fails
    if not cond:
        fails += 1
    print("%s  py %s%s" % ("ok  " if cond else "FAIL", label, ("  -- " + detail) if detail else ""))


def refusal(fn):
    try:
        fn()
        return None
    except ValueError as e:
        return str(e)


v2 = read("expected-v2.json")
v1 = read("expected.json")
fp0 = v2["vectors"][0]["fixedPoint"]

ok(VINTAGE_GRAMMAR == v2["vintageGrammar"], "vintage grammar equals the one in expected-v2.json")
# empty-containers-and-key-order carries zzz/aaa to test key ordering; vectors/canonicalization.json
# marks it canonicalizer-only, not a valid fixed point (spec §2.1 closed set), so /2 MUST refuse it.
CANON_ONLY = "empty-containers-and-key-order"
for v in v2["vectors"]:
    if v["name"] == CANON_ONLY:
        msg = refusal(lambda: gvp_hash(v["fixedPoint"], rule=R2))
        ok(msg is not None and "non-spec member(s): zzz, aaa" in msg, "/2 refuses canonicalizer-only %s (extra members)" % v["name"], msg or "hashed")
        ok(gvp_hash(v["fixedPoint"], rule=R1) == v["responseHash"], "/1 still hashes %s identically" % v["name"])
    else:
        ok(gvp_hash(v["fixedPoint"], rule=R2) == v["responseHash"], "/2 hashes %s identically" % v["name"])
ok(sum(v["name"] == CANON_ONLY for v in v2["vectors"]) == 1, "exactly one canonicalizer-only vector in expected-v2.json")
for r in v2["rejectVintages"]:
    fp = dict(fp0, dataVintage=r["value"])
    msg = refusal(lambda: gvp_hash(fp, rule=R2))
    ok(msg is not None and msg.startswith("GVP-FixedPoint/2: dataVintage"), "/2 refuses %s" % json.dumps(r["value"]), msg or "hashed")
    ok(gvp_hash(fp) == gvp_hash(fp, rule=R1), "/1 still hashes %s" % json.dumps(r["value"]))
for bad in ["2026-02-30", "2026-13", "2025-02-29", "2026-00", "0000", "0001-02-29", "1900-02-29"]:
    msg = refusal(lambda: gvp_hash(dict(fp0, dataVintage=bad), rule=R2))
    ok(msg is not None and "real calendar date" in msg, "/2 refuses %s as not a real calendar date" % json.dumps(bad), msg or "hashed")
for bad in ["2026\n", "2026-7", "".join(map(chr, (0x662, 0x660, 0x662, 0x666)))]:
    ok(refusal(lambda: gvp_hash(dict(fp0, dataVintage=bad), rule=R2)) is not None, "/2 refuses %s (grammar)" % json.dumps(bad))
for good in ["2026", "2026-07", "2026-07-01", "2000-02-29", "0004-02-29"]:
    ok(is_conformant_vintage(good), "accept %s" % json.dumps(good))
# leap century: 2000 is a leap year (divisible by 400), 1900 is not (divisible by 100); refused above
ok(gvp_hash(dict(fp0, dataVintage="2000-02-29"), rule=R2) == gvp_hash(dict(fp0, dataVintage="2000-02-29")),
   "/2 accepts \"2000-02-29\" (leap century)")

four = {k: fp0[k] for k in fp0 if k != "dataVintage"}
for label, fp, want in [
    ("missing dataVintage", four, "missing required member(s): dataVintage"),
    ("extra member", dict(fp0, computedAt="2026-07-01"), "non-spec member(s): computedAt"),
    ("array fixed point", [fp0], "must be a JSON object"),
    ("null fixed point", None, "must be a JSON object"),
    ("numeric dataVintage", dict(fp0, dataVintage=2026), "got int"),
]:
    msg = refusal(lambda: gvp_hash(fp, rule=R2))
    ok(msg is not None and want in msg, "/2 refuses %s" % label, msg or "hashed")
# /2 refuses a non-string endpoint or method (spec §2.1 types both as <string>); same messages as JS.
for k, val in [("endpoint", 42), ("endpoint", None), ("endpoint", ["/x"]), ("method", {}), ("method", 7), ("method", False)]:
    msg = refusal(lambda: gvp_hash(dict(fp0, **{k: val}), rule=R2))
    ok(msg is not None and msg.startswith("GVP-FixedPoint/2: %s must be a string" % k),
       "/2 refuses %s = %s" % (k, json.dumps(val)), msg or "hashed")
# a positional rule string is the rule
vg_bad = dict(fp0, dataVintage="2026.0")
msg = refusal(lambda: gvp_hash(vg_bad, "GVP-FixedPoint/2"))
ok(msg is not None and msg.startswith("GVP-FixedPoint/2: dataVintage"), "positional rule string \"GVP-FixedPoint/2\" is honoured", msg or "hashed")
ok(gvp_hash(fp0, "GVP-FixedPoint/2") == gvp_hash(fp0, rule=R2), "positional \"GVP-FixedPoint/2\" hashes like rule=")
for rule in ["GVP-FixedPoint/3", "gvp-fixedpoint/2", "", None]:
    msg = refusal(lambda: gvp_hash(fp0, rule=rule))
    ok(msg is not None and msg.startswith("unsupported fixed-point rule set"), "unknown rule %s refused" % json.dumps(rule), msg or "hashed")

# canonicalize refuses non-JSON values at every depth under /1 and /2 (parity with the JS reference,
# which refuses undefined, functions, symbols, bigint and Date/Map/class instances). A dict or list
# subclass is the Python analogue of a JS class instance and is refused too.


class PlainDict(dict):
    pass


class PlainList(list):
    pass


def type_refusal(fn):
    try:
        fn()
        return None
    except TypeError as e:
        return str(e)


for label, patch in [
    ("datetime", {"inputs": {"at": datetime.datetime(2026, 7, 1)}}),
    ("date", {"inputs": {"at": datetime.date(2026, 7, 1)}}),
    ("set", {"result": {1, 2}}),
    ("tuple", {"result": (1, 2)}),
    ("Decimal", {"result": {"x": decimal.Decimal("1.5")}}),
    ("bytes", {"result": b"x"}),
    ("object()", {"result": object()}),
    ("function", {"inputs": {"f": len}}),
    ("OrderedDict (dict subclass)", {"result": collections.OrderedDict(a=1)}),
    ("dict subclass with own fields", {"result": PlainDict(a=1)}),
    ("list subclass", {"result": PlainList([1])}),
]:
    fp = dict(fp0, **patch)
    for rname, rule in (("/1", R1), ("/2", R2)):
        msg = type_refusal(lambda: gvp_hash(fp, rule=rule))
        ok(msg is not None and msg.startswith("unsupported type in GVP JSON"), "%s refuses %s" % (rname, label), msg or "hashed")

# JSON object keys are strings: a non-string dict key used to hash as {1:2} / {null:1} / {true:1}, and
# mixed key types raised a bare "<" TypeError from sorted().
for label, obj in [("int key", {1: 2}), ("None key", {None: 1}), ("bool key", {True: 1}),
                   ("float key", {1.5: 1}), ("mixed int and str keys", {1: 2, "a": 3})]:
    msg = type_refusal(lambda: canonicalize(dict(fp0, inputs=obj)))
    ok(msg is not None and msg.startswith("unsupported type in GVP JSON: non-string object key"), "refuses %s" % label, msg or "hashed")


class Key(str):
    pass


ok(canonicalize({Key("b"): 1, "a": 2}) == '{"a":2,"b":1}', "a str-subclass key is a string key")

# RFC 8785 §3.2.3 sorts member names by UTF-16 code units, not code points. U+1F600 is D83D DE00 in
# UTF-16 and sorts before U+FF5E; by code point it would sort after.
GRIN, TILDE = chr(0x1F600), chr(0xFF5E)
ok(canonicalize({GRIN: 1, TILDE: 2, "a": 3}) == '{"a":3,"%s":1,"%s":2}' % (GRIN, TILDE), "keys sort by UTF-16 code units")
for v in read("canonicalization-utf16.json"):
    ok(canonicalize(v["fixedPoint"]) == v["canonical"] and gvp_hash(v["fixedPoint"]) == v["expectedHash"] == gvp_hash(v["fixedPoint"], rule=R2),
       "canonicalization-utf16.json %s reproduces (canonical and hash, /1 and /2)" % v["name"])

# Not I-JSON (RFC 7493), which RFC 8785 requires of its input: a lone surrogate, and an integer with no
# double. Both now raise the named error instead of UnicodeEncodeError / OverflowError.
for label, patch in [("lone surrogate string", {"result": {"s": "a" + chr(0xD800) + "b"}}),
                     ("lone surrogate key", {"result": {chr(0xDC00) + "x": 1}}),
                     ("10**400", {"result": {"n": 10 ** 400}}),
                     ("-10**400", {"result": {"n": -(10 ** 400)}})]:
    fp = dict(fp0, **patch)
    for rname, rule in (("/1", R1), ("/2", R2)):
        msg = type_refusal(lambda: gvp_hash(fp, rule=rule))
        ok(msg is not None and msg.startswith("unsupported type in GVP JSON"), "%s refuses %s" % (rname, label), msg or "hashed")
ok(canonicalize({"n": 10 ** 300}) == '{"n":1e+300}', "10**300 still has a double and is accepted")

for v in v1:
    ok(gvp_hash(v["fixedPoint"]) == v["expectedHash"] == gvp_hash(v["fixedPoint"], rule=R1), "/1 %s unchanged (default and explicit)" % v["name"])
    ok(refusal(lambda: gvp_hash(v["fixedPoint"], rule=R2)) is not None, "/1 %s is refused under /2" % v["name"])

print("\n%s: %d failure(s)" % ("PASS" if fails == 0 else "FAIL", fails))
sys.exit(1 if fails else 0)
